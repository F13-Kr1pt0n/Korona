"""Tests for korona.core.planning.phase_builder."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from korona.core.models.engine import EngineConfig, EngineProvenance
from korona.core.models.planning import EngineChoice, ResolvedPorts, ResolvedTargets
from korona.core.models.scan import ScanConfig
from korona.core.planning.phase_builder import build_phases

TARGETS = ResolvedTargets(ipv4=("1.2.3.4",))
PORTS = ResolvedPorts(tcp=(80,))


def _engine_choice(primary: str = "nmap", hybrid: bool = False) -> EngineChoice:
    return EngineChoice(primary=primary, hybrid=hybrid, rationale="test")


def test_default_config_nmap_yields_six_phases(monkeypatch) -> None:
    monkeypatch.setattr("korona.core.planning.phase_builder.has_raw_socket", lambda: True)
    config = ScanConfig()
    phases = build_phases(config, TARGETS, PORTS, _engine_choice("nmap"))

    kinds = [p.kind for p in phases]
    assert kinds == [
        "discovery",
        "port_scan",
        "service_enum",
        "os_detect",
        "scripts",
        "enrichment",
    ]
    assert len(phases) == 6


def test_disable_service_scan_drops_service_enum(monkeypatch) -> None:
    monkeypatch.setattr("korona.core.planning.phase_builder.has_raw_socket", lambda: True)
    config = ScanConfig(engine=EngineConfig(disable_service_scan=True))
    phases = build_phases(config, TARGETS, PORTS, _engine_choice("nmap"))

    kinds = [p.kind for p in phases]
    assert "service_enum" not in kinds
    assert kinds == ["discovery", "port_scan", "os_detect", "scripts", "enrichment"]


def test_all_disable_flags_yields_only_discovery_and_enrichment() -> None:
    config = ScanConfig(
        engine=EngineConfig(
            disable_port_scan=True,
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        )
    )
    phases = build_phases(config, TARGETS, PORTS, _engine_choice("nmap"))

    assert [p.kind for p in phases] == ["discovery", "enrichment"]
    assert len(phases) == 2


def test_hybrid_engine_discovery_masscan_others_nmap(monkeypatch) -> None:
    monkeypatch.setattr("korona.core.planning.phase_builder.has_raw_socket", lambda: True)
    config = ScanConfig()
    choice = _engine_choice(primary="masscan", hybrid=True)
    phases = build_phases(config, TARGETS, PORTS, choice)

    by_kind = {p.kind: p for p in phases}
    discovery_cmd = by_kind["discovery"].commands[0]
    assert discovery_cmd.engine.name == "masscan"

    for kind in ("port_scan", "service_enum", "os_detect", "scripts"):
        cmd = by_kind[kind].commands[0]
        assert cmd.engine.name == "nmap", f"{kind} should run on nmap in hybrid mode"

    # enrichment has empty argv but engine.name is still set (to nmap in hybrid)
    enrich_cmd = by_kind["enrichment"].commands[0]
    assert enrich_cmd.engine.name == "nmap"


def test_non_hybrid_masscan_uses_masscan_everywhere() -> None:
    config = ScanConfig()
    choice = _engine_choice(primary="masscan", hybrid=False)
    phases = build_phases(config, TARGETS, PORTS, choice)

    for phase in phases:
        assert phase.commands[0].engine.name == "masscan", (
            f"{phase.kind}: expected masscan engine"
        )


def test_deterministic_phase_ids() -> None:
    config = ScanConfig()
    choice = _engine_choice("nmap")

    first = build_phases(config, TARGETS, PORTS, choice)
    second = build_phases(config, TARGETS, PORTS, choice)

    assert [(p.id, p.kind) for p in first] == [(p.id, p.kind) for p in second]
    # Verify the id format
    for idx, phase in enumerate(first, start=1):
        assert phase.id == f"p{idx:02d}-{phase.kind}"


def test_phase_order_matches_spec(monkeypatch) -> None:
    monkeypatch.setattr("korona.core.planning.phase_builder.has_raw_socket", lambda: True)
    config = ScanConfig()
    phases = build_phases(config, TARGETS, PORTS, _engine_choice("nmap"))

    expected = [
        "discovery",
        "port_scan",
        "service_enum",
        "os_detect",
        "scripts",
        "enrichment",
    ]
    assert [p.kind for p in phases] == expected


def test_phase_is_frozen() -> None:
    config = ScanConfig()
    phases = build_phases(config, TARGETS, PORTS, _engine_choice("nmap"))

    with pytest.raises(ValidationError):
        phases[0].name = "tampered"


def test_enrichment_always_last_with_empty_argv() -> None:
    # default config
    phases = build_phases(ScanConfig(), TARGETS, PORTS, _engine_choice("nmap"))
    assert phases[-1].kind == "enrichment"
    assert phases[-1].commands[0].argv == []

    # everything disabled — enrichment should still be the last phase
    config = ScanConfig(
        engine=EngineConfig(
            disable_port_scan=True,
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        )
    )
    phases2 = build_phases(config, TARGETS, PORTS, _engine_choice("nmap"))
    assert phases2[-1].kind == "enrichment"
    assert phases2[-1].commands[0].argv == []


def test_engine_timeout_default_is_3600_when_unset() -> None:
    # No engine_timeout_s configured: every CommandSpec keeps the 3600 default.
    config = ScanConfig()
    phases = build_phases(config, TARGETS, PORTS, _engine_choice("nmap"))
    for phase in phases:
        for cmd in phase.commands:
            assert cmd.timeout_s == 3600, f"{phase.kind}: expected default 3600"


def test_engine_timeout_s_applied_to_all_command_specs(monkeypatch) -> None:
    # A user-specified engine_timeout_s must propagate to every generated spec.
    monkeypatch.setattr("korona.core.planning.phase_builder.has_raw_socket", lambda: True)
    config = ScanConfig(engine=EngineConfig(engine_timeout_s=5))
    phases = build_phases(config, TARGETS, PORTS, _engine_choice("nmap"))
    assert phases, "expected at least one phase"
    for phase in phases:
        for cmd in phase.commands:
            assert cmd.timeout_s == 5, f"{phase.kind}: expected timeout 5"


def test_command_argv_is_real_nmap_command() -> None:
    targets = ResolvedTargets(ipv4=("1.1.1.1", "2.2.2.2"), ipv6=("::1",))
    ports = ResolvedPorts(tcp=(22, 80, 443), udp=(53,))
    phases = build_phases(ScanConfig(), targets, ports, _engine_choice("nmap"))

    discovery = phases[0]
    assert discovery.kind == "discovery"
    argv = discovery.commands[0].argv
    # First token is the binary; -sn marks host-discovery; targets at the end.
    assert argv[0] == "nmap"
    assert "-sn" in argv
    assert argv[-3:] == ["1.1.1.1", "2.2.2.2", "::1"]
    # OUTDIR-token output paths bake into argv for plan-id determinism.
    xml_idx = argv.index("-oX")
    assert "{OUTDIR}" in argv[xml_idx + 1]


def test_command_stdout_stderr_paths_populated_for_real_phases() -> None:
    phases = build_phases(ScanConfig(), TARGETS, PORTS, _engine_choice("nmap"))
    port_scan = next(p for p in phases if p.kind == "port_scan")
    spec = port_scan.commands[0]
    assert spec.stdout_path is not None and "{OUTDIR}" in spec.stdout_path
    assert spec.stderr_path is not None and "{OUTDIR}" in spec.stderr_path
    assert spec.output_files, "output_files should be populated"


def test_build_phases_uses_provenance_path_for_engine_ref_and_argv() -> None:
    resolved_path = "/opt/tools/nmap"
    provenance = {
        "nmap": EngineProvenance(
            name="nmap",
            path=resolved_path,
            source="override",
            size=123,
            mtime_ns=456,
            device=7,
            inode=8,
        )
    }

    phases = build_phases(
        ScanConfig(),
        TARGETS,
        PORTS,
        _engine_choice("nmap"),
        provenance,
    )

    discovery = phases[0].commands[0]
    assert discovery.engine.path == resolved_path
    assert discovery.argv[0] == resolved_path


def test_masscan_skips_phases_it_cannot_perform() -> None:
    # Pure masscan plan: service_enum / os_detect / scripts should be skipped
    # rather than raising, since masscan doesn't support them.
    phases = build_phases(ScanConfig(), TARGETS, PORTS, _engine_choice("masscan"))
    kinds = [p.kind for p in phases]
    assert "discovery" in kinds
    assert "port_scan" in kinds
    assert "service_enum" not in kinds
    assert "os_detect" not in kinds
    assert "scripts" not in kinds


def test_os_detect_omitted_when_unprivileged(monkeypatch) -> None:
    monkeypatch.setattr("korona.core.planning.phase_builder.has_raw_socket", lambda: False)
    phases = build_phases(ScanConfig(), TARGETS, PORTS, _engine_choice("nmap"))
    kinds = [p.kind for p in phases]
    assert "os_detect" not in kinds
    all_argv = [arg for p in phases for cmd in p.commands for arg in cmd.argv]
    assert "-O" not in all_argv


def test_os_detect_omitted_unprivileged_hybrid(monkeypatch) -> None:
    monkeypatch.setattr("korona.core.planning.phase_builder.has_raw_socket", lambda: False)
    choice = _engine_choice(primary="masscan", hybrid=True)
    phases = build_phases(ScanConfig(), TARGETS, PORTS, choice)
    kinds = [p.kind for p in phases]
    assert "os_detect" not in kinds
    all_argv = [arg for p in phases for cmd in p.commands for arg in cmd.argv]
    assert "-O" not in all_argv


def test_os_detect_present_when_privileged(monkeypatch) -> None:
    monkeypatch.setattr("korona.core.planning.phase_builder.has_raw_socket", lambda: True)
    phases = build_phases(ScanConfig(), TARGETS, PORTS, _engine_choice("nmap"))
    kinds = [p.kind for p in phases]
    assert "os_detect" in kinds
    os_detect_phase = next(p for p in phases if p.kind == "os_detect")
    assert "-O" in os_detect_phase.commands[0].argv
