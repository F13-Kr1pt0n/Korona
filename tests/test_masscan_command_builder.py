"""Tests for engines.masscan.command_builder (P3-T03)."""

from __future__ import annotations

from pathlib import Path

import pytest

from korona.core.execution.paths import command_paths
from korona.core.models.engine import CommandSpec, EngineConfig, EngineRef
from korona.core.models.planning import ResolvedPorts, ResolvedTargets
from korona.core.models.scan import (
    PerformanceConfig,
    Phase,
    PortsSpec,
    ScanConfig,
)
from korona.core.models.target import TargetSpec
from korona.engines.masscan import command_builder
from korona.exceptions import KoronaError


def _phase(kind: str) -> Phase:
    pid = f"p01-{kind}"
    return Phase(
        id=pid,
        kind=kind,  # type: ignore[arg-type]
        name=kind,
        commands=[CommandSpec(id=f"{pid}-cmd1", engine=EngineRef(name="masscan"))],
    )


def _cfg(*, udp: bool = False, **overrides) -> ScanConfig:
    targets_kwargs = overrides.get("targets", {})
    return ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"], **targets_kwargs),
        ports=PortsSpec(ports="22,80", udp=udp),
        engine=EngineConfig(**overrides.get("engine", {})),
        performance=PerformanceConfig(**overrides.get("performance", {})),
    )


def _targets(*ips: str) -> ResolvedTargets:
    return ResolvedTargets(ipv4=tuple(ips))


def _ports(tcp=(), udp=()) -> ResolvedPorts:
    return ResolvedPorts(tcp=tuple(tcp), udp=tuple(udp))


def test_port_scan_emits_rate_and_ports():
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22, 80, 443)),
        EngineRef(name="masscan"), ap,
    )
    assert argv[0] == "masscan"
    i = argv.index("-p")
    assert argv[i + 1] == "22,80,443"
    j = argv.index("--rate")
    assert argv[j + 1] == "1000"  # default rate


def test_rate_picks_masscan_rate_when_set():
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(performance={"masscan_rate": 5000, "max_rate": 9999}),
        _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="masscan"), ap,
    )
    j = argv.index("--rate")
    assert argv[j + 1] == "5000"


def test_rate_falls_back_to_max_rate():
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(performance={"max_rate": 7777}),
        _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="masscan"), ap,
    )
    j = argv.index("--rate")
    assert argv[j + 1] == "7777"


def test_oJ_points_to_artifact_paths():
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="masscan"), ap,
    )
    i = argv.index("-oJ")
    assert argv[i + 1] == ap.masscan_json
    assert "{OUTDIR}" in ap.masscan_json


def test_discovery_phase_uses_small_port_sweep():
    phase = _phase("discovery")
    ap = command_paths(1, "discovery", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=()),
        EngineRef(name="masscan"), ap,
    )
    i = argv.index("-p")
    # Default discovery ports: 80, 443, 22 (any order in the constant).
    assert argv[i + 1] == "80,443,22"


def test_targets_appended_last():
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1", "10.0.0.2"), _ports(tcp=(22,)),
        EngineRef(name="masscan"), ap,
    )
    assert argv[-2:] == ["10.0.0.1", "10.0.0.2"]


def test_service_enum_raises_koronaerror():
    phase = _phase("service_enum")
    ap = command_paths(3, "service_enum", "masscan")
    with pytest.raises(KoronaError) as exc_info:
        command_builder.build_argv(
            phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
            EngineRef(name="masscan"), ap,
        )
    assert "service_enum" in str(exc_info.value)


def test_os_detect_raises_koronaerror():
    phase = _phase("os_detect")
    ap = command_paths(4, "os_detect", "masscan")
    with pytest.raises(KoronaError):
        command_builder.build_argv(
            phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
            EngineRef(name="masscan"), ap,
        )


def test_scripts_raises_koronaerror():
    phase = _phase("scripts")
    ap = command_paths(5, "scripts", "masscan")
    with pytest.raises(KoronaError):
        command_builder.build_argv(
            phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
            EngineRef(name="masscan"), ap,
        )


def test_enrichment_returns_empty():
    phase = _phase("enrichment")
    ap = command_paths(6, "enrichment", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="masscan"), ap,
    )
    assert argv == []


def test_udp_ports_included_with_u_prefix():
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(udp=True), _targets("10.0.0.1"),
        _ports(tcp=(22,), udp=(53, 161)),
        EngineRef(name="masscan"), ap,
    )
    i = argv.index("-p")
    assert argv[i + 1] == "22,U:53,161"


def test_exclude_file_translated_to_excludefile_flag(tmp_path: Path):
    exclude = tmp_path / "excludes.txt"
    exclude.write_text("10.0.0.99\n")
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(targets={"exclude_file": exclude}),
        _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="masscan"), ap,
    )
    i = argv.index("--excludefile")
    assert argv[i + 1] == str(exclude)


def test_blacklist_used_when_no_explicit_exclude_file(tmp_path: Path):
    blacklist = tmp_path / "bl.txt"
    blacklist.write_text("10.0.0.99\n")
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(targets={"blacklist": blacklist}),
        _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="masscan"), ap,
    )
    i = argv.index("--excludefile")
    assert argv[i + 1] == str(blacklist)


def test_engine_ref_path_overrides_binary():
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="masscan", path="/opt/masscan/bin/masscan"), ap,
    )
    assert argv[0] == "/opt/masscan/bin/masscan"


def test_argv_is_deterministic():
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "masscan")
    cfg = _cfg(performance={"masscan_rate": 3000})
    targets = _targets("10.0.0.1", "10.0.0.2")
    ports = _ports(tcp=(22, 80))
    a = command_builder.build_argv(phase, cfg, targets, ports, EngineRef(name="masscan"), ap)
    b = command_builder.build_argv(phase, cfg, targets, ports, EngineRef(name="masscan"), ap)
    assert a == b
