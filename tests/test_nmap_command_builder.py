"""Tests for engines.nmap.command_builder (P3-T01)."""

from __future__ import annotations

import pytest

from korona.core.execution.paths import command_paths
from korona.core.models.engine import CommandSpec, EngineConfig, EngineRef
from korona.core.models.planning import ResolvedPorts, ResolvedTargets
from korona.core.models.scan import (
    DiscoveryConfig,
    PerformanceConfig,
    Phase,
    PortsSpec,
    ScanConfig,
)
from korona.core.models.target import TargetSpec
from korona.engines.nmap import command_builder


def _phase(kind: str, *, phase_id: str | None = None) -> Phase:
    pid = phase_id or f"p01-{kind}"
    return Phase(
        id=pid,
        kind=kind,  # type: ignore[arg-type]
        name=kind,
        commands=[CommandSpec(id=f"{pid}-cmd1", engine=EngineRef(name="nmap"))],
    )


def _cfg(*, udp: bool = False, **overrides) -> ScanConfig:
    return ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"]),
        ports=PortsSpec(ports="22,80", udp=udp),
        engine=EngineConfig(**overrides.get("engine", {})),
        discovery=DiscoveryConfig(**overrides.get("discovery", {})),
        performance=PerformanceConfig(**overrides.get("performance", {})),
    )


def _targets(*ips: str) -> ResolvedTargets:
    return ResolvedTargets(ipv4=tuple(ips))


def _ports(tcp=(), udp=()) -> ResolvedPorts:
    return ResolvedPorts(tcp=tuple(tcp), udp=tuple(udp))


@pytest.fixture
def unprivileged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "korona.engines.nmap.command_builder.has_raw_socket", lambda: False
    )


@pytest.fixture
def privileged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "korona.engines.nmap.command_builder.has_raw_socket", lambda: True
    )


def test_discovery_phase_emits_sn_and_no_p(unprivileged):
    phase = _phase("discovery")
    cfg = _cfg()
    ap = command_paths(1, "discovery", "nmap")
    argv = command_builder.build_argv(
        phase, cfg, _targets("10.0.0.1"), _ports(tcp=(22, 80)),
        EngineRef(name="nmap"), ap,
    )
    assert argv[0] == "nmap"
    assert "-sn" in argv
    assert "-p" not in argv


def test_port_scan_unprivileged_uses_st(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22, 80)),
        EngineRef(name="nmap"), ap,
    )
    assert "-sT" in argv
    assert "-sS" not in argv


def test_port_scan_privileged_uses_ss(privileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22, 80)),
        EngineRef(name="nmap"), ap,
    )
    assert "-sS" in argv
    assert "-sT" not in argv


def test_port_scan_emits_p_with_tcp_ports(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22, 80, 443)),
        EngineRef(name="nmap"), ap,
    )
    i = argv.index("-p")
    assert argv[i + 1] == "T:22,80,443"


def test_udp_enabled_adds_su_and_u_port_spec(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(udp=True), _targets("10.0.0.1"),
        _ports(tcp=(22,), udp=(53, 161)),
        EngineRef(name="nmap"), ap,
    )
    assert "-sU" in argv
    i = argv.index("-p")
    assert argv[i + 1] == "T:22,U:53,161"


def test_output_flags_point_to_artifact_paths(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="nmap"), ap,
    )
    i = argv.index("-oX")
    assert argv[i + 1] == ap.nmap_xml
    j = argv.index("-oN")
    assert argv[j + 1] == ap.nmap_txt
    assert "{OUTDIR}" in ap.nmap_xml  # token still present


def test_targets_appended_last(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1", "10.0.0.2"), _ports(tcp=(22,)),
        EngineRef(name="nmap"), ap,
    )
    assert argv[-2:] == ["10.0.0.1", "10.0.0.2"]


def test_service_enum_emits_sv(unprivileged):
    phase = _phase("service_enum")
    ap = command_paths(3, "service_enum", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="nmap"), ap,
    )
    assert "-sV" in argv
    assert any(a.startswith("--version-intensity=") for a in argv)


def test_os_detect_emits_o(unprivileged):
    phase = _phase("os_detect")
    ap = command_paths(4, "os_detect", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="nmap"), ap,
    )
    assert "-O" in argv


def test_scripts_emits_default_safe(unprivileged):
    phase = _phase("scripts")
    ap = command_paths(5, "scripts", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="nmap"), ap,
    )
    assert "--script=default,safe" in argv


def test_enrichment_returns_empty_argv(unprivileged):
    phase = _phase("enrichment")
    ap = command_paths(6, "enrichment", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="nmap"), ap,
    )
    assert argv == []


def test_engine_ref_path_overrides_binary(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="nmap", path="/opt/nmap/bin/nmap"), ap,
    )
    assert argv[0] == "/opt/nmap/bin/nmap"


def test_argv_is_deterministic(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    cfg = _cfg()
    targets = _targets("10.0.0.1", "10.0.0.2")
    ports = _ports(tcp=(22, 80))
    a = command_builder.build_argv(phase, cfg, targets, ports, EngineRef(name="nmap"), ap)
    b = command_builder.build_argv(phase, cfg, targets, ports, EngineRef(name="nmap"), ap)
    assert a == b


def test_performance_flags_included(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    cfg = _cfg(performance={"timing": "4", "min_rate": 500, "max_rate": 5000})
    argv = command_builder.build_argv(
        phase, cfg, _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="nmap"), ap,
    )
    assert "-T4" in argv
    assert "--min-rate=500" in argv
    assert "--max-rate=5000" in argv


def test_non_discovery_phases_skip_ping_with_pn(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="nmap"), ap,
    )
    assert "-Pn" in argv


def test_progress_flags_included(unprivileged):
    phase = _phase("port_scan")
    ap = command_paths(2, "port_scan", "nmap")
    argv = command_builder.build_argv(
        phase, _cfg(), _targets("10.0.0.1"), _ports(tcp=(22,)),
        EngineRef(name="nmap"), ap,
    )
    assert "-vv" in argv
    assert "--stats-every" in argv
