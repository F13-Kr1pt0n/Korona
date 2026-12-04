"""Tests for engines.registry and Engine adapters."""

from __future__ import annotations

import pytest

from korona.engines.base import Engine
from korona.engines.registry import get_engine, list_engines
from korona.exceptions import KoronaError


def test_list_engines_returns_registered_names():
    names = list_engines()
    assert names == ["masscan", "nmap"]


def test_get_engine_returns_engine_protocol_instance():
    nmap = get_engine("nmap")
    assert isinstance(nmap, Engine)
    assert nmap.name == "nmap"

    masscan = get_engine("masscan")
    assert isinstance(masscan, Engine)
    assert masscan.name == "masscan"


def test_get_engine_unknown_raises_koronaerror_with_hint():
    with pytest.raises(KoronaError) as exc_info:
        get_engine("zmap")
    assert "zmap" in str(exc_info.value)
    assert "nmap" in str(exc_info.value)
    assert "masscan" in str(exc_info.value)


def test_engine_signatures_callable():
    # nmap returns real argv (T01 landed); masscan still a stub.
    nmap = get_engine("nmap")
    masscan = get_engine("masscan")
    from korona.core.execution.paths import command_paths
    from korona.core.models.engine import CommandSpec, EngineRef
    from korona.core.models.planning import ResolvedPorts, ResolvedTargets
    from korona.core.models.scan import Phase, PortsSpec, ScanConfig
    from korona.core.models.target import TargetSpec

    cfg = ScanConfig(targets=TargetSpec(targets=["10.0.0.1"]), ports=PortsSpec(ports="80"))
    targets = ResolvedTargets(ipv4=("10.0.0.1",))
    ports = ResolvedPorts(tcp=(80,))
    phase = Phase(
        id="p01-discovery",
        kind="discovery",
        name="Host discovery",
        commands=[CommandSpec(id="p01-discovery-cmd1", engine=EngineRef(name="nmap"))],
    )
    ap = command_paths(1, "discovery", "nmap")

    nmap_argv = nmap.build_argv(phase, cfg, targets, ports, EngineRef(name="nmap"), ap)
    assert nmap_argv[0] == "nmap"
    assert "-sn" in nmap_argv

    masscan_argv = masscan.build_argv(
        phase, cfg, targets, ports, EngineRef(name="masscan"), ap
    )
    assert masscan_argv[0] == "masscan"
    assert "--rate" in masscan_argv
