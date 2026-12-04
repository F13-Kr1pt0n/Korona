"""Tests for korona.core.planning.planner.build_plan.

Determinism and hash-sensitivity are the core invariants here. DNS is
mocked at the socket layer so no live resolution happens.
"""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from korona.core.models.scan import (
    PerformanceConfig,
    PortsSpec,
    ScanConfig,
)
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan
from korona.core.policy.gates import PolicyGateError


@pytest.fixture(autouse=True)
def _no_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block any accidental DNS resolution during planner tests."""

    def _fake_gethostbyname_ex(host: str):
        # Return a deterministic synthetic answer keyed on the hostname.
        # Tests that need IPs should pass them as literals; this exists
        # purely to prevent socket calls from hitting the network.
        return (host, [], ["192.0.2.1"])

    monkeypatch.setattr(
        "korona.core.planning.target_resolver.socket.gethostbyname_ex",
        _fake_gethostbyname_ex,
    )


@pytest.fixture(autouse=True)
def _fake_engine_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    nmap = tmp_path / "nmap"
    nmap.write_text("#!/bin/sh\nexit 0\n")
    nmap.chmod(nmap.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    masscan = tmp_path / "masscan"
    masscan.write_text("#!/bin/sh\nexit 0\n")
    masscan.chmod(masscan.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def _fake_which(name: str) -> str | None:
        if name == "nmap":
            return str(nmap)
        if name == "masscan":
            return str(masscan)
        return None

    monkeypatch.setattr(
        "korona.core.planning.engine_provenance.shutil.which",
        _fake_which,
    )


def _minimal_config(
    *,
    target: str = "10.0.0.1",
    ports: str = "80",
    max_rate: int | None = None,
) -> ScanConfig:
    return ScanConfig(
        targets=TargetSpec(targets=[target]),
        ports=PortsSpec(ports=ports),
        performance=PerformanceConfig(max_rate=max_rate),
    )


def test_build_plan_minimal_succeeds() -> None:
    plan = build_plan(_minimal_config())
    assert plan.plan_id.startswith("plan-")
    assert len(plan.plan_id) == len("plan-") + 12
    assert plan.summary["target_count"] == 1
    assert plan.summary["port_count"] == 1


def test_build_plan_is_deterministic_across_runs() -> None:
    config = _minimal_config()
    ids = {build_plan(config).plan_id for _ in range(10)}
    assert len(ids) == 1


def test_changing_max_rate_changes_hash() -> None:
    plan_a = build_plan(_minimal_config(max_rate=100))
    plan_b = build_plan(_minimal_config(max_rate=800))
    assert plan_a.plan_id != plan_b.plan_id


def test_changing_targets_changes_hash() -> None:
    plan_a = build_plan(_minimal_config(target="10.0.0.1"))
    plan_b = build_plan(_minimal_config(target="10.0.0.2"))
    assert plan_a.plan_id != plan_b.plan_id


def test_changing_ports_changes_hash() -> None:
    plan_a = build_plan(_minimal_config(ports="80"))
    plan_b = build_plan(_minimal_config(ports="443"))
    assert plan_a.plan_id != plan_b.plan_id


def test_plan_id_is_invariant_under_engine_binary_change(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """plan_id is identity, not execution context: identical scope+config yields
    the same plan_id even when the resolved engine binary differs in
    path/inode/mtime (cross-host, reinstall, ``touch``). The stored plan still
    pins the actually-resolved absolute path (anti-PATH-shadowing preserved).
    """

    def _make(dirname: str) -> dict[str, str]:
        d = tmp_path / dirname
        d.mkdir()
        out: dict[str, str] = {}
        for name in ("nmap", "masscan"):
            p = d / name
            p.write_text("#!/bin/sh\nexit 0\n")
            p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            out[name] = str(p.resolve())
        return out

    bins_a = _make("a")
    bins_b = _make("b")

    def _which_for(bins: dict[str, str]):
        return lambda name: bins.get(name)

    config = _minimal_config()

    monkeypatch.setattr(
        "korona.core.planning.engine_provenance.shutil.which", _which_for(bins_a)
    )
    plan_a = build_plan(config)
    monkeypatch.setattr(
        "korona.core.planning.engine_provenance.shutil.which", _which_for(bins_b)
    )
    plan_b = build_plan(config)

    # Identity is invariant across different resolved binaries.
    assert plan_a.plan_id == plan_b.plan_id
    # But the stored plan still pins the actually-resolved binary for execution.
    assert plan_a.engine_provenance["nmap"].path == bins_a["nmap"]
    assert plan_b.engine_provenance["nmap"].path == bins_b["nmap"]
    assert plan_a.engine_provenance["nmap"].path != plan_b.engine_provenance["nmap"].path
    assert plan_a.phases[0].commands[0].argv[0] == bins_a["nmap"]
    assert plan_b.phases[0].commands[0].argv[0] == bins_b["nmap"]


def test_plan_id_ignores_declared_engine_override_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A declared --nmap-path override is execution context, not identity: two
    configs differing only by the engine binary location share a plan_id."""
    out: dict[str, str] = {}
    for name in ("nmap", "masscan"):
        for sub in ("x", "y"):
            d = tmp_path / sub
            d.mkdir(exist_ok=True)
            p = d / name
            p.write_text("#!/bin/sh\nexit 0\n")
            p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            out[f"{name}-{sub}"] = str(p.resolve())

    cfg_x = _minimal_config()
    cfg_x = cfg_x.model_copy(
        update={"engine": cfg_x.engine.model_copy(update={"nmap_path": Path(out["nmap-x"])})}
    )
    cfg_y = _minimal_config()
    cfg_y = cfg_y.model_copy(
        update={"engine": cfg_y.engine.model_copy(update={"nmap_path": Path(out["nmap-y"])})}
    )

    plan_x = build_plan(cfg_x)
    plan_y = build_plan(cfg_y)
    assert plan_x.plan_id == plan_y.plan_id


def test_outdir_is_not_part_of_hash() -> None:
    config = _minimal_config()
    plan_a = build_plan(config, outdir="./scans-a")
    plan_b = build_plan(config, outdir="/tmp/scans-b")
    assert plan_a.plan_id == plan_b.plan_id
    assert plan_a.outdir == "./scans-a"
    assert plan_b.outdir == "/tmp/scans-b"


def test_summary_field_types() -> None:
    plan = build_plan(_minimal_config())
    s = plan.summary
    assert isinstance(s["target_count"], int)
    assert isinstance(s["port_count"], int)
    assert isinstance(s["engine"], str)
    assert isinstance(s["hybrid"], bool)
    assert isinstance(s["phase_count"], int)
    assert s["phase_count"] == len(plan.phases)


def test_created_utc_is_deterministic_sentinel() -> None:
    plan = build_plan(_minimal_config())
    assert plan.created_utc == "deterministic"


def test_phases_non_empty_includes_discovery_and_enrichment() -> None:
    plan = build_plan(_minimal_config())
    kinds = [p.kind for p in plan.phases]
    assert "discovery" in kinds
    assert "enrichment" in kinds
    assert len(plan.phases) >= 2


def test_explicit_ports_override_preset_port_count() -> None:
    """Explicit --ports must override profile ports_preset; port_count must be 3."""
    config = ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"]),
        ports=PortsSpec(ports="22,80,443", ports_preset="top1000"),
    )
    plan = build_plan(config)
    assert plan.summary["port_count"] == 3


def test_service_enum_no_explicit_ports_uses_top1000() -> None:
    """service-enum profile with no explicit ports must use top1000 (1000 ports)."""
    config = ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"]),
        ports=PortsSpec(ports_preset="top1000"),
    )
    plan = build_plan(config)
    assert plan.summary["port_count"] == 1000


def test_no_real_dns_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """If anything tried real DNS, this would blow up."""
    called = {"count": 0}

    def _boom(*_a, **_kw):
        called["count"] += 1
        raise AssertionError("DNS should not be called for IP-literal targets")

    monkeypatch.setattr(
        "korona.core.planning.target_resolver.socket.gethostbyname_ex",
        _boom,
    )
    plan = build_plan(_minimal_config(target="10.0.0.1"))
    assert plan.plan_id.startswith("plan-")
    assert called["count"] == 0


def test_build_plan_enforces_policy_gate_for_programmatic_callers() -> None:
    config = ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"]),
        ports=PortsSpec(ports="80"),
        performance=PerformanceConfig(max_rate=50000),
        ack_impact=False,
    )

    with pytest.raises(PolicyGateError, match="ack_impact"):
        build_plan(config)
