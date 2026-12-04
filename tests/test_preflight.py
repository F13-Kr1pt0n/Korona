"""Tests for core.execution.preflight (P3-T05)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest
from pydantic import ValidationError

from korona.core.execution.preflight import (
    CheckResult,
    PreflightReport,
    run_preflight,
)
from korona.core.models.engine import CommandSpec, EngineConfig, EngineProvenance, EngineRef
from korona.core.models.scan import Phase, PortsSpec, ScanConfig, ScanPlan
from korona.core.models.target import TargetSpec


def _plan_with_engines(
    *engines: str,
    outdir: str = "./scans",
    engine_paths: dict[str, Path] | None = None,
) -> ScanPlan:
    phases = []
    provenance: dict[str, EngineProvenance] = {}
    for i, name in enumerate(engines, start=1):
        planned_path = None
        if engine_paths is not None and name in engine_paths:
            planned = engine_paths[name]
            planned_path = str(planned)
            if planned.exists():
                stat_result = planned.stat()
                provenance[name] = EngineProvenance(
                    name=name,
                    path=str(planned.resolve()),
                    source="override",
                    size=stat_result.st_size,
                    mtime_ns=stat_result.st_mtime_ns,
                    device=getattr(stat_result, "st_dev", None),
                    inode=getattr(stat_result, "st_ino", None),
                )
            else:
                provenance[name] = EngineProvenance(
                    name=name,
                    path=str(planned),
                    source="override",
                    size=0,
                    mtime_ns=0,
                    device=None,
                    inode=None,
                )
        phases.append(
            Phase(
                id=f"p{i:02d}-port_scan",
                kind="port_scan",
                name="Port scan",
                commands=[
                    CommandSpec(
                        id=f"cmd-{name}",
                        engine=EngineRef(name=name, path=planned_path),  # type: ignore[arg-type]
                    )
                ],
            )
        )
    return ScanPlan(
        plan_id="plan-test",
        created_utc="deterministic",
        outdir=outdir,
        phases=phases,
        engine_provenance=provenance,
    )


def _config(*, nmap_path: Path | None = None, masscan_path: Path | None = None) -> ScanConfig:
    return ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"]),
        ports=PortsSpec(ports="80"),
        engine=EngineConfig(nmap_path=nmap_path, masscan_path=masscan_path),
    )


@pytest.fixture
def fake_binary(tmp_path: Path) -> Path:
    """Create a fake executable binary."""
    binary = tmp_path / "fake-engine"
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(binary.stat().st_mode | stat.S_IEXEC | stat.S_IXUSR)
    return binary


@pytest.fixture
def unprivileged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "korona.core.execution.preflight.has_raw_socket", lambda: False
    )


@pytest.fixture
def privileged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "korona.core.execution.preflight.has_raw_socket", lambda: True
    )


def test_all_checks_pass_when_binary_present_and_writable(
    tmp_path: Path, fake_binary: Path, privileged
):
    plan = _plan_with_engines("nmap", outdir=str(tmp_path / "scans"))
    cfg = _config(nmap_path=fake_binary)
    report = run_preflight(plan, cfg)
    assert isinstance(report, PreflightReport)
    assert report.ok is True
    assert report.errors == []
    assert report.runtime_capabilities["raw_socket"] is True


def test_missing_binary_fails(tmp_path: Path, unprivileged):
    plan = _plan_with_engines("nmap", outdir=str(tmp_path / "scans"))
    cfg = _config(nmap_path=tmp_path / "does-not-exist")
    report = run_preflight(plan, cfg)
    assert report.ok is False
    assert any("nmap" in e for e in report.errors)
    binary_check = next(c for c in report.checks if c.name == "nmap_binary")
    assert binary_check.passed is False


def test_non_executable_binary_fails(tmp_path: Path, unprivileged):
    binary = tmp_path / "not-exec"
    binary.write_text("nope")  # Not chmod +x
    # Strip execute bit explicitly to handle umasks that may grant it.
    binary.chmod(binary.stat().st_mode & ~stat.S_IXUSR & ~stat.S_IXGRP & ~stat.S_IXOTH)

    plan = _plan_with_engines("nmap", outdir=str(tmp_path / "scans"))
    cfg = _config(nmap_path=binary)
    report = run_preflight(plan, cfg)
    assert report.ok is False
    assert any("not executable" in e for e in report.errors)


def test_non_root_warns_but_passes_by_default(tmp_path: Path, fake_binary: Path, unprivileged):
    plan = _plan_with_engines("nmap", outdir=str(tmp_path / "scans"))
    cfg = _config(nmap_path=fake_binary)
    report = run_preflight(plan, cfg)
    assert report.ok is True
    assert any("raw sockets unavailable" in w for w in report.warnings)
    assert report.runtime_capabilities["raw_socket"] is False


def test_non_root_with_require_root_fails(tmp_path: Path, fake_binary: Path, unprivileged):
    plan = _plan_with_engines("nmap", outdir=str(tmp_path / "scans"))
    cfg = _config(nmap_path=fake_binary)
    report = run_preflight(plan, cfg, require_root=True)
    assert report.ok is False
    assert any("raw sockets" in e for e in report.errors)


def test_root_with_require_root_passes(tmp_path: Path, fake_binary: Path, privileged):
    plan = _plan_with_engines("nmap", outdir=str(tmp_path / "scans"))
    cfg = _config(nmap_path=fake_binary)
    report = run_preflight(plan, cfg, require_root=True)
    assert report.ok is True


def test_readonly_outdir_fails(tmp_path: Path, fake_binary: Path, unprivileged):
    readonly = tmp_path / "ro"
    readonly.mkdir()
    readonly.chmod(0o500)  # r-x only
    try:
        plan = _plan_with_engines("nmap", outdir=str(readonly))
        cfg = _config(nmap_path=fake_binary)
        report = run_preflight(plan, cfg)
        # Root may bypass permission bits; check non-root.
        if os.geteuid() != 0:
            assert report.ok is False
            assert any("writable" in e or "writable" in str(e) for e in report.errors)
    finally:
        readonly.chmod(0o700)


def test_outdir_override_used(tmp_path: Path, fake_binary: Path, unprivileged):
    override = tmp_path / "override"
    plan = _plan_with_engines("nmap", outdir="./should-not-be-used")
    cfg = _config(nmap_path=fake_binary)
    report = run_preflight(plan, cfg, outdir=override)
    check = next(c for c in report.checks if c.name == "outdir_writable")
    assert str(override) in check.detail
    assert override.exists()


def test_engines_in_plan_deduplicated(tmp_path: Path, fake_binary: Path, privileged):
    # Two phases, same engine — should only check the binary once.
    plan = _plan_with_engines(
        "nmap",
        "nmap",
        outdir=str(tmp_path / "scans"),
        engine_paths={"nmap": fake_binary},
    )
    cfg = _config(nmap_path=fake_binary)
    report = run_preflight(plan, cfg)
    binary_checks = [c for c in report.checks if c.name == "nmap_binary"]
    assert len(binary_checks) == 1


def test_preflight_fails_on_planned_binary_provenance_mismatch(
    tmp_path: Path,
    fake_binary: Path,
    privileged,
):
    plan = _plan_with_engines(
        "nmap",
        outdir=str(tmp_path / "scans"),
        engine_paths={"nmap": fake_binary},
    )
    fake_binary.write_text("#!/bin/sh\necho changed\n")
    fake_binary.chmod(fake_binary.stat().st_mode | stat.S_IEXEC | stat.S_IXUSR)

    report = run_preflight(plan, _config(nmap_path=fake_binary))

    assert report.ok is False
    assert any("provenance mismatch" in e for e in report.errors)


def test_both_engines_checked_when_present(tmp_path: Path, fake_binary: Path, privileged):
    plan = _plan_with_engines(
        "nmap",
        "masscan",
        outdir=str(tmp_path / "scans"),
        engine_paths={"nmap": fake_binary, "masscan": fake_binary},
    )
    cfg = _config(nmap_path=fake_binary, masscan_path=fake_binary)
    report = run_preflight(plan, cfg)
    names = {c.name for c in report.checks}
    assert "nmap_binary" in names
    assert "masscan_binary" in names


def test_nmap_service_phase_requires_nse_runtime_data(
    tmp_path: Path,
    fake_binary: Path,
    monkeypatch: pytest.MonkeyPatch,
    privileged,
):
    # Simulate a host without nmap NSE data so the check is deterministic
    # regardless of whether the test machine has the data package installed.
    monkeypatch.setattr(
        "korona.core.execution.preflight._find_nmap_datadir", lambda: None
    )
    plan = _plan_with_engines(
        "nmap",
        outdir=str(tmp_path / "scans"),
        engine_paths={"nmap": fake_binary},
    )
    service_phase = plan.phases[0].model_copy(update={"kind": "service_enum"})
    plan = plan.model_copy(update={"phases": (service_phase,)})

    report = run_preflight(plan, _config(nmap_path=fake_binary))

    assert report.ok is False
    assert any("NSE runtime data" in error for error in report.errors)
    assert any("nse_main.lua" in error for error in report.errors)
    assert any("NMAPDIR" in error for error in report.errors)
    check = next(c for c in report.checks if c.name == "nmap_nse_data")
    assert check.passed is False


def test_nmap_port_scan_does_not_require_nse_runtime_data(
    tmp_path: Path,
    fake_binary: Path,
    privileged,
):
    plan = _plan_with_engines(
        "nmap",
        outdir=str(tmp_path / "scans"),
        engine_paths={"nmap": fake_binary},
    )

    report = run_preflight(plan, _config(nmap_path=fake_binary))

    assert report.ok is True
    assert "nmap_nse_data" not in {c.name for c in report.checks}


def test_nmap_service_phase_skips_nse_check_for_dry_run(
    tmp_path: Path,
    fake_binary: Path,
    monkeypatch: pytest.MonkeyPatch,
    privileged,
):
    # Even with NSE data missing, dry-run paths must not require it because
    # they never invoke an nmap subprocess.
    monkeypatch.setattr(
        "korona.core.execution.preflight._find_nmap_datadir", lambda: None
    )
    plan = _plan_with_engines(
        "nmap",
        outdir=str(tmp_path / "scans"),
        engine_paths={"nmap": fake_binary},
    )
    service_phase = plan.phases[0].model_copy(update={"kind": "service_enum"})
    plan = plan.model_copy(update={"phases": (service_phase,)})

    report = run_preflight(plan, _config(nmap_path=fake_binary), require_nse_data=False)

    assert report.ok is True
    assert "nmap_nse_data" not in {c.name for c in report.checks}


def test_dns_failure_warns_only(tmp_path: Path, fake_binary: Path, monkeypatch, privileged):
    plan = _plan_with_engines("nmap", outdir=str(tmp_path / "scans"))
    cfg = _config(nmap_path=fake_binary)

    def boom(host):
        raise OSError("simulated dns failure")

    monkeypatch.setattr(
        "korona.core.execution.preflight.socket.gethostbyname", boom
    )
    report = run_preflight(plan, cfg)
    # DNS is a warning, not an error — preflight still ok.
    assert report.ok is True
    assert any("DNS" in w for w in report.warnings)


def test_runtime_capabilities_exposed(tmp_path: Path, fake_binary: Path, unprivileged):
    plan = _plan_with_engines("nmap", outdir=str(tmp_path / "scans"))
    cfg = _config(nmap_path=fake_binary)
    report = run_preflight(plan, cfg)
    assert "raw_socket" in report.runtime_capabilities
    assert report.runtime_capabilities["raw_socket"] is False


def test_check_result_is_frozen():
    cr = CheckResult(name="x", passed=True, detail="ok")
    with pytest.raises(ValidationError):
        cr.passed = False  # type: ignore[misc]
