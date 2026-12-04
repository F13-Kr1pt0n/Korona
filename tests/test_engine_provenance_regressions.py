from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from collections.abc import Generator
from pathlib import Path
from typing import Literal

import pytest

from korona.core.execution import events as events_module
from korona.core.execution.orchestrator import execute_plan, resume_plan
from korona.core.execution.paths import run_outdir
from korona.core.execution.state_manager import RunState
from korona.core.models.engine import EngineConfig
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan


@pytest.fixture(autouse=True)
def _reset_event_sink() -> Generator[None, None, None]:
    yield
    events_module.reset_sink()


def _make_executable(path: Path, content: str = "#!/bin/sh\nexit 0\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _config(*, nmap_path: Path | None = None, masscan_path: Path | None = None, engine: Literal["nmap", "masscan", "auto", "hybrid"] = "nmap") -> ScanConfig:
    return ScanConfig(
        targets=TargetSpec(targets=["127.0.0.1"]),
        ports=PortsSpec(ports="22"),
        engine=EngineConfig(
            engine=engine,
            nmap_path=nmap_path,
            masscan_path=masscan_path,
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        ),
    )


def _read_events(path: str | Path) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        return []
    return [json.loads(line) for line in text.splitlines()]


def _state_for(plan) -> RunState:
    return RunState(
        scan_id="scan_20260601_000000_0001",
        run_id="run_20260601_000000_0001",
        plan_id=plan.plan_id,
        completed_phase_ids=(),
        started_utc="2026-06-01T00:00:00.000Z",
        updated_utc="2026-06-01T00:00:00.000Z",
    )


def _env_with_src(path: str) -> dict[str, str]:
    repo_root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "src")
    env["PATH"] = path
    return env


def test_path_shadow_does_not_replace_preflighted_planned_binary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    planned_dir = tmp_path / "planned"
    shadow_dir = tmp_path / "shadow"
    planned_nmap = _make_executable(planned_dir / "nmap")
    shadow_nmap = _make_executable(shadow_dir / "nmap", "#!/bin/sh\necho shadow >&2\nexit 99\n")
    assert shadow_nmap.exists()

    monkeypatch.setenv("PATH", f"{planned_dir}{os.pathsep}{shadow_dir}")
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path / "scan"))
    assert plan.engine_provenance["nmap"].path == str(planned_nmap.resolve())

    monkeypatch.setenv("PATH", str(shadow_dir))
    launched: list[list[str]] = []

    def fake_run_command(command):
        launched.append(list(command.argv))
        from korona.core.execution.subprocess_runner import CommandResult

        return CommandResult(
            exit_code=0,
            started_utc="2026-06-01T00:00:00.000Z",
            ended_utc="2026-06-01T00:00:00.000Z",
            duration_ms=0,
            stdout_path=command.stdout_path,
            stderr_path=command.stderr_path,
            timed_out=False,
            env_sanitized=[],
        )

    monkeypatch.setattr("korona.core.execution.orchestrator.run_command", fake_run_command)
    report = execute_plan(plan, cfg, outdir=tmp_path / "scan", write_db=False)

    assert report.succeeded is True
    assert launched
    assert all(argv[0] == str(planned_nmap.resolve()) for argv in launched)
    assert all(argv[0] != str(shadow_nmap.resolve()) for argv in launched)


def test_execution_time_deleted_planned_binary_fails_closed_before_subprocess(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    binary = _make_executable(tmp_path / "bin" / "nmap")
    cfg = _config(nmap_path=binary)
    plan = build_plan(cfg, outdir=str(tmp_path / "scan"))
    binary.unlink()

    launched = False

    def fail_if_launched(command):  # pragma: no cover - assertion path
        nonlocal launched
        launched = True
        raise AssertionError(f"subprocess should not launch: {command.argv}")

    monkeypatch.setattr("korona.core.execution.orchestrator.run_command", fail_if_launched)
    report = execute_plan(plan, cfg, outdir=tmp_path / "scan", write_db=False)

    assert report.succeeded is False
    assert launched is False
    assert report.preflight is not None
    assert report.preflight.ok is False
    assert report.preflight.engine_mismatches["nmap"] == "not_found"
    assert any("planned binary not found" in error for error in report.preflight.errors)
    assert not report.phase_results


def test_planning_time_resolution_failure_is_structured_and_writes_no_plan(tmp_path: Path) -> None:
    empty_path = tmp_path / "empty-path"
    empty_path.mkdir()
    outdir = tmp_path / "out"

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "korona",
            "plan",
            "--engine",
            "nmap",
            "--targets",
            "127.0.0.1",
            "--ports",
            "22",
            "--safe-root",
            str(tmp_path),
            "--outdir",
            str(outdir),
        ],
        capture_output=True,
        text=True,
        env=_env_with_src(str(empty_path)),
    )

    assert result.returncode != 0
    assert not (outdir / "plan.json").exists()
    assert "engine_resolution_failed" in result.stderr
    assert "engine=nmap" in result.stderr
    assert "source=PATH" in result.stderr
    assert "reason=not_found" in result.stderr


def test_audit_command_events_record_resolved_absolute_binary_path(tmp_path: Path) -> None:
    binary = _make_executable(tmp_path / "tools" / "nmap")
    cfg = _config(nmap_path=binary)
    plan = build_plan(cfg, outdir=str(tmp_path / "scan"))

    report = execute_plan(plan, cfg, outdir=tmp_path / "scan", dry_run=True, write_db=False)

    command_events = [event for event in _read_events(report.events_path) if event["event_type"] == "COMMAND_RUN"]
    assert command_events
    for event in command_events:
        argv0 = event["payload"]["argv"][0]
        assert argv0 == str(binary.resolve())
        assert Path(argv0).is_absolute()
        assert argv0 != "nmap"


def test_execution_provenance_including_host_recorded_at_scan_time(tmp_path: Path) -> None:
    """F (identity/provenance split): execution provenance — resolved binary
    path, inode, mtime, and host — is captured at scan time. The audit event
    stream records the resolved absolute path (argv[0]); the per-engine
    validation snapshot records inode/mtime/host.
    """
    import socket

    binary = _make_executable(tmp_path / "tools" / "nmap")
    cfg = _config(nmap_path=binary)
    plan = build_plan(cfg, outdir=str(tmp_path / "scan"))

    report = execute_plan(plan, cfg, outdir=tmp_path / "scan", dry_run=True, write_db=False)

    assert report.preflight is not None
    validation = report.preflight.engine_validations["nmap"]
    assert validation.path == str(binary.resolve())
    assert validation.inode is not None
    assert validation.mtime_ns is not None
    assert validation.host == socket.gethostname()
    assert validation.host  # non-empty

    # The audit event stream carries the resolved absolute binary path.
    command_events = [
        e for e in _read_events(report.events_path) if e["event_type"] == "COMMAND_RUN"
    ]
    assert command_events
    assert command_events[0]["payload"]["argv"][0] == str(binary.resolve())


def test_happy_path_dry_run_scan_preserves_full_engine_provenance_contract(tmp_path: Path) -> None:
    binary = _make_executable(tmp_path / "tools" / "nmap")
    cfg = _config(nmap_path=binary)
    plan = build_plan(cfg, outdir=str(tmp_path / "scan"))

    report = execute_plan(plan, cfg, outdir=tmp_path / "scan", dry_run=True, write_db=False)

    assert report.succeeded is True
    assert report.preflight is not None
    validation = report.preflight.engine_validations["nmap"]
    assert validation.path == str(binary.resolve())
    assert validation.executable is True
    assert validation.matched_planned_identity is True
    assert validation.mismatch is False
    assert plan.engine_provenance["nmap"].path == str(binary.resolve())
    assert all(result.succeeded for result in report.phase_results)
    assert any(event["event_type"] == "SCAN_DONE" and event["tags"]["succeeded"] == "true" for event in _read_events(report.events_path))


def test_resume_fails_closed_if_planned_binary_identity_changes(tmp_path: Path) -> None:
    binary = _make_executable(tmp_path / "tools" / "nmap", "#!/bin/sh\nexit 0\n")
    cfg = _config(nmap_path=binary)
    plan = build_plan(cfg, outdir=str(tmp_path / "scan"))
    state = _state_for(plan)
    run_outdir(tmp_path / "scan", state.run_id).mkdir(parents=True)

    binary.write_text("#!/bin/sh\necho replaced\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)

    report = resume_plan(plan, cfg, outdir=tmp_path / "scan", state=state, dry_run=True, write_db=False)

    assert report.succeeded is False
    assert report.preflight is not None
    assert report.preflight.ok is False
    assert "nmap" in report.preflight.engine_mismatches
    assert "provenance mismatch" in "; ".join(report.preflight.errors)
    events = _read_events(report.events_path)
    assert "PHASE_START" not in [event["event_type"] for event in events]
    assert not report.phase_results
