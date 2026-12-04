"""Tests for P5-T04: korona resume CLI command wiring."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from korona.cli.commands import resume
from korona.core.execution import events as events_module
from korona.core.execution.orchestrator import execute_plan
from korona.core.execution.paths import db_path, run_outdir
from korona.core.execution.state_manager import RunState
from korona.core.models.engine import EngineConfig
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan
from korona.exceptions import KoronaError
from korona.storage.repositories import run_state_repo, scan_repo
from korona.storage.sqlite import connect, tx

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _iso_now() -> str:
    text = datetime.now(UTC).isoformat(timespec="milliseconds")
    if text.endswith("+00:00"):
        text = text.replace("+00:00", "Z")
    return text


def _config() -> ScanConfig:
    return ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"]),
        ports=PortsSpec(ports="22,80"),
        engine=EngineConfig(
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        ),
    )


def _write_plan_files(outdir: Path, plan, cfg) -> None:
    """Mirror cli/commands/plan.py::_persist."""
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "plan.json").write_text(
        json.dumps(plan.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (outdir / "effective_config.json").write_text(
        json.dumps(cfg.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _make_args(outdir: Path, *, dry_run: bool = True, no_db: bool = False, run_id: str = "") -> argparse.Namespace:
    """Build a minimal argparse.Namespace accepted by build_effective_config."""
    return argparse.Namespace(
        outdir=str(outdir),
        safe_root=str(outdir),
        allow_unsafe_paths=False,
        dry_run=dry_run,
        no_db=no_db,
        run_id=run_id,
        # Required by build_effective_config / normalize_derived
        targets=[],
        profile="",
        load_profile="",
        config_file="",
        use_env=False,
    )


def _run_completed_scan(tmp_path: Path, cfg: ScanConfig, plan) -> None:
    """Execute a dry-run scan that creates korona.db with a completed run."""
    execute_plan(
        plan, cfg,
        outdir=tmp_path,
        dry_run=True,
        skip_preflight=True,
        write_db=True,
    )


def _insert_interrupted_run(
    db: Path,
    plan,
    cfg: ScanConfig,
    outdir: Path,
    *,
    completed_phase_ids: tuple[str, ...] = (),
) -> str:
    """Insert an interrupted (ended_utc IS NULL) run + run_state into the DB.

    Returns the run_id.
    """
    from korona.core.execution import events as ev

    run_id = ev.new_run_id()
    scan_id = ev.new_scan_id()
    now = _iso_now()

    rdir = run_outdir(outdir, run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    state = RunState(
        run_id=run_id,
        scan_id=scan_id,
        plan_id=plan.plan_id,
        completed_phase_ids=completed_phase_ids,
        started_utc=now,
        updated_utc=now,
    )

    with connect(db) as conn, tx(conn):
        scan_repo.insert_scan(
            conn,
            scan_id=scan_id,
            plan_id=plan.plan_id,
            created_utc=now,
        )
        scan_repo.insert_plan(
            conn,
            plan,
            target_count=1,
            tcp_port_count=2,
            udp_port_count=0,
            created_utc=now,
        )
        scan_repo.insert_phases(conn, plan)
        scan_repo.insert_run(
            conn,
            run_id=run_id,
            scan_id=scan_id,
            outdir=str(rdir),
            started_utc=now,
            # NOTE: ended_utc is NULL — not passed → defaults to NULL in schema
        )
        run_state_repo.upsert_state(conn, state)

    return run_id


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_sink():
    yield
    events_module.reset_sink()


# ---------------------------------------------------------------------------
# Test 1: raises when korona.db is absent
# ---------------------------------------------------------------------------


def test_resume_raises_when_no_db(tmp_path: Path):
    """KoronaError with 'not found' when korona.db is absent."""
    args = _make_args(tmp_path)
    with pytest.raises(KoronaError, match="not found"):
        resume.run(args)


# ---------------------------------------------------------------------------
# Test 2: raises when no interrupted runs exist
# ---------------------------------------------------------------------------


def test_resume_raises_when_no_interrupted_runs(tmp_path: Path):
    """KoronaError with 'no interrupted' when all runs have ended_utc set."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    _write_plan_files(tmp_path, plan, cfg)
    # execute_plan with write_db=True creates the DB and marks the run as done
    _run_completed_scan(tmp_path, cfg, plan)

    args = _make_args(tmp_path)
    with pytest.raises(KoronaError, match="no interrupted"):
        resume.run(args)


# ---------------------------------------------------------------------------
# Test 3: resumes and completes remaining phases (integration path)
# ---------------------------------------------------------------------------


def test_resume_completes_remaining_phases(tmp_path: Path):
    """resume.run with dry_run=True succeeds and emits PHASE_SKIP for completed phase."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    _write_plan_files(tmp_path, plan, cfg)
    # Build DB structure with at least one interrupted run
    db = db_path(tmp_path)
    # Mark phases[0] as completed — remaining phases should run
    run_id = _insert_interrupted_run(
        db, plan, cfg, tmp_path,
        completed_phase_ids=(plan.phases[0].id,),
    )

    args = _make_args(tmp_path, dry_run=True, run_id=run_id)
    report = resume.run(args)

    assert report.succeeded is True
    assert report.run_id == run_id

    # Verify PHASE_SKIP appears in events.jsonl
    evts_path = Path(report.events_path)
    lines = [json.loads(line) for line in evts_path.read_text(encoding="utf-8").strip().split("\n") if line]
    event_types = [e["event_type"] for e in lines]
    assert "PHASE_SKIP" in event_types


# ---------------------------------------------------------------------------
# Test 4: --run-id targets a specific run
# ---------------------------------------------------------------------------


def test_resume_with_explicit_run_id(tmp_path: Path):
    """--run-id selects the specific interrupted run."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    _write_plan_files(tmp_path, plan, cfg)
    db = db_path(tmp_path)

    # Insert two interrupted runs; request the second one explicitly
    _insert_interrupted_run(db, plan, cfg, tmp_path)
    run_id_b = _insert_interrupted_run(
        db, plan, cfg, tmp_path,
        completed_phase_ids=(plan.phases[0].id,),
    )

    args = _make_args(tmp_path, dry_run=True, run_id=run_id_b)
    report = resume.run(args)

    assert report.run_id == run_id_b
    assert report.succeeded is True


# ---------------------------------------------------------------------------
# Test 5: explicit --run-id pointing at a finished run raises
# ---------------------------------------------------------------------------


def test_resume_explicit_run_id_already_done_raises(tmp_path: Path):
    """KoronaError 'already complete' when explicit --run-id is a finished run."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    _write_plan_files(tmp_path, plan, cfg)
    # execute_plan creates a completed run
    report = execute_plan(
        plan, cfg,
        outdir=tmp_path,
        dry_run=True,
        skip_preflight=True,
        write_db=True,
    )

    args = _make_args(tmp_path, run_id=report.run_id)
    with pytest.raises(KoronaError, match="already complete"):
        resume.run(args)


# ---------------------------------------------------------------------------
# Test 6: --no-db skips mark_run_done → ended_utc stays NULL
# ---------------------------------------------------------------------------


def test_resume_no_db_flag_does_not_write_ended_utc(tmp_path: Path):
    """write_db=False: resume_plan skips mark_run_done; ended_utc remains NULL."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    _write_plan_files(tmp_path, plan, cfg)
    db = db_path(tmp_path)

    run_id = _insert_interrupted_run(
        db, plan, cfg, tmp_path,
        completed_phase_ids=(plan.phases[0].id,),
    )

    # Pass no_db=True; the DB already exists so discovery still works
    args = _make_args(tmp_path, dry_run=True, no_db=True, run_id=run_id)
    report = resume.run(args)

    assert report.succeeded is True

    # ended_utc must still be NULL because mark_run_done was skipped
    with connect(db) as conn:
        row = conn.execute(
            "SELECT ended_utc FROM runs WHERE run_id = ?", (run_id,)
        ).fetchone()
    assert row is not None
    assert row["ended_utc"] is None, (
        f"ended_utc should remain NULL when write_db=False, got {row['ended_utc']!r}"
    )


# ---------------------------------------------------------------------------
# Test 6b: --json --no-db emits valid JSON (F-006)
# ---------------------------------------------------------------------------


def test_resume_json_no_db_emits_valid_json(tmp_path: Path, capsys):
    """resume --json --no-db must emit valid JSON, not a repr() blob."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    _write_plan_files(tmp_path, plan, cfg)
    db = db_path(tmp_path)

    run_id = _insert_interrupted_run(
        db, plan, cfg, tmp_path,
        completed_phase_ids=(plan.phases[0].id,),
    )

    args = _make_args(tmp_path, dry_run=True, no_db=True, run_id=run_id)
    args.json = True  # request structured JSON output
    report = resume.run(args)

    out = capsys.readouterr().out
    parsed = json.loads(out)  # must not raise
    assert parsed["run_id"] == report.run_id
    assert "--no-db" in parsed["warning"]


# ---------------------------------------------------------------------------
# Test 7: events.jsonl contains PHASE_SKIP after resume
# ---------------------------------------------------------------------------


def test_resume_produces_phase_skip_in_ndjson(tmp_path: Path):
    """At least one PHASE_SKIP line appears in events.jsonl after resume."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    _write_plan_files(tmp_path, plan, cfg)
    db = db_path(tmp_path)

    # All phases completed → every phase gets PHASE_SKIP
    all_phase_ids = tuple(p.id for p in plan.phases)
    run_id = _insert_interrupted_run(
        db, plan, cfg, tmp_path,
        completed_phase_ids=all_phase_ids,
    )

    args = _make_args(tmp_path, dry_run=True, run_id=run_id)
    report = resume.run(args)

    evts_path = Path(report.events_path)
    assert evts_path.exists(), "events.jsonl must exist after resume"

    lines = evts_path.read_text(encoding="utf-8").strip().split("\n")
    event_types = [json.loads(line)["event_type"] for line in lines if line]
    assert "PHASE_SKIP" in event_types, (
        f"Expected PHASE_SKIP in events; got {event_types}"
    )
