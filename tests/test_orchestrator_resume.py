"""Tests for resume_plan in core.execution.orchestrator (P5-T02)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from korona.core.execution import events as events_module
from korona.core.execution.orchestrator import RunReport, resume_plan
from korona.core.execution.paths import db_path, events_path, run_outdir
from korona.core.execution.state_manager import RunState
from korona.core.models.engine import EngineConfig
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan
from korona.exceptions import KoronaError
from korona.storage.sqlite import connect, tx

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _config(*, target: str = "10.0.0.1", nmap_path: Path | None = None) -> ScanConfig:
    return ScanConfig(
        targets=TargetSpec(targets=[target]),
        ports=PortsSpec(ports="22,80"),
        engine=EngineConfig(
            nmap_path=nmap_path,
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        ),
    )


def _iso_now() -> str:
    text = datetime.now(UTC).isoformat(timespec="milliseconds")
    if text.endswith("+00:00"):
        text = text.replace("+00:00", "Z")
    return text


def _make_state(plan, *, completed_phase_ids=()) -> RunState:
    now = _iso_now()
    return RunState(
        scan_id="scan_20260524_000000_0001",
        run_id="run_20260524_000000_0001",
        plan_id=plan.plan_id,
        completed_phase_ids=tuple(completed_phase_ids),
        started_utc=now,
        updated_utc=now,
    )


def _read_events(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    return [json.loads(line) for line in text.split("\n") if line]


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_sink_after_each():
    yield
    events_module.reset_sink()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_resume_plan_skips_completed_phases_emits_phase_skip(tmp_path: Path):
    """Completed phases produce PHASE_SKIP events; PHASE_START is NOT emitted for them."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    state = _make_state(plan, completed_phase_ids=[plan.phases[0].id])

    # Ensure rdir exists
    rdir = run_outdir(tmp_path, state.run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    report = resume_plan(
        plan, cfg, outdir=tmp_path, state=state,
        dry_run=True, write_db=False,
    )
    assert isinstance(report, RunReport)

    evts = _read_events(Path(report.events_path))
    event_types = [e["event_type"] for e in evts]

    # At least one PHASE_SKIP for phases[0]
    skip_events = [e for e in evts if e["event_type"] == "PHASE_SKIP"]
    assert any(e["payload"]["phase_id"] == plan.phases[0].id for e in skip_events), \
        f"Expected PHASE_SKIP for {plan.phases[0].id}, got {event_types}"

    # No PHASE_START for phases[0]
    start_phase_ids = [
        e["payload"]["phase_id"] for e in evts
        if e["event_type"] == "PHASE_START"
    ]
    assert plan.phases[0].id not in start_phase_ids, \
        f"PHASE_START should not have been emitted for completed phase {plan.phases[0].id}"


def test_resume_plan_runs_remaining_phases(tmp_path: Path):
    """Phases not in completed_phase_ids get PHASE_START events."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))

    # Need at least 2 phases; mark only the first as completed
    if len(plan.phases) < 2:
        pytest.skip("plan has fewer than 2 phases — test not applicable")

    state = _make_state(plan, completed_phase_ids=[plan.phases[0].id])

    rdir = run_outdir(tmp_path, state.run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    report = resume_plan(
        plan, cfg, outdir=tmp_path, state=state,
        dry_run=True, write_db=False,
    )

    evts = _read_events(Path(report.events_path))
    started_phase_ids = {
        e["payload"]["phase_id"] for e in evts if e["event_type"] == "PHASE_START"
    }
    # phases[1] and beyond should have PHASE_START (exclude enrichment with empty argv)
    for phase in plan.phases[1:]:
        if phase.commands and any(cmd.argv for cmd in phase.commands):
            assert phase.id in started_phase_ids, \
                f"Expected PHASE_START for {phase.id}, got {started_phase_ids}"


def test_resume_plan_all_done_only_emits_scan_done(tmp_path: Path):
    """When all phases are completed, only PHASE_SKIP × N then SCAN_DONE (no PHASE_START)."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    all_ids = [p.id for p in plan.phases]
    state = _make_state(plan, completed_phase_ids=all_ids)

    rdir = run_outdir(tmp_path, state.run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    report = resume_plan(
        plan, cfg, outdir=tmp_path, state=state,
        dry_run=True, write_db=False,
    )

    evts = _read_events(Path(report.events_path))
    event_types = [e["event_type"] for e in evts]
    assert "PHASE_START" not in event_types, \
        f"PHASE_START should not appear when all phases are done; got {event_types}"
    assert event_types.count("PHASE_SKIP") == len(plan.phases)
    assert event_types[-1] == "SCAN_DONE"


def test_resume_plan_appends_to_existing_events_jsonl(tmp_path: Path):
    """events.jsonl is opened in append mode; prior content is preserved."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    state = _make_state(plan)

    rdir = run_outdir(tmp_path, state.run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    # Pre-write a sentinel line to events.jsonl
    jsonl_path = events_path(tmp_path, state.run_id)
    sentinel = '{"event_type":"SENTINEL","prior":true}'
    jsonl_path.write_text(sentinel + "\n", encoding="utf-8")

    resume_plan(
        plan, cfg, outdir=tmp_path, state=state,
        dry_run=True, write_db=False,
    )

    lines = [line for line in jsonl_path.read_text(encoding="utf-8").strip().split("\n") if line]
    assert len(lines) > 1, "events.jsonl should have more lines than the sentinel alone"
    assert json.loads(lines[0]) == json.loads(sentinel), \
        "First line must still be the original sentinel"


def test_resume_plan_raises_on_missing_rdir(tmp_path: Path):
    """If the run outdir does not exist, resume_plan raises KoronaError."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    state = _make_state(plan)

    # Deliberately do NOT create rdir
    with pytest.raises(KoronaError, match="does not exist"):
        resume_plan(
            plan, cfg, outdir=tmp_path, state=state,
            dry_run=True, write_db=False,
        )


def test_resume_plan_no_db_write_db_false(tmp_path: Path):
    """write_db=False: no korona.db is created; events.jsonl still gets lines."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    state = _make_state(plan)

    rdir = run_outdir(tmp_path, state.run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    resume_plan(
        plan, cfg, outdir=tmp_path, state=state,
        dry_run=True, write_db=False,
    )

    db = db_path(tmp_path)
    assert not db.exists(), f"korona.db should not exist when write_db=False, but found {db}"

    jsonl_path = events_path(tmp_path, state.run_id)
    assert jsonl_path.exists()
    lines = [line for line in jsonl_path.read_text(encoding="utf-8").strip().split("\n") if line]
    assert len(lines) >= 1


def test_resume_plan_marks_run_done_in_db(tmp_path: Path):
    """write_db=True: after resume, runs.ended_utc IS NOT NULL for the run_id."""
    from korona.storage.repositories import run_state_repo, scan_repo

    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    state = _make_state(plan)

    rdir = run_outdir(tmp_path, state.run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    now_iso = _iso_now()
    db = db_path(tmp_path)

    # Insert prerequisite DB rows
    with connect(db) as conn, tx(conn):
        scan_repo.insert_scan(
            conn,
            scan_id=state.scan_id,
            plan_id=plan.plan_id,
            created_utc=now_iso,
        )
        scan_repo.insert_plan(
            conn,
            plan,
            target_count=1,
            tcp_port_count=2,
            udp_port_count=0,
            created_utc=now_iso,
        )
        scan_repo.insert_phases(conn, plan)
        scan_repo.insert_run(
            conn,
            run_id=state.run_id,
            scan_id=state.scan_id,
            outdir=str(rdir),
            started_utc=now_iso,
        )
        run_state_repo.upsert_state(conn, state)

    resume_plan(
        plan, cfg, outdir=tmp_path, state=state,
        dry_run=True, write_db=True,
    )

    with connect(db) as conn:
        row = conn.execute(
            "SELECT ended_utc FROM runs WHERE run_id = ?",
            (state.run_id,),
        ).fetchone()
    assert row is not None, "runs row should exist"
    assert row["ended_utc"] is not None, "ended_utc should be set after resume_plan"


def test_resume_plan_returns_run_report_with_correct_ids(tmp_path: Path):
    """RunReport carries the correct scan_id, run_id, and plan_id from state/plan."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    state = _make_state(plan)

    rdir = run_outdir(tmp_path, state.run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    report = resume_plan(
        plan, cfg, outdir=tmp_path, state=state,
        dry_run=True, write_db=False,
    )

    assert report.scan_id == state.scan_id
    assert report.run_id == state.run_id
    assert report.plan_id == plan.plan_id


def test_resume_plan_fails_closed_on_planned_binary_provenance_mismatch(tmp_path: Path):
    binary = tmp_path / "fake-nmap"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    binary.chmod(0o755)

    cfg = _config(nmap_path=binary)
    plan = build_plan(cfg, outdir=str(tmp_path))
    state = _make_state(plan)

    rdir = run_outdir(tmp_path, state.run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    binary.write_text("#!/bin/sh\necho changed\n", encoding="utf-8")
    binary.chmod(0o755)

    report = resume_plan(
        plan, cfg, outdir=tmp_path, state=state,
        dry_run=True, write_db=False,
    )

    assert report.succeeded is False
    evts = _read_events(Path(report.events_path))
    assert "PHASE_START" not in [e["event_type"] for e in evts]
    assert any(e["event_type"] == "ERROR" for e in evts)
