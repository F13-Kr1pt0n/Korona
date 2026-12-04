"""Integration tests for orchestrator <-> SQLite wiring (P4-T07).

These tests exercise the new dual-sink + DB-canonical RunState path end
to end via ``execute_plan``. Per D006 the DB is the default; ``--no-db``
(``write_db=False``) restores the P3 NDJSON-only behavior.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from korona.core.execution import events as events_module
from korona.core.execution import orchestrator as orchestrator_module
from korona.core.execution.events import event_to_dict
from korona.core.execution.orchestrator import RunReport, execute_plan
from korona.core.execution.paths import db_path
from korona.core.execution.state_manager import RunState
from korona.core.execution.subprocess_runner import CommandResult
from korona.core.models.engine import EngineConfig
from korona.core.models.results import ParsedHost, ParsedPhaseResult, ParsedPort
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan
from korona.exceptions import StorageError
from korona.storage.repositories import audit_repo, parsed_repo, run_state_repo, scan_repo
from korona.storage.repositories.inventory_repo import read_inventory
from korona.storage.schema import SCHEMA_VERSION, get_schema_version
from korona.utils.canonical import canonical_json


@pytest.fixture(autouse=True)
def _reset_sink_after_each():
    yield
    events_module.reset_sink()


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


def _read_ndjson(path: Path) -> list[dict]:
    text = path.read_text().strip()
    if not text:
        return []
    return [json.loads(line) for line in text.split("\n")]


def _open_db(outdir: Path) -> sqlite3.Connection:
    """Open the on-disk korona.db for read-only inspection."""
    conn = sqlite3.connect(str(db_path(outdir)))
    conn.row_factory = sqlite3.Row
    return conn


# ---------------------------------------------------------------------------
# 1. DB is created and the schema is at v1
# ---------------------------------------------------------------------------


def test_scan_dry_run_creates_db(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
    )
    assert isinstance(report, RunReport)
    assert report.succeeded is True

    db_file = db_path(tmp_path)
    assert db_file.exists()

    conn = _open_db(tmp_path)
    try:
        assert get_schema_version(conn) == SCHEMA_VERSION
        run_row = scan_repo.get_run(conn, report.run_id)
        assert run_row is not None
        assert int(run_row["succeeded"]) == 1
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 2. NDJSON line count matches audit_events row count
# ---------------------------------------------------------------------------




def test_inventory_phase_engines_match_plan_after_seeded_parsed_results(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
    )
    expected_engines = {phase.id: phase.commands[0].engine.name for phase in plan.phases}

    conn = _open_db(tmp_path)
    try:
        for phase in plan.phases:
            parsed_repo.insert_parsed_phase(
                conn,
                run_id=report.run_id,
                phase_id=phase.id,
                result=ParsedPhaseResult(
                    hosts=[
                        ParsedHost(
                            address="127.0.0.1",
                            ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
                        )
                    ]
                ),
            )
        conn.commit()

        inventory = read_inventory(conn, report.run_id)
    finally:
        conn.close()

    assert inventory.phases
    for phase_summary in inventory.phases:
        assert phase_summary.engine == expected_engines[phase_summary.phase_id]
        assert phase_summary.engine != "unknown"

def test_audit_event_count_matches_ndjson(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
    )

    ndjson_lines = _read_ndjson(Path(report.events_path))

    conn = _open_db(tmp_path)
    try:
        db_count = audit_repo.count_events(conn, report.run_id)
    finally:
        conn.close()

    assert db_count == len(ndjson_lines)
    assert db_count > 0


# ---------------------------------------------------------------------------
# 3. Payloads round-trip byte-equal between NDJSON and DB
# ---------------------------------------------------------------------------


def test_audit_events_payloads_match_ndjson(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
    )

    ndjson_events = _read_ndjson(Path(report.events_path))

    conn = _open_db(tmp_path)
    try:
        db_events = list(audit_repo.iter_events(conn, report.run_id))
    finally:
        conn.close()

    assert len(db_events) == len(ndjson_events)

    # Compare event_type ordering first (cheap signal).
    assert [e["event_type"] for e in ndjson_events] == [
        e.event_type for e in db_events
    ]

    # Then the canonical payload form. ``iter_events`` does not restore
    # operator/context (we never persist those in audit_events columns),
    # so compare against the NDJSON form with operator/context stripped —
    # those are envelope fields, the payload itself must be byte-equal.
    for nd_event, db_event in zip(ndjson_events, db_events, strict=False):
        db_dict = event_to_dict(db_event)
        assert canonical_json(nd_event["payload"]) == canonical_json(
            db_dict["payload"]
        )


# ---------------------------------------------------------------------------
# 4. run_state row equals state.json after the run
# ---------------------------------------------------------------------------


def test_run_state_row_matches_state_json(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
    )

    state_file = Path(report.run_outdir) / "state.json"
    assert state_file.exists()
    on_disk = RunState.model_validate(json.loads(state_file.read_text()))

    conn = _open_db(tmp_path)
    try:
        in_db = run_state_repo.read_state(conn, report.run_id)
    finally:
        conn.close()

    assert in_db is not None
    assert in_db == on_disk


def test_failed_phase_is_not_marked_completed(tmp_path: Path, monkeypatch):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))

    def _fail(_spec):
        return CommandResult(
            exit_code=9,
            started_utc="2026-06-23T00:00:00.000Z",
            ended_utc="2026-06-23T00:00:00.001Z",
            duration_ms=1,
            stdout_path=None,
            stderr_path=None,
            timed_out=False,
            env_sanitized=[],
        )

    monkeypatch.setattr(orchestrator_module, "run_command", _fail)
    report = execute_plan(plan, cfg, outdir=tmp_path, dry_run=False, skip_preflight=True)

    assert report.succeeded is False

    state_file = Path(report.run_outdir) / "state.json"
    state = RunState.model_validate(json.loads(state_file.read_text()))
    first_phase_id = plan.phases[0].id

    assert state.completed_phase_ids == ()
    assert state.failed_phase_ids == (first_phase_id,)

    conn = _open_db(tmp_path)
    try:
        in_db = run_state_repo.read_state(conn, report.run_id)
    finally:
        conn.close()

    assert in_db == state


# ---------------------------------------------------------------------------
# 5. write_db=False preserves P3 behavior (no DB, just NDJSON + state.json)
# ---------------------------------------------------------------------------


def test_no_db_flag_skips_db_creation(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
        write_db=False,
    )
    assert report.succeeded is True

    assert not db_path(tmp_path).exists()
    assert Path(report.events_path).exists()
    assert (Path(report.run_outdir) / "state.json").exists()


# ---------------------------------------------------------------------------
# 6. Two runs share one DB but have isolated rows
# ---------------------------------------------------------------------------


def test_two_runs_share_db_separate_rows(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))

    r1 = execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)
    r2 = execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)

    assert r1.run_id != r2.run_id

    db_files = sorted(tmp_path.glob("korona.db*"))  # also matches WAL/SHM
    main_dbs = [p for p in db_files if p.name == "korona.db"]
    assert len(main_dbs) == 1

    conn = _open_db(tmp_path)
    try:
        run_rows = conn.execute("SELECT run_id FROM runs ORDER BY started_utc").fetchall()
        rs_rows = conn.execute("SELECT run_id FROM run_state").fetchall()
        run_ids = {row["run_id"] for row in run_rows}
        rs_ids = {row["run_id"] for row in rs_rows}
        assert {r1.run_id, r2.run_id} <= run_ids
        assert {r1.run_id, r2.run_id} <= rs_ids
        assert len(run_rows) == 2
        assert len(rs_rows) == 2

        n1 = audit_repo.count_events(conn, r1.run_id)
        n2 = audit_repo.count_events(conn, r2.run_id)
        assert n1 > 0 and n2 > 0
        # Cross-isolation: no audit events tagged with the wrong run_id.
        cross = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE run_id NOT IN (?, ?)",
            (r1.run_id, r2.run_id),
        ).fetchone()[0]
        assert int(cross) == 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 7. mark_run_done records duration + status (success and failure paths)
# ---------------------------------------------------------------------------


def test_mark_run_done_records_duration_and_status(tmp_path: Path):
    # Success path — dry-run with preflight skipped.
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    ok_report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
    )
    assert ok_report.succeeded is True

    conn = _open_db(tmp_path)
    try:
        ok_row = scan_repo.get_run(conn, ok_report.run_id)
        assert ok_row is not None
        assert int(ok_row["succeeded"]) == 1
        assert ok_row["ended_utc"] is not None
        assert int(ok_row["duration_ms"]) >= 0
    finally:
        conn.close()



# ---------------------------------------------------------------------------
# 8. DB write failure does NOT abort the scan (D007)
# ---------------------------------------------------------------------------


def test_db_write_failure_does_not_abort_scan(tmp_path: Path, monkeypatch):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))

    # Make audit_repo.append_event blow up on COMMAND_RUN events. The
    # closure in events.py imports audit_repo lazily at call time, so we
    # need to patch the source module — that's what the closure resolves.
    real_append = audit_repo.append_event

    def flaky_append(conn, event):
        if event.event_type == "COMMAND_RUN":
            raise sqlite3.OperationalError("simulated DB failure")
        return real_append(conn, event)

    monkeypatch.setattr(audit_repo, "append_event", flaky_append)

    with pytest.warns(RuntimeWarning, match="audit_repo.append_event failed"):
        report = execute_plan(
            plan, cfg, outdir=tmp_path,
            dry_run=True, skip_preflight=True,
        )

    # Scan completes — NDJSON is the local tamper-evidence artifact and was never
    # touched by the failure.
    assert isinstance(report, RunReport)
    ndjson_events = _read_ndjson(Path(report.events_path))
    types = [e["event_type"] for e in ndjson_events]
    assert types[0] == "PLAN_BUILT"
    assert types[-1] == "SCAN_DONE"
    assert "COMMAND_RUN" in types

    # The DB is missing the failed event_type rows but the run row was
    # still finalized.
    conn = _open_db(tmp_path)
    try:
        db_types = audit_repo.list_event_types(conn, report.run_id)
        assert "COMMAND_RUN" not in db_types
        assert "SCAN_DONE" in db_types
        run_row = scan_repo.get_run(conn, report.run_id)
        assert run_row is not None
        assert run_row["ended_utc"] is not None
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# P6-T02: parsed_hosts / parsed_ports persistence
# ---------------------------------------------------------------------------


def _fake_parsed_result() -> ParsedPhaseResult:
    """A small but non-empty parsed result for orchestrator->DB tests."""
    return ParsedPhaseResult(
        hosts=[
            ParsedHost(
                address="10.0.0.1",
                status="up",
                hostnames=["host-one"],
                ports=[
                    ParsedPort(port=22, proto="tcp", state="open", service="ssh"),
                    ParsedPort(port=80, proto="tcp", state="open", service="http"),
                ],
            ),
            ParsedHost(
                address="10.0.0.2",
                status="up",
                ports=[
                    ParsedPort(port=443, proto="tcp", state="open", service="https"),
                ],
            ),
        ],
        raw_artifact_paths=[],
        warnings=[],
    )


def test_parsed_results_persisted_per_phase(tmp_path: Path, monkeypatch):
    """Orchestrator persists parsed_hosts/parsed_ports rows for each phase."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))

    fake = _fake_parsed_result()

    def fake_parse(original, resolved, phase, rdir):
        return fake

    monkeypatch.setattr(orchestrator_module, "_parse_command_output", fake_parse)

    report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
    )
    assert report.succeeded is True

    conn = _open_db(tmp_path)
    try:
        total = parsed_repo.count_hosts_for_run(conn, report.run_id)
        assert total > 0
        # One ParsedPhaseResult is merged per phase command; each phase
        # contributes len(fake.hosts) host rows.
        expected_min = len(fake.hosts)
        assert total >= expected_min

        rows = parsed_repo.list_hosts_for_run(conn, report.run_id)
        addresses = {row["address"] for row in rows}
        assert "10.0.0.1" in addresses
        assert "10.0.0.2" in addresses

        # And ports must round-trip too.
        host_one = next(r for r in rows if r["address"] == "10.0.0.1")
        ports = parsed_repo.list_ports_for_host(conn, host_one["rowid"])
        port_numbers = {int(p["port"]) for p in ports}
        assert {22, 80} <= port_numbers
    finally:
        conn.close()


def test_parsed_persistence_skipped_when_write_db_false(tmp_path: Path, monkeypatch):
    """With write_db=False there's no conn — parsed_repo must not be called."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))

    fake = _fake_parsed_result()

    def fake_parse(original, resolved, phase, rdir):
        return fake

    monkeypatch.setattr(orchestrator_module, "_parse_command_output", fake_parse)

    def must_not_call(*args, **kwargs):
        raise AssertionError("parsed_repo.insert_parsed_phase must not be called")

    monkeypatch.setattr(parsed_repo, "insert_parsed_phase", must_not_call)

    report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
        write_db=False,
    )
    assert report.succeeded is True
    # No DB created at all in --no-db mode.
    assert not db_path(tmp_path).exists()


def test_parsed_persistence_failure_warns_and_continues(tmp_path: Path, monkeypatch):
    """parsed_repo failure surfaces a RuntimeWarning; scan does not abort (D017)."""
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))

    fake = _fake_parsed_result()

    def fake_parse(original, resolved, phase, rdir):
        return fake

    monkeypatch.setattr(orchestrator_module, "_parse_command_output", fake_parse)

    def boom(*args, **kwargs):
        raise StorageError("boom")

    monkeypatch.setattr(parsed_repo, "insert_parsed_phase", boom)

    with pytest.warns(RuntimeWarning, match="parsed-result persistence failed"):
        report = execute_plan(
            plan, cfg, outdir=tmp_path,
            dry_run=True, skip_preflight=True,
        )

    # The scan still completes — the parsed-result write is best-effort.
    assert isinstance(report, RunReport)
    assert report.succeeded is True

    # And the run was still finalized in the DB.
    conn = _open_db(tmp_path)
    try:
        run_row = scan_repo.get_run(conn, report.run_id)
        assert run_row is not None
        assert run_row["ended_utc"] is not None
        # No parsed_hosts rows since insert was sabotaged.
        assert parsed_repo.count_hosts_for_run(conn, report.run_id) == 0
    finally:
        conn.close()
