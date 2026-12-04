"""Tests for the scan/plan/phase/run repository (P4-T03)."""

from __future__ import annotations

import json
import sqlite3

import pytest

from korona.core.models.engine import CommandSpec, EngineRef
from korona.core.models.scan import Phase, ScanPlan
from korona.exceptions import StorageError
from korona.storage.repositories import scan_repo
from korona.storage.schema import init_db
from korona.utils.canonical import stable_hash_id

# ---------------------------------------------------------------------------
# Fixtures and small builders
# ---------------------------------------------------------------------------


@pytest.fixture
def conn() -> sqlite3.Connection:
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    init_db(c)
    yield c
    c.close()


def _make_command(
    *,
    engine_name: str = "nmap",
    argv: list[str] | None = None,
    cmd_meta_purpose: str = "inventory",
) -> CommandSpec:
    engine = EngineRef(name=engine_name, path=f"/usr/bin/{engine_name}")
    argv = argv if argv is not None else ["nmap", "-sS", "-p", "22", "1.1.1.1"]
    payload = {
        "engine": engine.model_dump(),
        "argv": argv,
        "timeout_s": 60,
        "output_files": [],
        "meta": {"purpose": cmd_meta_purpose},
        "env": {},
        "stdout_path": None,
        "stderr_path": None,
        "cwd": None,
    }
    return CommandSpec(
        id=stable_hash_id(payload, prefix="cmd_"),
        engine=engine,
        argv=argv,
        timeout_s=60,
        meta={"purpose": cmd_meta_purpose},
    )


def _make_phase(
    *,
    kind: str = "port_scan",
    name: str = "Port scan",
    commands: list[CommandSpec] | None = None,
    salt: str = "",
) -> Phase:
    if commands is None:
        commands = [_make_command()]
    payload = {
        "kind": kind,
        "name": name,
        "commands": [c.model_dump() for c in commands],
        "policy_notes": [],
        "artifacts": {},
        "meta": {"salt": salt},
    }
    return Phase(
        id=stable_hash_id(payload, prefix="ph_"),
        kind=kind,
        name=name,
        commands=commands,
        meta={"salt": salt},
    )


def _make_plan(phases: list[Phase], *, outdir: str = "./out") -> ScanPlan:
    payload = {
        "created_utc": "2026-05-24T00:00:00Z",
        "outdir": outdir,
        "phases": [p.model_dump() for p in phases],
        "artifacts": {},
        "summary": {},
    }
    plan_id = stable_hash_id(payload, prefix="plan_")
    return ScanPlan(
        plan_id=plan_id,
        created_utc=payload["created_utc"],
        outdir=outdir,
        phases=phases,
    )


# ---------------------------------------------------------------------------
# scans
# ---------------------------------------------------------------------------


def test_insert_scan_then_get_scan(conn):
    ctx = {"engagement_id": "eng-1", "network_context": "lab"}
    scan_repo.insert_scan(
        conn,
        scan_id="scan_abc",
        plan_id="plan_xyz",
        created_utc="2026-05-24T01:02:03Z",
        operator_id="op_1",
        context=ctx,
    )

    row = scan_repo.get_scan(conn, "scan_abc")
    assert row is not None
    assert row["scan_id"] == "scan_abc"
    assert row["plan_id"] == "plan_xyz"
    assert row["created_utc"] == "2026-05-24T01:02:03Z"
    assert row["operator_id"] == "op_1"
    assert json.loads(row["context_json"]) == ctx


def test_insert_scan_idempotent_on_duplicate(conn):
    scan_repo.insert_scan(
        conn,
        scan_id="scan_dup",
        plan_id=None,
        created_utc="2026-05-24T00:00:00Z",
    )
    # Re-insert with different values; INSERT OR IGNORE keeps the first row.
    scan_repo.insert_scan(
        conn,
        scan_id="scan_dup",
        plan_id="plan_other",
        created_utc="2099-01-01T00:00:00Z",
        operator_id="someone",
        context={"x": 1},
    )

    rows = conn.execute(
        "SELECT * FROM scans WHERE scan_id = ?", ("scan_dup",)
    ).fetchall()
    assert len(rows) == 1
    assert rows[0]["plan_id"] is None
    assert rows[0]["created_utc"] == "2026-05-24T00:00:00Z"


def test_insert_scan_with_none_context_stores_null(conn):
    scan_repo.insert_scan(
        conn,
        scan_id="scan_none_ctx",
        plan_id=None,
        created_utc="2026-05-24T00:00:00Z",
    )
    row = scan_repo.get_scan(conn, "scan_none_ctx")
    assert row["context_json"] is None


# ---------------------------------------------------------------------------
# plans
# ---------------------------------------------------------------------------


def test_insert_plan_round_trip(conn):
    plan = _make_plan([_make_phase()])
    scan_repo.insert_plan(
        conn,
        plan,
        target_count=1,
        tcp_port_count=1,
        udp_port_count=0,
        created_utc="2026-05-24T00:00:00Z",
    )

    row = scan_repo.get_plan(conn, plan.plan_id)
    assert row is not None
    assert row["plan_id"] == plan.plan_id
    assert row["plan_hash"] == plan.plan_id  # D004
    assert row["target_count"] == 1
    assert row["tcp_port_count"] == 1
    assert row["udp_port_count"] == 0
    assert row["created_utc"] == "2026-05-24T00:00:00Z"

    rebuilt = ScanPlan.model_validate_json(row["plan_json"])
    assert rebuilt.plan_id == plan.plan_id
    assert rebuilt.model_dump() == plan.model_dump()


def test_insert_plan_idempotent_on_duplicate_hash(conn):
    plan = _make_plan([_make_phase()])
    scan_repo.insert_plan(
        conn,
        plan,
        target_count=1,
        tcp_port_count=1,
        udp_port_count=0,
        created_utc="2026-05-24T00:00:00Z",
    )
    # Re-insert: should be a no-op (same plan_id PK).
    scan_repo.insert_plan(
        conn,
        plan,
        target_count=999,
        tcp_port_count=999,
        udp_port_count=999,
        created_utc="2099-01-01T00:00:00Z",
    )
    rows = conn.execute(
        "SELECT * FROM plans WHERE plan_id = ?", (plan.plan_id,)
    ).fetchall()
    assert len(rows) == 1
    assert rows[0]["target_count"] == 1


# ---------------------------------------------------------------------------
# phases
# ---------------------------------------------------------------------------


def test_insert_phases_writes_one_row_per_phase(conn):
    p1 = _make_phase(kind="discovery", name="discovery", salt="p1")
    cmd_a = _make_command(engine_name="masscan", argv=["masscan", "-p80", "1.1.1.1"])
    cmd_b = _make_command(engine_name="masscan", argv=["masscan", "-p443", "1.1.1.1"])
    p2 = _make_phase(kind="port_scan", name="ports", commands=[cmd_a, cmd_b], salt="p2")
    p3 = _make_phase(kind="service_enum", name="services", salt="p3")
    plan = _make_plan([p1, p2, p3])

    scan_repo.insert_plan(
        conn,
        plan,
        target_count=1,
        tcp_port_count=2,
        udp_port_count=0,
        created_utc="2026-05-24T00:00:00Z",
    )
    scan_repo.insert_phases(conn, plan)

    rows = scan_repo.get_phases(conn, plan.plan_id)
    assert [r["phase_index"] for r in rows] == [0, 1, 2]
    assert [r["phase_id"] for r in rows] == [p1.id, p2.id, p3.id]
    assert [r["kind"] for r in rows] == ["discovery", "port_scan", "service_enum"]
    assert [r["name"] for r in rows] == ["discovery", "ports", "services"]
    assert [r["engine"] for r in rows] == ["nmap", "masscan", "nmap"]

    # argv_json on the multi-command phase is a list of argv lists.
    argv_p2 = json.loads(rows[1]["argv_json"])
    assert argv_p2 == [
        ["masscan", "-p80", "1.1.1.1"],
        ["masscan", "-p443", "1.1.1.1"],
    ]


def test_insert_phases_idempotent(conn):
    plan = _make_plan([_make_phase(salt="a"), _make_phase(salt="b")])
    scan_repo.insert_plan(
        conn,
        plan,
        target_count=1,
        tcp_port_count=1,
        udp_port_count=0,
        created_utc="2026-05-24T00:00:00Z",
    )
    scan_repo.insert_phases(conn, plan)
    scan_repo.insert_phases(conn, plan)

    rows = scan_repo.get_phases(conn, plan.plan_id)
    assert len(rows) == 2


def test_insert_phases_rejects_phase_without_commands(conn):
    empty_phase = Phase(
        id="ph_empty",
        kind="discovery",
        name="empty",
        commands=[],
    )
    plan = _make_plan([_make_phase()])
    # Force a phase with no commands into a plan by constructing a new
    # frozen ScanPlan with both.
    bad_plan = ScanPlan(
        plan_id=plan.plan_id,
        created_utc=plan.created_utc,
        outdir=plan.outdir,
        phases=[empty_phase],
    )

    scan_repo.insert_plan(
        conn,
        bad_plan,
        target_count=0,
        tcp_port_count=0,
        udp_port_count=0,
        created_utc="2026-05-24T00:00:00Z",
    )
    with pytest.raises(StorageError, match="has no commands"):
        scan_repo.insert_phases(conn, bad_plan)


# ---------------------------------------------------------------------------
# runs
# ---------------------------------------------------------------------------


def _seed_scan(conn, scan_id: str = "scan_run_owner") -> str:
    scan_repo.insert_scan(
        conn,
        scan_id=scan_id,
        plan_id=None,
        created_utc="2026-05-24T00:00:00Z",
    )
    return scan_id


def test_insert_run_requires_existing_scan(conn):
    with pytest.raises(sqlite3.IntegrityError):
        scan_repo.insert_run(
            conn,
            run_id="run_nope",
            scan_id="scan_does_not_exist",
            outdir="/tmp/out",
            started_utc="2026-05-24T00:00:00Z",
        )


def test_mark_run_done_updates_row(conn):
    scan_id = _seed_scan(conn)
    scan_repo.insert_run(
        conn,
        run_id="run_1",
        scan_id=scan_id,
        outdir="/tmp/out",
        started_utc="2026-05-24T00:00:00Z",
    )
    scan_repo.mark_run_done(
        conn,
        run_id="run_1",
        ended_utc="2026-05-24T00:05:00Z",
        succeeded=True,
        duration_ms=300_000,
    )
    row = scan_repo.get_run(conn, "run_1")
    assert row is not None
    assert row["ended_utc"] == "2026-05-24T00:05:00Z"
    assert row["succeeded"] == 1
    assert row["duration_ms"] == 300_000


def test_mark_run_done_raises_for_unknown_run(conn):
    with pytest.raises(StorageError, match="no run with run_id=run_ghost"):
        scan_repo.mark_run_done(
            conn,
            run_id="run_ghost",
            ended_utc="2026-05-24T00:00:00Z",
            succeeded=False,
            duration_ms=1,
        )


def test_list_runs_for_scan_ordered_by_started_utc(conn):
    scan_id = _seed_scan(conn, "scan_multi")
    # Insert out of chronological order to verify ORDER BY.
    scan_repo.insert_run(
        conn,
        run_id="run_b",
        scan_id=scan_id,
        outdir="/tmp/b",
        started_utc="2026-05-24T02:00:00Z",
    )
    scan_repo.insert_run(
        conn,
        run_id="run_a",
        scan_id=scan_id,
        outdir="/tmp/a",
        started_utc="2026-05-24T01:00:00Z",
    )
    scan_repo.insert_run(
        conn,
        run_id="run_c",
        scan_id=scan_id,
        outdir="/tmp/c",
        started_utc="2026-05-24T03:00:00Z",
    )

    rows = scan_repo.list_runs_for_scan(conn, scan_id)
    assert [r["run_id"] for r in rows] == ["run_a", "run_b", "run_c"]


def test_get_returns_none_for_missing(conn):
    assert scan_repo.get_scan(conn, "missing") is None
    assert scan_repo.get_plan(conn, "missing") is None
    assert scan_repo.get_run(conn, "missing") is None
    assert scan_repo.get_phases(conn, "missing") == []
    assert scan_repo.list_runs_for_scan(conn, "missing") == []
