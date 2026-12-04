"""Tests for P5-T03: resume_repo and resume.py (discovery + context loading)."""

from __future__ import annotations

import json
import sqlite3

import pytest

from korona.core.execution.resume import load_resume_context, pick_run_to_resume
from korona.core.execution.state_manager import RunState
from korona.core.models.engine import EngineConfig
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan
from korona.exceptions import KoronaError
from korona.storage.repositories import resume_repo, run_state_repo
from korona.storage.schema import init_db

# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def conn() -> sqlite3.Connection:
    """In-memory SQLite with schema and FK enforcement OFF.

    FK is OFF so run_state rows can be inserted without a matching runs row,
    which simplifies some tests.
    """
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = OFF")
    init_db(c)
    return c


def _insert_run(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    scan_id: str = "scan-1",
    outdir: str = "/tmp/out",
    started_utc: str = "2026-05-24T00:00:00.000Z",
    ended_utc: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO runs (run_id, scan_id, outdir, started_utc, ended_utc)"
        " VALUES (?, ?, ?, ?, ?)",
        (run_id, scan_id, outdir, started_utc, ended_utc),
    )


def _insert_state(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    scan_id: str = "scan-1",
    plan_id: str = "plan-1",
    started_utc: str = "2026-05-24T00:00:00.000Z",
    updated_utc: str = "2026-05-24T00:00:00.000Z",
    completed: tuple[str, ...] = (),
) -> RunState:
    state = RunState(
        run_id=run_id,
        scan_id=scan_id,
        plan_id=plan_id,
        completed_phase_ids=completed,
        started_utc=started_utc,
        updated_utc=updated_utc,
    )
    run_state_repo.upsert_state(conn, state)
    return state


# ---------------------------------------------------------------------------
# resume_repo.find_interrupted_runs
# ---------------------------------------------------------------------------


def test_find_interrupted_runs_empty(conn: sqlite3.Connection) -> None:
    rows = resume_repo.find_interrupted_runs(conn)
    assert rows == []


def test_find_interrupted_runs_returns_unfinished(conn: sqlite3.Connection) -> None:
    _insert_run(conn, run_id="run-done", ended_utc="2026-05-24T01:00:00.000Z")
    _insert_run(conn, run_id="run-open", ended_utc=None)

    rows = resume_repo.find_interrupted_runs(conn)
    ids = [r["run_id"] for r in rows]
    assert ids == ["run-open"]


def test_find_interrupted_runs_ordered_most_recent_first(
    conn: sqlite3.Connection,
) -> None:
    _insert_run(
        conn,
        run_id="run-old",
        started_utc="2026-05-24T01:00:00.000Z",
        ended_utc=None,
    )
    _insert_run(
        conn,
        run_id="run-new",
        started_utc="2026-05-24T03:00:00.000Z",
        ended_utc=None,
    )

    rows = resume_repo.find_interrupted_runs(conn)
    ids = [r["run_id"] for r in rows]
    assert ids == ["run-new", "run-old"]


# ---------------------------------------------------------------------------
# resume_repo.get_run_with_state
# ---------------------------------------------------------------------------


def test_get_run_with_state_missing_run(conn: sqlite3.Connection) -> None:
    result = resume_repo.get_run_with_state(conn, "ghost-run")
    assert result is None


def test_get_run_with_state_missing_state(conn: sqlite3.Connection) -> None:
    _insert_run(conn, run_id="run-no-state")
    # No run_state row inserted — expect None.
    result = resume_repo.get_run_with_state(conn, "run-no-state")
    assert result is None


def test_get_run_with_state_returns_pair(conn: sqlite3.Connection) -> None:
    _insert_run(conn, run_id="run-full")
    state = _insert_state(conn, run_id="run-full", plan_id="plan-abc")

    result = resume_repo.get_run_with_state(conn, "run-full")
    assert result is not None
    row, run_state = result
    assert row["run_id"] == "run-full"
    assert run_state.run_id == "run-full"
    assert run_state == state


# ---------------------------------------------------------------------------
# pick_run_to_resume
# ---------------------------------------------------------------------------


def test_pick_run_explicit_found_and_interrupted(conn: sqlite3.Connection) -> None:
    _insert_run(conn, run_id="run-active", ended_utc=None)
    returned = pick_run_to_resume(conn, run_id="run-active")
    assert returned == "run-active"


def test_pick_run_explicit_already_done(conn: sqlite3.Connection) -> None:
    _insert_run(conn, run_id="run-done", ended_utc="2026-05-24T01:00:00.000Z")
    with pytest.raises(KoronaError, match="already complete"):
        pick_run_to_resume(conn, run_id="run-done")


def test_pick_run_explicit_not_found(conn: sqlite3.Connection) -> None:
    with pytest.raises(KoronaError, match="not found"):
        pick_run_to_resume(conn, run_id="no-such-run")


def test_pick_run_defaults_to_most_recent(conn: sqlite3.Connection) -> None:
    _insert_run(
        conn,
        run_id="run-early",
        started_utc="2026-05-24T00:00:00.000Z",
        ended_utc=None,
    )
    _insert_run(
        conn,
        run_id="run-late",
        started_utc="2026-05-24T06:00:00.000Z",
        ended_utc=None,
    )
    returned = pick_run_to_resume(conn)
    assert returned == "run-late"


def test_pick_run_raises_when_none(conn: sqlite3.Connection) -> None:
    with pytest.raises(KoronaError, match="no interrupted"):
        pick_run_to_resume(conn)


# ---------------------------------------------------------------------------
# load_resume_context
# ---------------------------------------------------------------------------


def _minimal_cfg() -> ScanConfig:
    return ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"]),
        ports=PortsSpec(ports="22"),
        engine=EngineConfig(
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        ),
    )


def _write_plan_files(tmp_path, plan, cfg) -> None:
    """Mirror the serialization done by cli/commands/plan.py."""
    (tmp_path / "plan.json").write_text(
        json.dumps(plan.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "effective_config.json").write_text(
        json.dumps(cfg.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def test_load_resume_context_round_trips(
    tmp_path, conn: sqlite3.Connection
) -> None:
    cfg = _minimal_cfg()
    plan = build_plan(cfg, outdir=str(tmp_path))

    _write_plan_files(tmp_path, plan, cfg)

    state = _insert_state(
        conn,
        run_id="run-resume",
        scan_id="scan-r",
        plan_id=plan.plan_id,
    )

    loaded_plan, loaded_cfg, loaded_state = load_resume_context(
        tmp_path, "run-resume", conn
    )

    assert loaded_plan.plan_id == plan.plan_id
    assert loaded_plan.model_dump() == plan.model_dump()
    assert loaded_cfg.model_dump() == cfg.model_dump()
    assert loaded_state == state


def test_load_resume_context_raises_on_plan_mismatch(
    tmp_path, conn: sqlite3.Connection
) -> None:
    cfg = _minimal_cfg()
    plan = build_plan(cfg, outdir=str(tmp_path))

    _write_plan_files(tmp_path, plan, cfg)

    # State has a *different* plan_id than the one in plan.json.
    _insert_state(
        conn,
        run_id="run-mismatch",
        scan_id="scan-m",
        plan_id="plan-WRONG-ID",
    )

    with pytest.raises(KoronaError, match="mismatch"):
        load_resume_context(tmp_path, "run-mismatch", conn)


def test_load_resume_context_raises_on_missing_state(
    tmp_path, conn: sqlite3.Connection
) -> None:
    cfg = _minimal_cfg()
    plan = build_plan(cfg, outdir=str(tmp_path))

    _write_plan_files(tmp_path, plan, cfg)
    # No run_state row inserted.

    with pytest.raises(KoronaError, match="no run_state"):
        load_resume_context(tmp_path, "run-no-state", conn)
