"""Tests for state_manager dual-write / DB-prefer-read behavior (P4-T06).

The repo-level behavior is exercised by ``tests/test_run_state_repo.py``
and the legacy JSON path by ``tests/test_state_manager.py``. This module
covers the new ``conn=`` keyword on ``write_state`` / ``read_state`` and
the ``persist_phase_completion`` convenience helper.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from korona.core.execution.paths import state_path
from korona.core.execution.state_manager import (
    RunState,
    persist_phase_completion,
    persist_phase_failure,
    read_state,
    write_state,
)
from korona.core.models.engine import EngineProvenance, EngineValidationSnapshot
from korona.storage.repositories import run_state_repo
from korona.storage.schema import init_db


def _state(*, completed=(), failed=(), updated_utc: str = "2026-05-23T12:00:00.000Z") -> RunState:
    return RunState(
        scan_id="scan_test",
        run_id="run_test",
        plan_id="plan-abc",
        completed_phase_ids=tuple(completed),
        failed_phase_ids=tuple(failed),
        started_utc="2026-05-23T12:00:00.000Z",
        updated_utc=updated_utc,
    )


def _make_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    # run_state has a FK to runs(run_id); we test the repo in isolation
    # without seeding the parent table.
    conn.execute("PRAGMA foreign_keys = OFF")
    init_db(conn)
    return conn


def test_write_state_with_no_conn_unchanged(tmp_path: Path):
    state = _state(completed=("p01",))
    path = write_state(tmp_path, state)
    assert path.exists()
    # No DB was touched; verify by opening a fresh in-memory DB and
    # confirming the repo has nothing for this run_id.
    conn = _make_conn()
    try:
        assert run_state_repo.read_state(conn, state.run_id) is None
    finally:
        conn.close()


def test_write_state_with_conn_dual_writes(tmp_path: Path):
    state = _state(completed=("p01", "p02")).model_copy(
        update={
            "planned_engine_provenance": {
                "nmap": EngineProvenance(
                    name="nmap",
                    path="/opt/korona/bin/nmap",
                    source="override",
                    size=123,
                    mtime_ns=456,
                    device=7,
                    inode=8,
                )
            },
            "preflight_validations": {
                "nmap": EngineValidationSnapshot(
                    path="/opt/korona/bin/nmap",
                    executable=True,
                    matched_planned_identity=True,
                    size=123,
                    mtime_ns=456,
                    device=7,
                    inode=8,
                )
            },
        }
    )
    conn = _make_conn()
    try:
        path = write_state(tmp_path, state, conn=conn)
        assert path.exists()

        on_disk = RunState.model_validate(json.loads(path.read_text()))
        in_db = run_state_repo.read_state(conn, state.run_id)

        assert on_disk == state
        assert in_db == state
        assert on_disk == in_db
    finally:
        conn.close()


class _FailingExecuteProxy:
    """Proxy around a sqlite3.Connection whose ``execute`` raises on the
    run_state INSERT. ``sqlite3.Connection.execute`` is a read-only
    C-level attribute, so we wrap rather than monkey-patch.
    """

    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn

    def execute(self, sql, *args, **kwargs):
        if "INSERT OR REPLACE INTO run_state" in sql:
            raise sqlite3.OperationalError("simulated DB failure")
        return self._conn.execute(sql, *args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def test_write_state_db_failure_warns_but_succeeds(tmp_path: Path):
    state = _state(completed=("p01",))
    real_conn = _make_conn()
    try:
        failing = _FailingExecuteProxy(real_conn)

        with pytest.warns(RuntimeWarning, match="dual-write to SQLite failed"):
            path = write_state(tmp_path, state, conn=failing)

        # JSON write succeeded.
        assert path.exists()
        on_disk = RunState.model_validate(json.loads(path.read_text()))
        assert on_disk == state
        # And no row leaked into the real DB.
        assert run_state_repo.read_state(real_conn, state.run_id) is None
    finally:
        real_conn.close()


def test_read_state_prefers_db_when_conn_given(tmp_path: Path):
    state = _state(completed=("p01",), updated_utc="2026-05-23T12:00:00.000Z")
    conn = _make_conn()
    try:
        write_state(tmp_path, state, conn=conn)

        # Mutate the on-disk JSON to a different updated_utc; DB must win.
        path = state_path(tmp_path, state.run_id)
        on_disk_mutated = state.model_copy(
            update={"updated_utc": "2099-01-01T00:00:00.000Z"}
        )
        path.write_text(
            json.dumps(on_disk_mutated.model_dump(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        loaded = read_state(tmp_path, state.run_id, conn=conn)
        assert loaded is not None
        assert loaded == state
        assert loaded.updated_utc == "2026-05-23T12:00:00.000Z"
    finally:
        conn.close()


def test_read_state_falls_back_to_json_when_db_empty(tmp_path: Path):
    state = _state(completed=("p01",))
    # JSON only — no conn during the write.
    write_state(tmp_path, state)

    conn = _make_conn()
    try:
        assert run_state_repo.read_state(conn, state.run_id) is None
        loaded = read_state(tmp_path, state.run_id, conn=conn)
        assert loaded == state
    finally:
        conn.close()


def test_read_state_no_conn_unchanged(tmp_path: Path):
    state = _state(completed=("p01",))
    write_state(tmp_path, state)
    loaded = read_state(tmp_path, state.run_id)
    assert loaded == state
    assert read_state(tmp_path, "nope") is None


def test_persist_phase_completion_no_conn(tmp_path: Path):
    state = _state(failed=("phase-01",))
    new_state = persist_phase_completion(tmp_path, state, "phase-01")

    assert new_state.completed_phase_ids == ("phase-01",)
    assert new_state.failed_phase_ids == ()

    path = state_path(tmp_path, state.run_id)
    on_disk = RunState.model_validate(json.loads(path.read_text()))
    assert on_disk == new_state


def test_persist_phase_failure_no_conn(tmp_path: Path):
    state = _state()
    new_state = persist_phase_failure(tmp_path, state, "phase-01")

    assert new_state.completed_phase_ids == ()
    assert new_state.failed_phase_ids == ("phase-01",)

    path = state_path(tmp_path, state.run_id)
    on_disk = RunState.model_validate(json.loads(path.read_text()))
    assert on_disk == new_state


def test_persist_phase_completion_dual_writes(tmp_path: Path):
    state = _state(failed=("phase-01",))
    conn = _make_conn()
    try:
        new_state = persist_phase_completion(
            tmp_path, state, "phase-01", conn=conn
        )

        assert new_state.completed_phase_ids == ("phase-01",)
        assert new_state.failed_phase_ids == ()

        path = state_path(tmp_path, state.run_id)
        on_disk = RunState.model_validate(json.loads(path.read_text()))
        in_db = run_state_repo.read_state(conn, state.run_id)

        assert on_disk == new_state
        assert in_db == new_state
    finally:
        conn.close()


def test_persist_phase_failure_dual_writes(tmp_path: Path):
    state = _state()
    conn = _make_conn()
    try:
        new_state = persist_phase_failure(
            tmp_path, state, "phase-01", conn=conn
        )

        assert new_state.completed_phase_ids == ()
        assert new_state.failed_phase_ids == ("phase-01",)

        path = state_path(tmp_path, state.run_id)
        on_disk = RunState.model_validate(json.loads(path.read_text()))
        in_db = run_state_repo.read_state(conn, state.run_id)

        assert on_disk == new_state
        assert in_db == new_state
    finally:
        conn.close()


def test_persist_phase_completion_idempotent(tmp_path: Path):
    state = _state()
    conn = _make_conn()
    try:
        s1 = persist_phase_completion(tmp_path, state, "phase-01", conn=conn)
        s2 = persist_phase_completion(tmp_path, s1, "phase-01", conn=conn)

        assert len(s2.completed_phase_ids) == 1
        assert s2.completed_phase_ids == ("phase-01",)
        # updated_utc must advance (monotonic non-decreasing; strict in
        # practice given millisecond precision and the work between calls).
        assert s2.updated_utc >= s1.updated_utc
    finally:
        conn.close()
