"""Tests for ``korona.storage.repositories.run_state_repo`` (P4-T05)."""

from __future__ import annotations

import sqlite3
import time

import pytest

from korona.core.execution.state_manager import RunState
from korona.core.models.engine import EngineProvenance, EngineValidationSnapshot
from korona.exceptions import StorageError
from korona.storage.repositories.run_state_repo import (
    delete_state,
    read_state,
    record_phase_completion,
    record_phase_failure,
    upsert_state,
)
from korona.storage.schema import init_db


@pytest.fixture
def conn() -> sqlite3.Connection:
    """In-memory SQLite connection with the v1 schema applied.

    NOTE: ``run_state.run_id`` has a FK to ``runs(run_id)``. These tests
    are about the repository surface, not FK enforcement, so we leave
    ``PRAGMA foreign_keys = OFF`` (the default) and skip seeding parent
    ``runs``/``scans`` rows. FK behavior is covered in test_storage_schema.
    """
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = OFF")
    init_db(c)
    return c


def _make_state(
    *,
    completed: tuple[str, ...] = (),
    failed: tuple[str, ...] = (),
    started_utc: str = "2026-05-24T00:00:00.000Z",
    updated_utc: str = "2026-05-24T00:00:00.000Z",
    run_id: str = "run-1",
    scan_id: str = "scan-1",
    plan_id: str = "plan-1",
) -> RunState:
    return RunState(
        scan_id=scan_id,
        run_id=run_id,
        plan_id=plan_id,
        completed_phase_ids=completed,
        failed_phase_ids=failed,
        started_utc=started_utc,
        updated_utc=updated_utc,
    )


def test_upsert_then_read_round_trip(conn: sqlite3.Connection) -> None:
    state = _make_state(completed=("phase-01", "phase-02"))
    upsert_state(conn, state)

    loaded = read_state(conn, "run-1")
    assert loaded == state
    assert isinstance(loaded.completed_phase_ids, tuple)
    assert loaded.completed_phase_ids == ("phase-01", "phase-02")


def test_upsert_then_read_round_trip_with_provenance_fields(conn: sqlite3.Connection) -> None:
    state = _make_state().model_copy(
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
                    matched_planned_identity=False,
                    mismatch=True,
                    mismatch_reason="mtime changed",
                    size=124,
                    mtime_ns=789,
                    device=7,
                    inode=8,
                )
            },
            "engine_mismatches": {"nmap": "mtime changed"},
        }
    )
    upsert_state(conn, state)

    loaded = read_state(conn, "run-1")
    assert loaded == state


def test_read_returns_none_for_unknown(conn: sqlite3.Connection) -> None:
    assert read_state(conn, "no_such") is None


def test_upsert_replaces_existing(conn: sqlite3.Connection) -> None:
    first = _make_state(
        completed=("p1",),
        updated_utc="2026-05-24T00:00:00.000Z",
    )
    upsert_state(conn, first)

    second = _make_state(
        completed=("p1", "p2"),
        updated_utc="2026-05-24T00:05:00.000Z",
    )
    upsert_state(conn, second)

    loaded = read_state(conn, "run-1")
    assert loaded == second
    assert loaded.completed_phase_ids == ("p1", "p2")
    assert loaded.updated_utc == "2026-05-24T00:05:00.000Z"


def test_record_phase_completion_appends(conn: sqlite3.Connection) -> None:
    initial = _make_state(
        completed=(),
        updated_utc="2026-05-24T00:00:00.000Z",
    )
    upsert_state(conn, initial)

    # Sleep a hair so the bumped updated_utc differs (ms precision).
    time.sleep(0.005)
    new_state = record_phase_completion(conn, run_id="run-1", phase_id="phase-01")

    assert new_state.completed_phase_ids == ("phase-01",)
    assert new_state.failed_phase_ids == ()
    assert new_state.updated_utc != initial.updated_utc

    loaded = read_state(conn, "run-1")
    assert loaded == new_state
    assert loaded.completed_phase_ids == ("phase-01",)


def test_record_phase_failure_appends(conn: sqlite3.Connection) -> None:
    initial = _make_state(
        failed=(),
        updated_utc="2026-05-24T00:00:00.000Z",
    )
    upsert_state(conn, initial)

    time.sleep(0.005)
    new_state = record_phase_failure(conn, run_id="run-1", phase_id="phase-01")

    assert new_state.completed_phase_ids == ()
    assert new_state.failed_phase_ids == ("phase-01",)
    assert new_state.updated_utc != initial.updated_utc

    loaded = read_state(conn, "run-1")
    assert loaded == new_state


def test_record_phase_completion_clears_failed_marker(conn: sqlite3.Connection) -> None:
    upsert_state(conn, _make_state(failed=("phase-01",)))

    new_state = record_phase_completion(conn, run_id="run-1", phase_id="phase-01")

    assert new_state.completed_phase_ids == ("phase-01",)
    assert new_state.failed_phase_ids == ()


def test_record_phase_completion_idempotent(conn: sqlite3.Connection) -> None:
    upsert_state(conn, _make_state(completed=()))

    first = record_phase_completion(conn, run_id="run-1", phase_id="phase-01")
    assert first.completed_phase_ids == ("phase-01",)

    time.sleep(0.005)
    second = record_phase_completion(conn, run_id="run-1", phase_id="phase-01")
    # No duplication of the phase.
    assert second.completed_phase_ids == ("phase-01",)
    # updated_utc still bumps on the idempotent call.
    assert second.updated_utc != first.updated_utc

    loaded = read_state(conn, "run-1")
    assert loaded == second


def test_record_phase_completion_raises_for_unknown_run(
    conn: sqlite3.Connection,
) -> None:
    with pytest.raises(StorageError) as excinfo:
        record_phase_completion(conn, run_id="ghost", phase_id="phase-01")
    assert "ghost" in str(excinfo.value)


def test_delete_state_returns_true_when_deleted(conn: sqlite3.Connection) -> None:
    upsert_state(conn, _make_state())
    assert delete_state(conn, "run-1") is True
    assert read_state(conn, "run-1") is None


def test_delete_state_returns_false_when_absent(conn: sqlite3.Connection) -> None:
    assert delete_state(conn, "nope") is False


def test_order_preserved_in_completed_phase_ids(conn: sqlite3.Connection) -> None:
    state = _make_state(completed=("c", "a", "b"))
    upsert_state(conn, state)

    loaded = read_state(conn, "run-1")
    # No sorting: round-trip preserves insertion order exactly.
    assert loaded.completed_phase_ids == ("c", "a", "b")
