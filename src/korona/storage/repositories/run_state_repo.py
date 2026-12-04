"""Run-state repository (SQLite canonical store for resume checkpoints).

P4-T05. After P4, this table is the canonical source for run progress;
``state.json`` is kept as a compat mirror for one release (D008).

Repository functions never manage transactions; the caller (orchestrator
or test) owns commit/rollback.
"""

from __future__ import annotations

import json
import sqlite3

from korona.core.execution.state_manager import RunState, _iso_now
from korona.exceptions import StorageError


def upsert_state(conn: sqlite3.Connection, state: RunState) -> None:
    """Insert-or-replace a ``RunState`` row keyed by ``run_id``.

    Serializes ``completed_phase_ids`` as a JSON list (preserving order).
    """
    conn.execute(
        "INSERT OR REPLACE INTO run_state "
        "(run_id, scan_id, plan_id, completed_phase_ids_json, "
        "failed_phase_ids_json, started_utc, updated_utc, "
        "planned_engine_provenance_json, preflight_validations_json, engine_mismatches_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            state.run_id,
            state.scan_id,
            state.plan_id,
            json.dumps(list(state.completed_phase_ids)),
            json.dumps(list(state.failed_phase_ids)),
            state.started_utc,
            state.updated_utc,
            json.dumps(
                {
                    key: value.model_dump(mode="json")
                    for key, value in state.planned_engine_provenance.items()
                },
                sort_keys=True,
            ),
            json.dumps(
                {
                    key: value.model_dump(mode="json")
                    for key, value in state.preflight_validations.items()
                },
                sort_keys=True,
            ),
            json.dumps(state.engine_mismatches, sort_keys=True),
        ),
    )


def read_state(conn: sqlite3.Connection, run_id: str) -> RunState | None:
    """Return the ``RunState`` for ``run_id``, or ``None`` if absent."""
    row = conn.execute(
        "SELECT run_id, scan_id, plan_id, completed_phase_ids_json, failed_phase_ids_json, "
        "started_utc, updated_utc, planned_engine_provenance_json, "
        "preflight_validations_json, engine_mismatches_json "
        "FROM run_state WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if row is None:
        return None
    return RunState(
        run_id=row["run_id"],
        scan_id=row["scan_id"],
        plan_id=row["plan_id"],
        completed_phase_ids=tuple(json.loads(row["completed_phase_ids_json"])),
        failed_phase_ids=tuple(json.loads(row["failed_phase_ids_json"] or "[]")),
        started_utc=row["started_utc"],
        updated_utc=row["updated_utc"],
        planned_engine_provenance=json.loads(row["planned_engine_provenance_json"] or "{}"),
        preflight_validations=json.loads(row["preflight_validations_json"] or "{}"),
        engine_mismatches=json.loads(row["engine_mismatches_json"] or "{}"),
    )


def record_phase_completion(
    conn: sqlite3.Connection, *, run_id: str, phase_id: str
) -> RunState:
    """Append ``phase_id`` to the run's completed set and bump ``updated_utc``.

    Idempotent: re-recording the same phase only bumps the timestamp.
    Also clears the phase from ``failed_phase_ids`` when present.
    Raises ``StorageError`` if no row exists for ``run_id``.
    """
    state = read_state(conn, run_id)
    if state is None:
        raise StorageError(f"no run_state for run_id={run_id}")

    failed = tuple(pid for pid in state.failed_phase_ids if pid != phase_id)
    if phase_id in state.completed_phase_ids:
        new_state = state.model_copy(
            update={"failed_phase_ids": failed, "updated_utc": _iso_now()}
        )
    else:
        new_state = state.model_copy(
            update={
                "completed_phase_ids": state.completed_phase_ids + (phase_id,),
                "failed_phase_ids": failed,
                "updated_utc": _iso_now(),
            }
        )
    upsert_state(conn, new_state)
    return new_state


def record_phase_failure(
    conn: sqlite3.Connection, *, run_id: str, phase_id: str
) -> RunState:
    """Append ``phase_id`` to the run's failed set and bump ``updated_utc``."""
    state = read_state(conn, run_id)
    if state is None:
        raise StorageError(f"no run_state for run_id={run_id}")

    if phase_id in state.failed_phase_ids:
        new_state = state.model_copy(update={"updated_utc": _iso_now()})
    else:
        new_state = state.model_copy(
            update={
                "failed_phase_ids": state.failed_phase_ids + (phase_id,),
                "updated_utc": _iso_now(),
            }
        )
    upsert_state(conn, new_state)
    return new_state


def delete_state(conn: sqlite3.Connection, run_id: str) -> bool:
    """Delete the run_state row for ``run_id``. Returns True iff a row was deleted."""
    cursor = conn.execute("DELETE FROM run_state WHERE run_id = ?", (run_id,))
    return cursor.rowcount > 0


__all__ = [
    "upsert_state",
    "read_state",
    "record_phase_completion",
    "record_phase_failure",
    "delete_state",
]
