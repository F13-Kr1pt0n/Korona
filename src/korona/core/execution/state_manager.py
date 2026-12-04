"""Per-run state persistence for resume/checkpointing.

P3-T08. The orchestrator writes RunState after every PHASE_DONE so a
``korona resume`` (P5) can skip already-completed phases. Sub-command
checkpointing is intentionally out of scope here — phase-level
granularity is enough for the common case (a phase usually runs one
engine invocation).

P4-T06. When a SQLite ``conn`` is supplied, ``write_state`` dual-writes
to the ``run_state`` table (canonical per D008) after the JSON write,
and ``read_state`` prefers the DB row over the on-disk JSON. The JSON
artifact is retained for one release as a compat mirror; if the DB
write fails it is downgraded to a ``RuntimeWarning`` so the JSON path
still succeeds.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from korona.core.execution.degradation import record_degradation
from korona.core.execution.paths import state_path
from korona.core.models.engine import EngineProvenance, EngineValidationSnapshot


class RunState(BaseModel):
    """A frozen snapshot of run progress."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    run_id: str
    plan_id: str
    completed_phase_ids: tuple[str, ...] = ()
    failed_phase_ids: tuple[str, ...] = ()
    started_utc: str
    updated_utc: str
    planned_engine_provenance: dict[str, EngineProvenance] = Field(default_factory=dict)
    preflight_validations: dict[str, EngineValidationSnapshot] = Field(default_factory=dict)
    engine_mismatches: dict[str, str] = Field(default_factory=dict)


def write_state(
    outdir: Path,
    state: RunState,
    *,
    conn: sqlite3.Connection | None = None,
) -> Path:
    """Write ``state`` to ``{outdir}/runs/{run_id}/state.json`` atomically.

    If ``conn`` is provided, also upserts the state into the SQLite
    ``run_state`` table after the JSON write succeeds. A failure in the
    DB write is downgraded to a ``RuntimeWarning`` — the JSON file is
    the back-compat artifact and must not fail the write.

    Returns the JSON path written to.
    """
    target = state_path(outdir, state.run_id)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(
        json.dumps(state.model_dump(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    tmp.replace(target)

    if conn is not None:
        # Local import to avoid a circular import: run_state_repo imports
        # RunState from this module.
        from korona.storage.repositories import run_state_repo

        try:
            run_state_repo.upsert_state(conn, state)
        except Exception as exc:  # noqa: BLE001 — downgrade to a warning
            record_degradation(
                "run_state_dual_write",
                state.run_id,
                f"dual-write to SQLite failed for run_id={state.run_id}: {exc}",
            )

    return target


def read_state(
    outdir: Path,
    run_id: str,
    *,
    conn: sqlite3.Connection | None = None,
) -> RunState | None:
    """Read RunState, preferring the DB row when ``conn`` is supplied.

    When ``conn`` is None, reads only the on-disk JSON. When ``conn`` is
    supplied, the SQLite row is canonical (D008): if present it is
    returned directly; otherwise the JSON file (if any) is the fallback.
    Returns ``None`` if neither source has a record.
    """
    if conn is not None:
        from korona.storage.repositories import run_state_repo

        db_state = run_state_repo.read_state(conn, run_id)
        if db_state is not None:
            return db_state

    target = state_path(outdir, run_id)
    if not target.exists():
        return None
    data = json.loads(target.read_text(encoding="utf-8"))
    return RunState.model_validate(data)


def is_phase_completed(state: RunState | None, phase_id: str) -> bool:
    """True iff ``state`` records ``phase_id`` as completed."""
    if state is None:
        return False
    return phase_id in state.completed_phase_ids


def record_phase_completion(state: RunState, phase_id: str) -> RunState:
    """Return a new RunState with ``phase_id`` appended (deduplicated)."""
    failed = tuple(pid for pid in state.failed_phase_ids if pid != phase_id)
    if phase_id in state.completed_phase_ids:
        return state.model_copy(
            update={"failed_phase_ids": failed, "updated_utc": _iso_now()},
        )
    return state.model_copy(
        update={
            "completed_phase_ids": state.completed_phase_ids + (phase_id,),
            "failed_phase_ids": failed,
            "updated_utc": _iso_now(),
        }
    )


def record_phase_failure(state: RunState, phase_id: str) -> RunState:
    """Return a new RunState with ``phase_id`` recorded as failed."""
    if phase_id in state.failed_phase_ids:
        return state.model_copy(update={"updated_utc": _iso_now()})
    return state.model_copy(
        update={
            "failed_phase_ids": state.failed_phase_ids + (phase_id,),
            "updated_utc": _iso_now(),
        }
    )


def persist_phase_completion(
    outdir: Path,
    state: RunState,
    phase_id: str,
    *,
    conn: sqlite3.Connection | None = None,
) -> RunState:
    """Record ``phase_id`` as completed and persist the new state.

    Convenience wrapper that combines :func:`record_phase_completion`
    (pure model transform) with :func:`write_state` (JSON + optional DB
    dual-write). Returns the new ``RunState``.
    """
    new_state = record_phase_completion(state, phase_id)
    write_state(outdir, new_state, conn=conn)
    return new_state


def persist_phase_failure(
    outdir: Path,
    state: RunState,
    phase_id: str,
    *,
    conn: sqlite3.Connection | None = None,
) -> RunState:
    """Record ``phase_id`` as failed and persist the new state."""
    new_state = record_phase_failure(state, phase_id)
    write_state(outdir, new_state, conn=conn)
    return new_state


def _iso_now() -> str:
    text = datetime.now(UTC).isoformat(timespec="milliseconds")
    if text.endswith("+00:00"):
        text = text.replace("+00:00", "Z")
    return text


__all__ = [
    "RunState",
    "write_state",
    "read_state",
    "is_phase_completed",
    "record_phase_completion",
    "record_phase_failure",
    "persist_phase_completion",
    "persist_phase_failure",
]
