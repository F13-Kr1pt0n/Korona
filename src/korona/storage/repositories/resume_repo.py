"""Resume repository: query interrupted runs from the SQLite storage layer.

P5-T03. Public surface:

- ``find_interrupted_runs(conn)``          →  list[sqlite3.Row] (ended_utc IS NULL)
- ``get_run_with_state(conn, run_id)``     →  tuple[Row, RunState] | None
"""

from __future__ import annotations

import sqlite3

from korona.core.execution.state_manager import RunState
from korona.storage.repositories import run_state_repo


def find_interrupted_runs(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Return runs where ended_utc IS NULL, ordered most-recent first."""
    rows = conn.execute(
        "SELECT * FROM runs WHERE ended_utc IS NULL ORDER BY started_utc DESC"
    ).fetchall()
    return list(rows)


def get_run_with_state(
    conn: sqlite3.Connection,
    run_id: str,
) -> tuple[sqlite3.Row, RunState] | None:
    """Return (runs row, RunState) for run_id, or None if either is missing."""
    row = conn.execute(
        "SELECT * FROM runs WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if row is None:
        return None

    state = run_state_repo.read_state(conn, run_id)
    if state is None:
        return None

    return (row, state)


__all__ = [
    "find_interrupted_runs",
    "get_run_with_state",
]
