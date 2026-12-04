"""Repository functions for scans, plans, phases, and runs (P4-T03).

These functions are thin SQL helpers over a caller-supplied
``sqlite3.Connection``. They never manage transactions; the caller owns
``BEGIN``/``COMMIT``/``ROLLBACK``.

Design notes:

- ``plan_id`` IS the plan hash (D004). We store ``plan_hash = plan.plan_id``.
- ``plan_json`` uses ``ScanPlan.model_dump_json()`` so the value round-trips
  via ``ScanPlan.model_validate_json`` (Pydantic handles tuples/aliases that
  a vanilla ``canonical_json`` round-trip would not).
- ``argv_json`` uses ``canonical_json`` so re-encoding a phase yields a
  byte-identical column value.
- ``insert_scan`` and ``insert_plan`` are idempotent via ``INSERT OR IGNORE``
  (re-running planning with the same inputs is a no-op). ``insert_phases``
  is idempotent via ``INSERT OR REPLACE`` keyed on ``(plan_id, phase_id)``.
- ``insert_run`` is a plain ``INSERT``; if ``scan_id`` is missing the FK
  raises ``IntegrityError`` and we let it propagate.
- ``mark_run_done`` raises ``StorageError`` if the target row does not
  exist (no silent no-op).
"""

from __future__ import annotations

import sqlite3
from typing import Any

from korona.core.models.scan import ScanPlan
from korona.exceptions import StorageError
from korona.utils.canonical import canonical_json


def insert_scan(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    plan_id: str | None,
    created_utc: str,
    operator_id: str | None = None,
    context: dict[str, Any] | None = None,
    engagement_id: str | None = None,
) -> None:
    """Insert a scans row. Idempotent on duplicate ``scan_id``."""
    context_json = canonical_json(context) if context is not None else None
    conn.execute(
        """
        INSERT OR IGNORE INTO scans
            (scan_id, plan_id, created_utc, operator_id, context_json, engagement_id)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (scan_id, plan_id, created_utc, operator_id, context_json, engagement_id),
    )


def insert_plan(
    conn: sqlite3.Connection,
    plan: ScanPlan,
    *,
    target_count: int,
    tcp_port_count: int,
    udp_port_count: int,
    created_utc: str,
) -> None:
    """Insert a plans row. Idempotent on duplicate ``plan_id`` (D004)."""
    plan_json = plan.model_dump_json()
    conn.execute(
        """
        INSERT OR IGNORE INTO plans
            (plan_id, plan_hash, plan_json,
             target_count, tcp_port_count, udp_port_count,
             created_utc)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            plan.plan_id,
            plan.plan_id,  # D004: plan_id IS the hash.
            plan_json,
            target_count,
            tcp_port_count,
            udp_port_count,
            created_utc,
        ),
    )


def insert_phases(conn: sqlite3.Connection, plan: ScanPlan) -> None:
    """Insert one row per phase. Idempotent via INSERT OR REPLACE."""
    for index, phase in enumerate(plan.phases):
        if not phase.commands:
            raise StorageError(f"phase {phase.id} has no commands")
        engine = phase.commands[0].engine.name
        argv_json = canonical_json([list(cmd.argv) for cmd in phase.commands])
        conn.execute(
            """
            INSERT OR REPLACE INTO phases
                (plan_id, phase_id, phase_index, kind, name, engine, argv_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                plan.plan_id,
                phase.id,
                index,
                phase.kind,
                phase.name,
                engine,
                argv_json,
            ),
        )


def insert_run(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    scan_id: str,
    outdir: str,
    started_utc: str,
) -> None:
    """Insert a runs row. Propagates FK ``IntegrityError`` if scan_id missing."""
    conn.execute(
        """
        INSERT INTO runs (run_id, scan_id, outdir, started_utc)
        VALUES (?, ?, ?, ?)
        """,
        (run_id, scan_id, outdir, started_utc),
    )


def mark_run_done(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    ended_utc: str,
    succeeded: bool,
    duration_ms: int,
) -> None:
    """Finalize a runs row. Raises ``StorageError`` if no such run_id."""
    cursor = conn.execute(
        """
        UPDATE runs
        SET ended_utc = ?, succeeded = ?, duration_ms = ?
        WHERE run_id = ?
        """,
        (ended_utc, 1 if succeeded else 0, duration_ms, run_id),
    )
    if cursor.rowcount == 0:
        raise StorageError(f"no run with run_id={run_id}")


def get_scan(conn: sqlite3.Connection, scan_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM scans WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()


def get_plan(conn: sqlite3.Connection, plan_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM plans WHERE plan_id = ?",
        (plan_id,),
    ).fetchone()


def get_run(conn: sqlite3.Connection, run_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM runs WHERE run_id = ?",
        (run_id,),
    ).fetchone()


def list_runs_for_scan(
    conn: sqlite3.Connection, scan_id: str
) -> list[sqlite3.Row]:
    return list(
        conn.execute(
            "SELECT * FROM runs WHERE scan_id = ? ORDER BY started_utc ASC",
            (scan_id,),
        ).fetchall()
    )


def get_phases(conn: sqlite3.Connection, plan_id: str) -> list[sqlite3.Row]:
    return list(
        conn.execute(
            """
            SELECT * FROM phases
            WHERE plan_id = ?
            ORDER BY phase_index ASC
            """,
            (plan_id,),
        ).fetchall()
    )


__all__ = [
    "insert_scan",
    "insert_plan",
    "insert_phases",
    "insert_run",
    "mark_run_done",
    "get_scan",
    "get_plan",
    "get_run",
    "list_runs_for_scan",
    "get_phases",
]
