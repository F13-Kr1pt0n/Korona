"""Repository for the workspace engagement registry.

Maturity: Shipped — CRUD for the ``engagements`` table that backs the
``korona engagement`` command and the engagement policy gate.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime

from korona.core.models.engagement import Engagement
from korona.exceptions import StorageError
from korona.utils.canonical import canonical_json


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def insert_engagement(conn: sqlite3.Connection, engagement: Engagement) -> None:
    """Insert one engagement. Raises StorageError on duplicate id."""
    try:
        conn.execute(
            """
            INSERT INTO engagements (
                engagement_id, name, operator_id, operator_name,
                approved_scope_json, window_start_utc, window_end_utc,
                operation_kind, status, created_utc, closed_utc, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement.engagement_id,
                engagement.name,
                engagement.operator_id,
                engagement.operator_name,
                canonical_json(list(engagement.approved_scope)),
                _iso(engagement.window_start),
                _iso(engagement.window_end),
                engagement.operation_kind,
                engagement.status,
                _iso(engagement.created_utc),
                _iso(engagement.closed_utc),
                engagement.notes,
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise StorageError(
            f"engagement {engagement.engagement_id!r} already exists"
        ) from exc


def _row_to_engagement(row: sqlite3.Row) -> Engagement:
    return Engagement(
        engagement_id=row["engagement_id"],
        name=row["name"],
        operator_id=row["operator_id"],
        operator_name=row["operator_name"],
        approved_scope=json.loads(row["approved_scope_json"]),
        window_start=row["window_start_utc"],
        window_end=row["window_end_utc"],
        operation_kind=row["operation_kind"],
        status=row["status"],
        created_utc=row["created_utc"],
        closed_utc=row["closed_utc"],
        notes=row["notes"],
    )


def get_engagement(
    conn: sqlite3.Connection, engagement_id: str
) -> Engagement | None:
    row = conn.execute(
        "SELECT * FROM engagements WHERE engagement_id = ?", (engagement_id,)
    ).fetchone()
    return _row_to_engagement(row) if row is not None else None


def list_engagements(conn: sqlite3.Connection) -> list[Engagement]:
    rows = conn.execute(
        "SELECT * FROM engagements ORDER BY created_utc DESC, engagement_id DESC"
    ).fetchall()
    return [_row_to_engagement(r) for r in rows]


def set_status(
    conn: sqlite3.Connection,
    engagement_id: str,
    status: str,
    closed_utc: str | None,
) -> bool:
    cur = conn.execute(
        "UPDATE engagements SET status = ?, closed_utc = ? WHERE engagement_id = ?",
        (status, closed_utc, engagement_id),
    )
    return cur.rowcount > 0


__all__ = [
    "insert_engagement",
    "get_engagement",
    "list_engagements",
    "set_status",
]
