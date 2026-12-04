"""Repository for the workspace registry.

Maturity: Deferred — retained CRUD foundation for a future workspace/team
lane. No supported public workspace CLI is exposed in 0.1.0rc1. Thin SQL
over a caller-supplied connection; the caller owns the transaction.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime

from korona.core.models.workspace import Workspace
from korona.exceptions import StorageError


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def insert_workspace(conn: sqlite3.Connection, workspace: Workspace) -> None:
    """Insert one workspace. Raises StorageError on duplicate id."""
    try:
        conn.execute(
            """
            INSERT INTO workspaces (
                workspace_id, name, slug, status, created_utc, archived_utc, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                workspace.workspace_id,
                workspace.name,
                workspace.slug,
                workspace.status,
                _iso(workspace.created_utc),
                _iso(workspace.archived_utc),
                workspace.notes,
            ),
        )
    except sqlite3.IntegrityError as exc:
        raise StorageError(
            f"workspace {workspace.workspace_id!r} already exists"
        ) from exc


def _row_to_workspace(row: sqlite3.Row) -> Workspace:
    return Workspace(
        workspace_id=row["workspace_id"],
        name=row["name"],
        slug=row["slug"],
        status=row["status"],
        created_utc=row["created_utc"],
        archived_utc=row["archived_utc"],
        notes=row["notes"],
    )


def get_workspace(conn: sqlite3.Connection, workspace_id: str) -> Workspace | None:
    row = conn.execute(
        "SELECT * FROM workspaces WHERE workspace_id = ?", (workspace_id,)
    ).fetchone()
    return _row_to_workspace(row) if row is not None else None


def list_workspaces(conn: sqlite3.Connection) -> list[Workspace]:
    rows = conn.execute(
        "SELECT * FROM workspaces ORDER BY created_utc DESC, workspace_id DESC"
    ).fetchall()
    return [_row_to_workspace(r) for r in rows]


def set_status(
    conn: sqlite3.Connection,
    workspace_id: str,
    status: str,
    archived_utc: str | None,
) -> bool:
    cur = conn.execute(
        "UPDATE workspaces SET status = ?, archived_utc = ? WHERE workspace_id = ?",
        (status, archived_utc, workspace_id),
    )
    return cur.rowcount > 0


__all__ = ["insert_workspace", "get_workspace", "list_workspaces", "set_status"]
