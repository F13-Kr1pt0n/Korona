"""Audit event repository: SQLite mirror of the NDJSON events log (P4-T04).

Per D007, audit events are written to BOTH NDJSON and SQLite via a dual
sink. The NDJSON file remains the local tamper-evidence artifact; this repository
is the queryable mirror. The on-the-wire shape stored here must round-trip
1:1 with the NDJSON form, so we reuse ``event_to_dict`` to serialize.

These functions are thin SQL helpers over a caller-supplied
``sqlite3.Connection``. They never manage transactions; the caller owns
``BEGIN``/``COMMIT``/``ROLLBACK``.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from datetime import datetime

from korona.core.execution.events import event_to_dict
from korona.core.models.audit import AuditEvent
from korona.utils.canonical import canonical_json


def append_event(conn: sqlite3.Connection, event: AuditEvent) -> int:
    """Insert ``event`` into ``audit_events``; return the new ``rowid``.

    Serialization mirrors the NDJSON sink (``event_to_dict``) so the row
    is byte-identical to the NDJSON line for the same event.
    """
    data = event_to_dict(event)

    timestamp_utc = data["timestamp"]
    payload_json = canonical_json(data["payload"])

    # ``event_to_dict`` uses ``exclude_none=True``; when ``tags`` is the
    # default empty dict it may still appear (Field default_factory=dict
    # is not None). Treat both "missing" and "empty" as NULL in storage.
    tags = data.get("tags")
    tags_json = canonical_json(tags) if tags else None

    cursor = conn.execute(
        """
        INSERT INTO audit_events
            (schema_version, event_type, timestamp_utc,
             scan_id, run_id, seq, prev_hash, event_hash,
             payload_json, tags_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event.schema_version,
            event.event_type,
            timestamp_utc,
            event.scan_id,
            event.run_id,
            event.seq,
            event.prev_hash,
            event.event_hash,
            payload_json,
            tags_json,
        ),
    )
    rowid = cursor.lastrowid
    if rowid is None:
        raise RuntimeError("SQLite insert did not return a rowid")
    return rowid


def iter_events(conn: sqlite3.Connection, run_id: str) -> Iterator[AuditEvent]:
    """Yield ``AuditEvent`` rows for ``run_id`` in insertion order."""
    rows = conn.execute(
        "SELECT * FROM audit_events WHERE run_id = ? ORDER BY rowid ASC",
        (run_id,),
    )
    for row in rows:
        ts_text = row["timestamp_utc"]
        # ISO with 'Z' suffix -> aware UTC datetime.
        ts = datetime.fromisoformat(ts_text.replace("Z", "+00:00"))
        payload = json.loads(row["payload_json"])
        tags = json.loads(row["tags_json"]) if row["tags_json"] is not None else {}

        yield AuditEvent.model_validate(
            {
                "schema_version": row["schema_version"],
                "event_type": row["event_type"],
                "timestamp": ts,
                "scan_id": row["scan_id"],
                "run_id": row["run_id"],
                "seq": row["seq"],
                "prev_hash": row["prev_hash"],
                "event_hash": row["event_hash"],
                "operator": None,
                "context": None,
                "tags": tags,
                "payload": payload,
            }
        )


def count_events(conn: sqlite3.Connection, run_id: str) -> int:
    """Return the number of audit events stored for ``run_id``."""
    row = conn.execute(
        "SELECT COUNT(*) FROM audit_events WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    return int(row[0])


def list_event_types(conn: sqlite3.Connection, run_id: str) -> list[str]:
    """Return the event_type strings for ``run_id`` in insertion order."""
    rows = conn.execute(
        "SELECT event_type FROM audit_events WHERE run_id = ? ORDER BY rowid ASC",
        (run_id,),
    ).fetchall()
    return [r[0] for r in rows]


__all__ = [
    "append_event",
    "iter_events",
    "count_events",
    "list_event_types",
]
