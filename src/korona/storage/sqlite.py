"""SQLite connection wrapper for the Korona storage layer (P4-T02).

Public surface:

- :func:`connect` — context manager that opens (or creates) a SQLite DB
  at the given path, applies WAL/FK/busy-timeout pragmas, ensures the v1
  schema is initialized, and yields a :class:`sqlite3.Connection`.
- :func:`tx` — context manager wrapping ``BEGIN IMMEDIATE`` / ``COMMIT``
  / ``ROLLBACK``. Refuses nested transactions.
- :func:`dumps` — canonical JSON serializer (delegates to
  :func:`korona.utils.canonical.canonical_json`).
- :func:`loads` — :func:`json.loads` shim.

Pragmas applied here (not in ``schema.py``):

- ``journal_mode = WAL`` (best-effort; ``:memory:`` DBs report ``memory``
  and that's fine)
- ``foreign_keys = ON``
- ``busy_timeout = 5000``

The orchestrator owns ``outdir`` creation. :func:`connect` will refuse to
open a DB whose parent directory does not exist.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from korona.exceptions import StorageError
from korona.storage import schema
from korona.utils.canonical import canonical_json


@contextmanager
def connect(path: Path | str) -> Iterator[sqlite3.Connection]:
    """Open a SQLite DB at ``path`` with Korona's pragmas + schema applied.

    On normal exit the connection is closed. If an exception escapes the
    ``with`` block, a best-effort ``rollback()`` runs before close and the
    original exception is re-raised.

    Raises:
        StorageError: if the parent directory of ``path`` does not exist.
    """
    db_path = Path(path)
    parent = db_path.parent
    # Allow zero-length parent (e.g. "korona.db" in cwd) — treat as ".".
    parent_to_check = parent if str(parent) not in ("", ".") else Path(".")
    if not parent_to_check.exists():
        raise StorageError(f"outdir does not exist: {parent}")

    conn = sqlite3.connect(str(db_path), isolation_level=None, detect_types=0)
    conn.row_factory = sqlite3.Row

    try:
        # WAL — best-effort. On :memory: DBs SQLite returns 'memory'; we
        # don't treat that as an error so tests using in-memory DBs work.
        conn.execute("PRAGMA journal_mode = WAL").fetchone()
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        schema.init_db(conn)
    except Exception:
        # Pragma/schema setup blew up — don't leak the connection.
        with suppress(Exception):
            conn.close()
        raise

    try:
        yield conn
    except Exception:
        with suppress(Exception):
            conn.rollback()
        raise
    finally:
        with suppress(Exception):
            conn.close()


@contextmanager
def tx(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a ``BEGIN IMMEDIATE`` transaction on ``conn``.

    Commits on normal exit, rolls back on exception (and re-raises).
    Refuses to start a nested transaction.

    Raises:
        StorageError: if ``conn`` is already inside a transaction.
    """
    if conn.in_transaction:
        raise StorageError("nested transactions not supported")

    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except Exception:
        with suppress(Exception):
            conn.rollback()
        raise
    else:
        conn.commit()


def dumps(value: Any) -> str:
    """Serialize ``value`` to canonical JSON (sorted keys, no whitespace)."""
    return canonical_json(value)


def loads(text: str) -> Any:
    """Deserialize ``text`` as JSON."""
    return json.loads(text)


__all__ = ["connect", "tx", "dumps", "loads"]
