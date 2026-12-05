"""Tests for ``korona.storage.sqlite`` (P4-T02).

Covers ``connect`` (pragmas, schema init, parent-dir guard, rollback-on-
exception, idempotent reopen), ``tx`` (commit/rollback/no-nesting), and
the ``dumps``/``loads`` JSON helpers.

WAL is a file-level journal mode, so tests use ``tmp_path`` for real
DB files rather than ``:memory:``.
"""

from __future__ import annotations

import sqlite3

import pytest

from korona.exceptions import StorageError
from korona.storage import StorageError as ReexportedStorageError
from korona.storage.schema import get_schema_version
from korona.storage.sqlite import connect, dumps, loads, tx

EXPECTED_SPOT_CHECK_TABLES = {"scans", "audit_events", "run_state"}


def _table_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()
    return {r[0] for r in rows}


def test_storage_error_reexported_from_package() -> None:
    # Sanity: the StorageError symbol exposed via ``korona.storage`` is
    # the same class raised by this module.
    assert ReexportedStorageError is StorageError


def test_connect_creates_db_and_applies_schema(tmp_path) -> None:
    db = tmp_path / "korona.db"
    with connect(db) as conn:
        assert get_schema_version(conn) == 9
        tables = _table_names(conn)
        assert EXPECTED_SPOT_CHECK_TABLES.issubset(tables)
    assert db.exists()


def test_connect_wal_mode_active(tmp_path) -> None:
    db = tmp_path / "korona.db"
    with connect(db) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode == "wal"


def test_connect_foreign_keys_enforced(tmp_path) -> None:
    db = tmp_path / "korona.db"
    with connect(db) as conn, pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO runs (run_id, scan_id, outdir, started_utc) "
            "VALUES (?, ?, ?, ?)",
            ("run-1", "missing-scan", "/tmp/out", "2026-05-24T00:00:00Z"),
        )


def test_connect_busy_timeout_applied(tmp_path) -> None:
    db = tmp_path / "korona.db"
    with connect(db) as conn:
        timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        assert timeout == 5000


def test_connect_rejects_missing_parent_dir() -> None:
    with pytest.raises(StorageError) as excinfo, connect("/no/such/dir/x.db"):
        pass
    assert "outdir does not exist" in str(excinfo.value)


def test_connect_reopen_does_not_reinit(tmp_path) -> None:
    db = tmp_path / "korona.db"
    with connect(db) as conn:
        assert get_schema_version(conn) == 9
        tables_first = _table_names(conn)

    # Reopen the same file; init_db is idempotent so version + tables stay.
    with connect(db) as conn:
        assert get_schema_version(conn) == 9
        assert _table_names(conn) == tables_first


def test_tx_commits_on_success(tmp_path) -> None:
    db = tmp_path / "korona.db"
    with connect(db) as conn:
        with tx(conn):
            conn.execute(
                "INSERT INTO scans (scan_id, created_utc) VALUES (?, ?)",
                ("scan-1", "2026-05-24T00:00:00Z"),
            )
        row = conn.execute(
            "SELECT scan_id FROM scans WHERE scan_id = ?", ("scan-1",)
        ).fetchone()
        assert row is not None
        assert row["scan_id"] == "scan-1"


def test_tx_rolls_back_on_exception(tmp_path) -> None:
    db = tmp_path / "korona.db"
    with connect(db) as conn:
        with pytest.raises(RuntimeError, match="boom"), tx(conn):
            conn.execute(
                "INSERT INTO scans (scan_id, created_utc) VALUES (?, ?)",
                ("scan-2", "2026-05-24T00:00:00Z"),
            )
            raise RuntimeError("boom")

        rows = conn.execute("SELECT COUNT(*) FROM scans").fetchone()
        assert rows[0] == 0


def test_tx_refuses_nested(tmp_path) -> None:
    db = tmp_path / "korona.db"
    with connect(db) as conn:
        conn.execute("BEGIN")
        try:
            assert conn.in_transaction
            with pytest.raises(StorageError, match="nested transactions"), tx(conn):
                pass
        finally:
            conn.rollback()


def test_dumps_loads_roundtrip() -> None:
    original = {"b": 1, "a": [2, 3]}
    encoded = dumps(original)
    # Canonical JSON: sorted keys, no whitespace.
    assert encoded == '{"a":[2,3],"b":1}'
    assert loads(encoded) == original


def test_connect_rollback_on_exception_in_with(tmp_path) -> None:
    """An exception inside the ``connect`` ``with`` block triggers a
    best-effort rollback, the connection is closed, and the original
    exception propagates unchanged."""
    db = tmp_path / "korona.db"

    with pytest.raises(RuntimeError, match="kaboom"), connect(db) as conn:
        conn.execute("BEGIN")
        conn.execute(
            "INSERT INTO scans (scan_id, created_utc) VALUES (?, ?)",
            ("scan-x", "2026-05-24T00:00:00Z"),
        )
        assert conn.in_transaction
        raise RuntimeError("kaboom")

    # Connection should be closed — operations raise ProgrammingError.
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")

    # And the rolled-back insert must not have persisted.
    with connect(db) as conn2:
        row = conn2.execute(
            "SELECT scan_id FROM scans WHERE scan_id = ?", ("scan-x",)
        ).fetchone()
        assert row is None
