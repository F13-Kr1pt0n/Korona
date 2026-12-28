"""Tests for ``korona.storage.schema`` (P4-T01)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from korona.exceptions import StorageError
from korona.storage import schema as storage_schema
from korona.storage.schema import (
    DDL,
    SCHEMA_VERSION,
    get_schema_version,
    init_db,
)

EXPECTED_TABLES = {
    "scans",
    "plans",
    "runs",
    "phases",
    "audit_events",
    "run_state",
    "artifacts",
    "parsed_hosts",
    "parsed_ports",
}

EXPECTED_INDICES = {
    "idx_audit_run",
    "idx_runs_scan",
    "idx_phases_plan",
    "idx_parsed_hosts_run",
}


def _fresh_conn() -> sqlite3.Connection:
    return sqlite3.connect(":memory:")


def _table_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()
    return {r[0] for r in rows}


def _index_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'"
    ).fetchall()
    return {r[0] for r in rows}

def _view_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='view'"
    ).fetchall()
    return {r[0] for r in rows}


def test_init_db_fresh_sets_version_and_creates_all_tables() -> None:
    conn = _fresh_conn()
    init_db(conn)
    assert get_schema_version(conn) == SCHEMA_VERSION == 8
    tables = _table_names(conn)
    missing = EXPECTED_TABLES - tables
    assert not missing, f"missing tables after init_db: {missing}"
    columns = {row[1] for row in conn.execute("PRAGMA table_info(run_state)").fetchall()}
    assert "failed_phase_ids_json" in columns


def test_init_db_idempotent() -> None:
    conn = _fresh_conn()
    init_db(conn)
    tables_first = _table_names(conn)
    version_first = get_schema_version(conn)

    # Second call should be a no-op (no error, version unchanged).
    init_db(conn)
    assert get_schema_version(conn) == version_first == 8
    assert _table_names(conn) == tables_first


def test_init_db_rejects_newer_version() -> None:
    conn = _fresh_conn()
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    with pytest.raises(StorageError) as excinfo:
        init_db(conn)
    msg = str(excinfo.value)
    assert str(SCHEMA_VERSION) in msg
    assert str(SCHEMA_VERSION + 1) in msg


# v1 -> v6 is a supported ladder (adds idx_parsed_hosts_run, audit chain
# columns, failed-phase tracking, and run_state provenance columns). Verify the upgrade actually runs and bumps user_version to 6.
def test_init_db_v1_to_v6_ladder_adds_index_and_bumps_version() -> None:
    conn = _fresh_conn()
    # Simulate a legacy v1 DB: apply DDL but stamp the version as 1 and
    # drop the v2-only index.
    init_db(conn)
    conn.execute("DROP INDEX IF EXISTS idx_parsed_hosts_run")
    conn.execute("PRAGMA user_version = 1")
    assert get_schema_version(conn) == 1
    assert "idx_parsed_hosts_run" not in _index_names(conn)

    # Re-run init_db: the v1->v7 ladder should bump the version,
    # recreate the index, and add failed-phase tracking.
    init_db(conn)
    assert get_schema_version(conn) == 8
    assert "idx_parsed_hosts_run" in _index_names(conn)
    columns = {
        row[1] for row in conn.execute("PRAGMA table_info(run_state)").fetchall()
    }
    assert "failed_phase_ids_json" in columns


def test_init_db_rejects_unsupported_intermediate_version() -> None:
    # The migration ladder covers all currently supported historical versions.
    # intermediate must raise instead of silently no-opping.
    conn = _fresh_conn()
    pytest.skip("no unsupported intermediate exists at current SCHEMA_VERSION")
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION - 1}")
    with pytest.raises(StorageError) as excinfo:
        init_db(conn)
    assert "migration ladder" in str(excinfo.value)


def test_fk_runs_references_scans() -> None:
    conn = _fresh_conn()
    init_db(conn)
    conn.execute("PRAGMA foreign_keys = ON")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO runs (run_id, scan_id, outdir, started_utc) "
            "VALUES (?, ?, ?, ?)",
            ("run-1", "nonexistent-scan", "/tmp/out", "2026-05-24T00:00:00Z"),
        )


def test_fk_phases_references_plans() -> None:
    conn = _fresh_conn()
    init_db(conn)
    conn.execute("PRAGMA foreign_keys = ON")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO phases "
            "(plan_id, phase_id, phase_index, kind, name, engine, argv_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("nonexistent-plan", "phase-1", 0, "discovery", "p", "nmap", "[]"),
        )


def test_indices_present() -> None:
    conn = _fresh_conn()
    init_db(conn)
    assert _index_names(conn) == EXPECTED_INDICES


def test_get_schema_version_returns_zero_on_uninitialized() -> None:
    conn = _fresh_conn()
    assert get_schema_version(conn) == 0


def test_ddl_is_tuple_of_strings() -> None:
    # Sanity: the public DDL surface stays a tuple of statements, so
    # callers can iterate it without surprises.
    assert isinstance(DDL, tuple)
    assert all(isinstance(stmt, str) and stmt.strip() for stmt in DDL)


class _FlakyConn:
    """Thin wrapper that proxies to a real sqlite3.Connection but raises
    on the Nth CREATE TABLE to simulate a mid-DDL failure.
    """

    def __init__(self, inner: sqlite3.Connection, fail_on_create_n: int) -> None:
        self._inner = inner
        self._fail_on = fail_on_create_n
        self._create_count = 0

    @property
    def in_transaction(self) -> bool:
        return self._inner.in_transaction

    def execute(self, sql: str, *args, **kwargs):
        if sql.strip().upper().startswith("CREATE TABLE"):
            self._create_count += 1
            if self._create_count == self._fail_on:
                raise sqlite3.OperationalError("simulated DDL failure")
        return self._inner.execute(sql, *args, **kwargs)

    def commit(self) -> None:
        self._inner.commit()

    def rollback(self) -> None:
        self._inner.rollback()


def test_init_db_rolls_back_on_failure() -> None:
    """If any DDL statement fails, no tables and no version bump persist."""
    inner = _fresh_conn()
    flaky = _FlakyConn(inner, fail_on_create_n=2)

    with pytest.raises(StorageError):
        init_db(flaky)  # type: ignore[arg-type]

    # Inspect the real underlying connection.
    assert get_schema_version(inner) == 0
    assert _table_names(inner) & EXPECTED_TABLES == set()


def test_v_services_deduplicates_same_service_across_phases() -> None:
    conn = _fresh_conn()
    init_db(conn)
    assert "v_services" in _view_names(conn)

    conn.execute(
        "INSERT INTO scans (scan_id, plan_id, created_utc) VALUES (?, ?, ?)",
        ("scan-1", "plan-1", "2026-05-24T00:00:00Z"),
    )
    conn.execute(
        "INSERT INTO runs (run_id, scan_id, outdir, started_utc) VALUES (?, ?, ?, ?)",
        ("run-1", "scan-1", "/tmp/out", "2026-05-24T00:00:00Z"),
    )
    for phase_id in ("port_scan", "service_enum"):
        cur = conn.execute(
            """
            INSERT INTO parsed_hosts
                (run_id, phase_id, address, status, hostnames_json, os_fingerprint_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ("run-1", phase_id, "127.0.0.1", "up", "[]", None),
        )
        conn.execute(
            """
            INSERT INTO parsed_ports
                (host_rowid, port, proto, state, service, version, banner)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (cur.lastrowid, 80, "tcp", "open", "http", None, None),
        )

    assert conn.execute("SELECT COUNT(*) FROM parsed_ports").fetchone()[0] == 2
    rows = conn.execute(
        """
        SELECT run_id, host, port, proto, state, service, observed_phase_count
        FROM v_services
        WHERE run_id = ? AND host = ? AND port = ? AND proto = ?
        """,
        ("run-1", "127.0.0.1", 80, "tcp"),
    ).fetchall()
    assert len(rows) == 1
    assert rows[0] == ("run-1", "127.0.0.1", 80, "tcp", "open", "http", 2)


def test_engagements_table_and_scans_column_present():
    conn = sqlite3.connect(":memory:")
    init_db(conn)
    tables = {
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert "engagements" in tables
    scans_cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
    assert "engagement_id" in scans_cols
    assert SCHEMA_VERSION == 8


def test_migration_from_v6_adds_engagement_objects():
    conn = sqlite3.connect(":memory:")
    # Simulate a pre-engagement v6 DB: apply DDL, pin user_version=6, then drop
    # the engagement objects to emulate the true v6 shape.
    conn.execute("BEGIN")
    for stmt in DDL:
        conn.execute(stmt)
    conn.execute("PRAGMA user_version = 6")
    conn.commit()
    conn.execute("DROP TABLE engagements")
    conn.commit()

    init_db(conn)  # v6 -> 7
    tables = {
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert "engagements" in tables
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 8


def test_migration_v6_to_v7_alters_pre_engagement_scans_preserving_rows():
    """The real additive path: a genuine pre-engagement v6 DB.

    Unlike test_migration_from_v6_adds_engagement_objects (which applies the
    current full DDL — already containing scans.engagement_id — so the guarded
    ALTER never fires), this builds a scans table WITHOUT engagement_id and no
    engagements table. That is what actually ships to an existing operator DB,
    and it exercises the ``ALTER TABLE scans ADD COLUMN engagement_id`` branch.
    """
    conn = sqlite3.connect(":memory:")
    # Pre-engagement scans shape: identical to the current DDL minus the
    # engagement_id column. No engagements table exists.
    conn.execute(
        """
        CREATE TABLE scans (
            scan_id      TEXT PRIMARY KEY,
            plan_id      TEXT,
            created_utc  TEXT NOT NULL,
            operator_id  TEXT,
            context_json TEXT
        )
        """
    )
    conn.execute(
        "INSERT INTO scans (scan_id, plan_id, created_utc, operator_id) "
        "VALUES ('scan-1', 'plan-1', '2026-01-01T00:00:00Z', 'op-1')"
    )
    conn.execute("PRAGMA user_version = 6")
    conn.commit()

    # Preconditions the full-DDL simulation never establishes.
    pre_cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
    assert "engagement_id" not in pre_cols
    pre_tables = {
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert "engagements" not in pre_tables

    init_db(conn)  # v6 -> 7 via the real additive ALTER path

    tables = {
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert "engagements" in tables
    scans_cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
    assert "engagement_id" in scans_cols  # added via ALTER, not full DDL
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 8

    # No data loss on pre-existing rows; the new column defaults to NULL.
    row = conn.execute(
        "SELECT scan_id, plan_id, operator_id, engagement_id FROM scans"
    ).fetchone()
    assert tuple(row) == ("scan-1", "plan-1", "op-1", None)


def test_workspaces_table_present_and_version_8():
    import sqlite3

    from korona.storage import schema

    conn = sqlite3.connect(":memory:")
    schema.init_db(conn)
    tables = {
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert "workspaces" in tables
    assert schema.SCHEMA_VERSION == 8


def test_migration_from_v7_adds_workspaces():
    import sqlite3

    from korona.storage import schema

    conn = sqlite3.connect(":memory:")
    conn.execute("BEGIN")
    for stmt in schema.DDL:
        conn.execute(stmt)
    conn.execute("PRAGMA user_version = 7")
    conn.commit()
    conn.execute("DROP TABLE workspaces")  # emulate true v7 shape
    conn.commit()

    schema.init_db(conn)  # v7 -> 8
    tables = {
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert "workspaces" in tables
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 8


def test_operational_creation_failure_is_atomic_and_safe(tmp_path: Path, monkeypatch) -> None:
    from korona.storage.sqlite import connect

    db = tmp_path / "new.db"
    monkeypatch.setattr(storage_schema, "DDL", (*DDL[:2], "sentinel_bad_ddl"))
    with pytest.raises(StorageError) as exc, connect(db):
        pytest.fail("yielded a partially initialized database")
    assert list(tmp_path.iterdir()) == []
    assert "sentinel" not in str(exc.value).lower()
    assert exc.value.__context__ is exc.value.__cause__ is None


@pytest.mark.parametrize("stage", ["mid-ddl", "version"])
def test_fresh_file_failure_rolls_back_schema_not_reservation(tmp_path: Path, monkeypatch, stage):
    from contextlib import closing

    from korona.storage.sqlite import connect

    db = tmp_path / "sentinel-fresh.db"
    uri = db.as_uri() + "?mode=rw"
    original = sqlite3.connect
    opens = []
    trial_sql: list[str] = []
    disk_sql: list[str] = []
    injected = []
    handles = []
    stamp = f"PRAGMA user_version = {SCHEMA_VERSION}"
    target = DDL[2] if stage == "mid-ddl" else stamp

    class FailingFile(sqlite3.Connection):
        def execute(self, sql, *args, **kwargs):
            cursor = super().execute(sql, *args, **kwargs)
            if sql == target:
                assert self.in_transaction
                assert "scans" in _table_names(self)
                assert get_schema_version(self) == (0 if stage == "mid-ddl" else 8)
                injected.append(stage)
                raise sqlite3.OperationalError(f"sentinel: {db} {sql}")
            return cursor

    def open_fixture(name, *args, **kwargs):
        opens.append(str(name))
        if name == ":memory:":
            trial = original(name, *args, **kwargs)
            trial.set_trace_callback(trial_sql.append)
            return trial
        assert name == uri and trial_sql[-2:] == [stamp, "COMMIT"]
        disk = original(name, *args, factory=FailingFile, **kwargs)
        disk.set_trace_callback(disk_sql.append)
        handles.append(disk)
        return disk

    monkeypatch.setattr(sqlite3, "connect", open_fixture)
    with pytest.raises(StorageError) as exc, connect(db):
        pytest.fail("yielded after on-disk initialization failed")
    assert opens == [":memory:", uri]
    assert injected == [stage]
    assert disk_sql.count("BEGIN IMMEDIATE") == 1
    assert disk_sql[-1] == "ROLLBACK" and "COMMIT" not in disk_sql
    assert exc.value.__cause__ is exc.value.__context__ is None
    assert all(token not in repr(exc.value) for token in ("sentinel", str(db), "CREATE TABLE", "PRAGMA"))
    with pytest.raises(sqlite3.ProgrammingError):
        handles[0].execute("SELECT 1")

    # Only this failed, newly reserved synthetic file is reopened. mode=rw
    # cannot recreate it and make a missing file look like a clean rollback.
    assert db.is_file()
    with closing(original(uri, uri=True)) as reopened:
        assert get_schema_version(reopened) == 0
        assert reopened.execute("SELECT name FROM sqlite_schema").fetchall() == []


def test_operational_connect_never_dispatches_to_ladder(tmp_path: Path, monkeypatch) -> None:
    from korona.storage.sqlite import connect

    def forbidden(conn: sqlite3.Connection) -> None:
        pytest.fail("invoked historical migration entry point")

    monkeypatch.setattr(storage_schema, "init_db", forbidden)
    db = tmp_path / "independent.db"
    for path in (db, db, ":memory:"):
        with connect(path) as conn:
            assert get_schema_version(conn) == 8
            assert "workspaces" in _table_names(conn)
            assert _index_names(conn) == EXPECTED_INDICES
            assert _view_names(conn) == {"v_services"}
