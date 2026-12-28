"""Tests for ``korona.storage.sqlite`` (P4-T02).

Covers ``connect`` (pragmas, schema init, parent-dir guard, rollback-on-
exception, idempotent reopen), ``tx`` (commit/rollback/no-nesting), and
the ``dumps``/``loads`` JSON helpers.

WAL is a file-level journal mode, so tests use ``tmp_path`` for real
DB files rather than ``:memory:``.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import ExitStack, closing
from pathlib import Path

import pytest

from korona.exceptions import StorageError
from korona.storage import StorageError as ReexportedStorageError
from korona.storage import compatibility, schema, sqlite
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
        assert get_schema_version(conn) == 8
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
        assert get_schema_version(conn) == 8
        tables_first = _table_names(conn)

    # Reopen the same file; init_db is idempotent so version + tables stay.
    with connect(db) as conn:
        assert get_schema_version(conn) == 8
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


def test_closed_wal_retains_records_and_connection_settings(tmp_path):
    db = tmp_path / "wal ?%# test.db"
    with connect(db) as conn, tx(conn):
        conn.execute("INSERT INTO scans(scan_id, created_utc) VALUES ('one', 'synthetic')")
    assert list(tmp_path.iterdir()) == [db]
    with connect(db) as reopened:
        assert reopened.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert reopened.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert reopened.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        assert reopened.execute("SELECT scan_id FROM scans").fetchone()["scan_id"] == "one"
        with pytest.raises(sqlite3.IntegrityError), tx(reopened):
            reopened.execute("INSERT INTO parsed_hosts(run_id, phase_id, address) VALUES ('absent', 'p', 'test')")
    assert list(tmp_path.iterdir()) == [db]


def test_records_grow_past_memory_threshold_and_reopen(tmp_path, monkeypatch):
    db = tmp_path / "growing.db"
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("KORONA_SNAPSHOT_DIR", str(root))
    limit = sqlite._MAX_SNAPSHOT_BYTES
    assert limit == 128 * 1024 * 1024
    # This integration test uses the real path walk and Linux mount metadata.
    # Check the runner independently: a product refusal is not a skip signal.
    device = root.stat().st_dev
    number = f"{os.major(device)}:{os.minor(device)}"
    with Path("/proc/self/mountinfo").open(encoding="ascii", errors="surrogateescape") as mounts:
        filesystems = {
            line.split(" - ", 1)[1].split()[0] for line in mounts if line.split()[2] == number
        }
    assert filesystems
    unsafe_outer = any(
        info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022
        for info in (path.stat() for path in tmp_path.parents)
    )
    if unsafe_outer or filesystems.isdisjoint({"ext4", "xfs"}):
        with pytest.raises(StorageError, match="KORONA_SNAPSHOT_DIR"), ExitStack() as stack:
            sqlite._snapshot_root(stack)
        assert not list(root.iterdir())
        pytest.skip("real growth requires trusted pytest ancestors and a local ext4/xfs mount")
    with connect(db) as conn:
        conn.execute("INSERT INTO scans(scan_id, created_utc) VALUES ('seed', 'synthetic')")
        conn.execute("INSERT INTO runs(run_id, scan_id, outdir, started_utc) VALUES ('r','seed','d','t')")
    assert db.stat().st_size < limit
    original = sqlite3.connect
    inspect_memory = compatibility.inspect_snapshot
    stages = []
    writes = []
    write = os.write
    trace = []

    def bounded(fd, data):
        assert len(data) <= 1024 * 1024
        writes.append(len(data))
        return write(fd, data)

    def memory(image):
        stages.append("memory")
        return inspect_memory(image)

    def record(name, *args, **kwargs):
        if name == db.as_uri() + "?mode=rw":
            assert not list(root.iterdir())
            stages.append("live")
        elif name != ":memory:":
            image, = root.glob("kr-*/image")
            assert name == image.as_uri() + "?mode=ro&immutable=1"
            assert image.stat().st_size == db.stat().st_size
            with image.open("rb") as snap, db.open("rb") as source:
                assert snap.read(20)[18:] == b"\x01\x01"
                assert source.read(20)[18:] == b"\x02\x02"
            stages.append("disk")
            snapshot = original(name, *args, **kwargs)
            snapshot.set_trace_callback(trace.append)
            return snapshot
        return original(name, *args, **kwargs)

    monkeypatch.setattr(compatibility, "inspect_snapshot", memory)
    monkeypatch.setattr(sqlite3, "connect", record)
    with connect(db) as conn:
        assert stages == ["memory", "live"]
        # Small transactions keep WAL growth bounded. No large Python payloads.
        for batch in range(16):
            with tx(conn):
                conn.executemany(
                    "INSERT INTO scans(scan_id, created_utc, context_json) "
                    "VALUES (?, 'synthetic', '\"' || hex(zeroblob(524287)) || '\"')",
                    [(f"{batch}-{row}",) for row in range(8)],
                )
    assert db.stat().st_size > limit
    assert set(tmp_path.iterdir()) == {db, root}
    monkeypatch.setattr(os, "write", bounded)
    with connect(db) as reopened:
        assert stages == ["memory", "live", "disk", "live"]
        assert sum(writes) == db.stat().st_size
        statements = [sql.lower().replace(" ", "") for sql in trace]
        for pragma in ("mmap_size=0", "cache_size=-", "trusted_schema=off", "query_only=on", "integrity_check(1)", "foreign_key_check"):
            assert any(sql.startswith("pragma" + pragma) for sql in statements)
        assert reopened.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert reopened.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert reopened.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert reopened.execute("PRAGMA foreign_key_check").fetchone() is None
        assert reopened.execute("SELECT scan_id FROM runs WHERE run_id='r'").fetchone()[0] == "seed"
        assert reopened.execute("SELECT count(*) FROM scans WHERE length(context_json)=1048576").fetchone()[0] == 128
        with pytest.raises(sqlite3.IntegrityError):
            reopened.execute("DELETE FROM scans WHERE scan_id='seed'")
    assert set(tmp_path.iterdir()) == {db, root}
    assert not list(root.iterdir())


def _files(directory: Path) -> dict[str, bytes]:
    return {f.name: f.read_bytes() for f in directory.iterdir()}


def test_exclusive_create_loses_race_without_initialization(tmp_path, monkeypatch):
    db = tmp_path / "race.db"
    original = os.open
    competitor = b"sentinel"

    def create_first(path, flags, *args, **kwargs):
        if Path(path) == db and flags & os.O_CREAT:
            db.write_bytes(competitor)
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", create_first)
    with pytest.raises(StorageError), connect(db):
        pytest.fail("exclusive create required")
    assert _files(tmp_path) == {db.name: competitor}


@pytest.mark.parametrize("fresh", [False, True])
@pytest.mark.parametrize("change", ["remove", "replace", "overwrite", "wal", "shm", "journal"])
def test_change_at_sqlite_open_before_first_statement(tmp_path, monkeypatch, change, fresh):
    db = tmp_path / "race.db"
    if not fresh:
        with closing(sqlite3.connect(db)) as fixture:
            schema.init_db(fixture)
    expected = None
    statements = []
    original = sqlite3.connect

    def interrupt(name, *args, **kwargs):
        nonlocal expected
        if str(name) not in (str(db), db.as_uri() + "?mode=rw"):
            return original(name, *args, **kwargs)
        if change == "remove":
            db.unlink(missing_ok=True)
            expected = _files(tmp_path)
        conn = original(name, *args, **kwargs)
        conn.set_trace_callback(statements.append)
        if change == "replace":
            db.rename(tmp_path / "prior.db")
            db.write_bytes(b"replacement")
        elif change == "overwrite":
            db.write_bytes(b"sentinel")
        elif change != "remove":
            Path(f"{db}-{change}").write_bytes(b"sentinel")
        if expected is None:
            expected = _files(tmp_path)
        return conn

    monkeypatch.setattr(sqlite3, "connect", interrupt)
    try:
        with pytest.raises(StorageError), connect(db):
            pytest.fail("accepted an unstable path")
    finally:
        assert expected is not None and _files(tmp_path) == expected
        assert statements == []


@pytest.mark.parametrize("change", ["sidecar", "identical-replacement"])
def test_unstable_snapshot_never_reaches_live_sqlite(tmp_path, monkeypatch, change):
    db = tmp_path / "snapshot.db"
    with closing(sqlite3.connect(db)) as fixture:
        schema.init_db(fixture)
    initial = _files(tmp_path)
    expected = None
    original = sqlite3.connect
    live_opens = []

    def interrupt(name, *args, **kwargs):
        nonlocal expected
        if expected is None:
            if change == "sidecar":
                Path(f"{db}-journal").write_bytes(b"sentinel")
            else:
                db.rename(tmp_path / "original.db")
                db.write_bytes(initial[db.name])
            expected = _files(tmp_path)
        if str(db) in str(name):
            live_opens.append(name)
        return original(name, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", interrupt)
    try:
        with pytest.raises(StorageError), connect(db):
            pytest.fail("admitted unstable snapshot")
    finally:
        assert expected is not None and _files(tmp_path) == expected
        assert not live_opens


@pytest.mark.parametrize("change", ["replace", "wal", "shm", "journal"])
def test_final_admission_guard_after_connection_setup(tmp_path, monkeypatch, change):
    db = tmp_path / "late.db"
    with closing(sqlite3.connect(db)) as fixture:
        schema.init_db(fixture)
    original = sqlite3.connect
    expected = None

    class LateChange(sqlite3.Connection):
        def execute(self, sql, *args, **kwargs):
            nonlocal expected
            cursor = super().execute(sql, *args, **kwargs)
            if sql.startswith("PRAGMA busy_timeout"):
                if change == "replace":
                    db.rename(tmp_path / "original.db")
                    db.write_bytes(b"sentinel")
                else:
                    Path(f"{db}-{change}").write_bytes(b"sentinel")
                expected = _files(tmp_path)
            return cursor

    def interrupt(name, *args, **kwargs):
        if str(db) in str(name):
            kwargs["factory"] = LateChange
        return original(name, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", interrupt)
    try:
        with pytest.raises(StorageError), connect(db):
            pytest.fail("unstable input yielded to caller")
    finally:
        assert expected is not None and _files(tmp_path) == expected


def test_failed_fresh_setup_does_not_unlink_changed_input(tmp_path, monkeypatch):
    db = tmp_path / "changed.db"
    original = sqlite3.connect
    expected = None

    class Interrupted(sqlite3.Connection):
        def execute(self, sql, *args, **kwargs):
            nonlocal expected
            if sql.startswith("PRAGMA journal_mode = WAL"):
                db.write_bytes(b"sentinel")
                expected = _files(tmp_path)
                raise sqlite3.OperationalError("interrupted")
            return super().execute(sql, *args, **kwargs)

    def interrupt(name, *args, **kwargs):
        if str(db) in str(name):
            kwargs["factory"] = Interrupted
        return original(name, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", interrupt)
    with pytest.raises(StorageError), connect(db):
        pytest.fail("unexpected success")
    assert expected is not None and _files(tmp_path) == expected


def test_existing_rechecked_on_operational_connection(tmp_path, monkeypatch):
    db = tmp_path / "stable.db"
    with closing(sqlite3.connect(db)) as fixture:
        schema.init_db(fixture)
    original = sqlite3.connect
    before = _files(tmp_path)
    opened = []

    def substitute(name, *args, **kwargs):
        if str(name) in (str(db), db.as_uri() + "?mode=rw"):
            conn = original(":memory:", isolation_level=None)
            conn.execute("PRAGMA user_version=8")
            opened.append(conn)
            return conn
        return original(name, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", substitute)
    with pytest.raises(StorageError), connect(db):
        pytest.fail("accepted version alone on final handle")
    assert _files(tmp_path) == before
    assert len(opened) == 1
    with pytest.raises(sqlite3.ProgrammingError):
        opened[0].execute("SELECT 1")


def test_operational_open_error_hides_driver_details(tmp_path, monkeypatch):
    db = tmp_path / "sentinel.db"
    with closing(sqlite3.connect(db)) as fixture:
        schema.init_db(fixture)
    before = _files(tmp_path)
    original = sqlite3.connect

    def fail(name, *args, **kwargs):
        if str(name) in (str(db), db.as_uri() + "?mode=rw"):
            raise sqlite3.OperationalError("sentinel SQL and path")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", fail)
    with pytest.raises(StorageError) as exc, connect(db):
        pytest.fail("unexpected success")
    assert _files(tmp_path) == before
    assert "sentinel" not in repr(exc.value)
    assert exc.value.__context__ is exc.value.__cause__ is None
