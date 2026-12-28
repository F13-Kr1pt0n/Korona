"""Operational admission: inspect synthetic stores without repairing originals."""

from __future__ import annotations

import errno
import io
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from korona.exceptions import StorageError
from korona.storage import compatibility, schema, sqlite
from korona.storage.sqlite import connect

_MEMBERS = """
CREATE TABLE workspace_members (
    workspace_id TEXT NOT NULL,
    operator_id TEXT NOT NULL, operator_name TEXT,
    role TEXT NOT NULL DEFAULT 'analyst', added_utc TEXT NOT NULL,
    PRIMARY KEY (workspace_id, operator_id)
);
"""
_REACHABILITY = (
    "ALTER TABLE parsed_hosts ADD COLUMN reachability TEXT NOT NULL DEFAULT 'confirmed';"
)
_STATS = """
CREATE TABLE phase_discovery_stats (
    run_id TEXT NOT NULL REFERENCES runs(run_id), phase_id TEXT NOT NULL,
    targeted_addresses INTEGER NOT NULL, confirmed_responsive_hosts INTEGER NOT NULL,
    confirmed_nonresponsive_hosts INTEGER NOT NULL, PRIMARY KEY (run_id, phase_id)
);
"""
_PUBLIC = _REACHABILITY + _STATS


def _snapshot(directory: Path) -> dict[str, tuple[int, bytes | Path | None]]:
    result = {}
    for path in directory.iterdir():
        info = path.lstat()
        content: bytes | Path | None = None
        if stat.S_ISREG(info.st_mode):
            content = path.read_bytes()
        elif stat.S_ISLNK(info.st_mode):
            content = path.readlink()
        result[path.name] = (info.st_ino, content)
    return result


def _refuse(db: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    before = _snapshot(db.parent)
    original = sqlite3.connect
    opens = []

    def record(name, *args, **kwargs):
        opens.append(str(name))
        return original(name, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", record)
    try:
        with pytest.raises(StorageError) as failure, connect(db):
            pytest.fail("unsupported database admitted")
    finally:
        assert _snapshot(db.parent) == before
    assert all(str(db) not in name and db.as_uri() not in name for name in opens)
    message = str(failure.value).lower()
    assert "v8" in message and "new" in message and "preserve" in message
    assert "delete" not in message and "sentinel" not in message and str(db) not in message
    assert failure.value.__context__ is failure.value.__cause__ is None
    return message


def _build(db: Path, version: int = 8, *, old: bool = False, extra: str = "") -> None:
    with closing(sqlite3.connect(db, isolation_level=None)) as conn:
        for statement in schema.DDL:
            if old:
                if "TABLE IF NOT EXISTS workspaces" in statement:
                    continue
                if version < 7:
                    if "TABLE IF NOT EXISTS engagements" in statement:
                        continue
                    statement = statement.replace(",\n        engagement_id TEXT", "")
                if version < 6 and "CREATE VIEW" in statement:
                    continue
                # v5 is synthetic; its exact historical shape is unverified.
                if version <= 4 and "TABLE IF NOT EXISTS run_state" in statement:
                    if version < 4:
                        statement = statement.split("planned_engine_provenance_json")[0].rstrip()[:-1] + ")"
                    statement = "\n".join(
                        line for line in statement.splitlines() if "failed_phase_ids_json" not in line
                    )
                if version < 3 and "TABLE IF NOT EXISTS audit_events" in statement:
                    statement = "\n".join(
                        line for line in statement.splitlines()
                        if not line.strip().startswith(("seq ", "prev_hash ", "event_hash "))
                    )
                if version == 1:
                    if "idx_parsed_hosts_run" in statement:
                        continue
                    if "TABLE IF NOT EXISTS parsed_hosts" in statement:
                        statement = statement.replace(" REFERENCES runs(run_id)", "")
            conn.execute(statement)
        conn.execute("INSERT INTO scans(scan_id, created_utc) VALUES ('retained', 'synthetic')")
        conn.executescript(extra)
        conn.execute(f"PRAGMA user_version = {version}")


def _designate_root(tmp_path, monkeypatch):
    root = tmp_path / "sentinel private ?#%"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("KORONA_SNAPSHOT_DIR", str(root))
    # Only the runner's ancestors are outside the case. Keep tmp_path itself,
    # the designation, every child, and the entire no-follow walk real.
    outer = {
        (info.st_dev, info.st_ino) for path in tmp_path.parents
        if (info := path.stat()).st_mode & 0o022 or info.st_uid not in (0, os.geteuid())
    }
    fstat = os.fstat

    def trusted_outer(fd):
        info = fstat(fd)
        if (info.st_dev, info.st_ino) not in outer:
            return info
        fields = list(info)
        fields[stat.ST_MODE] = info.st_mode & ~0o022
        fields[stat.ST_UID] = 0
        return os.stat_result(fields)

    if outer:
        monkeypatch.setattr(os, "fstat", trusted_outer)
    return root


def _backend_root(tmp_path, monkeypatch):
    root = _designate_root(tmp_path, monkeypatch)
    designated = root.stat()
    local_mount = sqlite._local_mount
    space = os.fstatvfs

    def eligible(fd):
        return os.path.samestat(os.fstat(fd), designated) or local_mount(fd)

    def mount_space(fd):
        # Small tmpfs mounts may not have the reserve, even for tiny cases.
        info = os.fstat(fd)
        if os.path.samestat(info, designated) or any(
            os.path.samestat(info, image.lstat()) for image in root.glob("kr-*/image")
        ):
            return SimpleNamespace(f_bavail=8 << 30, f_frsize=1)
        return space(fd)

    monkeypatch.setattr(sqlite, "_local_mount", eligible)
    monkeypatch.setattr(os, "fstatvfs", mount_space)
    return root


@pytest.fixture
def private_root(tmp_path, monkeypatch):
    return _backend_root(tmp_path, monkeypatch)


@pytest.mark.parametrize("case", ["writable-outer", "unsupported-mount"])
def test_disk_fixture_independent_of_pytest_location(tmp_path, monkeypatch, case):
    outer = tmp_path / "outer"
    outer.mkdir()
    workspace = outer / "case"
    workspace.mkdir(mode=0o700)
    if case == "writable-outer":
        outer.chmod(0o1777)
    else:
        monkeypatch.setattr(sqlite, "_local_mount", lambda fd: False)
    db = workspace / "fixture.db"
    _build(db)
    monkeypatch.setattr(sqlite, "_MAX_SNAPSHOT_BYTES", 1)
    root = _backend_root(workspace, monkeypatch)
    inspected = []
    validate = compatibility.validate_snapshot

    def check(conn, size):
        image, = root.glob("kr-*/image")
        inspected.append(image.stat().st_size)
        return validate(conn, size)

    monkeypatch.setattr(compatibility, "validate_snapshot", check)
    with connect(db) as conn:
        assert conn.execute("SELECT scan_id FROM scans").fetchone()[0] == "retained"
    assert inspected == [db.stat().st_size]
    assert not list(root.iterdir())


@pytest.fixture(params=["memory", "disk"])
def backend(request, private_root, monkeypatch):
    inspected = []
    original = sqlite3.connect
    prepare = sqlite._prepare

    def checked(path):
        try:
            return prepare(path)
        finally:
            assert len(inspected) == int(request.param == "disk")
            assert not list(private_root.iterdir())

    def record(name, *args, **kwargs):
        if str(name).endswith("?mode=ro&immutable=1"):
            image, = private_root.glob("kr-*/image")
            assert kwargs["uri"] and name == image.as_uri() + "?mode=ro&immutable=1"
            assert stat.S_IMODE(image.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE(image.stat().st_mode) == 0o600
            assert image.stat().st_nlink == 1
            inspected.append(name)
        return original(name, *args, **kwargs)

    if request.param == "disk":
        monkeypatch.setattr(sqlite, "_MAX_SNAPSHOT_BYTES", 1)
    monkeypatch.setattr(sqlite3, "connect", record)
    monkeypatch.setattr(sqlite, "_prepare", checked)


@pytest.mark.usefixtures("backend")
@pytest.mark.parametrize("version", range(1, 8))
def test_legacy_never_migrates(tmp_path, monkeypatch, version):
    db = tmp_path / "historical.db"
    _build(db, version, old=True)
    _refuse(db, monkeypatch)


@pytest.mark.usefixtures("backend")
def test_d018_ladder_output_without_hosts_fk_is_not_operational(tmp_path, monkeypatch):
    db = tmp_path / "d018.db"
    _build(db, 1, old=True)
    with closing(sqlite3.connect(db)) as fixture:
        schema.init_db(fixture)
        assert schema.get_schema_version(fixture) == 8
        assert not fixture.execute("PRAGMA foreign_key_list(parsed_hosts)").fetchall()
    _refuse(db, monkeypatch)


@pytest.mark.usefixtures("backend")
def test_v4_ladder_output_lacks_failed_phase_ids(tmp_path, monkeypatch):
    db = tmp_path / "from-v4.db"
    _build(db, 4, old=True)
    with closing(sqlite3.connect(db)) as fixture:
        schema.init_db(fixture)
        assert schema.get_schema_version(fixture) == 8
        columns = {row[1] for row in fixture.execute("PRAGMA table_info(run_state)")}
        assert "failed_phase_ids_json" not in columns
        assert "planned_engine_provenance_json" in columns
    _refuse(db, monkeypatch)


@pytest.mark.usefixtures("backend")
def test_preexisting_fk_violation_fails_snapshot_despite_integrity_ok(tmp_path, monkeypatch):
    db = tmp_path / "orphan.db"
    _build(db, extra="""
        PRAGMA foreign_keys=OFF;
        INSERT INTO parsed_hosts(run_id, phase_id, address) VALUES ('absent', 'phase', 'test');
    """)
    with closing(sqlite3.connect(db)) as fixture:
        assert fixture.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert fixture.execute("PRAGMA foreign_key_check").fetchone()[0] == "parsed_hosts"
    _refuse(db, monkeypatch)


@pytest.mark.usefixtures("backend")
def test_sqlite_analyze_statistics_are_compatible(tmp_path):
    db = tmp_path / "analyzed.db"
    _build(db, extra="ANALYZE;")
    before = _snapshot(tmp_path)
    with connect(db) as conn:
        assert conn.execute("SELECT 1 FROM sqlite_stat1").fetchone()
        assert conn.execute("SELECT scan_id FROM scans").fetchone()[0] == "retained"
    assert _snapshot(tmp_path) == before


def test_deserialization_unavailable_fails_closed(tmp_path, monkeypatch):
    db = tmp_path / "unsupported-runtime.db"
    _build(db)
    original = sqlite3.connect

    class WithoutDeserialize(sqlite3.Connection):
        def __getattribute__(self, name):
            if name == "deserialize":
                raise AttributeError("sentinel")
            return super().__getattribute__(name)

    def unavailable(name, *args, **kwargs):
        return original(name, *args, factory=WithoutDeserialize, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", unavailable)
    _refuse(db, monkeypatch)


def test_above_threshold_requires_explicit_private_storage(tmp_path, monkeypatch):
    db = tmp_path / "sentinel-oversized.db"
    _build(db, extra="UPDATE scans SET context_json = zeroblob(1048576);")
    assert sqlite._MAX_SNAPSHOT_BYTES == 128 * 1024 * 1024
    monkeypatch.setattr(sqlite, "_MAX_SNAPSHOT_BYTES", 1024 * 1024)
    assert db.stat().st_size > sqlite._MAX_SNAPSHOT_BYTES
    monkeypatch.delenv("KORONA_SNAPSHOT_DIR", raising=False)
    message = _refuse(db, monkeypatch)
    assert "korona_snapshot_dir" in message and "private" in message and "unsynced" in message
    assert "inspection limit" not in message
    assert "sidecars" in message and "new path" in message
    assert "no automatic migration" in message
    assert all(token not in message for token in ("pragma", "update scans", "zeroblob", "discard"))


@pytest.mark.parametrize("case", ["invalid-header", "above-limit"])
def test_guard_snapshot_allocation(tmp_path, monkeypatch, case):
    db = tmp_path / "sparse.db"
    monkeypatch.delenv("KORONA_SNAPSHOT_DIR", raising=False)
    if case == "invalid-header":
        # Small sparse stand-in: exercise the same allocation path without
        # reserving a huge amount of memory even on a failing implementation.
        with db.open("wb") as stream:
            stream.write(b"sentinel")
            stream.truncate(1 << 20)
    else:
        _build(db)
        monkeypatch.setattr(sqlite, "_MAX_SNAPSHOT_BYTES", 4096, raising=False)

    def bounded(size):
        assert size <= 4096, "allocated image before checking header and resource limit"
        return bytearray(size)

    monkeypatch.setattr(sqlite, "bytearray", bounded, raising=False)
    _refuse(db, monkeypatch)


@pytest.mark.usefixtures("backend")
def test_additive_column_order_and_formatted_view_are_compatible(tmp_path):
    db = tmp_path / "v8 ?#% ü.db"
    _build(db, 2, old=True)
    with closing(sqlite3.connect(db)) as fixture:
        schema.init_db(fixture)
        fixture.execute("DROP VIEW v_services")
        fixture.execute(" ".join(schema.DDL[-1].split()).replace("SELECT", "select /* spacing */"))
        assert fixture.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    before = _snapshot(tmp_path)
    with connect(db) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        assert conn.execute("SELECT scan_id FROM scans").fetchone()[0] == "retained"
        assert conn.execute("SELECT * FROM v_services").fetchall() == []
    assert _snapshot(tmp_path) == before


@pytest.mark.usefixtures("backend")
@pytest.mark.parametrize(("version", "extra"), [
    pytest.param(9, _MEMBERS, id="internal"),
    pytest.param(9, _PUBLIC, id="public"),
    pytest.param(9, _MEMBERS + _PUBLIC, id="mixed"),
    pytest.param(9, _REACHABILITY, id="partial-public"),
    pytest.param(9, "", id="only-stamp"),
    pytest.param(8, _MEMBERS, id="internal-v8"),
    pytest.param(8, _PUBLIC, id="public-v8"),
    pytest.param(8, _STATS, id="stats-alone"),
    pytest.param(8, _MEMBERS + _PUBLIC, id="mixed-v8"),
    pytest.param(0, "", id="unstamped"),
    pytest.param(7, "", id="old-stamp"),
    pytest.param(42, "", id="future"),
    pytest.param(-1, "", id="negative"),
])
def test_incompatible_lineages(tmp_path, monkeypatch, version, extra):
    db = tmp_path / "lineage.db"
    _build(db, version, extra=extra)
    _refuse(db, monkeypatch)


@pytest.mark.parametrize("version", [0, 8, 9])
def test_incomplete_database(tmp_path, monkeypatch, version):
    db = tmp_path / "partial.db"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("CREATE TABLE sentinel(value TEXT)")
        conn.execute(f"PRAGMA user_version = {version}")
    _refuse(db, monkeypatch)


@pytest.mark.parametrize(
    "payload", [b"", b"sentinel", b"SQLite format 3\x00" + bytes(497)],
    ids=["empty", "text", "bogus-header"],
)
def test_preexisting_empty_or_malformed(tmp_path, monkeypatch, payload):
    db = tmp_path / "sentinel.db"
    db.write_bytes(payload)
    _refuse(db, monkeypatch)


@pytest.mark.parametrize("case", ["unsupported-wal", "truncated", "trailing", "invalid-mode"])
def test_closed_wal_with_invalid_structure_or_file(tmp_path, monkeypatch, case):
    db = tmp_path / "closed.db"
    _build(db)
    with closing(sqlite3.connect(db)) as fixture:
        assert fixture.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        if case == "unsupported-wal":
            fixture.executescript(_MEMBERS)
    assert list(tmp_path.iterdir()) == [db]
    main = db.read_bytes()
    assert main[18:20] == b"\x02\x02"
    if case == "truncated":
        db.write_bytes(main[:-1])
    elif case == "trailing":
        db.write_bytes(main + b"sentinel")
    elif case == "invalid-mode":
        db.write_bytes(main[:18] + b"\x03\x02" + main[20:])
    _refuse(db, monkeypatch)


@pytest.mark.usefixtures("backend")
@pytest.mark.parametrize("extra", [
    "DROP TABLE workspaces",
    "DROP INDEX idx_runs_scan",
    "DROP VIEW v_services",
    "ALTER TABLE scans ADD COLUMN hidden TEXT GENERATED ALWAYS AS (scan_id)",
    "CREATE TRIGGER sentinel AFTER INSERT ON scans BEGIN DELETE FROM scans; END",
    "CREATE INDEX sentinel ON plans(plan_id)",
    "CREATE VIEW sentinel AS SELECT * FROM scans",
    "CREATE TABLE sentinel(x)",
], ids=["table", "index", "view", "generated", "trigger", "extra-index", "extra-view", "extra-table"])
def test_unexpected_or_missing_objects(tmp_path, monkeypatch, extra):
    db = tmp_path / "structure.db"
    _build(db, extra=extra)
    _refuse(db, monkeypatch)


@pytest.mark.usefixtures("backend")
@pytest.mark.parametrize(("old", "new"), [
    ("PRIMARY KEY (plan_id, phase_id)", "PRIMARY KEY (phase_id, plan_id)"),
    ("REFERENCES scans(scan_id)", "REFERENCES plans(plan_id)"),
    ("REFERENCES scans(scan_id)", "REFERENCES scans(scan_id) ON DELETE CASCADE"),
    ("REFERENCES scans(scan_id)", "REFERENCES scans(scan_id) DEFERRABLE INITIALLY DEFERRED"),
    ("AUTOINCREMENT", ""),
    ("DEFAULT 'active'", "DEFAULT 'ACTIVE'"),
    ("DEFAULT 'active'", "DEFAULT 'a ctive'"),
    ("plan_hash        TEXT NOT NULL", "plan_hash TEXT"),
    ("plan_hash        TEXT", "plan_hash BLOB"),
    ("plan_hash        TEXT", "plan_hash TEXT COLLATE NOCASE"),
    ("plan_hash        TEXT", "plan_hash TEXT CHECK (length(plan_hash)>0)"),
    ("plan_hash        TEXT", "plan_hash TEXT UNIQUE"),
    ("audit_events(run_id, rowid)", "audit_events(rowid, run_id)"),
    ("runs(scan_id)", "runs(scan_id DESC)"),
    ("runs(scan_id)", "runs(scan_id) WHERE scan_id IS NOT NULL"),
    ("MAX(pp.service)", "MIN(pp.service)"),
    ("ph.rowid = pp.host_rowid", "ph.rowid != pp.host_rowid"),
    ("pp.port, pp.proto", "pp.port"),
], ids=["pk", "fk", "cascade", "deferred", "autoincrement", "default", "literal-space", "null", "type", "collation", "check", "unique", "order", "descending", "partial", "aggregate", "join", "group"])
def test_same_names_are_not_same_schema(tmp_path, monkeypatch, old, new):
    db = tmp_path / "different.db"
    ddl = ";".join(schema.DDL)
    assert old in ddl
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript(ddl.replace(old, new, 1))
        conn.execute("PRAGMA user_version=8")
    _refuse(db, monkeypatch)


@pytest.mark.parametrize("exists", [False, True])
@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_even_empty_or_orphan_sidecar_prevents_open(tmp_path, monkeypatch, exists, suffix):
    db = tmp_path / "sidecar.db"
    if exists:
        _build(db)
    Path(str(db) + suffix).touch()
    _refuse(db, monkeypatch)


@pytest.mark.parametrize("state", ["active", "pair", "wal-only", "shm-only"])
def test_committed_changes_only_in_wal(tmp_path, monkeypatch, state):
    db = tmp_path / "live.db"
    _build(db)
    with closing(sqlite3.connect(db, isolation_level=None)) as writer:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        writer.execute("PRAGMA wal_autocheckpoint=0")
        main = db.read_bytes()
        writer.executescript(_PUBLIC + "PRAGMA user_version=9;")
        assert schema.get_schema_version(writer) == 9
        assert db.read_bytes() == main and int.from_bytes(main[60:64], "big") == 8
        assert (tmp_path / "live.db-wal").stat().st_size > 32
        if state == "active":
            _refuse(db, monkeypatch)
            return
        copy = tmp_path / "frozen.db"
        copy.write_bytes(main)
        for suffix in ("wal", "shm"):
            if state in ("pair", suffix + "-only"):
                (tmp_path / f"frozen.db-{suffix}").write_bytes((tmp_path / f"live.db-{suffix}").read_bytes())
    _refuse(copy, monkeypatch)


def test_live_rollback_journal(tmp_path, monkeypatch):
    db = tmp_path / "rollback.db"
    _build(db)
    with closing(sqlite3.connect(db)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("DELETE FROM scans")
        assert (tmp_path / "rollback.db-journal").stat().st_size > 0
        _refuse(db, monkeypatch)


@pytest.mark.parametrize("kind", ["symlink", "dangling", "hardlink", "directory", "sidecar-link"])
def test_aliases_and_non_regular_paths(tmp_path, monkeypatch, kind):
    db = tmp_path / "alias.db"
    target = tmp_path / "target.db"
    if kind == "directory":
        db.mkdir()
    elif kind == "sidecar-link":
        _build(db)
        (tmp_path / "alias.db-wal").symlink_to(target)
    else:
        if kind != "dangling":
            _build(target)
        if kind == "hardlink":
            db.hardlink_to(target)
        else:
            db.symlink_to(target)
    _refuse(db, monkeypatch)


@pytest.mark.usefixtures("backend")
@pytest.mark.parametrize("case", ["wal-mixed", "corrupt-page", "extra-page", "orphan"])
def test_closed_wal_rejected_by_both_inspectors(tmp_path, monkeypatch, case):
    db = tmp_path / "closed.db"
    _build(db)
    with closing(sqlite3.connect(db, isolation_level=None)) as conn:
        assert conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        size = conn.execute("PRAGMA page_size").fetchone()[0]
        page = conn.execute("SELECT rootpage FROM sqlite_schema WHERE name='scans'").fetchone()[0]
        if case == "wal-mixed":
            conn.executescript(_MEMBERS + _PUBLIC)
        if case == "orphan":
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.execute("INSERT INTO parsed_hosts(run_id, phase_id, address) VALUES ('missing','p','a')")
    if case == "corrupt-page":
        with db.open("r+b") as f:
            f.seek((page - 1) * size)
            f.write(b"\xff")
    if case == "extra-page":
        with db.open("ab") as f:
            f.write(bytes(size))
    assert db.read_bytes()[18:20] == b"\x02\x02"
    _refuse(db, monkeypatch)


@pytest.mark.usefixtures("backend")
def test_unexpected_catalog_is_not_fully_tokenized(tmp_path, monkeypatch):
    db = tmp_path / "extra.db"
    _build(db, extra="".join(f"CREATE VIEW sentinel{i} AS SELECT 1;" for i in range(100)))
    original = compatibility._definition
    extras = []

    def observe(kind, sql):
        if sql and "sentinel" in sql:
            extras.append(kind)
        return original(kind, sql)

    monkeypatch.setattr(compatibility, "_definition", observe)
    _refuse(db, monkeypatch)
    assert len(extras) <= 1


@pytest.fixture
def disk_db(tmp_path, monkeypatch):
    db = tmp_path / "sentinel.db"
    _build(db)
    monkeypatch.setattr(sqlite, "_MAX_SNAPSHOT_BYTES", 1)
    monkeypatch.setattr(compatibility, "inspect_snapshot", lambda _: pytest.fail("memory fallback"))
    return db


def test_threshold_inclusive_and_no_memory_failure_fallback(tmp_path, private_root, monkeypatch):
    db = tmp_path / "boundary.db"
    _build(db)
    monkeypatch.setattr(sqlite, "_MAX_SNAPSHOT_BYTES", db.stat().st_size)
    calls = []

    def fail(image):
        calls.append(len(image))
        raise MemoryError("sentinel")

    monkeypatch.setattr(compatibility, "inspect_snapshot", fail)
    assert "resource" in _refuse(db, monkeypatch)
    assert calls == [db.stat().st_size] and not list(private_root.iterdir())


@pytest.mark.parametrize("case", ["relative", "missing", "open", "owner", "link", "ancestor-link", "writable-parent"])
def test_unsafe_designation_refused(disk_db, private_root, tmp_path, monkeypatch, case):
    root = private_root
    if case == "relative":
        root = Path("sentinel")
    elif case == "missing":
        root = private_root / "missing"
    elif case == "open":
        root.chmod(0o750)
    elif case == "owner":
        uid = os.geteuid()
        monkeypatch.setattr(os, "geteuid", lambda: uid + 1)
    elif case == "writable-parent":
        tmp_path.chmod(0o770)
    else:
        root = tmp_path / "link"
        root.symlink_to(private_root)
        if case == "ancestor-link":
            root = root / "child"
            root.mkdir(mode=0o700)
    monkeypatch.setenv("KORONA_SNAPSHOT_DIR", str(root))
    assert "korona_snapshot_dir" in _refuse(disk_db, monkeypatch)
    assert not list(private_root.glob("**/kr-*"))


@pytest.mark.parametrize("mount", ["tmpfs tmpfs", "overlay overlay", "nfs host:/share", "ext4 /dev/nbd0", "ext4 none", "unknown /dev/sda1", "absent", "denied"])
def test_unverified_mount_refused(disk_db, tmp_path, monkeypatch, mount):
    private_root = _designate_root(tmp_path, monkeypatch)
    original = Path.open
    device = private_root.stat().st_dev
    number = f"{os.major(device)}:{os.minor(device)}"
    consulted = []

    def metadata(path, *args, **kwargs):
        if str(path).startswith("/proc/self/fdinfo/"):
            return io.StringIO("mnt_id:\t72\n")
        if str(path) == "/proc/self/mountinfo":
            consulted.append(mount)
            if mount == "denied":
                raise PermissionError("sentinel")
            lines = f"71 1 {number} / / rw - ext4 /dev/sda1 rw\n"
            if mount != "absent":
                lines += f"72 1 {number} / / rw - {mount} rw\n"
            return io.StringIO(lines)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", metadata)
    assert "korona_snapshot_dir" in _refuse(disk_db, monkeypatch)
    assert consulted == [mount]
    assert not list(private_root.iterdir())


def test_capacity_protects_reserve_plus_overhead(disk_db, private_root, monkeypatch):
    available = (4 << 30) + disk_db.stat().st_size
    monkeypatch.setattr(os, "fstatvfs", lambda _: SimpleNamespace(f_bavail=available, f_frsize=1))
    monkeypatch.setattr(os, "mkdir", lambda *a, **kw: pytest.fail("allocated before capacity check"))
    message = _refuse(disk_db, monkeypatch)
    assert "space" in message and "4 gib" in message
    assert not list(private_root.iterdir())


@pytest.mark.parametrize("case", ["short-read", "short-write", "extra", "header", "disk-full", "quota", "sync", "memory", "driver"])
def test_copy_failures_are_sanitized_and_cleaned(disk_db, private_root, monkeypatch, case):
    calls = []
    original = sqlite3.connect
    read = os.read

    def fault(*args, **kwargs):
        calls.append(case)
        if case in ("short-read", "short-write"):
            return 1
        if case == "extra":
            return b"x"
        if case == "header":
            return bytes(100)
        if case == "memory":
            raise MemoryError("sentinel")
        if case == "driver":
            raise sqlite3.OperationalError("sentinel")
        raise OSError(errno.EDQUOT if case == "quota" else errno.ENOSPC, "sentinel")

    if case == "driver":
        def unavailable(name, *args, **kwargs):
            if str(name).endswith("immutable=1"):
                return fault()
            return original(name, *args, **kwargs)

        monkeypatch.setattr(sqlite3, "connect", unavailable)
    elif case == "extra":
        monkeypatch.setattr(os, "read", lambda fd, n: fault() if n == 1 else read(fd, n))
    else:
        operation = {"short-read": "readv", "header": "pread", "sync": "fsync"}.get(case, "write")
        monkeypatch.setattr(os, operation, fault)
    message = _refuse(disk_db, monkeypatch)
    assert calls and not list(private_root.iterdir())
    if case in ("disk-full", "quota", "sync", "memory", "short-write"):
        assert "resource" in message


@pytest.mark.parametrize("case", ["sidecar", "replace", "late-sidecar", "interrupt", "exit"])
def test_disk_interruption_or_source_race(disk_db, private_root, monkeypatch, case):
    data = disk_db.read_bytes()
    original = os.write
    open_sql = sqlite3.connect
    changed = []

    def change():
        changed.append(case)
        if case == "interrupt":
            raise KeyboardInterrupt
        if case == "exit":
            raise SystemExit(3)
        if case == "replace":
            disk_db.rename(disk_db.with_suffix(".prior"))
            disk_db.write_bytes(data)
        else:
            Path(f"{disk_db}-journal").write_bytes(b"sentinel")

    def write(fd, chunk):
        n = original(fd, chunk)
        if not changed and case != "late-sidecar":
            change()
        return n

    def record(name, *args, **kwargs):
        assert str(disk_db) not in str(name) and disk_db.as_uri() not in str(name)
        if str(name).endswith("immutable=1"):
            assert case == "late-sidecar"
            change()
        return open_sql(name, *args, **kwargs)

    monkeypatch.setattr(os, "write", write)
    monkeypatch.setattr(sqlite3, "connect", record)
    expected = {"interrupt": KeyboardInterrupt, "exit": SystemExit}.get(case, StorageError)
    with pytest.raises(expected), connect(disk_db):
        pytest.fail("reached caller")
    assert changed and disk_db.read_bytes() == data and not list(private_root.iterdir())
    if "sidecar" in case:
        assert Path(f"{disk_db}-journal").read_bytes() == b"sentinel"
    if case == "replace":
        assert disk_db.with_suffix(".prior").read_bytes() == data


@pytest.mark.parametrize(("prior", "fault"), [
    (None, MemoryError), (KeyboardInterrupt, MemoryError),
    (None, KeyboardInterrupt), (sqlite3.OperationalError, KeyboardInterrupt),
    (None, SystemExit), (KeyboardInterrupt, SystemExit),
])
def test_unconfirmed_cleanup_warns_without_chaining(disk_db, private_root, monkeypatch, prior, fault):
    before = _snapshot(disk_db.parent)
    original = sqlite3.connect
    owned = sqlite._check_owned
    attempts = []
    warning = "Snapshot cleanup failed. Private data may remain in KORONA_SNAPSHOT_DIR."

    def fail_cleanup(*args, **kwargs):
        attempts.append(fault)
        if fault is MemoryError:
            raise MemoryError(str(private_root))
        if fault is SystemExit:
            raise SystemExit(3)
        raise KeyboardInterrupt

    def check(*args, **kwargs):
        if kwargs.get("cleanup"):
            fail_cleanup()
        return owned(*args, **kwargs)

    def inspect(name, *args, **kwargs):
        assert str(disk_db) not in str(name) and disk_db.as_uri() not in str(name)
        if str(name).endswith("immutable=1"):
            if prior is KeyboardInterrupt:
                raise KeyboardInterrupt from OSError(str(disk_db))
            if prior is not None:
                raise prior(str(private_root))
        return original(name, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", inspect)
    if fault is MemoryError:
        monkeypatch.setattr(sqlite, "_check_owned", check)
    else:
        monkeypatch.setattr(os, "unlink", fail_cleanup)
    with pytest.raises((StorageError, KeyboardInterrupt, SystemExit)) as caught, connect(disk_db):
        pytest.fail("opened live storage after unconfirmed cleanup")
    assert attempts == [fault]
    assert _snapshot(disk_db.parent) == before
    image, = private_root.glob("kr-*/image")
    assert image.stat().st_size == disk_db.stat().st_size
    error = caught.value
    assert error.__cause__ is error.__context__ is None
    if prior is KeyboardInterrupt or fault is KeyboardInterrupt:
        assert isinstance(error, KeyboardInterrupt) and error.args == ()
    elif fault is SystemExit:
        assert isinstance(error, SystemExit) and error.code == 3
    else:
        assert isinstance(error, StorageError) and error.args == (f"{warning} {sqlite._REFUSAL}",)
        return
    assert getattr(error, "__notes__", []) == [warning]


@pytest.mark.parametrize("case", ["unlink", "foreign-file", "foreign-dir", "extra-entry", "interrupted-cleanup"])
def test_snapshot_cleanup_never_sweeps_or_removes_replacements(disk_db, private_root, monkeypatch, case):
    original = sqlite3.connect
    marker = private_root / "unrelated"
    marker.write_bytes(b"keep")
    before = disk_db.read_bytes()

    def denied(*args, **kwargs):
        raise PermissionError("sentinel")

    def record(name, *args, **kwargs):
        assert disk_db.as_uri() not in str(name) and str(disk_db) not in str(name)
        if str(name).endswith("immutable=1"):
            image, = private_root.glob("kr-*/image")
            if case == "foreign-file":
                image.rename(image.with_name("moved"))
                image.write_bytes(b"foreign")
            elif case == "foreign-dir":
                image.parent.rename(private_root / "moved")
                image.parent.mkdir(mode=0o700)
            elif case == "extra-entry":
                image.with_name("foreign").write_bytes(b"foreign")
            else:
                monkeypatch.setattr(os, "unlink", denied)
                if case == "interrupted-cleanup":
                    raise KeyboardInterrupt
            raise sqlite3.OperationalError("sentinel")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", record)
    if case == "interrupted-cleanup":
        with pytest.raises(KeyboardInterrupt) as interrupted, connect(disk_db):
            pytest.fail("interruption swallowed")
        assert "cleanup" in str(interrupted.value.__notes__).lower()
    else:
        assert "cleanup" in _refuse(disk_db, monkeypatch)
    assert disk_db.read_bytes() == before and marker.read_bytes() == b"keep"
    directory, = private_root.glob("kr-*")
    if case == "foreign-file":
        assert (directory / "image").read_bytes() == b"foreign"
    elif case == "extra-entry":
        assert (directory / "foreign").read_bytes() == b"foreign"
        assert not (directory / "image").exists()
    elif case == "foreign-dir":
        assert not list(directory.iterdir())


@pytest.mark.parametrize("case", ["collision", "permission", "wal", "shm", "journal"])
def test_exclusive_disk_creation_and_sidecars(disk_db, private_root, monkeypatch, case):
    original = os.open
    attempted = []

    def create(path, flags, *args, **kwargs):
        if Path(path).name == "image":
            attempted.append(path)
            assert flags & os.O_CREAT and flags & os.O_EXCL and flags & os.O_NOFOLLOW
            if case == "permission":
                raise PermissionError("sentinel")
            folder, = private_root.glob("kr-*")
            (folder / "image").write_bytes(b"foreign")
        return original(path, flags, *args, **kwargs)

    if case in ("wal", "shm", "journal"):
        Path(f"{disk_db}-{case}").write_bytes(b"keep")
    monkeypatch.setattr(os, "open", create)
    message = _refuse(disk_db, monkeypatch)
    if case == "collision":
        image, = private_root.glob("kr-*/image")
        assert attempted and image.read_bytes() == b"foreign" and "cleanup" in message
    else:
        assert bool(attempted) == (case == "permission")
        assert not list(private_root.iterdir())


@pytest.mark.parametrize("case", ["private-dir", "private-file", "root-changed", "cleanup-after-success"])
def test_private_permissions_and_cleanup_gate_live_open(disk_db, private_root, monkeypatch, case):
    mkdir, create, write = os.mkdir, os.open, os.write
    injected = []

    def wrong_mode(name, mode, **kwargs):
        injected.append(name)
        return mkdir(name, 0o500, **kwargs)

    def read_only(name, flags, *args, **kwargs):
        if name == "image":
            injected.append(name)
            return create(name, flags, 0o400, **kwargs)
        return create(name, flags, *args, **kwargs)

    def change(fd, data):
        injected.append(fd)
        private_root.chmod(0o755)
        return write(fd, data)

    def deny(*args, **kwargs):
        injected.append(case)
        raise PermissionError("sentinel")

    operation, fault = {
        "private-dir": ("mkdir", wrong_mode), "private-file": ("open", read_only),
        "root-changed": ("write", change), "cleanup-after-success": ("rmdir", deny),
    }[case]
    monkeypatch.setattr(os, operation, fault)
    message = _refuse(disk_db, monkeypatch)
    assert injected
    if case == "cleanup-after-success":
        assert "cleanup" in message
        folder, = private_root.glob("kr-*")
        assert not list(folder.iterdir())
    else:
        assert not list(private_root.iterdir())
