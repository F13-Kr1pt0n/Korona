"""SQLite connection wrapper for the Korona storage layer (P4-T02).

Public surface:

- :func:`connect` — create a new v8 database or admit a complete v8 store.
- :func:`tx` — context manager wrapping ``BEGIN IMMEDIATE`` / ``COMMIT``
  / ``ROLLBACK``. Refuses nested transactions.
- :func:`dumps` — canonical JSON serializer (delegates to
  :func:`korona.utils.canonical.canonical_json`).
- :func:`loads` — :func:`json.loads` shim.

Pragmas applied here (not in ``schema.py``):

- ``journal_mode = WAL`` (fresh files only; never change an existing mode)
- ``foreign_keys = ON``
- ``busy_timeout = 5000``

The orchestrator owns ``outdir`` creation. :func:`connect` will refuse to
open a DB whose parent directory does not exist. Only trusted, stable local
paths with a single user are supported. Checks detect observed changes;
they cannot lock the namespace or protect against concurrent writers, file
replacement, or a log removed before admission. Keep the entire database
set together. Up to 128 MiB, inspection uses memory. For larger stores,
setting KORONA_SNAPSHOT_DIR attests to a dedicated, unsynced, private local
directory. Sync clients cannot be detected from mount metadata. Never use
shared or default temporary storage. An abrupt kill can leave private data.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, closing, contextmanager, suppress
from pathlib import Path
from typing import Any, Literal

from korona.exceptions import StorageError
from korona.storage import compatibility, schema
from korona.utils.canonical import canonical_json

_MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024
_REFUSAL = (
    "Cannot safely open storage. Preserve the database and all sidecars together. "
    "Close other users and use a complete, stable local v8 database without "
    "pending sidecars, or choose a new path. No automatic migration is available."
)


_ROOT_ERROR = (
    "Set KORONA_SNAPSHOT_DIR to an existing dedicated, unsynced private directory "
    "(0700) on a verified local Linux disk."
)
_RESOURCE_ERROR = "Insufficient resources or I/O failure during storage inspection."
_CLEANUP_ERROR = "Snapshot cleanup failed. Private data may remain in KORONA_SNAPSHOT_DIR."
_BLOCK_SOURCE = re.compile(r"/dev/(?:nvme\d+n\d+(?:p\d+)?|sd[a-z]+\d*|mmcblk\d+(?:p\d+)?)")


class _SnapshotFailure(StorageError):
    """Only fixed, public snapshot diagnostics may cross the admission boundary."""


def _check_sidecars(path: Path, *, allow_wal: bool = False) -> None:
    # Only an already admitted WAL connection can legitimately create a
    # pair. Even then, refuse aliases, incomplete pairs and rollback logs.
    present = 0
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            info = Path(f"{path}{suffix}").lstat()
        except FileNotFoundError:
            continue
        if not allow_wal or suffix == "-journal":
            raise StorageError(_REFUSAL)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise StorageError(_REFUSAL)
        present += 1
    if present == 1:
        raise StorageError(_REFUSAL)


def _check_identity(actual: os.stat_result, expected: os.stat_result) -> None:
    if (
        not stat.S_ISREG(actual.st_mode)
        or actual.st_nlink != 1
        or not os.path.samestat(actual, expected)
        or actual.st_size != expected.st_size
        or actual.st_mtime_ns != expected.st_mtime_ns
        or actual.st_ctime_ns != expected.st_ctime_ns
    ):
        raise StorageError(_REFUSAL)


def _check_path(path: Path, expected: os.stat_result, *, allow_wal: bool = False) -> None:
    if path.parent.resolve(strict=True) != path.parent:
        raise StorageError(_REFUSAL)
    _check_identity(path.lstat(), expected)
    _check_sidecars(path, allow_wal=allow_wal)


def _local_mount(fd: int) -> bool:
    """Match the open directory's mount, not a path prefix or a parent mount."""
    with Path(f"/proc/self/fdinfo/{fd}").open(encoding="ascii") as info:
        ids = [line.split()[1:] for line in info if line.startswith("mnt_id:")]
    if len(ids) != 1 or len(ids[0]) != 1 or not ids[0][0].isdecimal():
        return False
    device = os.fstat(fd).st_dev
    with Path("/proc/self/mountinfo").open(encoding="ascii", errors="surrogateescape") as mounts:
        for line in mounts:
            prefix, _, suffix = line.partition(" - ")
            fields, mount = prefix.split(), suffix.split()
            if fields[:1] != ids[0]:
                continue
            return (
                len(fields) >= 6
                and fields[2] == f"{os.major(device)}:{os.minor(device)}"
                and "rw" in fields[5].split(",")
                and len(mount) >= 3
                and mount[0] in {"ext4", "xfs"}
                and _BLOCK_SOURCE.fullmatch(mount[1]) is not None
            )
    return False


def _snapshot_root(stack: ExitStack) -> tuple[Path, int]:
    root = Path(os.environ.get("KORONA_SNAPSHOT_DIR", ""))
    if sys.platform != "linux" or root.anchor != "/" or root == Path("/") or ".." in root.parts:
        raise _SnapshotFailure(_ROOT_ERROR)
    uid = os.geteuid()
    parent = None
    try:
        for part in root.parts:
            fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if info.st_uid not in (0, uid) or info.st_mode & 0o022:
                raise _SnapshotFailure(_ROOT_ERROR)
            parent = fd
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700 or not _local_mount(fd):
            raise _SnapshotFailure(_ROOT_ERROR)
    except (OSError, ValueError) as exc:
        raise _SnapshotFailure(_ROOT_ERROR) from exc
    return root, fd


def _check_space(fd: int, remaining: int) -> None:
    space = os.fstatvfs(fd)
    overhead = max(16 << 20, remaining // 100)
    if space.f_bavail * space.f_frsize < (4 << 30) + remaining + overhead:
        raise _SnapshotFailure("Insufficient snapshot space including overhead and 4 GiB reserve.")


def _check_owned(
    parent: int, name: str, expected: os.stat_result, mode: int, *, cleanup: bool = False,
) -> None:
    # A restrictive umask can deny admission without invalidating ownership.
    entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if (
        not os.path.samestat(entry, expected)
        or entry.st_uid != os.geteuid()
        or stat.S_IFMT(entry.st_mode) != stat.S_IFMT(mode)
        or (not cleanup and entry.st_mode != mode)
        or (stat.S_ISREG(mode) and entry.st_nlink != 1)
    ):
        raise _SnapshotFailure(_ROOT_ERROR)


@contextmanager
def _private_image(size: int) -> Iterator[tuple[Path, int]]:
    """Pin the private namespace through inspection and identity-checked cleanup."""
    with ExitStack() as stack:
        root, parent = _snapshot_root(stack)
        _check_space(parent, size)
        name = "kr-" + secrets.token_hex(16)
        directory = image = None
        interruption = None
        os.mkdir(name, 0o700, dir_fd=parent)
        try:
            directory = os.stat(name, dir_fd=parent, follow_symlinks=False)
            _check_owned(parent, name, directory, stat.S_IFDIR | 0o700)
            folder = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, folder)
            if not os.path.samestat(os.fstat(folder), directory):
                raise _SnapshotFailure(_ROOT_ERROR)
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            image = os.open("image", flags, 0o600, dir_fd=folder)
            stack.callback(os.close, image)
            _check_owned(folder, "image", os.fstat(image), stat.S_IFREG | 0o600)
            yield root / name / "image", image
            # Recheck the full designation before authorizing an operational open.
            current, checked = _snapshot_root(stack)
            if current != root or not os.path.samestat(os.fstat(parent), os.fstat(checked)):
                raise _SnapshotFailure(_ROOT_ERROR)
            _check_owned(parent, name, directory, stat.S_IFDIR | 0o700)
            _check_owned(folder, "image", os.fstat(image), stat.S_IFREG | 0o600)
        except BaseException as exc:
            if not isinstance(exc, Exception):
                interruption = exc
            raise
        finally:
            try:
                if directory is None:
                    raise _SnapshotFailure(_CLEANUP_ERROR)
                if image is not None:
                    _check_owned(folder, "image", os.fstat(image), stat.S_IFREG, cleanup=True)
                    os.unlink("image", dir_fd=folder)
                _check_owned(parent, name, directory, stat.S_IFDIR, cleanup=True)
                os.rmdir(name, dir_fd=parent)
            except BaseException as exc:
                if interruption is None and isinstance(exc, Exception):
                    raise _SnapshotFailure(_CLEANUP_ERROR) from None
                # Preserve the first interruption, even if cleanup itself was
                # interrupted. Neither error chain is safe to expose to callers.
                pending = interruption if interruption is not None else exc
                pending.__cause__ = pending.__context__ = None
                pending.add_note(_CLEANUP_ERROR)
                if interruption is None:
                    raise


def _copy_snapshot(source: int, target: int, header: bytes, size: int) -> None:
    """The unbuffered source already consumed the checked 100-byte header."""
    private_header = bytearray(header)
    compatibility.normalize_header(private_header)
    if os.write(target, private_header) != len(header):
        raise _SnapshotFailure(_RESOURCE_ERROR)
    remaining = size - len(header)
    buffer = memoryview(bytearray(min(1 << 20, remaining)))
    while remaining:
        _check_space(target, remaining)
        chunk = buffer[:remaining]
        if os.readv(source, [chunk]) != len(chunk) or os.write(target, chunk) != len(chunk):
            raise _SnapshotFailure(_RESOURCE_ERROR)
        remaining -= len(chunk)
    if os.read(source, 1):
        raise StorageError(_REFUSAL)
    os.fsync(target)
    _check_space(target, 0)
    if os.fstat(target).st_size != size or os.pread(target, len(header), 0) != private_header:
        raise _SnapshotFailure(_RESOURCE_ERROR)


def _inspect_disk(path: Path, source: int, header: bytes, initial: os.stat_result) -> None:
    with _private_image(initial.st_size) as (image, fd):
        _check_path(path, initial)
        _check_identity(os.fstat(source), initial)
        _copy_snapshot(source, fd, header, initial.st_size)
        _check_identity(os.fstat(source), initial)
        _check_path(path, initial)
        copied = os.fstat(fd)
        _check_path(image, copied)
        uri = image.as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as snapshot:
            _check_path(image, copied)
            compatibility.validate_snapshot(snapshot, initial.st_size)
        _check_path(image, copied)
        _check_path(path, initial)


def _prepare(path: Path) -> tuple[os.stat_result, Literal["new", "wal", "rollback"]]:
    """Reserve a missing file exclusively, or inspect a stable private copy."""
    if path.parent.resolve(strict=True) != path.parent:
        raise StorageError(_REFUSAL)
    _check_sidecars(path)
    try:
        initial = path.lstat()
    except FileNotFoundError:
        # Catch DDL failures before creating anything. Never unlink by path
        # on failure: even a final stat cannot make check-and-unlink atomic.
        with closing(sqlite3.connect(":memory:")) as trial:
            schema.create_fresh(trial)
        _check_sidecars(path)
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            created = os.fstat(fd)
            if created.st_size:
                raise StorageError(_REFUSAL)
            return created, "new"
        finally:
            os.close(fd)

    _check_path(path, initial)
    if initial.st_size < 512:
        raise StorageError(_REFUSAL)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as source:
        _check_identity(os.fstat(source.fileno()), initial)
        header = source.read(100)
        if len(header) != 100 or header[:16] != b"SQLite format 3\x00":
            raise StorageError(_REFUSAL)
        page_size = int.from_bytes(header[16:18], "big")
        if page_size == 1:
            page_size = 65536
        if not 512 <= page_size <= 65536 or page_size & (page_size - 1):
            raise StorageError(_REFUSAL)
        if initial.st_size % page_size or header[18:20] not in (b"\x01\x01", b"\x02\x02"):
            raise StorageError(_REFUSAL)
        if initial.st_size > _MAX_SNAPSHOT_BYTES:
            _inspect_disk(path, source.fileno(), header, initial)
        else:
            source.seek(0)
            image = bytearray(initial.st_size)
            if source.readinto(image) != len(image) or image[:100] != header or source.read(1):
                raise StorageError(_REFUSAL)
            _check_identity(os.fstat(source.fileno()), initial)
            _check_path(path, initial)
            compatibility.inspect_snapshot(image)
    return initial, "wal" if header[18] == 2 else "rollback"


def _open(path: Path | None) -> sqlite3.Connection:
    conn = None
    mode: Literal["new", "wal", "rollback"] = "new"
    try:
        if path is None:
            conn = sqlite3.connect(":memory:", isolation_level=None)
        else:
            original, mode = _prepare(path)
            uri = path.as_uri() + "?mode=rw"
            _check_path(path, original)
            conn = sqlite3.connect(uri, uri=True, isolation_level=None)
            # Before the first SQL statement: even a read can recover a
            # journal or create sidecars. No create fallback if the file vanished.
            _check_path(path, original)
            if mode == "new":
                if conn.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
                    raise StorageError(_REFUSAL)
                # WAL setup writes the initial main header; subsequent DDL
                # is transactional in the WAL rather than in the main file.
                initialized = path.lstat()
                if not os.path.samestat(initialized, original):
                    raise StorageError(_REFUSAL)
                original = initialized
            else:
                compatibility.require_v8(conn)
            _check_path(path, original, allow_wal=mode == "wal")

        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        if mode == "new":
            if path is not None:
                _check_path(path, original)
            schema.create_fresh(conn)
        conn.row_factory = sqlite3.Row
        if path is not None:
            _check_path(path, original, allow_wal=mode != "rollback")
        return conn
    except BaseException:
        if conn is not None:
            with suppress(sqlite3.Error):
                conn.close()
        raise


@contextmanager
def connect(path: Path | str) -> Iterator[sqlite3.Connection]:
    """Open an exclusive new store or a quiescent v8 file, without upgrading.

    Sanitize only admission errors. The caller's exceptions still propagate
    unchanged after best-effort rollback and close.
    """
    conn = None
    failure = _REFUSAL
    try:
        db = None if str(path) == ":memory:" else Path(path).absolute()
        if db is not None and not db.parent.is_dir():
            failure = "outdir does not exist; choose an existing directory for a new v8 database"
        else:
            conn = _open(db)
    except _SnapshotFailure as error:
        failure = f"{error} {_REFUSAL}"
    except (OSError, MemoryError, OverflowError):
        failure = f"{_RESOURCE_ERROR} {_REFUSAL}"
    except (sqlite3.Error, StorageError, ValueError):
        pass
    if conn is None:
        raise StorageError(failure)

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
