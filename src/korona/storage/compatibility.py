"""Fail-closed v8 admission. No migrations, repairs, or source opens by path.

Compare SQLite's interpretation and stored definitions to a database built
from the actual DDL. This is deliberately not a general SQL equivalence test.
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import closing

from korona.exceptions import StorageError
from korona.storage import schema

# Match whole tokens, never remove whitespace inside literals or join words
# across comments. Only the small grammar in v8 DDL is needed here.
_TOKEN = re.compile(
    r"[ \t\r\n\f]+|--[^\n]*|/\*.*?\*/|'(?:''|[^'])*'|"
    r'"[a-zA-Z_][a-zA-Z_0-9]*"|`[a-zA-Z_][a-zA-Z_0-9]*`|\[[a-zA-Z_][a-zA-Z_0-9]*\]|'
    r"[a-zA-Z_][a-zA-Z_0-9]*|[(),.*=]|.",
    re.DOTALL,
)


def _definition(kind: str, sql: str | None) -> tuple[str, ...]:
    if sql is None:  # SQLite-generated primary key index
        return ()
    tokens = []
    for match in _TOKEN.finditer(sql):
        word = match.group()
        if word[0] in " \t\r\n\f" or word.startswith(("--", "/*")):
            continue
        if word.startswith("'"):
            tokens.append(word)
        elif word.isascii():
            tokens.append((word[1:-1] if word[0] in '"`[' and len(word) > 1 else word).lower())
        else:
            raise StorageError("Unrecognized schema token")
    if kind != "table":
        return tuple(tokens)

    # ALTER TABLE ADD COLUMN can change declaration order. Sort only
    # complete top-level clauses, retaining composite key order, constraint
    # bindings, conflict handling, collations, FK timing and table options.
    start = tokens.index("(") + 1
    depth = 0
    clauses = []
    for i in range(start, len(tokens)):
        token = tokens[i]
        if depth == 0 and token in (",", ")"):
            clauses.append(tuple(tokens[start:i]))
            # SQL parser parenthesis delimiter, not a credential.
            if token == ")":  # nosec B105
                prefix = tokens[: tokens.index("(") + 1]
                body = [part for clause in sorted(clauses) for part in (*clause, ",")]
                return tuple(prefix + body + tokens[i:])
            start = i + 1
        # SQL parser parenthesis delimiter, not a credential.
        elif token == "(":  # nosec B105
            depth += 1
        # SQL parser parenthesis delimiter, not a credential.
        elif token == ")":  # nosec B105
            depth -= 1
    raise StorageError("Incomplete table definition")


def _catalog(
    conn: sqlite3.Connection, limit: int = -1,
) -> list[tuple[str, str, str, tuple[str, ...]]]:
    rows = conn.execute(
        "SELECT type, name, tbl_name, sql FROM main.sqlite_schema LIMIT ?", (limit,)
    )
    return sorted((kind, name, table, _definition(kind, sql)) for kind, name, table, sql in rows)


# Ignore physical column ids, not key positions, hidden columns, defaults,
# index order or collations. Use bound names from the reference catalog.
_COLUMNS = """
    SELECT name, type, [notnull], dflt_value, pk, hidden
    FROM pragma_table_xinfo(?) ORDER BY name
"""
_FOREIGN_KEYS = "SELECT * FROM pragma_foreign_key_list(?) ORDER BY id, seq"
_INDEX = "SELECT seqno, name, [desc], coll, [key] FROM pragma_index_xinfo(?) ORDER BY seqno"


def require_v8(conn: sqlite3.Connection) -> None:
    """Read-only check on the isolated image and again on the returned handle."""
    if schema.get_schema_version(conn) != schema.SCHEMA_VERSION:
        raise StorageError("Unsupported database version")
    with closing(sqlite3.connect(":memory:")) as reference:
        schema.create_fresh(reference)
        # Match only SQLite's own statistics definitions, not arbitrary
        # sqlite_* objects. Never run ANALYZE against the source or its image.
        if conn.execute("SELECT 1 FROM main.sqlite_schema WHERE name='sqlite_stat1'").fetchone():
            reference.execute("ANALYZE")
        expected = _catalog(reference)
        # One extra object is sufficient to reject an oversized catalog.
        if _catalog(conn, len(expected) + 1) != expected:
            raise StorageError("Unsupported database objects")
        for kind, name, _, _ in expected:
            for query in ((_INDEX,) if kind == "index" else (_COLUMNS, _FOREIGN_KEYS)):
                actual = [tuple(row) for row in conn.execute(query, (name,))]
                if actual != reference.execute(query, (name,)).fetchall():
                    raise StorageError("Unsupported database structure")


def normalize_header(image: bytearray) -> None:
    """Mark only a closed, checkpointed private copy as rollback format."""
    if image[18:20] == b"\x02\x02":
        image[18:20] = b"\x01\x01"
    elif image[18:20] != b"\x01\x01":
        raise StorageError("Invalid database header")


def inspect_snapshot(image: bytearray) -> None:
    """Use the deserializer for a small private snapshot; never fall back."""
    normalize_header(image)
    with closing(sqlite3.connect(":memory:")) as copy:
        deserialize = getattr(copy, "deserialize", None)
        if not callable(deserialize):
            raise StorageError("SQLite snapshot inspection unavailable")
        deserialize(image)
        validate_snapshot(copy, len(image))


def validate_snapshot(copy: sqlite3.Connection, length: int) -> None:
    """Apply identical admission checks to both private backends."""
    copy.execute("PRAGMA trusted_schema = OFF")
    copy.execute("PRAGMA query_only = ON")
    copy.execute("PRAGMA mmap_size = 0")
    copy.execute("PRAGMA cache_size = -2048")
    copy.execute("PRAGMA temp_store = MEMORY")
    require_v8(copy)
    size = copy.execute("PRAGMA page_size").fetchone()[0]
    count = copy.execute("PRAGMA page_count").fetchone()[0]
    if size * count != length:
        raise StorageError("Invalid database size")
    if copy.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
        raise StorageError("Invalid database image")
    if copy.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise StorageError("Invalid database references")
