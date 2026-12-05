"""SQLite schema + migration entry points for Korona storage.

P4-T01: v1 schema is create-if-not-exists, gated by ``PRAGMA user_version``.
P6-T01: v2 introduces ``parsed_hosts.run_id REFERENCES runs(run_id)`` plus
an ``idx_parsed_hosts_run`` index for cheap per-run lookups.

This module deals strictly with DDL and ``user_version``. WAL mode and
``PRAGMA foreign_keys = ON`` are the connection wrapper's responsibility
(P4-T02), not ours.
"""

from __future__ import annotations

import sqlite3

from korona.exceptions import StorageError

SCHEMA_VERSION: int = 9

# DDL statements in dependency order (parents before children, indices last).
DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS scans (
        scan_id      TEXT PRIMARY KEY,
        plan_id      TEXT,
        created_utc  TEXT NOT NULL,
        operator_id  TEXT,
        context_json TEXT,
        engagement_id TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS engagements (
        engagement_id       TEXT PRIMARY KEY,
        name                TEXT NOT NULL,
        operator_id         TEXT NOT NULL,
        operator_name       TEXT,
        approved_scope_json TEXT NOT NULL,
        window_start_utc    TEXT,
        window_end_utc      TEXT,
        operation_kind      TEXT,
        status              TEXT NOT NULL DEFAULT 'active',
        created_utc         TEXT NOT NULL,
        closed_utc          TEXT,
        notes               TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS workspaces (
        workspace_id  TEXT PRIMARY KEY,
        name          TEXT NOT NULL,
        slug          TEXT NOT NULL,
        status        TEXT NOT NULL DEFAULT 'active',
        created_utc   TEXT NOT NULL,
        archived_utc  TEXT,
        notes         TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS plans (
        plan_id          TEXT PRIMARY KEY,
        plan_hash        TEXT NOT NULL,
        plan_json        TEXT NOT NULL,
        target_count     INTEGER,
        tcp_port_count   INTEGER,
        udp_port_count   INTEGER,
        created_utc      TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS runs (
        run_id        TEXT PRIMARY KEY,
        scan_id       TEXT NOT NULL REFERENCES scans(scan_id),
        outdir        TEXT NOT NULL,
        started_utc   TEXT NOT NULL,
        ended_utc     TEXT,
        succeeded     INTEGER,
        duration_ms   INTEGER
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS phases (
        plan_id      TEXT NOT NULL REFERENCES plans(plan_id),
        phase_id     TEXT NOT NULL,
        phase_index  INTEGER NOT NULL,
        kind         TEXT NOT NULL,
        name         TEXT NOT NULL,
        engine       TEXT NOT NULL,
        argv_json    TEXT NOT NULL,
        PRIMARY KEY (plan_id, phase_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_events (
        rowid          INTEGER PRIMARY KEY AUTOINCREMENT,
        schema_version TEXT NOT NULL,
        event_type     TEXT NOT NULL,
        timestamp_utc  TEXT NOT NULL,
        scan_id        TEXT NOT NULL,
        run_id         TEXT NOT NULL,
        seq            INTEGER,
        prev_hash      TEXT,
        event_hash     TEXT,
        payload_json   TEXT NOT NULL,
        tags_json      TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS run_state (
        run_id                           TEXT PRIMARY KEY REFERENCES runs(run_id),
        scan_id                          TEXT NOT NULL,
        plan_id                          TEXT NOT NULL,
        completed_phase_ids_json         TEXT NOT NULL,
        failed_phase_ids_json            TEXT NOT NULL DEFAULT '[]',
        started_utc                      TEXT NOT NULL,
        updated_utc                      TEXT NOT NULL,
        planned_engine_provenance_json   TEXT NOT NULL DEFAULT '{}',
        preflight_validations_json       TEXT NOT NULL DEFAULT '{}',
        engine_mismatches_json           TEXT NOT NULL DEFAULT '{}'
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS artifacts (
        rowid     INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id    TEXT NOT NULL REFERENCES runs(run_id),
        phase_id  TEXT NOT NULL,
        kind      TEXT NOT NULL,
        path      TEXT NOT NULL
    )
    """,
    # P6-T01: parsed_hosts gains a FK to runs(run_id) on fresh DBs. Pre-existing
    # v1 DBs only receive the index (see ``init_db`` for the limitation).
    """
    CREATE TABLE IF NOT EXISTS parsed_hosts (
        rowid               INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id              TEXT NOT NULL REFERENCES runs(run_id),
        phase_id            TEXT NOT NULL,
        address             TEXT NOT NULL,
        status              TEXT,
        reachability        TEXT NOT NULL DEFAULT 'confirmed',
        hostnames_json      TEXT,
        os_fingerprint_json TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS parsed_ports (
        rowid       INTEGER PRIMARY KEY AUTOINCREMENT,
        host_rowid  INTEGER NOT NULL REFERENCES parsed_hosts(rowid),
        port        INTEGER NOT NULL,
        proto       TEXT NOT NULL,
        state       TEXT NOT NULL,
        service     TEXT,
        version     TEXT,
        banner      TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS phase_discovery_stats (
        run_id                        TEXT NOT NULL REFERENCES runs(run_id),
        phase_id                      TEXT NOT NULL,
        targeted_addresses            INTEGER NOT NULL,
        confirmed_responsive_hosts    INTEGER NOT NULL,
        confirmed_nonresponsive_hosts INTEGER NOT NULL,
        PRIMARY KEY (run_id, phase_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_run ON audit_events(run_id, rowid)",
    "CREATE INDEX IF NOT EXISTS idx_runs_scan ON runs(scan_id)",
    "CREATE INDEX IF NOT EXISTS idx_phases_plan ON phases(plan_id, phase_index)",
    "CREATE INDEX IF NOT EXISTS idx_parsed_hosts_run ON parsed_hosts(run_id)",
    """
    CREATE VIEW IF NOT EXISTS v_services AS
    SELECT
        ph.run_id AS run_id,
        ph.address AS host,
        pp.port AS port,
        pp.proto AS proto,
        MAX(pp.state) AS state,
        MAX(pp.service) AS service,
        MAX(pp.version) AS version,
        MAX(pp.banner) AS banner,
        COUNT(*) AS observed_phase_count
    FROM parsed_ports pp
    JOIN parsed_hosts ph ON ph.rowid = pp.host_rowid
    GROUP BY ph.run_id, ph.address, pp.port, pp.proto
    """,
)


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Return the integer value of ``PRAGMA user_version`` on ``conn``."""
    row = conn.execute("PRAGMA user_version").fetchone()
    return int(row[0])


def _column_names(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(row[1]) for row in rows}


def _add_audit_hash_columns(conn: sqlite3.Connection) -> None:
    existing = _column_names(conn, "audit_events")
    for name, ddl_type in (
        ("seq", "INTEGER"),
        ("prev_hash", "TEXT"),
        ("event_hash", "TEXT"),
    ):
        if name not in existing:
            conn.execute(f"ALTER TABLE audit_events ADD COLUMN {name} {ddl_type}")


def _create_engagement_objects(conn: sqlite3.Connection) -> None:
    """Idempotently add the engagements table + scans.engagement_id column.

    Additive only (CREATE TABLE IF NOT EXISTS + guarded ADD COLUMN), so the
    helper is safe to call from any migration rung and on already-upgraded DBs.
    """
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS engagements (
            engagement_id       TEXT PRIMARY KEY,
            name                TEXT NOT NULL,
            operator_id         TEXT NOT NULL,
            operator_name       TEXT,
            approved_scope_json TEXT NOT NULL,
            window_start_utc    TEXT,
            window_end_utc      TEXT,
            operation_kind      TEXT,
            status              TEXT NOT NULL DEFAULT 'active',
            created_utc         TEXT NOT NULL,
            closed_utc          TEXT,
            notes               TEXT
        )
        """
    )
    if "engagement_id" not in _column_names(conn, "scans"):
        conn.execute("ALTER TABLE scans ADD COLUMN engagement_id TEXT")


def _create_workspace_objects(conn: sqlite3.Connection) -> None:
    """Idempotently add the workspaces table (additive, safe on any rung)."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS workspaces (
            workspace_id  TEXT PRIMARY KEY,
            name          TEXT NOT NULL,
            slug          TEXT NOT NULL,
            status        TEXT NOT NULL DEFAULT 'active',
            created_utc   TEXT NOT NULL,
            archived_utc  TEXT,
            notes         TEXT
        )
        """
    )


def _create_host_accounting_objects(conn: sqlite3.Connection) -> None:
    """Additive storage for reachability provenance and discovery totals."""
    tables = {
        str(row[0])
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    if "parsed_hosts" not in tables:
        return
    if "reachability" not in _column_names(conn, "parsed_hosts"):
        conn.execute(
            "ALTER TABLE parsed_hosts ADD COLUMN reachability "
            "TEXT NOT NULL DEFAULT 'confirmed'"
        )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS phase_discovery_stats (
            run_id                        TEXT NOT NULL REFERENCES runs(run_id),
            phase_id                      TEXT NOT NULL,
            targeted_addresses            INTEGER NOT NULL,
            confirmed_responsive_hosts    INTEGER NOT NULL,
            confirmed_nonresponsive_hosts INTEGER NOT NULL,
            PRIMARY KEY (run_id, phase_id)
        )
        """
    )


def _add_run_state_provenance_columns(conn: sqlite3.Connection) -> None:
    existing = _column_names(conn, "run_state")
    for name, default in (
        ("failed_phase_ids_json", "'[]'"),
        ("planned_engine_provenance_json", "'{}'"),
        ("preflight_validations_json", "'{}'"),
        ("engine_mismatches_json", "'{}'"),
    ):
        if name not in existing:
            conn.execute(
                f"ALTER TABLE run_state ADD COLUMN {name} TEXT NOT NULL DEFAULT {default}"
            )


def _create_v_services_view(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE VIEW IF NOT EXISTS v_services AS
        SELECT
            ph.run_id AS run_id,
            ph.address AS host,
            pp.port AS port,
            pp.proto AS proto,
            MAX(pp.state) AS state,
            MAX(pp.service) AS service,
            MAX(pp.version) AS version,
            MAX(pp.banner) AS banner,
            COUNT(*) AS observed_phase_count
        FROM parsed_ports pp
        JOIN parsed_hosts ph ON ph.rowid = pp.host_rowid
        GROUP BY ph.run_id, ph.address, pp.port, pp.proto
        """
    )


def init_db(conn: sqlite3.Connection) -> None:
    """Idempotently apply the current schema to ``conn``.

    Migration ladder:

    - ``user_version == 0`` (empty DB): apply full v2 DDL in one transaction
      and bump ``user_version`` to 2.
    - ``user_version == 1`` (legacy v1 DB): apply ONLY the new
      ``idx_parsed_hosts_run`` index and bump ``user_version`` to 2. Per
      D018 the v1->v2 step deliberately does NOT retro-add the FK on
      ``parsed_hosts.run_id``: SQLite cannot add a FK to an existing
      column without rebuilding the table (CREATE TABLE ... AS / rename
      dance), and the cost is not justified for the legacy window.
      Fresh v2 DBs do enforce the FK.
    - ``user_version == 2``: no-op.
    - ``user_version > 2``: raise ``StorageError`` (newer than supported).

    All write paths use a single transaction and roll back on failure
    (no partial migration / init).
    """
    current = get_schema_version(conn)

    if current == SCHEMA_VERSION:
        return

    if current > SCHEMA_VERSION:
        raise StorageError(
            f"database user_version={current} is newer than supported "
            f"SCHEMA_VERSION={SCHEMA_VERSION}; refusing to open"
        )

    if current == 0:
        # Fresh database: apply full v2 DDL atomically.
        try:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            for stmt in DDL:
                conn.execute(stmt)
            # PRAGMA user_version cannot be parameterized.
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise StorageError(
                f"failed to initialize schema v{SCHEMA_VERSION}: {exc}"
            ) from exc
        return

    if current == 1:
        # v1 -> v4: add the parsed_hosts index, nullable audit hash columns,
        # and provenance-backed run_state JSON columns. FK on parsed_hosts.run_id
        # is intentionally NOT retro-added (D018).
        try:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_parsed_hosts_run "
                "ON parsed_hosts(run_id)"
            )
            _add_audit_hash_columns(conn)
            _add_run_state_provenance_columns(conn)
            _create_v_services_view(conn)
            _create_engagement_objects(conn)
            _create_workspace_objects(conn)
            _create_host_accounting_objects(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise StorageError(
                f"failed to migrate schema v1->v{SCHEMA_VERSION}: {exc}"
            ) from exc
        return

    if current == 2:
        # v2 -> v4: add nullable tamper-evidence columns for new audit rows and
        # provenance-backed run_state JSON columns.
        try:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            _add_audit_hash_columns(conn)
            _add_run_state_provenance_columns(conn)
            _create_v_services_view(conn)
            _create_engagement_objects(conn)
            _create_workspace_objects(conn)
            _create_host_accounting_objects(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise StorageError(
                f"failed to migrate schema v2->v{SCHEMA_VERSION}: {exc}"
            ) from exc
        return

    if current == 3:
        try:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            _add_run_state_provenance_columns(conn)
            _create_v_services_view(conn)
            _create_engagement_objects(conn)
            _create_workspace_objects(conn)
            _create_host_accounting_objects(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise StorageError(
                f"failed to migrate schema v3->v{SCHEMA_VERSION}: {exc}"
            ) from exc
        return

    if current == 4:
        try:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            _create_v_services_view(conn)
            _create_engagement_objects(conn)
            _create_workspace_objects(conn)
            _create_host_accounting_objects(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise StorageError(
                f"failed to migrate schema v4->v{SCHEMA_VERSION}: {exc}"
            ) from exc
        return

    if current == 5:
        try:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            _create_v_services_view(conn)
            _create_engagement_objects(conn)
            _create_workspace_objects(conn)
            _create_host_accounting_objects(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise StorageError(
                f"failed to migrate schema v5->v{SCHEMA_VERSION}: {exc}"
            ) from exc
        return

    if current == 6:
        try:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            _create_engagement_objects(conn)
            _create_workspace_objects(conn)
            _create_host_accounting_objects(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise StorageError(
                f"failed to migrate schema v6->v{SCHEMA_VERSION}: {exc}"
            ) from exc
        return

    if current == 7:
        try:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            _create_workspace_objects(conn)
            _create_host_accounting_objects(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise StorageError(
                f"failed to migrate schema v7->v{SCHEMA_VERSION}: {exc}"
            ) from exc
        return

    if current == 8:
        try:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN")
            _create_host_accounting_objects(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()
        except Exception as exc:
            conn.rollback()
            raise StorageError(
                f"failed to migrate schema v8->v{SCHEMA_VERSION}: {exc}"
            ) from exc
        return

    # current is between 0 and SCHEMA_VERSION but not covered by a rung.
    raise StorageError(
        f"migration ladder needed for v{current}->v{SCHEMA_VERSION}"
    )


__all__ = ["SCHEMA_VERSION", "DDL", "init_db", "get_schema_version"]
