"""Parsed-result repository: persists ``ParsedHost`` / ``ParsedPort`` rows (P6-T01).

These functions are thin SQL helpers over a caller-supplied
``sqlite3.Connection``. They never manage transactions; the caller owns
``BEGIN``/``COMMIT``/``ROLLBACK``.

Serialization conventions (so reads round-trip cleanly):

- ``hostnames_json``: always a JSON array. Empty hosts list is stored as
  ``"[]"`` (not NULL). This preserves the difference between "scanned,
  no hostname returned" and "field absent / not parsed".
- ``os_fingerprint_json``: a JSON object when present, else SQL NULL.
- ``insert_parsed_ports`` uses ``executemany`` for bulk inserts.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable

from korona.core.coalesce import coalesce_hosts
from korona.core.models.results import DiscoveryStats, ParsedHost, ParsedPhaseResult, ParsedPort


def insert_parsed_host(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    phase_id: str,
    host: ParsedHost,
) -> int:
    """Insert one ``parsed_hosts`` row. Returns the new ``host_rowid`` (int).

    Serializes hostnames as a JSON array, ``os_fingerprint`` as a JSON
    object (or NULL). Does NOT insert ports — call
    :func:`insert_parsed_ports` separately.
    """
    hostnames_json = json.dumps(list(host.hostnames))
    os_fingerprint_json = (
        json.dumps(dict(host.os_fingerprint))
        if host.os_fingerprint is not None
        else None
    )

    cursor = conn.execute(
        """
        INSERT INTO parsed_hosts
            (run_id, phase_id, address, status, reachability,
             hostnames_json, os_fingerprint_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            phase_id,
            host.address,
            host.status,
            host.reachability,
            hostnames_json,
            os_fingerprint_json,
        ),
    )
    rowid = cursor.lastrowid
    if rowid is None:
        raise RuntimeError("SQLite insert did not return a rowid")
    return rowid


def insert_parsed_ports(
    conn: sqlite3.Connection,
    *,
    host_rowid: int,
    ports: Iterable[ParsedPort],
) -> None:
    """Bulk-insert ports for a single host using ``executemany``.

    No-op if ``ports`` is empty. Caller owns the transaction.
    """
    rows = [
        (
            host_rowid,
            port.port,
            port.proto,
            port.state,
            port.service,
            port.version,
            port.banner,
        )
        for port in ports
    ]
    if not rows:
        return
    conn.executemany(
        """
        INSERT INTO parsed_ports
            (host_rowid, port, proto, state, service, version, banner)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        rows,
    )


def insert_parsed_phase(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    phase_id: str,
    result: ParsedPhaseResult,
) -> int:
    """Insert every host (and its ports) from ``result``.

    Returns the number of hosts inserted. Caller owns the transaction.
    """
    host_count = 0
    for host in result.hosts:
        host_rowid = insert_parsed_host(
            conn, run_id=run_id, phase_id=phase_id, host=host
        )
        insert_parsed_ports(conn, host_rowid=host_rowid, ports=host.ports)
        host_count += 1
    return host_count


def insert_discovery_stats(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    phase_id: str,
    stats: DiscoveryStats,
) -> None:
    """Persist authoritative Nmap discovery totals for one phase."""
    conn.execute(
        """
        INSERT OR REPLACE INTO phase_discovery_stats
            (run_id, phase_id, targeted_addresses, confirmed_responsive_hosts,
             confirmed_nonresponsive_hosts)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            run_id,
            phase_id,
            stats.targeted_addresses,
            stats.confirmed_responsive_hosts,
            stats.confirmed_nonresponsive_hosts,
        ),
    )


def list_discovery_stats_for_run(
    conn: sqlite3.Connection,
    run_id: str,
) -> list[DiscoveryStats]:
    """Return persisted discovery totals in phase order for ``run_id``."""
    rows = conn.execute(
        """
        SELECT targeted_addresses, confirmed_responsive_hosts,
               confirmed_nonresponsive_hosts
        FROM phase_discovery_stats
        WHERE run_id = ?
        ORDER BY phase_id ASC
        """,
        (run_id,),
    ).fetchall()
    return [
        DiscoveryStats(
            targeted_addresses=int(row["targeted_addresses"]),
            confirmed_responsive_hosts=int(row["confirmed_responsive_hosts"]),
            confirmed_nonresponsive_hosts=int(row["confirmed_nonresponsive_hosts"]),
        )
        for row in rows
    ]


def list_hosts_for_run(
    conn: sqlite3.Connection, run_id: str
) -> list[sqlite3.Row]:
    """All ``parsed_hosts`` rows for ``run_id`` ordered by (phase_id, address).

    Returns an empty list when no rows match.
    """
    return list(
        conn.execute(
            """
            SELECT * FROM parsed_hosts
            WHERE run_id = ?
            ORDER BY phase_id ASC, address ASC
            """,
            (run_id,),
        ).fetchall()
    )


def list_ports_for_host(
    conn: sqlite3.Connection, host_rowid: int
) -> list[sqlite3.Row]:
    """All ``parsed_ports`` rows for one host ordered by (port, proto)."""
    return list(
        conn.execute(
            """
            SELECT * FROM parsed_ports
            WHERE host_rowid = ?
            ORDER BY port ASC, proto ASC
            """,
            (host_rowid,),
        ).fetchall()
    )


def count_hosts_for_run(conn: sqlite3.Connection, run_id: str) -> int:
    """``COUNT(*)`` of ``parsed_hosts`` rows for ``run_id``. 0 for unknown run."""
    row = conn.execute(
        "SELECT COUNT(*) FROM parsed_hosts WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    return int(row[0])


def list_hosts_with_ports(
    conn: sqlite3.Connection, run_id: str
) -> list[ParsedHost]:
    """Fetch unique hosts + deduplicated ports for ``run_id`` via v_services.

    Port data comes from the ``v_services`` view, which groups by
    ``(run_id, address, port, proto)`` so duplicate raw phase rows for the
    same service surface as exactly one tuple (BUG-04).  Host metadata
    (status, hostnames, os_fingerprint) is still read from ``parsed_hosts``
    and merged across phases by :func:`coalesce_hosts`.

    Single source of truth for "DB rows -> ParsedHost". Used by both
    inventory_repo (P7) and diff/loader (P6).
    """
    # Deduplicated port data: one row per (run_id, address, port, proto).
    port_rows = conn.execute(
        """
        SELECT host, port, proto, state, service, version, banner
        FROM v_services
        WHERE run_id = ?
        ORDER BY host ASC, port ASC, proto ASC
        """,
        (run_id,),
    ).fetchall()

    ports_by_addr: dict[str, list[ParsedPort]] = {}
    for p in port_rows:
        ports_by_addr.setdefault(p["host"], []).append(
            ParsedPort(
                port=int(p["port"]),
                proto=p["proto"],
                state=p["state"],
                service=p["service"],
                version=p["version"],
                banner=p["banner"],
            )
        )

    # Host metadata (no ports yet) — coalesce_hosts merges multi-phase rows.
    meta_only: list[ParsedHost] = []
    for host_row in list_hosts_for_run(conn, run_id):
        hostnames_json = host_row["hostnames_json"]
        hostnames = json.loads(hostnames_json) if hostnames_json else []
        os_fp_json = host_row["os_fingerprint_json"]
        os_fingerprint = json.loads(os_fp_json) if os_fp_json else None
        meta_only.append(
            ParsedHost(
                address=host_row["address"],
                status=host_row["status"] or "up",
                reachability=host_row["reachability"] or "confirmed",
                hostnames=hostnames,
                ports=[],
                os_fingerprint=os_fingerprint,
            )
        )

    coalesced = coalesce_hosts(meta_only)
    return [
        host.model_copy(update={"ports": ports_by_addr.get(host.address, [])})
        for host in coalesced
    ]


__all__ = [
    "insert_parsed_host",
    "insert_parsed_ports",
    "insert_parsed_phase",
    "insert_discovery_stats",
    "list_discovery_stats_for_run",
    "list_hosts_for_run",
    "list_ports_for_host",
    "count_hosts_for_run",
    "list_hosts_with_ports",
]
