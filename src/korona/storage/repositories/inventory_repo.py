"""Inventory repository (P7-T01): build RunInventory from SQLite rows.

Joins ``runs`` + ``scans`` for top-level metadata and delegates to
``parsed_repo.list_hosts_with_ports`` for the host/port reconstruction.
Phase summaries come from the parsed counts per phase (one PhaseSummary
per distinct ``phase_id`` observed in parsed_hosts for this run; if no
parsed data exists, returns an empty phases list).

The inventory does not include the canonical phase definitions from the
``phases`` table — those are stored per plan_id, and the inventory is
per-run. If callers need plan details they can read plan.json.
"""

from __future__ import annotations

import sqlite3

from korona.core.models.inventory import HostAccounting, PhaseSummary, RunInventory
from korona.core.models.results import ParsedHost
from korona.exceptions import KoronaError
from korona.storage.repositories import parsed_repo, scan_repo


def read_inventory(conn: sqlite3.Connection, run_id: str) -> RunInventory:
    """Build a :class:`RunInventory` for ``run_id``.

    Raises:
        KoronaError: if ``run_id`` is not in the ``runs`` table.
    """
    run_row = scan_repo.get_run(conn, run_id)
    if run_row is None:
        raise KoronaError(f"run {run_id!r} not found")

    scan_id = run_row["scan_id"]
    scan_row = scan_repo.get_scan(conn, scan_id)
    plan_id = scan_row["plan_id"] if scan_row is not None else None
    plan_row = scan_repo.get_plan(conn, plan_id) if plan_id is not None else None
    # engagement/operator header (additive; None for ungoverned runs). The
    # engagement_id column is guaranteed present after schema migration, so a
    # direct lookup is safe (NULL for pre-engagement scans).
    operator_id = scan_row["operator_id"] if scan_row is not None else None
    engagement_id = scan_row["engagement_id"] if scan_row is not None else None

    ended_utc = run_row["ended_utc"]
    succeeded_raw = run_row["succeeded"]
    duration_ms = run_row["duration_ms"]
    succeeded = bool(succeeded_raw) if succeeded_raw is not None else None

    hosts = parsed_repo.list_hosts_with_ports(conn, run_id)
    host_accounting = _build_host_accounting(conn, run_id, plan_row, hosts)

    # Build PhaseSummary list from the parsed_hosts/parsed_ports per phase.
    # Iterate raw rows (not reconstructed ParsedHost objects) so we can
    # group by phase_id, which only the rows know.
    phases = _build_phase_summaries(conn, run_id)

    return RunInventory(
        run_id=run_id,
        scan_id=scan_id,
        plan_id=plan_id,
        operator_id=operator_id,
        engagement_id=engagement_id,
        started_utc=run_row["started_utc"],
        ended_utc=ended_utc,
        succeeded=succeeded,
        duration_ms=duration_ms,
        outdir=run_row["outdir"],
        phases=phases,
        hosts=hosts,
        host_accounting=host_accounting,
    )


def _build_host_accounting(
    conn: sqlite3.Connection,
    run_id: str,
    plan_row: sqlite3.Row | None,
    hosts: list[ParsedHost],
) -> HostAccounting:
    stats = parsed_repo.list_discovery_stats_for_run(conn, run_id)
    discovery = stats[0] if len(stats) == 1 else None
    targeted_addresses = (
        int(plan_row["target_count"])
        if plan_row is not None and plan_row["target_count"] is not None
        else (discovery.targeted_addresses if discovery is not None else None)
    )
    if discovery is None:
        return HostAccounting(
            targeted_addresses=targeted_addresses,
            hosts_with_open_services=sum(
                1 for host in hosts if any(port.state == "open" for port in host.ports)
            ),
        )

    assumed_up_addresses = int(
        conn.execute(
            """
            SELECT COUNT(DISTINCT address)
            FROM parsed_hosts
            WHERE run_id = ? AND reachability = 'assumed'
            """,
            (run_id,),
        ).fetchone()[0]
    )
    return HostAccounting(
        targeted_addresses=targeted_addresses,
        confirmed_responsive_hosts=discovery.confirmed_responsive_hosts,
        confirmed_nonresponsive_hosts=discovery.confirmed_nonresponsive_hosts,
        assumed_up_addresses=assumed_up_addresses,
        assumed_only_hosts=sum(1 for host in hosts if host.reachability == "assumed"),
        hosts_with_open_services=sum(
            1 for host in hosts if any(port.state == "open" for port in host.ports)
        ),
    )


def _build_phase_summaries(
    conn: sqlite3.Connection, run_id: str
) -> list[PhaseSummary]:
    """Aggregate per-phase host+port counts for ``run_id``."""
    rows = conn.execute(
        """
        SELECT
            ph.phase_id AS phase_id,
            plan_phases.engine AS engine,
            COUNT(DISTINCT ph.rowid) AS host_count,
            COALESCE(SUM(port_counts.cnt), 0) AS port_count
        FROM parsed_hosts ph
        JOIN runs r ON r.run_id = ph.run_id
        LEFT JOIN scans s ON s.scan_id = r.scan_id
        LEFT JOIN phases plan_phases
            ON plan_phases.plan_id = s.plan_id
           AND plan_phases.phase_id = ph.phase_id
        LEFT JOIN (
            SELECT host_rowid, COUNT(*) AS cnt
            FROM parsed_ports
            GROUP BY host_rowid
        ) AS port_counts ON port_counts.host_rowid = ph.rowid
        WHERE ph.run_id = ?
        GROUP BY ph.phase_id, plan_phases.engine
        ORDER BY ph.phase_id ASC
        """,
        (run_id,),
    ).fetchall()
    # Duration/succeeded are not persisted per phase in the DB (those live in
    # RunReport.PhaseRunResult at scan time). Engine is plan metadata, so carry
    # it from phases.engine when the plan phase row exists; keep "unknown" only
    # as a defensive fallback for legacy/incomplete DB rows.
    return [
        PhaseSummary(
            phase_id=r["phase_id"],
            engine=r["engine"] or "unknown",
            duration_ms=0,
            succeeded=True,
            parsed_host_count=int(r["host_count"]),
            parsed_port_count=int(r["port_count"]),
        )
        for r in rows
    ]


__all__ = ["read_inventory"]
