"""Tests for ``korona.storage.repositories.inventory_repo`` (P7-T01).

Builds a :class:`RunInventory` from SQLite rows. FKs are disabled so we
only need to seed the rows the repo actually reads from.
"""

from __future__ import annotations

import sqlite3

import pytest

from korona.core.models.results import DiscoveryStats, ParsedHost, ParsedPhaseResult, ParsedPort
from korona.exceptions import KoronaError
from korona.storage.repositories import parsed_repo, scan_repo
from korona.storage.repositories.inventory_repo import read_inventory
from korona.storage.schema import init_db


@pytest.fixture
def conn() -> sqlite3.Connection:
    """In-memory connection with FKs off (mirrors test_storage_parsed_repo)."""
    c = sqlite3.connect(":memory:", isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = OFF")
    init_db(c)
    return c


def _seed_scan(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    plan_id: str | None,
) -> None:
    scan_repo.insert_scan(
        conn,
        scan_id=scan_id,
        plan_id=plan_id,
        created_utc="2026-05-24T00:00:00Z",
    )


def _seed_run_basic(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    scan_id: str,
    outdir: str = "/tmp/out",
    started_utc: str = "2026-05-24T00:00:00Z",
) -> None:
    scan_repo.insert_run(
        conn,
        run_id=run_id,
        scan_id=scan_id,
        outdir=outdir,
        started_utc=started_utc,
    )


def _finalize_run(
    conn: sqlite3.Connection,
    *,
    run_id: str,
    ended_utc: str = "2026-05-24T00:00:12Z",
    succeeded: bool = True,
    duration_ms: int = 12345,
) -> None:
    scan_repo.mark_run_done(
        conn,
        run_id=run_id,
        ended_utc=ended_utc,
        succeeded=succeeded,
        duration_ms=duration_ms,
    )

def _seed_plan_phase(
    conn: sqlite3.Connection,
    *,
    plan_id: str,
    phase_id: str,
    phase_index: int,
    engine: str,
) -> None:
    conn.execute(
        """
        INSERT INTO phases
            (plan_id, phase_id, phase_index, kind, name, engine, argv_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (plan_id, phase_id, phase_index, "port_scan", phase_id, engine, "[]"),
    )


def test_round_trip_returns_full_inventory(conn: sqlite3.Connection) -> None:
    """One scan + finalized run + 2 phases worth of parsed data."""
    _seed_scan(conn, scan_id="scan-1", plan_id="plan-abc")
    _seed_run_basic(conn, run_id="run-1", scan_id="scan-1")
    _finalize_run(
        conn,
        run_id="run-1",
        ended_utc="2026-05-24T00:00:12Z",
        succeeded=True,
        duration_ms=12345,
    )

    # Phase A: 2 hosts, 3 ports total (2 + 1).
    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-1",
        phase_id="phase-a",
        result=ParsedPhaseResult(
            hosts=[
                ParsedHost(
                    address="10.0.0.1",
                    ports=[
                        ParsedPort(port=22, proto="tcp", state="open", service="ssh"),
                        ParsedPort(port=80, proto="tcp", state="open", service="http"),
                    ],
                ),
                ParsedHost(
                    address="10.0.0.2",
                    ports=[
                        ParsedPort(port=443, proto="tcp", state="open", service="https"),
                    ],
                ),
            ]
        ),
    )
    # Phase B: 1 host, 2 ports.
    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-1",
        phase_id="phase-b",
        result=ParsedPhaseResult(
            hosts=[
                ParsedHost(
                    address="10.0.0.3",
                    ports=[
                        ParsedPort(port=25, proto="tcp", state="open", service="smtp"),
                        ParsedPort(port=53, proto="udp", state="open", service="dns"),
                    ],
                ),
            ]
        ),
    )

    inv = read_inventory(conn, "run-1")
    assert inv.run_id == "run-1"
    assert inv.scan_id == "scan-1"
    assert inv.plan_id == "plan-abc"
    assert inv.succeeded is True
    assert inv.duration_ms == 12345
    assert inv.started_utc == "2026-05-24T00:00:00Z"
    assert inv.ended_utc == "2026-05-24T00:00:12Z"
    assert inv.outdir == "/tmp/out"
    assert len(inv.hosts) == 3
    assert len(inv.phases) == 2
    assert sum(p.parsed_host_count for p in inv.phases) == 3
    assert sum(p.parsed_port_count for p in inv.phases) == 5


def test_missing_run_raises_korona_error(conn: sqlite3.Connection) -> None:
    with pytest.raises(KoronaError) as excinfo:
        read_inventory(conn, "no-such-run")
    assert "not found" in str(excinfo.value)


def test_run_with_no_parsed_data_returns_empty_hosts(
    conn: sqlite3.Connection,
) -> None:
    """Inventory does NOT require parsed data (unlike diff)."""
    _seed_scan(conn, scan_id="scan-1", plan_id="plan-x")
    _seed_run_basic(conn, run_id="run-empty", scan_id="scan-1")
    _finalize_run(conn, run_id="run-empty")

    inv = read_inventory(conn, "run-empty")
    assert inv.hosts == []
    assert inv.phases == []
    assert inv.scan_id == "scan-1"
    assert inv.plan_id == "plan-x"


def test_inflight_run_has_none_succeeded_and_duration(
    conn: sqlite3.Connection,
) -> None:
    """An in-progress run has ended_utc / succeeded / duration_ms all NULL.

    The model must surface None — not coerce a SQL NULL succeeded into
    ``bool(None) == False``. (Catches the "always do bool()" mistake.)
    """
    _seed_scan(conn, scan_id="scan-1", plan_id="plan-1")
    _seed_run_basic(conn, run_id="run-inflight", scan_id="scan-1")
    # Do NOT call mark_run_done — leave the row with ended_utc/succeeded/duration_ms NULL.

    inv = read_inventory(conn, "run-inflight")
    assert inv.ended_utc is None
    assert inv.succeeded is None
    assert inv.duration_ms is None


def test_plan_id_none_when_scan_missing_plan_id(
    conn: sqlite3.Connection,
) -> None:
    _seed_scan(conn, scan_id="scan-noplan", plan_id=None)
    _seed_run_basic(conn, run_id="run-noplan", scan_id="scan-noplan")
    _finalize_run(conn, run_id="run-noplan")

    inv = read_inventory(conn, "run-noplan")
    assert inv.plan_id is None
    assert inv.scan_id == "scan-noplan"


def test_phase_summary_aggregates_correctly(conn: sqlite3.Connection) -> None:
    """Per-phase host/port counts in inventory.phases match seeded data."""
    _seed_scan(conn, scan_id="scan-1", plan_id="plan-1")
    _seed_run_basic(conn, run_id="run-1", scan_id="scan-1")
    _finalize_run(conn, run_id="run-1")
    _seed_plan_phase(conn, plan_id="plan-1", phase_id="phase-alpha", phase_index=0, engine="nmap")
    _seed_plan_phase(conn, plan_id="plan-1", phase_id="phase-beta", phase_index=1, engine="masscan")

    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-1",
        phase_id="phase-alpha",
        result=ParsedPhaseResult(
            hosts=[
                ParsedHost(
                    address="10.0.0.1",
                    ports=[
                        ParsedPort(port=22, proto="tcp", state="open"),
                        ParsedPort(port=80, proto="tcp", state="open"),
                        ParsedPort(port=443, proto="tcp", state="open"),
                    ],
                ),
            ]
        ),
    )
    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-1",
        phase_id="phase-beta",
        result=ParsedPhaseResult(
            hosts=[
                ParsedHost(
                    address="10.0.0.2",
                    ports=[ParsedPort(port=53, proto="udp", state="open")],
                ),
                ParsedHost(
                    address="10.0.0.3",
                    ports=[],
                ),
            ]
        ),
    )

    inv = read_inventory(conn, "run-1")
    assert len(inv.phases) == 2
    by_id = {p.phase_id: p for p in inv.phases}
    assert by_id["phase-alpha"].parsed_host_count == 1
    assert by_id["phase-alpha"].parsed_port_count == 3
    assert by_id["phase-beta"].parsed_host_count == 2
    assert by_id["phase-beta"].parsed_port_count == 1
    assert by_id["phase-alpha"].engine == "nmap"
    assert by_id["phase-beta"].engine == "masscan"
    # Duration/succeeded are still placeholders for DB-derived summaries.
    for p in inv.phases:
        assert p.duration_ms == 0
        assert p.succeeded is True


def test_duplicate_hosts_are_coalesced_and_phase_summaries_stay_separate(
    conn: sqlite3.Connection,
) -> None:
    _seed_scan(conn, scan_id="scan-dup", plan_id="plan-dup")
    _seed_run_basic(conn, run_id="run-dup", scan_id="scan-dup")
    _finalize_run(conn, run_id="run-dup")

    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-dup",
        phase_id="phase-alpha",
        result=ParsedPhaseResult(
            hosts=[
                ParsedHost(
                    address="10.0.0.1",
                    status="down",
                    hostnames=["Foo.EXAMPLE"],
                    ports=[
                        ParsedPort(
                            port=22,
                            proto="tcp",
                            state="open",
                            service="ssh",
                        ),
                        ParsedPort(
                            port=443,
                            proto="tcp",
                            state="open",
                            service="https",
                        ),
                    ],
                ),
            ]
        ),
    )
    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-dup",
        phase_id="phase-beta",
        result=ParsedPhaseResult(
            hosts=[
                ParsedHost(
                    address="10.0.0.1",
                    status="up",
                    hostnames=["bar.example", "foo.example"],
                    ports=[
                        ParsedPort(
                            port=22,
                            proto="tcp",
                            state="open",
                            service="ssh",
                            version="OpenSSH 9.0",
                        ),
                        ParsedPort(
                            port=25,
                            proto="tcp",
                            state="open",
                            service="smtp",
                        ),
                    ],
                    os_fingerprint={"name": "Linux", "accuracy": "95"},
                ),
            ]
        ),
    )

    inv = read_inventory(conn, "run-dup")

    assert len(inv.hosts) == 1
    host = inv.hosts[0]
    assert host.address == "10.0.0.1"
    assert host.status == "up"
    assert host.hostnames == ["bar.example", "Foo.EXAMPLE"]
    assert [(p.port, p.proto) for p in host.ports] == [
        (22, "tcp"),
        (25, "tcp"),
        (443, "tcp"),
    ]
    merged_22 = host.ports[0]
    assert merged_22.version == "OpenSSH 9.0"
    assert host.os_fingerprint == {"name": "Linux", "accuracy": "95"}

    by_id = {p.phase_id: p for p in inv.phases}
    assert by_id["phase-alpha"].parsed_host_count == 1
    assert by_id["phase-alpha"].parsed_port_count == 2
    assert by_id["phase-beta"].parsed_host_count == 1
    assert by_id["phase-beta"].parsed_port_count == 2
    assert sum(p.parsed_host_count for p in inv.phases) == 2
    assert sum(p.parsed_port_count for p in inv.phases) == 4


def test_three_phases_same_host_disjoint_ports_union(
    conn: sqlite3.Connection,
) -> None:
    """F-013: three phases hitting one host with disjoint ports coalesce to a
    single host with the union of ports, while each phase summary stays separate.
    """
    _seed_scan(conn, scan_id="scan-tri", plan_id="plan-tri")
    _seed_run_basic(conn, run_id="run-tri", scan_id="scan-tri")
    _finalize_run(conn, run_id="run-tri")

    for phase_id, port in (("phase-alpha", 22), ("phase-beta", 80), ("phase-gamma", 443)):
        parsed_repo.insert_parsed_phase(
            conn,
            run_id="run-tri",
            phase_id=phase_id,
            result=ParsedPhaseResult(
                hosts=[
                    ParsedHost(
                        address="10.0.0.1",
                        status="up",
                        ports=[ParsedPort(port=port, proto="tcp", state="open")],
                    ),
                ]
            ),
        )

    inv = read_inventory(conn, "run-tri")

    assert len(inv.hosts) == 1
    host = inv.hosts[0]
    assert host.address == "10.0.0.1"
    assert [(p.port, p.proto) for p in host.ports] == [
        (22, "tcp"),
        (80, "tcp"),
        (443, "tcp"),
    ]

    by_id = {p.phase_id: p for p in inv.phases}
    assert set(by_id) == {"phase-alpha", "phase-beta", "phase-gamma"}
    assert all(by_id[pid].parsed_port_count == 1 for pid in by_id)
    assert sum(p.parsed_port_count for p in inv.phases) == 3


def test_duplicate_phase_rows_for_same_port_surface_as_one_service(
    conn: sqlite3.Connection,
) -> None:
    """BUG-04: same (run_id, host, port, proto) across two phases must appear
    as exactly one unique service tuple in the inventory host list, not two.
    """
    _seed_scan(conn, scan_id="scan-bug04", plan_id=None)
    _seed_run_basic(conn, run_id="run-bug04", scan_id="scan-bug04")
    _finalize_run(conn, run_id="run-bug04")

    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-bug04",
        phase_id="phase-1",
        result=ParsedPhaseResult(
            hosts=[
                ParsedHost(
                    address="10.0.0.1",
                    ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
                ),
            ]
        ),
    )
    # Same host, same port, same proto in a second phase.
    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-bug04",
        phase_id="phase-2",
        result=ParsedPhaseResult(
            hosts=[
                ParsedHost(
                    address="10.0.0.1",
                    ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
                ),
            ]
        ),
    )

    inv = read_inventory(conn, "run-bug04")
    assert len(inv.hosts) == 1
    host = inv.hosts[0]
    assert host.address == "10.0.0.1"
    # Two raw phase rows for the same port → exactly one unique service tuple.
    assert [(p.port, p.proto) for p in host.ports] == [(80, "tcp")]


def test_inventory_preserves_discovery_accounting_and_assumed_reachability(
    conn: sqlite3.Connection,
) -> None:
    _seed_scan(conn, scan_id="scan-accounting", plan_id="plan-accounting")
    conn.execute(
        """
        INSERT INTO plans
            (plan_id, plan_hash, plan_json, target_count, tcp_port_count, udp_port_count, created_utc)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        ("plan-accounting", "plan-accounting", "{}", 254, 0, 0, "2026-05-24T00:00:00Z"),
    )
    _seed_run_basic(conn, run_id="run-accounting", scan_id="scan-accounting")
    _finalize_run(conn, run_id="run-accounting")

    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-accounting",
        phase_id="discovery",
        result=ParsedPhaseResult(
            hosts=[ParsedHost(address="10.0.0.1", reachability="confirmed")]
        ),
    )
    parsed_repo.insert_discovery_stats(
        conn,
        run_id="run-accounting",
        phase_id="discovery",
        stats=DiscoveryStats(
            targeted_addresses=254,
            confirmed_responsive_hosts=5,
            confirmed_nonresponsive_hosts=249,
        ),
    )
    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-accounting",
        phase_id="port-scan",
        result=ParsedPhaseResult(
            hosts=[
                ParsedHost(
                    address="10.0.0.1",
                    reachability="assumed",
                    ports=[ParsedPort(port=443, proto="tcp", state="open")],
                ),
                ParsedHost(address="10.0.0.2", reachability="assumed"),
                ParsedHost(address="10.0.0.3", reachability="assumed"),
            ]
        ),
    )

    inv = read_inventory(conn, "run-accounting")

    assert inv.host_accounting.targeted_addresses == 254
    assert inv.host_accounting.confirmed_responsive_hosts == 5
    assert inv.host_accounting.confirmed_nonresponsive_hosts == 249
    assert inv.host_accounting.assumed_up_addresses == 3
    assert inv.host_accounting.assumed_only_hosts == 2
    assert inv.host_accounting.hosts_with_open_services == 1
    assert inv.hosts[0].reachability == "confirmed"
