"""Tests for ``korona.storage.repositories.parsed_repo`` (P6-T01)."""

from __future__ import annotations

import sqlite3

import pytest

from korona.core.models.results import DiscoveryStats, ParsedHost, ParsedPhaseResult, ParsedPort
from korona.storage.repositories.parsed_repo import (
    count_hosts_for_run,
    insert_discovery_stats,
    insert_parsed_host,
    insert_parsed_phase,
    insert_parsed_ports,
    list_discovery_stats_for_run,
    list_hosts_for_run,
    list_ports_for_host,
)
from korona.storage.schema import init_db
from korona.storage.sqlite import connect


@pytest.fixture
def conn() -> sqlite3.Connection:
    """In-memory connection with FKs off for repo-surface tests.

    ``parsed_hosts.run_id`` now has a FK to ``runs(run_id)``; seeding parent
    rows would only test FK enforcement, which lives in test_storage_schema.
    """
    # isolation_level=None mirrors korona.storage.sqlite.connect() so callers
    # own transactions explicitly (no implicit BEGIN on DML).
    c = sqlite3.connect(":memory:", isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = OFF")
    init_db(c)
    return c


def _index_names(c: sqlite3.Connection) -> set[str]:
    rows = c.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'"
    ).fetchall()
    return {r[0] for r in rows}


def test_fresh_connect_sets_v2_and_creates_index(tmp_path) -> None:
    db = tmp_path / "korona.db"
    with connect(db) as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 9
        assert "idx_parsed_hosts_run" in _index_names(c)


def test_insert_parsed_phase_round_trips_one_host_two_ports(conn) -> None:
    host = ParsedHost(
        address="10.0.0.5",
        status="up",
        hostnames=["foo.example"],
        ports=[
            ParsedPort(port=22, proto="tcp", state="open", service="ssh"),
            ParsedPort(port=80, proto="tcp", state="open", service="http"),
        ],
    )
    result = ParsedPhaseResult(hosts=[host])
    inserted = insert_parsed_phase(
        conn, run_id="run-1", phase_id="phase-discovery", result=result
    )
    assert inserted == 1

    hosts = list_hosts_for_run(conn, "run-1")
    assert len(hosts) == 1
    assert hosts[0]["address"] == "10.0.0.5"
    assert hosts[0]["status"] == "up"
    assert hosts[0]["hostnames_json"] == '["foo.example"]'
    assert hosts[0]["os_fingerprint_json"] is None

    ports = list_ports_for_host(conn, hosts[0]["rowid"])
    assert [(p["port"], p["proto"], p["service"]) for p in ports] == [
        (22, "tcp", "ssh"),
        (80, "tcp", "http"),
    ]


def test_list_hosts_for_run_deterministic_order(conn) -> None:
    # Insert 3 hosts across 2 phases in shuffled order; expect (phase_id, address) sort.
    insert_parsed_host(
        conn,
        run_id="run-1",
        phase_id="phase-z",
        host=ParsedHost(address="10.0.0.9"),
    )
    insert_parsed_host(
        conn,
        run_id="run-1",
        phase_id="phase-a",
        host=ParsedHost(address="10.0.0.2"),
    )
    insert_parsed_host(
        conn,
        run_id="run-1",
        phase_id="phase-a",
        host=ParsedHost(address="10.0.0.1"),
    )

    rows = list_hosts_for_run(conn, "run-1")
    assert [(r["phase_id"], r["address"]) for r in rows] == [
        ("phase-a", "10.0.0.1"),
        ("phase-a", "10.0.0.2"),
        ("phase-z", "10.0.0.9"),
    ]


def test_count_hosts_for_run_unknown_run_returns_zero(conn) -> None:
    assert count_hosts_for_run(conn, "run-does-not-exist") == 0


def test_count_hosts_for_run_matches_inserts(conn) -> None:
    insert_parsed_host(
        conn, run_id="run-x", phase_id="p1", host=ParsedHost(address="1.1.1.1")
    )
    insert_parsed_host(
        conn, run_id="run-x", phase_id="p1", host=ParsedHost(address="1.1.1.2")
    )
    insert_parsed_host(
        conn, run_id="run-other", phase_id="p1", host=ParsedHost(address="1.1.1.3")
    )
    assert count_hosts_for_run(conn, "run-x") == 2
    assert count_hosts_for_run(conn, "run-other") == 1


def test_insert_parsed_ports_executemany_bulk_and_no_auto_tx(conn) -> None:
    host_rowid = insert_parsed_host(
        conn, run_id="run-big", phase_id="p", host=ParsedHost(address="10.0.0.100")
    )
    ports = [
        ParsedPort(port=p, proto="tcp", state="open") for p in range(1, 1001)
    ]
    assert conn.in_transaction is False
    insert_parsed_ports(conn, host_rowid=host_rowid, ports=ports)
    # Caller owns transactions — the repo must not have opened one.
    assert conn.in_transaction is False

    fetched = list_ports_for_host(conn, host_rowid)
    assert len(fetched) == 1000


def test_insert_parsed_host_serializes_os_fingerprint(conn) -> None:
    host = ParsedHost(
        address="10.0.0.7",
        os_fingerprint={"name": "Linux", "accuracy": "95"},
    )
    rowid = insert_parsed_host(conn, run_id="r", phase_id="p", host=host)
    row = conn.execute(
        "SELECT os_fingerprint_json FROM parsed_hosts WHERE rowid = ?",
        (rowid,),
    ).fetchone()
    assert row["os_fingerprint_json"] is not None
    assert '"name"' in row["os_fingerprint_json"]
    assert '"Linux"' in row["os_fingerprint_json"]


def test_insert_parsed_ports_empty_iterable_is_noop(conn) -> None:
    host_rowid = insert_parsed_host(
        conn, run_id="r", phase_id="p", host=ParsedHost(address="10.0.0.1")
    )
    insert_parsed_ports(conn, host_rowid=host_rowid, ports=[])
    assert list_ports_for_host(conn, host_rowid) == []


def test_list_hosts_with_ports_reconstructs_full_parsed_host(conn) -> None:
    host = ParsedHost(
        address="10.0.0.5",
        status="up",
        hostnames=["foo", "bar"],
        ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
        os_fingerprint={"name": "Linux"},
    )
    insert_parsed_phase(
        conn, run_id="r", phase_id="p",
        result=ParsedPhaseResult(hosts=[host]),
    )
    from korona.storage.repositories.parsed_repo import list_hosts_with_ports
    rebuilt = list_hosts_with_ports(conn, "r")
    assert len(rebuilt) == 1
    assert rebuilt[0].address == "10.0.0.5"
    assert rebuilt[0].hostnames == ["bar", "foo"]
    assert rebuilt[0].os_fingerprint == {"name": "Linux"}
    assert len(rebuilt[0].ports) == 1
    assert rebuilt[0].ports[0].service == "ssh"


def test_list_hosts_with_ports_deduplicates_same_port_across_phases(conn) -> None:
    """BUG-04: list_hosts_with_ports uses v_services so same (port, proto)
    across two phases surfaces as exactly one ParsedPort, not two.
    """
    insert_parsed_phase(
        conn, run_id="r", phase_id="phase-1",
        result=ParsedPhaseResult(
            hosts=[ParsedHost(
                address="10.0.0.1",
                ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
            )]
        ),
    )
    insert_parsed_phase(
        conn, run_id="r", phase_id="phase-2",
        result=ParsedPhaseResult(
            hosts=[ParsedHost(
                address="10.0.0.1",
                ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
            )]
        ),
    )
    from korona.storage.repositories.parsed_repo import list_hosts_with_ports
    rebuilt = list_hosts_with_ports(conn, "r")
    assert len(rebuilt) == 1
    assert [(p.port, p.proto) for p in rebuilt[0].ports] == [(80, "tcp")]


def test_parsed_repo_round_trips_assumed_reachability_and_discovery_stats(conn) -> None:
    insert_parsed_host(
        conn,
        run_id="run-accounting",
        phase_id="port-scan",
        host=ParsedHost(address="10.0.0.1", reachability="assumed"),
    )
    insert_discovery_stats(
        conn,
        run_id="run-accounting",
        phase_id="discovery",
        stats=DiscoveryStats(
            targeted_addresses=254,
            confirmed_responsive_hosts=5,
            confirmed_nonresponsive_hosts=249,
        ),
    )

    host = list_hosts_for_run(conn, "run-accounting")[0]
    stats = list_discovery_stats_for_run(conn, "run-accounting")

    assert host["reachability"] == "assumed"
    assert stats == [
        DiscoveryStats(
            targeted_addresses=254,
            confirmed_responsive_hosts=5,
            confirmed_nonresponsive_hosts=249,
        )
    ]
