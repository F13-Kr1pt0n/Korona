"""Tests for ``korona.core.diff.loader.compare_runs`` (P6-T04).

DB-IO glue: load parsed_hosts/parsed_ports for two runs, reconstruct
``ParsedHost``/``ParsedPort`` models, delegate to the pure diff engine.
"""

from __future__ import annotations

import sqlite3

import pytest

from korona.core.diff.loader import compare_runs
from korona.core.models.results import ParsedHost, ParsedPhaseResult, ParsedPort
from korona.exceptions import CrossPlanDiffError, DiffError, NoParsedDataError
from korona.storage.repositories import parsed_repo, scan_repo
from korona.storage.schema import init_db


@pytest.fixture
def conn() -> sqlite3.Connection:
    """In-memory connection with FKs off (mirrors test_storage_parsed_repo)."""
    c = sqlite3.connect(":memory:", isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = OFF")
    init_db(c)
    return c


def _seed_run(
    conn: sqlite3.Connection,
    *,
    scan_id: str,
    run_id: str,
    hosts: list[ParsedHost] | None,
    plan_id: str = "plan-1",
) -> None:
    """Insert a scan + run, and optionally a parsed phase. ``hosts=None`` skips parsed seed."""
    if scan_repo.get_scan(conn, scan_id) is None:
        scan_repo.insert_scan(
            conn,
            scan_id=scan_id,
            plan_id=plan_id,
            created_utc="2026-05-24T00:00:00Z",
        )
    if scan_repo.get_run(conn, run_id) is None:
        scan_repo.insert_run(
            conn,
            run_id=run_id,
            scan_id=scan_id,
            outdir="/tmp/x",
            started_utc="2026-05-24T00:00:00Z",
        )
    if hosts is not None:
        parsed_repo.insert_parsed_phase(
            conn,
            run_id=run_id,
            phase_id="phase-1",
            result=ParsedPhaseResult(hosts=hosts),
        )


def test_happy_path_one_host_changed(conn: sqlite3.Connection) -> None:
    baseline_hosts = [
        ParsedHost(
            address="10.0.0.1",
            ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
        )
    ]
    current_hosts = [
        ParsedHost(
            address="10.0.0.1",
            ports=[
                ParsedPort(port=22, proto="tcp", state="open", service="openssh")
            ],
        )
    ]
    _seed_run(conn, scan_id="scan-1", run_id="run-a", hosts=baseline_hosts)
    _seed_run(conn, scan_id="scan-1", run_id="run-b", hosts=current_hosts)

    result = compare_runs(conn, "run-a", "run-b")

    assert len(result.hosts_changed) == 1
    assert result.hosts_changed[0].address == "10.0.0.1"
    assert len(result.hosts_changed[0].port_changes) == 1
    port_change = result.hosts_changed[0].port_changes[0]
    assert port_change.before is not None
    assert port_change.after is not None
    assert port_change.before.service == "ssh"
    assert port_change.after.service == "openssh"


def test_missing_run_raises_diff_error(conn: sqlite3.Connection) -> None:
    _seed_run(
        conn,
        scan_id="scan-1",
        run_id="run-b",
        hosts=[ParsedHost(address="10.0.0.1")],
    )

    with pytest.raises(DiffError) as excinfo:
        compare_runs(conn, "missing", "run-b")

    assert "not found" in str(excinfo.value)


def test_cross_plan_raises_cross_plan_error(conn: sqlite3.Connection) -> None:
    # Two scans, each with its own plan_id (the cross-plan condition).
    _seed_run(
        conn,
        scan_id="scan-A",
        run_id="run-a",
        plan_id="plan-aaa",
        hosts=[ParsedHost(address="10.0.0.1")],
    )
    _seed_run(
        conn,
        scan_id="scan-B",
        run_id="run-b",
        plan_id="plan-bbb",
        hosts=[ParsedHost(address="10.0.0.2")],
    )

    with pytest.raises(CrossPlanDiffError) as excinfo:
        compare_runs(conn, "run-a", "run-b")

    message = str(excinfo.value)
    assert "plan-aaa" in message
    assert "plan-bbb" in message


def test_same_plan_different_scans_compares_ok(conn: sqlite3.Connection) -> None:
    # Two independent korona-scan invocations share plan_id when config is identical.
    # This is the common real-world case: rerun yesterday's scan today.
    _seed_run(
        conn,
        scan_id="scan-yesterday",
        run_id="run-old",
        plan_id="plan-shared",
        hosts=[ParsedHost(address="10.0.0.1")],
    )
    _seed_run(
        conn,
        scan_id="scan-today",
        run_id="run-new",
        plan_id="plan-shared",
        hosts=[
            ParsedHost(address="10.0.0.1"),
            ParsedHost(address="10.0.0.2"),
        ],
    )

    result = compare_runs(conn, "run-old", "run-new")
    assert result.scan_id == "plan-shared"
    assert len(result.hosts_added) == 1
    assert result.hosts_added[0].address == "10.0.0.2"


def test_no_parsed_data_raises_no_parsed_data_error(
    conn: sqlite3.Connection,
) -> None:
    # run-a has parsed data; run-b is a "run row only" (simulating --no-db).
    _seed_run(
        conn,
        scan_id="scan-1",
        run_id="run-a",
        hosts=[ParsedHost(address="10.0.0.1")],
    )
    _seed_run(conn, scan_id="scan-1", run_id="run-b", hosts=None)

    with pytest.raises(NoParsedDataError) as excinfo:
        compare_runs(conn, "run-a", "run-b")

    assert "--no-db" in str(excinfo.value)


def test_round_trip_identical_inputs_yields_empty_diff(
    conn: sqlite3.Connection,
) -> None:
    hosts = [
        ParsedHost(
            address="10.0.0.1",
            hostnames=["host-a"],
            ports=[
                ParsedPort(
                    port=22,
                    proto="tcp",
                    state="open",
                    service="ssh",
                    version="OpenSSH 9.0",
                ),
                ParsedPort(port=443, proto="tcp", state="open", service="https"),
            ],
            os_fingerprint={"name": "Linux", "accuracy": "95"},
        ),
        ParsedHost(
            address="10.0.0.2",
            ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
        ),
    ]
    _seed_run(conn, scan_id="scan-1", run_id="run-a", hosts=hosts)
    _seed_run(conn, scan_id="scan-1", run_id="run-b", hosts=hosts)

    result = compare_runs(conn, "run-a", "run-b")

    assert result.is_empty is True
    assert result.summary_counts == {
        "hosts_added": 0,
        "hosts_removed": 0,
        "hosts_changed": 0,
        "ports_added": 0,
        "ports_removed": 0,
        "ports_changed": 0,
    }


def test_duplicate_hosts_across_phases_compare_as_one_host(conn: sqlite3.Connection) -> None:
    _seed_run(
        conn,
        scan_id="scan-dup-a",
        run_id="run-a",
        plan_id="plan-shared",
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
            )
        ],
    )
    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-a",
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
                )
            ]
        ),
    )

    _seed_run(
        conn,
        scan_id="scan-dup-b",
        run_id="run-b",
        plan_id="plan-shared",
        hosts=[
            ParsedHost(
                address="10.0.0.1",
                status="up",
                hostnames=["BAR.EXAMPLE", "foo.example"],
                ports=[
                    ParsedPort(
                        port=25,
                        proto="tcp",
                        state="open",
                        service="smtp",
                    ),
                    ParsedPort(
                        port=22,
                        proto="tcp",
                        state="open",
                        service="ssh",
                        version="OpenSSH 9.0",
                    ),
                    ParsedPort(
                        port=443,
                        proto="tcp",
                        state="open",
                        service="https",
                    ),
                ],
                os_fingerprint={"accuracy": "95", "name": "Linux"},
            )
        ],
    )
    parsed_repo.insert_parsed_phase(
        conn,
        run_id="run-b",
        phase_id="phase-gamma",
        result=ParsedPhaseResult(hosts=[]),
    )

    result = compare_runs(conn, "run-a", "run-b")

    assert result.scan_id == "plan-shared"
    assert result.is_empty is True
    assert result.summary_counts == {
        "hosts_added": 0,
        "hosts_removed": 0,
        "hosts_changed": 0,
        "ports_added": 0,
        "ports_removed": 0,
        "ports_changed": 0,
    }
