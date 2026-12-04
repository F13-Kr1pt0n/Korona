"""Tests for ``korona.storage.repositories.audit_repo`` (P4-T04)."""

from __future__ import annotations

import sqlite3

import pytest

from korona.core.execution.events import (
    event_to_dict,
    make_command_done_event,
    make_command_run_event,
    make_error_event,
    make_phase_done_event,
    make_phase_start_event,
    make_plan_built_event,
    make_scan_done_event,
)
from korona.core.models.engine import CommandSpec, EngineRef
from korona.core.models.scan import Phase, ScanPlan
from korona.storage.repositories.audit_repo import (
    append_event,
    count_events,
    iter_events,
    list_event_types,
)
from korona.storage.schema import init_db

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def conn() -> sqlite3.Connection:
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    init_db(c)
    return c


def _plan() -> ScanPlan:
    phase = Phase(
        id="p01-discovery",
        kind="discovery",
        name="Host discovery",
        commands=[
            CommandSpec(id="p01-discovery-cmd1", engine=EngineRef(name="nmap"))
        ],
    )
    return ScanPlan(
        plan_id="plan-abc",
        created_utc="deterministic",
        outdir="./scans",
        phases=[phase],
        summary={"target_count": 1, "engine": "nmap", "phase_count": 1},
    )


def _all_event_factories(scan_id: str, run_id: str):
    """Build one of each of the 7 event types using the factory helpers."""
    plan = _plan()
    phase = plan.phases[0]
    spec = phase.commands[0]
    ctx = {"scan_id": scan_id, "run_id": run_id}

    events = [
        make_plan_built_event(
            plan,
            **ctx,
            effective_config_path="/tmp/cfg.json",
            target_count=1,
            tcp_port_count=1,
            udp_port_count=0,
        ),
        make_phase_start_event(phase, **ctx, engine="nmap", target_count=1),
        make_command_run_event(spec, phase, **ctx, env_sanitized=[]),
        make_command_done_event(
            spec, phase, **ctx, exit_code=0, duration_ms=5
        ),
        make_phase_done_event(phase, **ctx, engine="nmap", duration_ms=10),
        make_scan_done_event(plan, **ctx, duration_ms=20),
        make_error_event(
            RuntimeError("boom"), **ctx, phase_id="p01-discovery"
        ),
    ]
    return events


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_append_event_returns_rowid(conn: sqlite3.Connection) -> None:
    event = make_plan_built_event(
        _plan(),
        scan_id="s1",
        run_id="r1",
        effective_config_path="/cfg",
        target_count=1,
        tcp_port_count=1,
        udp_port_count=0,
    )
    rowid = append_event(conn, event)
    assert isinstance(rowid, int)
    assert rowid >= 1


def test_round_trip_plan_built(conn: sqlite3.Connection) -> None:
    original = make_plan_built_event(
        _plan(),
        scan_id="s1",
        run_id="r1",
        effective_config_path="/tmp/cfg.json",
        target_count=2,
        tcp_port_count=3,
        udp_port_count=4,
    )
    append_event(conn, original)

    restored = next(iter_events(conn, "r1"))
    assert event_to_dict(restored) == event_to_dict(original)


def test_round_trip_all_event_types(conn: sqlite3.Connection) -> None:
    originals = _all_event_factories("s_all", "r_all")
    for evt in originals:
        append_event(conn, evt)

    restored = list(iter_events(conn, "r_all"))
    assert len(restored) == len(originals)
    for orig, back in zip(originals, restored, strict=False):
        assert event_to_dict(back) == event_to_dict(orig)


def test_count_events_matches_iter_len(conn: sqlite3.Connection) -> None:
    plan = _plan()
    phase = plan.phases[0]
    for _ in range(5):
        append_event(
            conn,
            make_phase_start_event(
                phase, scan_id="s_cnt", run_id="r_cnt",
                engine="nmap", target_count=1,
            ),
        )
    assert count_events(conn, "r_cnt") == 5
    assert len(list(iter_events(conn, "r_cnt"))) == 5


def test_isolation_by_run_id(conn: sqlite3.Connection) -> None:
    plan = _plan()
    phase = plan.phases[0]

    # 3 events for run_A
    for _ in range(3):
        append_event(
            conn,
            make_phase_start_event(
                phase, scan_id="s_a", run_id="run_A",
                engine="nmap", target_count=1,
            ),
        )

    # 2 events for run_B (interleaved by inserting after)
    for _ in range(2):
        append_event(
            conn,
            make_phase_done_event(
                phase, scan_id="s_b", run_id="run_B",
                engine="nmap", duration_ms=1,
            ),
        )

    a_events = list(iter_events(conn, "run_A"))
    b_events = list(iter_events(conn, "run_B"))
    assert len(a_events) == 3
    assert len(b_events) == 2
    assert all(e.run_id == "run_A" for e in a_events)
    assert all(e.run_id == "run_B" for e in b_events)
    assert all(e.event_type == "PHASE_START" for e in a_events)
    assert all(e.event_type == "PHASE_DONE" for e in b_events)


def test_insertion_order_preserved(conn: sqlite3.Connection) -> None:
    plan = _plan()
    phase = plan.phases[0]
    spec = phase.commands[0]
    ctx = {"scan_id": "s_ord", "run_id": "r_ord"}

    events = [
        make_plan_built_event(
            plan, **ctx, effective_config_path="/c",
            target_count=1, tcp_port_count=1, udp_port_count=0,
        ),
        make_phase_start_event(phase, **ctx, engine="nmap", target_count=1),
        make_command_run_event(spec, phase, **ctx),
        make_command_done_event(spec, phase, **ctx, exit_code=0, duration_ms=1),
    ]
    for evt in events:
        append_event(conn, evt)

    assert list_event_types(conn, "r_ord") == [
        "PLAN_BUILT",
        "PHASE_START",
        "COMMAND_RUN",
        "COMMAND_DONE",
    ]


def test_empty_run_returns_empty(conn: sqlite3.Connection) -> None:
    assert list(iter_events(conn, "nonexistent_run")) == []
    assert count_events(conn, "nonexistent_run") == 0
    assert list_event_types(conn, "nonexistent_run") == []


def test_tags_round_trip_non_empty(conn: sqlite3.Connection) -> None:
    # SCAN_DONE factory sets tags["succeeded"] = "true" by default.
    original = make_scan_done_event(
        _plan(), scan_id="s_tag", run_id="r_tag", duration_ms=42
    )
    assert original.tags.get("succeeded") == "true"

    append_event(conn, original)
    restored = next(iter_events(conn, "r_tag"))
    assert restored.tags == {"succeeded": "true"}
    assert event_to_dict(restored) == event_to_dict(original)
