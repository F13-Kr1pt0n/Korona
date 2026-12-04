"""Tests for events.py sink wiring + event factory helpers."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from korona.core.execution.events import (
    configure_sink,
    configure_sink_callable,
    emit_event,
    make_command_done_event,
    make_command_run_event,
    make_error_event,
    make_phase_done_event,
    make_phase_start_event,
    make_plan_built_event,
    make_scan_done_event,
    new_run_id,
    new_scan_id,
    reset_sink,
)
from korona.core.models.audit import AuditEvent
from korona.core.models.engine import CommandSpec, EngineRef
from korona.core.models.scan import Phase, ScanPlan


@pytest.fixture(autouse=True)
def _reset_sink_after_each_test():
    yield
    reset_sink()


def _plan() -> ScanPlan:
    phase = Phase(
        id="p01-discovery",
        kind="discovery",
        name="Host discovery",
        commands=[CommandSpec(id="p01-discovery-cmd1", engine=EngineRef(name="nmap"))],
    )
    return ScanPlan(
        plan_id="plan-abc",
        created_utc="deterministic",
        outdir="./scans",
        phases=[phase],
        summary={"target_count": 1, "engine": "nmap", "phase_count": 1},
    )


def test_emit_event_is_noop_when_no_sink():
    # Should not raise, returns event unchanged.
    event = make_scan_done_event(_plan(), scan_id="s", run_id="r", duration_ms=0)
    out = emit_event(event)
    assert out is event


def test_configure_sink_appends_ndjson(tmp_path: Path):
    events_file = tmp_path / "events.jsonl"
    configure_sink(events_file)

    plan = _plan()
    emit_event(make_plan_built_event(
        plan, scan_id="s", run_id="r",
        effective_config_path="/tmp/cfg.json",
        target_count=1, tcp_port_count=1, udp_port_count=0,
    ))
    emit_event(make_scan_done_event(plan, scan_id="s", run_id="r", duration_ms=10))

    lines = events_file.read_text().strip().split("\n")
    assert len(lines) == 2
    parsed = [json.loads(line) for line in lines]
    assert parsed[0]["event_type"] == "PLAN_BUILT"
    assert parsed[1]["event_type"] == "SCAN_DONE"


def test_reset_sink_returns_emit_to_noop(tmp_path: Path):
    events_file = tmp_path / "events.jsonl"
    configure_sink(events_file)
    reset_sink()
    emit_event(make_scan_done_event(_plan(), scan_id="s", run_id="r", duration_ms=0))
    assert not events_file.exists()


def test_configure_sink_callable_routes_to_in_memory():
    captured: list[AuditEvent] = []
    configure_sink_callable(captured.append)
    emit_event(make_scan_done_event(_plan(), scan_id="s", run_id="r", duration_ms=5))
    assert len(captured) == 1
    assert captured[0].event_type == "SCAN_DONE"


def test_factories_produce_correct_event_types():
    plan = _plan()
    phase = plan.phases[0]
    spec = phase.commands[0]
    ctx = {"scan_id": "s", "run_id": "r"}

    assert make_plan_built_event(
        plan, **ctx, effective_config_path="/cfg",
        target_count=1, tcp_port_count=1, udp_port_count=0,
    ).event_type == "PLAN_BUILT"

    assert make_phase_start_event(
        phase, **ctx, engine="nmap", target_count=1,
    ).event_type == "PHASE_START"

    assert make_phase_done_event(
        phase, **ctx, engine="nmap", duration_ms=10,
    ).event_type == "PHASE_DONE"

    assert make_command_run_event(
        spec, phase, **ctx, env_sanitized=[],
    ).event_type == "COMMAND_RUN"

    assert make_command_done_event(
        spec, phase, **ctx, exit_code=0, duration_ms=5,
    ).event_type == "COMMAND_DONE"

    assert make_scan_done_event(plan, **ctx, duration_ms=20).event_type == "SCAN_DONE"

    try:
        raise ValueError("boom")
    except ValueError as e:
        err = make_error_event(e, **ctx, phase_id="p01-discovery")
    assert err.event_type == "ERROR"
    assert err.payload.error_class == "ValueError"
    assert err.payload.message == "boom"


def test_scan_done_tags_default_to_succeeded_true():
    evt = make_scan_done_event(_plan(), scan_id="s", run_id="r", duration_ms=0)
    assert evt.tags.get("succeeded") == "true"


def test_scan_done_tags_failure_when_succeeded_false():
    evt = make_scan_done_event(
        _plan(), scan_id="s", run_id="r", duration_ms=0, succeeded=False
    )
    assert evt.tags.get("succeeded") == "false"


def test_id_generators_are_well_formed():
    moment = datetime(2026, 5, 23, 12, 34, 56, tzinfo=UTC)
    assert new_scan_id(moment).startswith("scan_20260523_123456_")
    assert new_run_id(moment).startswith("run_20260523_123456_")
