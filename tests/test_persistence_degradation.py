"""Tests for persistence-degradation surfacing (F-007, Task 2.6).

Persistence write failures (SQLite dual-write, audit mirror, mark_run_done,
parsed-result persistence) are downgraded to ``RuntimeWarning`` so the NDJSON
artifact and the run itself still succeed. F-007 additionally records each
degradation on a run-scoped collector so it surfaces in ``RunReport.degradation``
and the ``SCAN_DONE`` event, and an opt-in ``strict_persistence`` mode turns any
degradation into a non-zero/failed run.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from korona.core.execution import events as events_module


@pytest.fixture(autouse=True)
def _reset_sink_after_each():
    yield
    events_module.reset_sink()


# ---------------------------------------------------------------------------
# Collector unit behavior
# ---------------------------------------------------------------------------


def test_record_degradation_inside_collector_records_and_warns():
    from korona.core.execution.degradation import (
        collect_degradations,
        record_degradation,
    )

    with collect_degradations() as records, pytest.warns(RuntimeWarning, match="boom happened"):
        record_degradation("test_op", "scope-1", "boom happened")

    assert len(records) == 1
    assert records[0].operation == "test_op"
    assert records[0].scope == "scope-1"
    assert records[0].message == "boom happened"


def test_record_degradation_outside_collector_just_warns():
    from korona.core.execution.degradation import (
        current_degradations,
        record_degradation,
    )

    with pytest.warns(RuntimeWarning):
        record_degradation("test_op", "scope-1", "no collector active")

    # No active collector — nothing accumulates, and nothing crashes.
    assert current_degradations() == []


# ---------------------------------------------------------------------------
# End-to-end surfacing via execute_plan
# ---------------------------------------------------------------------------


def _config():
    from korona.core.models.engine import EngineConfig
    from korona.core.models.scan import PortsSpec, ScanConfig
    from korona.core.models.target import TargetSpec

    return ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"]),
        ports=PortsSpec(ports="22,80"),
        engine=EngineConfig(
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        ),
    )


def _raise(*_args, **_kwargs):
    raise RuntimeError("simulated persistence failure")


def _read_ndjson(path: Path) -> list[dict]:
    text = path.read_text().strip()
    return [json.loads(line) for line in text.split("\n")] if text else []


def test_db_write_failure_populates_report_degradation(tmp_path: Path, monkeypatch):
    """A downgraded persistence failure surfaces on RunReport.degradation."""
    from korona.core.execution.orchestrator import execute_plan
    from korona.core.planning.planner import build_plan
    from korona.storage.repositories import run_state_repo

    monkeypatch.setattr(run_state_repo, "upsert_state", _raise)

    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    with pytest.warns(RuntimeWarning):
        report = execute_plan(
            plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True,
        )

    # Default mode: the scan itself still succeeds; the degradation is surfaced
    # separately rather than failing the run.
    assert report.succeeded is True
    assert report.degradation
    assert any(d.operation == "run_state_dual_write" for d in report.degradation)


def test_scan_done_event_records_degradation_count(tmp_path: Path, monkeypatch):
    """The SCAN_DONE payload exposes how many degradations were recorded."""
    from korona.core.execution.orchestrator import execute_plan
    from korona.core.planning.planner import build_plan
    from korona.storage.repositories import run_state_repo

    monkeypatch.setattr(run_state_repo, "upsert_state", _raise)

    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    with pytest.warns(RuntimeWarning):
        report = execute_plan(
            plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True,
        )

    events = _read_ndjson(Path(report.events_path))
    scan_done = [e for e in events if e["event_type"] == "SCAN_DONE"]
    assert scan_done, "expected a SCAN_DONE event"
    assert scan_done[0]["payload"]["degradation_count"] >= 1


def test_strict_persistence_marks_run_failed(tmp_path: Path, monkeypatch):
    """strict_persistence converts any degradation into a failed run."""
    from korona.core.execution.orchestrator import execute_plan
    from korona.core.planning.planner import build_plan
    from korona.storage.repositories import run_state_repo

    monkeypatch.setattr(run_state_repo, "upsert_state", _raise)

    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    with pytest.warns(RuntimeWarning):
        report = execute_plan(
            plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True,
            strict_persistence=True,
        )

    assert report.succeeded is False
    assert report.degradation


def test_clean_run_has_no_degradation(tmp_path: Path):
    """A run with healthy persistence reports no degradations, even strict."""
    from korona.core.execution.orchestrator import execute_plan
    from korona.core.planning.planner import build_plan

    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(
        plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True,
        strict_persistence=True,
    )

    assert report.succeeded is True
    assert report.degradation == []


def test_strict_persistence_flag_in_contract():
    """The CLI exposes an opt-in --strict-persistence boolean flag."""
    from korona.spec.flags_contract import FLAGS

    assert "strict_persistence" in FLAGS
    spec = FLAGS["strict_persistence"]
    assert spec.type == "bool"
    assert spec.default is False
