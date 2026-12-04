"""Tests for core.execution.state_manager (P3-T08)."""

from __future__ import annotations

import json
from pathlib import Path

from korona.core.execution.state_manager import (
    RunState,
    is_phase_completed,
    read_state,
    record_phase_completion,
    write_state,
)


def _state(*, completed=()) -> RunState:
    return RunState(
        scan_id="scan_test",
        run_id="run_test",
        plan_id="plan-abc",
        completed_phase_ids=tuple(completed),
        started_utc="2026-05-23T12:00:00.000Z",
        updated_utc="2026-05-23T12:00:00.000Z",
    )


def test_write_then_read_roundtrip(tmp_path: Path):
    state = _state(completed=("p01-discovery",))
    written = write_state(tmp_path, state)
    assert written.exists()
    loaded = read_state(tmp_path, state.run_id)
    assert loaded == state


def test_read_state_returns_none_when_missing(tmp_path: Path):
    assert read_state(tmp_path, "nonexistent_run") is None


def test_record_phase_completion_appends(tmp_path: Path):
    state = _state()
    s2 = record_phase_completion(state, "p01-discovery")
    assert s2.completed_phase_ids == ("p01-discovery",)
    s3 = record_phase_completion(s2, "p02-port_scan")
    assert s3.completed_phase_ids == ("p01-discovery", "p02-port_scan")


def test_record_phase_completion_dedupe(tmp_path: Path):
    state = _state(completed=("p01-discovery",))
    s2 = record_phase_completion(state, "p01-discovery")
    assert s2.completed_phase_ids == ("p01-discovery",)


def test_is_phase_completed():
    state = _state(completed=("p01-discovery", "p02-port_scan"))
    assert is_phase_completed(state, "p01-discovery") is True
    assert is_phase_completed(state, "p99-fake") is False
    assert is_phase_completed(None, "p01-discovery") is False


def test_write_state_is_atomic(tmp_path: Path):
    state = _state(completed=("p01",))
    write_state(tmp_path, state)
    # No leftover tmp files.
    leftovers = list((tmp_path / "runs" / state.run_id).glob("*.tmp"))
    assert leftovers == []


def test_write_state_creates_run_directory(tmp_path: Path):
    state = _state()
    write_state(tmp_path, state)
    assert (tmp_path / "runs" / state.run_id / "state.json").exists()


def test_state_file_is_json(tmp_path: Path):
    state = _state(completed=("p01",))
    path = write_state(tmp_path, state)
    data = json.loads(path.read_text())
    assert data["scan_id"] == state.scan_id
    assert data["completed_phase_ids"] == ["p01"]
