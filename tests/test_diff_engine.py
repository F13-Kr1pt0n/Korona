"""Tests for the pure baseline-diff engine (P6-T03)."""

from __future__ import annotations

import random

import pytest

from korona.core.diff.engine import diff_runs
from korona.core.models.results import ParsedHost, ParsedPort


def _run_kwargs(**overrides):
    base = {
        "baseline_run_id": "run-base",
        "current_run_id": "run-curr",
        "scan_id": "scan-1",
        "baseline_hosts": [],
        "current_hosts": [],
    }
    base.update(overrides)
    return base


def test_empty_vs_empty_returns_empty_diff():
    diff = diff_runs(**_run_kwargs())
    assert diff.is_empty is True
    assert diff.summary_counts == {
        "hosts_added": 0,
        "hosts_removed": 0,
        "hosts_changed": 0,
        "ports_added": 0,
        "ports_removed": 0,
        "ports_changed": 0,
    }


def test_host_added():
    current = [
        ParsedHost(
            address="10.0.0.1",
            ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
        )
    ]
    diff = diff_runs(**_run_kwargs(current_hosts=current))
    assert len(diff.hosts_added) == 1
    assert len(diff.hosts_removed) == 0
    assert len(diff.hosts_changed) == 0
    host_diff = diff.hosts_added[0]
    assert host_diff.address == "10.0.0.1"
    assert host_diff.kind == "added"
    assert len(host_diff.port_changes) == 1
    change = host_diff.port_changes[0]
    assert change.kind == "added"
    assert change.before is None
    assert change.after is not None
    assert change.after.port == 80


def test_host_removed():
    baseline = [
        ParsedHost(
            address="10.0.0.2",
            ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
        )
    ]
    diff = diff_runs(**_run_kwargs(baseline_hosts=baseline))
    assert len(diff.hosts_removed) == 1
    assert len(diff.hosts_added) == 0
    assert len(diff.hosts_changed) == 0
    host_diff = diff.hosts_removed[0]
    assert host_diff.address == "10.0.0.2"
    assert host_diff.kind == "removed"
    assert len(host_diff.port_changes) == 1
    change = host_diff.port_changes[0]
    assert change.kind == "removed"
    assert change.before is not None
    assert change.after is None
    assert change.before.port == 22


def test_port_added_on_existing_host():
    baseline = [
        ParsedHost(
            address="10.0.0.3",
            ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
        )
    ]
    current = [
        ParsedHost(
            address="10.0.0.3",
            ports=[
                ParsedPort(port=22, proto="tcp", state="open", service="ssh"),
                ParsedPort(port=443, proto="tcp", state="open", service="https"),
            ],
        )
    ]
    diff = diff_runs(
        **_run_kwargs(baseline_hosts=baseline, current_hosts=current)
    )
    assert len(diff.hosts_changed) == 1
    host_diff = diff.hosts_changed[0]
    assert host_diff.address == "10.0.0.3"
    assert len(host_diff.port_changes) == 1
    change = host_diff.port_changes[0]
    assert change.kind == "added"
    assert change.after is not None
    assert change.after.port == 443


def test_port_removed_on_existing_host():
    baseline = [
        ParsedHost(
            address="10.0.0.4",
            ports=[
                ParsedPort(port=22, proto="tcp", state="open", service="ssh"),
                ParsedPort(port=443, proto="tcp", state="open", service="https"),
            ],
        )
    ]
    current = [
        ParsedHost(
            address="10.0.0.4",
            ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
        )
    ]
    diff = diff_runs(
        **_run_kwargs(baseline_hosts=baseline, current_hosts=current)
    )
    assert len(diff.hosts_changed) == 1
    host_diff = diff.hosts_changed[0]
    assert len(host_diff.port_changes) == 1
    change = host_diff.port_changes[0]
    assert change.kind == "removed"
    assert change.before is not None
    assert change.before.port == 443


def test_port_service_change():
    baseline = [
        ParsedHost(
            address="10.0.0.5",
            ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
        )
    ]
    current = [
        ParsedHost(
            address="10.0.0.5",
            ports=[ParsedPort(port=80, proto="tcp", state="open", service="nginx")],
        )
    ]
    diff = diff_runs(
        **_run_kwargs(baseline_hosts=baseline, current_hosts=current)
    )
    assert len(diff.hosts_changed) == 1
    host_diff = diff.hosts_changed[0]
    assert len(host_diff.port_changes) == 1
    change = host_diff.port_changes[0]
    assert change.kind == "changed"
    assert change.before is not None and change.before.service == "http"
    assert change.after is not None and change.after.service == "nginx"


def test_banner_only_change_is_flagged():
    baseline = [
        ParsedHost(
            address="10.0.0.6",
            ports=[
                ParsedPort(
                    port=22,
                    proto="tcp",
                    state="open",
                    service="ssh",
                    version="8.0",
                    banner="OpenSSH_8.0",
                )
            ],
        )
    ]
    current = [
        ParsedHost(
            address="10.0.0.6",
            ports=[
                ParsedPort(
                    port=22,
                    proto="tcp",
                    state="open",
                    service="ssh",
                    version="8.0",
                    banner="OpenSSH_8.0p1",
                )
            ],
        )
    ]
    diff = diff_runs(
        **_run_kwargs(baseline_hosts=baseline, current_hosts=current)
    )
    assert len(diff.hosts_changed) == 1
    change = diff.hosts_changed[0].port_changes[0]
    assert change.kind == "changed"
    assert change.before is not None and change.before.banner == "OpenSSH_8.0"
    assert change.after is not None and change.after.banner == "OpenSSH_8.0p1"


def test_determinism_shuffle_inputs():
    baseline = [
        ParsedHost(
            address=f"10.0.1.{i}",
            ports=[
                ParsedPort(port=22, proto="tcp", state="open", service="ssh"),
                ParsedPort(port=80, proto="tcp", state="open", service="http"),
            ],
        )
        for i in range(1, 8)
    ]
    current = [
        ParsedHost(
            address=f"10.0.1.{i}",
            ports=[
                ParsedPort(port=22, proto="tcp", state="open", service="ssh"),
                ParsedPort(port=443, proto="tcp", state="open", service="https"),
            ],
        )
        for i in range(3, 10)
    ]

    rng = random.Random(1337)
    base_a = list(baseline)
    cur_a = list(current)
    rng.shuffle(base_a)
    rng.shuffle(cur_a)
    diff_a = diff_runs(
        baseline_run_id="run-base",
        current_run_id="run-curr",
        scan_id="scan-1",
        baseline_hosts=base_a,
        current_hosts=cur_a,
    )

    rng2 = random.Random(4242)
    base_b = list(baseline)
    cur_b = list(current)
    rng2.shuffle(base_b)
    rng2.shuffle(cur_b)
    diff_b = diff_runs(
        baseline_run_id="run-base",
        current_run_id="run-curr",
        scan_id="scan-1",
        baseline_hosts=base_b,
        current_hosts=cur_b,
    )

    assert diff_a.model_dump_json() == diff_b.model_dump_json()


def test_precondition_rejects_equal_run_ids():
    with pytest.raises(ValueError):
        diff_runs(
            baseline_run_id="same",
            current_run_id="same",
            scan_id="scan-1",
            baseline_hosts=[],
            current_hosts=[],
        )
    with pytest.raises(ValueError):
        diff_runs(
            baseline_run_id="",
            current_run_id="run-curr",
            scan_id="scan-1",
            baseline_hosts=[],
            current_hosts=[],
        )
