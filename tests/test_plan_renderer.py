"""Tests for the ScanPlan Rich renderer."""

from __future__ import annotations

import io

import pytest
from rich.console import Console

from korona.cli.render.plan import _truncate_argv, render_plan
from korona.core.models.engine import CommandSpec, EngineRef
from korona.core.models.scan import Phase, ScanPlan


def _make_console() -> Console:
    return Console(record=True, width=120, file=io.StringIO())


def _make_phase(
    *,
    phase_id: str = "p01-discovery",
    kind: str = "discovery",
    name: str = "Discovery",
    commands=None,
    policy_notes=None,
) -> Phase:
    return Phase(
        id=phase_id,
        kind=kind,
        name=name,
        commands=commands if commands is not None else [],
        policy_notes=policy_notes if policy_notes is not None else [],
    )


def _make_plan(
    *,
    plan_id: str = "plan-abc123",
    phases=None,
    summary=None,
) -> ScanPlan:
    return ScanPlan(
        plan_id=plan_id,
        created_utc="2026-01-01T00:00:00Z",
        outdir="./scans",
        phases=phases or [],
        summary=summary
        or {
            "target_count": 1,
            "port_count": 50,
            "engine": "nmap",
            "hybrid": False,
            "phase_count": len(phases or []),
        },
    )


def test_header_contains_plan_id() -> None:
    plan = _make_plan(plan_id="plan-deadbeef42")
    console = _make_console()

    render_plan(plan, console)

    output = console.export_text()
    assert "plan-deadbeef42" in output
    assert "plan_id" in output
    assert "created_utc" in output
    assert "outdir" in output


def test_two_phase_plan_lists_each_phase_id() -> None:
    cmd_a = CommandSpec(id="c1", engine=EngineRef(name="nmap"), argv=["nmap", "-sn"])
    cmd_b = CommandSpec(
        id="c2", engine=EngineRef(name="masscan"), argv=["masscan", "-p1-1000"]
    )
    phases = [
        _make_phase(phase_id="p01-discovery", kind="discovery", commands=[cmd_a]),
        _make_phase(
            phase_id="p02-port-scan",
            kind="port_scan",
            name="Port Scan",
            commands=[cmd_b],
        ),
    ]
    plan = _make_plan(phases=phases)
    console = _make_console()

    render_plan(plan, console)

    output = console.export_text()
    assert "p01-discovery" in output
    assert "p02-port-scan" in output
    assert "nmap" in output
    assert "masscan" in output


def test_argv_truncation_helper() -> None:
    short = "nmap -sV -p 1-100"
    assert _truncate_argv(short) == short

    long_argv = "nmap " + "-oX " + "/very/long/path/component/" * 10
    truncated = _truncate_argv(long_argv)
    assert "…" in truncated
    assert len(truncated) <= 80
    # Argv cell in rendered output should also be small
    cmd = CommandSpec(
        id="c1",
        engine=EngineRef(name="nmap"),
        argv=long_argv.split(),
    )
    phase = _make_phase(commands=[cmd])
    plan = _make_plan(phases=[phase])
    console = _make_console()
    render_plan(plan, console)
    output = console.export_text()
    assert "…" in output


def test_empty_phases_renders_header_without_raising() -> None:
    plan = _make_plan(phases=[])
    console = _make_console()

    # Should not raise
    render_plan(plan, console)

    output = console.export_text()
    assert "plan-abc123" in output
    assert "plan_id" in output


def test_phase_with_no_commands_shows_em_dash() -> None:
    phase = _make_phase(phase_id="p99-empty", commands=[])
    plan = _make_plan(phases=[phase])
    console = _make_console()

    render_plan(plan, console)

    output = console.export_text()
    assert "p99-empty" in output
    assert "—" in output


def test_render_with_default_console_does_not_raise(capsys: pytest.CaptureFixture[str]) -> None:
    plan = _make_plan(phases=[])
    # Smoke test: no console arg should still work
    render_plan(plan)
    captured = capsys.readouterr()
    assert "plan-abc123" in captured.out


def test_policy_notes_joined_with_semicolon() -> None:
    cmd = CommandSpec(id="c1", engine=EngineRef(name="nmap"), argv=["nmap"])
    phase = _make_phase(
        commands=[cmd],
        policy_notes=["note one", "note two"],
    )
    plan = _make_plan(phases=[phase])
    console = _make_console()

    render_plan(plan, console)

    output = console.export_text()
    assert "note one; note two" in output
