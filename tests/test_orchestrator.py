"""Tests for core.execution.orchestrator (P3-T07)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from korona.core.execution import events as events_module
from korona.core.execution.orchestrator import (
    RunReport,
    execute_plan,
)
from korona.core.execution.subprocess_runner import CommandResult
from korona.core.models.engine import EngineConfig
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan


@pytest.fixture(autouse=True)
def _reset_sink_after_each():
    yield
    events_module.reset_sink()


@pytest.fixture
def fake_nmap(tmp_path: Path) -> Path:
    """A fake nmap binary that writes a known XML to -oX path."""
    binary = tmp_path / "fake-nmap"
    binary.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if '-oX' in args:\n"
        "    xml_path = args[args.index('-oX') + 1]\n"
        "    import os\n"
        "    os.makedirs(os.path.dirname(xml_path) or '.', exist_ok=True)\n"
        "    with open(xml_path, 'w') as fh:\n"
        "        fh.write('<?xml version=\"1.0\"?><nmaprun>"
        "<host><status state=\"up\"/><address addr=\"10.0.0.1\" addrtype=\"ipv4\"/>"
        "<ports><port protocol=\"tcp\" portid=\"22\">"
        "<state state=\"open\"/></port></ports></host></nmaprun>')\n"
    )
    binary.chmod(0o755)
    return binary


def _config(*, nmap_path: Path | None = None, target: str = "10.0.0.1") -> ScanConfig:
    return ScanConfig(
        targets=TargetSpec(targets=[target]),
        ports=PortsSpec(ports="22,80"),
        engine=EngineConfig(
            nmap_path=nmap_path,
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        ),
    )


def _read_events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().strip().split("\n") if line]


def test_dry_run_emits_all_event_types(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(
        plan, cfg, outdir=tmp_path,
        dry_run=True, skip_preflight=True,
    )
    assert isinstance(report, RunReport)
    assert report.succeeded is True

    events = _read_events(Path(report.events_path))
    types = [e["event_type"] for e in events]
    assert types[0] == "PLAN_BUILT"
    assert types[-1] == "SCAN_DONE"
    assert "PHASE_START" in types
    assert "PHASE_DONE" in types
    assert "COMMAND_RUN" in types
    assert "COMMAND_DONE" in types


def test_dry_run_does_not_call_subprocess(tmp_path: Path, monkeypatch):
    called: list = []

    def boom(*a, **kw):
        called.append(a)
        raise AssertionError("subprocess should not be called in dry_run")

    monkeypatch.setattr("korona.core.execution.orchestrator.run_command", boom)

    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)
    assert called == []
    assert report.succeeded is True


def test_real_subprocess_via_fake_binary(tmp_path: Path, fake_nmap: Path):
    cfg = _config(nmap_path=fake_nmap)
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, skip_preflight=True)
    assert report.succeeded is True
    # The fake binary writes XML; parser should pick up host 10.0.0.1.
    port_scan_result = next(
        p for p in report.phase_results if p.phase_id.endswith("port_scan")
    )
    assert port_scan_result.parsed_host_count >= 1


def test_preflight_failure_short_circuits(tmp_path: Path, monkeypatch):
    cfg = _config(nmap_path=tmp_path / "does-not-exist")
    with pytest.raises(Exception, match="engine_resolution_failed.*nmap"):
        build_plan(cfg, outdir=str(tmp_path))


def test_subprocess_failure_halts_phases(tmp_path: Path, monkeypatch):
    def fail(spec, **kw):
        return CommandResult(
            exit_code=1, started_utc="t1", ended_utc="t2", duration_ms=5,
            stdout_path=None, stderr_path=None, timed_out=False, env_sanitized=[],
        )

    monkeypatch.setattr("korona.core.execution.orchestrator.run_command", fail)

    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, skip_preflight=True)
    assert report.succeeded is False
    # Only the first executable phase ran; subsequent ones skipped after failure.
    assert len(report.phase_results) <= 2


@pytest.fixture
def failing_nmap(tmp_path: Path) -> Path:
    """A fake nmap that writes parseable XML to -oX but exits non-zero."""
    binary = tmp_path / "failing-nmap"
    binary.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if '-oX' in args:\n"
        "    xml_path = args[args.index('-oX') + 1]\n"
        "    import os\n"
        "    os.makedirs(os.path.dirname(xml_path) or '.', exist_ok=True)\n"
        "    with open(xml_path, 'w') as fh:\n"
        "        fh.write('<?xml version=\"1.0\"?><nmaprun>"
        "<host><status state=\"up\"/><address addr=\"10.0.0.1\" addrtype=\"ipv4\"/>"
        "<ports><port protocol=\"tcp\" portid=\"22\">"
        "<state state=\"open\"/></port></ports></host></nmaprun>')\n"
        "sys.exit(1)\n"
    )
    binary.chmod(0o755)
    return binary


def test_failed_command_does_not_emit_parsed_artifacts(
    tmp_path: Path, failing_nmap: Path
):
    """F-010: a non-zero exit must skip parsing, not silently parse output."""
    cfg = _config(nmap_path=failing_nmap)
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, skip_preflight=True)

    assert report.succeeded is False
    # The failing phase wrote parseable XML, but because the command exited
    # non-zero, no parsed hosts/ports may be reported.
    for phase in report.phase_results:
        if not phase.succeeded:
            assert phase.parsed_host_count == 0
            assert phase.parsed_port_count == 0
            assert phase.parsed_result is None

    # The COMMAND_DONE event for the failed command is tagged partial.
    events = _read_events(Path(report.events_path))
    done = [e for e in events if e["event_type"] == "COMMAND_DONE"]
    assert done, "expected at least one COMMAND_DONE event"
    failed_done = [e for e in done if e["payload"]["exit_code"] != 0]
    assert failed_done, "expected a COMMAND_DONE with non-zero exit"
    for e in failed_done:
        assert e.get("tags", {}).get("partial") == "true"


@pytest.fixture
def malformed_nmap(tmp_path: Path) -> Path:
    """A fake nmap that exits 0 but writes malformed (unparseable) XML."""
    binary = tmp_path / "malformed-nmap"
    binary.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if '-oX' in args:\n"
        "    xml_path = args[args.index('-oX') + 1]\n"
        "    import os\n"
        "    os.makedirs(os.path.dirname(xml_path) or '.', exist_ok=True)\n"
        "    with open(xml_path, 'w') as fh:\n"
        "        fh.write('<?xml version=\"1.0\"?><nmaprun><host>'  # truncated\n"
        "                 '<status state=\"up\"')\n"
    )
    binary.chmod(0o755)
    return binary


@pytest.fixture
def empty_output_nmap(tmp_path: Path) -> Path:
    """A fake nmap that exits 0 but never writes the -oX XML file."""
    binary = tmp_path / "empty-output-nmap"
    binary.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "sys.exit(0)\n"
    )
    binary.chmod(0o755)
    return binary


def test_malformed_output_with_exit_zero_fails_phase(
    tmp_path: Path, malformed_nmap: Path
):
    """F-011: a parser FAILED on a successful command must fail the phase."""
    from korona.core.models.results import ParseOutcome

    cfg = _config(nmap_path=malformed_nmap)
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, skip_preflight=True)

    assert report.succeeded is False
    failed = [p for p in report.phase_results if not p.succeeded]
    assert failed, "expected at least one failed phase"
    # The run report exposes the FAILED parse outcome on the phase.
    assert any(p.parse_outcome == ParseOutcome.FAILED for p in failed)
    bad = next(p for p in failed if p.parse_outcome == ParseOutcome.FAILED)
    assert bad.error_message is not None
    assert "parse" in bad.error_message.lower()


def test_missing_output_with_exit_zero_degrades_phase(
    tmp_path: Path, empty_output_nmap: Path
):
    """F-011: a missing primary artifact degrades but does not fail the phase."""
    from korona.core.models.results import ParseOutcome

    cfg = _config(nmap_path=empty_output_nmap)
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, skip_preflight=True)

    assert report.succeeded is True
    port_scan = next(
        p for p in report.phase_results if p.phase_id.endswith("port_scan")
    )
    assert port_scan.succeeded is True
    assert port_scan.parse_outcome == ParseOutcome.DEGRADED
    assert port_scan.parsed_result is not None
    assert port_scan.parsed_result.warnings


def test_events_file_round_trips(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)

    from korona.core.models.audit import AuditEvent
    for line in Path(report.events_path).read_text().strip().split("\n"):
        AuditEvent.model_validate(json.loads(line))


def test_outdir_substitution_resolves_token(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)
    events = _read_events(Path(report.events_path))
    run_evt = next(e for e in events if e["event_type"] == "COMMAND_RUN")
    for arg in run_evt["payload"]["argv"]:
        assert "{OUTDIR}" not in arg


def test_state_file_written(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)
    state_file = Path(report.run_outdir) / "state.json"
    assert state_file.exists()
    data = json.loads(state_file.read_text())
    assert data["plan_id"] == plan.plan_id


def test_sink_reset_after_run(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)
    # After execute_plan completes, emit_event should be a no-op again.
    assert events_module._sink is None


def test_run_outdir_per_run_isolated(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    r1 = execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)
    r2 = execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)
    assert r1.run_id != r2.run_id
    assert r1.run_outdir != r2.run_outdir
    assert Path(r1.run_outdir).exists()
    assert Path(r2.run_outdir).exists()


def test_phase_result_includes_command_argv(tmp_path: Path):
    cfg = _config()
    plan = build_plan(cfg, outdir=str(tmp_path))
    report = execute_plan(plan, cfg, outdir=tmp_path, dry_run=True, skip_preflight=True)
    first_phase_with_cmd = next(
        p for p in report.phase_results if p.commands
    )
    argv = first_phase_with_cmd.commands[0].argv
    assert argv[0] in ("nmap", "masscan") or argv[0].endswith(("nmap", "masscan"))
    # Should be the substituted (resolved) argv, no token left.
    assert all("{OUTDIR}" not in a for a in argv)
