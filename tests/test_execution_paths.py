"""Tests for core.execution.paths — outdir layout conventions."""

from __future__ import annotations

from pathlib import Path

from korona.core.execution.paths import (
    OUTDIR_TOKEN,
    ArtifactPaths,
    command_paths,
    effective_config_path,
    events_path,
    phase_subdir,
    plan_path,
    run_outdir,
    state_path,
    substitute_outdir,
)


def test_phase_subdir_zero_pads_width_two():
    assert phase_subdir(1, "discovery") == "phase-01-discovery"
    assert phase_subdir(12, "scripts") == "phase-12-scripts"


def test_command_paths_embeds_outdir_token():
    paths = command_paths(1, "discovery", "nmap")
    assert isinstance(paths, ArtifactPaths)
    assert paths.phase_dir.startswith(OUTDIR_TOKEN)
    assert paths.stdout.endswith("/nmap.stdout.txt")
    assert paths.stderr.endswith("/nmap.stderr.txt")
    assert paths.argv_log.endswith("/nmap.argv.txt")
    assert paths.nmap_xml.endswith("/nmap.xml")
    assert paths.masscan_json.endswith("/masscan.json")


def test_command_paths_uses_phase_subdir():
    paths = command_paths(3, "port_scan", "masscan")
    assert "phase-03-port_scan" in paths.phase_dir
    assert "phase-03-port_scan" in paths.stdout


def test_run_outdir_layout():
    outdir = Path("/tmp/scans")
    assert run_outdir(outdir, "run_x") == outdir / "runs" / "run_x"
    assert events_path(outdir, "run_x") == outdir / "runs" / "run_x" / "events.jsonl"
    assert state_path(outdir, "run_x") == outdir / "runs" / "run_x" / "state.json"


def test_plan_and_config_paths_are_outdir_root():
    outdir = Path("/tmp/scans")
    assert plan_path(outdir) == outdir / "plan.json"
    assert effective_config_path(outdir) == outdir / "effective_config.json"


def test_substitute_outdir_replaces_token():
    template = "{OUTDIR}/phase-01-discovery/nmap.xml"
    result = substitute_outdir(template, Path("/tmp/k/runs/r1"))
    assert result == "/tmp/k/runs/r1/phase-01-discovery/nmap.xml"


def test_substitute_outdir_leaves_other_text_alone():
    assert substitute_outdir("--verbose", Path("/tmp/k")) == "--verbose"


def test_all_paths_returns_list():
    paths = command_paths(1, "discovery", "nmap")
    all_p = paths.all_paths()
    assert len(all_p) == 7
    assert paths.stdout in all_p
    assert paths.parsed_json in all_p
