"""P8-T01: Full pipeline end-to-end test suite.

Exercises the complete Korona workflow in a single shared outdir:
  plan → scan (dry-run) → export (JSON + NDJSON) → second scan → compare

All subcommands are exercised; no network calls are made; no real scanner
binary is invoked (--dry-run throughout).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _env_with_src() -> dict:
    env = os.environ.copy()
    repo_root = Path(__file__).resolve().parents[1]
    env["PYTHONPATH"] = str(repo_root / "src")
    return env


def _korona(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "korona", *args],
        capture_output=True,
        text=True,
        env=_env_with_src(),
        **kwargs,
    )


# ---------------------------------------------------------------------------
# Smoke: every subcommand must respond to --help without crashing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("subcmd", ["plan", "scan", "resume", "ai-assess"])
def test_subcommand_help_does_not_crash(subcmd: str) -> None:
    result = _korona([subcmd, "--help"])
    # argparse exits 0 on --help (subcommands with no required positionals)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("subcmd", ["compare", "export"])
def test_positional_subcommand_no_args_exits_nonzero(subcmd: str) -> None:
    # compare/export require positional run_id; no args should exit non-zero
    result = _korona([subcmd])
    assert result.returncode != 0


def test_top_level_help_does_not_crash() -> None:
    result = _korona(["--help"])
    assert result.returncode == 0, result.stderr


def test_version_flag() -> None:
    result = _korona(["--version"])
    assert result.returncode == 0, result.stderr
    assert "korona" in result.stdout.lower() or "0." in result.stdout


# ---------------------------------------------------------------------------
# Full pipeline: shared outdir, shared state across fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def outdir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("pipeline")


@pytest.fixture(scope="module")
def plan_result(outdir: Path) -> subprocess.CompletedProcess:
    return _korona([
        "plan",
        "--targets", "192.0.2.1",  # RFC-5737 doc-only IP; no DNS
        "--ports", "22,80,443",
        "--profile", "inventory",
        "--engine", "nmap",
        "--safe-root", str(outdir), "--outdir", str(outdir),
    ])


@pytest.fixture(scope="module")
def plan_id(outdir: Path, plan_result: subprocess.CompletedProcess) -> str:
    plan_file = outdir / "plan.json"
    return json.loads(plan_file.read_text())["plan_id"]


@pytest.fixture(scope="module")
def run1_id(outdir: Path, plan_id: str) -> str:
    result = _korona([
        "scan",
        "--targets", "192.0.2.1",
        "--ports", "22,80,443",
        "--profile", "inventory",
        "--engine", "nmap",
        "--safe-root", str(outdir), "--outdir", str(outdir),
        "--dry-run",
    ])
    assert result.returncode == 0, result.stderr
    runs = sorted((outdir / "runs").iterdir())
    return runs[0].name


@pytest.fixture(scope="module")
def run2_id(outdir: Path, run1_id: str) -> str:
    result = _korona([
        "scan",
        "--targets", "192.0.2.1",
        "--ports", "22,80,443",
        "--profile", "inventory",
        "--engine", "nmap",
        "--safe-root", str(outdir), "--outdir", str(outdir),
        "--dry-run",
    ])
    assert result.returncode == 0, result.stderr
    runs = sorted((outdir / "runs").iterdir())
    return runs[-1].name


# ---------------------------------------------------------------------------
# P1: Plan
# ---------------------------------------------------------------------------


def test_plan_exits_zero(plan_result: subprocess.CompletedProcess) -> None:
    assert plan_result.returncode == 0, plan_result.stderr


def test_plan_writes_plan_json(outdir: Path, plan_result: subprocess.CompletedProcess) -> None:
    plan_file = outdir / "plan.json"
    assert plan_file.exists()
    plan = json.loads(plan_file.read_text())
    assert plan["plan_id"].startswith("plan-")
    assert len(plan["phases"]) >= 1


def test_plan_writes_effective_config(outdir: Path, plan_result: subprocess.CompletedProcess) -> None:
    cfg_file = outdir / "effective_config.json"
    assert cfg_file.exists()
    cfg = json.loads(cfg_file.read_text())
    assert "targets" in cfg


def test_plan_refuses_to_overwrite_existing_files_by_default(
    outdir: Path, plan_result: subprocess.CompletedProcess
) -> None:
    result = _korona([
        "plan",
        "--targets", "192.0.2.1",
        "--ports", "22,80,443",
        "--profile", "inventory",
        "--engine", "nmap",
        "--safe-root", str(outdir), "--outdir", str(outdir),
    ])
    assert result.returncode != 0, result.stdout
    assert "FileExistsError" in result.stderr or "exists" in result.stderr


def test_plan_is_deterministic_with_overwrite(tmp_path: Path) -> None:
    # Run plan twice with identical args within ONE test function so both
    # invocations resolve the SAME conftest fake-engine binary (the fixture is
    # function-scoped). plan_id must then depend only on the config, proving
    # determinism without coupling to which binary instance happened to resolve.
    args = [
        "plan",
        "--targets", "192.0.2.1",
        "--ports", "22,80,443",
        "--profile", "inventory",
        "--engine", "nmap",
        "--safe-root", str(tmp_path), "--outdir", str(tmp_path),
    ]
    first = _korona(args)
    assert first.returncode == 0, first.stderr
    plan_id_1 = json.loads((tmp_path / "plan.json").read_text())["plan_id"]

    second = _korona([*args, "--overwrite"])
    assert second.returncode == 0, second.stderr
    plan_id_2 = json.loads((tmp_path / "plan.json").read_text())["plan_id"]

    assert plan_id_1 == plan_id_2, "plan_id changed between identical invocations"


# ---------------------------------------------------------------------------
# P2: First scan (dry-run)
# ---------------------------------------------------------------------------


def test_first_scan_exits_zero(outdir: Path, run1_id: str) -> None:
    # run1_id fixture already asserted returncode; just verify the dir
    assert (outdir / "runs" / run1_id).is_dir()


def test_first_scan_writes_events_jsonl(outdir: Path, run1_id: str) -> None:
    events_file = outdir / "runs" / run1_id / "events.jsonl"
    assert events_file.exists()
    lines = events_file.read_text().strip().splitlines()
    assert len(lines) >= 3  # at minimum PLAN_BUILT + something + SCAN_DONE


def test_first_scan_event_sequence(outdir: Path, run1_id: str) -> None:
    events_file = outdir / "runs" / run1_id / "events.jsonl"
    events = [json.loads(ln) for ln in events_file.read_text().strip().splitlines()]
    types = [e["event_type"] for e in events]
    assert types[0] == "PLAN_BUILT"
    assert types[-1] == "SCAN_DONE"
    assert "PHASE_START" in types
    assert "COMMAND_RUN" in types
    assert "COMMAND_DONE" in types
    assert "PHASE_DONE" in types


def test_first_scan_writes_state_json(outdir: Path, run1_id: str) -> None:
    state_file = outdir / "runs" / run1_id / "state.json"
    assert state_file.exists()


def test_first_scan_writes_korona_db(outdir: Path, run1_id: str) -> None:
    db = outdir / "korona.db"
    assert db.exists()
    assert db.stat().st_size > 0


def test_first_scan_dry_run_has_zero_duration(outdir: Path, run1_id: str) -> None:
    events_file = outdir / "runs" / run1_id / "events.jsonl"
    events = [json.loads(ln) for ln in events_file.read_text().strip().splitlines()]
    for e in events:
        if e["event_type"] == "COMMAND_DONE":
            assert e["payload"]["duration_ms"] == 0, "dry-run must not show real duration"


# ---------------------------------------------------------------------------
# P3: Export
# ---------------------------------------------------------------------------


def test_export_json_exits_zero(outdir: Path, run1_id: str) -> None:
    result = _korona(["export", run1_id, "--safe-root", str(outdir), "--outdir", str(outdir), "--json"])
    assert result.returncode == 0, result.stderr


def test_export_json_output_parses(outdir: Path, run1_id: str) -> None:
    result = _korona(["export", run1_id, "--safe-root", str(outdir), "--outdir", str(outdir), "--json"])
    assert result.returncode == 0, result.stderr
    doc = json.loads(result.stdout)
    assert doc["run_id"] == run1_id
    assert "scan_id" in doc
    assert "hosts" in doc


def test_export_ndjson_to_file(outdir: Path, run1_id: str) -> None:
    out_file = outdir / "export.ndjson"
    result = _korona([
        "export", run1_id,
        "--safe-root", str(outdir), "--outdir", str(outdir),
        "--ndjson",
        "--output-file", str(out_file),
    ])
    assert result.returncode == 0, result.stderr
    assert out_file.exists()
    # Stdout must be silent when --output-file is supplied
    assert result.stdout.strip() == ""


def test_export_json_to_file(outdir: Path, run1_id: str) -> None:
    out_file = outdir / "export.json"
    result = _korona([
        "export", run1_id,
        "--safe-root", str(outdir), "--outdir", str(outdir),
        "--json",
        "--output-file", str(out_file),
    ])
    assert result.returncode == 0, result.stderr
    assert out_file.exists()
    doc = json.loads(out_file.read_text())
    assert doc["run_id"] == run1_id


# ---------------------------------------------------------------------------
# P4: Second scan (dry-run) — separate run dir
# ---------------------------------------------------------------------------


def test_second_scan_creates_distinct_run(outdir: Path, run1_id: str, run2_id: str) -> None:
    assert run1_id != run2_id
    assert (outdir / "runs" / run2_id).is_dir()


def test_two_runs_share_db(outdir: Path, run1_id: str, run2_id: str) -> None:
    db = outdir / "korona.db"
    assert db.exists()


# ---------------------------------------------------------------------------
# P5: Compare two runs
#
# Dry-run scans produce no parsed_hosts/parsed_ports rows (D010/D016 — the
# orchestrator only calls _persist_parsed after a real engine run). Compare
# therefore correctly raises NoParsedDataError (D020). These tests verify
# the error path is clear and actionable.
# ---------------------------------------------------------------------------


def test_compare_dry_run_fails_with_no_parsed_data(outdir: Path, run1_id: str, run2_id: str) -> None:
    result = _korona(["compare", run1_id, run2_id, "--safe-root", str(outdir), "--outdir", str(outdir)])
    assert result.returncode != 0
    assert "no parsed results" in result.stderr or "NoParsedDataError" in result.stderr


def test_compare_dry_run_error_mentions_no_db(outdir: Path, run1_id: str, run2_id: str) -> None:
    result = _korona(["compare", run1_id, run2_id, "--safe-root", str(outdir), "--outdir", str(outdir)])
    assert result.returncode != 0
    # Error message should hint at the --no-db flag as a possible cause
    assert "--no-db" in result.stderr


def test_compare_unknown_run_id_fails(outdir: Path) -> None:
    result = _korona(["compare", "run_does_not_exist", "run_also_missing", "--safe-root", str(outdir), "--outdir", str(outdir)])
    assert result.returncode != 0
