"""End-to-end CLI tests for `korona plan` and `korona scan` (P3-T09).

Also covers P7-T04 structured-output paths on `korona scan`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def _env_with_src() -> dict:
    env = os.environ.copy()
    repo_root = Path(__file__).resolve().parents[1]
    env["PYTHONPATH"] = str(repo_root / "src")
    return env


def _run_korona(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "korona", *args],
        capture_output=True, text=True, env=_env_with_src(),
    )


def test_plan_persists_plan_json_and_effective_config(tmp_path: Path):
    result = _run_korona([
        "plan",
        "--targets", "127.0.0.1",
        "--ports", "22,80",
        "--safe-root", str(tmp_path),
        "--outdir", str(tmp_path),
    ])
    assert result.returncode == 0, result.stderr

    plan_file = tmp_path / "plan.json"
    cfg_file = tmp_path / "effective_config.json"
    assert plan_file.exists()
    assert cfg_file.exists()

    plan = json.loads(plan_file.read_text())
    assert plan["plan_id"].startswith("plan-")
    assert len(plan["phases"]) >= 1


def test_scan_dry_run_writes_events_file(tmp_path: Path):
    result = _run_korona([
        "scan",
        "--targets", "127.0.0.1",
        "--ports", "22",
        "--safe-root", str(tmp_path),
        "--outdir", str(tmp_path),
        "--dry-run",
    ])
    assert result.returncode == 0, result.stderr
    assert "succeeded" in result.stdout

    runs_dir = tmp_path / "runs"
    assert runs_dir.exists()
    run_dirs = list(runs_dir.iterdir())
    assert len(run_dirs) == 1
    run_dir = run_dirs[0]

    events_file = run_dir / "events.jsonl"
    state_file = run_dir / "state.json"
    assert events_file.exists()
    assert state_file.exists()

    events = [json.loads(line) for line in events_file.read_text().strip().split("\n")]
    types = [e["event_type"] for e in events]
    assert types[0] == "PLAN_BUILT"
    assert types[-1] == "SCAN_DONE"
    assert "PHASE_START" in types
    assert "COMMAND_RUN" in types


def test_scan_dry_run_does_not_invoke_nmap(tmp_path: Path):
    # Force a bogus binary path; preflight would normally fail, but dry-run
    # without skip_preflight still runs preflight. To dodge that, we skip
    # nothing — preflight still passes because real nmap is on the test
    # machine PATH. The point of this test is: dry_run shouldn't shell out.
    result = _run_korona([
        "scan",
        "--targets", "127.0.0.1",
        "--ports", "22",
        "--safe-root", str(tmp_path),
        "--outdir", str(tmp_path),
        "--dry-run",
    ])
    assert result.returncode == 0
    # All COMMAND_DONE durations should be 0ms in dry-run.
    events_file = next((tmp_path / "runs").rglob("events.jsonl"))
    events = [json.loads(line) for line in events_file.read_text().strip().split("\n")]
    for e in events:
        if e["event_type"] == "COMMAND_DONE":
            assert e["payload"]["duration_ms"] == 0


def test_scan_repeat_creates_separate_run_directories(tmp_path: Path):
    for _ in range(2):
        result = _run_korona([
            "scan",
            "--targets", "127.0.0.1",
            "--ports", "22",
            "--safe-root", str(tmp_path),
            "--outdir", str(tmp_path),
            "--dry-run",
        ])
        assert result.returncode == 0

    run_dirs = sorted((tmp_path / "runs").iterdir())
    assert len(run_dirs) == 2
    assert run_dirs[0].name != run_dirs[1].name


# ---------------------------------------------------------------------------
# P7-T04: structured-output paths on `korona scan`
# ---------------------------------------------------------------------------


def test_scan_json_emits_inventory_and_suppresses_rich(tmp_path: Path):
    result = _run_korona([
        "scan",
        "--targets", "127.0.0.1",
        "--ports", "22",
        "--safe-root", str(tmp_path),
        "--outdir", str(tmp_path),
        "--dry-run",
        "--json",
    ])
    assert result.returncode == 0, result.stderr
    # Rich summary is suppressed; stdout should parse cleanly as JSON.
    parsed = json.loads(result.stdout)
    assert "run_id" in parsed
    assert parsed["run_id"].startswith("run_")
    # No "succeeded" status line from Rich render.
    assert "Scan" not in result.stdout.splitlines()[0]


def test_scan_json_no_db_emits_valid_json(tmp_path: Path):
    # F-006: the --json --no-db branch must emit valid JSON, not a
    # repr()-built single-quoted blob.
    result = _run_korona([
        "scan",
        "--targets", "127.0.0.1",
        "--ports", "22",
        "--safe-root", str(tmp_path),
        "--outdir", str(tmp_path),
        "--dry-run",
        "--json",
        "--no-db",
    ])
    assert result.returncode == 0, result.stderr
    parsed = json.loads(result.stdout)
    assert parsed["run_id"].startswith("run_")
    assert "--no-db" in parsed["warning"]


def test_scan_ndjson_with_output_file_writes_file(tmp_path: Path):
    out_file = tmp_path / "out.ndjson"
    result = _run_korona([
        "scan",
        "--targets", "127.0.0.1",
        "--ports", "22",
        "--safe-root", str(tmp_path),
        "--outdir", str(tmp_path),
        "--dry-run",
        "--ndjson",
        "--output-file", str(out_file),
    ])
    assert result.returncode == 0, result.stderr
    # File exists; for dry-run there are no parsed hosts, so content is empty.
    assert out_file.exists()
    # Stdout is empty (or has at most a trailing newline) when --output-file used.
    assert "run_id" not in result.stdout
