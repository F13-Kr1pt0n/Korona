"""Regression tests for mandatory policy gates on execution paths."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def _env_with_src() -> dict[str, str]:
    env = os.environ.copy()
    repo_root = Path(__file__).resolve().parents[1]
    env["PYTHONPATH"] = str(repo_root / "src")
    return env


def _run_korona(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "korona", *args],
        capture_output=True,
        text=True,
        env=_env_with_src(),
    )


def test_plan_enforces_policy_gate_before_persisting_plan(tmp_path: Path):
    result = _run_korona([
        "plan",
        "--targets",
        "127.0.0.1",
        "--schedule",
        "0 1 * * *",
        "--safe-root",
        str(tmp_path),
        "--outdir",
        str(tmp_path),
    ])

    assert result.returncode != 0
    assert "policy validation failed" in result.stderr
    assert "--schedule is only valid with --agent-mode" in result.stderr
    assert not (tmp_path / "plan.json").exists()


def test_scan_enforces_policy_gate_before_creating_run(tmp_path: Path):
    target_file = tmp_path / "targets.txt"
    target_file.write_text("127.0.0.1\n", encoding="utf-8")
    result = _run_korona([
        "scan",
        "--targets",
        "127.0.0.1",
        "--target-file",
        str(target_file),
        "--safe-root",
        str(tmp_path),
        "--outdir",
        str(tmp_path),
        "--dry-run",
    ])

    assert result.returncode != 0
    assert "policy validation failed" in result.stderr
    assert "--target-file conflicts with --targets" in result.stderr
    assert not (tmp_path / "runs").exists()


def test_plan_requires_ack_for_high_impact_settings(tmp_path: Path):
    result = _run_korona([
        "plan",
        "--targets",
        "127.0.0.1",
        "--max-rate",
        "50000",
        "--safe-root",
        str(tmp_path),
        "--outdir",
        str(tmp_path),
    ])

    assert result.returncode != 0
    assert "policy validation failed" in result.stderr
    assert "ack_impact required for high-impact settings" in result.stderr
    assert not (tmp_path / "plan.json").exists()
