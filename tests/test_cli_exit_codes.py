"""Regression tests for CLI process exit policy."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from korona.cli import root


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


def test_scan_returns_nonzero_when_run_report_failed(monkeypatch):
    def fake_run(args):
        return SimpleNamespace(succeeded=False)

    from korona.cli.commands import scan

    monkeypatch.setattr(scan, "run", fake_run)

    assert root.main(["scan", "--targets", "127.0.0.1", "--ports", "22"]) == 1


def test_resume_returns_nonzero_when_run_report_failed(monkeypatch):
    def fake_run(args):
        return SimpleNamespace(succeeded=False)

    from korona.cli.commands import resume

    monkeypatch.setattr(resume, "run", fake_run)

    assert root.main(["resume", "--outdir", "/tmp/korona-missing"]) == 1


def test_export_expected_user_error_returns_nonzero_without_traceback(tmp_path: Path):
    result = _run_korona([
        "export", "missing-run", "--safe-root", str(tmp_path), "--outdir", str(tmp_path)
    ])

    assert result.returncode != 0
    assert "korona.db not found" in result.stderr
    assert "Traceback" not in result.stderr


def test_compare_expected_user_error_returns_nonzero_without_traceback(tmp_path: Path):
    result = _run_korona([
        "compare",
        "baseline-run",
        "current-run",
        "--safe-root",
        str(tmp_path),
        "--outdir",
        str(tmp_path),
    ])

    assert result.returncode != 0
    assert "korona.db not found" in result.stderr
    assert "Traceback" not in result.stderr
