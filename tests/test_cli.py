"""CLI smoke tests that execute the module entrypoint."""

# CLI smoke tests (Day 1)
import os
import subprocess
import sys
from pathlib import Path


def _env_with_src() -> dict:
    # Run against the local source tree without installing a package.
    env = os.environ.copy()
    repo_root = Path(__file__).resolve().parents[1]
    src_path = repo_root / "src"
    env["PYTHONPATH"] = str(src_path)
    return env


def test_version_flag():
    env = _env_with_src()
    result = subprocess.run(
        [sys.executable, "-m", "korona", "--version"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0
    from korona.version import __version__

    assert __version__ in result.stdout


def test_plan_help():
    env = _env_with_src()
    result = subprocess.run(
        [sys.executable, "-m", "korona", "plan", "--help"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0
