"""Tests for core.execution.subprocess_runner."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from korona.core.execution.subprocess_runner import (
    CommandResult,
    run_command,
    sanitize_env,
)
from korona.core.models.engine import CommandSpec, EngineRef


def _spec(*, argv: list[str], stdout: Path, stderr: Path, timeout_s: int = 30) -> CommandSpec:
    return CommandSpec(
        id="cmd1",
        engine=EngineRef(name="nmap"),
        argv=argv,
        timeout_s=timeout_s,
        stdout_path=str(stdout),
        stderr_path=str(stderr),
    )


def test_sanitize_env_drops_blocked_and_sensitive_keys():
    env = {
        "PATH": "/usr/bin",
        "AWS_SECRET_ACCESS_KEY": "x",
        "GITHUB_TOKEN": "y",
        "LD_PRELOAD": "z",
        "HOME": "/root",
        "SOMETHING_PASSWORD": "p",
    }
    clean, removed = sanitize_env(env)
    assert "PATH" in clean
    assert "HOME" in clean
    assert "AWS_SECRET_ACCESS_KEY" not in clean
    assert "GITHUB_TOKEN" not in clean
    assert "LD_PRELOAD" not in clean
    assert "SOMETHING_PASSWORD" not in clean
    assert removed == sorted(removed)
    assert "GITHUB_TOKEN" in removed
    assert "LD_PRELOAD" in removed


def test_run_command_captures_stdout_and_exit_code(tmp_path: Path):
    stdout = tmp_path / "out.txt"
    stderr = tmp_path / "err.txt"
    spec = _spec(
        argv=[sys.executable, "-c", "import sys; sys.stdout.write('hello'); sys.exit(0)"],
        stdout=stdout,
        stderr=stderr,
    )
    result = run_command(spec)
    assert isinstance(result, CommandResult)
    assert result.exit_code == 0
    assert result.timed_out is False
    assert stdout.read_text() == "hello"
    assert result.stdout_path == str(stdout)
    assert result.duration_ms >= 0


def test_run_command_non_zero_exit(tmp_path: Path):
    stdout = tmp_path / "out.txt"
    stderr = tmp_path / "err.txt"
    spec = _spec(
        argv=[sys.executable, "-c", "import sys; sys.exit(7)"],
        stdout=stdout,
        stderr=stderr,
    )
    result = run_command(spec)
    assert result.exit_code == 7
    assert result.timed_out is False


def test_run_command_timeout_terminates(tmp_path: Path):
    stdout = tmp_path / "out.txt"
    stderr = tmp_path / "err.txt"
    spec = _spec(
        argv=[sys.executable, "-c", "import time; time.sleep(10)"],
        stdout=stdout,
        stderr=stderr,
        timeout_s=1,
    )
    result = run_command(spec)
    assert result.timed_out is True


def _process_is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def test_run_command_timeout_terminates_child_process_group(tmp_path: Path):
    stdout = tmp_path / "out.txt"
    stderr = tmp_path / "err.txt"
    child_pid_file = tmp_path / "child.pid"
    script = f"""
import subprocess
import sys
import time
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
open({str(child_pid_file)!r}, 'w', encoding='utf-8').write(str(child.pid))
time.sleep(60)
"""
    spec = _spec(
        argv=[sys.executable, "-c", script],
        stdout=stdout,
        stderr=stderr,
        timeout_s=1,
    )

    result = run_command(spec, terminate_grace_s=0.2)

    assert result.timed_out is True
    child_pid = int(child_pid_file.read_text(encoding="utf-8"))
    for _ in range(20):
        if not _process_is_alive(child_pid):
            break
        time.sleep(0.1)
    assert not _process_is_alive(child_pid)


def test_run_command_empty_argv_raises():
    with pytest.raises(ValueError):
        run_command(CommandSpec(id="c", engine=EngineRef(name="nmap"), argv=[]))


def test_run_command_env_sanitization_recorded(tmp_path: Path):
    stdout = tmp_path / "out.txt"
    stderr = tmp_path / "err.txt"
    spec = _spec(
        argv=[sys.executable, "-c", "pass"],
        stdout=stdout,
        stderr=stderr,
    )
    result = run_command(
        spec,
        base_env={"PATH": "/usr/bin", "MY_API_TOKEN": "x", "LD_PRELOAD": "y"},
    )
    assert "MY_API_TOKEN" in result.env_sanitized
    assert "LD_PRELOAD" in result.env_sanitized
