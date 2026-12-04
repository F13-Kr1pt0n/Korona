"""Sync subprocess wrapper for engine commands.

Spawns a child process with the argv from a CommandSpec, streams
stdout/stderr to disk, enforces ``timeout_s``, sanitizes the
environment for the audit trail, and returns a frozen CommandResult.
"""

from __future__ import annotations

import os
import signal
import subprocess  # nosec B404
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from korona.core.models.engine import CommandSpec

# Substring match on env keys triggers redaction.
_SENSITIVE_FRAGMENTS = ("TOKEN", "PASSWORD", "SECRET", "KEY", "PASSWD", "CREDENTIAL")
# Always drop regardless of value.
_BLOCKED_KEYS = ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH")


class CommandResult(BaseModel):
    """Outcome of a single subprocess invocation."""

    model_config = ConfigDict(frozen=True)

    exit_code: int
    started_utc: str
    ended_utc: str
    duration_ms: int
    stdout_path: str | None = None
    stderr_path: str | None = None
    timed_out: bool = False
    env_sanitized: list[str] = Field(default_factory=list)


def sanitize_env(env: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """Drop sensitive keys; return (cleaned_env, sorted_list_of_removed_keys)."""
    cleaned: dict[str, str] = {}
    removed: list[str] = []
    for key, value in env.items():
        upper = key.upper()
        if upper in _BLOCKED_KEYS or any(frag in upper for frag in _SENSITIVE_FRAGMENTS):
            removed.append(key)
            continue
        cleaned[key] = value
    return cleaned, sorted(removed)


def _terminate_process_tree(
    proc: subprocess.Popen,
    *,
    sig: signal.Signals,
    fallback: str,
) -> None:
    """Signal a subprocess session/process group with direct-process fallback."""
    try:
        os.killpg(proc.pid, sig)
        return
    except ProcessLookupError:
        return
    except OSError:
        getattr(proc, fallback)()


def run_command(
    spec: CommandSpec,
    *,
    base_env: dict[str, str] | None = None,
    terminate_grace_s: float = 5.0,
) -> CommandResult:
    """Run ``spec`` synchronously and capture the outcome.

    Raises:
        ValueError: if ``spec.argv`` is empty.
        FileNotFoundError: if the engine binary cannot be located.
    """
    if not spec.argv:
        raise ValueError(f"CommandSpec {spec.id!r} has empty argv")

    starting_env = dict(base_env if base_env is not None else os.environ)
    starting_env.update(spec.env)
    clean_env, removed_keys = sanitize_env(starting_env)

    stdout_path = Path(spec.stdout_path) if spec.stdout_path else None
    stderr_path = Path(spec.stderr_path) if spec.stderr_path else None
    for p in (stdout_path, stderr_path):
        if p is not None:
            p.parent.mkdir(parents=True, exist_ok=True)

    stdout_handle = stdout_path.open("wb") if stdout_path else subprocess.DEVNULL
    stderr_handle = stderr_path.open("wb") if stderr_path else subprocess.DEVNULL

    started = datetime.now(UTC)
    timed_out = False
    exit_code = -1
    try:
        # argv comes from validated CommandSpec; shell=False by default.
        proc = subprocess.Popen(  # nosec B603
            spec.argv,
            cwd=spec.cwd,
            env=clean_env,
            stdout=stdout_handle,
            stderr=stderr_handle,
            start_new_session=True,
        )
        try:
            exit_code = proc.wait(timeout=spec.timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate_process_tree(proc, sig=signal.SIGTERM, fallback="terminate")
            try:
                exit_code = proc.wait(timeout=terminate_grace_s)
            except subprocess.TimeoutExpired:
                _terminate_process_tree(proc, sig=signal.SIGKILL, fallback="kill")
                exit_code = proc.wait()
    finally:
        if stdout_path is not None and hasattr(stdout_handle, "close"):
            stdout_handle.close()
        if stderr_path is not None and hasattr(stderr_handle, "close"):
            stderr_handle.close()

    ended = datetime.now(UTC)
    duration_ms = int((ended - started).total_seconds() * 1000)

    return CommandResult(
        exit_code=exit_code,
        started_utc=_iso(started),
        ended_utc=_iso(ended),
        duration_ms=duration_ms,
        stdout_path=str(stdout_path) if stdout_path else None,
        stderr_path=str(stderr_path) if stderr_path else None,
        timed_out=timed_out,
        env_sanitized=removed_keys,
    )


def _iso(value: datetime) -> str:
    text = value.astimezone(UTC).isoformat(timespec="milliseconds")
    if text.endswith("+00:00"):
        text = text.replace("+00:00", "Z")
    return text


__all__ = ["CommandResult", "run_command", "sanitize_env"]
