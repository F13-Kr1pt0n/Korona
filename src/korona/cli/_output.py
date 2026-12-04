"""Shared CLI helpers for structured-output flag handling (P7-T04).

Centralizes the `--json` / `--ndjson` / `--output-format` resolution and
the optional `--output-file` lookup so scan / resume / compare / export
share one implementation.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..core.path_policy import resolve_path_within_workspace

# sysexits.h codes used to signal honest failures for incomplete commands.
EX_USAGE = 64
EX_CONFIG = 78


def emit_not_implemented(
    command: str,
    *,
    reason: str,
    exit_code: int = EX_CONFIG,
    maturity: str = "scaffold-only",
) -> int:
    """Print a structured not-implemented payload and return the exit code.

    Used by commands that are not shipped this cycle so the CLI fails
    loudly with a machine-readable reason instead of silently no-op-ing.
    """
    payload = {
        "status": "not_implemented",
        "command": command,
        "maturity": maturity,
        "reason": reason,
        "exit_code": exit_code,
    }
    print(json.dumps(payload, indent=2, sort_keys=True))
    return exit_code


def pick_format(merged: dict) -> str | None:
    """Return ``"json"``, ``"ndjson"``, or ``None`` (Rich/text output).

    Precedence: explicit ``--output-format`` (non-text) > ``--ndjson`` >
    ``--json``. Returns ``None`` when no structured output is requested.
    """
    output_format = (merged.get("output_format") or "").lower()
    if output_format in ("json", "ndjson"):
        return output_format
    if merged.get("ndjson"):
        return "ndjson"
    if merged.get("json"):
        return "json"
    return None


def pick_output_file(merged: dict) -> Path | None:
    """Return the resolved ``--output-file`` path, or ``None`` for stdout."""
    value = merged.get("output_file")
    if value is None or value == "":
        return None
    return Path(value)


def output_overwrite(merged: dict) -> bool:
    """Return whether structured output may replace an existing file."""
    return bool(merged.get("overwrite", False))


def output_safe_root(merged: dict) -> Path | None:
    """Return configured output safe root, if any."""
    if bool(merged.get("allow_unsafe_paths", False)):
        return None
    value = merged.get("output_safe_root") or merged.get("safe_root")
    if value is None or value == "":
        return None
    return Path(value)


def resolve_managed_outdir(merged: dict, *, default_relative: str = "korona_out") -> Path:
    """Resolve ``outdir`` against the workspace root and enforce containment."""
    workspace_root = Path(merged.get("safe_root") or Path.cwd()).resolve()
    allow_unsafe_paths = bool(merged.get("allow_unsafe_paths", False))
    value = merged.get("outdir")
    if value is None or value == "":
        value = default_relative
    return resolve_path_within_workspace(
        value,
        workspace_root=workspace_root,
        field_name="outdir",
        allow_unsafe_paths=allow_unsafe_paths,
    )


__all__ = [
    "EX_USAGE",
    "EX_CONFIG",
    "emit_not_implemented",
    "pick_format",
    "pick_output_file",
    "output_overwrite",
    "output_safe_root",
    "resolve_managed_outdir",
]
