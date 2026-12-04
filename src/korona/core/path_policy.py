"""Workspace path-containment helpers for managed read/write surfaces."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..exceptions import ConfigError

_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def coerce_args_mapping(args: Any) -> dict[str, Any]:
    if isinstance(args, dict):
        return dict(args)
    if hasattr(args, "__dict__"):
        return vars(args)
    try:
        return dict(args)
    except Exception as exc:  # pragma: no cover - defensive
        raise TypeError(f"unsupported args container: {type(args)!r}") from exc


def determine_workspace_root(
    *, raw: dict[str, Any], config_layer: dict[str, Any] | None = None
) -> Path:
    config_layer = config_layer or {}
    value = _to_nonempty(raw.get("safe_root")) or _to_nonempty(config_layer.get("safe_root"))
    if value is None:
        return Path.cwd().resolve()
    return Path(value).expanduser().resolve()


def resolve_path_within_workspace(
    value: str | Path,
    *,
    workspace_root: Path,
    field_name: str,
    allow_unsafe_paths: bool,
) -> Path:
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = workspace_root / candidate
    resolved = candidate.resolve(strict=False)
    if allow_unsafe_paths:
        return resolved
    if not is_within_root(resolved, workspace_root):
        raise ConfigError(
            f"{field_name} resolves outside workspace root {workspace_root}: {resolved}"
            " — use --allow-unsafe-paths to allow writing to this location."
        )
    return resolved


def validate_profile_name(name: str, *, field_name: str) -> str:
    text = str(name).strip()
    if not text:
        raise ConfigError(f"{field_name} must not be empty")
    if ".." in text:
        raise ConfigError(f"{field_name} must not contain '..'")
    if "/" in text or "\\" in text:
        raise ConfigError(f"{field_name} must not contain path separators")
    if text != name:
        raise ConfigError(f"{field_name} must not contain leading or trailing whitespace")
    if not _PROFILE_NAME_RE.fullmatch(text):
        raise ConfigError(
            f"{field_name} must match {_PROFILE_NAME_RE.pattern}"
        )
    return text


def resolve_profile_file(
    name: str,
    *,
    profile_dir: Path,
    field_name: str,
) -> Path:
    validated = validate_profile_name(name, field_name=field_name)
    return (profile_dir / f"{validated}.json").resolve(strict=False)


def build_path_audit(
    *,
    workspace_root: Path,
    resolved_outdir: Path,
    allow_unsafe_paths: bool,
) -> dict[str, str | bool]:
    return {
        "workspace_root": str(workspace_root),
        "resolved_outdir": str(resolved_outdir),
        "allow_unsafe_paths": bool(allow_unsafe_paths),
    }


def is_within_root(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _to_nonempty(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
