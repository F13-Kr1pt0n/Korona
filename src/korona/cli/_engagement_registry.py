"""Resolve the workspace engagement registry path.

Maturity: Shipped — enforces C2: the registry location must resolve
explicitly from ``--engagement-db`` or ``--safe-root``; there is no cwd
fallback, because a registry whose home depends on cwd is invisible from
another directory and silently changes which DB the gate consults.
"""

from __future__ import annotations

from pathlib import Path

from korona.exceptions import ConfigError


def resolve_engagement_registry(merged: dict, *, must_exist: bool) -> Path:
    """Return the engagement registry DB path or raise ConfigError.

    Precedence: ``--engagement-db`` > ``<--safe-root>/korona.db``. Never
    defaults to cwd. When ``must_exist`` is True the file must already exist.
    """
    explicit = merged.get("engagement_db")
    if explicit:
        path = Path(explicit)
    else:
        safe_root = merged.get("safe_root")
        if not safe_root:
            raise ConfigError(
                "engagement registry location is required: pass "
                "--engagement-db PATH or --safe-root DIR (no cwd fallback)"
            )
        path = Path(safe_root) / "korona.db"

    if must_exist and not path.exists():
        raise ConfigError(f"engagement registry not found at {path}")
    return path


__all__ = ["resolve_engagement_registry"]
