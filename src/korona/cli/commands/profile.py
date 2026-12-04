"""Profile command.

Maturity: ``korona profile list`` is Shipped; profile create/show/delete
are Scaffold-only and exit non-zero with a structured not-implemented
payload.
"""

from __future__ import annotations

from typing import Any

from korona.spec.profiles import list_builtin_profiles

from .._output import EX_USAGE, emit_not_implemented


def run(args: Any) -> int:
    """List built-in profiles, or fail honestly for unshipped actions."""
    if getattr(args, "action", None) == "list":
        for name in list_builtin_profiles():
            print(name)
        return 0
    return emit_not_implemented(
        "profile",
        reason=(
            "Only `korona profile list` is implemented. Profile "
            "create/show/delete are scaffold-only; see docs/04_profiles_presets.md."
        ),
        exit_code=EX_USAGE,
    )
