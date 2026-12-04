"""Agent command.

Maturity: Scaffold-only — agent/daemon mode is not shipped. The
command exits non-zero with a structured not-implemented payload and is
hidden from the parser until it ships.
"""

from __future__ import annotations

from typing import Any

from .._output import EX_CONFIG, emit_not_implemented


def run(args: Any) -> int:
    """Fail honestly: agent/daemon mode is not implemented."""
    return emit_not_implemented(
        "agent",
        reason=(
            "Agent/daemon mode is scaffold-only and not implemented. "
            "See docs/08_agent_mode.md."
        ),
        exit_code=EX_CONFIG,
    )
