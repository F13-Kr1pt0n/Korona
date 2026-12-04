"""Rich-based renderer for ScanPlan objects."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from korona.core.models.scan import ScanPlan

_ARGV_MAX_LEN = 80
_EM_DASH = "—"
_ELLIPSIS = "…"


def _truncate_argv(text: str, max_len: int = _ARGV_MAX_LEN) -> str:
    """Truncate text to max_len chars, suffixing with an ellipsis if cut."""
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + _ELLIPSIS


def _format_argv(commands) -> str:
    if not commands:
        return _EM_DASH
    argv = commands[0].argv or []
    joined = " ".join(argv)
    if not joined:
        return _EM_DASH
    return _truncate_argv(joined)


def _format_engine(commands) -> str:
    if not commands:
        return _EM_DASH
    return commands[0].engine.name


def _format_policy_notes(notes) -> str:
    if not notes:
        return _EM_DASH
    return "; ".join(notes)


def _build_header_table(plan: ScanPlan) -> Table:
    summary = plan.summary or {}
    table = Table(title="Scan Plan", show_header=True, header_style="bold")
    table.add_column("Field", style="bold")
    table.add_column("Value")

    table.add_row("plan_id", str(plan.plan_id))
    table.add_row("created_utc", str(plan.created_utc))
    table.add_row("outdir", str(plan.outdir))
    table.add_row("engine", str(summary.get("engine", _EM_DASH)))
    table.add_row("hybrid", str(summary.get("hybrid", _EM_DASH)))
    table.add_row("target_count", str(summary.get("target_count", _EM_DASH)))
    table.add_row("port_count", str(summary.get("port_count", _EM_DASH)))
    table.add_row("phase_count", str(summary.get("phase_count", len(plan.phases))))
    return table


def _build_phase_table(phase) -> Table:
    table = Table(
        title=f"Phase {phase.id}",
        show_header=True,
        header_style="bold",
    )
    table.add_column("Phase ID")
    table.add_column("Kind")
    table.add_column("Name")
    table.add_column("Engine")
    table.add_column("Argv")
    table.add_column("Policy Notes")

    table.add_row(
        str(phase.id),
        str(phase.kind),
        str(phase.name),
        _format_engine(phase.commands),
        _format_argv(phase.commands),
        _format_policy_notes(phase.policy_notes),
    )
    return table


def render_plan(plan: ScanPlan, console: Console | None = None) -> None:
    """Render a ScanPlan to the given Console (defaults to stdout Console)."""
    if console is None:
        console = Console()

    header = _build_header_table(plan)
    console.print(Panel(header, title="Korona Plan", expand=False))

    for phase in plan.phases:
        console.print(_build_phase_table(phase))
