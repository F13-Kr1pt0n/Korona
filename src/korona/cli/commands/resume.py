"""Resume command: discover and continue an interrupted scan run."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich.console import Console

from ...core.execution.orchestrator import RunReport, resume_plan
from ...core.execution.paths import db_path
from ...core.execution.resume import load_resume_context, pick_run_to_resume
from ...core.merge import build_effective_config
from ...core.models.engagement import Engagement
from ...core.models.scan import ScanConfig
from ...core.output.adapters import render_json, render_ndjson
from ...core.output.sink import write_output
from ...core.path_policy import build_path_audit
from ...core.planning.target_resolver import resolve_targets
from ...core.policy import engagement_gate
from ...core.policy.gates import PolicyGateError
from ...exceptions import KoronaError
from ...storage.repositories import inventory_repo
from ...storage.sqlite import connect
from .._output import (
    output_overwrite,
    output_safe_root,
    pick_format,
    pick_output_file,
    resolve_managed_outdir,
)
from ..render.structured import render_no_db_notice
from .engagement import load_engagement_for_run


def run(args: Any) -> RunReport:
    """Resume an interrupted scan run.

    Discovers the most-recent interrupted run in the DB (or a specific run
    via ``--run-id``), reloads its plan + config, and calls ``resume_plan``.
    Honors ``--dry-run`` and ``--no-db``.
    """
    merged = build_effective_config(args)
    engagement, operator, context = load_engagement_for_run(merged)
    outdir = _resolve_outdir(merged)
    run_id_arg: str | None = merged.get("run_id") or None
    write_db = not bool(merged.get("no_db", False))
    path_audit = build_path_audit(
        workspace_root=Path(merged["safe_root"]),
        resolved_outdir=outdir,
        allow_unsafe_paths=bool(merged.get("allow_unsafe_paths", False)),
    )

    # Step 1: discover the run to resume using the DB
    db = db_path(outdir)
    if not db.exists():
        raise KoronaError(
            f"korona.db not found in {outdir} — cannot resume. "
            "Re-run the full scan first, or do not use --no-db."
        )

    with connect(db) as conn:
        target_run_id = pick_run_to_resume(conn, run_id_arg)
        plan, config, state = load_resume_context(outdir, target_run_id, conn)

    # Step 1b: re-enforce the engagement gate before retrying any phase. The
    # stored plan/state predate this moment, so an engagement that has since
    # CLOSED, EXPIRED, or gone out-of-scope must block the resume — mirroring
    # the gate build_plan applies at initial scan time (planner.build_plan).
    _reenforce_engagement(engagement, config)

    # Step 2: display what we're about to do (suppressed for structured output)
    fmt = pick_format(merged)
    console = Console()
    if fmt is None:
        _print_resume_plan(console, target_run_id, state, plan)

    # Step 3: resume
    report = resume_plan(
        plan, config,
        outdir=outdir,
        state=state,
        dry_run=bool(merged.get("dry_run", False)),
        write_db=write_db,
        operator=operator,
        context=context,
        path_audit=path_audit,
        strict_persistence=bool(merged.get("strict_persistence", False)),
    )

    if fmt is None:
        _print_summary(console, report)
        return report

    _emit_structured(report, outdir, fmt, pick_output_file(merged), write_db, merged)
    return report


def _emit_structured(
    report: RunReport, outdir: Path, fmt: str, output_file, write_db: bool, merged: dict
) -> None:
    """Load the RunInventory from DB and emit in the chosen format."""
    if not write_db:
        text = render_no_db_notice(report.run_id)
        write_output(
            text,
            output_file,
            overwrite=output_overwrite(merged),
            safe_root=output_safe_root(merged),
        )
        return
    with connect(db_path(outdir)) as conn:
        inventory = inventory_repo.read_inventory(conn, report.run_id)
    text = render_json(inventory) if fmt == "json" else render_ndjson(inventory)
    write_output(
        text,
        output_file,
        overwrite=output_overwrite(merged),
        safe_root=output_safe_root(merged),
    )


def _reenforce_engagement(engagement: Engagement | None, config: ScanConfig) -> None:
    """Re-run the engagement gate against the stored config before resuming.

    No-op when the resume is ungoverned (no ``--engagement-id``). Otherwise it
    re-resolves the stored targets and re-checks scope + window + status, the
    same checks ``planner.build_plan`` runs at initial scan time, so a resume of
    a run whose engagement has since closed/expired/narrowed fails closed.
    """
    if engagement is None:
        return
    resolved_targets = resolve_targets(config.targets)
    issues = engagement_gate.enforce_engagement(
        engagement,
        resolved_targets,
        now=engagement_gate.utcnow(),
        max_targets=config.targets.max_targets,
    )
    if issues:
        raise PolicyGateError(issues)


def _resolve_outdir(merged: dict) -> Path:
    return resolve_managed_outdir(merged)


def _print_resume_plan(console: Console, run_id: str, state: Any, plan: Any) -> None:
    """Show which phases are completed (SKIP) and which will run (RUN)."""
    console.print(f"\nResuming run [cyan]{run_id}[/cyan]")
    completed = set(state.completed_phase_ids)
    for phase in plan.phases:
        marker = "[dim]SKIP[/dim]" if phase.id in completed else "[green]RUN[/green]"
        console.print(f"  {marker}  {phase.id}")


def _print_summary(console: Console, report: RunReport) -> None:
    """Mirror scan.py's _print_summary; add '(resumed)' to the status line."""
    status = "[green]succeeded[/green]" if report.succeeded else "[red]failed[/red]"
    console.print(f"\nScan {status} (resumed) — plan {report.plan_id} run {report.run_id}")
    console.print(f"  duration: {report.duration_ms} ms")
    console.print(f"  events:   {report.events_path}")
    console.print(f"  outdir:   {report.run_outdir}")
    for phase in report.phase_results:
        marker = "[green]ok[/green]" if phase.succeeded else "[red]FAIL[/red]"
        console.print(f"  [{marker}] {phase.phase_id:20s}  {phase.duration_ms}ms")
