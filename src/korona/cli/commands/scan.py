"""Scan command: build a plan and execute it via the orchestrator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from rich.console import Console

from ...core.execution.orchestrator import RunReport, execute_plan
from ...core.execution.paths import db_path
from ...core.merge import build_effective_config
from ...core.models.scan import ScanConfig
from ...core.output.adapters import render_json, render_ndjson
from ...core.output.sink import write_output
from ...core.path_policy import build_path_audit
from ...core.planning.planner import build_plan
from ...core.policy.validators import validate_effective_policy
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
    """Execute a scan end-to-end.

    Build the effective config, plan, then call ``execute_plan``. Honors
    ``--dry-run`` (no subprocess) and ``--pre-flight-check`` (preflight
    only, no execution).

    Output: by default the RunReport is summarized via Rich. With
    ``--json`` / ``--ndjson`` (or ``--output-format``), the Rich summary
    is suppressed and the structured RunInventory is emitted instead
    (D027). ``--output-file`` redirects structured output to a file (D025).
    """
    merged = build_effective_config(args)
    cfg = ScanConfig.from_args(merged)
    issues = validate_effective_policy(args=args, merged=merged, cfg=cfg)
    if issues:
        raise KoronaError("policy validation failed: " + "; ".join(issues))
    engagement, operator, context = load_engagement_for_run(merged)
    outdir = _resolve_outdir(merged)
    write_db = not bool(merged.get("no_db", False))
    plan = build_plan(cfg, outdir=str(outdir), engagement=engagement)
    path_audit = build_path_audit(
        workspace_root=Path(merged["safe_root"]),
        resolved_outdir=outdir,
        allow_unsafe_paths=bool(merged.get("allow_unsafe_paths", False)),
    )

    report = execute_plan(
        plan,
        cfg,
        outdir=outdir,
        dry_run=bool(merged.get("dry_run", False)),
        skip_preflight=False,
        write_db=write_db,
        operator=operator,
        context=context,
        effective_config_path=str(outdir / "effective_config.json"),
        path_audit=path_audit,
        strict_persistence=bool(merged.get("strict_persistence", False)),
    )

    fmt = pick_format(merged)
    if fmt is None:
        _print_summary(report)
        return report

    _emit_structured(report, outdir, fmt, pick_output_file(merged), write_db, merged)
    return report


def _resolve_outdir(merged: dict) -> Path:
    return resolve_managed_outdir(merged)


def _emit_structured(
    report: RunReport, outdir: Path, fmt: str, output_file, write_db: bool, merged: dict
) -> None:
    """Load the RunInventory from DB and emit in the chosen format.

    With ``--no-db`` there's nothing to read back; emit a minimal
    JSON object naming the run + a hint that hosts require DB.
    """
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


def _print_summary(report: RunReport) -> None:
    console = Console()
    status = "[green]succeeded[/green]" if report.succeeded else "[red]failed[/red]"
    console.print(f"\nScan {status} — plan {report.plan_id} run {report.run_id}")
    console.print(f"  duration: {report.duration_ms} ms")
    console.print(f"  events:   {report.events_path}")
    console.print(f"  outdir:   {report.run_outdir}")
    for phase in report.phase_results:
        marker = "[green]ok[/green]" if phase.succeeded else "[red]FAIL[/red]"
        details = f"{phase.duration_ms}ms"
        if phase.parsed_host_count or phase.parsed_port_count:
            details += f"  hosts={phase.parsed_host_count} ports={phase.parsed_port_count}"
        if phase.error_message:
            details += f"  err={phase.error_message}"
        console.print(f"  [{marker}] {phase.phase_id:20s}  {details}")
