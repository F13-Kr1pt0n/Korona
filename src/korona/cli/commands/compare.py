"""Compare command: diff two scan runs of the same scan_id (P6-T05)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from ...core.diff.loader import compare_runs
from ...core.diff.models import HostDiff, PortChange, RunDiff
from ...core.execution.paths import db_path
from ...core.merge import build_effective_config
from ...core.output.sink import write_output
from ...exceptions import KoronaError
from ...storage.sqlite import connect
from .._output import (
    output_overwrite,
    output_safe_root,
    pick_format,
    pick_output_file,
    resolve_managed_outdir,
)


def run(args: Any) -> RunDiff:
    """Run `korona compare <baseline_run_id> <current_run_id>`.

    Reads from the per-outdir SQLite (`korona.db`). Refuses comparisons
    across different scan_ids (D019) and refuses runs that have no parsed
    results (D020 — typically `--no-db`).

    Prints a Rich summary by default; emits JSON with `--json`.
    """
    merged = build_effective_config(args)
    outdir = _resolve_outdir(merged)
    db = db_path(outdir)
    if not db.exists():
        raise KoronaError(
            f"korona.db not found in {outdir} — nothing to compare"
        )

    with connect(db) as conn:
        diff = compare_runs(
            conn, args.baseline_run_id, args.current_run_id
        )

    fmt = pick_format(merged)
    output_file = pick_output_file(merged)
    if fmt == "json":
        write_output(
            diff.model_dump_json(indent=2),
            output_file,
            overwrite=output_overwrite(merged),
            safe_root=output_safe_root(merged),
        )
    elif fmt == "ndjson":
        write_output(
            _render_diff_ndjson(diff),
            output_file,
            overwrite=output_overwrite(merged),
            safe_root=output_safe_root(merged),
        )
    else:
        _render_diff(Console(), diff)
    return diff


def _render_diff_ndjson(diff: RunDiff) -> str:
    """One JSON object per line: every HostDiff with a ``change_kind`` discriminator.

    Merges added / removed / changed into one stream so callers can ``jq``
    or ``grep`` without juggling three lists.
    """
    lines: list[str] = []
    for kind, entries in (
        ("added", diff.hosts_added),
        ("removed", diff.hosts_removed),
        ("changed", diff.hosts_changed),
    ):
        for host in entries:
            wrapper = {
                "baseline_run_id": diff.baseline_run_id,
                "current_run_id": diff.current_run_id,
                "scan_id": diff.scan_id,
                "change_kind": kind,
                "host": host.model_dump(),
            }
            lines.append(json.dumps(wrapper, sort_keys=True))
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _resolve_outdir(merged: dict) -> Path:
    return resolve_managed_outdir(merged)


def _render_diff(console: Console, diff: RunDiff) -> None:
    console.print(
        f"\nCompare [cyan]{diff.baseline_run_id}[/cyan] -> "
        f"[cyan]{diff.current_run_id}[/cyan]  "
        f"(scan [magenta]{diff.scan_id}[/magenta])"
    )

    table = Table(show_header=True, header_style="bold")
    table.add_column("hosts_added", justify="right")
    table.add_column("hosts_removed", justify="right")
    table.add_column("hosts_changed", justify="right")
    table.add_column("ports_added", justify="right")
    table.add_column("ports_removed", justify="right")
    table.add_column("ports_changed", justify="right")
    counts = diff.summary_counts
    table.add_row(
        str(counts["hosts_added"]),
        str(counts["hosts_removed"]),
        str(counts["hosts_changed"]),
        str(counts["ports_added"]),
        str(counts["ports_removed"]),
        str(counts["ports_changed"]),
    )
    console.print(table)

    if diff.is_empty:
        console.print("[green]No changes.[/green]")
        return

    _render_host_section(console, "Hosts added", diff.hosts_added, "green")
    _render_host_section(console, "Hosts removed", diff.hosts_removed, "red")
    _render_host_section(console, "Hosts changed", diff.hosts_changed, "yellow")


def _render_host_section(
    console: Console,
    title: str,
    entries: list[HostDiff],
    color: str,
) -> None:
    if not entries:
        return
    console.print(f"\n[{color}]{title}[/{color}] ({len(entries)})")
    for host in entries:
        console.print(f"  [{color}]{host.kind}[/{color}]  {host.address}")
        for change in host.port_changes:
            console.print(f"      {_format_port_change(change)}")


def _format_port_change(change: PortChange) -> str:
    label = f"{change.port}/{change.proto} {change.kind}"
    if change.kind == "added" and change.after:
        return f"{label}: service={change.after.service or '?'}"
    if change.kind == "removed" and change.before:
        return f"{label}: service={change.before.service or '?'}"
    if change.kind == "changed" and change.before and change.after:
        diffs = []
        if change.before.state != change.after.state:
            diffs.append(f"state {change.before.state}->{change.after.state}")
        if change.before.service != change.after.service:
            diffs.append(
                f"service {change.before.service or '-'}->{change.after.service or '-'}"
            )
        if change.before.version != change.after.version:
            diffs.append(
                f"version {change.before.version or '-'}->{change.after.version or '-'}"
            )
        if change.before.banner != change.after.banner:
            diffs.append("banner changed")
        return f"{label}: {', '.join(diffs)}"
    return label
