"""Report command: build a report pack from a stored run (Phase 3).

Maturity: Shipped. Reads korona.db only (no rescan). Writes a self-contained
report-<run_id>/ directory and prints the resolved path. Refuses dir-level
regeneration without --overwrite.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ...core.diff.loader import compare_runs
from ...core.execution.paths import db_path, run_outdir
from ...core.merge import build_effective_config
from ...core.output.sink import write_output
from ...core.reporting.builder import build_report_pack
from ...core.reporting.evidence import build_evidence_index
from ...core.reporting.models import ReportPack
from ...core.reporting.render_markdown import render_index_md, render_report_md
from ...exceptions import KoronaError
from ...storage.repositories import inventory_repo
from ...storage.sqlite import connect
from .._output import output_overwrite, output_safe_root, resolve_managed_outdir


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(args: Any) -> ReportPack:
    """Run `korona report <run_id> [--baseline <baseline_run_id>]`."""
    merged = build_effective_config(args)
    outdir = resolve_managed_outdir(merged)
    db = db_path(outdir)
    if not db.exists():
        raise KoronaError(f"korona.db not found in {outdir} — nothing to report")

    run_id: str = args.run_id
    baseline: str | None = getattr(args, "baseline_run_id", None)

    with connect(db) as conn:
        inventory = inventory_repo.read_inventory(conn, run_id)
        diff = compare_runs(conn, baseline, run_id) if baseline else None

    generated_utc = _now_iso()
    evidence = build_evidence_index(
        run_outdir(outdir, run_id),
        run_id=run_id,
        scan_id=inventory.scan_id,
        engagement_id=inventory.engagement_id,
        generated_utc=generated_utc,
    )
    pack = build_report_pack(
        inventory,
        diff=diff,
        evidence_index=evidence,
        generated_utc=generated_utc,
    )

    overwrite = output_overwrite(merged)
    safe_root = output_safe_root(merged)
    pack_dir = outdir / f"report-{run_id}"

    # Dir-level overwrite refusal BEFORE writing any file (no partial pack).
    if pack_dir.exists() and not overwrite:
        raise KoronaError(
            f"report pack {pack_dir} already exists — pass --overwrite to regenerate"
        )

    _write_pack(pack, pack_dir, overwrite=overwrite, safe_root=safe_root)
    print(str(pack_dir.resolve()))
    return pack


def _write_pack(
    pack: ReportPack,
    pack_dir: Path,
    *,
    overwrite: bool,
    safe_root: Path | None,
) -> None:
    files: dict[str, str] = {
        "index.md": render_index_md(pack),
        "index.json": pack.evidence_index.model_dump_json(indent=2),
        "report.md": render_report_md(pack),
        "report.json": pack.model_dump_json(indent=2),
    }
    for name, text in files.items():
        write_output(text, pack_dir / name, overwrite=overwrite, safe_root=safe_root)


__all__ = ["run"]
