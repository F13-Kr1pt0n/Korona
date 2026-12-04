"""Plan command: build a deterministic ScanPlan, render it, persist plan.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ...cli.render.plan import render_plan
from ...core.execution.paths import effective_config_path, plan_path
from ...core.merge import build_effective_config
from ...core.models.scan import ScanConfig, ScanPlan
from ...core.output.sink import write_output
from ...core.planning.planner import build_plan
from ...core.policy.validators import validate_effective_policy
from ...exceptions import KoronaError
from .._output import output_overwrite, resolve_managed_outdir
from .engagement import load_engagement_for_run


def run(args: Any) -> ScanPlan:
    """Build and render a ScanPlan; persist plan.json + effective_config.json."""
    merged = build_effective_config(args)
    cfg = ScanConfig.from_args(merged)
    issues = validate_effective_policy(args=args, merged=merged, cfg=cfg)
    if issues:
        raise KoronaError("policy validation failed: " + "; ".join(issues))
    engagement, _operator, _context = load_engagement_for_run(merged)
    outdir = _resolve_outdir(merged)
    plan = build_plan(cfg, outdir=str(outdir), engagement=engagement)

    _persist(outdir, plan, cfg, overwrite=output_overwrite(merged))
    render_plan(plan)
    return plan


def _resolve_outdir(merged: dict) -> Path:
    return resolve_managed_outdir(merged)


def _persist(outdir: Path, plan: ScanPlan, cfg: ScanConfig, *, overwrite: bool) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    plan_file = plan_path(outdir)
    cfg_file = effective_config_path(outdir)

    if not overwrite:
        for path in (plan_file, cfg_file):
            if path.exists():
                raise FileExistsError(path)

    write_output(
        json.dumps(plan.model_dump(mode="json"), indent=2, sort_keys=True),
        plan_file,
        overwrite=overwrite,
        safe_root=outdir,
    )
    write_output(
        json.dumps(cfg.model_dump(mode="json"), indent=2, sort_keys=True),
        cfg_file,
        overwrite=overwrite,
        safe_root=outdir,
    )
