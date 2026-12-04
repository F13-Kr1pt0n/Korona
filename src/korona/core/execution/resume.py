"""Resume utilities: context loading and run discovery for ``korona resume``.

P5-T03. Public surface:

- ``pick_run_to_resume(conn, run_id=None)``       →  run_id str
- ``load_resume_context(outdir, run_id, conn)``  →  (ScanPlan, ScanConfig, RunState)
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from korona.core.execution.paths import effective_config_path, plan_path
from korona.core.execution.state_manager import RunState
from korona.core.models.scan import ScanConfig, ScanPlan
from korona.exceptions import KoronaError
from korona.storage.repositories import resume_repo, run_state_repo


def pick_run_to_resume(conn: sqlite3.Connection, run_id: str | None = None) -> str:
    """Return a run_id to resume. Raises KoronaError if none found or already finished."""
    if run_id is not None:
        row = conn.execute(
            "SELECT * FROM runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise KoronaError(f"run {run_id!r} not found")
        if row["ended_utc"] is not None:
            raise KoronaError(
                f"run {run_id!r} is already complete — nothing to resume"
            )
        return run_id

    rows = resume_repo.find_interrupted_runs(conn)
    if not rows:
        raise KoronaError("no interrupted runs found in this outdir")
    return rows[0]["run_id"]


def load_resume_context(
    outdir: Path,
    run_id: str,
    conn: sqlite3.Connection,
) -> tuple[ScanPlan, ScanConfig, RunState]:
    """Load plan, config, and run state from outdir + DB for resuming run_id."""
    state = run_state_repo.read_state(conn, run_id)
    if state is None:
        raise KoronaError(f"no run_state for {run_id!r}")

    plan_text = plan_path(outdir).read_text(encoding="utf-8")
    plan = ScanPlan.model_validate_json(plan_text)

    cfg_text = effective_config_path(outdir).read_text(encoding="utf-8")
    config = ScanConfig.model_validate(json.loads(cfg_text))

    if state.plan_id != plan.plan_id:
        raise KoronaError(
            f"plan_id mismatch: run_state has {state.plan_id!r} but plan.json has"
            f" {plan.plan_id!r} — wrong outdir?"
        )

    return (plan, config, state)


__all__ = [
    "pick_run_to_resume",
    "load_resume_context",
]
