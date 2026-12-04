"""Run lifecycle helpers for orchestrator bootstrap/resume/finalization."""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from korona.core.execution import events
from korona.core.execution.degradation import current_degradations, record_degradation
from korona.core.execution.paths import db_path, events_path, run_outdir
from korona.core.execution.preflight import PreflightReport
from korona.core.execution.state_manager import RunState, write_state
from korona.core.models.audit import EngagementContext, OperatorInfo
from korona.core.models.scan import ScanPlan
from korona.storage.repositories import scan_repo
from korona.storage.sqlite import connect, tx


@dataclass(frozen=True)
class RunLifecycleContext:
    scan_id: str
    run_id: str
    base_outdir: Path
    rdir: Path
    log_path: Path
    started_iso: str
    started_at: float
    state: RunState | None = None


def bootstrap_fresh_run(
    plan: ScanPlan,
    *,
    base_outdir: Path,
    operator: OperatorInfo | None,
    context: EngagementContext | None,
    conn: sqlite3.Connection | None,
) -> RunLifecycleContext:
    scan_id = events.new_scan_id()
    run_id = events.new_run_id()
    rdir = run_outdir(base_outdir, run_id)
    rdir.mkdir(parents=True, exist_ok=True)

    log_path = events_path(base_outdir, run_id)
    started_iso = iso_now()

    if conn is not None:
        operator_id = operator.id if operator else None
        context_payload = (
            context.model_dump(exclude_none=True) if context is not None else None
        )
        engagement_id = context.engagement_id if context is not None else None
        target_count = _summary_int(plan, "target_count")
        tcp_port_count = _summary_int(plan, "port_count")
        with tx(conn):
            scan_repo.insert_scan(
                conn,
                scan_id=scan_id,
                plan_id=plan.plan_id,
                created_utc=started_iso,
                operator_id=operator_id,
                context=context_payload,
                engagement_id=engagement_id,
            )
            scan_repo.insert_plan(
                conn,
                plan,
                target_count=target_count,
                tcp_port_count=tcp_port_count,
                udp_port_count=0,
                created_utc=started_iso,
            )
            scan_repo.insert_phases(conn, plan)
            scan_repo.insert_run(
                conn,
                run_id=run_id,
                scan_id=scan_id,
                outdir=str(rdir),
                started_utc=started_iso,
            )
        events.configure_dual_sink(log_path, conn)
    else:
        events.configure_sink(log_path)

    started_at = time.monotonic()
    state = RunState(
        scan_id=scan_id,
        run_id=run_id,
        plan_id=plan.plan_id,
        completed_phase_ids=(),
        started_utc=started_iso,
        updated_utc=started_iso,
        planned_engine_provenance=plan.engine_provenance,
    )
    write_state(base_outdir, state, conn=conn)

    return RunLifecycleContext(
        scan_id=scan_id,
        run_id=run_id,
        base_outdir=base_outdir,
        rdir=rdir,
        log_path=log_path,
        started_iso=started_iso,
        started_at=started_at,
        state=state,
    )


def bootstrap_resume_run(
    *,
    outdir: Path,
    state: RunState,
    conn: sqlite3.Connection | None,
) -> RunLifecycleContext:
    scan_id = state.scan_id
    run_id = state.run_id
    base_outdir = Path(outdir)
    rdir = run_outdir(base_outdir, run_id)

    log_path = events_path(base_outdir, run_id)
    if conn is not None:
        events.configure_dual_sink(log_path, conn)
    else:
        events.configure_sink(log_path)

    return RunLifecycleContext(
        scan_id=scan_id,
        run_id=run_id,
        base_outdir=base_outdir,
        rdir=rdir,
        log_path=log_path,
        started_iso=state.started_utc,
        started_at=time.monotonic(),
        state=state,
    )


def finalize_run(
    plan: ScanPlan,
    *,
    scan_id: str,
    run_id: str,
    rdir: Path,
    log_path: Path,
    started_at: float,
    succeeded: bool,
    phase_results: list[Any],
    preflight_report: PreflightReport | None,
    operator: OperatorInfo | None,
    context: EngagementContext | None,
    conn: sqlite3.Connection | None,
    report_factory: Any,
    strict_persistence: bool = False,
) -> Any:
    duration_ms = int((time.monotonic() - started_at) * 1000)

    # F-007: degradations recorded during phase execution (dual-write,
    # audit-mirror, parsed-persist) are surfaced on SCAN_DONE. Under
    # strict_persistence, any degradation downgrades the run to failed.
    degradations = current_degradations()
    effective_succeeded = succeeded and not (strict_persistence and degradations)

    events.emit_event(
        events.make_scan_done_event(
            plan,
            scan_id=scan_id,
            run_id=run_id,
            duration_ms=duration_ms,
            succeeded=effective_succeeded,
            degradations=degradations,
            operator=operator,
            context=context,
        )
    )
    events.reset_sink()

    if conn is not None:
        try:
            with tx(conn):
                scan_repo.mark_run_done(
                    conn,
                    run_id=run_id,
                    ended_utc=iso_now(),
                    succeeded=effective_succeeded,
                    duration_ms=duration_ms,
                )
        except Exception as exc:  # noqa: BLE001 — downgrade per D007
            record_degradation(
                "mark_run_done",
                run_id,
                f"mark_run_done failed for run_id={run_id}: {exc}",
            )

    # Re-read so a mark_run_done degradation is reflected on the report (it is
    # recorded after SCAN_DONE is emitted, so it cannot appear in that event).
    final_degradations = current_degradations()
    if strict_persistence and final_degradations:
        effective_succeeded = False

    return report_factory(
        scan_id=scan_id,
        run_id=run_id,
        plan_id=plan.plan_id,
        succeeded=effective_succeeded,
        duration_ms=duration_ms,
        events_path=str(log_path),
        run_outdir=str(rdir),
        phase_results=phase_results,
        preflight=preflight_report,
        degradation=final_degradations,
    )


def open_run_db(base_outdir: Path):
    return connect(db_path(base_outdir))


def iso_now() -> str:
    text = datetime.now(UTC).isoformat(timespec="milliseconds")
    if text.endswith("+00:00"):
        text = text.replace("+00:00", "Z")
    return text


def _summary_int(plan: ScanPlan, key: str) -> int:
    if isinstance(plan.summary, dict):
        return int(plan.summary.get(key, 0))
    return 0
