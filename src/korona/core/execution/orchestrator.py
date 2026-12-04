"""Execute a ScanPlan end-to-end and emit a complete audit trail.

P3-T07. ``execute_plan`` is the entry point: it runs preflight, emits
all 7 event types in the canonical order (PLAN_BUILT, PHASE_START,
COMMAND_RUN, COMMAND_DONE, PHASE_DONE, ..., SCAN_DONE), writes per-run
state checkpoints, and returns a frozen RunReport.

Event sequencing
----------------
Happy path::

    PLAN_BUILT
      PHASE_START
        COMMAND_RUN
        COMMAND_DONE
      PHASE_DONE
      ...
    SCAN_DONE  (tags.succeeded = "true")

Failure mid-phase::

    PLAN_BUILT
      PHASE_START
        COMMAND_RUN
        COMMAND_DONE (non-zero exit)
        ERROR
      PHASE_DONE
    SCAN_DONE  (tags.succeeded = "false") — no further phases run

Preflight failure::

    PLAN_BUILT? no — preflight gates plan emission
    ERROR
    SCAN_DONE  (succeeded = false)
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from korona.core.execution import events
from korona.core.execution.degradation import DegradationRecord, collect_degradations
from korona.core.execution.lifecycle import (
    bootstrap_fresh_run,
    finalize_run,
    open_run_db,
)
from korona.core.execution.parse_persist_sink import (
    merge_parsed as _merge_parsed_impl,
)
from korona.core.execution.parse_persist_sink import (
    parse_command_output as _parse_command_output_impl,
)
from korona.core.execution.parse_persist_sink import (
    persist_parsed as _persist_parsed_impl,
)
from korona.core.execution.paths import run_outdir
from korona.core.execution.phase_executor import (
    CommandRunRecord,
    PhaseRunResult,
    execute_phase,
)
from korona.core.execution.preflight import PreflightReport, run_preflight
from korona.core.execution.resume_executor import execute_resume_run
from korona.core.execution.state_manager import (
    RunState,
    persist_phase_completion,
    persist_phase_failure,
    write_state,
)
from korona.core.execution.subprocess_runner import run_command
from korona.core.models.audit import EngagementContext, OperatorInfo
from korona.core.models.engine import CommandSpec
from korona.core.models.results import ParsedPhaseResult
from korona.core.models.scan import Phase, ScanConfig, ScanPlan
from korona.exceptions import KoronaError


class RunReport(BaseModel):
    """Top-level outcome returned by ``execute_plan``."""

    model_config = ConfigDict(frozen=True)

    scan_id: str
    run_id: str
    plan_id: str
    succeeded: bool
    duration_ms: int
    events_path: str
    run_outdir: str
    phase_results: list[PhaseRunResult] = Field(default_factory=list)
    preflight: PreflightReport | None = None
    # F-007: persistence degradations downgraded during the run.
    degradation: list[DegradationRecord] = Field(default_factory=list)


def execute_plan(
    plan: ScanPlan,
    config: ScanConfig,
    *,
    outdir: Path | None = None,
    dry_run: bool = False,
    skip_preflight: bool = False,
    require_root: bool = False,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    effective_config_path: str = "",
    write_db: bool = True,
    path_audit: dict[str, str | bool] | None = None,
    strict_persistence: bool = False,
) -> RunReport:
    """Run ``plan`` and return a RunReport.

    Args:
        plan: a ScanPlan produced by ``planner.build_plan``.
        config: the resolved ScanConfig (used for preflight + parsing).
        outdir: filesystem destination. Defaults to ``plan.outdir``.
        dry_run: when True, emit all events but skip subprocess invocation
            (each command reports exit_code=0, duration_ms=0).
        skip_preflight: bypass binary/outdir/DNS/root checks.
        require_root: tighten preflight — missing raw socket → error.
        operator/context/effective_config_path: stamped onto every event.
        write_db: when True (default, P4 / D006), open ``{outdir}/korona.db``
            for dual NDJSON+SQLite sinks. Set False to preserve the P3
            NDJSON-only behavior (used by ``--no-db``).
    """
    base_outdir = Path(outdir) if outdir is not None else Path(plan.outdir)
    # Ensure the parent exists so ``connect`` doesn't refuse the path.
    base_outdir.mkdir(parents=True, exist_ok=True)

    with collect_degradations():
        if write_db:
            with open_run_db(base_outdir) as conn:
                return _execute_plan_inner(
                    plan, config,
                    base_outdir=base_outdir,
                    dry_run=dry_run,
                    skip_preflight=skip_preflight,
                    require_root=require_root,
                    operator=operator,
                    context=context,
                    effective_config_path=effective_config_path,
                    path_audit=path_audit,
                    conn=conn,
                    strict_persistence=strict_persistence,
                )
        return _execute_plan_inner(
            plan, config,
            base_outdir=base_outdir,
            dry_run=dry_run,
            skip_preflight=skip_preflight,
            require_root=require_root,
            operator=operator,
            context=context,
            effective_config_path=effective_config_path,
            path_audit=path_audit,
            conn=None,
            strict_persistence=strict_persistence,
        )


def _execute_plan_inner(
    plan: ScanPlan,
    config: ScanConfig,
    *,
    base_outdir: Path,
    dry_run: bool,
    skip_preflight: bool,
    require_root: bool,
    operator: OperatorInfo | None,
    context: EngagementContext | None,
    effective_config_path: str,
    path_audit: dict[str, str | bool] | None,
    conn: sqlite3.Connection | None,
    strict_persistence: bool = False,
) -> RunReport:
    lifecycle = bootstrap_fresh_run(
        plan,
        base_outdir=base_outdir,
        operator=operator,
        context=context,
        conn=conn,
    )
    scan_id = lifecycle.scan_id
    run_id = lifecycle.run_id
    rdir = lifecycle.rdir
    log_path = lifecycle.log_path
    started_at = lifecycle.started_at
    state = lifecycle.state
    if state is None:  # defensive: fresh-run bootstrap must always produce state
        raise KoronaError("fresh-run lifecycle bootstrap did not produce RunState")

    phase_results: list[PhaseRunResult] = []
    preflight_report: PreflightReport | None = None
    succeeded = True

    try:
        _emit_path_policy_warning(
            path_audit,
            scan_id=scan_id,
            run_id=run_id,
            operator=operator,
            context=context,
        )
        if not skip_preflight:
            preflight_report = run_preflight(
                plan,
                config,
                require_root=require_root,
                outdir=base_outdir,
                require_nse_data=not dry_run,
            )
            state = state.model_copy(
                update={
                    "planned_engine_provenance": plan.engine_provenance,
                    "preflight_validations": preflight_report.engine_validations,
                    "engine_mismatches": preflight_report.engine_mismatches,
                }
            )
            write_state(base_outdir, state, conn=conn)
            if not preflight_report.ok:
                msg = "; ".join(preflight_report.errors)
                err = KoronaError(f"preflight failed: {msg}")
                events.emit_event(
                    events.make_error_event(
                        err, scan_id=scan_id, run_id=run_id,
                        hint="fix the errors above and rerun, or use skip_preflight",
                        details={"errors": preflight_report.errors},
                        include_stack=False,
                        operator=operator, context=context,
                    )
                )
                succeeded = False
                return finalize_run(
                    plan,
                    scan_id=scan_id,
                    run_id=run_id,
                    rdir=rdir,
                    log_path=log_path,
                    started_at=started_at,
                    succeeded=succeeded,
                    phase_results=phase_results,
                    preflight_report=preflight_report,
                    operator=operator,
                    context=context,
                    conn=conn,
                    report_factory=RunReport,
                    strict_persistence=strict_persistence,
                )

        _emit_plan_built(
            plan, scan_id, run_id, config, operator, context, effective_config_path,
        )

        for phase in plan.phases:
            result = execute_phase(
                phase, config, rdir,
                scan_id=scan_id, run_id=run_id,
                dry_run=dry_run, operator=operator, context=context,
                parse_command_output=_parse_command_output,
                merge_parsed=_merge_parsed,
                run_command_fn=run_command,
            )
            phase_results.append(result)
            if result.succeeded:
                state = persist_phase_completion(
                    base_outdir, state, phase.id, conn=conn,
                )
            else:
                state = persist_phase_failure(
                    base_outdir, state, phase.id, conn=conn,
                )
            # P6-T02: persist parsed hosts/ports best-effort (D017).
            if (
                conn is not None
                and result.parsed_result is not None
                and result.parsed_result.hosts
            ):
                _persist_parsed(conn, run_id, phase.id, result.parsed_result)
            if not result.succeeded:
                succeeded = False
                break
    except Exception as exc:  # defensive — never let the orchestrator itself crash
        events.emit_event(
            events.make_error_event(
                exc, scan_id=scan_id, run_id=run_id,
                operator=operator, context=context,
            )
        )
        succeeded = False

    return finalize_run(
        plan,
        scan_id=scan_id,
        run_id=run_id,
        rdir=rdir,
        log_path=log_path,
        started_at=started_at,
        succeeded=succeeded,
        phase_results=phase_results,
        preflight_report=preflight_report,
        operator=operator,
        context=context,
        conn=conn,
        report_factory=RunReport,
        strict_persistence=strict_persistence,
    )


def _emit_plan_built(
    plan: ScanPlan,
    scan_id: str,
    run_id: str,
    config: ScanConfig,
    operator: OperatorInfo | None,
    context: EngagementContext | None,
    effective_config_path: str,
) -> None:
    target_count = (
        plan.summary.get("target_count", 0)
        if isinstance(plan.summary, dict)
        else 0
    )
    tcp_count = (
        plan.summary.get("port_count", 0)
        if isinstance(plan.summary, dict)
        else 0
    )
    events.emit_event(
        events.make_plan_built_event(
            plan, scan_id=scan_id, run_id=run_id,
            effective_config_path=effective_config_path,
            target_count=int(target_count),
            tcp_port_count=int(tcp_count),
            udp_port_count=0,
            operator=operator, context=context,
        )
    )


def _parse_command_output(
    original: CommandSpec,
    resolved: CommandSpec,
    phase: Phase,
    rdir: Path,
) -> ParsedPhaseResult:
    return _parse_command_output_impl(original, resolved, phase, rdir)


def _merge_parsed(
    acc: ParsedPhaseResult | None,
    new: ParsedPhaseResult,
) -> ParsedPhaseResult:
    return _merge_parsed_impl(acc, new)


def resume_plan(
    plan: ScanPlan,
    config: ScanConfig,
    *,
    outdir: Path,
    state: RunState,
    dry_run: bool = False,
    write_db: bool = True,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    path_audit: dict[str, str | bool] | None = None,
    strict_persistence: bool = False,
) -> RunReport:
    """Resume an interrupted scan from a prior RunState checkpoint.

    Re-uses the original ``scan_id`` and ``run_id`` (D013). Completed
    phases are skipped (emitting PHASE_SKIP); remaining phases are run
    via ``execute_phase`` from ``phase_executor``. Does NOT insert new DB
    rows — only ``mark_run_done`` is called at the end (via lifecycle
    finalization).
    """
    run_id = state.run_id
    base_outdir = Path(outdir)
    rdir = run_outdir(base_outdir, run_id)
    if not rdir.exists():
        raise KoronaError(f"run outdir {rdir} does not exist — cannot resume")

    with collect_degradations():
        if write_db:
            with open_run_db(base_outdir) as conn:
                return _resume_inner(
                    plan, config,
                    base_outdir=base_outdir,
                    state=state,
                    dry_run=dry_run,
                    operator=operator,
                    context=context,
                    path_audit=path_audit,
                    conn=conn,
                    strict_persistence=strict_persistence,
                )
        return _resume_inner(
            plan, config,
            base_outdir=base_outdir,
            state=state,
            dry_run=dry_run,
            operator=operator,
            context=context,
            path_audit=path_audit,
            conn=None,
            strict_persistence=strict_persistence,
        )


def _resume_inner(
    plan: ScanPlan,
    config: ScanConfig,
    *,
    base_outdir: Path,
    state: RunState,
    dry_run: bool,
    operator: OperatorInfo | None,
    context: EngagementContext | None,
    path_audit: dict[str, str | bool] | None,
    conn: sqlite3.Connection | None,
    strict_persistence: bool = False,
) -> RunReport:
    _emit_path_policy_warning(
        path_audit,
        scan_id=state.scan_id,
        run_id=state.run_id,
        operator=operator,
        context=context,
    )
    return execute_resume_run(
        plan,
        config,
        base_outdir=base_outdir,
        state=state,
        dry_run=dry_run,
        operator=operator,
        context=context,
        conn=conn,
        parse_command_output=_parse_command_output,
        merge_parsed=_merge_parsed,
        persist_parsed=_persist_parsed,
        run_command_fn=run_command,
        report_factory=RunReport,
        strict_persistence=strict_persistence,
    )


def _persist_parsed(
    conn: sqlite3.Connection,
    run_id: str,
    phase_id: str,
    result: ParsedPhaseResult,
) -> None:
    _persist_parsed_impl(conn, run_id, phase_id, result)


def _emit_path_policy_warning(
    path_audit: dict[str, str | bool] | None,
    *,
    scan_id: str,
    run_id: str,
    operator: OperatorInfo | None,
    context: EngagementContext | None,
) -> None:
    if not path_audit or not bool(path_audit.get("allow_unsafe_paths", False)):
        return
    events.emit_event(
        events.make_error_event(
            KoronaError("unsafe path override enabled for this invocation"),
            scan_id=scan_id,
            run_id=run_id,
            hint="remove --allow-unsafe-paths or move managed paths back under the workspace root",
            details=dict(path_audit),
            include_stack=False,
            operator=operator,
            context=context,
            tags={"severity": "warning", "warning_code": "unsafe_path_override"},
        )
    )


__all__ = [
    "CommandRunRecord",
    "PhaseRunResult",
    "RunReport",
    "execute_plan",
    "resume_plan",
]
