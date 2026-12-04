"""Resume-specific execution helpers extracted from the orchestrator."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

from korona.core.execution import events
from korona.core.execution.events import make_phase_skip_event
from korona.core.execution.lifecycle import bootstrap_resume_run, finalize_run
from korona.core.execution.phase_executor import PhaseRunResult, execute_phase
from korona.core.execution.preflight import PreflightReport, run_preflight
from korona.core.execution.state_manager import (
    RunState,
    is_phase_completed,
    persist_phase_completion,
    persist_phase_failure,
    write_state,
)
from korona.core.execution.subprocess_runner import CommandResult
from korona.core.models.audit import EngagementContext, OperatorInfo
from korona.core.models.engine import CommandSpec
from korona.core.models.results import ParsedPhaseResult
from korona.core.models.scan import Phase, ScanConfig, ScanPlan


def execute_resume_run(
    plan: ScanPlan,
    config: ScanConfig,
    *,
    base_outdir: Path,
    state: RunState,
    dry_run: bool,
    operator: OperatorInfo | None,
    context: EngagementContext | None,
    conn: sqlite3.Connection | None,
    parse_command_output: Callable[
        [CommandSpec, CommandSpec, Phase, Path],
        ParsedPhaseResult,
    ],
    merge_parsed: Callable[
        [ParsedPhaseResult | None, ParsedPhaseResult],
        ParsedPhaseResult,
    ],
    persist_parsed: Callable[[sqlite3.Connection, str, str, ParsedPhaseResult], None],
    run_command_fn: Callable[[CommandSpec], CommandResult],
    report_factory: Any,
    strict_persistence: bool = False,
) -> Any:
    """Resume an interrupted run while preserving event and persistence semantics."""
    lifecycle = bootstrap_resume_run(outdir=base_outdir, state=state, conn=conn)
    scan_id = lifecycle.scan_id
    run_id = lifecycle.run_id
    rdir = lifecycle.rdir
    log_path = lifecycle.log_path
    started_at = lifecycle.started_at

    phase_results: list[PhaseRunResult] = []
    preflight_report: PreflightReport | None = None
    succeeded = True

    try:
        state = state.model_copy(
            update={"planned_engine_provenance": plan.engine_provenance}
        )
        write_state(base_outdir, state, conn=conn)
        preflight_report = run_preflight(plan, config, outdir=base_outdir)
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
            events.emit_event(
                events.make_error_event(
                    RuntimeError(f"preflight failed: {msg}"),
                    scan_id=scan_id,
                    run_id=run_id,
                    hint="fix the errors above and rerun resume",
                    details={"errors": preflight_report.errors},
                    include_stack=False,
                    operator=operator,
                    context=context,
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
                report_factory=report_factory,
                strict_persistence=strict_persistence,
            )

        for phase in plan.phases:
            if is_phase_completed(state, phase.id):
                engine_name = phase.commands[0].engine.name if phase.commands else "nmap"
                events.emit_event(
                    make_phase_skip_event(
                        phase,
                        scan_id=scan_id,
                        run_id=run_id,
                        engine=engine_name,
                        operator=operator,
                        context=context,
                    )
                )
                continue
            result = execute_phase(
                phase,
                config,
                rdir,
                scan_id=scan_id,
                run_id=run_id,
                dry_run=dry_run,
                operator=operator,
                context=context,
                parse_command_output=parse_command_output,
                merge_parsed=merge_parsed,
                run_command_fn=run_command_fn,
            )
            phase_results.append(result)
            if result.succeeded:
                state = persist_phase_completion(base_outdir, state, phase.id, conn=conn)
            else:
                state = persist_phase_failure(base_outdir, state, phase.id, conn=conn)
            if (
                conn is not None
                and result.parsed_result is not None
                and result.parsed_result.hosts
            ):
                persist_parsed(conn, run_id, phase.id, result.parsed_result)
            if not result.succeeded:
                succeeded = False
                break
    except Exception as exc:  # defensive — never let the resume path itself crash
        events.emit_event(
            events.make_error_event(
                exc,
                scan_id=scan_id,
                run_id=run_id,
                operator=operator,
                context=context,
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
        report_factory=report_factory,
        strict_persistence=strict_persistence,
    )


__all__ = ["execute_resume_run"]
