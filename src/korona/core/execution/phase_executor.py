"""Phase execution helpers extracted from the orchestrator."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from korona.core.execution import events
from korona.core.execution.lifecycle import iso_now
from korona.core.execution.paths import OUTDIR_TOKEN, substitute_outdir
from korona.core.execution.subprocess_runner import CommandResult
from korona.core.models.audit import EngagementContext, OperatorInfo
from korona.core.models.engine import CommandSpec
from korona.core.models.results import ParsedPhaseResult, ParseOutcome
from korona.core.models.scan import Phase, ScanConfig
from korona.exceptions import KoronaError


class CommandRunRecord(BaseModel):
    """Per-command execution record kept in the RunReport."""

    model_config = ConfigDict(frozen=True)

    command_id: str
    argv: list[str]
    exit_code: int
    duration_ms: int
    timed_out: bool = False
    stdout_path: str | None = None
    stderr_path: str | None = None


class PhaseRunResult(BaseModel):
    """Per-phase execution record kept in the RunReport."""

    model_config = ConfigDict(frozen=True)

    phase_id: str
    engine: str
    duration_ms: int
    succeeded: bool
    commands: list[CommandRunRecord] = Field(default_factory=list)
    artifact_paths: list[str] = Field(default_factory=list)
    parsed_host_count: int = 0
    parsed_port_count: int = 0
    error_message: str | None = None
    # F-011: worst parse outcome observed across this phase's commands.
    parse_outcome: ParseOutcome = ParseOutcome.OK
    # P6-T02: full parsed result is carried so the orchestrator can persist
    # it into parsed_hosts/parsed_ports. Optional/back-compat additive.
    parsed_result: ParsedPhaseResult | None = None


def execute_phase(
    phase: Phase,
    config: ScanConfig,
    rdir: Path,
    *,
    scan_id: str,
    run_id: str,
    dry_run: bool,
    operator: OperatorInfo | None,
    context: EngagementContext | None,
    parse_command_output: Callable[
        [CommandSpec, CommandSpec, Phase, Path],
        ParsedPhaseResult,
    ],
    merge_parsed: Callable[
        [ParsedPhaseResult | None, ParsedPhaseResult],
        ParsedPhaseResult,
    ],
    run_command_fn: Callable[[CommandSpec], CommandResult],
) -> PhaseRunResult:
    """Execute one phase: emit PHASE_START, run each command, emit PHASE_DONE."""
    del config  # intentionally unused; preserved for call-site compatibility

    engine_name = phase.commands[0].engine.name if phase.commands else "nmap"
    events.emit_event(
        events.make_phase_start_event(
            phase, scan_id=scan_id, run_id=run_id,
            engine=engine_name, target_count=0,
            operator=operator, context=context,
        )
    )

    phase_start = time.monotonic()
    command_records: list[CommandRunRecord] = []
    artifact_paths: list[str] = []
    parsed_total: ParsedPhaseResult | None = None
    phase_succeeded = True
    error_message: str | None = None
    parse_outcome = ParseOutcome.OK

    try:
        for spec in phase.commands:
            if not spec.argv:
                continue  # enrichment phase or skipped
            resolved = _resolve_paths(spec, rdir)

            events.emit_event(
                events.make_command_run_event(
                    resolved, phase, scan_id=scan_id, run_id=run_id,
                    operator=operator, context=context,
                )
            )

            if dry_run:
                result = CommandResult(
                    exit_code=0,
                    started_utc=iso_now(),
                    ended_utc=iso_now(),
                    duration_ms=0,
                    stdout_path=resolved.stdout_path,
                    stderr_path=resolved.stderr_path,
                    timed_out=False,
                    env_sanitized=[],
                )
            else:
                result = run_command_fn(resolved)

            # F-010: check the exit code before parsing. A failed command may
            # have emitted truncated/partial output; parsing it would surface
            # unlabeled parsed artifacts as if the command had succeeded. By
            # default we skip parsing entirely for non-zero exits and tag the
            # COMMAND_DONE event ``partial`` so consumers know the raw output
            # was not parsed.
            command_failed = result.exit_code != 0

            cmd_artifact_paths: list[str] = []
            cmd_parse_outcome = ParseOutcome.OK
            if not command_failed:
                parsed = parse_command_output(spec, resolved, phase, rdir)
                parsed_total = merge_parsed(parsed_total, parsed)
                artifact_paths.extend(parsed.raw_artifact_paths)
                cmd_artifact_paths.extend(parsed.raw_artifact_paths)
                cmd_parse_outcome = parsed.outcome
                parse_outcome = parse_outcome.worse_of(parsed.outcome)
            if resolved.stdout_path:
                cmd_artifact_paths.append(resolved.stdout_path)
            if resolved.stderr_path:
                cmd_artifact_paths.append(resolved.stderr_path)

            events.emit_event(
                events.make_command_done_event(
                    resolved, phase, scan_id=scan_id, run_id=run_id,
                    exit_code=result.exit_code, duration_ms=result.duration_ms,
                    stdout_path=resolved.stdout_path,
                    stderr_path=resolved.stderr_path,
                    artifact_paths=cmd_artifact_paths,
                    operator=operator, context=context,
                    tags=(
                        {"partial": "true"}
                        if command_failed or cmd_parse_outcome == ParseOutcome.FAILED
                        else None
                    ),
                )
            )

            command_records.append(CommandRunRecord(
                command_id=spec.id,
                argv=list(resolved.argv),
                exit_code=result.exit_code,
                duration_ms=result.duration_ms,
                timed_out=result.timed_out,
                stdout_path=resolved.stdout_path,
                stderr_path=resolved.stderr_path,
            ))

            if command_failed:
                phase_succeeded = False
                err = KoronaError(
                    f"command {spec.id} exited with {result.exit_code}"
                    + (" (timed out)" if result.timed_out else "")
                )
                error_message = str(err)
                events.emit_event(
                    events.make_error_event(
                        err, scan_id=scan_id, run_id=run_id,
                        phase_id=phase.id,
                        include_stack=False,
                        operator=operator, context=context,
                    )
                )
                break

            # F-011: the command succeeded but its primary artifact could not
            # be parsed. By policy a FAILED parse fails the phase so a parser
            # error cannot silently coexist with phase success.
            if cmd_parse_outcome == ParseOutcome.FAILED:
                phase_succeeded = False
                warning = parsed.warnings[0] if parsed.warnings else "unknown error"
                err = KoronaError(
                    f"command {spec.id} produced unparseable output: {warning}"
                )
                error_message = str(err)
                events.emit_event(
                    events.make_error_event(
                        err, scan_id=scan_id, run_id=run_id,
                        phase_id=phase.id,
                        include_stack=False,
                        operator=operator, context=context,
                    )
                )
                break
    except Exception as exc:
        phase_succeeded = False
        error_message = str(exc)
        events.emit_event(
            events.make_error_event(
                exc, scan_id=scan_id, run_id=run_id,
                phase_id=phase.id,
                operator=operator, context=context,
            )
        )

    duration_ms = int((time.monotonic() - phase_start) * 1000)

    events.emit_event(
        events.make_phase_done_event(
            phase, scan_id=scan_id, run_id=run_id,
            engine=engine_name, duration_ms=duration_ms,
            artifact_paths=sorted(set(artifact_paths)),
            operator=operator, context=context,
        )
    )

    host_count = parsed_total.host_count if parsed_total else 0
    port_count = parsed_total.port_count if parsed_total else 0

    return PhaseRunResult(
        phase_id=phase.id,
        engine=engine_name,
        duration_ms=duration_ms,
        succeeded=phase_succeeded,
        commands=command_records,
        artifact_paths=sorted(set(artifact_paths)),
        parsed_host_count=host_count,
        parsed_port_count=port_count,
        error_message=error_message,
        parse_outcome=parse_outcome,  # F-011
        parsed_result=parsed_total,  # P6-T02
    )


def _resolve_paths(spec: CommandSpec, rdir: Path) -> CommandSpec:
    """Return a copy of ``spec`` with all ``{OUTDIR}`` tokens substituted."""
    updates: dict[str, object] = {
        "argv": [substitute_outdir(arg, rdir) for arg in spec.argv],
    }
    if spec.stdout_path and OUTDIR_TOKEN in spec.stdout_path:
        updates["stdout_path"] = substitute_outdir(spec.stdout_path, rdir)
    if spec.stderr_path and OUTDIR_TOKEN in spec.stderr_path:
        updates["stderr_path"] = substitute_outdir(spec.stderr_path, rdir)
    if spec.output_files:
        updates["output_files"] = [
            substitute_outdir(p, rdir) for p in spec.output_files
        ]
    return spec.model_copy(update=updates)


__all__ = ["CommandRunRecord", "PhaseRunResult", "execute_phase"]
