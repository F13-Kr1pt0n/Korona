"""Parse and persist execution outputs for the orchestrator."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from korona.core.execution.degradation import record_degradation
from korona.core.execution.paths import ArtifactPaths, substitute_outdir
from korona.core.models.engine import CommandSpec
from korona.core.models.results import ParsedPhaseResult, ParseOutcome
from korona.core.models.scan import Phase
from korona.engines.registry import get_engine
from korona.exceptions import KoronaError
from korona.storage.repositories import parsed_repo
from korona.storage.sqlite import tx


def parse_command_output(
    original: CommandSpec,
    resolved: CommandSpec,
    phase: Phase,
    rdir: Path,
) -> ParsedPhaseResult:
    """Parse engine output for ``resolved``, classifying the parse outcome.

    F-011: the returned ``ParsedPhaseResult.outcome`` is ``FAILED`` when the
    primary artifact is unparseable (the engine parser raised), ``DEGRADED``
    when parsing recovered but emitted warnings, and ``OK`` otherwise. The
    orchestrator uses this to keep parser errors from silently coexisting with
    phase success.
    """
    try:
        engine = get_engine(resolved.engine.name)
    except KoronaError:
        return ParsedPhaseResult(
            warnings=[f"unknown engine {resolved.engine.name}"],
            outcome=ParseOutcome.DEGRADED,
        )

    if not original.output_files:
        return ParsedPhaseResult(
            warnings=["no output_files declared"],
            outcome=ParseOutcome.DEGRADED,
        )

    by_name = {Path(p).name: _resolved_output_path(p, rdir) for p in original.output_files}
    base = str(rdir)

    artifact = ArtifactPaths(
        phase_dir=base,
        stdout=resolved.stdout_path or f"{base}/stdout.txt",
        stderr=resolved.stderr_path or f"{base}/stderr.txt",
        argv_log=by_name.get(f"{resolved.engine.name}.argv.txt", f"{base}/argv.txt"),
        nmap_xml=by_name.get("nmap.xml", f"{base}/nmap.xml"),
        nmap_txt=by_name.get("nmap.txt", f"{base}/nmap.txt"),
        masscan_json=by_name.get("masscan.json", f"{base}/masscan.json"),
        parsed_json=by_name.get("parsed.json", f"{base}/parsed.json"),
    )

    try:
        parsed = engine.parse_output(artifact, phase)
    except KoronaError as exc:
        return ParsedPhaseResult(
            warnings=[f"parse failed: {exc}"],
            outcome=ParseOutcome.FAILED,
        )

    # A clean parse is OK; recovered-with-warnings (missing/empty artifact,
    # skipped host/port elements) is DEGRADED.
    outcome = ParseOutcome.DEGRADED if parsed.warnings else ParseOutcome.OK
    return parsed.model_copy(update={"outcome": outcome})


def merge_parsed(
    acc: ParsedPhaseResult | None,
    new: ParsedPhaseResult,
) -> ParsedPhaseResult:
    if acc is None:
        return new
    return ParsedPhaseResult(
        hosts=list(acc.hosts) + list(new.hosts),
        raw_artifact_paths=list(acc.raw_artifact_paths) + list(new.raw_artifact_paths),
        warnings=list(acc.warnings) + list(new.warnings),
        outcome=acc.outcome.worse_of(new.outcome),
        discovery_stats=acc.discovery_stats or new.discovery_stats,
    )


def persist_parsed(
    conn: sqlite3.Connection,
    run_id: str,
    phase_id: str,
    result: ParsedPhaseResult,
) -> None:
    """Best-effort: persist parsed hosts/ports for one phase."""
    try:
        with tx(conn):
            parsed_repo.insert_parsed_phase(
                conn, run_id=run_id, phase_id=phase_id, result=result,
            )
            if result.discovery_stats is not None:
                parsed_repo.insert_discovery_stats(
                    conn,
                    run_id=run_id,
                    phase_id=phase_id,
                    stats=result.discovery_stats,
                )
    except Exception as exc:  # noqa: BLE001 — downgrade per D017
        record_degradation(
            "parsed_persist",
            phase_id,
            f"parsed-result persistence failed for phase {phase_id}: {exc}",
        )


def _resolved_output_path(template: str, rdir: Path) -> str:
    return substitute_outdir(template, rdir)


__all__ = ["merge_parsed", "parse_command_output", "persist_parsed"]
