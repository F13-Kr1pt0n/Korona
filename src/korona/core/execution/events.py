"""NDJSON audit event helpers and event contract utilities."""

from __future__ import annotations

import json
import os
import traceback
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from korona.core.execution.degradation import DegradationRecord, record_degradation
from korona.core.models.audit import (
    AuditEvent,
    CommandDonePayload,
    CommandRunPayload,
    EngagementContext,
    ErrorPayload,
    OperatorInfo,
    PhaseDonePayload,
    PhaseSkipPayload,
    PhaseStartPayload,
    PlanBuiltPayload,
    ScanDonePayload,
)
from korona.core.models.engine import CommandSpec
from korona.core.models.scan import Phase, ScanPlan
from korona.utils.canonical import canonical_json

EVENT_TYPES = {
    "PLAN_BUILT",
    "PHASE_START",
    "PHASE_DONE",
    "PHASE_SKIP",
    "SCAN_DONE",
    "COMMAND_RUN",
    "COMMAND_DONE",
    "ERROR",
}


_sink: Callable[[AuditEvent], None] | None = None


@dataclass
class _ChainState:
    current_run_id: str | None = None
    next_seq: int = 1
    prev_hash: str = "0" * 64


_chain_state = _ChainState()


def reset_chain() -> None:
    """Reset per-run audit hash-chain state."""
    global _chain_state
    _chain_state = _ChainState()


def _hash_event_dict(data: dict[str, Any]) -> str:
    prev_hash = str(data.get("prev_hash") or "0" * 64)
    return sha256((prev_hash + canonical_json(data)).encode("utf-8")).hexdigest()


def _hash_event(event: AuditEvent) -> str:
    return _hash_event_dict(event_to_dict(event))


def chain_event(event: AuditEvent) -> AuditEvent:
    """Return ``event`` stamped with seq/prev_hash/event_hash metadata."""
    global _chain_state
    if event.seq is not None and event.prev_hash is not None and event.event_hash is not None:
        return event
    if _chain_state.current_run_id != event.run_id:
        _chain_state = _ChainState(current_run_id=event.run_id)
    seq = _chain_state.next_seq
    prev_hash = _chain_state.prev_hash
    event_without_hash = event.model_copy(
        update={"seq": seq, "prev_hash": prev_hash, "event_hash": None}
    )
    event_hash = _hash_event(event_without_hash)
    chained = event_without_hash.model_copy(update={"event_hash": event_hash})
    _chain_state = _ChainState(current_run_id=event.run_id, next_seq=seq + 1, prev_hash=event_hash)
    return chained


def configure_sink(path: str | Path) -> None:
    """Route ``emit_event`` to append-NDJSON at ``path``.

    Replaces any previously configured sink. Parent directories are
    created on first write.
    """
    global _sink
    out_path = Path(path)

    def _file_sink(event: AuditEvent) -> None:
        write_ndjson(out_path, event)

    reset_chain()
    _sink = _file_sink


def configure_sink_callable(sink: Callable[[AuditEvent], None]) -> None:
    """Route ``emit_event`` to a custom callable (used in tests)."""
    global _sink
    reset_chain()
    _sink = sink


def configure_dual_sink(jsonl_path: str | Path, conn) -> None:
    """Route emit_event to BOTH NDJSON (``jsonl_path``) and SQLite (``conn``).

    NDJSON is the local tamper-evidence artifact (D007): its write failure raises.
    DB write failure is downgraded via :func:`record_degradation` (which emits a
    ``RuntimeWarning`` and records the degradation for F-007 surfacing) and
    swallowed so the scan continues.
    """
    global _sink
    out_path = Path(jsonl_path)

    # Lazy import to avoid a circular import: ``audit_repo`` imports from
    # this module.
    from korona.storage.repositories import audit_repo

    def _dual_sink(event: AuditEvent) -> None:
        # NDJSON first — failures propagate.
        write_ndjson(out_path, event)
        # DB second — failures become warnings.
        try:
            audit_repo.append_event(conn, event)
        except Exception as exc:  # noqa: BLE001 — downgrade to warning per D007
            record_degradation(
                "audit_mirror",
                event.run_id,
                f"audit_repo.append_event failed for {event.event_type}: {exc}",
            )

    reset_chain()
    _sink = _dual_sink


def reset_sink() -> None:
    """Detach the current sink; ``emit_event`` becomes a no-op."""
    global _sink
    _sink = None


def new_scan_id(now: datetime | None = None) -> str:
    moment = now or datetime.now(UTC)
    stamp = moment.strftime("%Y%m%d_%H%M%S")
    suffix = moment.strftime("%f")[:4]
    return f"scan_{stamp}_{suffix}"


def new_run_id(now: datetime | None = None) -> str:
    moment = now or datetime.now(UTC)
    stamp = moment.strftime("%Y%m%d_%H%M%S")
    suffix = moment.strftime("%f")[:4]
    return f"run_{stamp}_{suffix}"


def emit_event(event: AuditEvent) -> AuditEvent:
    """Emit ``event`` to the configured sink (no-op if none configured)."""
    if _sink is not None:
        event = chain_event(event)
        _sink(event)
    return event


def _format_timestamp(value: datetime) -> str:
    utc = value.astimezone(UTC)
    text = utc.isoformat(timespec="milliseconds")
    if text.endswith("+00:00"):
        text = text.replace("+00:00", "Z")
    return text


def event_to_dict(event: AuditEvent) -> dict[str, Any]:
    data = event.model_dump(exclude_none=True)
    data["timestamp"] = _format_timestamp(event.timestamp)

    payload = data.get("payload", {})
    if isinstance(payload, BaseModel):
        payload = payload.model_dump(exclude_none=True)

    if isinstance(payload, dict):
        if "artifact_paths" in payload and isinstance(payload["artifact_paths"], list):
            payload["artifact_paths"] = sorted(payload["artifact_paths"])
        if "env_sanitized" in payload and isinstance(payload["env_sanitized"], list):
            payload["env_sanitized"] = sorted(payload["env_sanitized"])
        if "phases" in payload and isinstance(payload["phases"], list):
            payload["phases"] = sorted(payload["phases"], key=canonical_json)

    data["payload"] = payload
    return data


def write_ndjson(path: str | Path, event: AuditEvent) -> None:
    out_path = Path(path)
    if event.event_hash is None:
        event = chain_event(event)
    line = canonical_json(event_to_dict(event))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("a", encoding="utf-8") as handle:
        handle.write(line)
        handle.write("\n")
        handle.flush()
        if event.event_type == "SCAN_DONE":
            os.fsync(handle.fileno())


def write_ndjson_batch(path: str | Path, events: Iterable[AuditEvent]) -> None:
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("a", encoding="utf-8") as handle:
        for event in events:
            if event.event_hash is None:
                event = chain_event(event)
            handle.write(canonical_json(event_to_dict(event)))
            handle.write("\n")
            if event.event_type == "SCAN_DONE":
                handle.flush()
                os.fsync(handle.fileno())
        handle.flush()


@dataclass(frozen=True)
class AuditVerificationResult:
    status: Literal["verified", "unprotected", "invalid"]
    event_count: int
    protected_event_count: int
    message: str
    first_failure_seq: int | None = None


def verify_audit_log(path: str | Path) -> AuditVerificationResult:
    """Verify a NDJSON audit log.

    Logs without chain metadata are reported as ``unprotected`` for
    backward compatibility. Protected logs are checked for modification,
    deletion, reordering, and truncation.
    """
    file_path = Path(path)
    raw_events: list[dict[str, Any]] = []
    for line_no, line in enumerate(file_path.read_text(encoding="utf-8").splitlines(), start=1):
        text = line.strip()
        if not text:
            continue
        try:
            raw = json.loads(text)
        except Exception as exc:  # noqa: BLE001
            return AuditVerificationResult(
                status="invalid",
                event_count=len(raw_events),
                protected_event_count=0,
                first_failure_seq=None,
                message=f"line {line_no}: invalid JSON: {exc}",
            )
        if not isinstance(raw, dict):
            return AuditVerificationResult(
                status="invalid",
                event_count=len(raw_events),
                protected_event_count=0,
                first_failure_seq=None,
                message=f"line {line_no}: expected JSON object",
            )
        raw_events.append(raw)

    if not raw_events:
        return AuditVerificationResult(
            status="unprotected",
            event_count=0,
            protected_event_count=0,
            message=f"legacy/unprotected audit log: {file_path.name} is empty",
        )

    protected_keys = ("seq", "prev_hash", "event_hash")
    protected_flags = [all(key in raw for key in protected_keys) for raw in raw_events]
    if any(protected_flags) and not all(protected_flags):
        return AuditVerificationResult(
            status="invalid",
            event_count=len(raw_events),
            protected_event_count=sum(protected_flags),
            first_failure_seq=None,
            message="mixed protected/unprotected audit entries are not valid",
        )

    if not any(protected_flags):
        return AuditVerificationResult(
            status="unprotected",
            event_count=len(raw_events),
            protected_event_count=0,
            message=(
                f"legacy/unprotected audit log: {file_path.name} contains "
                f"{len(raw_events)} event(s) without chain metadata"
            ),
        )

    expected_seq = 1
    expected_prev_hash = "0" * 64
    for index, raw in enumerate(raw_events, start=1):
        event = AuditEvent.model_validate(raw)
        if event.seq != expected_seq:
            return AuditVerificationResult(
                status="invalid",
                event_count=len(raw_events),
                protected_event_count=len(raw_events),
                first_failure_seq=event.seq,
                message=(
                    f"seq mismatch at line {index}: expected {expected_seq}, got {event.seq}"
                ),
            )
        if event.prev_hash != expected_prev_hash:
            return AuditVerificationResult(
                status="invalid",
                event_count=len(raw_events),
                protected_event_count=len(raw_events),
                first_failure_seq=event.seq,
                message=(
                    f"prev_hash mismatch at seq {event.seq}: expected {expected_prev_hash}, "
                    f"got {event.prev_hash}"
                ),
            )
        expected_hash = _hash_event(event.model_copy(update={"event_hash": None}))
        if event.event_hash != expected_hash:
            return AuditVerificationResult(
                status="invalid",
                event_count=len(raw_events),
                protected_event_count=len(raw_events),
                first_failure_seq=event.seq,
                message=(
                    f"event_hash mismatch at seq {event.seq}: expected {expected_hash}, "
                    f"got {event.event_hash}"
                ),
            )
        expected_seq += 1
        expected_prev_hash = expected_hash

    if raw_events[-1].get("event_type") != "SCAN_DONE":
        last_seq = raw_events[-1].get("seq")
        return AuditVerificationResult(
            status="invalid",
            event_count=len(raw_events),
            protected_event_count=len(raw_events),
            first_failure_seq=int(last_seq) if isinstance(last_seq, int) else None,
            message="protected audit log is missing terminal SCAN_DONE event",
        )

    return AuditVerificationResult(
        status="verified",
        event_count=len(raw_events),
        protected_event_count=len(raw_events),
        message=f"verified protected audit log with {len(raw_events)} event(s)",
    )


# ---------------------------------------------------------------------------
# Event factory helpers
#
# These centralize the boring payload-fill work so the orchestrator stays
# tiny. Each factory returns a frozen AuditEvent ready for emit_event().
# ---------------------------------------------------------------------------


def _envelope(
    *,
    event_type: str,
    scan_id: str,
    run_id: str,
    payload: Any,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    tags: dict[str, str] | None = None,
    timestamp: datetime | None = None,
) -> AuditEvent:
    return AuditEvent(
        schema_version="1.0",
        event_type=event_type,  # type: ignore[arg-type]
        timestamp=timestamp or datetime.now(UTC),
        scan_id=scan_id,
        run_id=run_id,
        operator=operator,
        context=context,
        tags=tags or {},
        payload=payload,
    )


def make_plan_built_event(
    plan: ScanPlan,
    *,
    scan_id: str,
    run_id: str,
    effective_config_path: str,
    target_count: int,
    tcp_port_count: int,
    udp_port_count: int,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    tags: dict[str, str] | None = None,
) -> AuditEvent:
    phases_desc = [{"id": p.id, "kind": p.kind, "name": p.name} for p in plan.phases]
    payload = PlanBuiltPayload(
        plan_hash=plan.plan_id,
        phases=phases_desc,
        target_count=target_count,
        tcp_port_count=tcp_port_count,
        udp_port_count=udp_port_count,
        effective_config_path=effective_config_path,
    )
    return _envelope(
        event_type="PLAN_BUILT",
        scan_id=scan_id,
        run_id=run_id,
        payload=payload,
        operator=operator,
        context=context,
        tags=tags,
    )


def make_phase_start_event(
    phase: Phase,
    *,
    scan_id: str,
    run_id: str,
    engine: str,
    target_count: int,
    ports_summary: dict[str, int] | None = None,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    tags: dict[str, str] | None = None,
) -> AuditEvent:
    payload = PhaseStartPayload(
        phase_id=phase.id,
        phase_type=phase.kind,
        engine=engine,
        target_count=target_count,
        ports_summary=ports_summary or {},
    )
    return _envelope(
        event_type="PHASE_START",
        scan_id=scan_id,
        run_id=run_id,
        payload=payload,
        operator=operator,
        context=context,
        tags=tags,
    )


def make_phase_done_event(
    phase: Phase,
    *,
    scan_id: str,
    run_id: str,
    engine: str,
    duration_ms: int,
    artifact_paths: list[str] | None = None,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    tags: dict[str, str] | None = None,
) -> AuditEvent:
    payload = PhaseDonePayload(
        phase_id=phase.id,
        phase_type=phase.kind,
        engine=engine,
        duration_ms=duration_ms,
        artifact_paths=artifact_paths or [],
    )
    return _envelope(
        event_type="PHASE_DONE",
        scan_id=scan_id,
        run_id=run_id,
        payload=payload,
        operator=operator,
        context=context,
        tags=tags,
    )


def make_command_run_event(
    spec: CommandSpec,
    phase: Phase,
    *,
    scan_id: str,
    run_id: str,
    env_sanitized: list[str] | None = None,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    tags: dict[str, str] | None = None,
) -> AuditEvent:
    payload = CommandRunPayload(
        phase_id=phase.id,
        engine=spec.engine.name,
        argv=list(spec.argv),
        cwd=spec.cwd,
        timeout_sec=spec.timeout_s,
        env_sanitized=env_sanitized,
    )
    return _envelope(
        event_type="COMMAND_RUN",
        scan_id=scan_id,
        run_id=run_id,
        payload=payload,
        operator=operator,
        context=context,
        tags=tags,
    )


def make_command_done_event(
    spec: CommandSpec,
    phase: Phase,
    *,
    scan_id: str,
    run_id: str,
    exit_code: int,
    duration_ms: int,
    stdout_path: str | None = None,
    stderr_path: str | None = None,
    artifact_paths: list[str] | None = None,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    tags: dict[str, str] | None = None,
) -> AuditEvent:
    payload = CommandDonePayload(
        phase_id=phase.id,
        engine=spec.engine.name,
        exit_code=exit_code,
        duration_ms=duration_ms,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        artifact_paths=artifact_paths or [],
    )
    return _envelope(
        event_type="COMMAND_DONE",
        scan_id=scan_id,
        run_id=run_id,
        payload=payload,
        operator=operator,
        context=context,
        tags=tags,
    )


def make_scan_done_event(
    plan: ScanPlan,
    *,
    scan_id: str,
    run_id: str,
    duration_ms: int,
    summary_path: str | None = None,
    succeeded: bool = True,
    degradations: list[DegradationRecord] | None = None,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    tags: dict[str, str] | None = None,
) -> AuditEvent:
    records = degradations or []
    payload = ScanDonePayload(
        plan_hash=plan.plan_id,
        phase_count=len(plan.phases),
        duration_ms=duration_ms,
        summary_path=summary_path,
        degradation_count=len(records),
        degradations=[r.model_dump() for r in records],
    )
    final_tags = dict(tags or {})
    final_tags.setdefault("succeeded", "true" if succeeded else "false")
    return _envelope(
        event_type="SCAN_DONE",
        scan_id=scan_id,
        run_id=run_id,
        payload=payload,
        operator=operator,
        context=context,
        tags=final_tags,
    )


def make_phase_skip_event(
    phase: Phase,
    *,
    scan_id: str,
    run_id: str,
    engine: str,
    reason: str = "completed in prior run",
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    tags: dict[str, str] | None = None,
) -> AuditEvent:
    payload = PhaseSkipPayload(
        phase_id=phase.id,
        phase_type=phase.kind,
        engine=engine,
        reason=reason,
    )
    return _envelope(
        event_type="PHASE_SKIP",
        scan_id=scan_id,
        run_id=run_id,
        payload=payload,
        operator=operator,
        context=context,
        tags=tags,
    )


def make_error_event(
    exc: BaseException,
    *,
    scan_id: str,
    run_id: str,
    phase_id: str | None = None,
    hint: str | None = None,
    details: dict[str, Any] | None = None,
    include_stack: bool = True,
    operator: OperatorInfo | None = None,
    context: EngagementContext | None = None,
    tags: dict[str, str] | None = None,
) -> AuditEvent:
    payload = ErrorPayload(
        phase_id=phase_id,
        error_class=type(exc).__name__,
        message=str(exc),
        hint=hint,
        details=details or {},
        stack="".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        if include_stack
        else None,
    )
    return _envelope(
        event_type="ERROR",
        scan_id=scan_id,
        run_id=run_id,
        payload=payload,
        operator=operator,
        context=context,
        tags=tags,
    )


__all__ = [
    "EVENT_TYPES",
    "new_scan_id",
    "new_run_id",
    "emit_event",
    "configure_sink",
    "configure_sink_callable",
    "configure_dual_sink",
    "reset_sink",
    "event_to_dict",
    "write_ndjson",
    "write_ndjson_batch",
    "verify_audit_log",
    "AuditVerificationResult",
    "make_plan_built_event",
    "make_phase_start_event",
    "make_phase_done_event",
    "make_phase_skip_event",
    "make_command_run_event",
    "make_command_done_event",
    "make_scan_done_event",
    "make_error_event",
    "PlanBuiltPayload",
    "PhaseStartPayload",
    "PhaseDonePayload",
    "PhaseSkipPayload",
    "ScanDonePayload",
    "CommandRunPayload",
    "CommandDonePayload",
    "ErrorPayload",
]
