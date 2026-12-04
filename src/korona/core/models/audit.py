"""Canonical audit event models."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SchemaVersion = Literal["1.0"]
EventType = Literal[
    "PLAN_BUILT",
    "PHASE_START",
    "PHASE_DONE",
    "PHASE_SKIP",
    "SCAN_DONE",
    "COMMAND_RUN",
    "COMMAND_DONE",
    "ERROR",
]


class OperatorInfo(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    id: str
    name: str | None = None
    ticket: str | None = None


class EngagementContext(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    context: str | None = None
    engagement_id: str | None = None
    network_context: str | None = None
    allowed_window: str | None = None
    compliance_standard: str | None = None
    business_hours_only: bool | None = None


class PlanBuiltPayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    plan_hash: str
    phases: list[dict[str, str]] = Field(default_factory=list)
    target_count: int
    tcp_port_count: int
    udp_port_count: int
    effective_config_path: str


class PhaseStartPayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    phase_id: str
    phase_type: str
    engine: str
    target_count: int
    ports_summary: dict[str, int] = Field(default_factory=dict)


class PhaseDonePayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    phase_id: str
    phase_type: str
    engine: str
    duration_ms: int
    artifact_paths: list[str] = Field(default_factory=list)


class ScanDonePayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    plan_hash: str | None = None
    phase_count: int
    duration_ms: int
    summary_path: str | None = None
    # F-007: persistence degradations observed during the run (SQLite
    # dual-write/audit-mirror/parsed-persist failures downgraded from errors).
    degradation_count: int = 0
    degradations: list[dict[str, str]] = Field(default_factory=list)


class CommandRunPayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    phase_id: str
    engine: str
    argv: list[str] = Field(default_factory=list)
    cwd: str | None = None
    timeout_sec: int
    env_sanitized: list[str] | None = None


class CommandDonePayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    phase_id: str
    engine: str
    exit_code: int
    duration_ms: int
    stdout_path: str | None = None
    stderr_path: str | None = None
    artifact_paths: list[str] = Field(default_factory=list)


class PhaseSkipPayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    phase_id: str
    phase_type: str
    engine: str
    reason: str = "completed in prior run"


class ErrorPayload(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    phase_id: str | None = None
    error_class: str
    message: str
    hint: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    stack: str | None = None


PayloadType = (
    PlanBuiltPayload
    | PhaseStartPayload
    | PhaseDonePayload
    | PhaseSkipPayload
    | ScanDonePayload
    | CommandRunPayload
    | CommandDonePayload
    | ErrorPayload
)


class AuditEvent(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    schema_version: SchemaVersion
    event_type: EventType
    timestamp: datetime
    scan_id: str
    run_id: str
    seq: int | None = None
    prev_hash: str | None = None
    event_hash: str | None = None
    operator: OperatorInfo | None = None
    context: EngagementContext | None = None
    tags: dict[str, str] = Field(default_factory=dict)
    payload: PayloadType

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def _validate_payload_matches_event(self) -> AuditEvent:
        mapping = {
            "PLAN_BUILT": PlanBuiltPayload,
            "PHASE_START": PhaseStartPayload,
            "PHASE_DONE": PhaseDonePayload,
            "PHASE_SKIP": PhaseSkipPayload,
            "SCAN_DONE": ScanDonePayload,
            "COMMAND_RUN": CommandRunPayload,
            "COMMAND_DONE": CommandDonePayload,
            "ERROR": ErrorPayload,
        }
        expected = mapping.get(self.event_type)
        if expected and not isinstance(self.payload, expected):
            raise ValueError(
                f"payload type {type(self.payload).__name__} does not match "
                f"event_type {self.event_type}"
            )
        return self
