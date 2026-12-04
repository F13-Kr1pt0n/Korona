"""Engagement domain model — Korona's first-class governance object.

Maturity: Shipped — a persisted engagement that is enforced as a policy
gate when a scan/plan references it via ``--engagement-id``.

Distinct from ``core.models.audit.EngagementContext`` (the per-event audit
stamp). An ``Engagement`` is the governed entity an operator creates up
front; when a run links to it, an ``EngagementContext`` + ``OperatorInfo``
are derived for the audit trail.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

OPERATION_KINDS: tuple[str, ...] = (
    "discovery",
    "inventory",
    "service-enum",
    "web-audit",
    "vuln-audit",
    "compliance",
)

# Sentinel offender token meaning "scope could not be verified within the
# resolver cap" (C1 fail-closed). The gate translates this to a message.
SCOPE_TOO_LARGE = "__scope_too_large__"


def _to_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class Engagement(BaseModel):
    model_config = ConfigDict(frozen=True)

    engagement_id: str
    name: str
    operator_id: str
    operator_name: str | None = None
    approved_scope: list[str] = Field(min_length=1)
    window_start: datetime | None = None
    window_end: datetime | None = None
    operation_kind: str | None = None
    status: Literal["active", "closed"] = "active"
    created_utc: datetime
    closed_utc: datetime | None = None
    notes: str | None = None

    @field_validator("window_start", "window_end", "created_utc", "closed_utc")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        return _to_utc(value)

    @field_validator("operation_kind")
    @classmethod
    def _valid_kind(cls, value: str | None) -> str | None:
        if value is not None and value not in OPERATION_KINDS:
            raise ValueError(
                f"operation_kind must be one of {OPERATION_KINDS} or None"
            )
        return value

    @model_validator(mode="after")
    def _window_order(self) -> Engagement:
        if (
            self.window_start is not None
            and self.window_end is not None
            and self.window_end < self.window_start
        ):
            raise ValueError("window_end must be >= window_start")
        return self

    def is_active_at(self, now: datetime) -> tuple[bool, str | None]:
        """Return (authorized, reason) for status + window at ``now``."""
        if self.status != "active":
            return False, f"engagement is {self.status}"
        now = _to_utc(now) or now
        if self.window_start is not None and now < self.window_start:
            return False, "engagement window has not started"
        if self.window_end is not None and now > self.window_end:
            return False, "engagement window has expired"
        return True, None

    def covers(
        self, resolved_hosts: Iterable[str], *, max_targets: int
    ) -> tuple[bool, list[str]]:
        """Return (covered, offenders) for the scan hosts vs approved scope.

        Reuses ``target_resolver`` to expand ``approved_scope``. Per C1, if
        expansion exceeds ``max_targets`` (``TargetCapExceeded``) this returns
        ``(False, [SCOPE_TOO_LARGE])`` — it never best-effort checks against a
        truncated expansion.
        """
        # Local imports avoid a models->planning import cycle at module load.
        from korona.core.models.target import TargetSpec
        from korona.core.planning.target_resolver import resolve_targets
        from korona.exceptions import TargetCapExceeded

        spec = TargetSpec(targets=list(self.approved_scope), max_targets=max_targets)
        try:
            allowed = resolve_targets(spec, resolve_dns=True)
        except TargetCapExceeded:
            return False, [SCOPE_TOO_LARGE]
        allowed_set = set(allowed.ipv4) | set(allowed.ipv6)
        offenders = sorted(h for h in resolved_hosts if h not in allowed_set)
        return (not offenders), offenders


__all__ = ["Engagement", "OPERATION_KINDS", "SCOPE_TOO_LARGE"]
