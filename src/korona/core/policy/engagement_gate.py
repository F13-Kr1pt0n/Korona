"""Engagement policy gate.

Maturity: Shipped — when a scan/plan references an approved engagement, this
gate blocks the run unless the targets are inside the approved scope, the
current time is inside the approved window, and the engagement is active.
"""

from __future__ import annotations

from datetime import UTC, datetime

from korona.core.models.engagement import SCOPE_TOO_LARGE, Engagement
from korona.core.models.planning import ResolvedTargets


def utcnow() -> datetime:
    """Wall-clock UTC now; indirection point for tests."""
    return datetime.now(UTC)


def enforce_engagement(
    engagement: Engagement,
    resolved_targets: ResolvedTargets,
    *,
    now: datetime,
    max_targets: int,
) -> list[str]:
    """Return policy issues for the engagement (empty list = authorized)."""
    issues: list[str] = []

    active, reason = engagement.is_active_at(now)
    if not active:
        issues.append(f"engagement {engagement.engagement_id}: {reason}")

    hosts = tuple(resolved_targets.ipv4) + tuple(resolved_targets.ipv6)
    covered, offenders = engagement.covers(hosts, max_targets=max_targets)
    if not covered:
        if offenders == [SCOPE_TOO_LARGE]:
            issues.append(
                f"engagement {engagement.engagement_id}: scope too large to "
                f"verify (exceeds max_targets={max_targets})"
            )
        else:
            issues.append(
                "targets outside approved engagement scope: " + ", ".join(offenders)
            )
    return issues


__all__ = ["enforce_engagement", "utcnow"]
