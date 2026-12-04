"""Engagement command: create/list/show/close the governance registry.

Maturity: Shipped — manages first-class engagements that the scan/plan
policy gate enforces. Every action prints the resolved registry path (C2).
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from korona.core.models.engagement import Engagement
from korona.exceptions import KoronaError
from korona.storage.repositories import engagement_repo
from korona.storage.sqlite import connect

from .._engagement_registry import resolve_engagement_registry


def _merged(args: Any) -> dict:
    return {
        "engagement_db": getattr(args, "engagement_db", None),
        "safe_root": getattr(args, "safe_root", None),
    }


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def run(args: Any) -> int:
    """Dispatch the engagement subcommand. Returns a process exit code."""
    action = getattr(args, "action", None)
    try:
        if action == "create":
            return _create(args)
        if action == "list":
            return _list(args)
        if action == "show":
            return _show(args)
        if action == "close":
            return _close(args)
    except KoronaError as exc:
        _emit({"command": "engagement", "status": "error", "error": str(exc)})
        return 1
    _emit(
        {
            "command": "engagement",
            "status": "error",
            "error": f"unknown action {action!r}",
        }
    )
    return 64


def _create(args: Any) -> int:
    registry = resolve_engagement_registry(_merged(args), must_exist=False)
    scope = getattr(args, "eng_scope", None)
    if (
        not getattr(args, "eng_name", None)
        or not getattr(args, "operator_id", None)
        or not scope
    ):
        raise KoronaError("engagement create requires --name, --operator-id, --scope")
    engagement = Engagement(
        engagement_id="eng_" + uuid.uuid4().hex[:12],
        name=args.eng_name,
        operator_id=args.operator_id,
        operator_name=getattr(args, "operator_name", None),
        approved_scope=list(scope),
        window_start=getattr(args, "window_start", None),
        window_end=getattr(args, "window_end", None),
        operation_kind=getattr(args, "operation_kind", None),
        notes=getattr(args, "eng_notes", None),
        created_utc=datetime.now(UTC),
    )
    with connect(registry) as conn:
        engagement_repo.insert_engagement(conn, engagement)
    _emit(
        {
            "command": "engagement",
            "action": "create",
            "status": "ok",
            "engagement_id": engagement.engagement_id,
            "registry": str(registry),
        }
    )
    return 0


def _list(args: Any) -> int:
    registry = resolve_engagement_registry(_merged(args), must_exist=True)
    with connect(registry) as conn:
        items = engagement_repo.list_engagements(conn)
    _emit(
        {
            "command": "engagement",
            "action": "list",
            "status": "ok",
            "registry": str(registry),
            "engagements": [
                {
                    "engagement_id": e.engagement_id,
                    "name": e.name,
                    "operator_id": e.operator_id,
                    "status": e.status,
                }
                for e in items
            ],
        }
    )
    return 0


def _show(args: Any) -> int:
    registry = resolve_engagement_registry(_merged(args), must_exist=True)
    eid: str | None = getattr(args, "engagement_id_pos", None)
    if not eid:
        raise KoronaError("engagement show requires an engagement id")
    with connect(registry) as conn:
        engagement = engagement_repo.get_engagement(conn, eid)
    if engagement is None:
        _emit(
            {
                "command": "engagement",
                "status": "error",
                "error": f"unknown engagement {eid!r}",
                "registry": str(registry),
            }
        )
        return 1
    payload = json.loads(engagement.model_dump_json())
    payload.update(
        {
            "command": "engagement",
            "action": "show",
            "status": "ok",
            "registry": str(registry),
        }
    )
    _emit(payload)
    return 0


def _close(args: Any) -> int:
    registry = resolve_engagement_registry(_merged(args), must_exist=True)
    eid: str | None = getattr(args, "engagement_id_pos", None)
    if not eid:
        raise KoronaError("engagement close requires an engagement id")
    now_iso = datetime.now(UTC).isoformat()
    with connect(registry) as conn:
        ok = engagement_repo.set_status(conn, eid, "closed", now_iso)
    if not ok:
        _emit(
            {
                "command": "engagement",
                "status": "error",
                "error": f"unknown engagement {eid!r}",
                "registry": str(registry),
            }
        )
        return 1
    _emit(
        {
            "command": "engagement",
            "action": "close",
            "status": "closed",
            "engagement_id": eid,
            "registry": str(registry),
        }
    )
    return 0


def load_engagement_for_run(merged: dict):
    """Resolve --engagement-id into (Engagement, OperatorInfo, EngagementContext).

    Returns (None, None, None) when no engagement is referenced — the no-op
    path that preserves current ungoverned behavior exactly.
    """
    from korona.core.models.audit import EngagementContext, OperatorInfo

    eid = merged.get("engagement_id")
    if not eid:
        return None, None, None
    registry = resolve_engagement_registry(merged, must_exist=True)
    with connect(registry) as conn:
        engagement = engagement_repo.get_engagement(conn, eid)
    if engagement is None:
        raise KoronaError(f"unknown engagement {eid!r} in registry {registry}")
    operator = OperatorInfo(id=engagement.operator_id, name=engagement.operator_name)
    context = EngagementContext(
        engagement_id=engagement.engagement_id,
        context=engagement.name,
        allowed_window=_window_str(engagement),
    )
    return engagement, operator, context


def _window_str(engagement: Engagement) -> str | None:
    if engagement.window_start is None and engagement.window_end is None:
        return None
    start = engagement.window_start.isoformat() if engagement.window_start else ""
    end = engagement.window_end.isoformat() if engagement.window_end else ""
    return f"{start}/{end}"


__all__ = ["run", "load_engagement_for_run"]
