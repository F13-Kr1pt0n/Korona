"""Validate command: run policy gates against the effective config.

Maturity: Shipped — performs the Task 1.1 policy gate end to end and
reports issues as a structured payload with a non-zero exit on failure.
"""

from __future__ import annotations

import json
from typing import Any

from ...core.merge import build_effective_config
from ...core.models.scan import ScanConfig
from ...core.policy.validators import validate_effective_policy
from ...exceptions import KoronaError


def run(args: Any) -> int:
    """Validate the effective config via the policy gate.

    Exit code: ``0`` when no issues, ``1`` when the gate reports issues
    (or the config cannot be assembled).
    """
    try:
        merged = build_effective_config(args)
        cfg = ScanConfig.from_args(merged)
    except KoronaError as exc:
        return _emit(["config error: " + str(exc)])

    issues = validate_effective_policy(args=args, merged=merged, cfg=cfg)
    return _emit(issues)


def _emit(issues: list[str]) -> int:
    payload = {
        "command": "validate",
        "status": "ok" if not issues else "invalid",
        "issue_count": len(issues),
        "issues": issues,
    }
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if not issues else 1
