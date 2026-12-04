"""Audit verification command."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...core.execution.events import verify_audit_log


def run(args: Any):
    path = Path(args.ndjson_path)
    result = verify_audit_log(path)
    print(result.message)
    print(f"status: {result.status}")
    print(f"events: {result.event_count}")
    if result.first_failure_seq is not None:
        print(f"first_failure_seq: {result.first_failure_seq}")
    return result
