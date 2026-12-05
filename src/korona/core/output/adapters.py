"""Output adapters (P7-T02): render RunInventory as JSON / NDJSON.

Pure transforms — no I/O, no side effects. Pair with
:func:`korona.core.output.sink.write_output` to actually emit.

NDJSON layout (D024): one JSON object per line, one line per host. Each
line is wrapped with run/scan/plan context so it stands alone for
``grep`` / ``jq``-style consumption:

    {"run_id": "...", "scan_id": "...", "plan_id": "...", "host": {...}}

JSON layout (D023): the full RunInventory document, pretty-printed with
2-space indent and Pydantic-default key order.
"""

from __future__ import annotations

import json

from korona.core.models.inventory import RunInventory


def render_json(inventory: RunInventory) -> str:
    """Return pretty-printed JSON of the full inventory. Deterministic."""
    return inventory.model_dump_json(indent=2)


def render_ndjson(inventory: RunInventory) -> str:
    """Return NDJSON: one wrapped host per line. Empty hosts -> empty string.

    The returned string ends with a trailing newline when there are hosts
    so callers can write it directly without appending ``"\\n"``.
    """
    if not inventory.hosts:
        return ""
    lines: list[str] = []
    for host in inventory.hosts:
        wrapper = {
            "run_id": inventory.run_id,
            "scan_id": inventory.scan_id,
            "plan_id": inventory.plan_id,
            "host_accounting": inventory.host_accounting.model_dump(),
            "host": host.model_dump(),
        }
        lines.append(json.dumps(wrapper, sort_keys=True))
    return "\n".join(lines) + "\n"


__all__ = ["render_json", "render_ndjson"]
