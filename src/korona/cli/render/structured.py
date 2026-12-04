"""Shared structured-output payloads for the scan/resume CLI commands.

Both ``scan`` and ``resume`` emit the same minimal notice when ``--no-db``
suppresses inventory persistence and there is nothing to read back. This
payload is built with :func:`json.dumps` so it is always valid,
``json.loads``-parseable JSON (F-006) and identical across commands —
the previous hand-built ``repr()`` form produced single-quoted, invalid
JSON.
"""

from __future__ import annotations

import json

_NO_DB_WARNING = (
    "--no-db: parsed hosts not persisted; re-run without --no-db for full inventory"
)


def render_no_db_notice(run_id: str) -> str:
    """Return a valid JSON object naming the run plus a no-db warning.

    Deterministic: keys are sorted and the ``run_id`` is escaped by
    ``json.dumps``, so any value (including quotes/backslashes) stays
    parseable.
    """
    return json.dumps(
        {"run_id": run_id, "warning": _NO_DB_WARNING},
        sort_keys=True,
    )


__all__ = ["render_no_db_notice"]
