"""Run-scoped collection of persistence degradations (F-007).

Persistence write failures (SQLite dual-write, audit-mirror append,
``mark_run_done``, parsed-result persistence) are downgraded to a
``RuntimeWarning`` so the NDJSON artifact and the run itself still succeed
(D007/D017). F-007 additionally records each degradation on a run-scoped
collector so it surfaces on ``RunReport.degradation`` and in the ``SCAN_DONE``
event payload, and so an opt-in ``strict_persistence`` mode can turn any
degradation into a failed/non-zero run.

The collector is a :mod:`contextvars` context variable rather than a threaded
argument so the existing degradation call sites stay shallow: they call
:func:`record_degradation`, which both warns (preserving the legacy behavior)
and appends to whatever collector the orchestrator activated for the run.
"""

from __future__ import annotations

import contextvars
import warnings
from collections.abc import Iterator
from contextlib import contextmanager

from pydantic import BaseModel, ConfigDict


class DegradationRecord(BaseModel):
    """One persistence degradation observed during a run."""

    model_config = ConfigDict(frozen=True)

    operation: str
    scope: str
    message: str


_active: contextvars.ContextVar[list[DegradationRecord] | None] = contextvars.ContextVar(
    "korona_degradations", default=None
)


@contextmanager
def collect_degradations() -> Iterator[list[DegradationRecord]]:
    """Activate a fresh run-scoped degradation collector for the duration.

    Yields the backing list so callers can inspect it after the run.
    Restores any previously active collector on exit (nesting-safe).
    """
    records: list[DegradationRecord] = []
    token = _active.set(records)
    try:
        yield records
    finally:
        _active.reset(token)


def record_degradation(
    operation: str,
    scope: str,
    message: str,
    *,
    warn: bool = True,
) -> DegradationRecord:
    """Record a persistence degradation and (by default) emit a warning.

    Appends a :class:`DegradationRecord` to the active collector when one is
    set; otherwise only the warning is emitted. The warning preserves the
    legacy ``RuntimeWarning`` contract so existing call sites and their tests
    keep working.
    """
    record = DegradationRecord(operation=operation, scope=scope, message=message)
    collector = _active.get()
    if collector is not None:
        collector.append(record)
    if warn:
        warnings.warn(message, RuntimeWarning, stacklevel=2)
    return record


def current_degradations() -> list[DegradationRecord]:
    """Return a snapshot of degradations recorded on the active collector."""
    collector = _active.get()
    return list(collector) if collector is not None else []


__all__ = [
    "DegradationRecord",
    "collect_degradations",
    "record_degradation",
    "current_degradations",
]
