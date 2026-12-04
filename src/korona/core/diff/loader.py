"""DB-backed glue for ``korona compare`` (P6-T04).

``compare_runs`` reads parsed_hosts/parsed_ports for two run_ids,
reconstructs ``ParsedHost``/``ParsedPort`` models, and delegates to the
pure :func:`diff_runs` engine.

Notes:
- Diff is at host/port grain, not phase grain. If two runs of the same
  scan_id executed different phase subsets (e.g. one was resumed past
  preflight), missing phases surface naturally as ``hosts_removed`` /
  ``hosts_added``. This is the correct semantics — do not get clever
  about per-phase diffing.
- Reads exclusively from the DB (D020). Runs created with ``--no-db``
  are not comparable; ``NoParsedDataError`` is raised with a
  remediation hint.
"""

from __future__ import annotations

import sqlite3

from korona.core.diff.engine import diff_runs
from korona.core.diff.models import RunDiff
from korona.core.models.results import ParsedHost
from korona.exceptions import CrossPlanDiffError, DiffError, NoParsedDataError
from korona.storage.repositories import parsed_repo, scan_repo


def compare_runs(
    conn: sqlite3.Connection,
    baseline_run_id: str,
    current_run_id: str,
) -> RunDiff:
    """Compare two completed runs and return a :class:`RunDiff`.

    Runs are considered comparable when they share the same ``plan_id``
    (deterministic hash of config + targets + ports + engine + phases).
    Each ``korona scan`` invocation creates its own ``scan_id``, so the
    plan hash — not the scan_id — is the right identity for "is this the
    same plan, scanned again?" (D019, revised).

    Raises:
        DiffError: if either run_id is unknown.
        CrossPlanDiffError: if the two runs do not share a plan_id.
        NoParsedDataError: if either run has no parsed_hosts rows
            (typically because the run was created with ``--no-db``).
        ValueError: if both run_ids are equal (a run cannot be diffed
            against itself) — propagated from :func:`diff_runs`.
    """
    baseline_row = scan_repo.get_run(conn, baseline_run_id)
    if baseline_row is None:
        raise DiffError(f"run {baseline_run_id!r} not found")
    current_row = scan_repo.get_run(conn, current_run_id)
    if current_row is None:
        raise DiffError(f"run {current_run_id!r} not found")

    baseline_plan = _plan_id_for_scan(conn, baseline_row["scan_id"])
    current_plan = _plan_id_for_scan(conn, current_row["scan_id"])
    if baseline_plan is None or current_plan is None or baseline_plan != current_plan:
        raise CrossPlanDiffError(
            f"runs belong to different plans: baseline plan_id="
            f"{baseline_plan!r} (scan {baseline_row['scan_id']!r}), "
            f"current plan_id={current_plan!r} (scan {current_row['scan_id']!r})"
        )
    scan_id = baseline_plan  # use plan_id as the comparable identity in the diff


    baseline_hosts = _load_hosts(conn, baseline_run_id)
    if not baseline_hosts:
        raise NoParsedDataError(
            f"run {baseline_run_id!r} has no parsed results — "
            "was it run with --no-db? Re-run without --no-db to enable diff."
        )
    current_hosts = _load_hosts(conn, current_run_id)
    if not current_hosts:
        raise NoParsedDataError(
            f"run {current_run_id!r} has no parsed results — "
            "was it run with --no-db? Re-run without --no-db to enable diff."
        )

    return diff_runs(
        baseline_run_id=baseline_run_id,
        current_run_id=current_run_id,
        scan_id=scan_id,
        baseline_hosts=baseline_hosts,
        current_hosts=current_hosts,
    )


def _plan_id_for_scan(conn: sqlite3.Connection, scan_id: str) -> str | None:
    """Look up the plan_id for a given scan_id; None if scan row missing."""
    row = scan_repo.get_scan(conn, scan_id)
    if row is None:
        return None
    return row["plan_id"]


def _load_hosts(conn: sqlite3.Connection, run_id: str) -> list[ParsedHost]:
    """Fetch parsed_hosts + parsed_ports for ``run_id``; delegates to parsed_repo."""
    return parsed_repo.list_hosts_with_ports(conn, run_id)


__all__ = ["compare_runs"]
