"""End-to-end CLI tests for `korona report` (Phase 3).

Mirrors the in-process DB-seeding pattern from test_cli_export.py and
test_cli_compare.py — no subprocess, no fake scan binaries required.
"""

from __future__ import annotations

import json
from contextlib import suppress
from pathlib import Path
from sqlite3 import IntegrityError

from korona.cli import root
from korona.core.models.results import ParsedHost, ParsedPhaseResult, ParsedPort
from korona.storage.repositories import parsed_repo, scan_repo
from korona.storage.sqlite import connect, tx

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _run_cli(argv: list[str]) -> int:
    """Invoke the CLI in-process; KoronaError is caught by root.main → returns 1."""
    return root.main(argv)


def _seed_run(
    outdir: Path,
    *,
    run_id: str,
    hosts: list[ParsedHost],
    scan_id: str = "scan-1",
    plan_id: str = "plan-shared",
) -> None:
    """Seed korona.db with a scan + run + parsed hosts.

    Tolerates a duplicate scan row (IntegrityError) when two runs share a scan_id,
    allowing callers to share scan data across multiple seed calls (for baseline-diff tests).
    """
    outdir.mkdir(parents=True, exist_ok=True)
    db = outdir / "korona.db"
    with connect(db) as conn, tx(conn):
        with suppress(IntegrityError):
            scan_repo.insert_scan(
                conn,
                scan_id=scan_id,
                plan_id=plan_id,
                created_utc="2026-06-25T00:00:00Z",
            )
        scan_repo.insert_run(
            conn,
            run_id=run_id,
            scan_id=scan_id,
            outdir=str(outdir),
            started_utc="2026-06-25T00:00:00Z",
        )
        scan_repo.mark_run_done(
            conn,
            run_id=run_id,
            ended_utc="2026-06-25T00:01:00Z",
            succeeded=True,
            duration_ms=60000,
        )
        parsed_repo.insert_parsed_phase(
            conn,
            run_id=run_id,
            phase_id="phase-1",
            result=ParsedPhaseResult(hosts=hosts),
        )


def _some_hosts() -> list[ParsedHost]:
    return [
        ParsedHost(
            address="10.0.0.1",
            ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
        ),
    ]


def _cli_flags(outdir: Path) -> list[str]:
    """Return the common --safe-root / --outdir flags for a tmp outdir."""
    return ["--safe-root", str(outdir), "--outdir", str(outdir)]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_report_creates_four_file_pack(tmp_path: Path, capsys) -> None:
    """Happy path: four files are written and the resolved path is printed."""
    run_id = "run-report-1"
    _seed_run(tmp_path, run_id=run_id, hosts=_some_hosts())

    rc = _run_cli(["report", run_id] + _cli_flags(tmp_path))
    assert rc == 0

    pack = tmp_path / f"report-{run_id}"
    for name in ("index.md", "index.json", "report.md", "report.json"):
        assert (pack / name).is_file(), f"Missing file in pack: {name}"

    data = json.loads((pack / "report.json").read_text())
    assert data["run_id"] == run_id
    assert data["ruleset_version"] == "1.0.0"

    # Resolved (absolute) pack path must be printed to stdout.
    out = capsys.readouterr().out
    assert str(pack.resolve()) in out


def test_report_unknown_run_errors(tmp_path: Path) -> None:
    """Unknown run_id causes a non-zero exit (KoronaError caught by main)."""
    _seed_run(tmp_path, run_id="run-exists", hosts=_some_hosts())
    rc = _run_cli(["report", "no-such-run"] + _cli_flags(tmp_path))
    assert rc == 1


def test_report_refuses_dir_regeneration_without_overwrite(tmp_path: Path) -> None:
    """Without --overwrite a second report for the same run must refuse."""
    run_id = "run-report-2"
    _seed_run(tmp_path, run_id=run_id, hosts=_some_hosts())

    # First run: creates the pack directory.
    assert _run_cli(["report", run_id] + _cli_flags(tmp_path)) == 0
    before = (tmp_path / f"report-{run_id}" / "report.md").read_text()

    # Second run without --overwrite: must refuse and leave files intact.
    rc = _run_cli(["report", run_id] + _cli_flags(tmp_path))
    assert rc == 1
    assert (tmp_path / f"report-{run_id}" / "report.md").read_text() == before

    # With --overwrite it must succeed.
    assert _run_cli(["report", run_id, "--overwrite"] + _cli_flags(tmp_path)) == 0


def test_report_baseline_embeds_diff(tmp_path: Path) -> None:
    """--baseline embeds a 'Baseline diff' section in report.md."""
    run_id_a = "run-base"
    run_id_b = "run-curr"

    # Two runs that share the same plan_id (via the same scan row) so that
    # compare_runs can produce a RunDiff without raising CrossPlanDiffError.
    shared_kwargs = {"scan_id": "scan-shared", "plan_id": "plan-shared"}
    _seed_run(tmp_path, run_id=run_id_a, hosts=_some_hosts(), **shared_kwargs)
    _seed_run(
        tmp_path,
        run_id=run_id_b,
        hosts=[
            ParsedHost(
                address="10.0.0.1",
                ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
            ),
            ParsedHost(
                address="10.0.0.2",
                ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
            ),
        ],
        **shared_kwargs,
    )

    rc = _run_cli(
        ["report", run_id_b, "--baseline", run_id_a] + _cli_flags(tmp_path)
    )
    assert rc == 0
    md = (tmp_path / f"report-{run_id_b}" / "report.md").read_text()
    assert "Baseline diff" in md
