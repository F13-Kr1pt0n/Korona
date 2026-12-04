"""Tests for P6-T05: `korona compare` CLI wiring."""

from __future__ import annotations

import argparse
import json
from contextlib import suppress
from pathlib import Path

import pytest

from korona.cli.commands import compare
from korona.core.models.results import ParsedHost, ParsedPhaseResult, ParsedPort
from korona.exceptions import CrossPlanDiffError, KoronaError
from korona.storage.repositories import parsed_repo, scan_repo
from korona.storage.sqlite import connect, tx


def _make_args(
    outdir: Path,
    *,
    baseline_run_id: str,
    current_run_id: str,
    json_flag: bool = False,
    ndjson_flag: bool = False,
    output_file: str = "",
) -> argparse.Namespace:
    """Minimal Namespace for build_effective_config + compare positionals."""
    return argparse.Namespace(
        outdir=str(outdir),
        safe_root=str(outdir),
        allow_unsafe_paths=False,
        baseline_run_id=baseline_run_id,
        current_run_id=current_run_id,
        json=json_flag,
        ndjson=ndjson_flag,
        output_file=output_file,
        # required by build_effective_config / normalize_derived
        targets=[],
        profile="",
        load_profile="",
        config_file="",
        use_env=False,
        dry_run=False,
        no_db=False,
        run_id="",
    )


def _seed_run(
    conn,
    *,
    scan_id: str,
    run_id: str,
    hosts: list[ParsedHost],
    plan_id: str = "plan-shared",
) -> None:
    """Seed a scan + run row and persist parsed hosts in one transaction."""
    with tx(conn):
        with suppress(Exception):
            scan_repo.insert_scan(
                conn,
                scan_id=scan_id,
                plan_id=plan_id,
                created_utc="2026-05-24T00:00:00Z",
            )
        scan_repo.insert_run(
            conn,
            run_id=run_id,
            scan_id=scan_id,
            outdir=str(Path("/tmp/x")),
            started_utc="2026-05-24T00:00:00Z",
        )
        parsed_repo.insert_parsed_phase(
            conn,
            run_id=run_id,
            phase_id="phase-1",
            result=ParsedPhaseResult(hosts=hosts),
        )


def _seed_two_runs(outdir: Path, *, identical: bool = False) -> tuple[str, str]:
    """Create korona.db + two runs of the same scan; return (run_a, run_b)."""
    outdir.mkdir(parents=True, exist_ok=True)
    db = outdir / "korona.db"
    host_a = ParsedHost(
        address="10.0.0.1",
        ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
    )
    if identical:
        host_b = host_a
    else:
        host_b = ParsedHost(
            address="10.0.0.1",
            ports=[
                ParsedPort(port=22, proto="tcp", state="open", service="openssh")
            ],
        )
    with connect(db) as conn:
        _seed_run(conn, scan_id="scan-X", run_id="run-a", hosts=[host_a])
        _seed_run(conn, scan_id="scan-X", run_id="run-b", hosts=[host_b])
    return "run-a", "run-b"


def test_compare_end_to_end_prints_counts(tmp_path, capsys) -> None:
    run_a, run_b = _seed_two_runs(tmp_path, identical=False)
    args = _make_args(tmp_path, baseline_run_id=run_a, current_run_id=run_b)

    diff = compare.run(args)

    out = capsys.readouterr().out
    # diff.scan_id holds the comparable identity — the plan_id (D019 revised).
    assert diff.scan_id == "plan-shared"
    assert len(diff.hosts_changed) == 1
    assert "Hosts changed" in out
    assert "10.0.0.1" in out


def test_compare_cross_plan_raises(tmp_path) -> None:
    outdir = tmp_path
    outdir.mkdir(parents=True, exist_ok=True)
    db = outdir / "korona.db"
    host = ParsedHost(
        address="10.0.0.1",
        ports=[ParsedPort(port=22, proto="tcp", state="open")],
    )
    with connect(db) as conn:
        _seed_run(
            conn, scan_id="scan-A", run_id="run-a", hosts=[host],
            plan_id="plan-aaa",
        )
        _seed_run(
            conn, scan_id="scan-B", run_id="run-b", hosts=[host],
            plan_id="plan-bbb",
        )

    args = _make_args(outdir, baseline_run_id="run-a", current_run_id="run-b")
    with pytest.raises(CrossPlanDiffError):
        compare.run(args)


def test_compare_json_output_is_valid(tmp_path, capsys) -> None:
    run_a, run_b = _seed_two_runs(tmp_path, identical=False)
    args = _make_args(
        tmp_path, baseline_run_id=run_a, current_run_id=run_b, json_flag=True
    )

    compare.run(args)

    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["scan_id"] == "plan-shared"
    assert parsed["baseline_run_id"] == run_a
    assert parsed["current_run_id"] == run_b
    assert len(parsed["hosts_changed"]) == 1


def test_compare_missing_db_raises(tmp_path) -> None:
    # No korona.db created in tmp_path.
    args = _make_args(tmp_path, baseline_run_id="run-a", current_run_id="run-b")
    with pytest.raises(KoronaError) as excinfo:
        compare.run(args)
    assert "korona.db" in str(excinfo.value)


# ---------------------------------------------------------------------------
# P7-T04: structured-output paths on `korona compare`
# ---------------------------------------------------------------------------


def test_compare_json_with_output_file_silences_stdout(tmp_path, capsys) -> None:
    run_a, run_b = _seed_two_runs(tmp_path, identical=False)
    out_path = tmp_path / "diff.json"
    args = _make_args(
        tmp_path,
        baseline_run_id=run_a,
        current_run_id=run_b,
        json_flag=True,
        output_file=str(out_path),
    )

    compare.run(args)

    assert out_path.exists()
    parsed = json.loads(out_path.read_text(encoding="utf-8"))
    assert parsed["scan_id"] == "plan-shared"
    # Stdout should not contain the diff JSON.
    out = capsys.readouterr().out
    assert "hosts_changed" not in out


def test_compare_ndjson_emits_change_kind_per_host(tmp_path, capsys) -> None:
    run_a, run_b = _seed_two_runs(tmp_path, identical=False)
    args = _make_args(
        tmp_path,
        baseline_run_id=run_a,
        current_run_id=run_b,
        ndjson_flag=True,
    )

    compare.run(args)

    out = capsys.readouterr().out
    lines = [ln for ln in out.split("\n") if ln]
    assert len(lines) == 1  # one HostDiff (the "changed" host)
    record = json.loads(lines[0])
    assert record["change_kind"] == "changed"
    assert record["scan_id"] == "plan-shared"
    assert record["host"]["address"] == "10.0.0.1"
