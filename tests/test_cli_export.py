"""Tests for P7-T03: `korona export <run_id>` CLI."""

from __future__ import annotations

import argparse
import json
from contextlib import suppress
from pathlib import Path

import pytest

from korona.cli.commands import export
from korona.core.models.inventory import RunInventory
from korona.core.models.results import ParsedHost, ParsedPhaseResult, ParsedPort
from korona.exceptions import KoronaError
from korona.storage.repositories import parsed_repo, scan_repo
from korona.storage.sqlite import connect, tx


def _make_args(
    outdir: Path,
    *,
    run_id: str,
    json_flag: bool = False,
    ndjson_flag: bool = False,
    output_format: str = "",
    output_file: str = "",
) -> argparse.Namespace:
    return argparse.Namespace(
        outdir=str(outdir),
        safe_root=str(outdir),
        allow_unsafe_paths=False,
        run_id=run_id,
        json=json_flag,
        ndjson=ndjson_flag,
        output_format=output_format,
        output_file=output_file,
        # required by build_effective_config / normalize_derived
        targets=[],
        profile="",
        load_profile="",
        config_file="",
        use_env=False,
        dry_run=False,
        no_db=False,
    )


def _seed_run_with_hosts(
    outdir: Path,
    *,
    run_id: str,
    hosts: list[ParsedHost],
    scan_id: str = "scan-1",
    plan_id: str = "plan-shared",
) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    db = outdir / "korona.db"
    with connect(db) as conn, tx(conn):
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
            outdir=str(outdir),
            started_utc="2026-05-24T00:00:00Z",
        )
        scan_repo.mark_run_done(
            conn,
            run_id=run_id,
            ended_utc="2026-05-24T00:01:00Z",
            succeeded=True,
            duration_ms=60000,
        )
        parsed_repo.insert_parsed_phase(
            conn,
            run_id=run_id,
            phase_id="phase-1",
            result=ParsedPhaseResult(hosts=hosts),
        )


def _two_hosts() -> list[ParsedHost]:
    return [
        ParsedHost(
            address="10.0.0.1",
            ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
        ),
        ParsedHost(
            address="10.0.0.2",
            ports=[ParsedPort(port=80, proto="tcp", state="open", service="http")],
        ),
    ]


def test_export_json_to_stdout(tmp_path, capsys) -> None:
    _seed_run_with_hosts(tmp_path, run_id="run-1", hosts=_two_hosts())
    args = _make_args(tmp_path, run_id="run-1", json_flag=True)

    inv = export.run(args)

    out = capsys.readouterr().out
    parsed = json.loads(out)
    rebuilt = RunInventory.model_validate(parsed)
    assert rebuilt.run_id == "run-1"
    assert len(rebuilt.hosts) == 2
    assert inv.run_id == "run-1"


def test_export_ndjson_one_line_per_host(tmp_path, capsys) -> None:
    _seed_run_with_hosts(tmp_path, run_id="run-1", hosts=_two_hosts())
    args = _make_args(tmp_path, run_id="run-1", ndjson_flag=True)

    export.run(args)

    out = capsys.readouterr().out
    lines = [ln for ln in out.split("\n") if ln]
    assert len(lines) == 2
    for line in lines:
        record = json.loads(line)
        assert record["run_id"] == "run-1"
        assert "host" in record


def test_export_to_output_file_silences_stdout(tmp_path, capsys) -> None:
    _seed_run_with_hosts(tmp_path, run_id="run-1", hosts=_two_hosts())
    out_path = tmp_path / "report.json"
    args = _make_args(
        tmp_path, run_id="run-1", json_flag=True, output_file=str(out_path)
    )

    export.run(args)

    assert out_path.exists()
    parsed = json.loads(out_path.read_text(encoding="utf-8"))
    assert parsed["run_id"] == "run-1"
    out = capsys.readouterr().out
    assert "run-1" not in out  # stdout has nothing JSON


def test_export_missing_run_raises(tmp_path) -> None:
    _seed_run_with_hosts(tmp_path, run_id="run-1", hosts=_two_hosts())
    args = _make_args(tmp_path, run_id="no-such-run", json_flag=True)

    with pytest.raises(KoronaError):
        export.run(args)


def test_export_missing_db_raises(tmp_path) -> None:
    # No korona.db created in tmp_path.
    args = _make_args(tmp_path, run_id="run-1", json_flag=True)
    with pytest.raises(KoronaError) as excinfo:
        export.run(args)
    assert "korona.db" in str(excinfo.value)
