"""Tests for the audit verification CLI command."""

from __future__ import annotations

from pathlib import Path

from korona.cli import root
from korona.cli.commands import audit_verify
from korona.core.execution.events import make_scan_done_event, reset_chain, write_ndjson
from korona.core.models.scan import Phase, ScanPlan


def _plan() -> ScanPlan:
    phase = Phase(
        id="p01-discovery",
        kind="discovery",
        name="Host discovery",
        commands=[],
    )
    return ScanPlan(
        plan_id="plan-verify",
        created_utc="deterministic",
        outdir="./scans",
        phases=[phase],
        summary={"target_count": 1, "engine": "nmap", "phase_count": 1},
    )


def _seed_audit_log(path: Path) -> None:
    event = make_scan_done_event(
        _plan(),
        scan_id="scan_20260528_120000_0001",
        run_id="run_20260528_120000_0001",
        duration_ms=20,
    )
    reset_chain()
    write_ndjson(path, event)
    reset_chain()


def test_build_parser_registers_audit_verify_command() -> None:
    parser = root.build_parser()
    args = parser.parse_args(["audit", "verify", "./audit.ndjson"])

    assert args.command == "audit"
    assert args.action == "verify"
    assert args.ndjson_path == "./audit.ndjson"


def test_audit_verify_command_reports_verified(tmp_path, capsys) -> None:
    audit_path = tmp_path / "audit.ndjson"
    _seed_audit_log(audit_path)

    args = root.build_parser().parse_args(["audit", "verify", str(audit_path)])
    result = audit_verify.run(args)

    captured = capsys.readouterr().out
    assert result.status == "verified"
    assert "verified" in captured.lower()
    assert "events: 1" in captured.lower()
