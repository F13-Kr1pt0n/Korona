from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from korona.core.execution.events import (
    chain_event,
    event_to_dict,
    make_plan_built_event,
    make_scan_done_event,
    reset_chain,
    verify_audit_log,
    write_ndjson,
)
from korona.core.models.audit import (
    AuditEvent,
    CommandDonePayload,
    EngagementContext,
    OperatorInfo,
)
from korona.core.models.scan import Phase, ScanPlan
from korona.utils.canonical import canonical_json

FIXTURE_DIR = Path("tests/fixtures/events")


def _load_fixture(name: str) -> dict:
    line = (FIXTURE_DIR / name).read_text(encoding="utf-8").strip()
    return json.loads(line)


def test_events_serialize_deterministically():
    event = AuditEvent(
        schema_version="1.0",
        event_type="COMMAND_DONE",
        timestamp=datetime(2026, 2, 9, 18, 12, 22, 123000, tzinfo=UTC),
        scan_id="scan_20260209_181200_ab12cd",
        run_id="run_20260209_181200_9f88",
        operator=OperatorInfo(id="david", name="David"),
        context=EngagementContext(
            context="defensive",
            engagement_id="ENG-77",
            network_context="lab",
        ),
        tags={"engine": "nmap", "profile": "inventory"},
        payload=CommandDonePayload(
            phase_id="phase_02_nmap_detail",
            engine="nmap",
            exit_code=0,
            duration_ms=32144,
            stdout_path="raw/nmap.stdout.txt",
            stderr_path="raw/nmap.stderr.txt",
            artifact_paths=["processed/results.json", "raw/nmap.xml"],
        ),
    )

    a = canonical_json(event_to_dict(event))
    b = canonical_json(event_to_dict(event))
    assert a == b


def test_audit_chain_fields_are_deterministic():
    event = AuditEvent(
        schema_version="1.0",
        event_type="COMMAND_DONE",
        timestamp=datetime(2026, 2, 9, 18, 12, 22, 123000, tzinfo=UTC),
        scan_id="scan_20260209_181200_ab12cd",
        run_id="run_20260209_181200_9f88",
        payload=CommandDonePayload(
            phase_id="phase_02_nmap_detail",
            engine="nmap",
            exit_code=0,
            duration_ms=32144,
            stdout_path="raw/nmap.stdout.txt",
            stderr_path="raw/nmap.stderr.txt",
            artifact_paths=["processed/results.json", "raw/nmap.xml"],
        ),
    )

    reset_chain()
    first = chain_event(event)
    second = chain_event(event)
    reset_chain()

    assert first.seq == 1
    assert first.prev_hash == "0" * 64
    assert first.event_hash is not None
    assert second.seq == 2
    assert second.prev_hash == first.event_hash
    assert second.event_hash != first.event_hash
    assert event_to_dict(first)["event_hash"] == first.event_hash


def test_fixtures_parse_into_models():
    fixtures = [
        "plan_built.jsonl",
        "phase_start.jsonl",
        "command_run.jsonl",
        "command_done.jsonl",
        "error.jsonl",
        "phase_done.jsonl",
        "scan_done.jsonl",
    ]

    for fixture in fixtures:
        raw = _load_fixture(fixture)
        event = AuditEvent.model_validate(raw)
        assert canonical_json(event_to_dict(event)) == canonical_json(raw)


def test_schema_version_required():
    raw = _load_fixture("command_done.jsonl")
    raw.pop("schema_version", None)
    with pytest.raises(ValidationError):
        AuditEvent.model_validate(raw)


def test_verify_audit_log_reports_unprotected_legacy_log(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy-audit.ndjson"
    event = _load_fixture("command_done.jsonl")
    for key in ("seq", "prev_hash", "event_hash"):
        event.pop(key, None)
    legacy.write_text(canonical_json(event) + "\n", encoding="utf-8")

    result = verify_audit_log(legacy)

    assert result.status == "unprotected"
    assert result.event_count == 1
    assert "legacy" in result.message.lower()


def test_verify_audit_log_detects_hash_tampering(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.ndjson"
    event = _load_fixture("command_done.jsonl")
    event["seq"] = 1
    event["prev_hash"] = "0" * 64
    event["event_hash"] = "f" * 64
    audit_path.write_text(canonical_json(event) + "\n", encoding="utf-8")

    result = verify_audit_log(audit_path)

    assert result.status == "invalid"
    assert result.first_failure_seq == 1
    assert "hash" in result.message.lower()


def _seed_protected_log(path: Path) -> None:
    phase = Phase(id="p01-discovery", kind="discovery", name="Host discovery", commands=[])
    plan = ScanPlan(
        plan_id="plan-verify",
        created_utc="deterministic",
        outdir="./scans",
        phases=[phase],
        summary={"target_count": 1, "engine": "nmap", "phase_count": 1},
    )
    reset_chain()
    write_ndjson(
        path,
        make_plan_built_event(
            plan,
            scan_id="scan_20260528_120000_0001",
            run_id="run_20260528_120000_0001",
            effective_config_path="./config.yml",
            target_count=1,
            tcp_port_count=10,
            udp_port_count=2,
        ),
    )
    write_ndjson(
        path,
        make_scan_done_event(
            plan,
            scan_id="scan_20260528_120000_0001",
            run_id="run_20260528_120000_0001",
            duration_ms=20,
        ),
    )
    reset_chain()


def test_verify_audit_log_detects_deleted_event(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.ndjson"
    _seed_protected_log(audit_path)
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    audit_path.write_text("\n".join(lines[:1]) + "\n", encoding="utf-8")

    result = verify_audit_log(audit_path)

    assert result.status == "invalid"
    assert result.first_failure_seq == 1
    assert "scan_done" in result.message.lower() or "terminal" in result.message.lower()


def test_verify_audit_log_detects_reordered_events(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.ndjson"
    _seed_protected_log(audit_path)
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    audit_path.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8")

    result = verify_audit_log(audit_path)

    assert result.status == "invalid"
    assert result.first_failure_seq == 2
    assert "mismatch" in result.message.lower()
