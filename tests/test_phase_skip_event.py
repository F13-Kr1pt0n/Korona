"""Tests for PHASE_SKIP event type, PhaseSkipPayload, and make_phase_skip_event."""

from __future__ import annotations

import json
from datetime import UTC
from pathlib import Path

import pytest
from pydantic import ValidationError

from korona.core.execution.events import (
    EVENT_TYPES,
    event_to_dict,
    make_phase_skip_event,
    reset_chain,
    write_ndjson,
)
from korona.core.models.audit import (
    AuditEvent,
    PhaseSkipPayload,
    PhaseStartPayload,
)
from korona.core.models.engine import CommandSpec, EngineRef
from korona.core.models.scan import Phase

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_phase(phase_id: str = "p01", kind: str = "discovery") -> Phase:
    return Phase(
        id=phase_id,
        kind=kind,
        name="Test phase",
        commands=[CommandSpec(id=f"{phase_id}-cmd1", engine=EngineRef(name="nmap"))],
    )


# ---------------------------------------------------------------------------
# PhaseSkipPayload unit tests
# ---------------------------------------------------------------------------


def test_phase_skip_payload_defaults():
    """PhaseSkipPayload has reason == 'completed in prior run' by default."""
    payload = PhaseSkipPayload(
        phase_id="p01",
        phase_type="discovery",
        engine="nmap",
    )
    assert payload.reason == "completed in prior run"


def test_phase_skip_payload_custom_reason():
    """Passing reason='manual skip' stores it on the payload."""
    payload = PhaseSkipPayload(
        phase_id="p01",
        phase_type="discovery",
        engine="nmap",
        reason="manual skip",
    )
    assert payload.reason == "manual skip"


# ---------------------------------------------------------------------------
# make_phase_skip_event factory tests
# ---------------------------------------------------------------------------


def test_make_phase_skip_event_type():
    """make_phase_skip_event returns an AuditEvent with event_type == 'PHASE_SKIP'."""
    phase = _make_phase()
    event = make_phase_skip_event(
        phase,
        scan_id="scan_test",
        run_id="run_test",
        engine="nmap",
    )
    assert event.event_type == "PHASE_SKIP"


def test_make_phase_skip_event_payload_fields():
    """Payload fields match the Phase and kwargs passed to make_phase_skip_event."""
    phase = _make_phase(phase_id="p02", kind="port_scan")
    event = make_phase_skip_event(
        phase,
        scan_id="scan_abc",
        run_id="run_abc",
        engine="masscan",
        reason="already done",
    )
    payload = event.payload
    assert isinstance(payload, PhaseSkipPayload)
    assert payload.phase_id == "p02"
    assert payload.phase_type == "port_scan"
    assert payload.engine == "masscan"
    assert payload.reason == "already done"


# ---------------------------------------------------------------------------
# AuditEvent validation tests
# ---------------------------------------------------------------------------


def test_phase_skip_validates_in_audit_event():
    """AuditEvent with event_type='PHASE_SKIP' and PhaseSkipPayload validates without error."""
    from datetime import datetime

    payload = PhaseSkipPayload(
        phase_id="p01",
        phase_type="discovery",
        engine="nmap",
    )
    event = AuditEvent(
        schema_version="1.0",
        event_type="PHASE_SKIP",
        timestamp=datetime.now(UTC),
        scan_id="scan_test",
        run_id="run_test",
        payload=payload,
    )
    assert event.event_type == "PHASE_SKIP"
    assert isinstance(event.payload, PhaseSkipPayload)


def test_phase_skip_rejects_wrong_payload():
    """AuditEvent with event_type='PHASE_SKIP' and PhaseStartPayload raises ValidationError."""
    from datetime import datetime

    wrong_payload = PhaseStartPayload(
        phase_id="p01",
        phase_type="discovery",
        engine="nmap",
        target_count=1,
    )
    with pytest.raises(ValidationError):
        AuditEvent(
            schema_version="1.0",
            event_type="PHASE_SKIP",
            timestamp=datetime.now(UTC),
            scan_id="scan_test",
            run_id="run_test",
            payload=wrong_payload,
        )


# ---------------------------------------------------------------------------
# NDJSON round-trip test
# ---------------------------------------------------------------------------


def test_phase_skip_roundtrips_ndjson(tmp_path: Path):
    """write_ndjson emits a protected event that preserves event content."""
    phase = _make_phase(phase_id="p03", kind="discovery")
    event = make_phase_skip_event(
        phase,
        scan_id="scan_rt",
        run_id="run_rt",
        engine="nmap",
        reason="completed in prior run",
    )

    out_path = tmp_path / "events.jsonl"
    reset_chain()
    write_ndjson(out_path, event)
    reset_chain()

    line = out_path.read_text(encoding="utf-8").strip()
    parsed = AuditEvent.model_validate(json.loads(line))

    parsed_dict = event_to_dict(parsed)
    original_dict = event_to_dict(event)
    assert parsed_dict.pop("seq") == 1
    assert parsed_dict.pop("prev_hash") == "0" * 64
    assert isinstance(parsed_dict.pop("event_hash"), str)
    assert parsed_dict == original_dict


# ---------------------------------------------------------------------------
# EVENT_TYPES set test
# ---------------------------------------------------------------------------


def test_phase_skip_appears_in_event_types_set():
    """'PHASE_SKIP' must be present in the EVENT_TYPES set."""
    assert "PHASE_SKIP" in EVENT_TYPES
