import pytest
from pydantic import ValidationError

from korona.core.reporting.models import (
    BAND_RANK,
    EvidenceEntry,
    EvidenceIndex,
    Finding,
    ReportPack,
    ReportSummary,
)


def _finding(**kw):
    base = dict(
        rule_id="exposure.plaintext.telnet",
        title="Exposed plaintext service: telnet",
        band="high",
        address="10.0.0.5",
        port=23,
        proto="tcp",
        evidence="port 23/tcp open service=telnet",
        action="disable telnet; use SSH (22) instead",
    )
    base.update(kw)
    return Finding(**base)


def test_finding_defaults_and_frozen():
    f = _finding()
    assert f.id == ""
    assert f.source == "exposure"
    assert f.new_since_baseline is False
    assert f.commonly_targeted is False
    with pytest.raises(ValidationError):
        Finding(**{**_finding().model_dump(), "band": "critical"})
    with pytest.raises(ValidationError):
        f.id = "FND-001"  # frozen


def test_band_rank_order():
    assert BAND_RANK["high"] > BAND_RANK["medium"] > BAND_RANK["review"] > BAND_RANK["info"]


def test_report_pack_round_trip():
    idx = EvidenceIndex(
        run_id="r1", scan_id="s1", generated_utc="2026-06-25T00:00:00Z",
        source_root="/out/runs/r1",
        entries=[EvidenceEntry(filename="parsed.json", kind="parsed", sha256="ab", size_bytes=2, phase="phase-01-discovery")],
    )
    pack = ReportPack(
        report_id="deadbeef", ruleset_version="1.0.0",
        generated_utc="2026-06-25T00:00:00Z", run_id="r1", scan_id="s1",
        summary=ReportSummary(hosts_up=1, open_ports=1, findings_total=1,
                              findings_by_band={"high": 1, "medium": 0, "review": 0, "info": 0}),
        findings=[_finding(id="FND-001")], evidence_index=idx,
    )
    again = ReportPack.model_validate_json(pack.model_dump_json())
    assert again == pack
