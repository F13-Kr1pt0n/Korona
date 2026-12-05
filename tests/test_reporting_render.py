from korona.core.diff.models import RunDiff
from korona.core.reporting.models import (
    EvidenceEntry,
    EvidenceIndex,
    Finding,
    ReportPack,
    ReportSummary,
)
from korona.core.reporting.render_markdown import render_index_md, render_report_md


def _pack(diff=None):
    idx = EvidenceIndex(run_id="r1", scan_id="s1", generated_utc="t",
                        source_root="/o/runs/r1",
                        entries=[EvidenceEntry(filename="parsed.json", kind="parsed",
                                               sha256="abcd", size_bytes=2, phase="phase-01-discovery")])
    return ReportPack(
        report_id="deadbeef", ruleset_version="1.0.0", generated_utc="t",
        run_id="r1", scan_id="s1", baseline_run_id=("b" if diff else None),
        summary=ReportSummary(
            targeted_addresses=3,
            confirmed_responsive_hosts=1,
            confirmed_nonresponsive_hosts=2,
            assumed_up_addresses=3,
            assumed_only_hosts=2,
            hosts_with_open_services=1,
            open_ports=1,
            findings_total=1,
            findings_by_band={"high": 1, "medium": 0, "review": 0, "info": 0},
        ),
        findings=[Finding(id="FND-001", rule_id="exposure.plaintext.telnet",
                          title="Exposed plaintext service: telnet", band="high",
                          address="10.0.0.5", port=23, proto="tcp", service="telnet",
                          evidence="port 23/tcp open service=telnet",
                          action="disable telnet; use SSH (22) instead")],
        diff=diff, evidence_index=idx,
    )


def test_report_md_has_required_sections_and_band_disclaimer():
    md = render_report_md(_pack())
    assert "Ruleset version: 1.0.0" in md
    assert "exposure" in md.lower() and "not" in md.lower() and "exploitab" in md.lower()
    assert "Executive summary" in md or "Summary" in md
    assert "FND-001" in md and "10.0.0.5" in md and "23/tcp" in md
    assert "Evidence index" in md
    assert "report_id" in md.lower() or "deadbeef" in md
    assert "Confirmed responsive hosts: 1" in md
    assert "Confirmed nonresponsive hosts: 2" in md
    assert "Hosts with confirmed open services: 1" in md
    assert "Hosts up:" not in md


def test_diff_section_present_only_with_baseline():
    assert "Baseline diff" not in render_report_md(_pack(diff=None))
    diff = RunDiff(baseline_run_id="b", current_run_id="r1", scan_id="p1")
    assert "Baseline diff" in render_report_md(_pack(diff=diff))


def test_index_md_lists_artifacts_with_hashes():
    md = render_index_md(_pack())
    assert "parsed.json" in md and "abcd" in md
    assert "r1" in md  # run id present
