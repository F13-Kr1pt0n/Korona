from korona.core.diff.models import HostDiff, PortChange, RunDiff
from korona.core.models.inventory import HostAccounting, RunInventory
from korona.core.models.results import ParsedHost, ParsedPort
from korona.core.reporting.builder import build_report_pack
from korona.core.reporting.models import EvidenceIndex


def _idx():
    return EvidenceIndex(run_id="r1", scan_id="s1", generated_utc="t", source_root="/o/runs/r1")


def _inv(hosts):
    return RunInventory(run_id="r1", scan_id="s1", plan_id="p1", started_utc="t",
                        outdir="/o", hosts=hosts)


def _host(addr, ports):
    return ParsedHost(address=addr, ports=[ParsedPort(**p) for p in ports])


def test_findings_sorted_and_ids_assigned():
    inv = _inv([
        _host("10.0.0.5", [{"port": 22, "proto": "tcp", "state": "open", "service": "ssh"}]),
        _host("10.0.0.6", [{"port": 23, "proto": "tcp", "state": "open", "service": "telnet"}]),
    ])
    pack = build_report_pack(inv, diff=None, evidence_index=_idx(), generated_utc="t")
    assert [f.id for f in pack.findings] == ["FND-001", "FND-002"]
    # high (telnet) sorts before info (ssh)
    assert pack.findings[0].band == "high" and pack.findings[0].port == 23
    assert pack.findings[1].band == "info"


def test_summary_counts():
    inv = _inv([_host("10.0.0.5", [{"port": 23, "proto": "tcp", "state": "open", "service": "telnet"}])])
    pack = build_report_pack(inv, diff=None, evidence_index=_idx(), generated_utc="t")
    assert pack.summary.confirmed_responsive_hosts is None
    assert pack.summary.hosts_with_open_services == 1
    assert pack.summary.open_ports == 1
    assert pack.summary.findings_total == 1
    assert pack.summary.findings_by_band["high"] == 1


def test_summary_distinguishes_confirmed_from_assumed_hosts():
    inv = RunInventory(
        run_id="r1",
        scan_id="s1",
        plan_id="p1",
        started_utc="t",
        outdir="/o",
        hosts=[
            ParsedHost(
                address="10.0.0.1",
                reachability="confirmed",
                ports=[ParsedPort(port=443, proto="tcp", state="open")],
            ),
            ParsedHost(address="10.0.0.2", reachability="assumed"),
            ParsedHost(address="10.0.0.3", reachability="assumed"),
        ],
        host_accounting=HostAccounting(
            targeted_addresses=254,
            confirmed_responsive_hosts=5,
            confirmed_nonresponsive_hosts=249,
            assumed_up_addresses=254,
            assumed_only_hosts=249,
            hosts_with_open_services=1,
        ),
    )

    pack = build_report_pack(inv, diff=None, evidence_index=_idx(), generated_utc="t")

    assert pack.summary.targeted_addresses == 254
    assert pack.summary.confirmed_responsive_hosts == 5
    assert pack.summary.confirmed_nonresponsive_hosts == 249
    assert pack.summary.assumed_up_addresses == 254
    assert pack.summary.assumed_only_hosts == 249
    assert pack.summary.hosts_with_open_services == 1
    assert pack.summary.open_ports == 1


def test_report_id_stable_and_excludes_timestamp():
    inv = _inv([_host("10.0.0.5", [{"port": 23, "proto": "tcp", "state": "open", "service": "telnet"}])])
    a = build_report_pack(inv, diff=None, evidence_index=_idx(), generated_utc="2026-01-01T00:00:00Z")
    b = build_report_pack(inv, diff=None, evidence_index=_idx(), generated_utc="2026-12-31T23:59:59Z")
    assert a.report_id == b.report_id  # timestamp not in identity


def test_report_id_changes_when_ruleset_version_bumps(monkeypatch):
    inv = _inv([_host("10.0.0.5", [{"port": 23, "proto": "tcp", "state": "open", "service": "telnet"}])])
    before = build_report_pack(inv, diff=None, evidence_index=_idx(), generated_utc="t").report_id
    import korona.core.reporting.builder as b
    monkeypatch.setattr(b, "RULESET_VERSION", "9.9.9")
    after = build_report_pack(inv, diff=None, evidence_index=_idx(), generated_utc="t").report_id
    assert before != after


def test_new_high_not_below_preexisting_high():
    # Amendment 4 sort guarantee, end-to-end through the builder.
    inv = _inv([_host("10.0.0.5", [
        {"port": 3306, "proto": "tcp", "state": "open", "service": "mysql"},   # new
        {"port": 1433, "proto": "tcp", "state": "open", "service": "mssql"},   # pre-existing
        {"port": 22, "proto": "tcp", "state": "open", "service": "ssh"},        # info-band
    ])])
    after = ParsedPort(port=3306, proto="tcp", state="open", service="mysql")
    diff = RunDiff(baseline_run_id="b", current_run_id="r1", scan_id="p1",
                   hosts_changed=[HostDiff(address="10.0.0.5", kind="changed",
                       port_changes=[PortChange(port=3306, proto="tcp", kind="added", after=after)])])
    pack = build_report_pack(inv, diff=diff, evidence_index=_idx(), generated_utc="t")
    new = next(f for f in pack.findings if f.port == 3306)
    pre = next(f for f in pack.findings if f.port == 1433)
    assert new.band == pre.band == "high"
    assert new.new_since_baseline is True
    lowest_high_index = max(pack.findings.index(new), pack.findings.index(pre))
    assert all(
        pack.findings.index(f) > lowest_high_index
        for f in pack.findings if f.band in ("review", "info")
    )
