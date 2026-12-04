from korona.core.diff.models import HostDiff, PortChange, RunDiff
from korona.core.models.inventory import RunInventory
from korona.core.models.results import ParsedHost, ParsedPort
from korona.core.reporting.rules import RULESET_VERSION, evaluate


def _inv(ports):
    host = ParsedHost(address="10.0.0.5", ports=[ParsedPort(**p) for p in ports])
    return RunInventory(run_id="r1", scan_id="s1", started_utc="t", outdir="/o", hosts=[host])


def _diff(added=(), changed=(), removed=()):
    return RunDiff(baseline_run_id="b", current_run_id="r1", scan_id="p1",
                   hosts_added=list(added), hosts_changed=list(changed),
                   hosts_removed=list(removed))


def test_ruleset_version_is_declared_string():
    assert RULESET_VERSION == "1.0.0"


def test_telnet_fires_high_with_evidence():
    findings = evaluate(_inv([{"port": 23, "proto": "tcp", "state": "open", "service": "telnet"}]))
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "exposure.plaintext.telnet"
    assert f.band == "high"
    assert f.address == "10.0.0.5" and f.port == 23 and f.proto == "tcp"
    assert "23/tcp" in f.evidence and "telnet" in f.evidence
    assert f.source == "exposure"
    assert f.commonly_targeted is False
    assert f.id == ""


def test_closed_port_is_silent():
    findings = evaluate(_inv([{"port": 23, "proto": "tcp", "state": "closed", "service": "telnet"}]))
    assert findings == []


def test_unmatched_port_is_silent():
    findings = evaluate(_inv([{"port": 12345, "proto": "tcp", "state": "open", "service": "x"}]))
    assert findings == []


def test_remote_admin_stays_medium_and_commonly_targeted():
    # Amendment 1: rdp/smb/winrm stay medium, none promoted to high.
    findings = evaluate(_inv([
        {"port": 3389, "proto": "tcp", "state": "open", "service": "ms-wbt-server"},
        {"port": 445, "proto": "tcp", "state": "open", "service": "microsoft-ds"},
        {"port": 5985, "proto": "tcp", "state": "open", "service": "wsman"},
    ]))
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["exposure.remoteadmin.rdp"].band == "medium"
    assert by_rule["exposure.remoteadmin.smb"].band == "medium"
    assert by_rule["exposure.remoteadmin.winrm"].band == "medium"
    assert all(f.commonly_targeted for f in findings)
    assert all(f.band != "high" for f in findings)


def test_ssh_is_info_not_commonly_targeted():
    findings = evaluate(_inv([{"port": 22, "proto": "tcp", "state": "open", "service": "ssh"}]))
    assert findings[0].band == "info"
    assert findings[0].commonly_targeted is False


def test_dropped_http_admin_rule_absent():
    rule_ids = {r for r in _all_rule_ids()}
    assert not any("http" in r or "admin_context" in r for r in rule_ids)


def _all_rule_ids():
    from korona.core.reporting.rules import EXPOSURE_RULES
    return {r.rule_id for r in EXPOSURE_RULES}


def test_new_high_exposure_keeps_high_band_and_flags_new():
    inv = _inv([{"port": 3306, "proto": "tcp", "state": "open", "service": "mysql"}])
    added = [HostDiff(address="10.0.0.5", kind="added", port_changes=[
        PortChange(port=3306, proto="tcp", kind="added",
                   after=__import__("korona.core.models.results", fromlist=["ParsedPort"]).ParsedPort(
                       port=3306, proto="tcp", state="open", service="mysql"))])]
    findings = evaluate(inv, _diff(added=added))
    f = next(f for f in findings if f.port == 3306)
    assert f.band == "high"  # NOT demoted to review
    assert f.new_since_baseline is True
    assert f.source == "baseline-delta"
    assert "new since baseline" in f.title.lower()


def test_new_non_exposure_service_is_review():
    inv = _inv([{"port": 8080, "proto": "tcp", "state": "open", "service": "http"}])
    added = [HostDiff(address="10.0.0.5", kind="added", port_changes=[
        PortChange(port=8080, proto="tcp", kind="added",
                   after=__import__("korona.core.models.results", fromlist=["ParsedPort"]).ParsedPort(
                       port=8080, proto="tcp", state="open", service="http"))])]
    findings = evaluate(inv, _diff(added=added))
    f = next(f for f in findings if f.port == 8080)
    assert f.rule_id == "baseline.new_service"
    assert f.band == "review"
    assert f.new_since_baseline is True


def test_removed_service_is_info():
    inv = _inv([])  # current run has no ports
    removed = [HostDiff(address="10.0.0.9", kind="removed", port_changes=[
        PortChange(port=21, proto="tcp", kind="removed",
                   before=__import__("korona.core.models.results", fromlist=["ParsedPort"]).ParsedPort(
                       port=21, proto="tcp", state="open", service="ftp"))])]
    findings = evaluate(inv, _diff(removed=removed))
    f = next(f for f in findings if f.rule_id == "baseline.removed_service")
    assert f.band == "info"
    assert f.port == 21


def test_hosts_changed_source_path_added_and_removed():
    # An existing host gains mysql (3306, high-exposure) and loses ftp (21).
    inv = _inv([{"port": 3306, "proto": "tcp", "state": "open", "service": "mysql"}])
    changed = [HostDiff(address="10.0.0.5", kind="changed", port_changes=[
        PortChange(port=3306, proto="tcp", kind="added",
                   after=ParsedPort(port=3306, proto="tcp", state="open", service="mysql")),
        PortChange(port=21, proto="tcp", kind="removed",
                   before=ParsedPort(port=21, proto="tcp", state="open", service="ftp")),
    ])]
    findings = evaluate(inv, _diff(changed=changed))
    # new high-exposure via hosts_changed keeps high band, flagged new
    new = next(f for f in findings if f.port == 3306)
    assert new.band == "high"
    assert new.new_since_baseline is True
    assert new.source == "baseline-delta"
    # no double-count: the matched-new mysql must NOT also yield a baseline.new_service
    assert not any(f.rule_id == "baseline.new_service" and f.port == 3306 for f in findings)
    # removed port via hosts_changed yields an info baseline.removed_service
    rem = next(f for f in findings if f.rule_id == "baseline.removed_service")
    assert rem.port == 21 and rem.band == "info"
