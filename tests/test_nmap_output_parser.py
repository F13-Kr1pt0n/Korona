"""Tests for engines.nmap.output_parser (P3-T02)."""

from __future__ import annotations

from pathlib import Path

import pytest

from korona.core.execution.paths import ArtifactPaths
from korona.core.models.engine import CommandSpec, EngineRef
from korona.core.models.results import DiscoveryStats
from korona.core.models.scan import Phase
from korona.engines.nmap.output_parser import parse_output
from korona.exceptions import KoronaError


def _phase() -> Phase:
    return Phase(
        id="p02-port_scan",
        kind="port_scan",
        name="Port scan",
        commands=[CommandSpec(id="p02-port_scan-cmd1", engine=EngineRef(name="nmap"))],
    )


def _artifact_paths(xml_path: Path) -> ArtifactPaths:
    base = str(xml_path.parent)
    return ArtifactPaths(
        phase_dir=base,
        stdout=f"{base}/nmap.stdout.txt",
        stderr=f"{base}/nmap.stderr.txt",
        argv_log=f"{base}/nmap.argv.txt",
        nmap_xml=str(xml_path),
        nmap_txt=f"{base}/nmap.txt",
        masscan_json=f"{base}/masscan.json",
        parsed_json=f"{base}/parsed.json",
    )


_MINIMAL_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.94">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <hostnames>
      <hostname name="host-a.lan" type="user"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed" reason="reset"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

_TWO_HOST_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/></port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="10.0.0.2" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/></port>
    </ports>
  </host>
</nmaprun>
"""

_OS_DETECT_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <os>
      <osmatch name="Linux 5.10" accuracy="98"/>
    </os>
  </host>
</nmaprun>
"""


def test_missing_xml_returns_empty_with_warning(tmp_path: Path):
    ap = _artifact_paths(tmp_path / "missing.xml")
    result = parse_output(ap, _phase())
    assert result.hosts == []
    assert len(result.warnings) == 1
    assert "not found" in result.warnings[0]


def test_parses_one_host_with_open_port(tmp_path: Path):
    xml = tmp_path / "nmap.xml"
    xml.write_text(_MINIMAL_XML)
    ap = _artifact_paths(xml)
    result = parse_output(ap, _phase())
    assert len(result.hosts) == 1
    host = result.hosts[0]
    assert host.address == "10.0.0.1"
    assert host.status == "up"
    assert host.hostnames == ["host-a.lan"]
    open_ports = [p for p in host.ports if p.state == "open"]
    assert len(open_ports) == 1
    assert open_ports[0].port == 22
    assert open_ports[0].proto == "tcp"
    assert open_ports[0].service == "ssh"
    assert open_ports[0].version is not None and "OpenSSH" in open_ports[0].version
    assert result.raw_artifact_paths == [str(xml)]


def test_parses_multiple_hosts(tmp_path: Path):
    xml = tmp_path / "nmap.xml"
    xml.write_text(_TWO_HOST_XML)
    ap = _artifact_paths(xml)
    result = parse_output(ap, _phase())
    assert len(result.hosts) == 2
    addrs = sorted(h.address for h in result.hosts)
    assert addrs == ["10.0.0.1", "10.0.0.2"]
    assert result.port_count == 2


def test_discovery_preserves_confirmed_host_totals_and_marks_hosts_confirmed(
    tmp_path: Path,
):
    xml = tmp_path / "nmap.xml"
    xml.write_text(
        "<?xml version='1.0'?>"
        "<nmaprun>"
        "<host><status state='up' reason='syn-ack'/>"
        "<address addr='10.0.0.1' addrtype='ipv4'/></host>"
        "<runstats><hosts up='5' down='249' total='254'/></runstats>"
        "</nmaprun>"
    )
    discovery = Phase(
        id="p01-discovery",
        kind="discovery",
        name="Discovery",
        commands=[CommandSpec(id="p01-discovery-cmd1", engine=EngineRef(name="nmap"))],
    )

    result = parse_output(_artifact_paths(xml), discovery)

    assert result.discovery_stats == DiscoveryStats(
        targeted_addresses=254,
        confirmed_responsive_hosts=5,
        confirmed_nonresponsive_hosts=249,
    )
    assert result.hosts[0].reachability == "confirmed"


def test_follow_on_nmap_phase_marks_reachability_assumed(tmp_path: Path):
    xml = tmp_path / "nmap.xml"
    xml.write_text(
        "<?xml version='1.0'?>"
        "<nmaprun><host><status state='up' reason='user-set'/>"
        "<address addr='10.0.0.1' addrtype='ipv4'/></host></nmaprun>"
    )

    result = parse_output(_artifact_paths(xml), _phase())

    assert result.discovery_stats is None
    assert result.hosts[0].reachability == "assumed"


def test_os_fingerprint_extracted(tmp_path: Path):
    xml = tmp_path / "nmap.xml"
    xml.write_text(_OS_DETECT_XML)
    ap = _artifact_paths(xml)
    result = parse_output(ap, _phase())
    assert len(result.hosts) == 1
    assert result.hosts[0].os_fingerprint == {"name": "Linux 5.10", "accuracy": "98"}


def test_malformed_xml_raises_koronaerror(tmp_path: Path):
    xml = tmp_path / "nmap.xml"
    xml.write_text("<nmaprun><host><not closed")
    ap = _artifact_paths(xml)
    with pytest.raises(KoronaError) as exc_info:
        parse_output(ap, _phase())
    assert "malformed" in str(exc_info.value)


def test_wrong_root_element_raises(tmp_path: Path):
    xml = tmp_path / "nmap.xml"
    xml.write_text("<?xml version='1.0'?><wrongroot/>")
    ap = _artifact_paths(xml)
    with pytest.raises(KoronaError) as exc_info:
        parse_output(ap, _phase())
    assert "expected 'nmaprun'" in str(exc_info.value)


def test_unresolved_outdir_token_raises(tmp_path: Path):
    ap = ArtifactPaths(
        phase_dir="{OUTDIR}/phase-01",
        stdout="{OUTDIR}/phase-01/nmap.stdout.txt",
        stderr="{OUTDIR}/phase-01/nmap.stderr.txt",
        argv_log="{OUTDIR}/phase-01/nmap.argv.txt",
        nmap_xml="{OUTDIR}/phase-01/nmap.xml",
        nmap_txt="{OUTDIR}/phase-01/nmap.txt",
        masscan_json="{OUTDIR}/phase-01/masscan.json",
        parsed_json="{OUTDIR}/phase-01/parsed.json",
    )
    with pytest.raises(KoronaError) as exc_info:
        parse_output(ap, _phase())
    assert "{OUTDIR}" in str(exc_info.value)


def test_host_without_address_is_skipped(tmp_path: Path):
    xml = tmp_path / "nmap.xml"
    xml.write_text(
        "<?xml version='1.0'?>"
        "<nmaprun>"
        "  <host><status state='up'/></host>"
        "  <host><status state='up'/><address addr='10.0.0.5' addrtype='ipv4'/></host>"
        "</nmaprun>"
    )
    ap = _artifact_paths(xml)
    result = parse_output(ap, _phase())
    assert len(result.hosts) == 1
    assert result.hosts[0].address == "10.0.0.5"
    assert any("missing" in w for w in result.warnings)
