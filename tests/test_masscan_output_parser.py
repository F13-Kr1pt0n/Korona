"""Tests for engines.masscan.output_parser (P3-T04)."""

from __future__ import annotations

from pathlib import Path

import pytest

from korona.core.execution.paths import ArtifactPaths
from korona.core.models.engine import CommandSpec, EngineRef
from korona.core.models.scan import Phase
from korona.engines.masscan.output_parser import parse_output
from korona.exceptions import KoronaError


def _phase() -> Phase:
    return Phase(
        id="p02-port_scan",
        kind="port_scan",
        name="Port scan",
        commands=[CommandSpec(id="p02-port_scan-cmd1", engine=EngineRef(name="masscan"))],
    )


def _artifact_paths(json_path: Path) -> ArtifactPaths:
    base = str(json_path.parent)
    return ArtifactPaths(
        phase_dir=base,
        stdout=f"{base}/masscan.stdout.txt",
        stderr=f"{base}/masscan.stderr.txt",
        argv_log=f"{base}/masscan.argv.txt",
        nmap_xml=f"{base}/nmap.xml",
        nmap_txt=f"{base}/nmap.txt",
        masscan_json=str(json_path),
        parsed_json=f"{base}/parsed.json",
    )


_CLEAN_ARRAY = """[
{"ip": "10.0.0.1", "timestamp": "1700000000", "ports": [
  {"port": 22, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}
]},
{"ip": "10.0.0.2", "timestamp": "1700000001", "ports": [
  {"port": 80, "proto": "tcp", "status": "open"},
  {"port": 443, "proto": "tcp", "status": "open"}
]}
]
"""

# masscan's trailing-comma quirk: an extra comma before the closing bracket.
_TRAILING_COMMA = """[
{"ip": "10.0.0.1", "ports": [{"port": 22, "proto": "tcp", "status": "open"}]},
]
"""

_JSON_LINES = """{"ip": "10.0.0.1", "ports": [{"port": 22, "proto": "tcp", "status": "open"}]}
{"ip": "10.0.0.2", "ports": [{"port": 80, "proto": "tcp", "status": "open"}]}
"""

_PER_PORT_RECORDS = """[
{"ip": "10.0.0.1", "port": 22, "proto": "tcp", "status": "open"},
{"ip": "10.0.0.1", "port": 80, "proto": "tcp", "status": "open"}
]
"""

_BANNER_RECORD = """[
{"ip": "10.0.0.1", "ports": [
  {"port": 22, "proto": "tcp", "status": "open", "banner": "SSH-2.0-OpenSSH_9.6"}
]}
]
"""


def test_missing_file_returns_empty_with_warning(tmp_path: Path):
    ap = _artifact_paths(tmp_path / "missing.json")
    result = parse_output(ap, _phase())
    assert result.hosts == []
    assert any("not found" in w for w in result.warnings)


def test_empty_file_returns_empty_with_warning(tmp_path: Path):
    json_path = tmp_path / "empty.json"
    json_path.write_text("")
    ap = _artifact_paths(json_path)
    result = parse_output(ap, _phase())
    assert result.hosts == []
    assert any("empty" in w for w in result.warnings)


def test_parses_clean_array(tmp_path: Path):
    json_path = tmp_path / "out.json"
    json_path.write_text(_CLEAN_ARRAY)
    ap = _artifact_paths(json_path)
    result = parse_output(ap, _phase())
    assert len(result.hosts) == 2
    addrs = sorted(h.address for h in result.hosts)
    assert addrs == ["10.0.0.1", "10.0.0.2"]
    h2 = next(h for h in result.hosts if h.address == "10.0.0.2")
    assert sorted(p.port for p in h2.ports) == [80, 443]


def test_handles_trailing_comma_quirk(tmp_path: Path):
    json_path = tmp_path / "out.json"
    json_path.write_text(_TRAILING_COMMA)
    ap = _artifact_paths(json_path)
    result = parse_output(ap, _phase())
    assert len(result.hosts) == 1
    assert result.hosts[0].address == "10.0.0.1"


def test_parses_json_lines(tmp_path: Path):
    json_path = tmp_path / "out.json"
    json_path.write_text(_JSON_LINES)
    ap = _artifact_paths(json_path)
    result = parse_output(ap, _phase())
    assert len(result.hosts) == 2


def test_per_port_records_coalesce_by_ip(tmp_path: Path):
    json_path = tmp_path / "out.json"
    json_path.write_text(_PER_PORT_RECORDS)
    ap = _artifact_paths(json_path)
    result = parse_output(ap, _phase())
    assert len(result.hosts) == 1
    host = result.hosts[0]
    assert host.address == "10.0.0.1"
    assert sorted(p.port for p in host.ports) == [22, 80]


def test_banner_captured(tmp_path: Path):
    json_path = tmp_path / "out.json"
    json_path.write_text(_BANNER_RECORD)
    ap = _artifact_paths(json_path)
    result = parse_output(ap, _phase())
    port = result.hosts[0].ports[0]
    assert port.banner is not None and "OpenSSH" in port.banner


def test_malformed_unrecoverable_raises(tmp_path: Path):
    json_path = tmp_path / "out.json"
    json_path.write_text("not json at all { ] [")
    ap = _artifact_paths(json_path)
    with pytest.raises(KoronaError) as exc_info:
        parse_output(ap, _phase())
    assert "malformed" in str(exc_info.value)


def test_unresolved_outdir_token_raises():
    ap = ArtifactPaths(
        phase_dir="{OUTDIR}/phase-02",
        stdout="{OUTDIR}/phase-02/masscan.stdout.txt",
        stderr="{OUTDIR}/phase-02/masscan.stderr.txt",
        argv_log="{OUTDIR}/phase-02/masscan.argv.txt",
        nmap_xml="{OUTDIR}/phase-02/nmap.xml",
        nmap_txt="{OUTDIR}/phase-02/nmap.txt",
        masscan_json="{OUTDIR}/phase-02/masscan.json",
        parsed_json="{OUTDIR}/phase-02/parsed.json",
    )
    with pytest.raises(KoronaError) as exc_info:
        parse_output(ap, _phase())
    assert "{OUTDIR}" in str(exc_info.value)


def test_duplicate_port_records_deduplicated(tmp_path: Path):
    json_path = tmp_path / "out.json"
    json_path.write_text("""[
{"ip": "10.0.0.1", "port": 22, "proto": "tcp", "status": "open"},
{"ip": "10.0.0.1", "port": 22, "proto": "tcp", "status": "open"}
]
""")
    ap = _artifact_paths(json_path)
    result = parse_output(ap, _phase())
    assert len(result.hosts) == 1
    assert len(result.hosts[0].ports) == 1
