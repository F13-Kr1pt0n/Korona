"""Parse nmap XML output into a ParsedPhaseResult.

P3-T02. Uses stdlib ``xml.etree.ElementTree`` only — no lxml dep. The
parser is permissive on missing files (returns empty result + warning)
and strict on malformed XML (raises ``KoronaError`` with a hint).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from defusedxml import ElementTree as ET

from korona.core.execution.paths import OUTDIR_TOKEN, ArtifactPaths
from korona.core.models.results import (
    DiscoveryStats,
    ParsedHost,
    ParsedPhaseResult,
    ParsedPort,
    Reachability,
)
from korona.core.models.scan import Phase
from korona.exceptions import KoronaError


def parse_output(artifact_paths: ArtifactPaths, phase: Phase) -> ParsedPhaseResult:
    """Parse ``nmap.xml`` referenced by ``artifact_paths``."""
    xml_path = Path(artifact_paths.nmap_xml)

    # Templated paths (still containing {OUTDIR}) can't be parsed directly;
    # the orchestrator substitutes before calling. Fail early with a clear
    # message rather than trying to open a path containing literal "{".
    if OUTDIR_TOKEN in str(xml_path):
        raise KoronaError(
            f"parse_output called with unresolved {OUTDIR_TOKEN} token in "
            f"nmap_xml path; substitute the run outdir first"
        )

    if not xml_path.exists():
        return ParsedPhaseResult(
            hosts=[],
            raw_artifact_paths=[],
            warnings=[f"nmap xml not found: {xml_path}"],
        )

    try:
        tree = ET.parse(xml_path)
    except ET.ParseError as exc:
        raise KoronaError(
            f"malformed nmap xml at {xml_path}: {exc}; hint: check that "
            f"nmap completed without crashing"
        ) from exc

    root = tree.getroot()
    if root.tag != "nmaprun":
        raise KoronaError(
            f"unexpected nmap xml root element {root.tag!r} at {xml_path}; "
            f"expected 'nmaprun'"
        )

    warnings: list[str] = []
    hosts: list[ParsedHost] = []
    reachability: Reachability = (
        "confirmed" if phase.kind == "discovery" else "assumed"
    )
    for host_elem in root.findall("host"):
        host = _parse_host(host_elem, warnings, reachability=reachability)
        if host is not None:
            hosts.append(host)

    return ParsedPhaseResult(
        hosts=hosts,
        raw_artifact_paths=[str(xml_path)],
        warnings=warnings,
        discovery_stats=(
            _parse_discovery_stats(root, warnings)
            if phase.kind == "discovery"
            else None
        ),
    )


def _parse_host(
    elem: Any,
    warnings: list[str],
    *,
    reachability: Reachability,
) -> ParsedHost | None:
    address = _primary_address(elem)
    if address is None:
        warnings.append("host element missing <address>; skipped")
        return None

    status_elem = elem.find("status")
    status = status_elem.get("state", "unknown") if status_elem is not None else "unknown"

    hostnames: list[str] = []
    for hn in elem.findall("hostnames/hostname"):
        name = hn.get("name")
        if name:
            hostnames.append(name)

    ports: list[ParsedPort] = []
    for port_elem in elem.findall("ports/port"):
        port = _parse_port(port_elem)
        if port is not None:
            ports.append(port)

    os_fp = _parse_os(elem)

    return ParsedHost(
        address=address,
        status=status,
        reachability=reachability,
        hostnames=hostnames,
        ports=ports,
        os_fingerprint=os_fp,
    )


def _parse_discovery_stats(root: Any, warnings: list[str]) -> DiscoveryStats | None:
    hosts = root.find("runstats/hosts")
    if hosts is None:
        return None
    try:
        targeted_addresses = int(hosts.attrib["total"])
        confirmed_responsive_hosts = int(hosts.attrib["up"])
        confirmed_nonresponsive_hosts = int(hosts.attrib["down"])
    except (KeyError, TypeError, ValueError):
        warnings.append("nmap discovery host totals malformed; omitted")
        return None
    if (
        targeted_addresses < 0
        or confirmed_responsive_hosts < 0
        or confirmed_nonresponsive_hosts < 0
        or confirmed_responsive_hosts + confirmed_nonresponsive_hosts != targeted_addresses
    ):
        warnings.append("nmap discovery host totals inconsistent; omitted")
        return None
    return DiscoveryStats(
        targeted_addresses=targeted_addresses,
        confirmed_responsive_hosts=confirmed_responsive_hosts,
        confirmed_nonresponsive_hosts=confirmed_nonresponsive_hosts,
    )


def _primary_address(elem: Any) -> str | None:
    addrs = elem.findall("address")
    for kind in ("ipv4", "ipv6", "mac"):
        for a in addrs:
            if a.get("addrtype") == kind:
                addr = a.get("addr")
                if addr:
                    return addr
    return None


def _parse_port(elem: Any) -> ParsedPort | None:
    port_attr = elem.get("portid")
    proto = elem.get("protocol", "tcp")
    if port_attr is None:
        return None
    try:
        port_num = int(port_attr)
    except ValueError:
        return None

    state_elem = elem.find("state")
    state = state_elem.get("state", "unknown") if state_elem is not None else "unknown"

    service_elem = elem.find("service")
    service = service_elem.get("name") if service_elem is not None else None
    version_parts: list[str] = []
    if service_elem is not None:
        for key in ("product", "version", "extrainfo"):
            value = service_elem.get(key)
            if value:
                version_parts.append(value)
    version = " ".join(version_parts) if version_parts else None

    banner = None
    script_elem = elem.find("script[@id='banner']")
    if script_elem is not None:
        banner = script_elem.get("output")

    return ParsedPort(
        port=port_num,
        proto=proto,
        state=state,
        service=service,
        version=version,
        banner=banner,
    )


def _parse_os(elem: Any) -> dict[str, str] | None:
    os_elem = elem.find("os")
    if os_elem is None:
        return None
    best = os_elem.find("osmatch")
    if best is None:
        return None
    name = best.get("name")
    accuracy = best.get("accuracy")
    if not name:
        return None
    out: dict[str, str] = {"name": name}
    if accuracy:
        out["accuracy"] = accuracy
    return out


__all__ = ["parse_output"]
