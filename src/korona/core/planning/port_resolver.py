"""Planning phase: turn flags + profiles into execution steps.

Expand port specs + presets + filters into a frozen ResolvedPorts.

Port-selection precedence (F-005), applied in this fixed order:

1. base ports from ``ports_preset`` (skipped when explicit ``ports`` given)
2. generic ``ports`` (TCP, plus UDP when ``udp`` is set)
3. per-protocol lists (``tcp_ports`` / ``udp_ports`` / ``sctp_ports``)
4. ``top_ports`` override (replaces the TCP set with the top-N built-ins)
5. ``only_ports`` intersection — a final filter
6. ``exclude_ports`` subtraction — a final filter

``only_ports`` and ``exclude_ports`` are final filters: they are applied
after ``top_ports`` and cannot be undone by it.
"""

from __future__ import annotations

from korona.core.models.planning import ResolvedPorts
from korona.core.models.scan import PortsSpec
from korona.exceptions import PortRangeError, UnknownPresetError
from korona.spec.presets import expand_ports_preset

# Built-in top-100 TCP ports (most-common, ordered by popularity).
# Used as a fallback for spec.top_ports; we never shell out to nmap.
_TOP_100_TCP: tuple[int, ...] = (
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139,
    143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
    1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001,
    10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554,
    26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646,
    5000, 5631, 631, 49153, 8081, 2049, 88, 79, 5800, 106,
    2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543,
    544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009,
    7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051,
    6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37,
)


def _parse_port_list(text: str) -> set[int]:
    """Parse "22,80,1-1024,3389" into a set of ints.

    Raises PortRangeError on malformed input. The error message includes
    the offending substring so callers can surface it to users.
    """
    if text is None:
        return set()
    raw = text.strip()
    if not raw:
        return set()

    out: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            lo_str, _, hi_str = token.partition("-")
            lo_str = lo_str.strip()
            hi_str = hi_str.strip()
            if not lo_str or not hi_str:
                raise PortRangeError(f"Malformed port range: {token!r}")
            try:
                lo = int(lo_str)
                hi = int(hi_str)
            except ValueError as exc:
                raise PortRangeError(f"Malformed port range: {token!r}") from exc
            if lo < 1 or hi < 1 or lo > 65535 or hi > 65535:
                raise PortRangeError(f"Port out of range in {token!r}")
            if lo > hi:
                raise PortRangeError(f"Invalid range (start > end): {token!r}")
            out.update(range(lo, hi + 1))
        else:
            try:
                port = int(token)
            except ValueError as exc:
                raise PortRangeError(f"Malformed port: {token!r}") from exc
            if port < 1 or port > 65535:
                raise PortRangeError(f"Port out of range: {token!r}")
            out.add(port)
    return out


def _maybe_parse(text: str | None) -> set[int]:
    if text is None:
        return set()
    return _parse_port_list(text)


def resolve_ports(spec: PortsSpec) -> ResolvedPorts:
    """Expand a PortsSpec into a frozen ResolvedPorts (TCP/UDP/SCTP)."""
    tcp: set[int] = set()
    udp: set[int] = set()
    sctp: set[int] = set()

    # 1) Preset expansion — skipped when explicit ports override is supplied.
    if spec.ports_preset and not spec.ports:
        try:
            preset_tcp, preset_udp = expand_ports_preset(spec.ports_preset)
        except ValueError as exc:
            raise UnknownPresetError(str(exc)) from exc
        tcp |= preset_tcp
        udp |= preset_udp

    # 2) Generic --ports (TCP, and UDP if spec.udp).
    if spec.ports:
        generic = _parse_port_list(spec.ports)
        tcp |= generic
        if spec.udp:
            udp |= generic

    # 3) Per-protocol lists.
    if spec.tcp_ports:
        tcp |= _parse_port_list(spec.tcp_ports)
    if spec.udp_ports:
        udp |= _parse_port_list(spec.udp_ports)
    if spec.sctp_ports:
        sctp |= _parse_port_list(spec.sctp_ports)

    # 4) top_ports override for TCP. Clamp to the built-in table.
    #    Runs before the only_ports/exclude_ports filters so those filters
    #    remain authoritative and cannot be undone by top_ports.
    if spec.top_ports is not None and spec.top_ports > 0:
        n = min(spec.top_ports, len(_TOP_100_TCP))
        tcp = set(_TOP_100_TCP[:n])

    # 5) only_ports filter (intersect) — final filter, applied last.
    if spec.only_ports:
        only = _parse_port_list(spec.only_ports)
        tcp &= only
        udp &= only
        sctp &= only

    # 6) exclude_ports filter (drop) — final filter, applied last.
    if spec.exclude_ports:
        drop = _parse_port_list(spec.exclude_ports)
        tcp -= drop
        udp -= drop
        sctp -= drop

    return ResolvedPorts(
        tcp=tuple(sorted(tcp)),
        udp=tuple(sorted(udp)),
        sctp=tuple(sorted(sctp)),
    )
