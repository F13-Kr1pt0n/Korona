"""Canonical duplicate-host coalescing (F-013).

Multi-phase scans store one ``parsed_hosts`` row per (phase, address), so
the same host can appear several times in a run with disjoint port sets.
Address-keyed reducers (inventory rebuild, diff engine) would otherwise let
a later row clobber an earlier one and silently drop ports.

:func:`coalesce_hosts` merges those rows into a single :class:`ParsedHost`
per normalized address with the union of their ports, preserving the best
available host metadata deterministically. It is a pure read-path helper:
persistence and per-phase summaries are computed elsewhere and unaffected.
"""

from __future__ import annotations

from collections import OrderedDict

from korona.core.models.results import ParsedHost, ParsedPort, Reachability
from korona.utils.canonical import canonical_json


def _port_key(port: ParsedPort) -> tuple[int, str]:
    return (port.port, port.proto.lower())


def _port_richness(port: ParsedPort) -> int:
    """Count populated optional fields; richer rows win on (port, proto) ties."""
    return sum(
        1 for value in (port.service, port.version, port.banner) if value
    )


def _merge_ports(ports: list[ParsedPort]) -> list[ParsedPort]:
    """Union ports by (port, proto); keep the richest entry per key."""
    best: dict[tuple[int, str], ParsedPort] = {}
    for port in ports:
        key = _port_key(port)
        current = best.get(key)
        if current is None:
            best[key] = port
            continue
        # Prefer the richer row; break ties deterministically by canonical form
        # so the result never depends on input ordering.
        cand = (_port_richness(port), canonical_json(port.model_dump(mode="json")))
        held = (_port_richness(current), canonical_json(current.model_dump(mode="json")))
        if cand > held:
            best[key] = port
    return sorted(best.values(), key=_port_key)


def _merge_hostnames(hosts: list[ParsedHost]) -> list[str]:
    """Union hostnames, de-duplicating case-insensitively, sorted for determinism.

    When two spellings differ only by case, keep the lexicographically smallest
    original spelling so the output does not depend on input order.
    """
    seen: dict[str, str] = {}
    for host in hosts:
        for name in host.hostnames:
            key = name.lower()
            current = seen.get(key)
            if current is None or name < current:
                seen[key] = name
    return [seen[key] for key in sorted(seen)]


def _merge_status(hosts: list[ParsedHost]) -> str:
    """Prefer ``up`` if any row reports it, else the lexicographically first."""
    statuses = {h.status for h in hosts if h.status}
    if "up" in statuses:
        return "up"
    return sorted(statuses)[0] if statuses else "up"


def _merge_reachability(hosts: list[ParsedHost]) -> Reachability:
    """Keep confirmed evidence distinct from a later assumed-up observation."""
    if any(host.reachability == "confirmed" for host in hosts):
        return "confirmed"
    return "assumed"


def _merge_os_fingerprint(hosts: list[ParsedHost]) -> dict[str, str] | None:
    """Pick the fingerprint with the most fields; tie-break canonically."""
    candidates = [h.os_fingerprint for h in hosts if h.os_fingerprint]
    if not candidates:
        return None
    return max(candidates, key=lambda fp: (len(fp), canonical_json(fp)))


def _merge_group(hosts: list[ParsedHost]) -> ParsedHost:
    # Deterministic display address: the lexicographically smallest spelling
    # among rows that share a normalized address (they differ only by case).
    address = min(h.address for h in hosts)
    ports: list[ParsedPort] = []
    for host in hosts:
        ports.extend(host.ports)
    return ParsedHost(
        address=address,
        status=_merge_status(hosts),
        reachability=_merge_reachability(hosts),
        hostnames=_merge_hostnames(hosts),
        ports=_merge_ports(ports),
        os_fingerprint=_merge_os_fingerprint(hosts),
    )


def coalesce_hosts(hosts: list[ParsedHost]) -> list[ParsedHost]:
    """Merge duplicate-address hosts into one record each, sorted by address.

    Idempotent: a list that is already unique-by-address round-trips with its
    ports re-sorted but otherwise unchanged. Address comparison is
    case-insensitive so ``10.0.0.1`` and ``10.0.0.1`` collapse together.
    """
    groups: OrderedDict[str, list[ParsedHost]] = OrderedDict()
    for host in hosts:
        groups.setdefault(host.address.lower(), []).append(host)
    merged = [_merge_group(group) for group in groups.values()]
    merged.sort(key=lambda h: h.address.lower())
    return merged


__all__ = ["coalesce_hosts"]
