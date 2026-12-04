"""Pure baseline-diff engine.

`diff_runs` is a deterministic, side-effect-free transform from two
``list[ParsedHost]`` snapshots into a :class:`RunDiff`. No I/O, no DB,
no logging — callers handle persistence and presentation.
"""

from __future__ import annotations

from korona.core.coalesce import coalesce_hosts
from korona.core.diff.models import HostDiff, PortChange, RunDiff
from korona.core.models.results import ParsedHost, ParsedPort


def _host_key(host: ParsedHost) -> str:
    return host.address.lower()


def _port_key(port: ParsedPort) -> tuple[int, str]:
    return (port.port, port.proto.lower())


def _port_attrs_differ(before: ParsedPort, after: ParsedPort) -> bool:
    """Return True iff any of state/service/version/banner differ."""
    return (
        before.state != after.state
        or before.service != after.service
        or before.version != after.version
        or before.banner != after.banner
    )


def _hostnames_differ(before: list[str], after: list[str]) -> bool:
    """Compare hostnames as case-insensitive sets (order-insensitive)."""
    return {h.lower() for h in before} != {h.lower() for h in after}


def _build_added_host_diff(host: ParsedHost) -> HostDiff:
    changes = [
        PortChange(port=p.port, proto=p.proto, kind="added", after=p)
        for p in host.ports
    ]
    changes.sort(key=lambda c: (c.port, c.proto.lower()))
    return HostDiff(address=host.address, kind="added", port_changes=changes)


def _build_removed_host_diff(host: ParsedHost) -> HostDiff:
    changes = [
        PortChange(port=p.port, proto=p.proto, kind="removed", before=p)
        for p in host.ports
    ]
    changes.sort(key=lambda c: (c.port, c.proto.lower()))
    return HostDiff(address=host.address, kind="removed", port_changes=changes)


def _diff_ports(
    baseline_ports: list[ParsedPort], current_ports: list[ParsedPort]
) -> list[PortChange]:
    baseline_map: dict[tuple[int, str], ParsedPort] = {
        _port_key(p): p for p in baseline_ports
    }
    current_map: dict[tuple[int, str], ParsedPort] = {
        _port_key(p): p for p in current_ports
    }

    changes: list[PortChange] = []

    for key, cur in current_map.items():
        base = baseline_map.get(key)
        if base is None:
            changes.append(
                PortChange(port=cur.port, proto=cur.proto, kind="added", after=cur)
            )
        elif _port_attrs_differ(base, cur):
            changes.append(
                PortChange(
                    port=cur.port,
                    proto=cur.proto,
                    kind="changed",
                    before=base,
                    after=cur,
                )
            )

    for key, base in baseline_map.items():
        if key not in current_map:
            changes.append(
                PortChange(
                    port=base.port, proto=base.proto, kind="removed", before=base
                )
            )

    changes.sort(key=lambda c: (c.port, c.proto.lower()))
    return changes


def _diff_changed_host(
    baseline: ParsedHost, current: ParsedHost
) -> HostDiff | None:
    """Return a HostDiff if the host changed, else None."""
    port_changes = _diff_ports(list(baseline.ports), list(current.ports))
    host_level_changed = (
        baseline.status != current.status
        or _hostnames_differ(list(baseline.hostnames), list(current.hostnames))
        or baseline.os_fingerprint != current.os_fingerprint
    )
    if not port_changes and not host_level_changed:
        return None
    return HostDiff(
        address=current.address, kind="changed", port_changes=port_changes
    )


def diff_runs(
    *,
    baseline_run_id: str,
    current_run_id: str,
    scan_id: str,
    baseline_hosts: list[ParsedHost],
    current_hosts: list[ParsedHost],
) -> RunDiff:
    """Compare two host lists and produce a RunDiff. Pure function — no I/O."""
    if not scan_id:
        raise ValueError("scan_id must not be empty")
    if not baseline_run_id:
        raise ValueError("baseline_run_id must not be empty")
    if not current_run_id:
        raise ValueError("current_run_id must not be empty")
    if baseline_run_id == current_run_id:
        raise ValueError("baseline and current run ids must differ")

    baseline_map: dict[str, ParsedHost] = {
        _host_key(h): h for h in coalesce_hosts(baseline_hosts)
    }
    current_map: dict[str, ParsedHost] = {
        _host_key(h): h for h in coalesce_hosts(current_hosts)
    }

    added: list[HostDiff] = []
    removed: list[HostDiff] = []
    changed: list[HostDiff] = []

    for key, cur in current_map.items():
        base = baseline_map.get(key)
        if base is None:
            added.append(_build_added_host_diff(cur))
        else:
            host_diff = _diff_changed_host(base, cur)
            if host_diff is not None:
                changed.append(host_diff)

    for key, base in baseline_map.items():
        if key not in current_map:
            removed.append(_build_removed_host_diff(base))

    added.sort(key=lambda h: h.address.lower())
    removed.sort(key=lambda h: h.address.lower())
    changed.sort(key=lambda h: h.address.lower())

    return RunDiff(
        baseline_run_id=baseline_run_id,
        current_run_id=current_run_id,
        scan_id=scan_id,
        hosts_added=added,
        hosts_removed=removed,
        hosts_changed=changed,
    )


__all__ = ["diff_runs"]
