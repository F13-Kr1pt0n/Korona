"""Planning phase: turn flags + profiles into execution steps.

Resolve targets + excludes + allow/deny lists into a frozen ResolvedTargets.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterator
from pathlib import Path

from korona.core.models.planning import ResolvedTargets
from korona.core.models.target import TargetSpec
from korona.exceptions import (
    TargetCapExceeded,
    TargetExcludedError,
    TargetSyntaxError,
)


def _read_lines(path: Path) -> list[str]:
    """Read a file, returning non-empty, non-comment lines (stripped)."""
    out: list[str] = []
    text = path.read_text(encoding="utf-8")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Allow trailing inline comments
        if "#" in line:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
        out.append(line)
    return out


def _expand_range(token: str) -> Iterator[str] | None:
    """Expand 'A-B' IP range lazily. Returns None if token isn't a range.

    Validation (syntax, address family, ordering) is performed eagerly so bad
    ranges raise immediately, but the expansion itself is a generator so large
    ranges are never fully materialized before the caller's cap is applied.
    """
    if "-" not in token:
        return None
    left, right = token.split("-", 1)
    left = left.strip()
    right = right.strip()
    try:
        start = ipaddress.ip_address(left)
        end = ipaddress.ip_address(right)
    except ValueError as e:
        raise TargetSyntaxError(f"invalid IP range {token!r}: {e}") from e
    if type(start) is not type(end):
        raise TargetSyntaxError(
            f"invalid IP range {token!r}: address families differ"
        )
    if int(end) < int(start):
        raise TargetSyntaxError(
            f"invalid IP range {token!r}: end address precedes start"
        )
    cls = type(start)

    def _gen() -> Iterator[str]:
        for i in range(int(start), int(end) + 1):
            yield str(cls(i))

    return _gen()


def _resolve_hostname(host: str) -> list[str]:
    """Resolve a hostname to a list of IPs via stdlib socket."""
    try:
        _, _, addrs = socket.gethostbyname_ex(host)
    except (socket.gaierror, socket.herror, OSError) as e:
        raise TargetSyntaxError(f"could not resolve hostname {host!r}: {e}") from e
    if not addrs:
        raise TargetSyntaxError(f"could not resolve hostname {host!r}: no addresses")
    return addrs


def _iter_token(
    token: str, *, resolve_dns: bool, unresolved: list[str]
) -> Iterator[str]:
    """Lazily yield zero or more IP strings for a single raw token.

    CIDRs and ranges are expanded as generators so callers can apply a target
    cap mid-stream without materializing the full address space first.
    Hostnames are pushed to `unresolved` (and yield nothing) when
    resolve_dns=False.
    """
    token = token.strip()
    if not token:
        return

    # CIDR
    if "/" in token:
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError as e:
            raise TargetSyntaxError(f"invalid CIDR {token!r}: {e}") from e
        hosts = net.hosts()
        first = next(hosts, None)
        if first is None:
            # /32 (and historically /31) yield no usable hosts; scan the net.
            yield str(net.network_address)
            return
        yield str(first)
        for host in hosts:
            yield str(host)
        return

    # Range
    ranged = _expand_range(token)
    if ranged is not None:
        yield from ranged
        return

    # Single IP
    try:
        ip = ipaddress.ip_address(token)
    except ValueError:
        pass
    else:
        yield str(ip)
        return

    # Hostname
    if not resolve_dns:
        unresolved.append(token)
        return
    yield from _resolve_hostname(token)


def _classify_token(
    token: str, *, resolve_dns: bool, unresolved: list[str]
) -> list[str]:
    """Eager list form of :func:`_iter_token` for bounded exclude/allow lists."""
    return list(_iter_token(token, resolve_dns=resolve_dns, unresolved=unresolved))


def _gather_inputs(spec: TargetSpec) -> list[str]:
    raw: list[str] = []
    for t in spec.targets:
        t = t.strip() if t else ""
        if not t:
            continue
        if t.startswith("@"):
            path = Path(t[1:])
            if not path.exists():
                raise TargetSyntaxError(f"@file target not found: {path}")
            raw.extend(_read_lines(path))
        else:
            raw.append(t)
    if spec.target_file is not None:
        path = Path(spec.target_file)
        if not path.exists():
            raise TargetSyntaxError(f"target_file not found: {path}")
        raw.extend(_read_lines(path))
    return raw


def _gather_excludes(spec: TargetSpec) -> set[str]:
    excludes: set[str] = set()
    tokens: list[str] = [t.strip() for t in spec.exclude if t and t.strip()]
    if spec.exclude_file is not None:
        path = Path(spec.exclude_file)
        if not path.exists():
            raise TargetSyntaxError(f"exclude_file not found: {path}")
        tokens.extend(_read_lines(path))
    if spec.blacklist is not None:
        path = Path(spec.blacklist)
        if not path.exists():
            raise TargetSyntaxError(f"blacklist not found: {path}")
        tokens.extend(_read_lines(path))

    sink: list[str] = []
    for tok in tokens:
        for ip in _classify_token(tok, resolve_dns=True, unresolved=sink):
            excludes.add(ip)
    return excludes


def _load_whitelist(spec: TargetSpec) -> set[str] | None:
    if spec.whitelist is None:
        return None
    path = Path(spec.whitelist)
    if not path.exists():
        raise TargetSyntaxError(f"whitelist not found: {path}")
    allowed: set[str] = set()
    sink: list[str] = []
    for tok in _read_lines(path):
        for ip in _classify_token(tok, resolve_dns=True, unresolved=sink):
            allowed.add(ip)
    return allowed


def resolve_targets(spec: TargetSpec, *, resolve_dns: bool = True) -> ResolvedTargets:
    """Expand raw target inputs into a frozen ResolvedTargets.

    See module docstring / P2-T01 contract for full semantics.
    """
    raw_inputs = _gather_inputs(spec)
    if not raw_inputs:
        return ResolvedTargets()

    # max_targets caps the *expanded* host count, not the raw token count, so a
    # single broad CIDR/range cannot silently explode past the approved scope.
    # Enforcement is streamed: we stop as soon as expansion crosses the cap so
    # huge (especially IPv6) CIDRs are rejected without being materialized.
    cap = int(spec.max_targets)
    unresolved: list[str] = []
    expanded: list[str] = []
    count = 0
    for token in raw_inputs:
        for addr in _iter_token(token, resolve_dns=resolve_dns, unresolved=unresolved):
            count += 1
            if count > cap:
                raise TargetCapExceeded(
                    f"expanded target count exceeds max_targets={cap}; "
                    "narrow the scope (smaller CIDR/range) or raise --max-targets"
                )
            expanded.append(addr)

    excludes = _gather_excludes(spec)
    whitelist = _load_whitelist(spec)

    ipv4: set[str] = set()
    ipv6: set[str] = set()
    had_any = bool(expanded)

    for addr in expanded:
        if addr in excludes:
            continue
        if whitelist is not None and addr not in whitelist:
            continue
        try:
            obj = ipaddress.ip_address(addr)
        except ValueError as e:  # pragma: no cover - defensive
            raise TargetSyntaxError(f"resolver produced invalid address {addr!r}: {e}") from e
        if isinstance(obj, ipaddress.IPv4Address):
            ipv4.add(str(obj))
        else:
            ipv6.add(str(obj))

    if had_any and not ipv4 and not ipv6 and not unresolved and excludes:
        # Everything was filtered by the blacklist.
        raise TargetExcludedError(
            "all input targets were removed by exclude/blacklist rules"
        )

    return ResolvedTargets(
        ipv4=tuple(sorted(ipv4, key=lambda s: ipaddress.IPv4Address(s))),
        ipv6=tuple(sorted(ipv6, key=lambda s: ipaddress.IPv6Address(s))),
        unresolved=tuple(sorted(set(unresolved))),
    )
