"""Pure helpers mapping ScanConfig fields to masscan argv flags."""

from __future__ import annotations

from korona.core.models.planning import ResolvedPorts, ResolvedTargets
from korona.core.models.scan import PerformanceConfig

# Tiny port set used when masscan is asked to perform discovery (it has
# no native ping mode). A response to either port means the host exists.
DISCOVERY_PORTS: tuple[int, ...] = (80, 443, 22)

# Default packet rate when neither max_rate nor masscan_rate is set.
DEFAULT_RATE: int = 1000


def resolve_rate(perf: PerformanceConfig) -> int:
    """Pick the effective ``--rate`` value with consistent precedence.

    Precedence: ``masscan_rate`` > ``max_rate`` > ``DEFAULT_RATE``.
    """
    if perf.masscan_rate is not None:
        return perf.masscan_rate
    if perf.max_rate is not None:
        return perf.max_rate
    return DEFAULT_RATE


def port_arg(ports: ResolvedPorts, *, include_udp: bool) -> str:
    """Render the ``-p`` argument for masscan.

    masscan uses a flat comma list with ``U:`` prefix for UDP ports.
    """
    parts: list[str] = []
    if ports.tcp:
        parts.append(",".join(str(p) for p in ports.tcp))
    if include_udp and ports.udp:
        parts.append("U:" + ",".join(str(p) for p in ports.udp))
    return ",".join(parts)


def discovery_port_arg() -> str:
    return ",".join(str(p) for p in DISCOVERY_PORTS)


def target_args(targets: ResolvedTargets) -> list[str]:
    """Positional target arguments. masscan accepts the same forms as nmap."""
    return list(targets.ipv4) + list(targets.ipv6)


__all__ = [
    "DISCOVERY_PORTS",
    "DEFAULT_RATE",
    "resolve_rate",
    "port_arg",
    "discovery_port_arg",
    "target_args",
]
