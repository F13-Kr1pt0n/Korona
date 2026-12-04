"""Pure-function helpers that map ScanConfig fields to nmap argv flags.

Kept separate from ``command_builder.py`` so each helper can be unit
tested in isolation. Helpers return ``List[str]`` (possibly empty) and
never raise on optional fields.
"""

from __future__ import annotations

from korona.core.models.planning import ResolvedPorts, ResolvedTargets
from korona.core.models.scan import DiscoveryConfig, PerformanceConfig

# Mapping of safety level → nmap --version-intensity value (0..9).
_VERSION_INTENSITY: dict[str, int] = {
    "paranoid": 0,
    "safe": 2,
    "normal": 7,
    "aggressive": 8,
    "insane": 9,
}


def discovery_flags(disc: DiscoveryConfig) -> list[str]:
    """Translate discovery toggles into nmap host-discovery flags."""
    out: list[str] = []
    if disc.disable_arp_ping:
        out.append("--disable-arp-ping")
    if disc.disable_dns:
        out.append("-n")
    # ICMP / SYN / ACK pings: enable explicitly only if not disabled.
    if not disc.disable_icmp:
        out.append("-PE")
    out.extend(["-PS", "-PA"])
    return out


def performance_flags(perf: PerformanceConfig) -> list[str]:
    """Translate performance config into nmap timing/rate flags."""
    out: list[str] = [f"-T{perf.timing}"]
    if perf.min_rate is not None:
        out.append(f"--min-rate={perf.min_rate}")
    if perf.max_rate is not None:
        out.append(f"--max-rate={perf.max_rate}")
    if perf.scan_delay_ms is not None:
        out.append(f"--scan-delay={perf.scan_delay_ms}ms")
    if perf.max_scan_delay_ms is not None:
        out.append(f"--max-scan-delay={perf.max_scan_delay_ms}ms")
    if perf.min_parallelism is not None:
        out.append(f"--min-parallelism={perf.min_parallelism}")
    if perf.max_parallelism is not None:
        out.append(f"--max-parallelism={perf.max_parallelism}")
    if perf.initial_rtt_s is not None:
        out.append(f"--initial-rtt-timeout={perf.initial_rtt_s}s")
    if perf.min_rtt_s is not None:
        out.append(f"--min-rtt-timeout={perf.min_rtt_s}s")
    if perf.max_rtt_s is not None:
        out.append(f"--max-rtt-timeout={perf.max_rtt_s}s")
    if perf.randomize_hosts:
        out.append("--randomize-hosts")
    if perf.randomize_ports:
        out.append("-r")
    return out


def discovery_host_flags(disc: DiscoveryConfig) -> list[str]:
    """Host-level discovery flags (host-timeout, retries)."""
    out: list[str] = []
    if disc.host_timeout_s:
        out.append(f"--host-timeout={disc.host_timeout_s}s")
    if disc.max_retries is not None:
        out.append(f"--max-retries={disc.max_retries}")
    if disc.defeat_rst_ratelimit:
        out.append("--defeat-rst-ratelimit")
    return out


def port_spec(ports: ResolvedPorts, *, include_udp: bool) -> str:
    """Build the ``-p`` argument value (TCP only, or TCP+UDP combined)."""
    parts: list[str] = []
    if ports.tcp:
        parts.append("T:" + ",".join(str(p) for p in ports.tcp))
    if include_udp and ports.udp:
        parts.append("U:" + ",".join(str(p) for p in ports.udp))
    return ",".join(parts)


def output_flags(nmap_xml: str, nmap_txt: str) -> list[str]:
    """Always-on output flags (XML + normal)."""
    return ["-oX", nmap_xml, "-oN", nmap_txt]


def progress_flags() -> list[str]:
    return ["-vv", "--stats-every", "30s"]


def version_intensity_for_safety(safety: str) -> int:
    """Map a safety level name to ``--version-intensity`` 0..9."""
    return _VERSION_INTENSITY.get(safety, 7)


def target_args(targets: ResolvedTargets) -> list[str]:
    """Positional target arguments (IPv4 first, then IPv6 — both sorted)."""
    return list(targets.ipv4) + list(targets.ipv6)


def split_ports_for_phase(
    ports: ResolvedPorts,
    *,
    udp: bool,
) -> tuple[bool, bool]:
    """Decide whether to emit ``-sS`` (TCP) and/or ``-sU`` (UDP) flags."""
    has_tcp = bool(ports.tcp)
    has_udp = udp and bool(ports.udp)
    return has_tcp, has_udp


__all__ = [
    "discovery_flags",
    "discovery_host_flags",
    "performance_flags",
    "port_spec",
    "output_flags",
    "progress_flags",
    "version_intensity_for_safety",
    "target_args",
    "split_ports_for_phase",
]
