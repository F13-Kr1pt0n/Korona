"""Build nmap argv from a Phase + ScanConfig + resolved targets/ports.

P3-T01. Each Phase becomes one nmap invocation. Output paths embed the
literal ``{OUTDIR}`` token; the orchestrator substitutes the real path
at exec time.

Per-phase scan-type matrix
--------------------------
* ``discovery``    → ``-sn`` (no port scan), with ping flags.
* ``port_scan``    → ``-sS`` (root) or ``-sT`` (non-root); ``-sU`` added
                     when UDP ports are configured.
* ``service_enum`` → ``-sV`` with ``--version-intensity`` from safety.
* ``os_detect``    → ``-O``.
* ``scripts``      → ``--script=default,safe``.
* ``enrichment`` / ``reporting`` → empty argv (caller skips).
"""

from __future__ import annotations

from korona.core.execution.capabilities import has_raw_socket
from korona.core.execution.paths import ArtifactPaths
from korona.core.models.engine import EngineRef
from korona.core.models.planning import ResolvedPorts, ResolvedTargets
from korona.core.models.scan import Phase, ScanConfig
from korona.engines.nmap import mapping

_PHASES_WITHOUT_ARGV = {"enrichment", "reporting"}


def build_argv(
    phase: Phase,
    config: ScanConfig,
    targets: ResolvedTargets,
    ports: ResolvedPorts,
    engine_ref: EngineRef,
    artifact_paths: ArtifactPaths,
) -> list[str]:
    """Build a complete nmap argv for ``phase``.

    Returns ``[]`` for phases that nmap does not execute (enrichment,
    reporting).
    """
    if phase.kind in _PHASES_WITHOUT_ARGV:
        return []

    argv: list[str] = [engine_ref.path or "nmap"]

    # Scan-type flags first; they are the most-important read in the audit log.
    argv.extend(_scan_type_flags(phase.kind, ports, udp_enabled=config.ports.udp))

    if phase.kind == "discovery":
        argv.extend(mapping.discovery_flags(config.discovery))
    else:
        # Non-discovery phases skip ping; discovery already happened.
        argv.append("-Pn")
        if config.discovery.disable_dns:
            argv.append("-n")

    argv.extend(mapping.performance_flags(config.performance))
    argv.extend(mapping.discovery_host_flags(config.discovery))

    if phase.kind == "service_enum":
        argv.extend(_version_intensity_flags())

    if phase.kind == "scripts":
        argv.append("--script=default,safe")

    if phase.kind != "discovery":
        port_arg = mapping.port_spec(ports, include_udp=config.ports.udp)
        if port_arg:
            argv.extend(["-p", port_arg])

    argv.extend(mapping.progress_flags())
    argv.extend(mapping.output_flags(artifact_paths.nmap_xml, artifact_paths.nmap_txt))
    argv.extend(mapping.target_args(targets))
    return argv


def _scan_type_flags(
    phase_kind: str,
    ports: ResolvedPorts,
    *,
    udp_enabled: bool,
) -> list[str]:
    """Pick the right ``-s*`` flags for ``phase_kind``."""
    if phase_kind == "discovery":
        return ["-sn"]

    flags: list[str] = []
    if phase_kind == "port_scan":
        flags.append("-sS" if has_raw_socket() else "-sT")
        if udp_enabled and ports.udp:
            flags.append("-sU")
        return flags

    if phase_kind == "service_enum":
        return ["-sV"]

    if phase_kind == "os_detect":
        return ["-O"]

    if phase_kind == "scripts":
        # scripts run with a default port-scan technique.
        flags.append("-sS" if has_raw_socket() else "-sT")
        return flags

    return []


def _version_intensity_flags() -> list[str]:
    # Safety level is not yet plumbed into ScanConfig; default "normal".
    intensity = mapping.version_intensity_for_safety("normal")
    return [f"--version-intensity={intensity}"]


__all__ = ["build_argv"]
