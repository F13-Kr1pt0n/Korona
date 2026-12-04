"""Build masscan argv from a Phase + ScanConfig + resolved targets/ports.

P3-T03. masscan is a pure port scanner — it does not support service
detection, OS fingerprinting, or NSE-style scripts. Phases that would
require those features raise ``KoronaError``; the orchestrator should
hand those phases off to nmap (the hybrid pattern).
"""

from __future__ import annotations

from korona.core.execution.paths import ArtifactPaths
from korona.core.models.engine import EngineRef
from korona.core.models.planning import ResolvedPorts, ResolvedTargets
from korona.core.models.scan import Phase, ScanConfig
from korona.engines.masscan import mapping
from korona.exceptions import KoronaError

_UNSUPPORTED_PHASES = {"service_enum", "os_detect", "scripts"}
_NO_ARGV_PHASES = {"enrichment", "reporting"}


def build_argv(
    phase: Phase,
    config: ScanConfig,
    targets: ResolvedTargets,
    ports: ResolvedPorts,
    engine_ref: EngineRef,
    artifact_paths: ArtifactPaths,
) -> list[str]:
    """Build a complete masscan argv for ``phase``.

    Raises:
        KoronaError: when ``phase.kind`` is something masscan can't do
            (service_enum, os_detect, scripts).
    """
    if phase.kind in _NO_ARGV_PHASES:
        return []

    if phase.kind in _UNSUPPORTED_PHASES:
        raise KoronaError(
            f"masscan does not support phase {phase.kind!r}; "
            f"hand this phase off to nmap"
        )

    argv: list[str] = [engine_ref.path or "masscan"]

    if phase.kind == "discovery":
        argv.extend(["-p", mapping.discovery_port_arg()])
    else:
        # port_scan
        ports_arg = mapping.port_arg(ports, include_udp=config.ports.udp)
        if ports_arg:
            argv.extend(["-p", ports_arg])

    argv.extend(["--rate", str(mapping.resolve_rate(config.performance))])

    excludes = _exclude_args(config)
    argv.extend(excludes)

    argv.extend(["-oJ", artifact_paths.masscan_json])
    argv.extend(mapping.target_args(targets))
    return argv


def _exclude_args(config: ScanConfig) -> list[str]:
    """Translate exclude/blacklist sources into masscan flags."""
    out: list[str] = []
    if config.targets.exclude_file is not None:
        out.extend(["--excludefile", str(config.targets.exclude_file)])
    elif config.targets.blacklist is not None:
        out.extend(["--excludefile", str(config.targets.blacklist)])
    return out


__all__ = ["build_argv"]
