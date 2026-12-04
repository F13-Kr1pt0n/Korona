"""Planning phase: turn flags + profiles into execution steps.

Auto/hybrid engine selection logic.

Pure decision function: given a validated ScanConfig and the resolved
targets + ports, decide which engine actually runs the scan.
"""

from __future__ import annotations

from korona.core.models.planning import (
    EngineChoice,
    ResolvedPorts,
    ResolvedTargets,
)
from korona.core.models.scan import ScanConfig

__all__ = ["select_engine"]


def select_engine(
    config: ScanConfig,
    targets: ResolvedTargets,
    ports: ResolvedPorts,
) -> EngineChoice:
    """Decide which engine runs the scan.

    First-match-wins decision rules:
      1) engine == "nmap" or "masscan"  -> explicit user choice.
      2) engine == "hybrid"             -> explicit hybrid request.
      3) engine == "auto" continues:
      4) performance.max_rate > 10000   -> rate > 10000 favors masscan.
      5) >1000 targets AND >100 ports   -> large surface; hybrid.
      6) default                        -> default nmap path.
    """
    engine_name = config.engine.engine

    # Rule 1: explicit single-engine choice.
    if engine_name == "nmap":
        return EngineChoice(
            primary="nmap",
            hybrid=False,
            rationale="explicit user choice",
        )
    if engine_name == "masscan":
        return EngineChoice(
            primary="masscan",
            hybrid=False,
            rationale="explicit user choice",
        )

    # Rule 2: explicit hybrid.
    if engine_name == "hybrid":
        return EngineChoice(
            primary="masscan",
            hybrid=True,
            rationale="explicit hybrid request",
        )

    # Rule 3: engine_name == "auto" -> continue to rules 4-6.

    # Rule 4: very high packet rate favors masscan.
    max_rate = config.performance.max_rate
    if max_rate is not None and max_rate > 10000:
        return EngineChoice(
            primary="masscan",
            hybrid=False,
            rationale="rate > 10000 favors masscan",
        )

    # Rule 5: large attack surface -> hybrid (masscan discover + nmap enum).
    if targets.count > 1000 and ports.count > 100:
        return EngineChoice(
            primary="masscan",
            hybrid=True,
            rationale="large surface; masscan-discover + nmap-enum hybrid",
        )

    # Rule 6: default fall-through.
    return EngineChoice(
        primary="nmap",
        hybrid=False,
        rationale="default nmap path",
    )
