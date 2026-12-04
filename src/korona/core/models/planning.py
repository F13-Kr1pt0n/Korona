"""Frozen output models for the planning pipeline.

These are produced by the resolvers in `core/planning/` and consumed by
`planner.build_plan` to assemble a ScanPlan. All models are immutable
(tuples for sequences) so they hash deterministically in canonical JSON.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict


class ResolvedTargets(BaseModel):
    """Output of target_resolver.resolve_targets()."""

    model_config = ConfigDict(frozen=True)

    ipv4: tuple[str, ...] = ()
    ipv6: tuple[str, ...] = ()
    unresolved: tuple[str, ...] = ()

    @property
    def count(self) -> int:
        return len(self.ipv4) + len(self.ipv6)


class ResolvedPorts(BaseModel):
    """Output of port_resolver.resolve_ports()."""

    model_config = ConfigDict(frozen=True)

    tcp: tuple[int, ...] = ()
    udp: tuple[int, ...] = ()
    sctp: tuple[int, ...] = ()

    @property
    def count(self) -> int:
        return len(self.tcp) + len(self.udp) + len(self.sctp)


EnginePrimary = Literal["nmap", "masscan"]


class EngineChoice(BaseModel):
    """Output of engine_selector.select_engine()."""

    model_config = ConfigDict(frozen=True)

    primary: EnginePrimary
    hybrid: bool = False
    rationale: str = ""
