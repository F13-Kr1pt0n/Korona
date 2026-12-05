"""Parsed scan-result models.

Engine output parsers produce ParsedPhaseResult; the orchestrator
collects them per phase and writes them to ``parsed.json``.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ParseOutcome(StrEnum):
    """Parser-failure policy outcome (F-011).

    ``OK`` — the primary artifact parsed cleanly.
    ``DEGRADED`` — parsing recovered but emitted warnings (missing/empty
    artifact, skipped host/port elements). The phase still succeeds, but the
    degradation is surfaced on the run report.
    ``FAILED`` — the primary artifact could not be parsed at all (malformed
    XML/JSON, wrong root element). By policy this fails the phase so a parser
    error cannot silently coexist with phase success.
    """

    OK = "ok"
    DEGRADED = "degraded"
    FAILED = "failed"

    def worse_of(self, other: ParseOutcome) -> ParseOutcome:
        """Return the more severe of two outcomes (FAILED > DEGRADED > OK)."""
        order = (ParseOutcome.OK, ParseOutcome.DEGRADED, ParseOutcome.FAILED)
        return self if order.index(self) >= order.index(other) else other


class ParsedPort(BaseModel):
    model_config = ConfigDict(frozen=True)

    port: int
    proto: str
    state: str
    service: str | None = None
    version: str | None = None
    banner: str | None = None


Reachability = Literal["confirmed", "assumed"]


class DiscoveryStats(BaseModel):
    """Authoritative host totals emitted by an Nmap discovery phase."""

    model_config = ConfigDict(frozen=True)

    targeted_addresses: int
    confirmed_responsive_hosts: int
    confirmed_nonresponsive_hosts: int


class ParsedHost(BaseModel):
    model_config = ConfigDict(frozen=True)

    address: str
    status: str = "up"
    reachability: Reachability = "confirmed"
    hostnames: list[str] = Field(default_factory=list)
    ports: list[ParsedPort] = Field(default_factory=list)
    os_fingerprint: dict[str, str] | None = None


class ParsedPhaseResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    hosts: list[ParsedHost] = Field(default_factory=list)
    raw_artifact_paths: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    outcome: ParseOutcome = ParseOutcome.OK
    discovery_stats: DiscoveryStats | None = None

    @property
    def host_count(self) -> int:
        return len(self.hosts)

    @property
    def port_count(self) -> int:
        return sum(len(h.ports) for h in self.hosts)


__all__ = [
    "DiscoveryStats",
    "ParseOutcome",
    "ParsedPort",
    "ParsedHost",
    "ParsedPhaseResult",
    "Reachability",
]
