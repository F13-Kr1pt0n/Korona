"""Aggregation model for output adapters (P7-T01).

`RunInventory` joins a run's metadata (from `runs` + `scans`) with its
phase summaries (from `phases`-derived data in `runs` records or
`PhaseRunResult`s) and the parsed hosts/ports collected during execution.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from korona.core.models.results import ParsedHost


class PhaseSummary(BaseModel):
    """Lightweight per-phase summary suitable for embedding in RunInventory."""
    model_config = ConfigDict(frozen=True)
    phase_id: str
    engine: str
    duration_ms: int
    succeeded: bool
    parsed_host_count: int
    parsed_port_count: int


class HostAccounting(BaseModel):
    """Run-level host counts with discovery and assumption kept separate."""

    model_config = ConfigDict(frozen=True)

    targeted_addresses: int | None = None
    confirmed_responsive_hosts: int | None = None
    confirmed_nonresponsive_hosts: int | None = None
    assumed_up_addresses: int | None = None
    assumed_only_hosts: int | None = None
    hosts_with_open_services: int = 0


class RunInventory(BaseModel):
    """Everything a downstream consumer needs to render a run as a single document."""
    model_config = ConfigDict(frozen=True)
    run_id: str
    scan_id: str
    plan_id: str | None = None
    operator_id: str | None = None
    engagement_id: str | None = None
    started_utc: str
    ended_utc: str | None = None
    succeeded: bool | None = None    # None for in-flight runs
    duration_ms: int | None = None   # None for in-flight runs
    outdir: str
    phases: list[PhaseSummary] = Field(default_factory=list)
    hosts: list[ParsedHost] = Field(default_factory=list)
    host_accounting: HostAccounting = Field(default_factory=HostAccounting)


__all__ = ["HostAccounting", "PhaseSummary", "RunInventory"]
