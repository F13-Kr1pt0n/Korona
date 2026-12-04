"""Frozen Pydantic models for baseline-diff output."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from korona.core.models.results import ParsedPort


class PortChange(BaseModel):
    """A single port-level diff entry for one host."""

    model_config = ConfigDict(frozen=True)

    port: int
    proto: str
    kind: Literal["added", "removed", "changed"]
    before: ParsedPort | None = None  # populated for "removed" and "changed"
    after: ParsedPort | None = None  # populated for "added" and "changed"


class HostDiff(BaseModel):
    """Per-host diff: classification + (for changed hosts) port-level changes."""

    model_config = ConfigDict(frozen=True)

    address: str
    kind: Literal["added", "removed", "changed"]
    port_changes: list[PortChange] = Field(default_factory=list)


class RunDiff(BaseModel):
    """Top-level diff result between two runs of the same scan_id."""

    model_config = ConfigDict(frozen=True)

    baseline_run_id: str
    current_run_id: str
    scan_id: str
    hosts_added: list[HostDiff] = Field(default_factory=list)
    hosts_removed: list[HostDiff] = Field(default_factory=list)
    hosts_changed: list[HostDiff] = Field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not (self.hosts_added or self.hosts_removed or self.hosts_changed)

    @property
    def summary_counts(self) -> dict[str, int]:
        return {
            "hosts_added": len(self.hosts_added),
            "hosts_removed": len(self.hosts_removed),
            "hosts_changed": len(self.hosts_changed),
            "ports_added": sum(
                sum(1 for c in h.port_changes if c.kind == "added")
                for h in self.hosts_added + self.hosts_changed
            ),
            "ports_removed": sum(
                sum(1 for c in h.port_changes if c.kind == "removed")
                for h in self.hosts_removed + self.hosts_changed
            ),
            "ports_changed": sum(
                sum(1 for c in h.port_changes if c.kind == "changed")
                for h in self.hosts_changed
            ),
        }


__all__ = ["PortChange", "HostDiff", "RunDiff"]
