"""Frozen models for the report pack (Phase 3).

Pure data; no I/O. Bands encode EXPOSURE, not exploitability (see the
report-pack design spec, §1.1).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from korona.core.diff.models import RunDiff

Band = Literal["high", "medium", "review", "info"]
BAND_RANK: dict[str, int] = {"high": 3, "medium": 2, "review": 1, "info": 0}


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str = ""  # FND-NNN assigned by the builder after sorting
    rule_id: str
    title: str
    band: Band
    address: str
    port: int
    proto: str
    service: str | None = None
    evidence: str
    action: str
    source: Literal["exposure", "baseline-delta"] = "exposure"
    new_since_baseline: bool = False
    commonly_targeted: bool = False


class EvidenceEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    filename: str
    kind: str
    sha256: str
    size_bytes: int
    phase: str | None = None


class EvidenceIndex(BaseModel):
    model_config = ConfigDict(frozen=True)

    run_id: str
    scan_id: str
    engagement_id: str | None = None
    generated_utc: str
    source_root: str
    entries: list[EvidenceEntry] = Field(default_factory=list)


class ReportSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    targeted_addresses: int | None = None
    confirmed_responsive_hosts: int | None = None
    confirmed_nonresponsive_hosts: int | None = None
    assumed_up_addresses: int | None = None
    assumed_only_hosts: int | None = None
    hosts_with_open_services: int = 0
    open_ports: int
    findings_total: int
    findings_by_band: dict[str, int]


class ReportPack(BaseModel):
    model_config = ConfigDict(frozen=True)

    report_id: str
    ruleset_version: str
    generated_utc: str
    run_id: str
    scan_id: str
    plan_id: str | None = None
    operator_id: str | None = None
    engagement_id: str | None = None
    baseline_run_id: str | None = None
    summary: ReportSummary
    findings: list[Finding] = Field(default_factory=list)
    diff: RunDiff | None = None
    evidence_index: EvidenceIndex


__all__ = [
    "Band",
    "BAND_RANK",
    "Finding",
    "EvidenceEntry",
    "EvidenceIndex",
    "ReportSummary",
    "ReportPack",
]
