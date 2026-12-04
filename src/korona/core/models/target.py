"""Canonical targeting and asset metadata models."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class AssetMetadata(BaseModel):
    model_config = ConfigDict(extra="ignore")

    asset_priority: Literal["low", "medium", "high", "critical"] | None = None
    asset_criticality: int | None = None
    asset_owner: str | None = None
    asset_department: str | None = None
    asset_environment: Literal["prod", "staging", "test", "lab", "scada", "ics"] | None = None
    asset_lifecycle: Literal["active", "maintenance", "retired"] | None = None

    @field_validator("asset_criticality")
    @classmethod
    def _criticality_range(cls, value: int | None) -> int | None:
        if value is None:
            return None
        if not 1 <= int(value) <= 100:
            raise ValueError("asset_criticality must be between 1 and 100")
        return int(value)


class TargetSpec(BaseModel):
    model_config = ConfigDict(extra="ignore")

    targets: list[str] = Field(default_factory=list)
    target_file: Path | None = None
    asset_groups: Path | None = None
    asset_tags: list[str] = Field(default_factory=list)

    exclude: list[str] = Field(default_factory=list)
    exclude_file: Path | None = None
    whitelist: Path | None = None
    blacklist: Path | None = None

    # Bounds are enforced against the *expanded* host count by
    # ``target_resolver.resolve_targets`` (CIDRs/ranges count as their hosts),
    # not against the number of raw input tokens.
    min_targets: int = 1
    max_targets: int = 10000
    validate_targets: bool = False

    @model_validator(mode="after")
    def _validate_limits(self) -> TargetSpec:
        if self.min_targets < 1:
            raise ValueError("min_targets must be >= 1")
        if self.max_targets < self.min_targets:
            raise ValueError("max_targets must be >= min_targets")
        return self
