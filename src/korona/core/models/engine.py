"""Canonical engine configuration models."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

EngineName = Literal["nmap", "masscan", "auto", "hybrid"]
ResolutionSource = Literal["override", "PATH"]


class EngineConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    engine: EngineName = "auto"
    nmap_path: Path | None = None
    masscan_path: Path | None = None
    engine_timeout_s: int | None = None

    fast_discover: bool = False
    disable_port_scan: bool = False
    disable_service_scan: bool = False
    disable_os_detection: bool = False
    disable_script_scan: bool = False


class EngineRef(BaseModel):
    """Identifies which engine adapter executes a command."""

    model_config = ConfigDict(frozen=True)

    name: EngineName
    path: str | None = None


class EngineProvenance(BaseModel):
    """Immutable provenance snapshot for a resolved engine binary."""

    model_config = ConfigDict(frozen=True)

    name: str
    path: str
    source: ResolutionSource
    size: int
    mtime_ns: int
    device: int | None = None
    inode: int | None = None


class EngineValidationSnapshot(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str
    executable: bool
    matched_planned_identity: bool
    mismatch: bool = False
    mismatch_reason: str | None = None
    size: int | None = None
    mtime_ns: int | None = None
    device: int | None = None
    inode: int | None = None
    # Execution context (F: identity/provenance split): the host on which the
    # binary was resolved/validated at scan time. Captured here, not in plan_id.
    host: str | None = None


class CommandSpec(BaseModel):
    """
    A fully-resolved command the executor can run.
    Must be deterministic and fully explicit.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    engine: EngineRef

    argv: list[str] = Field(default_factory=list)
    timeout_s: int = 3600

    cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)

    stdout_path: str | None = None
    stderr_path: str | None = None

    output_files: list[str] = Field(default_factory=list)
    meta: dict[str, Any] = Field(default_factory=dict)
