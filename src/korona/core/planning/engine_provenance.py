"""Engine binary provenance resolution for planning.

Finding 6 Step 1: resolve required engine binaries once during planning,
validate them, and capture a lightweight provenance snapshot that later
steps can carry into the plan / run contract.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Literal

from korona.core.models.engine import EngineConfig, EngineProvenance, ResolutionSource
from korona.core.models.planning import EngineChoice
from korona.core.models.scan import ScanConfig
from korona.exceptions import PlanningError

ResolutionReason = Literal["not_found", "not_a_file", "not_executable"]


class EngineResolutionError(PlanningError):
    """Raised when a required engine binary cannot be resolved safely."""

    def __init__(
        self,
        *,
        engine_name: str,
        source: ResolutionSource,
        reason: ResolutionReason,
        candidate_path: str | None,
        override_value: str | None,
    ) -> None:
        self.engine_name = engine_name
        self.source = source
        self.reason = reason
        self.candidate_path = candidate_path
        self.override_value = override_value
        super().__init__(self._render_message())

    def _render_message(self) -> str:
        parts = [
            "engine_resolution_failed",
            f"engine={self.engine_name}",
            f"source={self.source}",
            f"reason={self.reason}",
        ]
        if self.override_value is not None:
            parts.append(f"override={self.override_value}")
        if self.candidate_path is not None:
            parts.append(f"candidate={self.candidate_path}")
        return " ".join(parts)


def resolve_required_engine_provenance(
    config: ScanConfig | EngineConfig,
    engine_choice: EngineChoice,
) -> dict[str, EngineProvenance]:
    """Resolve provenance for every engine that the chosen plan will need."""
    engine_cfg = config.engine if isinstance(config, ScanConfig) else config
    names = [engine_choice.primary]
    if engine_choice.hybrid and "nmap" not in names:
        names.append("nmap")

    resolved: dict[str, EngineProvenance] = {}
    for name in names:
        resolved[name] = resolve_engine_provenance(name, engine_cfg)
    return resolved


def resolve_engine_provenance(
    engine_name: str,
    engine_cfg: EngineConfig,
) -> EngineProvenance:
    """Resolve one engine binary to an absolute canonical executable path."""
    override = _override_for(engine_name, engine_cfg)
    candidate: str | None
    if override is not None:
        source: ResolutionSource = "override"
        candidate = str(override)
    else:
        source = "PATH"
        candidate = shutil.which(engine_name)

    if not candidate:
        raise EngineResolutionError(
            engine_name=engine_name,
            source=source,
            reason="not_found",
            candidate_path=None,
            override_value=str(override) if override is not None else None,
        )

    try:
        resolved_path = Path(candidate).expanduser().resolve(strict=True)
    except FileNotFoundError as exc:
        raise EngineResolutionError(
            engine_name=engine_name,
            source=source,
            reason="not_found",
            candidate_path=str(Path(candidate).expanduser()),
            override_value=str(override) if override is not None else None,
        ) from exc
    stat_result = resolved_path.stat()

    if not resolved_path.is_file():
        raise EngineResolutionError(
            engine_name=engine_name,
            source=source,
            reason="not_a_file",
            candidate_path=str(resolved_path),
            override_value=str(override) if override is not None else None,
        )

    if not os.access(resolved_path, os.X_OK):
        raise EngineResolutionError(
            engine_name=engine_name,
            source=source,
            reason="not_executable",
            candidate_path=str(resolved_path),
            override_value=str(override) if override is not None else None,
        )

    return EngineProvenance(
        name=engine_name,
        path=str(resolved_path),
        source=source,
        size=stat_result.st_size,
        mtime_ns=stat_result.st_mtime_ns,
        device=getattr(stat_result, "st_dev", None),
        inode=getattr(stat_result, "st_ino", None),
    )


def _override_for(engine_name: str, engine_cfg: EngineConfig) -> Path | None:
    if engine_name == "nmap":
        return engine_cfg.nmap_path
    if engine_name == "masscan":
        return engine_cfg.masscan_path
    return None


__all__ = [
    "EngineProvenance",
    "EngineResolutionError",
    "resolve_engine_provenance",
    "resolve_required_engine_provenance",
]
