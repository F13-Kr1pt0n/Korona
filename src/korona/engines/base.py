"""Engine adapter protocol.

Each scan engine (nmap, masscan) implements this Protocol. The planner
calls ``build_argv`` at plan time so plan_id hashes the real command;
the orchestrator calls ``parse_output`` after execution to produce a
ParsedPhaseResult.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from korona.core.execution.paths import ArtifactPaths
from korona.core.models.engine import EngineConfig, EngineRef
from korona.core.models.planning import ResolvedPorts, ResolvedTargets
from korona.core.models.results import ParsedPhaseResult
from korona.core.models.scan import Phase, ScanConfig


@runtime_checkable
class Engine(Protocol):
    """Adapter for a single scan engine."""

    name: str

    def build_argv(
        self,
        phase: Phase,
        config: ScanConfig,
        targets: ResolvedTargets,
        ports: ResolvedPorts,
        engine_ref: EngineRef,
        artifact_paths: ArtifactPaths,
    ) -> list[str]:
        """Produce the full argv for one CommandSpec.

        Returned argv may contain literal ``{OUTDIR}`` tokens which the
        orchestrator substitutes at exec time.
        """
        ...

    def parse_output(
        self,
        artifact_paths: ArtifactPaths,
        phase: Phase,
    ) -> ParsedPhaseResult:
        """Parse the engine's output artifact(s) into a ParsedPhaseResult."""
        ...

    def resolve_binary(self, engine_cfg: EngineConfig) -> Path | None:
        """Return the absolute path to the engine binary, or None if unavailable."""
        ...


__all__ = ["Engine"]
