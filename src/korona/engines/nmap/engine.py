"""Nmap engine adapter.

Foundation stub: ``build_argv`` and ``parse_output`` return empty
results until P3-T01 / P3-T02 land. Defined here so the registry has a
real object to hand out and the orchestrator can integrate against a
stable interface.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from korona.core.execution.paths import ArtifactPaths
from korona.core.models.engine import EngineConfig, EngineRef
from korona.core.models.planning import ResolvedPorts, ResolvedTargets
from korona.core.models.results import ParsedPhaseResult
from korona.core.models.scan import Phase, ScanConfig
from korona.engines.nmap import command_builder, output_parser


class NmapEngine:
    name: str = "nmap"

    def build_argv(
        self,
        phase: Phase,
        config: ScanConfig,
        targets: ResolvedTargets,
        ports: ResolvedPorts,
        engine_ref: EngineRef,
        artifact_paths: ArtifactPaths,
    ) -> list[str]:
        return command_builder.build_argv(
            phase, config, targets, ports, engine_ref, artifact_paths
        )

    def parse_output(
        self,
        artifact_paths: ArtifactPaths,
        phase: Phase,
    ) -> ParsedPhaseResult:
        return output_parser.parse_output(artifact_paths, phase)

    def resolve_binary(self, engine_cfg: EngineConfig) -> Path | None:
        override = engine_cfg.nmap_path
        if override is not None:
            path = Path(override)
            return path if path.exists() else None
        found = shutil.which("nmap")
        return Path(found) if found else None


__all__ = ["NmapEngine"]
