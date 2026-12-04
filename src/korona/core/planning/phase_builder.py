"""Planning phase: turn flags + profiles into execution steps.

P2-T04 + P3 (argv injection): build the ordered tuple of Phase objects
from a ScanConfig and the outputs of target_resolver / port_resolver /
engine_selector.

Each phase's CommandSpec.argv is now produced at plan time by the
engine adapter — so plan_id is a faithful hash of what will actually
run. Paths in argv use the literal ``{OUTDIR}`` token; the orchestrator
substitutes the real outdir at exec time.
"""

from __future__ import annotations

from korona.core.execution.capabilities import has_raw_socket
from korona.core.execution.paths import command_paths
from korona.core.models.engine import CommandSpec, EngineName, EngineProvenance, EngineRef
from korona.core.models.planning import EngineChoice, ResolvedPorts, ResolvedTargets
from korona.core.models.scan import Phase, PhaseKind, ScanConfig
from korona.engines.registry import get_engine
from korona.exceptions import KoronaError

# (kind, human-readable name, disable-attr-on-EngineConfig-or-None)
_PHASE_TABLE: tuple[tuple[PhaseKind, str, str | None], ...] = (
    ("discovery", "Host discovery (ARP/ICMP/DNS)", None),
    ("port_scan", "Port scan", "disable_port_scan"),
    ("service_enum", "Service / version enumeration", "disable_service_scan"),
    ("os_detect", "OS detection", "disable_os_detection"),
    ("scripts", "Script scan", "disable_script_scan"),
    ("enrichment", "Post-scan enrichment", None),
)


def build_phases(
    config: ScanConfig,
    targets: ResolvedTargets,
    ports: ResolvedPorts,
    engine: EngineChoice,
    engine_provenance: dict[str, EngineProvenance] | None = None,
) -> tuple[Phase, ...]:
    """Build the ordered tuple of Phase objects for this scan.

    Phase order: discovery, port_scan, service_enum, os_detect, scripts, enrichment.
    Middle phases (port_scan..scripts) are skipped when the corresponding
    ``config.engine.disable_*`` flag is set. discovery and enrichment are
    always present.

    Engine selection per phase:
      - discovery uses ``engine.primary`` (which for hybrid is "masscan")
      - when hybrid, all phases AFTER discovery use "nmap"
      - otherwise every phase uses ``engine.primary``

    Phases that the selected engine cannot perform (e.g. service_enum
    via masscan) are skipped with a policy note.
    """

    phases: list[Phase] = []
    counter = 1

    # Honor a user-specified engine timeout; fall back to the CommandSpec
    # default (3600 s) only when unset.
    timeout_s = (
        config.engine.engine_timeout_s
        if config.engine.engine_timeout_s is not None
        else 3600
    )

    for kind, name, gate in _PHASE_TABLE:
        if gate is not None and getattr(config.engine, gate, False):
            continue

        phase_id = f"p{counter:02d}-{kind}"

        if kind == "discovery":
            phase_engine_name: EngineName = engine.primary
        elif engine.hybrid:
            phase_engine_name = "nmap"
        else:
            phase_engine_name = engine.primary

        if kind == "os_detect" and not has_raw_socket():
            continue

        provenance = (engine_provenance or {}).get(phase_engine_name)
        engine_ref = EngineRef(
            name=phase_engine_name,
            path=provenance.path if provenance is not None else None,
        )
        artifact_paths = command_paths(counter, kind, phase_engine_name)

        policy_notes: list[str] = []
        if kind == "discovery" and engine.hybrid:
            policy_notes.append("hybrid: discovery via masscan, handoff to nmap")
        if kind == "enrichment":
            policy_notes.append("post-processing placeholder (P3 will populate)")

        # Build a phase stub so engine.build_argv has a Phase reference.
        phase_stub = Phase(
            id=phase_id, kind=kind, name=name, commands=[], policy_notes=[],
        )

        argv: list[str]
        if kind in ("enrichment", "reporting"):
            argv = []
        else:
            try:
                argv = get_engine(phase_engine_name).build_argv(
                    phase_stub, config, targets, ports, engine_ref, artifact_paths,
                )
            except KoronaError as exc:
                # e.g. masscan asked to do service_enum — skip the phase.
                policy_notes.append(f"skipped: {exc}")
                continue

        stdout_path = artifact_paths.stdout if argv else None
        stderr_path = artifact_paths.stderr if argv else None
        output_files = artifact_paths.all_paths() if argv else []

        command = CommandSpec(
            id=f"{phase_id}-cmd1",
            engine=engine_ref,
            argv=argv,
            timeout_s=timeout_s,
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            output_files=output_files,
            meta={"phase_index": counter},
        )

        phase = Phase(
            id=phase_id,
            kind=kind,
            name=name,
            commands=[command],
            policy_notes=policy_notes,
            artifacts={},
            meta={"engine_primary": phase_engine_name},
        )
        phases.append(phase)
        counter += 1

    return tuple(phases)
