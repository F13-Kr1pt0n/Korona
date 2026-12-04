"""Planning phase: turn flags + profiles into execution steps.

Top-level planner. Orchestrates target_resolver, port_resolver,
engine_selector, and phase_builder into a deterministic, frozen ScanPlan.
"""

from __future__ import annotations

from korona.core.models.engagement import Engagement
from korona.core.models.scan import Phase, ScanConfig, ScanPlan
from korona.core.planning.engine_provenance import resolve_required_engine_provenance
from korona.core.planning.engine_selector import select_engine
from korona.core.planning.phase_builder import build_phases
from korona.core.planning.port_resolver import resolve_ports
from korona.core.planning.target_resolver import resolve_targets
from korona.core.policy import engagement_gate
from korona.core.policy.gates import PolicyGateError, run_policy_gates
from korona.utils.canonical import stable_hash_id

__all__ = ["build_plan"]


def _identity_config(config: ScanConfig) -> dict:
    """Config view for the plan_id hash with engine binary paths stripped.

    A declared engine binary location (``nmap_path`` / ``masscan_path``) is
    *where* to find the engine — execution context, not plan identity. Two
    configs that differ only by binary location describe the same assessment,
    so they must share a plan_id.
    """
    data = config.model_dump(mode="json")
    engine = data.get("engine")
    if isinstance(engine, dict):
        engine["nmap_path"] = None
        engine["masscan_path"] = None
    return data


def _identity_phase(phase: Phase) -> dict:
    """Phase view for the plan_id hash with resolved engine paths stripped.

    The stored phase keeps the resolved absolute binary path in ``argv[0]`` and
    ``EngineRef.path`` (needed for execution, audit, and anti-PATH-shadowing).
    For identity we normalize ``argv[0]`` to the bare engine name and drop
    ``EngineRef.path`` so the hash does not depend on the resolved binary.
    """
    data = phase.model_dump(mode="json")
    for command in data.get("commands", []):
        engine = command.get("engine")
        engine_name = engine.get("name") if isinstance(engine, dict) else None
        if isinstance(engine, dict):
            engine["path"] = None
        argv = command.get("argv") or []
        if argv and engine_name is not None:
            argv[0] = engine_name
    return data


def build_plan(
    config: ScanConfig,
    *,
    outdir: str = "./scans",
    engagement: Engagement | None = None,
) -> ScanPlan:
    """Assemble a deterministic ScanPlan from a ScanConfig.

    Pipeline: validate policy -> resolve_targets -> resolve_ports ->
    select_engine -> build_phases.

    Identity vs. execution context: ``plan_id`` is a stable hash of the plan
    *identity* only — normalized config, resolved targets/ports, engine choice,
    and a path-normalized view of the phases. The resolved engine binary
    (path, inode, mtime, size) is **execution context**, not identity: it is
    captured on ``ScanPlan.engine_provenance`` and embedded in the stored
    phases' argv for execution/audit/anti-PATH-shadowing, but it is excluded
    from the ``plan_id`` hash so that the same scope+config yields the same
    ``plan_id`` across hosts, reinstalls, or a ``touch`` of the binary.
    ``outdir`` and ``created_utc`` are likewise excluded from the hash.

    Errors from the underlying resolvers (TargetSyntaxError, PortRangeError,
    UnknownPresetError, etc.) propagate unchanged.
    """
    # Gate stack (CP-006 dual-enforcement choke point). C3: the ack/matrix
    # gate and the engagement gate compose — a run that fails both surfaces
    # both issue sets in one PolicyGateError rather than short-circuiting.
    gate = run_policy_gates(cfg=config, assert_mode=False)
    issues = list(gate.issues)

    resolved_targets = resolve_targets(config.targets)

    if engagement is not None:
        issues += engagement_gate.enforce_engagement(
            engagement,
            resolved_targets,
            now=engagement_gate.utcnow(),
            max_targets=config.targets.max_targets,
        )

    if issues:
        raise PolicyGateError(issues)

    resolved_ports = resolve_ports(config.ports)
    engine_choice = select_engine(config, resolved_targets, resolved_ports)
    engine_provenance = resolve_required_engine_provenance(config, engine_choice)
    phases = build_phases(
        config,
        resolved_targets,
        resolved_ports,
        engine_choice,
        engine_provenance,
    )

    payload = {
        "config": _identity_config(config),
        "targets": resolved_targets.model_dump(mode="json"),
        "ports": resolved_ports.model_dump(mode="json"),
        "engine": engine_choice.model_dump(mode="json"),
        "phases": [_identity_phase(p) for p in phases],
    }
    plan_id = stable_hash_id(payload, prefix="plan-", length=12)

    summary = {
        "target_count": resolved_targets.count,
        "port_count": resolved_ports.count,
        "engine": engine_choice.primary,
        "hybrid": engine_choice.hybrid,
        "phase_count": len(phases),
    }

    return ScanPlan(
        plan_id=plan_id,
        created_utc="deterministic",
        outdir=outdir,
        phases=list(phases),
        artifacts={},
        engine_provenance=engine_provenance,
        summary=summary,
    )
