"""Policy gates and governance constraints for plan inputs.

These validations are intentionally light for Day-2: they enforce
obvious safety and consistency checks without deep policy logic yet.
"""

from __future__ import annotations

from collections.abc import Sized
from dataclasses import dataclass
from typing import Any, Protocol

from korona.spec.flags_contract import FlagSpec, load_flags_contract


class PlanInputConfig(Protocol):
    mode: str
    delta_db: object | None
    schedule: object | None
    targets: Sized
    engine: str
    udp: bool
    ics_safe: bool
    safety: str


@dataclass
class EffectivePlanInputs:
    """Flat view of merged config matching ``PlanInputConfig``."""

    mode: str
    delta_db: Any
    schedule: Any
    targets: Sized
    engine: str
    udp: bool
    ics_safe: bool
    safety: str


def effective_plan_inputs(*, merged: dict[str, Any], cfg: Any) -> EffectivePlanInputs:
    """Build the policy-input view used by validate/plan/scan gates."""
    return EffectivePlanInputs(
        mode=str(getattr(cfg, "mode", merged.get("mode", "scanner"))),
        delta_db=merged.get("delta_db"),
        schedule=merged.get("schedule"),
        targets=list(merged.get("targets") or []),
        engine=str(merged.get("engine") or "auto"),
        udp=bool(merged.get("udp")),
        ics_safe=bool(merged.get("ics_safe")),
        safety=str(merged.get("safety") or "normal"),
    )


def validate_effective_policy(*, args: Any, merged: dict[str, Any], cfg: Any) -> list[str]:
    """Validate all mandatory CLI policy gates for plan/scan execution."""
    from .gates import run_policy_gates

    result = run_policy_gates(args=args, merged=merged, cfg=cfg)
    return list(result.issues)


def _validate_flag_contract(*, args: Any, merged: dict[str, Any]) -> list[str]:
    _categories, flags = load_flags_contract()
    issues: list[str] = []
    for _name, spec in flags.items():
        if not _is_active(spec, args=args, merged=merged):
            continue
        for required in spec.requires:
            required_spec = flags.get(required)
            if required_spec is None:
                continue
            if not _is_truthy(required_spec, args=args, merged=merged):
                issues.append(f"{spec.cli} requires {required_spec.cli}.")
        for conflict in spec.conflicts:
            conflict_spec = flags.get(conflict)
            if conflict_spec is None:
                continue
            if _is_active(conflict_spec, args=args, merged=merged):
                issues.append(f"{spec.cli} conflicts with {conflict_spec.cli}.")
        if spec.requires_ack:
            ack_name = f"ack_{spec.requires_ack}"
            ack_spec = flags.get(ack_name)
            if ack_spec is not None and not _is_truthy(ack_spec, args=args, merged=merged):
                issues.append(f"{spec.cli} requires {ack_spec.cli} acknowledgement.")
    return issues


def _is_active(spec: FlagSpec, *, args: Any, merged: dict[str, Any]) -> bool:
    value = _value(spec, args=args, merged=merged)
    if not _is_present(value):
        return False
    return value != spec.default


def _is_truthy(spec: FlagSpec, *, args: Any, merged: dict[str, Any]) -> bool:
    return _is_present(_value(spec, args=args, merged=merged))


def _value(spec: FlagSpec, *, args: Any, merged: dict[str, Any]) -> Any:
    if spec.dest in merged:
        return merged[spec.dest]
    return getattr(args, spec.dest, spec.default)


def _is_present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return value != ""
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) > 0
    return bool(value)


def _dedupe(issues: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for issue in issues:
        if issue in seen:
            continue
        seen.add(issue)
        result.append(issue)
    return result


def validate_plan_inputs(*, args: Any, cfg: PlanInputConfig) -> list[str]:
    errors: list[str] = []

    # Exactly one mode should be selected (or none, which defaults to scanner).
    mode_flags = [
        bool(getattr(args, "scanner_mode", False)),
        bool(getattr(args, "orchestrator_mode", False)),
        bool(getattr(args, "agent_mode", False)),
    ]
    if sum(1 for x in mode_flags if x) > 1:
        errors.append(
            "Only one mode is allowed: --scanner-mode OR --orchestrator-mode OR --agent-mode."
        )

    # Agent mode needs persistence state.
    if cfg.mode == "agent" and not cfg.delta_db:
        errors.append("--agent-mode requires --delta-db <path>.")

    # Scheduling only makes sense for the long-running agent.
    if cfg.schedule and cfg.mode != "agent":
        errors.append("--schedule is only valid with --agent-mode.")

    # Target count guard rails.
    min_targets = int(getattr(args, "min_targets", 1) or 1)
    max_targets = int(getattr(args, "max_targets", 10000) or 10000)
    if len(cfg.targets) < min_targets:
        errors.append(
            f"min-targets not satisfied: have {len(cfg.targets)} need >= {min_targets}."
        )
    if len(cfg.targets) > max_targets:
        errors.append(
            f"max-targets exceeded: have {len(cfg.targets)} cap is {max_targets}."
        )

    # Engine capability: masscan is TCP-only.
    if cfg.engine == "masscan" and cfg.udp:
        errors.append(
            "Masscan does not support UDP scanning. Use --engine nmap or --engine hybrid/auto."
        )

    # Safety level constraints for sensitive environments.
    if cfg.ics_safe and cfg.safety in ("aggressive", "insane"):
        errors.append("--ics-safe cannot be used with --safety aggressive/insane.")

    target_file = (getattr(args, "target_file", "") or "").strip()
    if target_file:
        from pathlib import Path

        # File existence is validated even if parsing already failed upstream.
        if not Path(target_file).exists():
            errors.append(f"--target-file not found: {target_file}.")

    return errors
