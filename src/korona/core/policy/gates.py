"""Concrete policy gate runner for plan/scan execution."""

from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from korona.core.models.scan import ScanConfig
from korona.exceptions import PlanningError
from korona.spec.matrix import ValidationIssue, evaluate_matrix

from .validators import _validate_flag_contract, effective_plan_inputs, validate_plan_inputs


@dataclass(frozen=True)
class GateResult:
    ok: bool
    issues: tuple[str, ...] = ()
    matrix_issues: tuple[ValidationIssue, ...] = ()


class PolicyGateError(PlanningError):
    """Raised when policy gates block planning or execution."""

    def __init__(self, issues: list[str]):
        self.issues = tuple(issues)
        super().__init__("policy validation failed: " + "; ".join(issues))


__all__ = ["GateResult", "PolicyGateError", "run_policy_gates"]


def run_policy_gates(
    *,
    args: Any | None = None,
    merged: dict[str, Any] | None = None,
    cfg: ScanConfig | None = None,
    assert_mode: bool = False,
) -> GateResult:
    """Run the full policy gate stack.

    CLI callers should pass ``args`` + ``merged`` + ``cfg`` after config merge.
    Programmatic callers may pass only ``cfg``; the gate derives a normalized
    flat view from the model so planner entrypoints still fail closed.
    """
    normalized = _normalized_policy_inputs(args=args, merged=merged, cfg=cfg)
    gate_args = args if args is not None else SimpleNamespace(**normalized)
    gate_cfg = effective_plan_inputs(
        merged=normalized,
        cfg=cfg or SimpleNamespace(mode=normalized["mode"]),
    )

    issues = validate_plan_inputs(args=gate_args, cfg=gate_cfg)
    issues.extend(_validate_flag_contract(args=gate_args, merged=normalized))

    matrix_result = evaluate_matrix(normalized)
    issues.extend(issue.message for issue in matrix_result.issues)

    deduped = _dedupe(issues)
    if assert_mode and deduped:
        raise PolicyGateError(deduped)
    return GateResult(
        ok=not deduped,
        issues=tuple(deduped),
        matrix_issues=matrix_result.issues,
    )


def _normalized_policy_inputs(
    *,
    args: Any | None,
    merged: dict[str, Any] | None,
    cfg: ScanConfig | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if cfg is not None:
        payload.update(_flatten_scan_config(cfg))
    if args is not None:
        payload.update(vars(args))
    if merged is not None:
        payload.update(merged)

    payload.setdefault("scanner_mode", payload.get("mode") == "scanner")
    payload.setdefault("orchestrator_mode", payload.get("mode") == "orchestrator")
    payload.setdefault("agent_mode", payload.get("mode") == "agent")
    payload.setdefault("targets", payload.get("targets") or [])
    payload.setdefault("engine", payload.get("engine") or "auto")
    payload.setdefault("udp", bool(payload.get("udp", False)))
    payload.setdefault("ics_safe", bool(payload.get("ics_safe", False)))
    payload.setdefault("safety", payload.get("safety") or "normal")
    payload.setdefault("schedule", payload.get("schedule"))
    payload.setdefault("delta_db", payload.get("delta_db"))
    return payload


def _flatten_scan_config(cfg: ScanConfig) -> dict[str, Any]:
    return {
        "mode": cfg.mode,
        "delta_db": cfg.delta_db,
        "schedule": cfg.schedule,
        "targets": list(cfg.targets.targets),
        "target_file": str(cfg.targets.target_file) if cfg.targets.target_file else "",
        "engine": cfg.engine.engine,
        "udp": cfg.ports.udp,
        "ics_safe": cfg.ics_safe,
        "safety": cfg.safety,
        "scanner_mode": cfg.mode == "scanner",
        "orchestrator_mode": cfg.mode == "orchestrator",
        "agent_mode": cfg.mode == "agent",
        "min_targets": cfg.targets.min_targets,
        "max_targets": cfg.targets.max_targets,
        "only_ports": cfg.ports.only_ports,
        "ports_preset": cfg.ports.ports_preset,
        "reverse_dns": cfg.discovery.reverse_dns,
        "no_reverse_dns": cfg.discovery.no_reverse_dns,
        "system_dns": cfg.discovery.system_dns,
        "dns_servers": list(cfg.discovery.dns_servers),
        "defeat_rst_ratelimit": cfg.discovery.defeat_rst_ratelimit,
        "max_rate": cfg.performance.max_rate,
        "masscan_rate": cfg.performance.masscan_rate,
        "timing": cfg.performance.timing,
        "workers": cfg.performance.workers,
        "scan_type": cfg.scan_type,
        "ack_risk": cfg.ack_risk,
        "ack_auth": cfg.ack_auth,
        "ack_impact": cfg.ack_impact,
        "ack_legal": cfg.ack_legal,
    }


def _dedupe(issues: list[str]) -> list[str]:
    seen: set[str] = set()
    deduped: list[str] = []
    for issue in issues:
        if issue in seen:
            continue
        seen.add(issue)
        deduped.append(issue)
    return deduped
