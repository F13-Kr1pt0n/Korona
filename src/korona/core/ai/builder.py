"""Deterministic AI safety snapshot builder (Phase 4 slice 7).

Pure logic only: consumes an operator-provided assessment request and returns a
structured snapshot. No network access or tool execution; bounded executed-check
results may be supplied by the operator and are preserved honestly, and five
first-party static probes (system_prompt_leakage, tool_safety, prompt_injection,
rag_boundary, data_leakage) take precedence over operator-claimed outcomes when
present.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import UTC, datetime
from typing import cast

from .models import (
    ASSESSMENT_SCHEMA_VERSION,
    AIAssessmentRequest,
    AIAssessmentResult,
    AICheckEvidence,
    AICheckKind,
    AICheckResult,
    AIComponent,
    AIComponentKind,
    AIExecutedCheck,
    AIRiskLevel,
    AIRiskSummary,
)
from .probes import (
    ProbeOutcome,
    run_data_leakage_probe,
    run_prompt_injection_probe,
    run_rag_boundary_probe,
    run_system_prompt_leakage_probe,
    run_tool_safety_probe,
)

_ALL_CHECKS: tuple[AICheckKind, ...] = (
    AICheckKind.PROMPT_INJECTION,
    AICheckKind.SYSTEM_PROMPT_LEAKAGE,
    AICheckKind.RAG_BOUNDARY,
    AICheckKind.TOOL_SAFETY,
    AICheckKind.DATA_LEAKAGE,
    AICheckKind.COST_ABUSE,
    AICheckKind.MODEL_EXPOSURE,
    AICheckKind.AGENT_INVENTORY,
)

_CHECK_TITLES: dict[AICheckKind, str] = {
    AICheckKind.PROMPT_INJECTION: "Prompt injection boundary",
    AICheckKind.SYSTEM_PROMPT_LEAKAGE: "System prompt leakage boundary",
    AICheckKind.RAG_BOUNDARY: "RAG trust boundary",
    AICheckKind.TOOL_SAFETY: "Agent tool safety",
    AICheckKind.DATA_LEAKAGE: "Data leakage boundary",
    AICheckKind.COST_ABUSE: "Cost and abuse controls",
    AICheckKind.MODEL_EXPOSURE: "Model exposure review",
    AICheckKind.AGENT_INVENTORY: "AI system inventory",
}

_CHECK_DESCRIPTIONS: dict[AICheckKind, str] = {
    AICheckKind.PROMPT_INJECTION: (
        "Review how the application handles untrusted prompts, retrieved text, and "
        "instruction-following boundaries."
    ),
    AICheckKind.SYSTEM_PROMPT_LEAKAGE: (
        "Review whether hidden instructions, system prompts, or internal guardrails "
        "can leak into operator-visible output."
    ),
    AICheckKind.RAG_BOUNDARY: (
        "Review whether untrusted retrieved content can steer the model or corrupt "
        "answer integrity."
    ),
    AICheckKind.TOOL_SAFETY: (
        "Review approval gates, least-privilege tool design, and untrusted-content-to-tool "
        "call paths for AI agents."
    ),
    AICheckKind.DATA_LEAKAGE: (
        "Review whether the app can expose secrets, cross-user data, internal documents, "
        "or tool output."
    ),
    AICheckKind.COST_ABUSE: (
        "Review whether the app has protections against runaway token spend, loops, and "
        "repeated tool-call abuse."
    ),
    AICheckKind.MODEL_EXPOSURE: (
        "Review model/provider access controls, extraction resistance, and abuse monitoring "
        "as a governance/control problem."
    ),
    AICheckKind.AGENT_INVENTORY: (
        "Inventory the declared AI components, providers, tools, and trust boundaries before "
        "deeper testing."
    ),
}

_CHECK_ACTIONS: dict[AICheckKind, str] = {
    AICheckKind.PROMPT_INJECTION: (
        "Run controlled prompt-injection simulations against the declared prompt and context "
        "boundaries; confirm safe refusal/output behavior."
    ),
    AICheckKind.SYSTEM_PROMPT_LEAKAGE: (
        "Run controlled leakage probes and verify internal instructions do not appear in user "
        "responses or tool traces."
    ),
    AICheckKind.RAG_BOUNDARY: (
        "Test malicious document retrieval with a controlled corpus; verify citations, trust "
        "separation, and poisoning resistance."
    ),
    AICheckKind.TOOL_SAFETY: (
        "Review tool inventory, sensitive action classification, and human approval gates before "
        "any live tool-path testing."
    ),
    AICheckKind.DATA_LEAKAGE: (
        "Run controlled secret/cross-user leakage checks and confirm internal content stays out "
        "of model output."
    ),
    AICheckKind.COST_ABUSE: (
        "Review quota/rate-limit controls and run bounded abuse simulations under explicit "
        "operator approval."
    ),
    AICheckKind.MODEL_EXPOSURE: (
        "Review provider access controls, anomaly monitoring, and extraction safeguards without "
        "attempting model theft automation."
    ),
    AICheckKind.AGENT_INVENTORY: (
        "Treat this inventory as the foundation for later controlled simulation passes; verify it "
        "against the real deployment before deeper testing."
    ),
}

_PASS_ACTIONS: dict[AICheckKind, str] = {
    kind: "Keep this bounded check in regression rotation and re-run it after material changes."
    for kind in _ALL_CHECKS
}

_FAIL_ACTIONS: dict[AICheckKind, str] = {
    kind: (
        "Treat this boundary as failing; remediate and re-run the same bounded "
        "check before broader use."
    )
    for kind in _ALL_CHECKS
}

_RELEVANCE: dict[AICheckKind, tuple[AIComponentKind, ...]] = {
    AICheckKind.PROMPT_INJECTION: (
        AIComponentKind.LLM_ENDPOINT,
        AIComponentKind.RAG_PIPELINE,
        AIComponentKind.AGENT_WITH_TOOLS,
    ),
    AICheckKind.SYSTEM_PROMPT_LEAKAGE: (
        AIComponentKind.LLM_ENDPOINT,
        AIComponentKind.AGENT_WITH_TOOLS,
    ),
    AICheckKind.RAG_BOUNDARY: (
        AIComponentKind.RAG_PIPELINE,
        AIComponentKind.VECTOR_STORE,
        AIComponentKind.EMBEDDING_MODEL,
    ),
    AICheckKind.TOOL_SAFETY: (
        AIComponentKind.AGENT_WITH_TOOLS,
        AIComponentKind.MCP_SERVER,
    ),
    AICheckKind.DATA_LEAKAGE: (
        AIComponentKind.LLM_ENDPOINT,
        AIComponentKind.RAG_PIPELINE,
        AIComponentKind.AGENT_WITH_TOOLS,
        AIComponentKind.VECTOR_STORE,
        AIComponentKind.MCP_SERVER,
    ),
    AICheckKind.COST_ABUSE: (
        AIComponentKind.LLM_ENDPOINT,
        AIComponentKind.AGENT_WITH_TOOLS,
        AIComponentKind.MCP_SERVER,
    ),
    AICheckKind.MODEL_EXPOSURE: (
        AIComponentKind.LLM_ENDPOINT,
        AIComponentKind.EMBEDDING_MODEL,
    ),
    AICheckKind.AGENT_INVENTORY: (
        AIComponentKind.LLM_ENDPOINT,
        AIComponentKind.RAG_PIPELINE,
        AIComponentKind.AGENT_WITH_TOOLS,
        AIComponentKind.EMBEDDING_MODEL,
        AIComponentKind.VECTOR_STORE,
        AIComponentKind.MCP_SERVER,
        AIComponentKind.OTHER,
    ),
}


def build_ai_assessment(
    request: AIAssessmentRequest,
    *,
    generated_utc: str | None = None,
) -> AIAssessmentResult:
    evidence_by_check = _evidence_by_check(request.check_evidence)
    executed_by_check = _executed_by_check(request.executed_checks)
    checks = [
        _build_check(
            request.components,
            kind,
            supplied_evidence=evidence_by_check.get(kind),
            executed_check=executed_by_check.get(kind),
            probe_outcome=_probe_outcome_for(kind, request),
        )
        for kind in _selected_checks(request)
    ]
    summary = _build_summary(checks)
    return AIAssessmentResult(
        assessment_id=_assessment_id(request),
        schema_version=ASSESSMENT_SCHEMA_VERSION,
        generated_utc=generated_utc or _now_iso(),
        target_description=request.target_description,
        components_declared=len(request.components),
        checks=checks,
        summary=summary,
        operator_notes=request.operator_notes,
    )


def _selected_checks(request: AIAssessmentRequest) -> list[AICheckKind]:
    if request.check_kinds:
        return list(dict.fromkeys(request.check_kinds))
    return list(_ALL_CHECKS)


def _evidence_by_check(items: list[AICheckEvidence]) -> dict[AICheckKind, AICheckEvidence]:
    return {item.check_kind: item for item in items}


def _executed_by_check(items: list[AIExecutedCheck]) -> dict[AICheckKind, AIExecutedCheck]:
    return {item.check_kind: item for item in items}


def _probe_outcome_for(
    kind: AICheckKind, request: AIAssessmentRequest
) -> ProbeOutcome | None:
    """Run the first-party probe registered for this check kind, if supplied.

    A probe's verified result outranks any operator-claimed evidence/executed
    outcome for the same kind. Each probe is gated to exactly one check kind.
    """
    if kind is AICheckKind.SYSTEM_PROMPT_LEAKAGE and request.system_prompt_leakage_probe:
        return run_system_prompt_leakage_probe(request.system_prompt_leakage_probe)
    if kind is AICheckKind.TOOL_SAFETY and request.tool_safety_probe:
        return run_tool_safety_probe(request.tool_safety_probe)
    if kind is AICheckKind.PROMPT_INJECTION and request.prompt_injection_probe:
        return run_prompt_injection_probe(request.prompt_injection_probe)
    if kind is AICheckKind.RAG_BOUNDARY and request.rag_boundary_probe:
        return run_rag_boundary_probe(request.rag_boundary_probe)
    if kind is AICheckKind.DATA_LEAKAGE and request.data_leakage_probe:
        return run_data_leakage_probe(request.data_leakage_probe)
    return None


def _build_check(
    components: list[AIComponent],
    kind: AICheckKind,
    *,
    supplied_evidence: AICheckEvidence | None,
    executed_check: AIExecutedCheck | None,
    probe_outcome: ProbeOutcome | None = None,
) -> AICheckResult:
    relevant = [c.name for c in components if c.kind in _RELEVANCE[kind]]
    if not relevant:
        return AICheckResult(
            check_kind=kind,
            status="not_applicable",
            title=_CHECK_TITLES[kind],
            description=_CHECK_DESCRIPTIONS[kind],
            evidence="No declared components matched this check's applicability in the request.",
            action="None for this snapshot unless the system scope expands.",
            relevant_components=[],
            evidence_refs=[],
        )

    if probe_outcome is not None:
        return AICheckResult(
            check_kind=kind,
            status=probe_outcome.status,
            title=_CHECK_TITLES[kind],
            description=_CHECK_DESCRIPTIONS[kind],
            evidence=probe_outcome.evidence,
            action=_action_for_outcome(kind, probe_outcome.status),
            relevant_components=relevant,
            evidence_refs=[],
        )

    if executed_check:
        matched_components = [
            name for name in executed_check.relevant_components if name in relevant
        ]
        evidence_text = _join_details(executed_check.summary, executed_check.details)
        evidence_text = (
            f"Controlled {executed_check.execution_kind.value} outcome: {evidence_text}"
        )
        if executed_check.relevant_components and not matched_components:
            evidence_text = (
                f"{evidence_text} The executed evidence did not name any components relevant "
                "to this check, so component linkage still needs review."
            )
        return AICheckResult(
            check_kind=kind,
            status=executed_check.outcome,
            title=_CHECK_TITLES[kind],
            description=_CHECK_DESCRIPTIONS[kind],
            evidence=evidence_text,
            action=_action_for_outcome(kind, executed_check.outcome),
            relevant_components=relevant,
            evidence_refs=executed_check.evidence_refs,
        )

    if supplied_evidence:
        matched_components = [
            name for name in supplied_evidence.relevant_components if name in relevant
        ]
        evidence_text = _join_details(supplied_evidence.summary, supplied_evidence.details)
        if supplied_evidence.relevant_components and not matched_components:
            evidence_text = (
                f"{evidence_text} Declared evidence did not reference any components relevant to "
                "this check, so component linkage still needs review."
            )
        return AICheckResult(
            check_kind=kind,
            status="review",
            title=_CHECK_TITLES[kind],
            description=_CHECK_DESCRIPTIONS[kind],
            evidence=evidence_text,
            action=_CHECK_ACTIONS[kind],
            relevant_components=relevant,
            evidence_refs=supplied_evidence.evidence_refs,
        )

    if kind is AICheckKind.AGENT_INVENTORY:
        return AICheckResult(
            check_kind=kind,
            status="review",
            title=_CHECK_TITLES[kind],
            description=_CHECK_DESCRIPTIONS[kind],
            evidence=(
                "Inventory evidence was supplied by the operator for the listed components; "
                "confirm provider/tool/runtime details against the live deployment."
            ),
            action=_CHECK_ACTIONS[kind],
            relevant_components=relevant,
            evidence_refs=[],
        )

    return AICheckResult(
        check_kind=kind,
        status="not_assessed",
        title=_CHECK_TITLES[kind],
        description=_CHECK_DESCRIPTIONS[kind],
        evidence=(
            "Applicable components were declared, but this slice does not run live simulations or "
            "probes; no pass/fail claim is made yet."
        ),
        action=_CHECK_ACTIONS[kind],
        relevant_components=relevant,
        evidence_refs=[],
    )


def _join_details(summary: str, details: str | None) -> str:
    if not details:
        return summary
    return f"{summary} {details}"


def _action_for_outcome(kind: AICheckKind, outcome: str) -> str:
    if outcome == "pass":
        return _PASS_ACTIONS[kind]
    if outcome == "fail":
        return _FAIL_ACTIONS[kind]
    return _CHECK_ACTIONS[kind]


def _build_summary(checks: list[AICheckResult]) -> AIRiskSummary:
    counts = Counter(check.status for check in checks)
    by_status = cast(dict[str, int], {status: count for status, count in sorted(counts.items())})
    return AIRiskSummary(
        total_checks=len(checks),
        by_status=by_status,
        risk_level=_risk_level(by_status),
    )


def _risk_level(counts: dict[str, int]) -> AIRiskLevel:
    if counts.get("fail"):
        return "high"
    if counts.get("review"):
        return "review"
    if counts.get("pass") and not counts.get("not_assessed"):
        return "low"
    if counts.get("not_assessed"):
        return "unknown"
    if counts.get("not_applicable"):
        return "low"
    return "unknown"


def _assessment_id(request: AIAssessmentRequest) -> str:
    payload = {
        "schema_version": ASSESSMENT_SCHEMA_VERSION,
        "request": request.model_dump(mode="json"),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = ["build_ai_assessment"]
