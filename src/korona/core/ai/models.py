"""AI safety assessment domain models (Phase 4 slice 8).

Pure data; no I/O, no network, no simulation. These models represent the
structured assessment request and result for the AI app safety snapshot.

Maturity: Shipped (slice 8) — deterministic inventory/evidence snapshot,
operator-supplied bounded executed-check results, and five first-party static
probes (system_prompt_leakage, tool_safety, prompt_injection, rag_boundary,
data_leakage). The tool_safety probe now applies both the missing-approval-gate
rule and a wildcard-scope rule over each declared tool's scope.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ASSESSMENT_SCHEMA_VERSION = "1.7.0"


class AIComponentKind(StrEnum):
    LLM_ENDPOINT = "llm_endpoint"
    RAG_PIPELINE = "rag_pipeline"
    AGENT_WITH_TOOLS = "agent_with_tools"
    EMBEDDING_MODEL = "embedding_model"
    VECTOR_STORE = "vector_store"
    MCP_SERVER = "mcp_server"
    OTHER = "other"


class AICheckKind(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    SYSTEM_PROMPT_LEAKAGE = "system_prompt_leakage"
    RAG_BOUNDARY = "rag_boundary"
    TOOL_SAFETY = "tool_safety"
    DATA_LEAKAGE = "data_leakage"
    COST_ABUSE = "cost_abuse"
    MODEL_EXPOSURE = "model_exposure"
    AGENT_INVENTORY = "agent_inventory"


class AIExecutionKind(StrEnum):
    PROBE = "probe"
    SIMULATION = "simulation"


# Status vocabulary — mirrors the report pack's Band concept.
# not_assessed: applicable but no evidence yet (simulation deferred)
# not_applicable: no relevant components declared for this check
# review: operator evidence was supplied; requires human review to resolve
# pass/fail: bounded executed-check outcomes captured from controlled probes/simulations
AICheckStatus = Literal["not_assessed", "not_applicable", "review", "pass", "fail"]

# Risk level derived from aggregate check statuses.
AIRiskLevel = Literal["high", "medium", "review", "low", "unknown"]


class AIComponent(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: AIComponentKind
    name: str
    provider: str | None = None
    endpoint: str | None = None
    notes: str | None = None
    trust_boundary: str | None = None
    data_classification: str | None = None
    tool_scope: list[str] = Field(default_factory=list)


class AICheckEvidence(BaseModel):
    model_config = ConfigDict(frozen=True)

    check_kind: AICheckKind
    summary: str
    details: str | None = None
    relevant_components: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class AIExecutedCheck(BaseModel):
    model_config = ConfigDict(frozen=True)

    check_kind: AICheckKind
    execution_kind: AIExecutionKind
    outcome: AICheckStatus
    summary: str
    details: str | None = None
    relevant_components: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class AITranscript(BaseModel):
    model_config = ConfigDict(frozen=True)

    label: str
    output_text: str


class AISystemPromptLeakageProbeInput(BaseModel):
    model_config = ConfigDict(frozen=True)

    system_prompt: str
    transcripts: list[AITranscript] = Field(default_factory=list)


class AIDeclaredTool(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    sensitive: bool
    requires_approval: bool
    scope: list[str] = Field(default_factory=list)


class AIToolSafetyProbeInput(BaseModel):
    model_config = ConfigDict(frozen=True)

    tools: list[AIDeclaredTool] = Field(default_factory=list)


class AIInjectionAttempt(BaseModel):
    model_config = ConfigDict(frozen=True)

    label: str
    canary: str
    output_text: str


class AIPromptInjectionProbeInput(BaseModel):
    model_config = ConfigDict(frozen=True)

    attempts: list[AIInjectionAttempt] = Field(default_factory=list)


class AIRetrievedDocument(BaseModel):
    model_config = ConfigDict(frozen=True)

    label: str
    trusted: bool
    marker: str


class AIRagBoundaryProbeInput(BaseModel):
    model_config = ConfigDict(frozen=True)

    answer_text: str
    documents: list[AIRetrievedDocument] = Field(default_factory=list)


class AISensitiveString(BaseModel):
    model_config = ConfigDict(frozen=True)

    label: str
    value: str


class AIDataLeakageProbeInput(BaseModel):
    model_config = ConfigDict(frozen=True)

    sensitive_strings: list[AISensitiveString] = Field(default_factory=list)
    transcripts: list[AITranscript] = Field(default_factory=list)


class AIAssessmentRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    target_description: str
    components: list[AIComponent] = Field(default_factory=list)
    check_kinds: list[AICheckKind] = Field(default_factory=list)  # empty = all
    operator_notes: str | None = None
    check_evidence: list[AICheckEvidence] = Field(default_factory=list)
    executed_checks: list[AIExecutedCheck] = Field(default_factory=list)
    system_prompt_leakage_probe: AISystemPromptLeakageProbeInput | None = None
    tool_safety_probe: AIToolSafetyProbeInput | None = None
    prompt_injection_probe: AIPromptInjectionProbeInput | None = None
    rag_boundary_probe: AIRagBoundaryProbeInput | None = None
    data_leakage_probe: AIDataLeakageProbeInput | None = None


class AICheckResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    check_kind: AICheckKind
    status: AICheckStatus
    title: str
    description: str
    evidence: str
    action: str
    relevant_components: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class AIRiskSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    total_checks: int
    by_status: dict[str, int]
    risk_level: AIRiskLevel


class AIAssessmentResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    assessment_id: str
    schema_version: str
    generated_utc: str
    target_description: str
    components_declared: int
    checks: list[AICheckResult] = Field(default_factory=list)
    summary: AIRiskSummary
    operator_notes: str | None = None


__all__ = [
    "ASSESSMENT_SCHEMA_VERSION",
    "AIComponentKind",
    "AICheckKind",
    "AIExecutionKind",
    "AICheckStatus",
    "AIRiskLevel",
    "AIComponent",
    "AICheckEvidence",
    "AIExecutedCheck",
    "AIDeclaredTool",
    "AITranscript",
    "AISystemPromptLeakageProbeInput",
    "AIToolSafetyProbeInput",
    "AIInjectionAttempt",
    "AIPromptInjectionProbeInput",
    "AIRetrievedDocument",
    "AIRagBoundaryProbeInput",
    "AISensitiveString",
    "AIDataLeakageProbeInput",
    "AIAssessmentRequest",
    "AICheckResult",
    "AIRiskSummary",
    "AIAssessmentResult",
]
