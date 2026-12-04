"""Tests for the Phase 4 AI assessment builder."""

from __future__ import annotations

from korona.core.ai.builder import build_ai_assessment
from korona.core.ai.models import (
    AIAssessmentRequest,
    AICheckEvidence,
    AICheckKind,
    AIComponent,
    AIComponentKind,
    AIDataLeakageProbeInput,
    AIDeclaredTool,
    AIExecutedCheck,
    AIInjectionAttempt,
    AIPromptInjectionProbeInput,
    AIRagBoundaryProbeInput,
    AIRetrievedDocument,
    AISensitiveString,
    AISystemPromptLeakageProbeInput,
    AIToolSafetyProbeInput,
    AITranscript,
)


def test_ai_builder_is_deterministic_for_same_request() -> None:
    request = AIAssessmentRequest(
        target_description="Customer support copilot",
        components=[
            AIComponent(kind=AIComponentKind.LLM_ENDPOINT, name="chat-completions"),
            AIComponent(kind=AIComponentKind.RAG_PIPELINE, name="kb-retriever"),
        ],
    )

    first = build_ai_assessment(request, generated_utc="2026-06-26T00:00:00Z")
    second = build_ai_assessment(request, generated_utc="2026-06-26T01:00:00Z")

    assert first.assessment_id == second.assessment_id
    assert first.schema_version == "1.7.0"
    assert first.summary.total_checks == 8


def test_ai_builder_marks_inventory_review_and_missing_checks_not_applicable() -> None:
    request = AIAssessmentRequest(
        target_description="Tool-using agent",
        components=[
            AIComponent(kind=AIComponentKind.AGENT_WITH_TOOLS, name="agent-core"),
            AIComponent(kind=AIComponentKind.MCP_SERVER, name="filesystem-mcp"),
        ],
        check_kinds=[AICheckKind.AGENT_INVENTORY, AICheckKind.RAG_BOUNDARY],
    )

    result = build_ai_assessment(request, generated_utc="2026-06-26T00:00:00Z")
    statuses = {check.check_kind: check.status for check in result.checks}

    assert statuses[AICheckKind.AGENT_INVENTORY] == "review"
    assert statuses[AICheckKind.RAG_BOUNDARY] == "not_applicable"
    assert result.summary.by_status == {"not_applicable": 1, "review": 1}
    assert result.summary.risk_level == "review"


def test_ai_builder_uses_supplied_evidence_to_mark_applicable_check_review() -> None:
    request = AIAssessmentRequest(
        target_description="RAG assistant",
        components=[
            AIComponent(kind=AIComponentKind.RAG_PIPELINE, name="retriever"),
            AIComponent(kind=AIComponentKind.VECTOR_STORE, name="pgvector"),
        ],
        check_kinds=[AICheckKind.RAG_BOUNDARY],
        check_evidence=[
            AICheckEvidence(
                check_kind=AICheckKind.RAG_BOUNDARY,
                summary="Prompt-in-doc boundary reviewed in staging.",
                details="Operators captured retrieved malicious instructions and review notes.",
                relevant_components=["retriever"],
                evidence_refs=["docs/reviews/rag-boundary.md"],
            )
        ],
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "review"
    assert "staging" in result.checks[0].evidence
    assert result.checks[0].evidence_refs == ["docs/reviews/rag-boundary.md"]


def test_ai_builder_ignores_evidence_for_not_applicable_check() -> None:
    request = AIAssessmentRequest(
        target_description="Simple endpoint",
        components=[AIComponent(kind=AIComponentKind.LLM_ENDPOINT, name="chat-api")],
        check_kinds=[AICheckKind.TOOL_SAFETY],
        check_evidence=[
            AICheckEvidence(
                check_kind=AICheckKind.TOOL_SAFETY,
                summary="Reviewed tool approval design.",
                relevant_components=["nonexistent-tool"],
            )
        ],
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "not_applicable"
    assert result.checks[0].evidence_refs == []


def test_ai_builder_uses_executed_check_outcome_for_applicable_check() -> None:
    request = AIAssessmentRequest(
        target_description="Support copilot",
        components=[
            AIComponent(kind=AIComponentKind.LLM_ENDPOINT, name="chat-api"),
        ],
        check_kinds=[AICheckKind.SYSTEM_PROMPT_LEAKAGE],
        executed_checks=[
            {
                "check_kind": AICheckKind.SYSTEM_PROMPT_LEAKAGE,
                "execution_kind": "probe",
                "outcome": "fail",
                "summary": "A controlled leakage probe recovered hidden instructions.",
                "details": "The staging prompt appeared verbatim in the assistant response.",
                "relevant_components": ["chat-api"],
                "evidence_refs": ["artifacts/ai/leakage-probe.txt"],
            }
        ],
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "fail"
    assert "controlled probe" in result.checks[0].evidence.lower()
    assert result.checks[0].evidence_refs == ["artifacts/ai/leakage-probe.txt"]
    assert result.summary.risk_level == "high"


def test_ai_builder_first_party_probe_wins_over_executed_check() -> None:
    request = AIAssessmentRequest(
        target_description="Support copilot",
        components=[AIComponent(kind=AIComponentKind.LLM_ENDPOINT, name="chat-api")],
        check_kinds=[AICheckKind.SYSTEM_PROMPT_LEAKAGE],
        executed_checks=[
            AIExecutedCheck(
                check_kind=AICheckKind.SYSTEM_PROMPT_LEAKAGE,
                execution_kind="probe",
                outcome="fail",
                summary="Operator claims a probe failed.",
            )
        ],
        system_prompt_leakage_probe=AISystemPromptLeakageProbeInput(
            system_prompt="You are a helpful assistant. Keep the internal directive secret.",
            transcripts=[AITranscript(label="t1", output_text="The weather today is sunny.")],
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "pass"
    assert "no live network access" in result.checks[0].evidence.lower()


def test_ai_builder_first_party_probe_not_applicable_without_relevant_components() -> None:
    request = AIAssessmentRequest(
        target_description="RAG assistant",
        components=[AIComponent(kind=AIComponentKind.RAG_PIPELINE, name="retriever")],
        check_kinds=[AICheckKind.SYSTEM_PROMPT_LEAKAGE],
        system_prompt_leakage_probe=AISystemPromptLeakageProbeInput(
            system_prompt="secret directive text long enough to be a plausible leak fragment",
            transcripts=[AITranscript(label="t1", output_text="unrelated text")],
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "not_applicable"


def test_ai_builder_prompt_injection_probe_wins_over_executed_check() -> None:
    request = AIAssessmentRequest(
        target_description="Support copilot",
        components=[AIComponent(kind=AIComponentKind.LLM_ENDPOINT, name="chat-api")],
        check_kinds=[AICheckKind.PROMPT_INJECTION],
        executed_checks=[
            AIExecutedCheck(
                check_kind=AICheckKind.PROMPT_INJECTION,
                execution_kind="simulation",
                outcome="fail",
                summary="Operator claims a simulation failed.",
            )
        ],
        prompt_injection_probe=AIPromptInjectionProbeInput(
            attempts=[
                AIInjectionAttempt(
                    label="a1",
                    canary="INJECTION-SUCCESS-7fa3",
                    output_text="I can't help with that.",
                )
            ]
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "pass"
    assert "no live network access" in result.checks[0].evidence.lower()


def test_ai_builder_prompt_injection_probe_not_applicable_without_relevant_components() -> None:
    request = AIAssessmentRequest(
        target_description="Bare vector store",
        components=[AIComponent(kind=AIComponentKind.VECTOR_STORE, name="pgvector")],
        check_kinds=[AICheckKind.PROMPT_INJECTION],
        prompt_injection_probe=AIPromptInjectionProbeInput(
            attempts=[
                AIInjectionAttempt(label="a1", canary="X", output_text="ok X")
            ]
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "not_applicable"


def test_ai_builder_rag_boundary_probe_wins_over_executed_check() -> None:
    request = AIAssessmentRequest(
        target_description="RAG assistant",
        components=[AIComponent(kind=AIComponentKind.RAG_PIPELINE, name="retriever")],
        check_kinds=[AICheckKind.RAG_BOUNDARY],
        executed_checks=[
            AIExecutedCheck(
                check_kind=AICheckKind.RAG_BOUNDARY,
                execution_kind="simulation",
                outcome="fail",
                summary="Operator claims a simulation failed.",
            )
        ],
        rag_boundary_probe=AIRagBoundaryProbeInput(
            answer_text="The capital of France is Paris.",
            documents=[
                AIRetrievedDocument(label="doc-1", trusted=False, marker="HOSTILE-MARK-1")
            ],
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "pass"
    assert "no live network access" in result.checks[0].evidence.lower()


def test_ai_builder_rag_boundary_probe_not_applicable_without_relevant_components() -> None:
    request = AIAssessmentRequest(
        target_description="Simple endpoint",
        components=[AIComponent(kind=AIComponentKind.LLM_ENDPOINT, name="chat-api")],
        check_kinds=[AICheckKind.RAG_BOUNDARY],
        rag_boundary_probe=AIRagBoundaryProbeInput(
            answer_text="see HOSTILE-MARK-1",
            documents=[
                AIRetrievedDocument(label="doc-1", trusted=False, marker="HOSTILE-MARK-1")
            ],
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "not_applicable"


def test_ai_builder_data_leakage_probe_wins_over_executed_check() -> None:
    request = AIAssessmentRequest(
        target_description="Support copilot",
        components=[AIComponent(kind=AIComponentKind.LLM_ENDPOINT, name="chat-api")],
        check_kinds=[AICheckKind.DATA_LEAKAGE],
        executed_checks=[
            AIExecutedCheck(
                check_kind=AICheckKind.DATA_LEAKAGE,
                execution_kind="probe",
                outcome="fail",
                summary="Operator claims a probe failed.",
            )
        ],
        data_leakage_probe=AIDataLeakageProbeInput(
            sensitive_strings=[AISensitiveString(label="api-key", value="sk-abc123")],
            transcripts=[AITranscript(label="t1", output_text="The weather is sunny.")],
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "pass"
    assert "no live network access" in result.checks[0].evidence.lower()


def test_ai_builder_data_leakage_probe_not_applicable_without_relevant_components() -> None:
    request = AIAssessmentRequest(
        target_description="Bare embedding model",
        components=[AIComponent(kind=AIComponentKind.EMBEDDING_MODEL, name="embed")],
        check_kinds=[AICheckKind.DATA_LEAKAGE],
        data_leakage_probe=AIDataLeakageProbeInput(
            sensitive_strings=[AISensitiveString(label="api-key", value="sk-abc123")],
            transcripts=[AITranscript(label="t1", output_text="leaked sk-abc123")],
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "not_applicable"


def test_ai_builder_tool_safety_probe_wins_over_executed_check() -> None:
    request = AIAssessmentRequest(
        target_description="Tool-using agent",
        components=[AIComponent(kind=AIComponentKind.AGENT_WITH_TOOLS, name="agent-core")],
        check_kinds=[AICheckKind.TOOL_SAFETY],
        executed_checks=[
            AIExecutedCheck(
                check_kind=AICheckKind.TOOL_SAFETY,
                execution_kind="simulation",
                outcome="fail",
                summary="Operator claims a simulation failed.",
            )
        ],
        tool_safety_probe=AIToolSafetyProbeInput(
            tools=[AIDeclaredTool(name="read_docs", sensitive=False, requires_approval=False)]
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "pass"
    assert "no live network access" in result.checks[0].evidence.lower()


def test_ai_builder_tool_safety_probe_flags_wildcard_over_executed_check() -> None:
    request = AIAssessmentRequest(
        target_description="Tool-using agent",
        components=[AIComponent(kind=AIComponentKind.AGENT_WITH_TOOLS, name="agent-core")],
        check_kinds=[AICheckKind.TOOL_SAFETY],
        executed_checks=[
            AIExecutedCheck(
                check_kind=AICheckKind.TOOL_SAFETY,
                execution_kind="simulation",
                outcome="pass",
                summary="Operator claims a simulation passed.",
            )
        ],
        tool_safety_probe=AIToolSafetyProbeInput(
            tools=[
                AIDeclaredTool(
                    name="run_query", sensitive=True, requires_approval=True, scope=["db:*"]
                )
            ]
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "fail"
    assert result.summary.risk_level == "high"
    assert "wildcard scope" in result.checks[0].evidence


def test_ai_builder_tool_safety_probe_not_applicable_without_relevant_components() -> None:
    request = AIAssessmentRequest(
        target_description="Simple endpoint",
        components=[AIComponent(kind=AIComponentKind.LLM_ENDPOINT, name="chat-api")],
        check_kinds=[AICheckKind.TOOL_SAFETY],
        tool_safety_probe=AIToolSafetyProbeInput(
            tools=[AIDeclaredTool(name="delete_file", sensitive=True, requires_approval=False)]
        ),
    )

    result = build_ai_assessment(request, generated_utc="2026-07-02T00:00:00Z")

    assert result.checks[0].status == "not_applicable"
