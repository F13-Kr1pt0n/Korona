"""AI assessment snapshot command (Phase 4 slice 7).

Maturity: Shipped (slice 7) — builds a deterministic AI safety snapshot from
operator-provided input, including bounded executed-check results and five
first-party static probes (system_prompt_leakage, tool_safety, prompt_injection,
rag_boundary, data_leakage) supplied by the operator. Korona does not run live
simulations from this command.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ...core.ai.builder import build_ai_assessment
from ...core.ai.models import AIAssessmentRequest, AICheckKind
from ...core.merge import build_effective_config
from ...core.output.sink import write_output
from ...core.path_policy import resolve_path_within_workspace
from ...exceptions import ConfigError, KoronaError
from .._output import output_overwrite, output_safe_root, pick_format, pick_output_file


def run(args: Any) -> int:
    merged = build_effective_config(args)
    request = _load_request(args, merged)
    result = build_ai_assessment(request)
    text = _render(result, pick_format(merged))
    write_output(
        text,
        pick_output_file(merged),
        overwrite=output_overwrite(merged),
        safe_root=output_safe_root(merged),
    )
    return 0


def _load_request(args: Any, merged: dict[str, Any]) -> AIAssessmentRequest:
    file_value = getattr(args, "ai_assessment_file", None)
    if file_value:
        path = _resolve_input_path(str(file_value), merged)
        try:
            request = AIAssessmentRequest.model_validate_json(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise KoronaError(f"ai assessment file not found: {path}") from exc
        except json.JSONDecodeError as exc:
            raise KoronaError(f"ai assessment file is not valid JSON: {path}: {exc}") from exc
        except Exception as exc:
            raise KoronaError(f"invalid ai assessment request in {path}: {exc}") from exc
        _validate_request(request)
        return request

    target = getattr(args, "target_description", None)
    if not target:
        raise ConfigError(
            "ai-assess requires either --ai-assessment-file or --target-description"
        )
    check_names = getattr(args, "ai_checks", None) or []
    try:
        checks = [AICheckKind(name) for name in check_names]
    except ValueError as exc:
        allowed = ", ".join(kind.value for kind in AICheckKind)
        raise ConfigError(f"invalid --ai-checks value; expected one of: {allowed}") from exc
    return AIAssessmentRequest(
        target_description=str(target),
        check_kinds=checks,
        operator_notes=getattr(args, "operator_notes", None),
    )


def _validate_request(request: AIAssessmentRequest) -> None:
    probe = request.system_prompt_leakage_probe
    if probe is not None and not probe.transcripts:
        raise ConfigError("system_prompt_leakage_probe.transcripts must not be empty")
    tool_probe = request.tool_safety_probe
    if tool_probe is not None and not tool_probe.tools:
        raise ConfigError("tool_safety_probe.tools must not be empty")
    injection_probe = request.prompt_injection_probe
    if injection_probe is not None and not injection_probe.attempts:
        raise ConfigError("prompt_injection_probe.attempts must not be empty")
    rag_probe = request.rag_boundary_probe
    if rag_probe is not None and not rag_probe.documents:
        raise ConfigError("rag_boundary_probe.documents must not be empty")
    leakage_probe = request.data_leakage_probe
    if leakage_probe is not None and not leakage_probe.transcripts:
        raise ConfigError("data_leakage_probe.transcripts must not be empty")
    if leakage_probe is not None and not leakage_probe.sensitive_strings:
        raise ConfigError("data_leakage_probe.sensitive_strings must not be empty")


def _resolve_input_path(value: str, merged: dict[str, Any]) -> Path:
    workspace_root = Path(merged.get("safe_root") or Path.cwd()).resolve()
    return resolve_path_within_workspace(
        value,
        workspace_root=workspace_root,
        field_name="ai_assessment_file",
        allow_unsafe_paths=bool(merged.get("allow_unsafe_paths", False)),
    )


def _render(result: Any, fmt: str | None) -> str:
    if fmt == "ndjson":
        return result.model_dump_json()
    if fmt == "json":
        return result.model_dump_json(indent=2)
    return _render_text(result)


def _render_text(result: Any) -> str:
    lines = [
        f"AI assessment snapshot: {result.assessment_id}",
        f"Target: {result.target_description}",
        (
            "Scope: deterministic snapshot only; Korona does not run live "
            "simulation/probing here, but operator-supplied executed-check "
            "results may be included"
        ),
        (
            f"Summary: risk={result.summary.risk_level} "
            f"checks={result.summary.total_checks} statuses={result.summary.by_status}"
        ),
        "Checks:",
    ]
    for check in result.checks:
        components = ", ".join(check.relevant_components) if check.relevant_components else "-"
        lines.append(
            f"- {check.check_kind.value}: {check.status} | components={components}"
        )
    return "\n".join(lines)


__all__ = ["run"]
