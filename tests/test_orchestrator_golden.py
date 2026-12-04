from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path

import pytest

from korona.core.execution import events as events_module
from korona.core.execution import orchestrator
from korona.core.execution.subprocess_runner import CommandResult
from korona.core.models.engine import EngineConfig
from korona.core.models.results import ParsedPhaseResult
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan

GOLDEN_PATH = Path(__file__).with_name("golden") / "orchestrator_event_order.json"


@pytest.fixture(autouse=True)
def _reset_sink_after_each() -> Generator[None, None, None]:
    yield
    events_module.reset_sink()


def _event_signature(event: dict) -> str:
    phase_id = event.get("payload", {}).get("phase_id")
    return f"{event['event_type']}:{phase_id}" if phase_id else event["event_type"]


def _load_golden() -> list[str]:
    data = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    return data["event_signatures"]


def test_event_order_golden_baseline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = ScanConfig(
        targets=TargetSpec(targets=["10.0.0.1"]),
        ports=PortsSpec(ports="22,80"),
        engine=EngineConfig(
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        ),
    )
    plan = build_plan(cfg, outdir=str(tmp_path))

    def fake_run(spec, **kwargs):
        return CommandResult(
            exit_code=0,
            started_utc="2026-05-27T00:00:00Z",
            ended_utc="2026-05-27T00:00:00Z",
            duration_ms=1,
            stdout_path=spec.stdout_path,
            stderr_path=spec.stderr_path,
            timed_out=False,
            env_sanitized=[],
        )

    def fake_parse(*args, **kwargs):
        return ParsedPhaseResult()

    monkeypatch.setattr(orchestrator, "run_command", fake_run)
    monkeypatch.setattr(orchestrator, "_parse_command_output", fake_parse)

    report = orchestrator.execute_plan(
        plan,
        cfg,
        outdir=tmp_path,
        skip_preflight=True,
        write_db=False,
    )

    events = [json.loads(line) for line in Path(report.events_path).read_text().splitlines() if line]
    signatures = [_event_signature(event) for event in events]

    assert report.succeeded is True
    assert signatures == _load_golden()
