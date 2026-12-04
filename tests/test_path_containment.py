from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path

import pytest

from korona.cli.commands import export
from korona.core.execution import events as events_module
from korona.core.execution.orchestrator import execute_plan
from korona.core.merge import build_effective_config
from korona.core.models.results import ParsedHost, ParsedPhaseResult, ParsedPort
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan
from korona.exceptions import ConfigError
from korona.storage.repositories import parsed_repo, scan_repo
from korona.storage.sqlite import connect, tx


@pytest.fixture(autouse=True)
def _reset_sink_after_each():
    yield
    events_module.reset_sink()


def test_build_effective_config_rejects_profile_name_traversal(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    with pytest.raises(ConfigError, match="profile"):
        build_effective_config(
            {
                "safe_root": str(workspace),
                "profile_dir": "profiles",
                "load_profile": "../evil",
            }
        )



def test_build_effective_config_rejects_profile_dir_outside_safe_root(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    with pytest.raises(ConfigError, match="profile_dir"):
        build_effective_config(
            {
                "safe_root": str(workspace),
                "profile_dir": "../profiles",
                "save_profile": "nightly",
            }
        )



def test_build_effective_config_saves_profile_inside_safe_root(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    merged = build_effective_config(
        {
            "safe_root": str(workspace),
            "profile_dir": "profiles",
            "save_profile": "nightly",
            "workers": 11,
        }
    )

    saved = workspace / "profiles" / "nightly.json"
    assert saved.exists()
    payload = json.loads(saved.read_text(encoding="utf-8"))
    assert payload["name"] == "nightly"
    assert merged["workers"] == 11



def test_build_effective_config_allows_outside_profile_dir_with_override(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside-profiles"
    workspace.mkdir()

    build_effective_config(
        {
            "safe_root": str(workspace),
            "profile_dir": str(outside),
            "save_profile": "nightly",
            "allow_unsafe_paths": True,
        }
    )

    assert (outside / "nightly.json").exists()



def test_execute_plan_emits_warning_event_for_allow_unsafe_paths(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside-outdir"
    workspace.mkdir()

    cfg = ScanConfig(
        targets=TargetSpec(targets=["127.0.0.1"]),
        ports=PortsSpec(ports="22"),
    )
    plan = build_plan(cfg, outdir=str(outside))
    report = execute_plan(
        plan,
        cfg,
        outdir=outside,
        dry_run=True,
        skip_preflight=True,
        effective_config_path=str(outside / "effective_config.json"),
        path_audit={
            "workspace_root": str(workspace),
            "resolved_outdir": str(outside.resolve()),
            "allow_unsafe_paths": True,
        },
    )

    events = [json.loads(line) for line in Path(report.events_path).read_text().splitlines() if line]
    warning = next(
        event
        for event in events
        if event["event_type"] == "ERROR" and event.get("tags", {}).get("severity") == "warning"
    )
    assert warning["payload"]["details"]["allow_unsafe_paths"] is True
    assert warning["payload"]["details"]["resolved_outdir"] == str(outside.resolve())



def test_execute_plan_warning_event_precedes_plan_built(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside-outdir"
    workspace.mkdir()

    cfg = ScanConfig(
        targets=TargetSpec(targets=["127.0.0.1"]),
        ports=PortsSpec(ports="22"),
    )
    plan = build_plan(cfg, outdir=str(outside))
    report = execute_plan(
        plan,
        cfg,
        outdir=outside,
        dry_run=True,
        skip_preflight=True,
        effective_config_path=str(outside / "effective_config.json"),
        path_audit={
            "workspace_root": str(workspace),
            "resolved_outdir": str(outside.resolve()),
            "allow_unsafe_paths": True,
        },
    )

    types = [json.loads(line)["event_type"] for line in Path(report.events_path).read_text().splitlines() if line]
    assert types[0] == "ERROR"
    assert types[1] == "PLAN_BUILT"



def test_export_rejects_outdir_outside_workspace_root(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    outdir = tmp_path / "outside"
    workspace.mkdir()
    outdir.mkdir()
    (outdir / "korona.db").touch()

    args = Namespace(
        outdir=str(outdir),
        safe_root=str(workspace),
        allow_unsafe_paths=False,
        run_id="run-1",
        json=True,
        ndjson=False,
        output_format="",
        output_file="",
        overwrite=False,
        targets=[],
        profile="",
        load_profile="",
        config_file="",
        use_env=False,
        dry_run=False,
        no_db=False,
    )

    with pytest.raises(ConfigError) as excinfo:
        export.run(args)
    assert "outdir" in str(excinfo.value)
    assert "--allow-unsafe-paths" in str(excinfo.value)



def test_export_allows_outdir_outside_workspace_root_with_override(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    outdir = tmp_path / "outside"
    workspace.mkdir()
    outdir.mkdir()
    db = outdir / "korona.db"
    with connect(db) as conn, tx(conn):
        scan_repo.insert_scan(
            conn,
            scan_id="scan-1",
            plan_id="plan-1",
            created_utc="2026-05-24T00:00:00Z",
        )
        scan_repo.insert_run(
            conn,
            run_id="run-1",
            scan_id="scan-1",
            outdir=str(outdir),
            started_utc="2026-05-24T00:00:00Z",
        )
        scan_repo.mark_run_done(
            conn,
            run_id="run-1",
            ended_utc="2026-05-24T00:01:00Z",
            succeeded=True,
            duration_ms=60000,
        )
        parsed_repo.insert_parsed_phase(
            conn,
            run_id="run-1",
            phase_id="phase-1",
            result=ParsedPhaseResult(
                hosts=[
                    ParsedHost(
                        address="10.0.0.1",
                        ports=[ParsedPort(port=22, proto="tcp", state="open", service="ssh")],
                    )
                ]
            ),
        )

    args = Namespace(
        outdir=str(outdir),
        safe_root=str(workspace),
        allow_unsafe_paths=True,
        run_id="run-1",
        json=True,
        ndjson=False,
        output_format="",
        output_file="",
        overwrite=False,
        targets=[],
        profile="",
        load_profile="",
        config_file="",
        use_env=False,
        dry_run=False,
        no_db=False,
    )

    inventory = export.run(args)
    assert inventory.run_id == "run-1"
