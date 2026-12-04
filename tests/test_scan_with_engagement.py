from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta

from korona.cli import root
from korona.core.execution import events as ev
from korona.core.execution.paths import db_path, run_outdir
from korona.core.execution.state_manager import RunState
from korona.core.models.engagement import Engagement
from korona.core.models.engine import EngineConfig
from korona.core.models.scan import PortsSpec, ScanConfig
from korona.core.models.target import TargetSpec
from korona.core.planning.planner import build_plan
from korona.storage.repositories import engagement_repo, run_state_repo, scan_repo
from korona.storage.sqlite import connect, tx


def _seed_engagement(reg_dir, scope, **overrides):
    fields = dict(
        engagement_id="eng_run1", name="n", operator_id="op-9",
        approved_scope=scope, created_utc=datetime(2026, 1, 1, tzinfo=UTC),
    )
    fields.update(overrides)
    with connect(reg_dir / "korona.db") as conn:
        engagement_repo.insert_engagement(conn, Engagement(**fields))


def test_scan_with_in_scope_engagement_persists_link(tmp_path):
    _seed_engagement(tmp_path, ["127.0.0.0/30"])
    outdir = tmp_path / "out"
    code = root.main([
        "scan", "--targets", "127.0.0.1", "--dry-run",
        "--engagement-id", "eng_run1",
        "--safe-root", str(tmp_path),
        "--outdir", str(outdir),
    ])
    assert code == 0
    db = next(outdir.rglob("korona.db"))
    with connect(db) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT engagement_id, operator_id FROM scans"
        ).fetchall()
    assert any(r["engagement_id"] == "eng_run1" for r in rows)
    assert any(r["operator_id"] == "op-9" for r in rows)


def test_scan_out_of_scope_engagement_is_blocked(tmp_path):
    _seed_engagement(tmp_path, ["10.0.0.0/30"])
    code = root.main([
        "scan", "--targets", "127.0.0.1", "--dry-run",
        "--engagement-id", "eng_run1", "--safe-root", str(tmp_path),
        "--outdir", str(tmp_path / "o"),
    ])
    assert code != 0


def test_scan_without_engagement_unchanged(tmp_path):
    # No-op path preserved: scan with no --engagement-id still succeeds.
    code = root.main([
        "scan", "--targets", "127.0.0.1", "--dry-run",
        "--safe-root", str(tmp_path), "--outdir", str(tmp_path / "o2"),
    ])
    assert code == 0


# ---------------------------------------------------------------------------
# Resume re-enforcement (CHECK 4): a resume must re-load and re-check the
# engagement gate. Resuming a run whose engagement has since CLOSED or EXPIRED
# must block, even though the stored plan/state predate the status change.
# ---------------------------------------------------------------------------


def _config_for(targets):
    return ScanConfig(
        targets=TargetSpec(targets=targets),
        ports=PortsSpec(ports="22,80"),
        engine=EngineConfig(
            disable_service_scan=True,
            disable_os_detection=True,
            disable_script_scan=True,
        ),
    )


def _iso_now():
    text = datetime.now(UTC).isoformat(timespec="milliseconds")
    return text.replace("+00:00", "Z")


def _write_plan_files(outdir, plan, cfg):
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "plan.json").write_text(
        json.dumps(plan.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (outdir / "effective_config.json").write_text(
        json.dumps(cfg.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _insert_interrupted_run(outdir, plan):
    """Insert an interrupted (ended_utc IS NULL) run + run_state. Returns run_id."""
    outdir.mkdir(parents=True, exist_ok=True)
    db = db_path(outdir)
    run_id = ev.new_run_id()
    scan_id = ev.new_scan_id()
    now = _iso_now()
    run_outdir(outdir, run_id).mkdir(parents=True, exist_ok=True)
    state = RunState(
        run_id=run_id, scan_id=scan_id, plan_id=plan.plan_id,
        completed_phase_ids=(), started_utc=now, updated_utc=now,
    )
    with connect(db) as conn, tx(conn):
        scan_repo.insert_scan(conn, scan_id=scan_id, plan_id=plan.plan_id, created_utc=now)
        scan_repo.insert_plan(
            conn, plan, target_count=1, tcp_port_count=2, udp_port_count=0,
            created_utc=now,
        )
        scan_repo.insert_phases(conn, plan)
        scan_repo.insert_run(
            conn, run_id=run_id, scan_id=scan_id,
            outdir=str(run_outdir(outdir, run_id)), started_utc=now,
        )
        run_state_repo.upsert_state(conn, state)
    return run_id


def test_resume_blocks_when_engagement_closed(tmp_path, capsys):
    # Active, in-scope engagement; an interrupted run exists.
    _seed_engagement(tmp_path, ["127.0.0.0/30"])
    outdir = tmp_path / "out"
    cfg = _config_for(["127.0.0.1"])
    plan = build_plan(cfg, outdir=str(outdir))
    _write_plan_files(outdir, plan, cfg)
    _insert_interrupted_run(outdir, plan)

    # The engagement is closed AFTER the run was interrupted.
    with connect(tmp_path / "korona.db") as conn:
        engagement_repo.set_status(conn, "eng_run1", "closed", _iso_now())

    code = root.main([
        "resume", "--dry-run", "--engagement-id", "eng_run1",
        "--safe-root", str(tmp_path), "--outdir", str(outdir),
    ])
    assert code != 0
    assert "closed" in capsys.readouterr().err


def test_resume_blocks_when_engagement_window_expired(tmp_path):
    # Active engagement whose window has already closed (out-of-window).
    past = datetime.now(UTC) - timedelta(days=2)
    _seed_engagement(
        tmp_path, ["127.0.0.0/30"],
        window_start=past - timedelta(days=1),
        window_end=past,
    )
    outdir = tmp_path / "out"
    cfg = _config_for(["127.0.0.1"])
    plan = build_plan(cfg, outdir=str(outdir))
    _write_plan_files(outdir, plan, cfg)
    _insert_interrupted_run(outdir, plan)

    code = root.main([
        "resume", "--dry-run", "--engagement-id", "eng_run1",
        "--safe-root", str(tmp_path), "--outdir", str(outdir),
    ])
    assert code != 0


def test_resume_with_active_in_scope_engagement_succeeds(tmp_path):
    # Control: an active, in-scope engagement still allows resume to complete.
    _seed_engagement(tmp_path, ["127.0.0.0/30"])
    outdir = tmp_path / "out"
    cfg = _config_for(["127.0.0.1"])
    plan = build_plan(cfg, outdir=str(outdir))
    _write_plan_files(outdir, plan, cfg)
    _insert_interrupted_run(outdir, plan)

    code = root.main([
        "resume", "--dry-run", "--engagement-id", "eng_run1",
        "--safe-root", str(tmp_path), "--outdir", str(outdir),
    ])
    assert code == 0
