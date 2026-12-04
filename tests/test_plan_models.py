from korona.core.models.engine import CommandSpec, EngineRef
from korona.core.models.scan import Phase, ScanPlan
from korona.utils.canonical import canonical_json, stable_hash_id


def test_plan_models_roundtrip_and_ids():
    engine = EngineRef(name="masscan", path="/usr/bin/masscan")

    cmd_payload = {
        "engine": engine.model_dump(),
        "argv": ["masscan", "-p", "80", "10.0.0.1"],
        "timeout_s": 120,
        "output_files": ["raw/masscan.json"],
        "meta": {"purpose": "fast_port_scan"},
        "env": {},
        "stdout_path": None,
        "stderr_path": None,
        "cwd": None,
    }
    cmd_id = stable_hash_id(cmd_payload, prefix="cmd_")
    cmd = CommandSpec(
        id=cmd_id,
        engine=engine,
        argv=cmd_payload["argv"],
        timeout_s=120,
        output_files=["raw/masscan.json"],
        meta={"purpose": "fast_port_scan"},
    )

    phase_payload = {
        "kind": "port_scan",
        "name": "Masscan port scan",
        "commands": [cmd.model_dump()],
        "policy_notes": [],
        "artifacts": {"raw_json": "raw/masscan.json"},
        "meta": {"targets_count": 1, "tcp_ports_count": 1},
    }
    phase_id = stable_hash_id(phase_payload, prefix="ph_")
    phase = Phase(
        id=phase_id,
        kind="port_scan",
        name="Masscan port scan",
        commands=[cmd],
        policy_notes=[],
        artifacts={"raw_json": "raw/masscan.json"},
        meta={"targets_count": 1, "tcp_ports_count": 1},
    )

    plan_payload = {
        "created_utc": "2026-02-08T12:00:00Z",
        "outdir": "./korona_out/test_models",
        "phases": [phase.model_dump()],
        "artifacts": {"audit": "audit.ndjson"},
        "summary": {"engine": "masscan"},
    }
    plan_id = stable_hash_id(plan_payload, prefix="plan_")

    plan = ScanPlan(
        plan_id=plan_id,
        created_utc=plan_payload["created_utc"],
        outdir=plan_payload["outdir"],
        phases=[phase],
        artifacts=plan_payload["artifacts"],
        summary=plan_payload["summary"],
    )

    dumped = plan.model_dump()
    assert dumped["plan_id"].startswith("plan_")
    assert dumped["phases"][0]["id"].startswith("ph_")
    assert dumped["phases"][0]["commands"][0]["id"].startswith("cmd_")

    canonical = canonical_json(dumped)
    assert canonical == canonical_json(plan.model_dump())

    rebuilt = ScanPlan(**dumped)
    assert canonical_json(rebuilt.model_dump()) == canonical
