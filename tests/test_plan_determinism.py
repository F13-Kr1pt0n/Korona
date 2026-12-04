from korona.core.models.engine import CommandSpec, EngineRef
from korona.core.models.scan import Phase, ScanPlan
from korona.utils.canonical import canonical_json, stable_hash_id


def test_scan_plan_serializes_deterministically():
    engine = EngineRef(name="nmap", path="/usr/bin/nmap")

    cmd_payload = {
        "engine": engine.model_dump(),
        "argv": ["nmap", "-sS", "-p", "22,80", "192.168.1.1"],
        "timeout_s": 3600,
        "output_files": ["raw/nmap.xml"],
        "meta": {"purpose": "inventory"},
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
        timeout_s=3600,
        output_files=["raw/nmap.xml"],
        meta={"purpose": "inventory"},
    )

    phase_payload = {
        "kind": "service_enum",
        "name": "Nmap service enumeration",
        "commands": [cmd.model_dump()],
        "policy_notes": ["timing clamped T4->T3"],
        "artifacts": {"raw_xml": "raw/nmap.xml"},
        "meta": {"targets_count": 1, "tcp_ports_count": 2},
    }
    phase_id = stable_hash_id(phase_payload, prefix="ph_")

    phase = Phase(
        id=phase_id,
        kind="service_enum",
        name="Nmap service enumeration",
        commands=[cmd],
        policy_notes=["timing clamped T4->T3"],
        artifacts={"raw_xml": "raw/nmap.xml"},
        meta={"targets_count": 1, "tcp_ports_count": 2},
    )

    plan_payload = {
        "created_utc": "2026-02-08T00:00:00Z",
        "outdir": "./korona_out/test",
        "phases": [phase.model_dump()],
        "artifacts": {"audit": "audit.ndjson"},
        "summary": {"engine": "nmap"},
    }
    plan_id = stable_hash_id(plan_payload, prefix="plan_")

    plan = ScanPlan(
        plan_id=plan_id,
        created_utc="2026-02-08T00:00:00Z",
        outdir="./korona_out/test",
        phases=[phase],
        artifacts={"audit": "audit.ndjson"},
        summary={"engine": "nmap"},
    )

    a = canonical_json(plan.model_dump())
    b = canonical_json(plan.model_dump())
    assert a == b

    plan2 = ScanPlan(**plan.model_dump())
    assert canonical_json(plan2.model_dump()) == a
    assert plan2.plan_id == plan.plan_id
