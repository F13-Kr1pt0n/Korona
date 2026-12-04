# tests/test_matrix.py
from korona.spec.matrix import VALIDATION_MATRIX, evaluate_matrix


def test_matrix_loads():
    assert "conflicts" in VALIDATION_MATRIX
    assert "mode_requirements" in VALIDATION_MATRIX
    assert "ack_requirements" in VALIDATION_MATRIX
    assert "safety_constraints" in VALIDATION_MATRIX


def test_conflict_reverse_dns():
    cfg = {"reverse_dns": True, "no_reverse_dns": True}
    res = evaluate_matrix(cfg)
    assert res.ok is False
    assert any(i.kind == "conflict" for i in res.issues)


def test_mode_requires_delta_db():
    cfg = {"orchestrator_mode": True, "delta_db": None}
    res = evaluate_matrix(cfg)
    assert res.ok is False
    assert any(i.kind == "missing_required" for i in res.issues)


def test_ack_risk_required_for_null_scan():
    cfg = {"scan_type": "null", "ack_risk": False}
    res = evaluate_matrix(cfg)
    assert res.ok is False
    assert any(i.kind == "missing_ack" for i in res.issues)


def test_ack_impact_required_for_high_rate():
    cfg = {"max_rate": 50000, "ack_impact": False}
    res = evaluate_matrix(cfg)
    assert res.ok is False
    assert any(i.kind == "missing_ack" for i in res.issues)


def test_ack_impact_boundary_just_above():
    cfg = {"max_rate": 10001, "ack_impact": False}
    res = evaluate_matrix(cfg)
    assert any(i.kind == "missing_ack" for i in res.issues)


def test_ack_impact_boundary_at_threshold():
    cfg = {"max_rate": 10000, "ack_impact": False}
    res = evaluate_matrix(cfg)
    assert not any(i.kind == "missing_ack" for i in res.issues)


def test_schedule_requires_agent_mode():
    cfg = {"schedule": "0 0 * * *", "agent_mode": False}
    res = evaluate_matrix(cfg)
    assert res.ok is False
    assert any(i.kind == "missing_required" for i in res.issues)


def test_safety_caps_max_rate():
    cfg = {"safety": "safe", "max_rate": 1000}
    res = evaluate_matrix(cfg)
    assert res.ok is False
    assert any(i.kind == "constraint" for i in res.issues)
