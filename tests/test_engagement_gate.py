from __future__ import annotations

from datetime import UTC, datetime

import pytest

from korona.core.models.engagement import Engagement
from korona.core.models.planning import ResolvedTargets
from korona.core.policy import engagement_gate
from korona.core.policy.gates import PolicyGateError


def _eng(**kw):
    base = dict(
        engagement_id="eng_1", name="n", operator_id="o",
        approved_scope=["10.0.0.0/30"],
        created_utc=datetime(2026, 1, 1, tzinfo=UTC),
    )
    base.update(kw)
    return Engagement(**base)


NOW = datetime(2026, 6, 15, tzinfo=UTC)


def test_authorized_returns_no_issues():
    rt = ResolvedTargets(ipv4=("10.0.0.1",))
    assert engagement_gate.enforce_engagement(
        _eng(), rt, now=NOW, max_targets=10000
    ) == []


def test_out_of_scope_blocks():
    rt = ResolvedTargets(ipv4=("10.9.9.9",))
    issues = engagement_gate.enforce_engagement(_eng(), rt, now=NOW, max_targets=10000)
    assert any("outside approved engagement scope" in i for i in issues)


def test_closed_blocks():
    rt = ResolvedTargets(ipv4=("10.0.0.1",))
    issues = engagement_gate.enforce_engagement(
        _eng(status="closed"), rt, now=NOW, max_targets=10000
    )
    assert any("closed" in i for i in issues)


def test_out_of_window_blocks():
    rt = ResolvedTargets(ipv4=("10.0.0.1",))
    e = _eng(window_start=datetime(2026, 7, 1, tzinfo=UTC))
    issues = engagement_gate.enforce_engagement(e, rt, now=NOW, max_targets=10000)
    assert any("window" in i for i in issues)


def test_cap_fails_closed():
    # C1: a /16 vs cap=4 -> scope-too-large block, not a best-effort pass.
    rt = ResolvedTargets(ipv4=("10.0.0.1",))
    e = _eng(approved_scope=["10.0.0.0/16"])
    issues = engagement_gate.enforce_engagement(e, rt, now=NOW, max_targets=4)
    assert any("too large to verify" in i for i in issues)


def test_build_plan_aggregates_both_gates():
    # C3: out-of-scope (engagement) + missing acks (matrix) -> ONE error, BOTH.
    from korona.core.merge import build_effective_config
    from korona.core.models.scan import ScanConfig
    from korona.core.planning.planner import build_plan

    merged = build_effective_config(
        {
            "targets": "10.9.9.9",       # outside engagement scope
            "profile": "vuln-audit",     # high-impact -> requires acks (omitted)
        }
    )
    cfg = ScanConfig.from_args(merged)
    e = _eng(approved_scope=["10.0.0.0/30"])
    with pytest.raises(PolicyGateError) as ei:
        build_plan(cfg, engagement=e)
    issues = list(ei.value.issues)
    assert any("outside approved engagement scope" in i for i in issues)  # engagement
    assert any("ack" in i.lower() for i in issues)                        # matrix
