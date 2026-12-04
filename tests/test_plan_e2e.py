"""P2-T08: end-to-end plan matrix.

Cross-product all 6 built-in profiles against 3 target patterns. For each
cell, build a plan twice via the same path the CLI uses and assert:
  * the plan is built without error,
  * the plan_id is deterministic across two runs,
  * no real DNS / network call escaped the test (socket.gethostbyname_ex
    is monkeypatched to a fixed answer; we count invocations),
  * the plan has >= 1 phase and a known engine.

No production code is modified. No subprocess. No real network.
"""

from __future__ import annotations

import socket

import pytest

from korona.core.merge import build_effective_config
from korona.core.models.scan import ScanConfig
from korona.core.planning.planner import build_plan

PROFILES = [
    "discovery",
    "inventory",
    "service-enum",
    "web-audit",
    "vuln-audit",
    "compliance",
]

TARGETS = [
    "127.0.0.1",      # single IPv4 - no DNS
    "192.0.2.0/30",   # RFC 5737 doc-only CIDR - no DNS
    "example.com",    # hostname - DNS is monkeypatched
]

# Targets that legitimately require DNS resolution.
_HOSTNAME_TARGETS = {"example.com"}


def _build(target: str, profile: str):
    """Mirror cli/commands/plan.py:run path without printing.

    High-impact profiles (e.g. ``vuln-audit``) require explicit acknowledgments
    under the policy gate that ``build_plan()`` now runs. This is a planning
    determinism/shape test, not a policy test, so acknowledge up front to
    exercise the planning path rather than the gate.
    """
    merged = build_effective_config(
        {
            "targets": target,
            "profile": profile,
            "ack_risk": True,
            "ack_auth": True,
            "ack_impact": True,
        }
    )
    cfg = ScanConfig.from_args(merged)
    return build_plan(cfg)


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("target", TARGETS)
def test_plan_matrix(profile: str, target: str, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[tuple, dict]] = []

    def fake_gethostbyname_ex(*args, **kwargs):
        calls.append((args, kwargs))
        # Return a fixed RFC-5737 doc-only IP so nothing leaves the box.
        return ("example.com", [], ["192.0.2.1"])

    # Patch at the module where target_resolver imports it (`socket`).
    monkeypatch.setattr(socket, "gethostbyname_ex", fake_gethostbyname_ex)

    plan_a = _build(target, profile)
    plan_b = _build(target, profile)

    # Determinism: identical inputs -> identical plan_id.
    assert plan_a.plan_id == plan_b.plan_id, (
        f"plan_id changed between runs for profile={profile!r} target={target!r}: "
        f"{plan_a.plan_id} != {plan_b.plan_id}"
    )

    # Shape: at least one phase, engine is one of the supported scanners.
    assert len(plan_a.phases) >= 1, f"no phases for {profile!r}/{target!r}"
    engine = plan_a.summary.get("engine")
    assert engine in ("nmap", "masscan"), (
        f"unexpected engine {engine!r} for {profile!r}/{target!r}"
    )

    # Network hygiene: DNS only called for the hostname case, and never for
    # IP / CIDR inputs. We allow more than one call for the hostname case
    # because we deliberately build the plan twice.
    if target in _HOSTNAME_TARGETS:
        assert len(calls) >= 1, (
            f"expected DNS resolution for hostname target {target!r}, got 0 calls"
        )
    else:
        assert len(calls) == 0, (
            f"unexpected DNS call for non-hostname target {target!r}: {calls!r}"
        )
