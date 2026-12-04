"""Tests for korona.core.planning.engine_selector.select_engine.

One case per decision branch in the contract.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from korona.core.models.engine import EngineConfig
from korona.core.models.planning import ResolvedPorts, ResolvedTargets
from korona.core.models.scan import PerformanceConfig, ScanConfig
from korona.core.planning.engine_selector import select_engine


def _cfg(engine: str = "auto", max_rate: int | None = None) -> ScanConfig:
    return ScanConfig(
        engine=EngineConfig(engine=engine),
        performance=PerformanceConfig(max_rate=max_rate),
    )


def _targets(n: int) -> ResolvedTargets:
    return ResolvedTargets(ipv4=tuple(f"10.0.0.{i % 255}" for i in range(n)))


def _ports(n: int) -> ResolvedPorts:
    return ResolvedPorts(tcp=tuple(range(1, n + 1)))


# --- Rule 1: explicit single engine wins, even with a high rate ---

def test_explicit_nmap_overrides_high_rate() -> None:
    choice = select_engine(_cfg(engine="nmap", max_rate=50000), _targets(1), _ports(1))
    assert choice.primary == "nmap"
    assert choice.hybrid is False
    assert choice.rationale == "explicit user choice"


def test_explicit_masscan() -> None:
    choice = select_engine(_cfg(engine="masscan"), _targets(1), _ports(1))
    assert choice.primary == "masscan"
    assert choice.hybrid is False
    assert choice.rationale == "explicit user choice"


# --- Rule 2: explicit hybrid ---

def test_explicit_hybrid_uses_masscan_primary() -> None:
    choice = select_engine(_cfg(engine="hybrid"), _targets(1), _ports(1))
    assert choice.primary == "masscan"
    assert choice.hybrid is True
    assert choice.rationale == "explicit hybrid request"


# --- Rule 4: auto + high rate ---

def test_auto_high_rate_picks_masscan() -> None:
    choice = select_engine(_cfg(engine="auto", max_rate=20000), _targets(1), _ports(1))
    assert choice.primary == "masscan"
    assert choice.hybrid is False
    assert choice.rationale == "rate > 10000 favors masscan"


# --- Rule 5: auto + large surface ---

def test_auto_large_surface_uses_hybrid() -> None:
    choice = select_engine(_cfg(engine="auto"), _targets(1001), _ports(101))
    assert choice.primary == "masscan"
    assert choice.hybrid is True
    assert choice.rationale == "large surface; masscan-discover + nmap-enum hybrid"


# --- Rule 6: auto + small set -> default nmap ---

def test_auto_small_falls_back_to_nmap() -> None:
    choice = select_engine(_cfg(engine="auto"), _targets(5), _ports(20))
    assert choice.primary == "nmap"
    assert choice.hybrid is False
    assert choice.rationale == "default nmap path"


# --- Rule 4 boundary: max_rate == 10000 must NOT trigger rule 4 ---

def test_auto_max_rate_boundary_not_triggered() -> None:
    # 10000 is the boundary: rule 4 requires strictly greater than 10000.
    # With a small target/port set, falls all the way through to rule 6.
    choice = select_engine(_cfg(engine="auto", max_rate=10000), _targets(5), _ports(5))
    assert choice.primary == "nmap"
    assert choice.hybrid is False
    assert choice.rationale == "default nmap path"


# --- Rule 5 boundaries: both conditions are strict > ---

@pytest.mark.parametrize(
    "n_targets,n_ports",
    [
        (1000, 101),   # targets not strictly greater than 1000
        (1001, 100),   # ports not strictly greater than 100
        (1000, 100),   # neither
    ],
)
def test_auto_boundary_not_triggering_hybrid(n_targets: int, n_ports: int) -> None:
    choice = select_engine(_cfg(engine="auto"), _targets(n_targets), _ports(n_ports))
    assert choice.primary == "nmap"
    assert choice.hybrid is False
    assert choice.rationale == "default nmap path"


def test_returned_choice_is_frozen() -> None:
    choice = select_engine(_cfg(engine="nmap"), _targets(1), _ports(1))
    with pytest.raises(ValidationError):
        choice.primary = "masscan"  # type: ignore[misc]
