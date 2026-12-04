"""Tests for korona.core.planning.port_resolver.resolve_ports."""

from __future__ import annotations

import pytest

from korona.core.models.planning import ResolvedPorts
from korona.core.models.scan import PortsSpec
from korona.core.planning.port_resolver import resolve_ports
from korona.exceptions import PortRangeError, UnknownPresetError


def test_single_port():
    out = resolve_ports(PortsSpec(ports="22"))
    assert out.tcp == (22,)
    assert out.udp == ()
    assert out.sctp == ()


def test_comma_list():
    out = resolve_ports(PortsSpec(ports="22,80,443"))
    assert out.tcp == (22, 80, 443)


def test_range_expands_inclusive():
    out = resolve_ports(PortsSpec(ports="1-1024"))
    assert len(out.tcp) == 1024
    assert out.tcp[0] == 1
    assert out.tcp[-1] == 1024


def test_mixed_ranges_and_singletons():
    out = resolve_ports(PortsSpec(ports="1-1024,3389,8080-8090"))
    assert len(out.tcp) == 1024 + 1 + 11
    assert 3389 in out.tcp
    assert 8080 in out.tcp
    assert 8090 in out.tcp


def test_preset_expansion_common():
    out = resolve_ports(PortsSpec(ports_preset="common"))
    # COMMON_TCP includes 22, 80, 443; COMMON_UDP includes 53.
    assert 22 in out.tcp
    assert 80 in out.tcp
    assert 443 in out.tcp
    assert 53 in out.udp


def test_unknown_preset_raises():
    with pytest.raises(UnknownPresetError):
        resolve_ports(PortsSpec(ports_preset="does-not-exist"))


def test_invalid_range_start_greater_than_end():
    with pytest.raises(PortRangeError) as exc:
        resolve_ports(PortsSpec(ports="5-3"))
    assert "5-3" in str(exc.value)


def test_port_out_of_range():
    with pytest.raises(PortRangeError) as exc:
        resolve_ports(PortsSpec(ports="70000"))
    assert "70000" in str(exc.value)


def test_dedup():
    out = resolve_ports(PortsSpec(ports="22,22,80"))
    assert out.tcp == (22, 80)


def test_sort():
    out = resolve_ports(PortsSpec(ports="443,22,80"))
    assert out.tcp == (22, 80, 443)


def test_udp_flag_with_generic_ports():
    out = resolve_ports(PortsSpec(ports="53", udp=True))
    assert 53 in out.tcp
    assert 53 in out.udp


def test_per_protocol_lists():
    out = resolve_ports(
        PortsSpec(tcp_ports="80", udp_ports="53", sctp_ports="9999")
    )
    assert out.tcp == (80,)
    assert out.udp == (53,)
    assert out.sctp == (9999,)


def test_exclude_ports_removes_from_tcp():
    out = resolve_ports(PortsSpec(ports="22,80,443", exclude_ports="22"))
    assert out.tcp == (80, 443)
    assert 22 not in out.tcp


def test_empty_spec_yields_empty_resolved_ports():
    out = resolve_ports(PortsSpec())
    assert out == ResolvedPorts()
    assert out.tcp == ()
    assert out.udp == ()
    assert out.sctp == ()
    assert out.count == 0


def test_only_ports_filters_result():
    out = resolve_ports(PortsSpec(ports="22,80,443", only_ports="80,443"))
    assert out.tcp == (80, 443)


def test_top_ports_returns_n_tcp():
    out = resolve_ports(PortsSpec(top_ports=5))
    assert len(out.tcp) == 5
    # Top ports should be sorted in the output regardless of popularity order.
    assert list(out.tcp) == sorted(out.tcp)


def test_top_ports_clamped_to_100():
    out = resolve_ports(PortsSpec(top_ports=500))
    assert len(out.tcp) == 100


def test_top_ports_then_exclude_ports():
    # exclude_ports is a final filter: top_ports cannot undo it.
    out = resolve_ports(PortsSpec(top_ports=5, exclude_ports="22"))
    assert 22 not in out.tcp
    assert out.tcp == (21, 23, 80, 443)


def test_top_ports_then_only_ports():
    # only_ports is a final filter: top_ports cannot undo it.
    out = resolve_ports(PortsSpec(top_ports=5, only_ports="80,443"))
    assert out.tcp == (80, 443)


def test_top_ports_then_only_and_exclude():
    # only_ports then exclude_ports both apply after top_ports.
    out = resolve_ports(
        PortsSpec(top_ports=10, only_ports="80,443,22,23", exclude_ports="22")
    )
    assert out.tcp == (23, 80, 443)


def test_malformed_range_dash_only():
    with pytest.raises(PortRangeError):
        resolve_ports(PortsSpec(ports="-"))


def test_preset_then_exclude():
    out = resolve_ports(PortsSpec(ports_preset="common", exclude_ports="22"))
    assert 22 not in out.tcp
    assert 80 in out.tcp


def test_explicit_ports_skip_preset():
    # An explicit --ports override suppresses preset expansion entirely:
    # the resolved TCP set is exactly the explicit ports, not the union.
    out = resolve_ports(PortsSpec(ports_preset="common", ports="8080"))
    assert out.tcp == (8080,)
