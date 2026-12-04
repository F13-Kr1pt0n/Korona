from __future__ import annotations

from datetime import UTC, datetime

import pytest

from korona.core.models.engagement import (
    OPERATION_KINDS,
    SCOPE_TOO_LARGE,
    Engagement,
)


def _eng(**kw):
    base = dict(
        engagement_id="eng_abc123",
        name="Q3 internal",
        operator_id="op-1",
        approved_scope=["10.0.0.0/30"],
        created_utc=datetime(2026, 1, 1, tzinfo=UTC),
    )
    base.update(kw)
    return Engagement(**base)


def test_defaults_active_and_utc_coercion():
    e = _eng(window_start=datetime(2026, 1, 1, 12, 0))  # naive -> UTC
    assert e.status == "active"
    assert e.window_start.tzinfo == UTC


def test_requires_nonempty_scope():
    with pytest.raises(ValueError):
        _eng(approved_scope=[])


def test_operation_kind_must_be_known():
    with pytest.raises(ValueError):
        _eng(operation_kind="banana")
    assert _eng(operation_kind=OPERATION_KINDS[0]).operation_kind == OPERATION_KINDS[0]


def test_window_end_after_start():
    with pytest.raises(ValueError):
        _eng(
            window_start=datetime(2026, 1, 2, tzinfo=UTC),
            window_end=datetime(2026, 1, 1, tzinfo=UTC),
        )


def test_is_active_at_status_closed():
    e = _eng(status="closed")
    ok, reason = e.is_active_at(datetime(2026, 1, 1, tzinfo=UTC))
    assert ok is False and "closed" in reason


def test_is_active_at_window():
    e = _eng(
        window_start=datetime(2026, 6, 1, tzinfo=UTC),
        window_end=datetime(2026, 6, 30, tzinfo=UTC),
    )
    assert e.is_active_at(datetime(2026, 5, 1, tzinfo=UTC))[0] is False
    assert e.is_active_at(datetime(2026, 7, 1, tzinfo=UTC))[0] is False
    assert e.is_active_at(datetime(2026, 6, 15, tzinfo=UTC)) == (True, None)


def test_covers_in_scope():
    e = _eng(approved_scope=["10.0.0.0/30"])  # .0-.3
    ok, offenders = e.covers(["10.0.0.1", "10.0.0.2"], max_targets=10000)
    assert ok is True and offenders == []


def test_covers_out_of_scope_lists_offenders():
    e = _eng(approved_scope=["10.0.0.0/30"])
    ok, offenders = e.covers(["10.0.0.1", "10.9.9.9"], max_targets=10000)
    assert ok is False and offenders == ["10.9.9.9"]


def test_covers_fails_closed_on_cap():
    # C1: a /16 expands to 65k hosts; cap=4 forces TargetCapExceeded.
    e = _eng(approved_scope=["10.0.0.0/16"])
    ok, offenders = e.covers(["10.0.0.1"], max_targets=4)
    assert ok is False
    assert offenders == [SCOPE_TOO_LARGE]
