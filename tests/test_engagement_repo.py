from __future__ import annotations

from datetime import UTC, datetime

import pytest

from korona.core.models.engagement import Engagement
from korona.exceptions import StorageError
from korona.storage.repositories import engagement_repo
from korona.storage.sqlite import connect


def _eng(eid="eng_1", **kw):
    base = dict(
        engagement_id=eid,
        name="Test",
        operator_id="op-1",
        approved_scope=["10.0.0.0/30"],
        created_utc=datetime(2026, 1, 1, tzinfo=UTC),
    )
    base.update(kw)
    return Engagement(**base)


def test_insert_get_roundtrip(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        engagement_repo.insert_engagement(conn, _eng(operation_kind="discovery"))
        got = engagement_repo.get_engagement(conn, "eng_1")
    assert got is not None
    assert got.engagement_id == "eng_1"
    assert got.approved_scope == ["10.0.0.0/30"]
    assert got.operation_kind == "discovery"
    assert got.status == "active"


def test_get_unknown_returns_none(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        assert engagement_repo.get_engagement(conn, "nope") is None


def test_duplicate_id_raises(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        engagement_repo.insert_engagement(conn, _eng())
        with pytest.raises(StorageError):
            engagement_repo.insert_engagement(conn, _eng())


def test_list_orders_newest_first(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        engagement_repo.insert_engagement(
            conn, _eng("eng_old", created_utc=datetime(2026, 1, 1, tzinfo=UTC))
        )
        engagement_repo.insert_engagement(
            conn, _eng("eng_new", created_utc=datetime(2026, 2, 1, tzinfo=UTC))
        )
        ids = [e.engagement_id for e in engagement_repo.list_engagements(conn)]
    assert ids == ["eng_new", "eng_old"]


def test_set_status_close(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        engagement_repo.insert_engagement(conn, _eng())
        ok = engagement_repo.set_status(conn, "eng_1", "closed", "2026-03-01T00:00:00Z")
        assert ok is True
        assert engagement_repo.get_engagement(conn, "eng_1").status == "closed"
        assert engagement_repo.set_status(conn, "missing", "closed", None) is False
