from __future__ import annotations

from datetime import UTC, datetime

import pytest

from korona.core.models.workspace import Workspace
from korona.exceptions import StorageError
from korona.storage.repositories import workspace_repo
from korona.storage.sqlite import connect


def _ws(wid="ws_1", **kw):
    base = dict(
        workspace_id=wid,
        name="Team",
        slug="team",
        created_utc=datetime(2026, 1, 1, tzinfo=UTC),
    )
    base.update(kw)
    return Workspace(**base)


def test_insert_get_roundtrip(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        workspace_repo.insert_workspace(conn, _ws(notes="q3"))
        got = workspace_repo.get_workspace(conn, "ws_1")
    assert got is not None
    assert got.workspace_id == "ws_1"
    assert got.slug == "team"
    assert got.status == "active"
    assert got.notes == "q3"


def test_get_unknown_returns_none(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        assert workspace_repo.get_workspace(conn, "nope") is None


def test_duplicate_id_raises(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        workspace_repo.insert_workspace(conn, _ws())
        with pytest.raises(StorageError):
            workspace_repo.insert_workspace(conn, _ws())


def test_list_orders_newest_first(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        workspace_repo.insert_workspace(
            conn, _ws("ws_old", slug="old", created_utc=datetime(2026, 1, 1, tzinfo=UTC))
        )
        workspace_repo.insert_workspace(
            conn, _ws("ws_new", slug="new", created_utc=datetime(2026, 2, 1, tzinfo=UTC))
        )
        ids = [w.workspace_id for w in workspace_repo.list_workspaces(conn)]
    assert ids == ["ws_new", "ws_old"]


def test_set_status_archive(tmp_path):
    with connect(tmp_path / "korona.db") as conn:
        workspace_repo.insert_workspace(conn, _ws())
        ok = workspace_repo.set_status(conn, "ws_1", "archived", "2026-03-01T00:00:00+00:00")
        assert ok is True
        assert workspace_repo.get_workspace(conn, "ws_1").status == "archived"
        assert workspace_repo.set_status(conn, "missing", "archived", None) is False
