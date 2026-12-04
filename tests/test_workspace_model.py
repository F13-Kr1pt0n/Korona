# tests/test_workspace_model.py
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from korona.core.models.workspace import WORKSPACE_ROLES, Workspace


def _ws(**kw):
    base = dict(
        workspace_id="ws_abc123",
        name="Red Team A",
        slug="red-team-a",
        created_utc=datetime(2026, 1, 1, tzinfo=UTC),
    )
    base.update(kw)
    return Workspace(**base)


def test_defaults_active_and_utc_coercion():
    w = _ws(created_utc=datetime(2026, 1, 1, 12, 0))  # naive -> UTC
    assert w.status == "active"
    assert w.is_active() is True
    assert w.created_utc.tzinfo == UTC


def test_slug_must_be_kebab_lowercase():
    with pytest.raises(ValueError):
        _ws(slug="Red Team A")
    with pytest.raises(ValueError):
        _ws(slug="")
    assert _ws(slug="team-1").slug == "team-1"


def test_name_required_nonempty():
    with pytest.raises(ValueError):
        _ws(name="")


def test_archived_not_active():
    w = _ws(status="archived", archived_utc=datetime(2026, 2, 1, tzinfo=UTC))
    assert w.is_active() is False


def test_roles_vocabulary_present():
    assert WORKSPACE_ROLES == ("lead", "analyst", "viewer")
