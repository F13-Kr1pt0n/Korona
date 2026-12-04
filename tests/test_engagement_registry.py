from __future__ import annotations

import pytest

from korona.cli._engagement_registry import resolve_engagement_registry
from korona.exceptions import ConfigError


def test_explicit_engagement_db_wins(tmp_path):
    db = tmp_path / "reg.db"
    db.touch()
    p = resolve_engagement_registry(
        {"engagement_db": str(db), "safe_root": str(tmp_path)}, must_exist=True
    )
    assert p == db


def test_safe_root_default(tmp_path):
    (tmp_path / "korona.db").touch()
    p = resolve_engagement_registry({"safe_root": str(tmp_path)}, must_exist=True)
    assert p == tmp_path / "korona.db"


def test_no_registry_path_errors_no_cwd_fallback():
    with pytest.raises(ConfigError):
        resolve_engagement_registry({}, must_exist=False)


def test_must_exist_missing_errors(tmp_path):
    with pytest.raises(ConfigError):
        resolve_engagement_registry({"safe_root": str(tmp_path)}, must_exist=True)
