from pathlib import Path

import pytest

from korona.config import load_config_file, load_config_layer, load_env
from korona.exceptions import ConfigNotFoundError


def test_config_loads_and_resolves_paths(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        """
[paths]
plugins_path = "./plugins"
""".lstrip(),
        encoding="utf-8",
    )

    layer = load_config_layer(config_path, use_env=False)
    assert "plugins_path" in layer
    plugins_path = layer["plugins_path"]
    if isinstance(plugins_path, str):
        plugins_path = Path(plugins_path)
    assert plugins_path.is_absolute()
    assert plugins_path == (tmp_path / "plugins").resolve()


def test_config_file_not_found(tmp_path: Path) -> None:
    missing = tmp_path / "missing.toml"
    with pytest.raises(ConfigNotFoundError):
        load_config_file(missing)


def test_env_layer_parses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KORONA_WORKERS", "8")
    env_layer = load_env()
    assert env_layer["workers"] == 8


def test_env_layer_is_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KORONA_WORKERS", "8")
    layer = load_config_layer(config_file=None, use_env=False)
    assert "workers" not in layer


def test_env_overrides_config_when_enabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        """
[defaults]
workers = 3
""".lstrip(),
        encoding="utf-8",
    )
    monkeypatch.setenv("KORONA_WORKERS", "8")
    layer = load_config_layer(config_file=config_path, use_env=True)
    assert layer["workers"] == 8


def test_profile_dir_path_resolves_relative_to_config(tmp_path: Path) -> None:
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        """
[paths]
profile_dir = "./profiles"
""".lstrip(),
        encoding="utf-8",
    )

    layer = load_config_layer(config_path, use_env=False)
    profile_dir = layer["profile_dir"]
    if isinstance(profile_dir, str):
        profile_dir = Path(profile_dir)
    assert profile_dir == (tmp_path / "profiles").resolve()
