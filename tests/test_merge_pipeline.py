import json
from pathlib import Path

import pytest

from korona.core.merge import build_effective_config, merge_layers, normalize_derived
from korona.exceptions import ConfigError


def test_precedence_cli_wins() -> None:
    defaults = {"workers": 4}
    config_layer = {"workers": 6}
    profile_layer = {"workers": 8}
    cli_layer = {"workers": 10}

    merged = merge_layers([defaults, config_layer, profile_layer, cli_layer])
    assert merged["workers"] == 10


def test_udp_ports_implies_udp() -> None:
    merged = normalize_derived({"udp_ports": "53"})
    assert merged["udp"] is True


def test_udp_true_sets_default_ports() -> None:
    merged = normalize_derived({"udp": True})
    assert merged["udp_ports"] == "top100"


def test_reverse_dns_conflict_raises() -> None:
    with pytest.raises(ConfigError):
        normalize_derived({"reverse_dns": True, "no_reverse_dns": True})


def test_effective_merge_precedence_defaults_config_profile_cli(tmp_path: Path) -> None:
    config_path = tmp_path / "korona.toml"
    config_path.write_text(
        """
[defaults]
workers = 2
network_context = "prod"
""".lstrip(),
        encoding="utf-8",
    )

    merged = build_effective_config(
        {
            "config_file": str(config_path),
            "profile": "inventory",
            "workers": 9,
        }
    )

    assert merged["workers"] == 9
    assert merged["network_context"] == "prod"
    assert merged["profile"] == "inventory"


def test_effective_merge_supports_profile_file(tmp_path: Path) -> None:
    profile_dir = tmp_path / "profiles"
    profile_dir.mkdir(parents=True, exist_ok=True)
    (profile_dir / "blue.json").write_text(
        json.dumps(
            {
                "name": "blue",
                "version": 1,
                "settings": {"workers": 7, "udp_ports": "53"},
            }
        ),
        encoding="utf-8",
    )

    merged = build_effective_config(
        {
            "profile_dir": str(profile_dir),
            "safe_root": str(tmp_path),
            "load_profile": "blue",
        }
    )

    assert merged["workers"] == 7
    assert merged["udp_ports"] == "53"
    assert merged["udp"] is True


def test_profile_selector_conflict_raises() -> None:
    with pytest.raises(ConfigError):
        build_effective_config({"profile": "inventory", "load_profile": "blue"})


def test_save_profile_roundtrip(tmp_path: Path) -> None:
    profile_dir = tmp_path / "profiles"

    build_effective_config(
        {
            "profile_dir": str(profile_dir),
            "safe_root": str(tmp_path),
            "save_profile": "nightly",
            "workers": 11,
            "udp_ports": "53",
        }
    )

    path = profile_dir / "nightly.json"
    assert path.exists()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["name"] == "nightly"
    assert payload["settings"]["workers"] == 11
    assert "profile_dir" not in payload["settings"]

    merged = build_effective_config({"profile_dir": str(profile_dir), "safe_root": str(tmp_path), "load_profile": "nightly"})
    assert merged["workers"] == 11
    assert merged["udp"] is True


def test_save_profile_refuses_to_overwrite_existing(tmp_path: Path) -> None:
    """F-009: saving over an existing profile fails fast unless --overwrite."""
    profile_dir = tmp_path / "profiles"
    base = {
        "profile_dir": str(profile_dir),
        "safe_root": str(tmp_path),
        "save_profile": "nightly",
        "workers": 11,
    }
    build_effective_config(dict(base))

    with pytest.raises(ConfigError, match="already exists"):
        build_effective_config(dict(base, workers=22))

    # The original profile is untouched by the refused write.
    payload = json.loads((profile_dir / "nightly.json").read_text(encoding="utf-8"))
    assert payload["settings"]["workers"] == 11


def test_save_profile_overwrite_replaces_existing(tmp_path: Path) -> None:
    """F-009: --overwrite opts into replacing an existing profile."""
    profile_dir = tmp_path / "profiles"
    base = {
        "profile_dir": str(profile_dir),
        "safe_root": str(tmp_path),
        "save_profile": "nightly",
        "workers": 11,
    }
    build_effective_config(dict(base))
    build_effective_config(dict(base, workers=22, overwrite=True))

    payload = json.loads((profile_dir / "nightly.json").read_text(encoding="utf-8"))
    assert payload["settings"]["workers"] == 22


def test_performance_flag_absence_does_not_override_profile_defaults() -> None:
    merged = build_effective_config({"profile": "inventory", "max_rate": None, "workers": None})
    assert merged.get("max_rate") is None
    assert merged["workers"] == 4


def test_performance_cli_overrides_profile_defaults() -> None:
    merged = build_effective_config({"profile": "inventory", "max_rate": 5000, "workers": 7, "timing": "4"})
    assert merged["max_rate"] == 5000
    assert merged["workers"] == 7
    assert merged["timing"] == "4"


def test_explicit_ports_clears_ports_preset_in_normalize() -> None:
    merged = normalize_derived({"ports": "22,80,443", "ports_preset": "top1000"})
    assert merged["ports_preset"] is None
    assert merged["ports"] == "22,80,443"


def test_service_enum_with_explicit_ports_clears_preset() -> None:
    merged = build_effective_config({"profile": "service-enum", "ports": "22,80,443"})
    assert merged["ports_preset"] is None
    assert merged["ports"] == "22,80,443"


def test_service_enum_without_explicit_ports_keeps_preset() -> None:
    merged = build_effective_config({"profile": "service-enum"})
    assert merged["ports_preset"] == "top1000"
    assert not merged.get("ports")
