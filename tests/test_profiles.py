import pytest

from korona.spec.profiles import get_builtin_profile, merge_settings, validate_profile_doc


def test_profile_doc_validation_missing_keys():
    with pytest.raises(ValueError):
        validate_profile_doc({"name": "x", "version": 1})


def test_profile_merge_order_defaults_config_profile_cli():
    defaults = {"safety": "safe", "workers": 1, "ports_preset": "common"}
    config_file = {"workers": 2}                    # should override defaults
    profile = {"settings": {"workers": 4}}          # should override config_file
    cli = {"workers": 8}                            # should override profile

    merged = merge_settings(
        defaults=defaults,
        config_file=config_file,
        profile=profile,
        cli=cli,
    )
    assert merged["workers"] == 8
    assert merged["safety"] == "safe"
    assert merged["ports_preset"] == "common"


def test_builtin_profile_has_settings():
    p = get_builtin_profile("inventory")
    assert "settings" in p
    assert p["settings"]["profile"] == "inventory"
