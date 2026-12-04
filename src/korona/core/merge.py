"""Merge pipeline for configuration layers."""

from __future__ import annotations

import copy
import json
from argparse import Namespace
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..config import load_config_layer
from ..core.path_policy import (
    coerce_args_mapping,
    determine_workspace_root,
    resolve_path_within_workspace,
    resolve_profile_file,
    validate_profile_name,
)
from ..exceptions import ConfigError, ConfigNotFoundError, ConfigParseError
from ..spec.flags_contract import FLAGS
from ..spec.profiles import get_profile, validate_profile_doc
from .output.sink import write_output

_ARG_INTERNAL_KEYS = {"_cmd", "command", "help", "action"}
_PROFILE_CONTROL_KEYS = {
    "config_file",
    "use_env",
    "load_profile",
    "save_profile",
    "profile_dir",
    "load_config",
    "save_config",
}
_PROFILE_SAVE_OMIT_KEYS = _ARG_INTERNAL_KEYS | _PROFILE_CONTROL_KEYS | {
    "list_profiles",
    "strict_merge",
    "help_json",
    "help_categories",
    "examples",
    "tutorial",
    "man_page",
}


def merge_layers(layers: list[dict[str, Any]]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for layer in layers:
        if not layer:
            continue
        merged = _deep_merge(merged, layer)
    return merged


def apply_defaults_from_spec(spec: Mapping[str, Any] | None = None) -> dict[str, Any]:
    source = spec or FLAGS
    defaults: dict[str, Any] = {}
    for name, entry in source.items():
        default_value = entry.default if hasattr(entry, "default") else entry
        defaults[name] = copy.deepcopy(default_value)
    return defaults


def apply_profile(profile: str | Mapping[str, Any] | None) -> dict[str, Any]:
    if profile is None:
        return {}
    if isinstance(profile, Mapping):
        return dict(profile)
    return get_profile(profile)


def build_effective_config(args: Mapping[str, Any] | Namespace) -> dict[str, Any]:
    raw = vars(args) if isinstance(args, Namespace) else coerce_args_mapping(args)
    defaults = apply_defaults_from_spec()

    config_file = _to_path(raw.get("config_file"))
    use_env = bool(raw.get("use_env", False))
    config_layer = load_config_layer(config_file=config_file, use_env=use_env)
    workspace_root = determine_workspace_root(raw=raw, config_layer=config_layer)
    allow_unsafe_paths = bool(
        raw.get("allow_unsafe_paths", config_layer.get("allow_unsafe_paths", False))
    )

    profile_layer = _resolve_profile_layer(
        raw,
        config_layer,
        workspace_root=workspace_root,
        allow_unsafe_paths=allow_unsafe_paths,
    )
    cli_layer = _extract_cli_overrides(raw, defaults)

    merged = merge_layers([defaults, config_layer, profile_layer, cli_layer])
    merged = normalize_derived(merged)
    merged["safe_root"] = str(workspace_root)
    merged["allow_unsafe_paths"] = allow_unsafe_paths

    save_profile_name = _to_nonempty(raw.get("save_profile"))
    if save_profile_name:
        validated_name = validate_profile_name(save_profile_name, field_name="save_profile")
        profile_dir = _resolve_profile_dir(
            raw,
            config_layer,
            workspace_root=workspace_root,
            allow_unsafe_paths=allow_unsafe_paths,
        )
        save_profile_doc(
            name=validated_name,
            profile_dir=profile_dir,
            settings=merged,
            overwrite=bool(merged.get("overwrite", False)),
        )

    return merged


def load_profile_doc(name: str, profile_dir: Path) -> dict[str, Any]:
    path = resolve_profile_file(name, profile_dir=profile_dir, field_name="load_profile")
    if not path.exists() or not path.is_file():
        raise ConfigNotFoundError(f"Profile file not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover - defensive
        raise ConfigParseError(f"Failed to parse profile file: {path}") from exc
    if not isinstance(data, dict):
        raise ConfigParseError(f"Profile root must be a mapping: {path}")
    try:
        validate_profile_doc(data)
    except ValueError as exc:
        raise ConfigParseError(str(exc)) from exc
    return data


def save_profile_doc(
    name: str,
    profile_dir: Path,
    settings: Mapping[str, Any],
    *,
    overwrite: bool = False,
) -> Path:
    profile_dir.mkdir(parents=True, exist_ok=True)
    validated_name = validate_profile_name(name, field_name="save_profile")
    profile_doc = {
        "name": validated_name,
        "version": 1,
        "settings": _jsonable(_sanitize_profile_settings(settings)),
    }
    try:
        validate_profile_doc(profile_doc)
    except ValueError as exc:
        raise ConfigParseError(str(exc)) from exc
    path = resolve_profile_file(validated_name, profile_dir=profile_dir, field_name="save_profile")
    # F-009: profiles are user artifacts — refuse to silently clobber an
    # existing one. ``--overwrite`` opts into replacing it. write_output gives
    # exclusive-create-by-default plus an fsync.
    try:
        write_output(
            json.dumps(profile_doc, indent=2, sort_keys=True),
            path,
            overwrite=overwrite,
        )
    except FileExistsError as exc:
        raise ConfigError(
            f"profile {validated_name!r} already exists at {path}; "
            "pass --overwrite to replace it"
        ) from exc
    return path


def normalize_derived(config: dict[str, Any]) -> dict[str, Any]:
    data = dict(config)

    udp_ports = data.get("udp_ports")
    udp = data.get("udp")
    if udp_ports and udp is not True:
        data["udp"] = True
    if udp is True and not udp_ports:
        data["udp_ports"] = "top100"

    # Explicit --ports overrides profile/default ports_preset.
    if not _missing(data, "ports") and not _missing(data, "ports_preset"):
        data["ports_preset"] = None

    reverse_dns = bool(data.get("reverse_dns"))
    no_reverse_dns = bool(data.get("no_reverse_dns"))
    if reverse_dns and no_reverse_dns:
        raise ConfigError("reverse_dns and no_reverse_dns cannot both be true")
    if no_reverse_dns:
        data["reverse_dns"] = False

    if data.get("auto_engine"):
        data["engine"] = "auto"

    if data.get("agent_mode"):
        data["orchestrator_mode"] = False
        data["scanner_mode"] = False

    if _missing(data, "scanner_mode") and _missing(data, "orchestrator_mode") and _missing(
        data, "agent_mode"
    ):
        data["scanner_mode"] = True

    if _missing(data, "network_context"):
        data["network_context"] = "test"
    if _missing(data, "safety"):
        data["safety"] = "normal"

    return data


def _missing(data: Mapping[str, Any], key: str) -> bool:
    if key not in data:
        return True
    value = data.get(key)
    return value is None or value == ""


def _resolve_profile_layer(
    raw: Mapping[str, Any],
    config_layer: Mapping[str, Any],
    *,
    workspace_root: Path,
    allow_unsafe_paths: bool,
) -> dict[str, Any]:
    requested_profile = _to_nonempty(raw.get("profile")) or _to_nonempty(
        config_layer.get("profile")
    )
    requested_file_profile = _to_nonempty(raw.get("load_profile")) or _to_nonempty(
        config_layer.get("load_profile")
    )

    if requested_profile and requested_file_profile:
        raise ConfigError("profile and load_profile cannot both be set")

    if requested_file_profile:
        validated_name = validate_profile_name(requested_file_profile, field_name="load_profile")
        profile_dir = _resolve_profile_dir(
            raw,
            config_layer,
            workspace_root=workspace_root,
            allow_unsafe_paths=allow_unsafe_paths,
        )
        profile_doc = load_profile_doc(name=validated_name, profile_dir=profile_dir)
        return apply_profile(profile_doc.get("settings", {}))

    if requested_profile:
        return apply_profile(requested_profile)

    return {}


def _resolve_profile_dir(
    raw: Mapping[str, Any],
    config_layer: Mapping[str, Any],
    *,
    workspace_root: Path,
    allow_unsafe_paths: bool,
) -> Path:
    value = _to_nonempty(raw.get("profile_dir"))
    if value is None:
        config_value = config_layer.get("profile_dir")
        if isinstance(config_value, Path):
            return resolve_path_within_workspace(
                config_value,
                workspace_root=workspace_root,
                field_name="profile_dir",
                allow_unsafe_paths=allow_unsafe_paths,
            )
        value = _to_nonempty(config_value)
    if value is None:
        value = "examples/profiles"
    return resolve_path_within_workspace(
        value,
        workspace_root=workspace_root,
        field_name="profile_dir",
        allow_unsafe_paths=allow_unsafe_paths,
    )


def _extract_cli_overrides(raw: Mapping[str, Any], defaults: Mapping[str, Any]) -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    for key, value in raw.items():
        if key in _ARG_INTERNAL_KEYS:
            continue
        if key not in defaults:
            overrides[key] = value
            continue
        if value != defaults[key]:
            overrides[key] = value
    return overrides


def _sanitize_profile_settings(settings: Mapping[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key, value in settings.items():
        if key in _PROFILE_SAVE_OMIT_KEYS:
            continue
        clean[key] = value
    return clean


def _jsonable(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, tuple):
        return [_jsonable(item) for item in value]
    return value


def _to_nonempty(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _to_path(value: Any) -> Path | None:
    text = _to_nonempty(value)
    if text is None:
        return None
    return Path(text)


def _deep_merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, Mapping):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged
