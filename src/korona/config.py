"""Configuration loader (file/env/defaults)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .exceptions import ConfigNotFoundError, ConfigParseError

try:
    import tomllib
except ImportError:  # pragma: no cover - fallback for older Python
    import tomli as tomllib  # type: ignore[no-redef]


_PATH_KEYS = {
    "config_file",
    "load_config",
    "save_config",
    "nmap_path",
    "masscan_path",
    "plugins_path",
    "target_file",
    "exclude_file",
    "asset_groups",
    "whitelist",
    "blacklist",
    "delta_db",
    "state_file",
    "audit_log",
    "output_file",
    "output_safe_root",
    "safe_root",
    "profile_dir",
    "preset_dir",
    "watch_directory",
    "siem_config",
    "ticketing_config",
    "cmdb_config",
    "vault_config",
    "report_template",
    "custom_preset",
    "udp_payloads",
    "ioc_file",
    "cve_db",
}


def load_config_file(path: Path) -> dict[str, Any]:
    if not path.exists() or not path.is_file():
        raise ConfigNotFoundError(f"Config file not found: {path}")

    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            data = json.loads(path.read_text(encoding="utf-8"))
        elif suffix in {".toml", ".tml"}:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        else:
            raise ConfigParseError(f"Unsupported config file format: {suffix}")
    except ConfigParseError:
        raise
    except Exception as exc:  # pragma: no cover - defensive
        raise ConfigParseError(f"Failed to parse config file: {path}") from exc

    if not isinstance(data, dict):
        raise ConfigParseError("Config root must be a mapping")

    return _flatten_sections(data)


def load_env(prefix: str = "KORONA_") -> dict[str, Any]:
    layer: dict[str, Any] = {}
    for key, raw in os.environ.items():
        if not key.startswith(prefix):
            continue
        name = key[len(prefix) :].strip().lower()
        if not name:
            continue
        layer[name] = _parse_env_value(raw)
    return layer


def resolve_paths(data: dict[str, Any], base_dir: Path) -> dict[str, Any]:
    resolved = dict(data)
    base = base_dir.resolve()
    for key in _PATH_KEYS:
        if key not in resolved:
            continue
        value = resolved.get(key)
        if value is None:
            continue
        if isinstance(value, list):
            resolved[key] = [_resolve_value(item, base) for item in value]
        else:
            resolved[key] = _resolve_value(value, base)
    return resolved


def load_config_layer(config_file: Path | None, use_env: bool) -> dict[str, Any]:
    layer: dict[str, Any] = {}
    base_dir = Path.cwd()
    if config_file is not None:
        config_path = Path(config_file)
        base_dir = config_path.resolve().parent
        layer = load_config_file(config_path)
    if use_env:
        layer.update(load_env())
    if layer:
        layer = resolve_paths(layer, base_dir)
    return layer


def _flatten_sections(data: dict[str, Any]) -> dict[str, Any]:
    flattened = dict(data)
    for section in ("defaults", "paths", "policy"):
        value = flattened.get(section)
        if isinstance(value, dict):
            flattened.update(value)
            flattened.pop(section, None)
    return flattened


def _parse_env_value(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if "," in text:
        return [part.strip() for part in text.split(",") if part.strip()]
    lowered = text.lower()
    if lowered in {"true", "false", "1", "0"}:
        return lowered in {"true", "1"}
    if text.lstrip("-").isdigit():
        return int(text)
    return text


def _resolve_value(value: Any, base_dir: Path) -> Any:
    if value is None:
        return None
    if isinstance(value, Path):
        path = value
    elif isinstance(value, str):
        path = Path(value)
    else:
        return value
    path = (base_dir / path).resolve() if not path.is_absolute() else path.resolve()
    return path
