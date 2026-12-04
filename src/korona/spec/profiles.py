from __future__ import annotations

from typing import Any, Literal

ProfileName = Literal[
    "discovery",
    "inventory",
    "service-enum",
    "web-audit",
    "vuln-audit",
    "compliance",
]

# -----------------------------
# JSON Schema (minimal but strict)
# -----------------------------

PROFILE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "Korona Profile",
    "type": "object",
    "required": ["name", "version", "settings"],
    "additionalProperties": False,
    "properties": {
        "name": {"type": "string"},
        "version": {"type": "integer", "minimum": 1},
        "description": {"type": "string"},
        "settings": {
            "type": "object",
            "additionalProperties": True,
        },
        "policy": {
            "type": "object",
            "additionalProperties": True,
        },
        "tags": {
            "type": "array",
            "items": {"type": "string"},
        },
    },
}

# -----------------------------
# Built-in profiles
# IMPORTANT: values here are *Korona-level* keys (flag names)
# not Nmap/Masscan flags.
# -----------------------------

BUILTIN_PROFILES: dict[ProfileName, dict[str, Any]] = {
    "discovery": {
        "name": "discovery",
        "version": 1,
        "description": "Fast host + common port discovery (safe defaults).",
        "settings": {
            "profile": "discovery",
            "safety": "safe",
            "engine": "auto",
            "fast_discover": True,
            "disable_service_scan": True,
            "disable_os_detection": True,
            "disable_script_scan": True,
            "ports_preset": "common",
            "timing": "3",
            "workers": 2,
        },
    },
    "inventory": {
        "name": "inventory",
        "version": 1,
        "description": (
            "Inventory: full-target `-Pn` TCP inventory + service detection; "
            "scans every specified target for deterministic audit coverage; "
            "no intrusive scripts."
        ),
        "settings": {
            "profile": "inventory",
            "safety": "normal",
            "engine": "auto",
            "fast_discover": False,
            "service_detect": True,
            "version_intensity": 7,
            "disable_script_scan": True,
            "disable_os_detection": True,
            "ports_preset": "common",
            "timing": "3",
            "workers": 4,
        },
    },
    "service-enum": {
        "name": "service-enum",
        "version": 1,
        "description": "Deeper service enumeration (still non-intrusive).",
        "settings": {
            "profile": "service-enum",
            "safety": "normal",
            "engine": "nmap",
            "service_detect": True,
            "version_intensity": 8,
            "ports_preset": "top1000",
            "timing": "3",
            "workers": 4,
        },
    },
    "web-audit": {
        "name": "web-audit",
        "version": 1,
        "description": (
            "Web-focused audit: prioritize HTTP(S) ports; "
            "optional scripts gated elsewhere."
        ),
        "settings": {
            "profile": "web-audit",
            "safety": "normal",
            "engine": "nmap",
            "ports_preset": "web",
            "service_detect": True,
            "version_intensity": 7,
            "timing": "3",
            "workers": 4,
            "html_report": True,
        },
    },
    "vuln-audit": {
        "name": "vuln-audit",
        "version": 1,
        "description": (
            "Vulnerability-focused; scripts are configured but still "
            "policy-gated by ack-risk."
        ),
        "settings": {
            "profile": "vuln-audit",
            "safety": "aggressive",
            "engine": "nmap",
            "service_detect": True,
            "version_intensity": 8,
            "os_detect": True,
            "timing": "4",
            "workers": 8,
            "script_category": "vuln",
            "html_report": True,
        },
    },
    "compliance": {
        "name": "compliance",
        "version": 1,
        "description": "Compliance-friendly settings for production windows and audit trail.",
        "settings": {
            "profile": "compliance",
            "safety": "safe",
            "engine": "nmap",
            "business_hours_only": True,
            "timing": "2",
            "workers": 2,
            "service_detect": True,
            "version_intensity": 5,
            "html_report": True,
            "executive_summary": True,
        },
        "policy": {
            "require_operator": True,
            "require_justification": True,
        },
    },
}

# -----------------------------
# Public helpers
# -----------------------------


def list_builtin_profiles() -> list[str]:
    return sorted(BUILTIN_PROFILES.keys())


def get_builtin_profile(name: str) -> dict[str, Any]:
    if name not in BUILTIN_PROFILES:
        raise KeyError(f"Unknown built-in profile: {name}")
    return BUILTIN_PROFILES[name]


def get_profile(name: str) -> dict[str, Any]:
    """
    Return a profile settings dict by name.
    D12: only built-in profiles are supported.
    """
    profile = get_builtin_profile(name)
    settings = profile.get("settings", profile)
    if isinstance(settings, dict):
        return dict(settings)
    return {}


def validate_profile_doc(profile_doc: dict[str, Any]) -> None:
    """
    D6: keep validation simple and local.
    If you want full JSONSchema validation, add jsonschema dependency.
    """
    required = {"name", "version", "settings"}
    missing = required - set(profile_doc.keys())
    if missing:
        raise ValueError(f"Profile missing required keys: {sorted(missing)}")
    if not isinstance(profile_doc["version"], int) or profile_doc["version"] < 1:
        raise ValueError("Profile 'version' must be an integer >= 1")
    if not isinstance(profile_doc["settings"], dict):
        raise ValueError("Profile 'settings' must be an object/dict")


def merge_settings(
    *,
    defaults: dict[str, Any],
    config_file: dict[str, Any] | None = None,
    profile: dict[str, Any] | None = None,
    cli: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Merge precedence: defaults -> config_file -> profile -> cli
    This supports your spec principle: explicit overrides.
    """
    merged: dict[str, Any] = dict(defaults)

    if config_file:
        merged.update(config_file)

    if profile:
        settings = profile.get("settings", profile)
        merged.update(settings)

    if cli:
        merged.update(cli)

    return merged
