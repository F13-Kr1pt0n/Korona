# ALL flag definitions, types, categories, defaults
"""
Korona - Flag Contract (Single Source of Truth)

This file defines the canonical contract for every CLI flag:
- name
- type
- default
- help
- category
- choices (optional)
- requires (optional)
- conflicts (optional)
- requires_ack (optional)

Future fields exist but are commented out so we can expand later
WITHOUT breaking the contract shape.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Literal

# ===== Types =====

FlagType = Literal["bool", "int", "str", "list", "path", "choice", "duration"]
AckType = Literal["risk", "auth", "impact", "legal"]


@dataclass(frozen=True)
class FlagSpec:
    # --- fields used now ---
    name: str
    cli: str
    dest: str
    type: FlagType
    default: Any
    help: str
    category: str

    choices: list[str] | None = None
    requires: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    requires_ack: AckType | None = None

    # --- fields for later (keep commented until needed) ---
    # metavar: Optional[str] = None
    # short: Optional[str] = None                 # e.g. -O, -sV
    # example: Optional[str] = None               # example usage string
    # deprecated: bool = False
    # hidden: bool = False
    # env: Optional[str] = None                   # env var mapping
    # config_key: Optional[str] = None            # config file mapping
    # multiple: bool = False                      # allow repeated flags
    # pattern: Optional[str] = None               # regex validation (like allowed_window)
    # min_value: Optional[int] = None
    # max_value: Optional[int] = None
    # implies: List[str] = field(default_factory=list)   # future: flag implies other flags


# ===== Categories (ordered) =====
# Keep this list stable — help output and docs depend on it.

CATEGORIES: list[str] = [
    "Execution Modes",
    "Operational Context",
    "Targets & Assets",
    "Ports & Protocols",
    "Engine",
    "Discovery & Performance",
    "Scan Types",
    "Detection",
    "Scripts (NSE)",
    "Evasion",
    "Output & Reporting",
    "State & Storage",
    "Enrichment",
    "Plugins",
    "Automation & Meta",
]


# ===== Flags =====
# NOTE: Today, you can start with a minimal subset BUT the contract supports everything.
# Add more flags progressively. The self-check ensures references remain valid.

def _flag(
    *,
    name: str,
    type: FlagType,
    default: Any,
    help: str,
    category: str,
    cli: str | None = None,
    dest: str | None = None,
    choices: list[str] | None = None,
    requires: list[str] | None = None,
    conflicts: list[str] | None = None,
    requires_ack: AckType | None = None,
) -> FlagSpec:
    return FlagSpec(
        name=name,
        cli=cli or f"--{name.replace('_', '-')}",
        dest=dest or name,
        type=type,
        default=default,
        help=help,
        category=category,
        choices=choices,
        requires=requires or [],
        conflicts=conflicts or [],
        requires_ack=requires_ack,
    )


FLAGS: dict[str, FlagSpec] = {
    # ---------------------------
    # Execution Modes
    # ---------------------------
    "scanner_mode": _flag(
        name="scanner_mode",
        type="bool",
        default=True,
        help="Default mode: one-shot scan, generate artifacts, exit",
        category="Execution Modes",
        conflicts=["orchestrator_mode", "agent_mode"],
    ),
    "orchestrator_mode": _flag(
        name="orchestrator_mode",
        type="bool",
        default=False,
        help="Stateful execution with delta tracking, enrichment, plugins",
        category="Execution Modes",
        requires=["delta_db"],
        conflicts=["scanner_mode", "agent_mode"],
    ),
    "agent_mode": _flag(
        name="agent_mode",
        type="bool",
        default=False,
        help="Long-running service daemon for scheduling",
        category="Execution Modes",
        requires=["delta_db"],
        conflicts=["scanner_mode", "orchestrator_mode"],
    ),

    # ---------------------------
    # Targeting
    # ---------------------------
    "targets": _flag(
        name="targets",
        type="list",
        default=[],
        help="Targets: IPs, CIDRs, hostnames, or @file.txt",
        category="Targets & Assets",
    ),
    "target_file": _flag(
        name="target_file",
        type="path",
        default="",
        help="File containing targets (one per line)",
        category="Targets & Assets",
        conflicts=["targets"],
    ),
    "exclude": _flag(
        name="exclude",
        type="list",
        default=[],
        help="Exclude targets (IPs/CIDRs/hosts)",
        category="Targets & Assets",
    ),
    "exclude_file": _flag(
        name="exclude_file",
        type="path",
        default="",
        help="File containing excluded targets",
        category="Targets & Assets",
    ),
    "whitelist": _flag(
        name="whitelist",
        type="path",
        default="",
        help="Always-safe targets list",
        category="Targets & Assets",
    ),
    "blacklist": _flag(
        name="blacklist",
        type="path",
        default="",
        help="Never-scan targets list",
        category="Targets & Assets",
    ),
    "max_targets": _flag(
        name="max_targets",
        type="int",
        default=10000,
        help="Hard cap on number of targets; abort if exceeded",
        category="Targets & Assets",
    ),
    "min_targets": _flag(
        name="min_targets",
        type="int",
        default=1,
        help="Minimum number of targets required to proceed",
        category="Targets & Assets",
    ),


    # ---------------------------
    # Ports
    # ---------------------------
    "ports": _flag(
        name="ports",
        type="str",
        default="",
        help="TCP ports spec: 22,80,443,1-1024,top1000",
        category="Ports & Protocols",
    ),
    "udp": _flag(
        name="udp",
        type="bool",
        default=False,
        help="Enable UDP scanning (Nmap/hybrid)",
        category="Ports & Protocols",
    ),
    "udp_ports": _flag(
        name="udp_ports",
        type="str",
        default="",
        help="UDP ports spec (recommended explicit)",
        category="Ports & Protocols",
        requires=["udp"],
    ),
    "only_ports": _flag(
        name="only_ports",
        type="str",
        default="",
        help="Final filter (after top-N): keep ONLY these ports; overrides profiles/presets",
        category="Ports & Protocols",
        conflicts=["ports_preset"],
    ),
    "exclude_ports": _flag(
        name="exclude_ports",
        type="str",
        default="",
        help="Final filter (after top-N and --only-ports): remove these ports",
        category="Ports & Protocols",
    ),
    "ports_preset": _flag(
        name="ports_preset",
        type="choice",
        default="common",
        help="Port preset set",
        category="Ports & Protocols",
        choices=["all", "top1000", "common", "web", "db", "industrial", "iot", "custom"],
    ),

    # ---------------------------
    # Engine Selection
    # ---------------------------
    "engine": _flag(
        name="engine",
        type="choice",
        default="auto",
        help="Scanning engine to use",
        category="Engine",
        choices=["nmap", "masscan", "auto", "hybrid"],
    ),
    "nmap_path": _flag(
        name="nmap_path",
        type="path",
        default="",
        help="Path to nmap binary (auto-detect if empty)",
        category="Engine",
    ),
    "masscan_path": _flag(
        name="masscan_path",
        type="path",
        default="",
        help="Path to masscan binary (auto-detect if empty)",
        category="Engine",
    ),
    "fast_discover": _flag(
        name="fast_discover",
        type="bool",
        default=False,
        help="Perform a fast discovery pass (commonly masscan)",
        category="Engine",
    ),
    "max_rate": _flag(
        name="max_rate",
        type="int",
        default=None,
        help="Maximum packet rate hint for supported engines; high values require --ack-impact",
        category="Discovery & Performance",
    ),
    "timing": _flag(
        name="timing",
        type="choice",
        default="3",
        help="Nmap timing template (0-5); aggressive values may require --ack-impact",
        category="Discovery & Performance",
        choices=["0", "1", "2", "3", "4", "5"],
    ),
    "workers": _flag(
        name="workers",
        type="int",
        default=None,
        help="Worker concurrency hint; high values require --ack-impact",
        category="Discovery & Performance",
    ),

    # ---------------------------
    # Safety & Acks
    # ---------------------------
    "safety": _flag(
        name="safety",
        type="choice",
        default="normal",
        help="Safety level",
        category="Detection",
        choices=["paranoid", "safe", "normal", "aggressive", "insane"],
    ),
    "ics_safe": _flag(
        name="ics_safe",
        type="bool",
        default=False,
        help="Hard safety override for fragile networks (ICS/SCADA)",
        category="Detection",
    ),
    "ack_risk": _flag(
        name="ack_risk",
        type="bool",
        default=False,
        help="Acknowledge high-risk operations",
        category="Automation & Meta",
    ),
    "ack_auth": _flag(
        name="ack_auth",
        type="bool",
        default=False,
        help="Acknowledge credential usage",
        category="Automation & Meta",
    ),
    "ack_impact": _flag(
        name="ack_impact",
        type="bool",
        default=False,
        help="Acknowledge high-impact operations (high rate/load)",
        category="Automation & Meta",
    ),
    "ack_legal": _flag(
        name="ack_legal",
        type="bool",
        default=False,
        help="Acknowledge legal/compliance requirements",
        category="Automation & Meta",
    ),

    # ---------------------------
    # Output & Reporting
    # ---------------------------
    "outdir": _flag(
        name="outdir",
        type="path",
        default="",
        help="Output directory (default: ./korona_out/<timestamp>)",
        category="Output & Reporting",
    ),
    "output_format": _flag(
        name="output_format",
        type="choice",
        default="text",
        help="Primary output format",
        category="Output & Reporting",
        choices=["text", "json", "ndjson"],
    ),
    "json": _flag(
        name="json",
        type="bool",
        default=False,
        help="Emit JSON output (alias for --output-format json)",
        category="Output & Reporting",
        conflicts=["ndjson"],
    ),
    "ndjson": _flag(
        name="ndjson",
        type="bool",
        default=False,
        help="Emit NDJSON output (alias for --output-format ndjson)",
        category="Output & Reporting",
        conflicts=["json"],
    ),
    "output_file": _flag(
        name="output_file",
        type="path",
        default="",
        help=(
            "Write structured output to a file (used with --json/--ndjson); "
            "fails if the file exists unless --overwrite is set"
        ),
        category="Output & Reporting",
    ),
    "overwrite": _flag(
        name="overwrite",
        type="bool",
        default=False,
        help="Allow --output-file to replace an existing file",
        category="Output & Reporting",
    ),
    "output_safe_root": _flag(
        name="output_safe_root",
        type="path",
        default="",
        help="Restrict --output-file writes to this directory after symlink resolution",
        category="Output & Reporting",
    ),
    "ai_assessment_file": _flag(
        name="ai_assessment_file",
        type="path",
        default="",
        help="ai-assess: JSON file containing an AIAssessmentRequest payload",
        category="Output & Reporting",
    ),
    "safe_root": _flag(
        name="safe_root",
        type="path",
        default="",
        help="Restrict managed read/write paths to this workspace root after symlink resolution",
        category="Output & Reporting",
    ),
    "allow_unsafe_paths": _flag(
        name="allow_unsafe_paths",
        type="bool",
        default=False,
        help=(
            "Allow managed paths outside the workspace root for this invocation "
            "and audit a warning"
        ),
        category="Output & Reporting",
    ),

    # ---------------------------
    # Engagement (governance) — Operational Context
    # ---------------------------
    "engagement_id": _flag(
        name="engagement_id",
        type="str",
        default=None,
        help="Reference an approved engagement; enforces its scope/window/status.",
        category="Operational Context",
    ),
    "engagement_db": _flag(
        name="engagement_db",
        type="str",
        default=None,
        help="Path to the engagement registry DB (overrides <safe-root>/korona.db).",
        category="Operational Context",
    ),
    "target_description": _flag(
        name="target_description",
        type="str",
        default="",
        help="ai-assess: human description of the AI system being reviewed",
        category="Operational Context",
    ),
    "operator_notes": _flag(
        name="operator_notes",
        type="str",
        default="",
        help="ai-assess: free-form operator notes for the snapshot",
        category="Operational Context",
    ),
    "ai_checks": _flag(
        name="ai_checks",
        type="list",
        default=[],
        help=(
            "ai-assess: optional check kinds to include (prompt_injection, "
            "system_prompt_leakage, rag_boundary, tool_safety, data_leakage, "
            "cost_abuse, model_exposure, agent_inventory)"
        ),
        category="Operational Context",
    ),
    "eng_name": _flag(
        name="eng_name",
        cli="--name",
        dest="eng_name",
        type="str",
        default=None,
        help="engagement create: human-readable engagement name.",
        category="Operational Context",
    ),
    "operator_id": _flag(
        name="operator_id",
        type="str",
        default=None,
        help="engagement create: operator identity id.",
        category="Operational Context",
    ),
    "operator_name": _flag(
        name="operator_name",
        type="str",
        default=None,
        help="engagement create: operator display name.",
        category="Operational Context",
    ),
    "eng_scope": _flag(
        name="eng_scope",
        cli="--scope",
        dest="eng_scope",
        type="list",
        default=None,
        help="engagement create: approved scope tokens (CIDR/IP/range/host).",
        category="Operational Context",
    ),
    "window_start": _flag(
        name="window_start",
        type="str",
        default=None,
        help="engagement create: ISO-8601 window start (UTC).",
        category="Operational Context",
    ),
    "window_end": _flag(
        name="window_end",
        type="str",
        default=None,
        help="engagement create: ISO-8601 window end (UTC).",
        category="Operational Context",
    ),
    "operation_kind": _flag(
        name="operation_kind",
        type="choice",
        default=None,
        choices=[
            "discovery",
            "inventory",
            "service-enum",
            "web-audit",
            "vuln-audit",
            "compliance",
        ],
        help="engagement create: operation kind.",
        category="Operational Context",
    ),
    "eng_notes": _flag(
        name="eng_notes",
        cli="--notes",
        dest="eng_notes",
        type="str",
        default=None,
        help="engagement create: freeform notes.",
        category="Operational Context",
    ),

    # ---------------------------
    # Debugging & Diagnostics
    # ---------------------------
    "dry_run": _flag(
        name="dry_run",
        type="bool",
        default=False,
        help="Print final plan + commands; do not execute",
        category="Automation & Meta",
    ),
    "pre_flight_check": _flag(
        name="pre_flight_check",
        type="bool",
        default=False,
        help="Validate interface/route/DNS prerequisites",
        category="Automation & Meta",
    ),

    # ---------------------------
    # State & Persistence
    # ---------------------------
    "delta_db": _flag(
        name="delta_db",
        type="path",
        default="",
        help="SQLite change tracking DB",
        category="State & Storage",
    ),
    "no_db": _flag(
        name="no_db",
        type="bool",
        default=False,
        help="Skip SQLite storage; write only the NDJSON/JSON file artifacts",
        category="State & Storage",
    ),
    "strict_persistence": _flag(
        name="strict_persistence",
        type="bool",
        default=False,
        help=(
            "Treat downgraded persistence failures (SQLite/audit mirror) as a "
            "failed run instead of a warning; exit non-zero if any occur"
        ),
        category="State & Storage",
    ),
    "config_file": _flag(
        name="config_file",
        type="path",
        default="",
        help="Load runtime settings from TOML/JSON config file",
        category="State & Storage",
    ),
    "load_config": _flag(
        name="load_config",
        type="path",
        default="",
        help="Load a saved config snapshot (scaffold)",
        category="State & Storage",
    ),
    "save_config": _flag(
        name="save_config",
        type="path",
        default="",
        help="Save merged config snapshot (scaffold)",
        category="State & Storage",
    ),
    "profile_dir": _flag(
        name="profile_dir",
        type="path",
        default="",
        help="Directory for profile JSON files",
        category="State & Storage",
    ),
    "preset_dir": _flag(
        name="preset_dir",
        type="path",
        default="",
        help="Directory for custom presets (scaffold)",
        category="State & Storage",
    ),
    "state_file": _flag(
        name="state_file",
        type="path",
        default="",
        help="State persistence file (scaffold)",
        category="State & Storage",
    ),
    "run_id": _flag(
        name="run_id",
        type="str",
        default="",
        help="Resume a specific run by ID (default: most recent interrupted run)",
        category="State & Storage",
    ),

    # ---------------------------
    # Automation & Scheduling
    # ---------------------------
    "profile": _flag(
        name="profile",
        type="choice",
        default="",
        help="Built-in profile name",
        category="Automation & Meta",
        choices=["discovery", "inventory", "service-enum", "web-audit", "vuln-audit", "compliance"],
        conflicts=["load_profile"],
    ),
    "load_profile": _flag(
        name="load_profile",
        type="str",
        default="",
        help="Load profile JSON by name from --profile-dir",
        category="Automation & Meta",
        conflicts=["profile"],
    ),
    "save_profile": _flag(
        name="save_profile",
        type="str",
        default="",
        help="Save merged settings as profile JSON by name",
        category="Automation & Meta",
    ),
    "strict_merge": _flag(
        name="strict_merge",
        type="bool",
        default=False,
        help="Fail on unknown/unsupported merge keys (scaffold)",
        category="Automation & Meta",
    ),
    "list_profiles": _flag(
        name="list_profiles",
        type="bool",
        default=False,
        help="List available profiles (scaffold)",
        category="Automation & Meta",
    ),
    "use_env": _flag(
        name="use_env",
        type="bool",
        default=False,
        help="Enable KORONA_* environment overrides",
        category="Automation & Meta",
    ),
    "schedule": _flag(
        name="schedule",
        type="str",
        default="",
        help="Cron schedule expression (requires agent mode)",
        category="Automation & Meta",
        requires=["agent_mode"],
        conflicts=["scanner_mode", "orchestrator_mode"],
    ),
    "one_shot": _flag(
        name="one_shot",
        type="bool",
        default=False,
        help="Run automation once and exit (scaffold)",
        category="Automation & Meta",
    ),
    "interval": _flag(
        name="interval",
        type="duration",
        default="",
        help="Periodic run interval (scaffold)",
        category="Automation & Meta",
    ),
    "max_runs": _flag(
        name="max_runs",
        type="int",
        default=0,
        help="Maximum automation runs before stop (scaffold)",
        category="Automation & Meta",
    ),
    "stop_after": _flag(
        name="stop_after",
        type="duration",
        default="",
        help="Stop execution after total duration (scaffold)",
        category="Automation & Meta",
    ),
    "watch_directory": _flag(
        name="watch_directory",
        type="path",
        default="",
        help="Watch directory for trigger files (scaffold)",
        category="Automation & Meta",
    ),
    "trigger_on_change": _flag(
        name="trigger_on_change",
        type="bool",
        default=False,
        help="Trigger scheduled run on watched file changes (scaffold)",
        category="Automation & Meta",
    ),
    "siem_config": _flag(
        name="siem_config",
        type="path",
        default="",
        help="SIEM integration config path (scaffold)",
        category="Automation & Meta",
    ),
    "ticketing_config": _flag(
        name="ticketing_config",
        type="path",
        default="",
        help="Ticketing integration config path (scaffold)",
        category="Automation & Meta",
    ),
    "cmdb_config": _flag(
        name="cmdb_config",
        type="path",
        default="",
        help="CMDB integration config path (scaffold)",
        category="Automation & Meta",
    ),
    "vault_config": _flag(
        name="vault_config",
        type="path",
        default="",
        help="Vault integration config path (scaffold)",
        category="Automation & Meta",
    ),
    "help_json": _flag(
        name="help_json",
        type="bool",
        default=False,
        help="Render structured help JSON (scaffold)",
        category="Automation & Meta",
    ),
    "help_categories": _flag(
        name="help_categories",
        type="bool",
        default=False,
        help="List help categories (scaffold)",
        category="Automation & Meta",
    ),
    "examples": _flag(
        name="examples",
        type="bool",
        default=False,
        help="Show usage examples (scaffold)",
        category="Automation & Meta",
    ),
    "tutorial": _flag(
        name="tutorial",
        type="bool",
        default=False,
        help="Show quick tutorial (scaffold)",
        category="Automation & Meta",
    ),
    "man_page": _flag(
        name="man_page",
        type="bool",
        default=False,
        help="Render manual page text (scaffold)",
        category="Automation & Meta",
    ),
}


# ===== Contract Self-Check =====
# This runs at import/load time to keep the spec internally consistent.

_VALID_TYPES = {"bool", "int", "str", "list", "path", "choice", "duration"}


def self_check() -> None:
    # 1) categories referenced must exist
    for k, spec in FLAGS.items():
        if spec.category not in CATEGORIES:
            raise ValueError(f"[flags_contract] Flag '{k}' uses unknown category '{spec.category}'")

        if spec.type not in _VALID_TYPES:
            raise ValueError(f"[flags_contract] Flag '{k}' has invalid type '{spec.type}'")

        if spec.type == "choice" and not spec.choices:
            raise ValueError(f"[flags_contract] Flag '{k}' is choice but has no choices")

        # requires/conflicts must reference valid flag keys
        for r in spec.requires:
            if r not in FLAGS:
                raise ValueError(f"[flags_contract] Flag '{k}' requires unknown flag '{r}'")
        for c in spec.conflicts:
            if c not in FLAGS:
                raise ValueError(f"[flags_contract] Flag '{k}' conflicts with unknown flag '{c}'")

        # requires_ack should only be one of allowed values
        if spec.requires_ack and spec.requires_ack not in ("risk", "auth", "impact", "legal"):
            raise ValueError(
                f"[flags_contract] Flag '{k}' has invalid requires_ack '{spec.requires_ack}'"
            )


def load_flags_contract() -> tuple[list[str], dict[str, FlagSpec]]:
    """
    Import-safe loader. Call this from CLI help generation and parser builder.
    """
    self_check()
    return CATEGORIES, FLAGS


def get_all_flags() -> tuple[list[str], list[FlagSpec]]:
    """
    Return categories and ordered FlagSpec list (by category order).
    """
    categories, flags = load_flags_contract()
    ordered: list[FlagSpec] = []
    for category in categories:
        for spec in flags.values():
            if spec.category == category:
                ordered.append(spec)
    return categories, ordered


def iter_flag_specs() -> Iterable[FlagSpec]:
    """
    Iterate FlagSpec objects in category order.
    """
    _, ordered = get_all_flags()
    yield from ordered
