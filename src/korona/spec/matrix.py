"""Spec-driven configuration and contracts."""
# src/korona/spec/matrix.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# ----------------------------
# Matrix definition (data only)
# ----------------------------

VALIDATION_MATRIX: dict[str, Any] = {
    # 1) Mode requirements
    "mode_requirements": {
        "orchestrator_mode": {"requires": ["delta_db"]},
        "agent_mode": {"requires": ["delta_db"]},
        # scheduling is executed by agent
        "schedule": {"requires": ["agent_mode"]},
    },

    # 2) Conflicts (pairwise)
    # Each item is (left, right) meaning you can't enable both at once.
    "conflicts": [
        ("reverse_dns", "no_reverse_dns"),
        ("system_dns", "dns_servers"),
        ("only_ports", "ports_preset"),
    ],

    # 3) Acknowledgment requirements (flag keys, not CLI strings)
    "ack_requirements": {
        "risk": [
            # Scan types / risky behaviors
            "defeat_rst_ratelimit",
            "scan_type:null", "scan_type:fin", "scan_type:xmas",
            "scan_type:ack", "scan_type:window", "scan_type:maimon",
            "idle_scan", "ip_proto_scan", "ftp_bounce",
            "version_all", "version_trace", "osscan_guess",
            "script_trace", "packet_trace",

            # Evasion flags
            "decoys", "spoof_mac", "source_port", "source_ip",
            "packet_fragment", "mtu", "bad_checksum", "ip_options", "ttl", "proxies",
        ],
        "auth": [
            "credentials", "vault", "ssh_key", "api_key", "auth_token",
            "kerberos", "ntlm", "oauth", "saml",
        ],
        # "impact" is usually conditional — keep it structured as a rule
        "impact": {
            "description": "High-rate/high-load scans require ack-impact",
            # evaluator uses these keys if present
            "conditions": [
                # (field, op, value)
                ("max_rate", ">", 10000),
                ("masscan_rate", ">", 10000),
                ("timing", "in", ["4", "5"]),
                ("workers", ">", 8),
            ],
        },
    },

    # 4) Safety constraints table (caps/clamps by safety level)
    "safety_constraints": {
        "paranoid": {"max_rate": 10, "timing_allowed": ["0", "1", "2"], "workers": 1},
        "safe": {"max_rate": 100, "timing_allowed": ["1", "2", "3"], "workers": 2},
        "normal": {"max_rate": 1000, "timing_allowed": ["2", "3", "4"], "workers": 4},
        "aggressive": {"max_rate": 5000, "timing_allowed": ["3", "4", "5"], "workers": 8},
        "insane": {"max_rate": 10000, "timing_allowed": ["4", "5"], "workers": 16},
    },
}


# ----------------------------
# Evaluator output (stable API)
# ----------------------------

@dataclass(frozen=True)
class ValidationIssue:
    kind: str               # "conflict" | "missing_required" | "missing_ack" | "constraint"
    message: str
    fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class ValidationResult:
    ok: bool
    issues: tuple[ValidationIssue, ...] = ()


# ----------------------------
# Evaluator (D3 stub)
# ----------------------------

def evaluate_matrix(config: dict[str, Any]) -> ValidationResult:
    """
    config is a normalized dict using your internal keys (snake_case):
      scanner_mode, agent_mode, orchestrator_mode, delta_db, reverse_dns, no_reverse_dns, etc.
    """
    issues: list[ValidationIssue] = []

    # 1) Mode requirements
    mode_reqs = VALIDATION_MATRIX["mode_requirements"]
    for mode_key, rule in mode_reqs.items():
        if bool(config.get(mode_key)):
            for req in rule.get("requires", []):
                if not config.get(req):
                    issues.append(
                        ValidationIssue(
                            kind="missing_required",
                            message=f"{mode_key} requires {req}",
                            fields=(mode_key, req),
                        )
                    )

    # 2) Conflicts
    for left, right in VALIDATION_MATRIX["conflicts"]:
        if bool(config.get(left)) and bool(config.get(right)):
            issues.append(
                ValidationIssue(
                    kind="conflict",
                    message=f"{left} conflicts with {right}",
                    fields=(left, right),
                )
            )

    # 3) Acks
    # ack flags are expected to be: ack_risk, ack_auth, ack_impact
    ack_rules = VALIDATION_MATRIX["ack_requirements"]

    def requires_ack_key(rule_key: str) -> bool:
        """Return True if the config triggers a rule key."""
        # Special handling for scan_type:xxx style keys
        if rule_key.startswith("scan_type:"):
            expected = rule_key.split(":", 1)[1]
            return config.get("scan_type") == expected
        return bool(config.get(rule_key))

    # risk/auth lists
    for ack_type in ("risk", "auth"):
        triggers = ack_rules.get(ack_type, [])
        needed = any(requires_ack_key(k) for k in triggers)
        if needed and not bool(config.get(f"ack_{ack_type}")):
            issues.append(
                ValidationIssue(
                    kind="missing_ack",
                    message=f"ack_{ack_type} required for enabled risky/auth feature(s)",
                    fields=(f"ack_{ack_type}",),
                )
            )

    # impact conditional rules
    impact = ack_rules.get("impact", {})
    if impact:
        triggered = False
        for field, op, value in impact.get("conditions", []):
            cur = config.get(field)
            if cur is None:
                continue
            if (
                op == ">"
                and isinstance(cur, (int, float))
                and cur > value
                or op == "in"
                and str(cur) in [str(v) for v in value]
            ):
                triggered = True
        if triggered and not bool(config.get("ack_impact")):
            issues.append(
                ValidationIssue(
                    kind="missing_ack",
                    message="ack_impact required for high-impact settings",
                    fields=("ack_impact",),
                )
            )

    # 4) Safety constraints
    safety_name = config.get("safety")
    safety_table = VALIDATION_MATRIX.get("safety_constraints", {})
    if safety_name and safety_name in safety_table:
        rules = safety_table[safety_name]
        # max_rate cap
        max_rate = rules.get("max_rate")
        cur_rate = config.get("max_rate")
        if (
            isinstance(max_rate, (int, float))
            and isinstance(cur_rate, (int, float))
            and cur_rate > max_rate
        ):
            issues.append(
                ValidationIssue(
                    kind="constraint",
                    message=f"safety={safety_name} caps max_rate at {max_rate}",
                    fields=("safety", "max_rate"),
                )
            )
        # workers cap
        max_workers = rules.get("workers")
        cur_workers = config.get("workers")
        if (
            isinstance(max_workers, (int, float))
            and isinstance(cur_workers, (int, float))
            and cur_workers > max_workers
        ):
            issues.append(
                ValidationIssue(
                    kind="constraint",
                    message=f"safety={safety_name} caps workers at {max_workers}",
                    fields=("safety", "workers"),
                )
            )
        # timing allowed list (string compare)
        allowed = rules.get("timing_allowed")
        cur_timing = config.get("timing")
        if (
            allowed
            and cur_timing is not None
            and str(cur_timing) not in [str(v) for v in allowed]
        ):
            issues.append(
                ValidationIssue(
                    kind="constraint",
                    message=f"safety={safety_name} disallows timing {cur_timing}",
                    fields=("safety", "timing"),
                )
                )

    ok = len(issues) == 0
    return ValidationResult(ok=ok, issues=tuple(issues))
