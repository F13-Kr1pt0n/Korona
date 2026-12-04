"""Canonical scan configuration models."""

from __future__ import annotations

import math
import re
from argparse import Namespace
from pathlib import Path
from typing import Any, Literal, cast

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .engine import CommandSpec, EngineConfig, EngineName, EngineProvenance
from .target import TargetSpec

Mode = Literal["scanner", "orchestrator", "agent"]
ContextKind = Literal["offensive", "defensive", "assessment", "compliance"]
NetworkContext = Literal["prod", "staging", "test", "lab", "scada", "ics"]
UdpScanMethod = Literal["default", "payload"]
Timing = Literal["0", "1", "2", "3", "4", "5"]


_DURATION_RE = re.compile(r"^\s*(\d+)\s*(ms|s|m|h)?\s*$", re.IGNORECASE)


def parse_duration_seconds(value: int | str | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    match = _DURATION_RE.match(text)
    if not match:
        raise ValueError(f"Invalid duration: {value}")
    amount = int(match.group(1))
    unit = (match.group(2) or "s").lower()
    if unit == "ms":
        return max(1, math.ceil(amount / 1000))
    if unit == "s":
        return amount
    if unit == "m":
        return amount * 60
    if unit == "h":
        return amount * 3600
    raise ValueError(f"Invalid duration unit: {unit}")


def parse_duration_ms(value: int | str | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    match = _DURATION_RE.match(text)
    if not match:
        raise ValueError(f"Invalid duration: {value}")
    amount = int(match.group(1))
    unit = (match.group(2) or "ms").lower()
    if unit == "ms":
        return amount
    if unit == "s":
        return amount * 1000
    if unit == "m":
        return amount * 60_000
    if unit == "h":
        return amount * 3_600_000
    raise ValueError(f"Invalid duration unit: {unit}")


class OperationalContext(BaseModel):
    model_config = ConfigDict(extra="ignore")

    context: ContextKind | None = None
    engagement_id: str | None = None
    network_context: NetworkContext = "test"
    business_hours_only: bool = False
    allowed_window: str | None = None
    compliance_standard: str | None = None

    @field_validator("allowed_window")
    @classmethod
    def _validate_window(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = value.strip()
        if not text:
            return None
        if not re.match(r"^\d{2}:\d{2}-\d{2}:\d{2}$", text):
            raise ValueError("allowed_window must match HH:MM-HH:MM")
        return text


class PortsSpec(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ports: str | None = None
    tcp_ports: str | None = None
    udp_ports: str | None = None
    sctp_ports: str | None = None
    ports_preset: str | None = None
    custom_preset: Path | None = None
    top_ports: int | None = None

    only_ports: str | None = None
    exclude_ports: str | None = None

    udp: bool = False
    udp_scan_method: UdpScanMethod = "default"
    udp_payloads: Path | None = None


class DiscoveryConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    disable_arp_ping: bool = False
    disable_icmp: bool = False
    disable_dns: bool = False
    host_timeout_s: int = 300
    max_retries: int = 10
    defeat_rst_ratelimit: bool = False

    parallel_dns: bool = False
    dns_servers: list[str] = Field(default_factory=list)
    system_dns: bool = False
    reverse_dns: bool = True
    no_reverse_dns: bool = False
    dns_timeout_s: int = 5


class PerformanceConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    min_rate: int | None = None
    max_rate: int | None = None
    masscan_rate: int | None = None
    packet_rate: int | None = None

    timing: Timing = "3"

    initial_rtt_s: int | None = None
    min_rtt_s: int | None = None
    max_rtt_s: int | None = None

    min_parallelism: int | None = None
    max_parallelism: int | None = None
    workers: int = 4

    async_enabled: bool = False

    scan_delay_ms: int | None = None
    max_scan_delay_ms: int | None = None

    randomize_hosts: bool = False
    randomize_ports: bool = False


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="ignore")

    mode: Mode = "scanner"
    context: OperationalContext = Field(default_factory=OperationalContext)
    targets: TargetSpec = Field(default_factory=TargetSpec)
    ports: PortsSpec = Field(default_factory=PortsSpec)
    engine: EngineConfig = Field(default_factory=EngineConfig)
    discovery: DiscoveryConfig = Field(default_factory=DiscoveryConfig)
    performance: PerformanceConfig = Field(default_factory=PerformanceConfig)

    delta_db: Path | None = None
    schedule: str | None = None
    scan_type: str | None = None
    safety: str = "normal"
    ics_safe: bool = False
    ack_risk: bool = False
    ack_auth: bool = False
    ack_impact: bool = False
    ack_legal: bool = False

    @classmethod
    def from_args(cls, args: dict[str, Any] | Namespace) -> ScanConfig:
        data = vars(args) if isinstance(args, Namespace) else dict(args)

        mode = _resolve_mode(data)

        target_spec = TargetSpec(
            targets=_normalize_list(data.get("targets")),
            target_file=_to_path(data.get("target_file")),
            asset_groups=_to_path(data.get("asset_groups")),
            asset_tags=_normalize_list(data.get("asset_tags")),
            exclude=_normalize_list(data.get("exclude")),
            exclude_file=_to_path(data.get("exclude_file")),
            whitelist=_to_path(data.get("whitelist")),
            blacklist=_to_path(data.get("blacklist")),
            min_targets=_to_required_int(data.get("min_targets"), default=1),
            max_targets=_to_required_int(data.get("max_targets"), default=10000),
            validate_targets=bool(data.get("validate_targets", False)),
        )

        context = OperationalContext(
            context=_to_context_kind(data.get("context")),
            engagement_id=_to_str_or_none(data.get("engagement_id")),
            network_context=_to_network_context(data.get("network_context"), default="test"),
            business_hours_only=bool(data.get("business_hours_only", False)),
            allowed_window=_to_str_or_none(data.get("allowed_window")),
            compliance_standard=_to_str_or_none(data.get("compliance_standard")),
        )

        ports = PortsSpec(
            ports=_to_str_or_none(data.get("ports")),
            tcp_ports=_to_str_or_none(data.get("tcp_ports")),
            udp_ports=_to_str_or_none(data.get("udp_ports")),
            sctp_ports=_to_str_or_none(data.get("sctp_ports")),
            ports_preset=_to_str_or_none(data.get("ports_preset")),
            custom_preset=_to_path(data.get("custom_preset")),
            top_ports=_to_int(data.get("top_ports")),
            only_ports=_to_str_or_none(data.get("only_ports")),
            exclude_ports=_to_str_or_none(data.get("exclude_ports")),
            udp=bool(data.get("udp", False)),
            udp_scan_method=_to_udp_scan_method(data.get("udp_scan_method"), default="default"),
            udp_payloads=_to_path(data.get("udp_payloads")),
        )

        engine = EngineConfig(
            engine=_to_engine_name(data.get("engine"), default="auto"),
            nmap_path=_to_path(data.get("nmap_path")),
            masscan_path=_to_path(data.get("masscan_path")),
            engine_timeout_s=parse_duration_seconds(data.get("engine_timeout_s")),
            fast_discover=bool(data.get("fast_discover", False)),
            disable_port_scan=bool(data.get("disable_port_scan", False)),
            disable_service_scan=bool(data.get("disable_service_scan", False)),
            disable_os_detection=bool(data.get("disable_os_detection", False)),
            disable_script_scan=bool(data.get("disable_script_scan", False)),
        )

        discovery = DiscoveryConfig(
            disable_arp_ping=bool(data.get("disable_arp_ping", False)),
            disable_icmp=bool(data.get("disable_icmp", False)),
            disable_dns=bool(data.get("disable_dns", False)),
            host_timeout_s=parse_duration_seconds(data.get("host_timeout_s")) or 300,
            max_retries=_to_required_int(data.get("max_retries"), default=10),
            defeat_rst_ratelimit=bool(data.get("defeat_rst_ratelimit", False)),
            parallel_dns=bool(data.get("parallel_dns", False)),
            dns_servers=_normalize_list(data.get("dns_servers")),
            system_dns=bool(data.get("system_dns", False)),
            reverse_dns=bool(data.get("reverse_dns", True)),
            no_reverse_dns=bool(data.get("no_reverse_dns", False)),
            dns_timeout_s=parse_duration_seconds(data.get("dns_timeout_s")) or 5,
        )

        performance = PerformanceConfig(
            min_rate=_to_int(data.get("min_rate")),
            max_rate=_to_int(data.get("max_rate")),
            masscan_rate=_to_int(data.get("masscan_rate")),
            packet_rate=_to_int(data.get("packet_rate")),
            timing=_to_timing(data.get("timing"), default="3"),
            initial_rtt_s=parse_duration_seconds(data.get("initial_rtt_s")),
            min_rtt_s=parse_duration_seconds(data.get("min_rtt_s")),
            max_rtt_s=parse_duration_seconds(data.get("max_rtt_s")),
            min_parallelism=_to_int(data.get("min_parallelism")),
            max_parallelism=_to_int(data.get("max_parallelism")),
            workers=_to_required_int(data.get("workers"), default=4),
            async_enabled=bool(data.get("async_enabled", False)),
            scan_delay_ms=parse_duration_ms(data.get("scan_delay_ms")),
            max_scan_delay_ms=parse_duration_ms(data.get("max_scan_delay_ms")),
            randomize_hosts=bool(data.get("randomize_hosts", False)),
            randomize_ports=bool(data.get("randomize_ports", False)),
        )

        return cls(
            mode=mode,
            context=context,
            targets=target_spec,
            ports=ports,
            engine=engine,
            discovery=discovery,
            performance=performance,
            delta_db=_to_path(data.get("delta_db")),
            schedule=_to_str_or_none(data.get("schedule")),
            scan_type=_to_str_or_none(data.get("scan_type")),
            safety=_to_str_or_none(data.get("safety")) or "normal",
            ics_safe=bool(data.get("ics_safe", False)),
            ack_risk=bool(data.get("ack_risk", False)),
            ack_auth=bool(data.get("ack_auth", False)),
            ack_impact=bool(data.get("ack_impact", False)),
            ack_legal=bool(data.get("ack_legal", False)),
        )


def _resolve_mode(data: dict[str, Any]) -> Mode:
    if bool(data.get("agent_mode")):
        return "agent"
    if bool(data.get("orchestrator_mode")):
        return "orchestrator"
    return "scanner"


def _normalize_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, tuple):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if "," in text:
            return [part.strip() for part in text.split(",") if part.strip()]
        return [text]
    return [str(value)]


def _to_path(value: Any) -> Path | None:
    if value is None:
        return None
    if isinstance(value, Path):
        return value
    text = str(value).strip()
    if not text:
        return None
    return Path(text)


def _to_str_or_none(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _to_int(value: Any, *, default: int | None = None) -> int | None:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return int(value)


def _to_required_int(value: Any, *, default: int) -> int:
    return _to_int(value, default=default) or default


def _to_context_kind(value: Any) -> ContextKind | None:
    text = _to_str_or_none(value)
    return cast(ContextKind | None, text)


def _to_network_context(value: Any, *, default: NetworkContext) -> NetworkContext:
    text = _to_str_or_none(value) or default
    return cast(NetworkContext, text)


def _to_udp_scan_method(value: Any, *, default: UdpScanMethod) -> UdpScanMethod:
    text = _to_str_or_none(value) or default
    return cast(UdpScanMethod, text)


def _to_engine_name(value: Any, *, default: EngineName) -> EngineName:
    text = _to_str_or_none(value) or default
    return cast(EngineName, text)


def _to_timing(value: Any, *, default: Timing) -> Timing:
    text = _to_str_or_none(value) or default
    return cast(Timing, text)


PhaseKind = Literal[
    "discovery",
    "port_scan",
    "service_enum",
    "os_detect",
    "scripts",
    "enrichment",
    "reporting",
]


class Phase(BaseModel):
    """
    A phase is a logical step in the scan pipeline.
    It contains one or more CommandSpec objects.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    kind: PhaseKind
    name: str

    commands: list[CommandSpec] = Field(default_factory=list)
    policy_notes: list[str] = Field(default_factory=list)
    artifacts: dict[str, str] = Field(default_factory=dict)
    meta: dict[str, Any] = Field(default_factory=dict)


class ScanPlan(BaseModel):
    """
    The canonical plan produced by core/planning/planner.py.
    This is what you hash, persist, and later resume/compare.
    """

    model_config = ConfigDict(frozen=True)

    plan_id: str
    created_utc: str
    outdir: str

    phases: list[Phase] = Field(default_factory=list)
    artifacts: dict[str, str] = Field(default_factory=dict)
    engine_provenance: dict[str, EngineProvenance] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
