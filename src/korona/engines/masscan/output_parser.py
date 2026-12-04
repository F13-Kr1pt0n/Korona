"""Parse masscan JSON output into a ParsedPhaseResult.

P3-T04. masscan emits one of two flavors:

* JSON array (``-oJ``) — a top-level ``[ {...}, {...} ]`` sometimes with
  a trailing comma before ``]`` (a known masscan quirk).
* JSON lines — one record per line, no surrounding brackets.

We accept both. Missing file → empty result + warning. Malformed JSON
that we can't recover from → ``KoronaError`` with a hint.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from korona.core.execution.paths import OUTDIR_TOKEN, ArtifactPaths
from korona.core.models.results import ParsedHost, ParsedPhaseResult, ParsedPort
from korona.core.models.scan import Phase
from korona.exceptions import KoronaError

# Strip trailing commas before ``]`` or ``}`` — masscan emits these for
# stream-friendliness but they are invalid JSON.
_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")


def parse_output(artifact_paths: ArtifactPaths, phase: Phase) -> ParsedPhaseResult:
    """Parse ``masscan.json`` referenced by ``artifact_paths``."""
    json_path = Path(artifact_paths.masscan_json)

    if OUTDIR_TOKEN in str(json_path):
        raise KoronaError(
            f"parse_output called with unresolved {OUTDIR_TOKEN} token in "
            f"masscan_json path; substitute the run outdir first"
        )

    if not json_path.exists():
        return ParsedPhaseResult(
            hosts=[],
            raw_artifact_paths=[],
            warnings=[f"masscan json not found: {json_path}"],
        )

    raw = json_path.read_text(encoding="utf-8").strip()
    if not raw:
        return ParsedPhaseResult(
            hosts=[],
            raw_artifact_paths=[str(json_path)],
            warnings=[f"masscan json empty: {json_path}"],
        )

    records = _load_records(raw, json_path)
    hosts = _coalesce_records(records)

    return ParsedPhaseResult(
        hosts=hosts,
        raw_artifact_paths=[str(json_path)],
        warnings=[],
    )


def _load_records(raw: str, json_path: Path) -> list[dict[str, Any]]:
    """Return a list of record dicts from the file body.

    Tries (1) clean JSON array, (2) JSON array with trailing-comma quirk
    stripped, (3) JSON-lines fallback. Raises KoronaError if all fail.
    """
    # (1) Clean JSON array.
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [r for r in parsed if isinstance(r, dict)]
    except json.JSONDecodeError:
        pass

    # (2) Strip trailing commas and retry.
    cleaned = _TRAILING_COMMA_RE.sub(r"\1", raw)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, list):
            return [r for r in parsed if isinstance(r, dict)]
    except json.JSONDecodeError:
        pass

    # (3) JSON-lines fallback — one record per non-empty line.
    records: list[dict[str, Any]] = []
    for line in raw.splitlines():
        token = line.strip().rstrip(",")
        if not token or token in ("[", "]"):
            continue
        try:
            obj = json.loads(token)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)

    if not records:
        raise KoronaError(
            f"malformed masscan json at {json_path}; hint: ensure masscan "
            f"completed and -oJ wrote valid output"
        )
    return records


def _coalesce_records(records: list[dict[str, Any]]) -> list[ParsedHost]:
    """Group masscan port records by IP into ParsedHost objects.

    masscan emits one record per (ip, port) pair when running in some
    modes; in others it emits one record per ip with a nested ``ports``
    list. We handle both.
    """
    by_ip: dict[str, list[ParsedPort]] = {}
    for record in records:
        ip = record.get("ip")
        if not isinstance(ip, str) or not ip:
            continue
        for port in _extract_ports(record):
            by_ip.setdefault(ip, []).append(port)
        if "ports" not in record and "port" not in record:
            # Status-only record (host up, no port info) — still surface the host.
            by_ip.setdefault(ip, [])

    hosts: list[ParsedHost] = []
    for ip in sorted(by_ip):
        # Deduplicate ports while preserving order.
        seen: set[tuple[int, str]] = set()
        unique_ports: list[ParsedPort] = []
        for p in by_ip[ip]:
            key = (p.port, p.proto)
            if key in seen:
                continue
            seen.add(key)
            unique_ports.append(p)
        hosts.append(ParsedHost(address=ip, status="up", ports=unique_ports))
    return hosts


def _extract_ports(record: dict[str, Any]) -> list[ParsedPort]:
    """Pull ParsedPort entries out of a single masscan record."""
    out: list[ParsedPort] = []
    nested = record.get("ports")
    if isinstance(nested, list):
        for item in nested:
            if isinstance(item, dict):
                parsed = _port_from_dict(item)
                if parsed is not None:
                    out.append(parsed)
        return out

    if "port" in record:
        parsed = _port_from_dict(record)
        if parsed is not None:
            out.append(parsed)
    return out


def _port_from_dict(data: dict[str, Any]) -> ParsedPort | None:
    raw_port = data.get("port")
    if raw_port is None:
        return None
    try:
        port_num = int(raw_port)
    except (TypeError, ValueError):
        return None

    proto = str(data.get("proto", "tcp"))
    status = str(data.get("status", "open"))
    service = data.get("service")
    if isinstance(service, dict):
        service_name = service.get("name")
    else:
        service_name = service if isinstance(service, str) else None
    banner = data.get("banner")
    if not isinstance(banner, str):
        banner = None
    return ParsedPort(
        port=port_num,
        proto=proto,
        state=status,
        service=service_name,
        banner=banner,
    )


__all__ = ["parse_output"]
