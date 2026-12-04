"""Deterministic exposure ruleset for the report pack (Phase 3).

Every rule keys on a hard (port, proto) fact and cites it. Bands encode
EXPOSURE, not exploitability (design spec §1.1, §5). ``RULESET_VERSION`` is a
real declared constant and is part of report identity (§4.3).
"""

from __future__ import annotations

from dataclasses import dataclass

from korona.core.diff.models import RunDiff
from korona.core.models.inventory import RunInventory
from korona.core.models.results import ParsedPort
from korona.core.reporting.models import Band, Finding

RULESET_VERSION = "1.0.0"


@dataclass(frozen=True)
class ExposureRule:
    rule_id: str
    ports: frozenset[tuple[int, str]]  # (port, proto)
    band: Band
    title: str
    action: str
    commonly_targeted: bool = False


def _p(*pairs: tuple[int, str]) -> frozenset[tuple[int, str]]:
    return frozenset(pairs)


EXPOSURE_RULES: tuple[ExposureRule, ...] = (
    ExposureRule("exposure.plaintext.telnet", _p((23, "tcp")), "high",
                 "Exposed plaintext service: telnet",
                 "disable telnet; use SSH (22) instead"),
    ExposureRule("exposure.plaintext.ftp", _p((21, "tcp")), "high",
                 "Exposed plaintext service: ftp",
                 "disable FTP; use SFTP/FTPS"),
    ExposureRule("exposure.plaintext.rlogin", _p((513, "tcp")), "high",
                 "Exposed plaintext service: rlogin",
                 "disable rlogin; use SSH"),
    ExposureRule("exposure.plaintext.rsh", _p((514, "tcp")), "high",
                 "Exposed plaintext service: rsh",
                 "disable rsh; use SSH"),
    ExposureRule("exposure.plaintext.vnc", _p((5900, "tcp")), "high",
                 "Exposed remote-desktop service: VNC",
                 "restrict VNC; tunnel over SSH/VPN"),
    ExposureRule("exposure.database.mysql", _p((3306, "tcp")), "high",
                 "Exposed database: MySQL",
                 "bind DB to localhost / restrict to app tier"),
    ExposureRule("exposure.database.postgres", _p((5432, "tcp")), "high",
                 "Exposed database: PostgreSQL",
                 "bind DB to localhost / restrict to app tier"),
    ExposureRule("exposure.database.mssql", _p((1433, "tcp")), "high",
                 "Exposed database: MSSQL",
                 "bind DB to localhost / restrict to app tier"),
    ExposureRule("exposure.database.mongo", _p((27017, "tcp")), "high",
                 "Exposed database: MongoDB",
                 "bind DB to localhost / require auth"),
    ExposureRule("exposure.database.redis", _p((6379, "tcp")), "high",
                 "Exposed database: Redis",
                 "bind Redis to localhost / require auth"),
    ExposureRule("exposure.database.elastic", _p((9200, "tcp")), "high",
                 "Exposed database: Elasticsearch",
                 "restrict Elasticsearch; require auth"),
    ExposureRule("exposure.remoteadmin.rdp", _p((3389, "tcp")), "medium",
                 "Exposed remote-admin service: RDP",
                 "restrict RDP to VPN/jump host", commonly_targeted=True),
    ExposureRule("exposure.remoteadmin.smb", _p((445, "tcp")), "medium",
                 "Exposed file/auth service: SMB",
                 "restrict SMB to trusted segments", commonly_targeted=True),
    ExposureRule("exposure.remoteadmin.winrm", _p((5985, "tcp"), (5986, "tcp")), "medium",
                 "Exposed remote-admin service: WinRM",
                 "restrict WinRM to management network", commonly_targeted=True),
    ExposureRule("exposure.remoteadmin.ssh", _p((22, "tcp")), "info",
                 "Exposed remote-admin service: SSH",
                 "ensure key-only auth and network restrictions"),
)

_PORT_INDEX: dict[tuple[int, str], ExposureRule] = {
    pair: rule for rule in EXPOSURE_RULES for pair in rule.ports
}


def _exposure_finding(address: str, port: int, proto: str, service: str | None,
                      rule: ExposureRule) -> Finding:
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        band=rule.band,
        address=address,
        port=port,
        proto=proto,
        service=service,
        evidence=f"port {port}/{proto} open service={service or 'unknown'}",
        action=rule.action,
        source="exposure",
        commonly_targeted=rule.commonly_targeted,
    )


def _new_keys(diff: RunDiff) -> dict[tuple[str, int, str], ParsedPort]:
    """Map (address.lower, port, proto.lower) -> after-port for added ports."""
    out: dict[tuple[str, int, str], ParsedPort] = {}
    for host in list(diff.hosts_added) + list(diff.hosts_changed):
        for ch in host.port_changes:
            if ch.kind == "added" and ch.after is not None:
                out[(host.address.lower(), ch.port, ch.proto.lower())] = ch.after
    return out


def _removed_entries(diff: RunDiff) -> list[tuple[str, ParsedPort]]:
    """(address, before-port) for every removed port."""
    out: list[tuple[str, ParsedPort]] = []
    for host in list(diff.hosts_removed) + list(diff.hosts_changed):
        for ch in host.port_changes:
            if ch.kind == "removed" and ch.before is not None:
                out.append((host.address, ch.before))
    return out


def _after_address(diff: RunDiff | None, key: tuple[str, int, str]) -> str | None:
    """Recover the original-cased host address for a new-key, if available."""
    if diff is None:
        return None
    for host in list(diff.hosts_added) + list(diff.hosts_changed):
        if host.address.lower() == key[0]:
            return host.address
    return None


def evaluate(inventory: RunInventory, diff: RunDiff | None = None) -> list[Finding]:
    """Return unsorted findings (id=""). Builder sorts + assigns FND ids.

    Baseline status is a band-PRESERVING modifier (design spec §4.4): a
    new-since-baseline service that matches a high-exposure rule keeps the
    high band so it cannot sort below a pre-existing one.
    """
    new_keys = _new_keys(diff) if diff is not None else {}
    findings: list[Finding] = []
    matched_keys: set[tuple[str, int, str]] = set()

    for host in inventory.hosts:
        for port in host.ports:
            if port.state != "open":
                continue
            key = (host.address.lower(), port.port, port.proto.lower())
            rule = _PORT_INDEX.get((port.port, port.proto.lower()))
            if rule is None:
                continue
            matched_keys.add(key)
            f = _exposure_finding(host.address, port.port, port.proto, port.service, rule)
            if key in new_keys:
                f = f.model_copy(update={
                    "source": "baseline-delta",
                    "new_since_baseline": True,
                    "title": f"New since baseline: {f.title}",
                })
            findings.append(f)

    # New-since-baseline ports with no exposure match -> review.
    for key, after in new_keys.items():
        if key in matched_keys:
            continue
        address, port_num, proto = key
        svc = after.service or "unknown"
        findings.append(Finding(
            rule_id="baseline.new_service",
            title="New service since baseline",
            band="review",
            address=_after_address(diff, key) or address,
            port=port_num,
            proto=proto,
            service=after.service,
            evidence=f"port {port_num}/{proto} open service={svc} (added vs baseline)",
            action="confirm owner/intent for the newly-appeared service",
            source="baseline-delta",
            new_since_baseline=True,
        ))

    # Removed-since-baseline ports -> info.
    if diff is not None:
        for address, before in _removed_entries(diff):
            svc = before.service or "unknown"
            findings.append(Finding(
                rule_id="baseline.removed_service",
                title="Service removed since baseline",
                band="info",
                address=address,
                port=before.port,
                proto=before.proto,
                service=before.service,
                evidence=f"port {before.port}/{before.proto} {before.state} "
                          f"service={svc} (removed vs baseline)",
                action="confirm the service was intentionally decommissioned",
                source="baseline-delta",
            ))

    return findings


__all__ = ["RULESET_VERSION", "ExposureRule", "EXPOSURE_RULES", "evaluate"]
