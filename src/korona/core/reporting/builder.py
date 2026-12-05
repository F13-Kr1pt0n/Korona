"""Pure report-pack builder (Phase 3).

Sorts findings, assigns deterministic FND ids, computes the summary, and
derives ``report_id`` from inputs + ``RULESET_VERSION`` (never the timestamp).
"""

from __future__ import annotations

import hashlib
import json

from korona.core.diff.models import RunDiff
from korona.core.models.inventory import RunInventory
from korona.core.reporting.models import (
    BAND_RANK,
    EvidenceIndex,
    Finding,
    ReportPack,
    ReportSummary,
)
from korona.core.reporting.rules import RULESET_VERSION, evaluate


def _finalize(raw: list[Finding]) -> list[Finding]:
    ordered = sorted(
        raw,
        key=lambda f: (-BAND_RANK[f.band], f.address, f.port, f.rule_id),
    )
    return [f.model_copy(update={"id": f"FND-{i:03d}"}) for i, f in enumerate(ordered, 1)]


def _summarize(inventory: RunInventory, findings: list[Finding]) -> ReportSummary:
    open_ports = sum(
        1 for h in inventory.hosts for p in h.ports if p.state == "open"
    )
    hosts_with_open_services = sum(
        1 for h in inventory.hosts if any(p.state == "open" for p in h.ports)
    )
    by_band = {band: 0 for band in BAND_RANK}
    for f in findings:
        by_band[f.band] += 1
    return ReportSummary(
        targeted_addresses=inventory.host_accounting.targeted_addresses,
        confirmed_responsive_hosts=inventory.host_accounting.confirmed_responsive_hosts,
        confirmed_nonresponsive_hosts=inventory.host_accounting.confirmed_nonresponsive_hosts,
        assumed_up_addresses=inventory.host_accounting.assumed_up_addresses,
        assumed_only_hosts=inventory.host_accounting.assumed_only_hosts,
        hosts_with_open_services=hosts_with_open_services,
        open_ports=open_ports,
        findings_total=len(findings),
        findings_by_band=by_band,
    )


def _report_id(run_id: str, baseline_run_id: str | None, findings: list[Finding]) -> str:
    payload = {
        "run_id": run_id,
        "baseline_run_id": baseline_run_id,
        "ruleset_version": RULESET_VERSION,
        "findings": [f.model_dump() for f in findings],
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def build_report_pack(
    inventory: RunInventory,
    *,
    diff: RunDiff | None,
    evidence_index: EvidenceIndex,
    generated_utc: str,
) -> ReportPack:
    findings = _finalize(evaluate(inventory, diff))
    summary = _summarize(inventory, findings)
    baseline_run_id = diff.baseline_run_id if diff is not None else None
    report_id = _report_id(inventory.run_id, baseline_run_id, findings)
    return ReportPack(
        report_id=report_id,
        ruleset_version=RULESET_VERSION,
        generated_utc=generated_utc,
        run_id=inventory.run_id,
        scan_id=inventory.scan_id,
        plan_id=inventory.plan_id,
        operator_id=inventory.operator_id,
        engagement_id=inventory.engagement_id,
        baseline_run_id=baseline_run_id,
        summary=summary,
        findings=findings,
        diff=diff,
        evidence_index=evidence_index,
    )


__all__ = ["build_report_pack"]
