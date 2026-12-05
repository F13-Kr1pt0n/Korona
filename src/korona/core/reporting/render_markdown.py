"""Pure Markdown renderers for the report pack (Phase 3).

Distinct from the Scaffold-only ``output/formats/markdown.py`` placeholder.
"""

from __future__ import annotations

from korona.core.reporting.models import ReportPack

_BAND_DISCLAIMER = (
    "Bands express **exposure**, not exploitability. They are assigned by a "
    "published, deterministic ruleset keyed on observed open ports/services; "
    "they are **not** CVE-backed and **not** a vulnerability rating. A `high` "
    "band means the exposure is high-impact, not that a known exploit exists. "
    "The ruleset version below is part of this report's identity."
)


def _header(pack: ReportPack) -> list[str]:
    lines = [
        f"# Korona Report Pack — run `{pack.run_id}`",
        "",
        f"- report_id: `{pack.report_id}`",
        f"- Ruleset version: {pack.ruleset_version}",
        f"- Generated (UTC): {pack.generated_utc}",
        f"- scan_id: `{pack.scan_id}`",
    ]
    if pack.plan_id:
        lines.append(f"- plan_id: `{pack.plan_id}`")
    engagement_str = (
        f"`{pack.engagement_id}`" if pack.engagement_id
        else "(ungoverned run — no engagement_id)"
    )
    lines.append(f"- Engagement: {engagement_str}")
    if pack.operator_id:
        lines.append(f"- Operator: `{pack.operator_id}`")
    if pack.baseline_run_id:
        lines.append(f"- Baseline run: `{pack.baseline_run_id}`")
    lines += ["", "> " + _BAND_DISCLAIMER, ""]
    return lines


def _summary(pack: ReportPack) -> list[str]:
    s = pack.summary
    band_list = ("high", "medium", "review", "info")
    bands = ", ".join(f"{b}={s.findings_by_band.get(b, 0)}" for b in band_list)
    return [
        "## Executive summary",
        "",
        f"- Targeted addresses: {_render_count(s.targeted_addresses)}",
        f"- Confirmed responsive hosts: {_render_count(s.confirmed_responsive_hosts)}",
        f"- Confirmed nonresponsive hosts: {_render_count(s.confirmed_nonresponsive_hosts)}",
        f"- Addresses assumed up for follow-on phases: {_render_count(s.assumed_up_addresses)}",
        f"- Assumed-only hosts: {_render_count(s.assumed_only_hosts)}",
        f"- Hosts with confirmed open services: {s.hosts_with_open_services}",
        f"- Open ports: {s.open_ports}",
        f"- Findings: {s.findings_total} ({bands})",
        "",
    ]


def _render_count(value: int | None) -> str:
    return str(value) if value is not None else "not recorded"


def _findings(pack: ReportPack) -> list[str]:
    lines = ["## Findings", ""]
    if not pack.findings:
        lines += ["_No exposure findings._", ""]
        return lines
    for f in pack.findings:
        flags = []
        if f.new_since_baseline:
            flags.append("new-since-baseline")
        if f.commonly_targeted:
            flags.append("commonly targeted by intruders")
        suffix = f" _({'; '.join(flags)})_" if flags else ""
        service_name = f.service or "unknown"
        lines += [
            f"### {f.id} [{f.band}] {f.title}{suffix}",
            "",
            f"- Host: `{f.address}`  Port: `{f.port}/{f.proto}`  Service: `{service_name}`",
            f"- Evidence: {f.evidence}",
            f"- Rule: `{f.rule_id}`",
            f"- Action: {f.action}",
            "",
        ]
    return lines


def _diff_section(pack: ReportPack) -> list[str]:
    if pack.diff is None:
        return []
    c = pack.diff.summary_counts
    return [
        "## Baseline diff",
        "",
        f"- Baseline run: `{pack.diff.baseline_run_id}`",
        f"- Hosts: +{c['hosts_added']} / -{c['hosts_removed']} / ~{c['hosts_changed']}",
        f"- Ports: +{c['ports_added']} / -{c['ports_removed']} / ~{c['ports_changed']}",
        "",
    ]


def _evidence(pack: ReportPack) -> list[str]:
    lines = ["## Evidence index", "",
             f"Source root: `{pack.evidence_index.source_root}`", ""]
    if not pack.evidence_index.entries:
        lines += ["_No source artifacts were available for hashing._", ""]
        return lines
    lines += ["| phase | file | kind | sha256 | bytes |",
              "|---|---|---|---|---|"]
    for e in pack.evidence_index.entries:
        row = f"| {e.phase or ''} | {e.filename} | {e.kind} | `{e.sha256}` | "
        row += f"{e.size_bytes} |"
        lines.append(row)
    lines.append("")
    return lines


def render_report_md(pack: ReportPack) -> str:
    parts = _header(pack) + _summary(pack) + _findings(pack) + _diff_section(pack) + _evidence(pack)
    return "\n".join(parts).rstrip() + "\n"


def render_index_md(pack: ReportPack) -> str:
    idx = pack.evidence_index
    lines = [
        f"# Evidence index — run `{idx.run_id}`",
        "",
        f"- report_id: `{pack.report_id}`",
        f"- scan_id: `{idx.scan_id}`",
        f"- Engagement: {('`' + idx.engagement_id + '`') if idx.engagement_id else '(none)'}",
        f"- Generated (UTC): {idx.generated_utc}",
        f"- Source root: `{idx.source_root}`",
        "",
        "## Pack contents",
        "",
        "- `report.md` — human-readable report",
        "- `report.json` — structured ReportPack",
        "- `index.md` / `index.json` — this evidence index",
        "",
        "## Source artifacts (sha256)",
        "",
    ]
    if not idx.entries:
        lines += ["_No source artifacts were available for hashing._", ""]
    else:
        lines += ["| phase | file | kind | sha256 | bytes |",
                  "|---|---|---|---|---|"]
        for e in idx.entries:
            row = f"| {e.phase or ''} | {e.filename} | {e.kind} | `{e.sha256}` | "
            row += f"{e.size_bytes} |"
            lines.append(row)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


__all__ = ["render_report_md", "render_index_md"]
