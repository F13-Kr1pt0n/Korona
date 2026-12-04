# Reporting and export

Maturity: Shipped — `export` renders stored inventory as JSON or NDJSON, and `report` creates a deterministic four-file Markdown/JSON report pack from a persisted run. The report pack is evidence-cited and deterministic for the same stored input and ruleset.

## What reports mean

Korona reports deterministic exposure observations derived from recorded assessment data. A finding is not a confirmed vulnerability, successful exploitation, remediation guarantee, or independently verified security conclusion. Review the underlying evidence and assess it within the authorized engagement context.

## Privacy and sharing limitations

Report packs can contain target addresses, hostnames, ports, service details, timestamps, run identifiers, artifact hashes, source-root paths, and rule/evidence details. SQLite databases, event streams, raw engine output, parsed artifacts, effective configuration, plans, and report packs may all be sensitive. Inspect and sanitize every artifact before sharing outside the originating environment.

The local audit stream is hash-chained for tamper-evidence. It is not immutable, signed, externally anchored, encrypted, or an access-control boundary.

## Export boundaries

Only JSON and NDJSON exports are supported public CLI formats in this release candidate. Source modules for CSV, HTML, Markdown, PDF, third-party scanner exporters, integrations, and plugin adapters are not evidence of a supported operational export or integration workflow; those surfaces remain scaffold-only unless a command documents otherwise.

## Reproducibility limits

Deterministic output depends on the recorded local run state, source artifacts, and ruleset version. Korona does not guarantee that external scanners, hosts, networks, or source artifacts remain available or unchanged after a run.
