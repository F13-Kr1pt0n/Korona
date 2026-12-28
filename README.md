# Korona

Korona is a Python CLI for authorized, policy-governed network assessment. It turns explicitly supplied operator intent into deterministic plans, applies scope/safety controls, can orchestrate supported local scanner engines, and records local evidence for later comparison and reporting.

Current release candidate: **0.1.0rc1**.

## Public release scope

Korona 0.1.0rc1 includes deterministic planning, validation, supported Nmap/Masscan orchestration, resumable local runs, SQLite-backed inventory, baseline comparison, JSON/NDJSON export, deterministic report packs, audit-chain verification, optional engagement constraints, and a bounded static/evidence-driven AI assessment command. Reports summarize persisted inventory and deterministic exposure observations; this candidate does not include experimental v9 host-accounting behavior.

Workspace/team workflows are **deferred** from the supported public feature set. The source retains an additive compatibility foundation, but there is no supported `workspace` CLI in this candidate, no tenant isolation, and no role-based access control.

## Authorized use only

Use Korona only against systems you own or are explicitly authorized to assess. Acknowledgement flags, profiles, and local engagement records do not grant legal authorization. Review the resolved scope and plan before execution.

Korona is not an exploit framework, phishing tool, credential-attack platform, stealth system, or autonomous attack agent.

## Requirements

- Python 3.12 or newer
- Linux is the currently verified platform
- Nmap for Nmap-backed planning and scans
- Masscan only for Masscan or hybrid execution
- SQLite, supplied by Python's standard library

Some scan types require network privileges. Do not run the entire Python process as root by default; grant only the privileges appropriate to the selected scanner and authorized assessment.

## Installation

Korona is publicly available at [F13-Kr1pt0n/Korona](https://github.com/F13-Kr1pt0n/Korona). This release candidate is installed from a reviewed source checkout:

```bash
git clone https://github.com/F13-Kr1pt0n/Korona.git
cd Korona
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
korona --version
```

## Command overview

| Command | Supported behavior |
|---|---|
| `validate` | Merge configuration and evaluate policy constraints without building or running a scan. |
| `plan` | Resolve targets, ports, engine, provenance, and phases without launching a scanner. Writes plan artifacts. |
| `scan` | Build and execute a plan, or exercise the pipeline with `--dry-run`. |
| `resume` | Continue a persisted run and skip completed phases explicitly. |
| `compare` | Diff compatible persisted runs without rescanning. |
| `export` | Re-render stored inventory as JSON or NDJSON. |
| `report` | Build a deterministic four-file Markdown/JSON report pack from a stored run. |
| `ai-assess` | Build a bounded local AI-safety snapshot from an input document; it does not call an LLM or probe a remote model. |
| `engagement` | Create, list, show, and close optional local engagement records. |
| `audit verify` | Verify a hash-chained local NDJSON audit stream. |
| `profile list` | List built-in profiles. Other profile actions are scaffold-only. |
| `agent` | Scaffold-only; exits with a structured not-implemented response. |

See [docs/CLI.md](docs/CLI.md) for usage boundaries and [docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md) before operating scanners.

## Safety and data handling

Korona can write plan files, effective configuration, SQLite databases, event streams, raw engine output, parsed artifacts, and report packs. These may contain targets, hostnames, services, operator identifiers, internal paths, and other sensitive assessment context. Keep output in a restricted safe root and do not commit it.

Report findings describe deterministic **exposure observations**, not confirmed vulnerability exploitation. The local audit chain is tamper-evident, not immutable, signed, externally anchored, encrypted, or an access-control boundary. See [docs/DATA_HANDLING.md](docs/DATA_HANDLING.md).

## Configuration

Korona accepts JSON and TOML configuration files. `KORONA_` environment overrides are loaded only when `--use-env` is supplied. Configuration precedence is:

```text
defaults -> config file -> profile -> explicit CLI arguments
```

Do not put passwords, tokens, private keys, or client secrets in configuration unless every persistence and output surface has been reviewed.

## Development and verification

The intended release checks are documented in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). This candidate does not claim that those checks have passed until the verification report records actual results.

## Database compatibility

Korona 0.1.0rc1 uses the stabilized SQLite schema v8 storage architecture. Existing experimental schema v9 databases are intentionally outside this release's compatibility boundary: preserve each v9 database, its associated artifacts, and any sidecars unchanged, and do not point this release at that destination. To begin a v8 run, choose a separate new database and output-artifact destination. This release does not open, convert, downgrade, reconstruct, or otherwise modify v9 data. Back up the SQLite database and associated run-artifact directory before first use.

## Security reporting

GitHub private vulnerability reporting is enabled for [F13-Kr1pt0n/Korona](https://github.com/F13-Kr1pt0n/Korona). Use [GitHub private vulnerability reporting](https://github.com/F13-Kr1pt0n/Korona/security/advisories/new) for suspected vulnerabilities. Do not report credentials, client data, assessment evidence, scan targets, or exploit details through public issues. See [SECURITY.md](SECURITY.md).

## License

Copyright 2026 f13David.

Korona is licensed under the [Apache License 2.0](LICENSE).
