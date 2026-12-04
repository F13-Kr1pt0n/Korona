# Contributing to Korona

Thank you for considering a contribution.

## Before opening a change

- Keep changes focused and explain the authorized-assessment safety impact.
- Do not include real targets, client data, credentials, private keys, databases, JSONL event logs, raw scanner output, report packs, internal paths, or local configuration.
- Do not add exploit execution, credential attacks, phishing automation, stealth/evasion, persistence, autonomous attack behavior, or live hosted integrations without an explicit project decision.
- Preserve honest maturity labels for shipped, deferred, and scaffold-only surfaces.

## Development expectations

Use Python 3.12 or newer. Before proposing a change, run the checks described in `docs/DEVELOPMENT.md` and include actual results. Add focused tests for changed behavior; do not disable or weaken tests, policy gates, or safety controls merely to make a check pass.

## Security reports

Do not disclose vulnerabilities in public issues. Follow `SECURITY.md` once the official GitHub private reporting channel is enabled.

## Licensing

By submitting a contribution, you agree that it may be distributed under the Apache License 2.0, subject to any separate written agreement with the maintainer.
