# Changelog

All notable public-release changes to Korona are documented here. Versions follow PEP 440.

## [0.1.0rc1] - Unreleased

### Public release candidate

- Establishes the first sanitized public-release candidate under the f13David maintainer identity.
- Adds Apache License 2.0, public security-reporting policy, contributing guidance, responsible-use guidance, data-handling guidance, and reconciled public documentation.
- Documents deterministic planning, policy gates, local evidence handling, reporting limitations, bounded AI assessment, and scaffold-only boundaries.
- Defers workspace/team workflows from the supported public feature set. The candidate exposes no workspace CLI and makes no tenant-isolation or RBAC claim.

### v8 storage stabilization

- Establishes fail-closed v8 storage admission for fresh destinations and structurally complete compatible v8 stores.
- Excludes experimental v9 host-accounting behavior from this candidate. Existing v9 databases, artifacts, and sidecars must be preserved unchanged and require a separate new v8 destination for this release.

### Verification status

- Verified in an isolated Python 3.12.13 environment on December 4, 2026: Python syntax validation for 269 source/test files; 764 tests passed and 1 was skipped; Ruff, Mypy, and Bandit passed.
- A locked dependency install, metadata license inventory, and `pip-audit` completed. The inventory found license metadata for all 55 installed distributions; `pip-audit` found no known third-party vulnerabilities. The unpublished local `korona` package was skipped by `pip-audit` because it is not on PyPI.
- Built and inspected `korona-0.1.0rc1-py3-none-any.whl`; the wheel contained 191 entries and no forbidden internal/control-plane/test artifact paths.
- These verification results do not constitute owner quality-control acceptance or publication authorization.

## Pre-release development history

Historical internal development records remain outside this public candidate. This public changelog intentionally begins with the first professional release candidate.
