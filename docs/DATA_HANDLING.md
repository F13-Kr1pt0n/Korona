# Data handling and privacy

Korona artifacts may include scan targets, hostnames, service information, banners, operator identifiers, resolved local paths, command arguments, timestamps, raw engine output, parsed inventory, and report evidence.

## Treat as sensitive

Do not commit or publish `korona_out/`, local SQLite databases, JSONL event logs, raw scanner output, report packs, effective configuration, plan files, or client-provided assessment inputs without a separate review.

## Local evidence limitations

- NDJSON audit events are hash-chained and can reveal mutation, deletion, or reordering; they are not immutable, signed, externally notarized, encrypted, or an access-control boundary.
- SQLite is a queryable local mirror, not a security boundary.
- Report packs can include absolute source-root paths and source-artifact hashes. Sanitize before sharing outside the originating environment.
- Configuration and evidence inputs may accidentally contain credentials. Avoid supplying secrets and inspect all outputs before distribution.

## Public contribution boundary

Never include real customer targets, private infrastructure, credentials, databases, logs, raw output, evidence packs, local addresses, or internal project/governance records in public issues, pull requests, examples, or releases.
