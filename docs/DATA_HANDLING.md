# Data handling and privacy

Korona artifacts may include scan targets, hostnames, service information, banners, operator identifiers, resolved local paths, command arguments, timestamps, raw engine output, parsed inventory, and report evidence.

## Treat as sensitive

Do not commit or publish `korona_out/`, local SQLite databases, JSONL event logs, raw scanner output, report packs, effective configuration, plan files, or client-provided assessment inputs without a separate review.

## Local evidence limitations

- NDJSON audit events are hash-chained and can reveal mutation, deletion, or reordering; they are not immutable, signed, externally notarized, encrypted, or an access-control boundary.
- SQLite is a queryable local mirror, not a security boundary.
- Report packs can include absolute source-root paths and source-artifact hashes. Sanitize before sharing outside the originating environment.
- Configuration and evidence inputs may accidentally contain credentials. Avoid supplying secrets and inspect all outputs before distribution.

## Storage-version boundary

This stabilization release supports the v8 storage architecture only. If an experimental v9 database exists, preserve the database, its associated artifacts, and any sidecars unchanged; do not point this release at that destination. Use a separate new database and output-artifact destination for v8 work. Korona does not provide a v9-to-v8 conversion, downgrade, reconstruction, or automatic migration path.

## Public contribution boundary

Never include real customer targets, private infrastructure, credentials, databases, logs, raw output, evidence packs, local addresses, or internal project/governance records in public issues, pull requests, examples, or releases.
