# CLI reference

Korona commands operate on local files and, for scanner-backed workflows, local Nmap/Masscan subprocesses. Use only with explicit authorization.

## Supported commands

- `validate`: evaluate merged configuration and policy constraints without planning or running a scan.
- `plan`: create a deterministic plan. It does not send packets, but it resolves engine provenance and writes artifacts.
- `scan`: execute a plan; `--dry-run` skips scanner subprocesses but still writes local state/events unless configuration says otherwise.
- `resume`: retry an interrupted persisted run while explicitly skipping completed phases.
- `compare`: compare compatible persisted runs without rescanning.
- `export`: render stored inventory as JSON or NDJSON.
- `report`: create a deterministic Markdown/JSON report pack from a stored run.
- `ai-assess`: create a bounded local AI-safety snapshot from a request document.
- `engagement`: create, list, show, or close local scope/time-window records. Engagements are optional and are not authentication or RBAC.
- `audit verify`: verify local hash-chain continuity in an NDJSON event stream.
- `profile list`: list built-in profiles.

## Scaffold-only or deferred

- `agent` returns a structured not-implemented response.
- `profile create`, `profile show`, and `profile delete` are scaffold-only.
- Workspace/team functionality is deferred from 0.1.0rc1; there is no supported `workspace` command.

## Configuration

Configuration files are JSON or TOML. `KORONA_` environment overrides load only with `--use-env`. Precedence is defaults, config file, profile, then explicit CLI arguments.

Use `--safe-root` to contain managed input/output paths. `--allow-unsafe-paths` is an escape hatch and must be reviewed before use.
