# Architecture

Korona is a local-first, policy-governed assessment workflow.

```text
CLI -> configuration merge -> policy gates -> deterministic planner
    -> engine preflight -> local Nmap/Masscan subprocesses
    -> parsers -> normalized inventory -> SQLite + hash-chained NDJSON
    -> compare / export / report
```

## Boundaries

- The CLI parses input and delegates to core services.
- Planning resolves targets, ports, engine choice, phases, and plan identity before execution.
- Policy gates validate acknowledgements, safety constraints, and optional engagement scope/window/status.
- Execution writes local run state and events. Scan artifacts and reports can be sensitive.
- Reports derive deterministic exposure observations; they are not exploitation or vulnerability proof.
- `ai-assess` analyzes supplied local evidence and bounded static probes. It does not call a model or attack a remote AI system.

## Deferred surfaces

Workspace/team models and schema foundations are retained for compatibility but are not a supported CLI feature in 0.1.0rc1. Agent/daemon, plugin runtime, hosted integrations, SIEM/CMDB/Vault/ticketing adapters, and several output formats remain scaffold-only.
