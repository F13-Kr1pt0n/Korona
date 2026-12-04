"""Export command: re-render a stored run as JSON or NDJSON (P7-T03).

Reads from `korona.db` only (no rescan). Format inferred from
`--output-format` or its `--json` / `--ndjson` sugar aliases (D027);
defaults to JSON when nothing is specified.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...core.execution.paths import db_path
from ...core.merge import build_effective_config
from ...core.models.inventory import RunInventory
from ...core.output.adapters import render_json, render_ndjson
from ...core.output.sink import write_output
from ...exceptions import KoronaError
from ...storage.repositories import inventory_repo
from ...storage.sqlite import connect
from .._output import resolve_managed_outdir


def run(args: Any) -> RunInventory:
    """Run `korona export <run_id>`.

    Honors `--format` (or `--json` / `--ndjson` sugar) and `--output-file`.
    Returns the loaded `RunInventory` so tests can introspect.
    """
    merged = build_effective_config(args)
    outdir = _resolve_outdir(merged)
    db = db_path(outdir)
    if not db.exists():
        raise KoronaError(f"korona.db not found in {outdir}")

    fmt = _pick_format(merged)
    output_file = _pick_output_file(merged)

    with connect(db) as conn:
        inventory = inventory_repo.read_inventory(conn, args.run_id)

    text = render_json(inventory) if fmt == "json" else render_ndjson(inventory)
    write_output(
        text,
        output_file,
        overwrite=bool(merged.get("overwrite", False)),
        safe_root=_pick_safe_root(merged),
    )
    return inventory


def _resolve_outdir(merged: dict) -> Path:
    return resolve_managed_outdir(merged)


def _pick_format(merged: dict) -> str:
    """Resolve the format from --output-format / --json / --ndjson.

    Precedence: explicit --output-format (if not 'text') > --ndjson > --json
    > default 'json'.
    """
    output_format = (merged.get("output_format") or "").lower()
    if output_format in ("json", "ndjson"):
        return output_format
    if merged.get("ndjson"):
        return "ndjson"
    if merged.get("json"):
        return "json"
    return "json"


def _pick_output_file(merged: dict) -> Path | None:
    value = merged.get("output_file")
    if value is None or value == "":
        return None
    return Path(value)


def _pick_safe_root(merged: dict) -> Path | None:
    value = merged.get("output_safe_root") or merged.get("safe_root")
    if value is None or value == "":
        return None
    return Path(value)
