"""Outdir-layout conventions for the execution layer.

All execution-time path construction goes through this module so the
on-disk layout is governed in one place. Argv generated at plan time
embeds the literal ``{OUTDIR}`` token; the orchestrator substitutes it
once the per-run outdir is known.

Layout::

    {outdir}/
      plan.json
      effective_config.json
      runs/{run_id}/
        events.jsonl
        state.json
        phase-01-discovery/
          nmap.argv.txt
          nmap.stdout.txt
          nmap.stderr.txt
          nmap.xml
          nmap.txt
          parsed.json
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict

# OUTDIR_TOKEN is a placeholder for path substitution, not a secret.
OUTDIR_TOKEN = "{OUTDIR}"  # nosec B105


class ArtifactPaths(BaseModel):
    """Per-command artifact paths, expressed as ``{OUTDIR}``-relative strings."""

    model_config = ConfigDict(frozen=True)

    phase_dir: str
    stdout: str
    stderr: str
    argv_log: str
    nmap_xml: str
    nmap_txt: str
    masscan_json: str
    parsed_json: str

    def all_paths(self) -> list[str]:
        return [
            self.stdout,
            self.stderr,
            self.argv_log,
            self.nmap_xml,
            self.nmap_txt,
            self.masscan_json,
            self.parsed_json,
        ]


def phase_subdir(phase_index: int, phase_kind: str) -> str:
    """Return the per-phase subdir name (``phase-NN-kind``)."""
    return f"phase-{phase_index:02d}-{phase_kind}"


def command_paths(
    phase_index: int,
    phase_kind: str,
    engine_name: str,
    *,
    outdir_token: str = OUTDIR_TOKEN,
) -> ArtifactPaths:
    """Build ArtifactPaths for one command using the ``{OUTDIR}`` token."""
    base = f"{outdir_token}/{phase_subdir(phase_index, phase_kind)}"
    return ArtifactPaths(
        phase_dir=base,
        stdout=f"{base}/{engine_name}.stdout.txt",
        stderr=f"{base}/{engine_name}.stderr.txt",
        argv_log=f"{base}/{engine_name}.argv.txt",
        nmap_xml=f"{base}/nmap.xml",
        nmap_txt=f"{base}/nmap.txt",
        masscan_json=f"{base}/masscan.json",
        parsed_json=f"{base}/parsed.json",
    )


def run_outdir(outdir: Path, run_id: str) -> Path:
    """Return the per-run outdir (``{outdir}/runs/{run_id}``)."""
    return Path(outdir) / "runs" / run_id


def events_path(outdir: Path, run_id: str) -> Path:
    """Return the NDJSON events log path for one run."""
    return run_outdir(outdir, run_id) / "events.jsonl"


def state_path(outdir: Path, run_id: str) -> Path:
    """Return the state-manager checkpoint path for one run."""
    return run_outdir(outdir, run_id) / "state.json"


def plan_path(outdir: Path) -> Path:
    """Return the persisted plan.json path (shared across runs)."""
    return Path(outdir) / "plan.json"


def effective_config_path(outdir: Path) -> Path:
    """Return the effective_config.json path (shared across runs)."""
    return Path(outdir) / "effective_config.json"


def db_path(outdir: Path) -> Path:
    """Return the per-outdir SQLite database path (shared across runs)."""
    return Path(outdir) / "korona.db"


def substitute_outdir(value: str, run_outdir_path: Path) -> str:
    """Replace the ``{OUTDIR}`` token in ``value`` with ``run_outdir_path``."""
    return value.replace(OUTDIR_TOKEN, str(run_outdir_path))


__all__ = [
    "OUTDIR_TOKEN",
    "ArtifactPaths",
    "phase_subdir",
    "command_paths",
    "run_outdir",
    "events_path",
    "state_path",
    "plan_path",
    "effective_config_path",
    "db_path",
    "substitute_outdir",
]
