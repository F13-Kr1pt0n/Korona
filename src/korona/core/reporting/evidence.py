"""Evidence index: hash durable SOURCE run artifacts (Phase 3, Constraint 5).

Read-only file access (consistent with ``core/diff/loader`` reading the DB in
core). Hashes the stored scan outputs the findings derive from — NEVER the
freshly-rendered report files.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from korona.core.reporting.models import EvidenceEntry, EvidenceIndex

# filename -> kind. Only these source artifacts are indexed.
_EXACT_KINDS = {
    "parsed.json": "parsed",
    "nmap.xml": "nmap_xml",
    "nmap.txt": "nmap_txt",
    "masscan.json": "masscan_json",
}
_SUFFIX_KINDS = {
    ".stdout.txt": "stdout",
    ".stderr.txt": "stderr",
    ".argv.txt": "argv",
}


def _classify(name: str) -> str | None:
    if name in _EXACT_KINDS:
        return _EXACT_KINDS[name]
    for suffix, kind in _SUFFIX_KINDS.items():
        if name.endswith(suffix):
            return kind
    return None


def build_evidence_index(
    run_dir: Path,
    *,
    run_id: str,
    scan_id: str,
    engagement_id: str | None,
    generated_utc: str,
) -> EvidenceIndex:
    entries: list[EvidenceEntry] = []
    if run_dir.is_dir():
        for path in sorted(run_dir.rglob("*")):
            if not path.is_file():
                continue
            kind = _classify(path.name)
            if kind is None:
                continue
            data = path.read_bytes()
            phase = path.parent.name if path.parent != run_dir else None
            entries.append(EvidenceEntry(
                filename=path.name,
                kind=kind,
                sha256=hashlib.sha256(data).hexdigest(),
                size_bytes=len(data),
                phase=phase,
            ))
    entries.sort(key=lambda e: (e.phase or "", e.filename))
    return EvidenceIndex(
        run_id=run_id,
        scan_id=scan_id,
        engagement_id=engagement_id,
        generated_utc=generated_utc,
        source_root=str(run_dir),
        entries=entries,
    )


__all__ = ["build_evidence_index"]
