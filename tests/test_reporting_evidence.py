import hashlib

from korona.core.reporting.evidence import build_evidence_index


def _write(p, text):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_hashes_source_artifacts_sorted(tmp_path):
    run_dir = tmp_path / "runs" / "r1"
    _write(run_dir / "phase-01-discovery" / "parsed.json", '{"hosts": []}')
    _write(run_dir / "phase-01-discovery" / "nmap.xml", "<nmaprun/>")
    idx = build_evidence_index(run_dir, run_id="r1", scan_id="s1",
                               engagement_id=None, generated_utc="t")
    names = [(e.phase, e.filename) for e in idx.entries]
    assert names == sorted(names)
    parsed = next(e for e in idx.entries if e.filename == "parsed.json")
    assert parsed.kind == "parsed"
    assert parsed.sha256 == hashlib.sha256(b'{"hosts": []}').hexdigest()


def test_tamper_changes_hash(tmp_path):
    run_dir = tmp_path / "runs" / "r1"
    f = run_dir / "phase-01-discovery" / "parsed.json"
    _write(f, '{"hosts": []}')
    before = build_evidence_index(run_dir, run_id="r1", scan_id="s1",
                                  engagement_id=None, generated_utc="t").entries[0].sha256
    _write(f, '{"hosts": [{"address": "10.0.0.1"}]}')
    after = build_evidence_index(run_dir, run_id="r1", scan_id="s1",
                                 engagement_id=None, generated_utc="t").entries[0].sha256
    assert before != after


def test_does_not_hash_report_output(tmp_path):
    run_dir = tmp_path / "runs" / "r1"
    _write(run_dir / "phase-01-discovery" / "parsed.json", "{}")
    # A stray report.md inside the run dir must not be indexed as evidence.
    _write(run_dir / "report.md", "# report")
    idx = build_evidence_index(run_dir, run_id="r1", scan_id="s1",
                               engagement_id=None, generated_utc="t")
    assert all(e.filename != "report.md" for e in idx.entries)


def test_missing_run_dir_is_empty(tmp_path):
    idx = build_evidence_index(tmp_path / "nope", run_id="r1", scan_id="s1",
                               engagement_id=None, generated_utc="t")
    assert idx.entries == []
