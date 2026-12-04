"""F-006: structured CLI output must always be valid JSON.

Covers the shared ``--no-db`` notice used by both ``scan`` and ``resume``,
which previously built JSON by hand with ``repr()`` and produced
single-quoted (invalid) JSON.
"""

from __future__ import annotations

import json

from korona.cli.render.structured import render_no_db_notice


def test_no_db_notice_is_valid_json():
    text = render_no_db_notice("run_20260624_abc123")
    parsed = json.loads(text)  # must not raise
    assert parsed["run_id"] == "run_20260624_abc123"
    assert "warning" in parsed
    assert "--no-db" in parsed["warning"]


def test_no_db_notice_escapes_run_id_with_quotes():
    # A run_id containing a quote/backslash must stay valid JSON.
    tricky = 'run_"weird"\\id'
    parsed = json.loads(render_no_db_notice(tricky))
    assert parsed["run_id"] == tricky


def test_no_db_notice_is_deterministic():
    assert render_no_db_notice("run_x") == render_no_db_notice("run_x")
