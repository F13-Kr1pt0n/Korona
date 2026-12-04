from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime

from korona.cli import root
from korona.core.models.engagement import Engagement
from korona.storage.repositories import engagement_repo
from korona.storage.sqlite import connect


def test_export_includes_engagement_header(tmp_path, capsys):
    with connect(tmp_path / "korona.db") as conn:
        engagement_repo.insert_engagement(
            conn,
            Engagement(
                engagement_id="eng_exp", name="n", operator_id="op-x",
                approved_scope=["127.0.0.0/30"],
                created_utc=datetime(2026, 1, 1, tzinfo=UTC),
            ),
        )
    outdir = tmp_path / "out"
    root.main([
        "scan", "--targets", "127.0.0.1", "--dry-run",
        "--engagement-id", "eng_exp", "--safe-root", str(tmp_path),
        "--outdir", str(outdir),
    ])
    db = next(outdir.rglob("korona.db"))
    with connect(db) as conn:
        conn.row_factory = sqlite3.Row
        run_id = conn.execute("SELECT run_id FROM runs").fetchone()["run_id"]

    capsys.readouterr()  # clear scan output
    code = root.main([
        "export", run_id, "--safe-root", str(tmp_path),
        "--outdir", str(outdir), "--json",
    ])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["engagement_id"] == "eng_exp"
    assert payload["operator_id"] == "op-x"
