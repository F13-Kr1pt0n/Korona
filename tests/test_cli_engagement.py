from __future__ import annotations

import json

from korona.cli import root


def _run(argv, capsys):
    code = root.main(argv)
    out = capsys.readouterr().out
    return code, out


def test_create_then_show_and_list(tmp_path, capsys):
    reg = str(tmp_path)
    code, out = _run(
        [
            "engagement", "create",
            "--safe-root", reg,
            "--name", "Q3",
            "--operator-id", "op-7",
            "--scope", "10.0.0.0/30",
            "--operation-kind", "discovery",
        ],
        capsys,
    )
    assert code == 0
    payload = json.loads(out)
    eid = payload["engagement_id"]
    assert eid.startswith("eng_")
    # C2: resolved registry path is surfaced.
    assert payload["registry"].endswith("korona.db")

    code, out = _run(
        ["engagement", "show", eid, "--safe-root", reg], capsys
    )
    assert code == 0
    assert json.loads(out)["name"] == "Q3"

    code, out = _run(["engagement", "list", "--safe-root", reg], capsys)
    assert code == 0
    assert any(
        e["engagement_id"] == eid for e in json.loads(out)["engagements"]
    )


def test_close(tmp_path, capsys):
    reg = str(tmp_path)
    _, out = _run(
        [
            "engagement", "create", "--safe-root", reg, "--name", "X",
            "--operator-id", "o", "--scope", "10.0.0.1",
        ],
        capsys,
    )
    eid = json.loads(out)["engagement_id"]
    code, out = _run(["engagement", "close", eid, "--safe-root", reg], capsys)
    assert code == 0
    assert json.loads(out)["status"] == "closed"


def test_show_unknown_is_nonzero(tmp_path, capsys):
    # registry must exist for show; create it via an unrelated create first.
    reg = str(tmp_path)
    _run(
        ["engagement", "create", "--safe-root", reg, "--name", "X",
         "--operator-id", "o", "--scope", "10.0.0.1"],
        capsys,
    )
    code, _ = _run(["engagement", "show", "eng_missing", "--safe-root", reg], capsys)
    assert code != 0


def test_no_registry_location_is_nonzero(capsys):
    # C2: neither --engagement-db nor --safe-root -> clear non-zero error.
    code, _ = _run(
        ["engagement", "create", "--name", "X", "--operator-id", "o",
         "--scope", "10.0.0.1"],
        capsys,
    )
    assert code != 0
