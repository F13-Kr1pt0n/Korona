"""Tests for P7-T02 output adapters and sink.

These tests depend on P7-T01's ``RunInventory`` being present in
``korona.core.models.inventory``. If T01 has not yet landed when this
module is collected, the import below will fail and pytest will report a
collection error for this file only — that is expected.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from korona.core.models.inventory import RunInventory
from korona.core.models.results import ParsedHost, ParsedPort
from korona.core.output.adapters import render_json, render_ndjson
from korona.core.output.sink import write_output


def _inventory(*, hosts: list[ParsedHost] | None = None) -> RunInventory:
    return RunInventory(
        run_id="run-1",
        scan_id="scan-1",
        plan_id="plan-abc",
        started_utc="2026-05-24T00:00:00Z",
        ended_utc="2026-05-24T00:01:00Z",
        succeeded=True,
        duration_ms=60000,
        outdir="/tmp/x",
        phases=[],
        hosts=hosts or [],
    )


def _host(address: str, port: int = 22) -> ParsedHost:
    return ParsedHost(
        address=address,
        status="up",
        hostnames=[],
        ports=[ParsedPort(port=port, proto="tcp", state="open", service="ssh")],
        os_fingerprint=None,
    )


# ---- render_json --------------------------------------------------------


def test_render_json_round_trips() -> None:
    inv = _inventory(hosts=[_host("10.0.0.1", 22), _host("10.0.0.2", 80)])
    rendered = render_json(inv)
    parsed = json.loads(rendered)
    restored = RunInventory.model_validate(parsed)
    assert restored == inv


def test_render_json_is_deterministic() -> None:
    inv = _inventory(hosts=[_host("10.0.0.1"), _host("10.0.0.2")])
    assert render_json(inv) == render_json(inv)


def test_render_json_pretty_printed() -> None:
    inv = _inventory(hosts=[_host("10.0.0.1")])
    rendered = render_json(inv)
    assert "\n" in rendered
    assert "run_id" in rendered
    assert "scan-1" in rendered


# ---- render_ndjson ------------------------------------------------------


def test_render_ndjson_one_line_per_host() -> None:
    inv = _inventory(
        hosts=[_host("10.0.0.1"), _host("10.0.0.2"), _host("10.0.0.3")]
    )
    rendered = render_ndjson(inv)
    lines = [line for line in rendered.split("\n") if line]
    assert len(lines) == 3


def test_render_ndjson_each_line_is_valid_json_with_wrapper() -> None:
    addresses = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    inv = _inventory(hosts=[_host(a) for a in addresses])
    rendered = render_ndjson(inv)
    lines = [line for line in rendered.split("\n") if line]
    assert len(lines) == len(addresses)
    for line, expected_addr in zip(lines, addresses, strict=False):
        obj = json.loads(line)
        assert set(obj.keys()) == {
            "run_id", "scan_id", "plan_id", "host_accounting", "host"
        }
        assert obj["run_id"] == "run-1"
        assert obj["scan_id"] == "scan-1"
        assert obj["plan_id"] == "plan-abc"
        assert obj["host_accounting"]["confirmed_responsive_hosts"] is None
        assert obj["host"]["address"] == expected_addr
        assert obj["host"]["reachability"] == "confirmed"


def test_render_ndjson_empty_hosts_returns_empty_string() -> None:
    inv = _inventory(hosts=[])
    assert render_ndjson(inv) == ""


# ---- write_output -------------------------------------------------------


def test_write_output_to_stdout(capsys) -> None:
    write_output("hello", None)
    captured = capsys.readouterr()
    assert captured.out == "hello\n"


def test_write_output_to_file_refuses_to_overwrite_existing_file(
    tmp_path: Path,
) -> None:
    out = tmp_path / "out.json"
    write_output("a", out)
    assert out.read_text(encoding="utf-8") == "a\n"

    with pytest.raises(FileExistsError):
        write_output("b", out)

    assert out.read_text(encoding="utf-8") == "a\n"


def test_write_output_to_file_overwrite_flag_replaces_existing_file(
    tmp_path: Path,
) -> None:
    out = tmp_path / "out.json"
    write_output("a", out)
    assert out.read_text(encoding="utf-8") == "a\n"

    write_output("b", out, overwrite=True)
    assert out.read_text(encoding="utf-8") == "b\n"


def test_write_output_creates_parent_dirs(tmp_path: Path) -> None:
    out = tmp_path / "nested" / "deep" / "out.json"
    assert not out.exists()
    assert not out.parent.exists()
    write_output("payload", out)
    assert out.exists()
    assert out.read_text(encoding="utf-8") == "payload\n"


def test_write_output_preserves_trailing_newline(tmp_path: Path) -> None:
    out = tmp_path / "out.txt"
    write_output("already-terminated\n", out)
    content = out.read_text(encoding="utf-8")
    assert content == "already-terminated\n"
    # Exactly one trailing newline, not two.
    assert not content.endswith("\n\n")


def test_write_output_expands_tilde_to_home(tmp_path: Path, monkeypatch) -> None:
    """F-009: a leading ``~`` resolves to the user's home before writing."""
    monkeypatch.setenv("HOME", str(tmp_path))
    write_output("payload", Path("~/sub/out.json"))
    landed = tmp_path / "sub" / "out.json"
    assert landed.read_text(encoding="utf-8") == "payload\n"


def test_write_output_respects_safe_root(tmp_path: Path) -> None:
    safe_root = tmp_path / "safe"
    safe_root.mkdir()
    allowed = safe_root / "nested" / "out.txt"
    write_output("ok", allowed, safe_root=safe_root)
    assert allowed.read_text(encoding="utf-8") == "ok\n"


def test_write_output_rejects_paths_outside_safe_root(tmp_path: Path) -> None:
    safe_root = tmp_path / "safe"
    safe_root.mkdir()
    outside = tmp_path / "outside" / "out.txt"

    with pytest.raises(ValueError):
        write_output("nope", outside, safe_root=safe_root)


def test_write_output_rejects_symlink_escape_from_safe_root(tmp_path: Path) -> None:
    safe_root = tmp_path / "safe"
    outside = tmp_path / "outside"
    safe_root.mkdir()
    outside.mkdir()
    link = safe_root / "escape.txt"
    link.symlink_to(outside / "escape.txt")

    with pytest.raises(ValueError):
        write_output("nope", link, safe_root=safe_root)
