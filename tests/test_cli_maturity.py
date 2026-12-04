"""Phase 4 CLI maturity / honest-exit tests.

Covers F-012: validate runs the policy gate end to end; profile and agent
fail loudly with a structured not-implemented payload and a non-zero exit;
agent is hidden from the parser's command listing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from korona.cli import root


def _run(argv: list[str], capsys) -> tuple[int, str]:
    code = root.main(argv)
    out = capsys.readouterr().out
    return code, out


def test_validate_passes_clean_config(capsys) -> None:
    code, out = _run(["validate", "--targets", "10.0.0.1"], capsys)
    payload = json.loads(out)
    assert code == 0
    assert payload["status"] == "ok"
    assert payload["issue_count"] == 0
    assert payload["issues"] == []


def test_validate_reports_policy_gate_failure(capsys) -> None:
    # masscan + UDP is rejected by the policy gate (validate_plan_inputs).
    code, out = _run(
        ["validate", "--targets", "10.0.0.1", "--engine", "masscan", "--udp"],
        capsys,
    )
    payload = json.loads(out)
    assert code == 1
    assert payload["status"] == "invalid"
    assert payload["issue_count"] >= 1
    assert any("masscan" in issue.lower() for issue in payload["issues"])


def test_validate_flags_missing_targets(capsys) -> None:
    code, out = _run(["validate"], capsys)
    payload = json.loads(out)
    assert code == 1
    assert payload["status"] == "invalid"
    assert any("min-targets" in issue for issue in payload["issues"])


def test_profile_list_is_shipped(capsys) -> None:
    code, out = _run(["profile", "list"], capsys)
    assert code == 0
    assert out.strip() != ""


def test_profile_without_action_is_not_implemented(capsys) -> None:
    code, out = _run(["profile"], capsys)
    payload = json.loads(out)
    assert code == 64  # EX_USAGE
    assert payload["status"] == "not_implemented"
    assert payload["command"] == "profile"


@pytest.mark.parametrize("action", ["create", "show", "delete"])
def test_profile_unshipped_actions_parse_and_fail_honestly(action, capsys) -> None:
    # These actions must parse (no argparse SystemExit 2) and route to the
    # structured not-implemented payload with EX_USAGE.
    code, out = _run(["profile", action], capsys)
    payload = json.loads(out)
    assert code == 64  # EX_USAGE
    assert payload["status"] == "not_implemented"
    assert payload["command"] == "profile"


def test_agent_is_not_implemented(capsys) -> None:
    code, out = _run(["agent"], capsys)
    payload = json.loads(out)
    assert code == 78  # EX_CONFIG
    assert payload["status"] == "not_implemented"
    assert payload["command"] == "agent"
    assert payload["maturity"] == "scaffold-only"


def test_agent_is_hidden_but_parsable() -> None:
    assert "agent" in root.HIDDEN_COMMANDS
    # Still registered for parsing even though hidden from help listings.
    args = root.build_parser().parse_args(["agent"])
    assert args.command == "agent"


def test_unknown_command_error_omits_hidden_commands(capsys) -> None:
    # An invalid command must not enumerate hidden (scaffold-only) commands,
    # while shipped commands still appear in the "choose from" list.
    with pytest.raises(SystemExit):
        root.build_parser().parse_args(["bogus-command"])
    err = capsys.readouterr().err
    assert "agent" not in err
    assert "scan" in err


def test_usage_line_does_not_enumerate_commands(capsys) -> None:
    # The custom metavar keeps the usage line from listing every command.
    with pytest.raises(SystemExit):
        root.build_parser().parse_args(["bogus-command"])
    err = capsys.readouterr().err
    assert "<command>" in err


def test_profile_module_docstring_uses_valid_taxonomy() -> None:
    # Regression: the profile command must not carry the invalid "Partial"
    # maturity label; it documents Shipped + Scaffold-only instead.
    from korona.cli.commands import profile

    doc = profile.__doc__ or ""
    assert "Partial" not in doc
    assert "Shipped" in doc and "Scaffold-only" in doc


def test_reporting_doc_maturity_header_avoids_partial() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    text = (repo_root / "docs" / "06_reporting_exports.md").read_text(encoding="utf-8")
    head = "\n".join(text.splitlines()[:15])
    assert "Maturity:" in head
    assert "Partial" not in head
