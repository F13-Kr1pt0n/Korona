"""Spec contract sanity checks and CLI help smoke tests."""

from korona.cli import root
from korona.spec.flags_contract import load_flags_contract


def test_flags_contract_loads():
    # Core expectations about spec shape and completeness.
    categories, flags = load_flags_contract()
    assert len(categories) >= 10
    assert len(flags) >= 30
    assert "targets" in flags
    assert "config_file" in flags
    assert "profile" in flags
    assert "load_profile" in flags
    assert "save_profile" in flags
    assert "profile_dir" in flags
    assert "watch_directory" in flags
    for _key, spec in flags.items():
        assert spec.name
        assert spec.cli
        assert spec.dest
        assert spec.type
        assert spec.help
        assert spec.category in categories


def test_cli_help_contains_categories(capsys):
    root.main(["plan", "--help"])
    out = capsys.readouterr().out
    assert "Targets & Assets" in out
    assert "Engine" in out
    assert "Output & Reporting" in out
    assert "--targets" in out
    assert "--engine" in out
    assert "--config-file" in out
    assert "--profile" in out


def test_cli_parser_accepts_performance_flags():
    parser = root.build_parser()
    args = parser.parse_args([
        "scan",
        "--targets", "127.0.0.1",
        "--max-rate", "5000",
        "--timing", "4",
        "--workers", "6",
    ])
    assert args.max_rate == 5000
    assert args.timing == "4"
    assert args.workers == 6
