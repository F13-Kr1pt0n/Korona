import io

from korona.cli.help_formatter import (
    _flag_row,
    derive_engine_groups,
    group_flags_by_category,
    render_help,
)


def test_help_renders_plain():
    flags = [
        {
            "name": "scanner_mode",
            "cli": "--scanner-mode",
            "type": "bool",
            "default": True,
            "help": "scanner mode",
            "category": "Modes",
        },
        {
            "name": "decoys",
            "cli": "--decoys",
            "type": "int",
            "default": None,
            "help": "decoys",
            "category": "Evasion",
            "requires_ack": "risk",
        },
    ]
    buf = io.StringIO()
    text = render_help(flags=flags, title="TEST", out=buf)
    out = buf.getvalue()
    assert "Modes" in out
    assert "--scanner-mode" in out
    assert "--decoys" in out
    assert "ack-risk" in out
    assert text


def test_group_flags_by_category_deterministic():
    flags = [
        {"name": "b", "cli": "--b", "category": "B"},
        {"name": "a", "cli": "--a", "category": "A"},
        {"name": "c", "cli": "--c", "category": "A"},
    ]
    grouped = group_flags_by_category(flags, category_order=["B", "A"])
    assert list(grouped.keys()) == ["B", "A"]
    assert [f["cli"] for f in grouped["A"]] == ["--a", "--c"]


def test_flag_row_includes_details():
    flag = {
        "name": "ports_preset",
        "cli": "--ports-preset",
        "type": "choice",
        "default": "common",
        "help": "Port preset",
        "category": "Ports",
        "choices": ["all", "common"],
        "requires": ["targets"],
        "conflicts": ["only_ports"],
    }
    cli_map = {
        "targets": "--targets",
        "only_ports": "--only-ports",
        "ports_preset": "--ports-preset",
    }
    row = _flag_row(flag, cli_map)
    assert "choices=[all, common]" in row["help"]
    assert "requires=[--targets]" in row["help"]
    assert "conflicts=[--only-ports]" in row["help"]


def test_derive_engine_groups():
    flags = [
        {"name": "nmap_path", "cli": "--nmap-path"},
        {"name": "masscan_path", "cli": "--masscan-path"},
        {"name": "targets", "cli": "--targets"},
    ]
    groups = derive_engine_groups(flags)
    assert "NMAP" in groups and "MASSCAN" in groups
    assert "--nmap-path" in groups["NMAP"]
    assert "--masscan-path" in groups["MASSCAN"]
    assert "--targets" in groups["GLOBAL"]
