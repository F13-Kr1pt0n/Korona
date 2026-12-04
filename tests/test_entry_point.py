"""Verify the korona console-script entry point is declared in package metadata."""

from importlib.metadata import entry_points


def test_console_script_entry_point_declared():
    eps = entry_points(group="console_scripts")
    names = {ep.name for ep in eps}
    assert "korona" in names, f"'korona' not found in console_scripts; found: {sorted(names)}"


def test_console_script_points_to_main():
    eps = entry_points(group="console_scripts")
    ep = next((e for e in eps if e.name == "korona"), None)
    assert ep is not None
    assert ep.value == "korona.cli.root:main"
