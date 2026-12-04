"""CLI help output tests for categorized flags."""

from korona.cli import root


def test_plan_help_has_categories_and_flags(capsys):
    root.main(["plan", "--help"])
    out = capsys.readouterr().out
    assert "Targets & Assets" in out
    assert "--targets" in out
    assert "--config-file" in out
    assert "--watch-directory" in out
