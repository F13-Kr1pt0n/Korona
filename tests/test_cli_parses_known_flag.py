"""CLI parsing tests for known flags."""

from korona.cli.root import build_parser


def test_plan_parses_targets_flag():
    parser = build_parser()
    args = parser.parse_args(["plan", "--targets", "192.168.4.0/24"])
    assert args.targets == ["192.168.4.0/24"]


def test_plan_parses_config_and_profile_flags():
    parser = build_parser()
    args = parser.parse_args(
        [
            "plan",
            "--config-file",
            "cfg.toml",
            "--use-env",
            "--profile",
            "inventory",
            "--profile-dir",
            "profiles",
            "--save-profile",
            "nightly",
        ]
    )
    assert args.config_file == "cfg.toml"
    assert args.use_env is True
    assert args.profile == "inventory"
    assert args.profile_dir == "profiles"
    assert args.save_profile == "nightly"


def test_plan_parses_f24_scaffold_flags():
    parser = build_parser()
    args = parser.parse_args(
        [
            "plan",
            "--watch-directory",
            "/tmp/watch",
            "--trigger-on-change",
            "--siem-config",
            "/tmp/siem.toml",
            "--help-json",
        ]
    )
    assert args.watch_directory == "/tmp/watch"
    assert args.trigger_on_change is True
    assert args.siem_config == "/tmp/siem.toml"
    assert args.help_json is True
