from korona.core.models.scan import ScanConfig, parse_duration_seconds


def test_scanconfig_builds_minimal():
    cfg = ScanConfig.from_args(
        {
            "scanner_mode": True,
            "targets": ["192.168.4.0/24"],
            "engine": "nmap",
            "ports": "80,443",
            "timing": "3",
        }
    )
    assert cfg.mode == "scanner"
    assert cfg.targets.targets == ["192.168.4.0/24"]
    assert cfg.engine.engine == "nmap"
    assert cfg.ports.ports == "80,443"
    assert cfg.performance.timing == "3"


def test_mode_resolution():
    cfg = ScanConfig.from_args({"agent_mode": True})
    assert cfg.mode == "agent"

    cfg = ScanConfig.from_args({"orchestrator_mode": True})
    assert cfg.mode == "orchestrator"

    cfg = ScanConfig.from_args({"scanner_mode": True})
    assert cfg.mode == "scanner"


def test_duration_parse():
    assert parse_duration_seconds("5s") == 5
    assert parse_duration_seconds("2h") == 7200
    assert parse_duration_seconds("100ms") == 1
