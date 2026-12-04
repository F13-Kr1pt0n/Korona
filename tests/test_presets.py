"""Port presets expansion tests."""

from korona.spec.presets import expand_ports_preset


def test_common_preset_deterministic():
    tcp, udp = expand_ports_preset("common")

    assert sorted(tcp) == [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389,
        443, 445, 465, 587, 993, 995,
        1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5672, 5900, 6379,
        8080, 8443, 9000, 9200, 11211, 27017,
    ]
    assert sorted(udp) == [
        53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 1194, 1900, 4500, 5353,
    ]
