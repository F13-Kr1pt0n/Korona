"""Spec-driven configuration and contracts.

Port presets are curated TCP/UDP sets used to expand user-friendly choices
like "common" or "web" into concrete port lists.
"""

from __future__ import annotations

from collections.abc import Iterable

# NOTE: Keep these tuples sorted for deterministic expansion/tests.

COMMON_TCP: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389,
    443, 445, 465, 587, 993, 995,
    1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5672, 5900, 6379,
    8080, 8443, 9000, 9200, 11211, 27017,
)

COMMON_UDP: tuple[int, ...] = (
    53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 1194, 1900, 4500, 5353,
)

WEB_TCP: tuple[int, ...] = (
    80, 443, 8000, 8080, 8081, 8443, 8888, 3000, 5000, 7001, 9000, 9090, 9443,
)

DB_TCP: tuple[int, ...] = (
    1433, 1521, 3306, 5432, 5433, 6379, 27017, 27018, 27019, 9200, 9300, 11211, 50000,
)

DB_UDP: tuple[int, ...] = (
    1434,  # MS SQL Browser
)

INDUSTRIAL_TCP: tuple[int, ...] = (
    102,   # Siemens S7
    502,   # Modbus
    1911,  # Niagara Fox
    1962,  # OPC
    2404,  # IEC 60870-5-104
    44818, # EtherNet/IP
    4840,  # OPC UA
    20000, # DNP3
)

INDUSTRIAL_UDP: tuple[int, ...] = (
    20000, # DNP3
    44818, # EtherNet/IP
    47808, # BACnet/IP
)

IOT_TCP: tuple[int, ...] = (
    23, 80, 443, 554, 1883, 8883, 2323, 7547, 8884,
)

IOT_UDP: tuple[int, ...] = (
    5683, 5684, 1900, 5353, 123, 67, 68, 500, 4500, 3478,
)

# Placeholder for a 1000-port profile; currently treated as 1-1000 inclusive.
TOP1000_TCP: tuple[int, ...] = tuple(range(1, 1001))


PRESET_TCP: dict[str, tuple[int, ...]] = {
    "common": COMMON_TCP,
    "web": WEB_TCP,
    "db": DB_TCP,
    "industrial": INDUSTRIAL_TCP,
    "iot": IOT_TCP,
    "top1000": TOP1000_TCP,
}

PRESET_UDP: dict[str, tuple[int, ...]] = {
    "common": COMMON_UDP,
    "web": (),
    "db": DB_UDP,
    "industrial": INDUSTRIAL_UDP,
    "iot": IOT_UDP,
    "top1000": (),
}


def _normalize_preset_name(name: str) -> str:
    return (name or "").strip().lower()


def expand_ports_preset(name: str) -> tuple[set[int], set[int]]:
    """
    Expand a preset name into concrete TCP/UDP port sets.

    Supported presets:
      - all: full range 1-65535 for both protocols
      - top1000, common, web, db, industrial, iot
      - custom/empty: returns empty sets
    """
    key = _normalize_preset_name(name)
    if not key or key == "custom":
        return set(), set()
    if key == "all":
        full = set(range(1, 65536))
        return full, set(full)

    if key not in PRESET_TCP:
        raise ValueError(f"Unknown ports preset: {name!r}")

    tcp = set(PRESET_TCP.get(key, ()))
    udp = set(PRESET_UDP.get(key, ()))
    return tcp, udp


def iter_presets() -> Iterable[str]:
    """Yield available preset keys (excluding 'all' and 'custom')."""
    yield from PRESET_TCP
