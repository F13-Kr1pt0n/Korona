"""Engine registry.

Maps engine names ("nmap", "masscan") to Engine adapter instances. The
planner and orchestrator look up engines through ``get_engine``; the
underlying adapter modules import lazily to keep import order simple.
"""

from __future__ import annotations

from typing import Literal

from korona.engines.base import Engine
from korona.exceptions import KoronaError

EngineKey = Literal["nmap", "masscan"]


def get_engine(name: str) -> Engine:
    """Return the Engine adapter for ``name``.

    Raises:
        KoronaError: if ``name`` is not a registered engine.
    """
    registry = _build_registry()
    try:
        return registry[name]
    except KeyError as exc:
        known = ", ".join(sorted(registry))
        raise KoronaError(
            f"unknown engine {name!r}; registered engines: {known}"
        ) from exc


def list_engines() -> list[str]:
    """Return the sorted list of registered engine names."""
    return sorted(_build_registry())


def _build_registry() -> dict[str, Engine]:
    from korona.engines.masscan.engine import MasscanEngine
    from korona.engines.nmap.engine import NmapEngine

    return {
        "nmap": NmapEngine(),
        "masscan": MasscanEngine(),
    }


__all__ = ["EngineKey", "get_engine", "list_engines"]
