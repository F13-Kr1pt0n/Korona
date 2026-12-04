"""Spec-driven configuration and contracts."""

from __future__ import annotations

from collections.abc import Iterable

from .flags_contract import (
    FlagSpec,
)
from .flags_contract import (
    get_all_flags as _get_all_flags,
)
from .flags_contract import (
    iter_flag_specs as _iter_flag_specs,
)
from .flags_contract import (
    load_flags_contract as _load_flags_contract,
)


def load_flags_contract() -> tuple[list[str], dict[str, FlagSpec]]:
    """Public wrapper to avoid importing internal module path elsewhere."""
    return _load_flags_contract()


def get_categories() -> list[str]:
    """Return categories in display order (used by help output)."""
    categories, _ = _load_flags_contract()
    return categories


def iter_flags() -> Iterable[tuple[str, FlagSpec]]:
    """
    Iterate flags in category order for consistent help output.
    """
    categories, specs = _get_all_flags()
    for category in categories:
        for spec in specs:
            if spec.category == category:
                yield spec.name, spec


def get_all_flags() -> tuple[list[str], list[FlagSpec]]:
    """Return categories and ordered FlagSpec list."""
    return _get_all_flags()


def iter_flag_specs() -> Iterable[FlagSpec]:
    """Yield FlagSpec objects in category order."""
    return _iter_flag_specs()
