"""Workspace + membership domain models — team workflow foundations.

Maturity: Deferred — retained domain compatibility foundation for a future
workspace/team lane. It is not exposed as a supported public CLI workflow in
0.1.0rc1. Membership roles are descriptive metadata only and are not access
control; a single ``korona.db`` is not tenant isolation.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

WORKSPACE_ROLES: tuple[str, ...] = ("lead", "analyst", "viewer")

_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _to_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class Workspace(BaseModel):
    model_config = ConfigDict(frozen=True)

    workspace_id: str
    name: str = Field(min_length=1)
    slug: str
    status: Literal["active", "archived"] = "active"
    created_utc: datetime
    archived_utc: datetime | None = None
    notes: str | None = None

    @field_validator("created_utc", "archived_utc")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        return _to_utc(value)

    @field_validator("slug")
    @classmethod
    def _valid_slug(cls, value: str) -> str:
        if not _SLUG_RE.match(value):
            raise ValueError(
                "slug must be lowercase kebab-case ([a-z0-9] words joined by '-')"
            )
        return value

    def is_active(self) -> bool:
        return self.status == "active"


__all__ = ["Workspace", "WORKSPACE_ROLES"]
