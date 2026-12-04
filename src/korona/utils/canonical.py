from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(data: Any) -> str:
    """
    Deterministic JSON: sort keys, consistent separators, no whitespace noise.
    """
    return json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )


def stable_hash_id(payload: Any, prefix: str = "", length: int = 12) -> str:
    """
    Hash canonical JSON into a stable short id.
    """
    raw = canonical_json(payload).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:length]
    return f"{prefix}{digest}"
