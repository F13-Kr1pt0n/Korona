"""Storage layer and database wiring.

P4 entry points land here as they're implemented:

- ``connect`` (P4-T02) — SQLite context manager with WAL + FKs.
- ``init_db`` (P4-T01) — schema DDL applicator.
- ``StorageError`` — re-exported from ``korona.exceptions``.
"""

from korona.exceptions import StorageError

__all__ = ["StorageError"]
