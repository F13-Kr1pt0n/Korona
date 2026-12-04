"""Runtime capability detection for engine argv decisions.

Centralized so tests can monkeypatch a single function instead of
patching ``os.geteuid`` across every engine module.
"""

from __future__ import annotations

import os


def has_raw_socket() -> bool:
    """True when the current process can open raw sockets.

    On Linux this is approximated by ``geteuid() == 0``. CAP_NET_RAW
    detection (Linux capabilities) is out of scope for P3; root or
    bust.
    """
    try:
        return os.geteuid() == 0
    except AttributeError:
        # Non-POSIX platforms (CI on Windows, etc.) — treat as unprivileged.
        return False


__all__ = ["has_raw_socket"]
