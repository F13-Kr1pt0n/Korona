"""Make `from korona...` work on a fresh clone without `pip install -e .`."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parent.parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


@pytest.fixture(autouse=True)
def _fake_engine_binaries_on_path(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory):
    """Make engine-provenance tests independent from host-installed binaries.

    The planning layer now resolves required engine binaries during build_plan().
    Many tests exercise planning/orchestration behavior unrelated to the host's
    real PATH contents, so provide deterministic fake `nmap` and `masscan`
    executables for the test session.
    """
    bindir = tmp_path_factory.mktemp("fake-engine-bin")
    for name in ("nmap", "masscan"):
        script = bindir / name
        script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:{os.environ.get('PATH', '')}")
