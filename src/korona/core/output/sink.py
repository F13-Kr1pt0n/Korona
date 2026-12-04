"""Output sink (P7-T02): write rendered text to stdout or a file.

Single helper to keep the stdout-vs-file decision out of every command.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _validate_safe_path(output_file: Path, safe_root: Path | None) -> Path:
    """Return an absolute output path, optionally constrained to ``safe_root``.

    ``Path.resolve(strict=False)`` resolves existing symlinks in the parent path
    even when the final file does not exist yet. If the final path is an
    existing symlink, it resolves the symlink target too. This rejects both
    direct traversal outside the root and symlink escapes.
    """
    expanded = output_file.expanduser()
    resolved = expanded.resolve(strict=False)
    if safe_root is None:
        return resolved

    root = safe_root.expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"safe_root is not a directory: {root}")
    if not _is_relative_to(resolved, root):
        raise ValueError(f"refusing to write outside safe_root: {resolved}")
    return resolved


def write_output(
    text: str,
    output_file: Path | None = None,
    *,
    overwrite: bool = False,
    safe_root: Path | None = None,
) -> None:
    """Write ``text`` to ``output_file`` (creating parent dirs) or to stdout.

    A trailing newline is appended if ``text`` does not already end with one
    (so consumers reading the file get a clean line-terminated stream).
    Existing files are not overwritten unless ``overwrite=True``. When
    ``safe_root`` is supplied, the resolved output path must remain under it;
    symlink escapes are rejected by resolving the final target.
    """
    payload = text if text.endswith("\n") else text + "\n"
    if output_file is None:
        sys.stdout.write(payload)
        return
    output_file = _validate_safe_path(Path(output_file), safe_root)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    mode = "w" if overwrite else "x"
    with output_file.open(mode, encoding="utf-8") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())


__all__ = ["write_output"]
