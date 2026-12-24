"""Finds source files in a folder and cleans up file names for display."""

from __future__ import annotations

import os
import re
import stat
import unicodedata
from collections.abc import Iterator
from pathlib import Path

from .core import detect_language

IGNORED_FOLDERS = frozenset(
    """.git .hg .svn .idea .vscode .venv venv env node_modules __pycache__ __MACOSX site-packages dist build
    .tox .nox .mypy_cache .pytest_cache .ruff_cache .eggs""".split()
)
IGNORED_FILES = frozenset([".DS_Store", "Thumbs.db", "desktop.ini"])
MAX_NAME = 300


def is_ignored(path: str) -> bool:
    """True for dependency folders, caches and system files, which are not project code."""
    parts = path.replace("\\", "/").split("/")
    return any(part in IGNORED_FOLDERS for part in parts[:-1]) or parts[-1] in IGNORED_FILES


def display_name(name: str) -> str:
    """A harmless relative path for display: no drive, no ``..``, no control characters."""
    text = "".join("?" if unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else char for char in name)
    text = re.sub(r"^[A-Za-z]:", "", text.replace("\\", "/"))
    parts = [part for part in text.split("/") if part not in {"", ".", ".."}]
    return "/".join(parts)[-MAX_NAME:] or "unnamed"


def is_link(path: Path) -> bool:
    """Symbolic links, and junctions on Windows. Cloud placeholders are ordinary files."""
    try:
        details = path.lstat()
    except OSError:
        return True
    tag = getattr(details, "st_reparse_tag", 0)
    return stat.S_ISLNK(details.st_mode) or tag in {
        getattr(stat, "IO_REPARSE_TAG_SYMLINK", -1),
        getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1),
    }


def collect(path: Path, limit: int) -> Iterator[tuple[str, bytes]]:
    """Yield ``(name, content)`` for a file, or for every file below a folder.

    Links inside the folder are skipped, because they can point outside the project.

    Files larger than ``limit`` bytes are read only up to ``limit + 1``, which
    is enough for the engine to report them as too large.
    """
    if path.is_file():
        yield path.name, _read(path, limit)
        return
    for folder, folders, names in os.walk(path):
        folders[:] = sorted(
            name for name in folders if name not in IGNORED_FOLDERS and not is_link(Path(folder, name))
        )
        for name in sorted(names):
            file = Path(folder, name)
            if name in IGNORED_FILES or is_link(file) or not file.is_file():
                continue
            supported = detect_language(name) is not None
            yield file.relative_to(path).as_posix(), _read(file, limit) if supported else b""


def _read(file: Path, limit: int) -> bytes:
    try:
        with file.open("rb") as handle:
            return handle.read(limit + 1)
    except OSError:
        return b""
