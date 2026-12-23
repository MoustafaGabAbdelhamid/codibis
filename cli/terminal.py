"""Readable output for people: colours, wrapping and safe text."""

from __future__ import annotations

import os
import shutil
import sys
import textwrap
import unicodedata

_CODES = {"Critical": "1;31", "High": "33", "Medium": "93", "Low": "94", "bold": "1", "dim": "2", "good": "32"}


def clean(text: str) -> str:
    """Drop control characters, so scanned code cannot send commands to the terminal."""
    return "".join(
        " " if char == "\t" else "?" if unicodedata.category(char) in {"Cc", "Cf", "Cs"} else char for char in text
    )


def clean_text(text: str) -> str:
    """Like clean(), but keeps the lines. For whole documents that are printed to a terminal."""
    return "\n".join(clean(line) for line in text.split("\n"))


def _enable_windows_colours() -> bool:
    import ctypes

    kernel = ctypes.windll.kernel32  # type: ignore[attr-defined]
    handle = kernel.GetStdHandle(-11)
    mode = ctypes.c_ulong()
    return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode)) and kernel.SetConsoleMode(handle, mode.value | 4))


class Terminal:
    def __init__(self, colour: bool | None = None) -> None:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
        if colour is None:
            colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
            if colour and sys.platform == "win32":
                colour = _enable_windows_colours()
        self.colour = colour
        self.width = max(60, min(shutil.get_terminal_size((100, 24)).columns, 110))

    def paint(self, text: str, style: str) -> str:
        code = _CODES.get(style)
        return f"\033[{code}m{text}\033[0m" if self.colour and code else text

    def line(self, text: str = "") -> None:
        print(text)

    def paragraph(self, text: str, indent: int) -> None:
        space = " " * indent
        wrapped = textwrap.wrap(clean(text), self.width - indent, break_long_words=False, break_on_hyphens=False)
        for part in wrapped:
            print(space + part)
