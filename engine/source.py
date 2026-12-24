"""A source file with exact positions.

``ast`` reports columns in UTF-8 bytes, editors count characters. Everything
that leaves this module uses characters, so a line with accents or emoji does
not shift markers or fixes.
"""

from __future__ import annotations

import ast
import re
import textwrap
from bisect import bisect_right

from .models import TextEdit

_NEWLINE = re.compile(r"\r\n|\r|\n")
MAX_SNIPPET_LINES = 6
MAX_LINE = 400  # longer lines are cut for display, so one huge line cannot fill the memory


class SourceFile:
    def __init__(self, path: str, text: str, used_elsewhere: frozenset[str] = frozenset()) -> None:
        self.path = path
        self.text = text
        self.used_elsewhere = used_elsewhere  # names that other files of the project may call
        self.lines: list[str] = []
        self.starts: list[int] = [0]
        position = 0
        newlines: dict[str, int] = {}
        for match in _NEWLINE.finditer(text):
            self.lines.append(text[position : match.start()])
            position = match.end()
            self.starts.append(position)
            newlines[match.group()] = newlines.get(match.group(), 0) + 1
        self.lines.append(text[position:])
        self.newline = max(newlines, key=lambda key: newlines[key]) if newlines else "\n"

    # -- positions ---------------------------------------------------------

    def line(self, number: int) -> str:
        return self.lines[number - 1] if 1 <= number <= len(self.lines) else ""

    def char_column(self, line: int, byte_column: int) -> int:
        text = self.line(line)
        if text.isascii():
            return byte_column
        return len(text.encode("utf-8")[:byte_column].decode("utf-8", "ignore"))

    def offset(self, line: int, column: int) -> int:
        if line > len(self.lines):
            return len(self.text)
        return min(self.starts[line - 1] + column, len(self.text))

    def position(self, offset: int) -> tuple[int, int]:
        index = bisect_right(self.starts, offset) - 1
        return index + 1, offset - self.starts[index]

    def between(self, line: int, column: int, end_line: int, end_column: int) -> str:
        return self.text[self.offset(line, column) : self.offset(end_line, end_column)]

    # -- syntax tree helpers -----------------------------------------------

    def span(self, node: ast.AST) -> tuple[int, int, int, int]:
        line = getattr(node, "lineno", 1)
        end_line = getattr(node, "end_lineno", None) or line
        column = self.char_column(line, getattr(node, "col_offset", 0))
        end_column = self.char_column(end_line, getattr(node, "end_col_offset", None) or 0)
        return line, column, end_line, end_column

    def offsets(self, node: ast.AST) -> tuple[int, int]:
        line, column, end_line, end_column = self.span(node)
        return self.offset(line, column), self.offset(end_line, end_column)

    def segment(self, node: ast.AST) -> str:
        return self.between(*self.span(node))

    # -- text shown to people ----------------------------------------------

    def snippet(self, line: int, end_line: int | None = None) -> str:
        last = min(end_line or line, line + MAX_SNIPPET_LINES - 1, len(self.lines))
        return textwrap.dedent("\n".join(self.shown(line, last))).strip("\n").rstrip()

    def shown(self, line: int, last: int) -> list[str]:
        """Lines for display, each cut to a sensible length."""
        return [text if len(text) <= MAX_LINE else text[: MAX_LINE - 1] + "…" for text in self.lines[line - 1 : last]]

    def code(self, line: int, limit: int = 160) -> str:
        text = self.line(line).strip()
        return text if len(text) <= limit else text[: limit - 1] + "…"


class EditError(ValueError):
    """Edits overlap or point outside the file."""


def apply_edits(text: str, edits: list[TextEdit]) -> str:
    """Return ``text`` with all edits applied. Keeps the file's own line endings."""
    source = SourceFile("", text)
    spans: list[tuple[int, int, int, str]] = []
    for order, edit in enumerate(edits):
        if edit.line < 1 or edit.end_line > len(source.lines) + 1:
            raise EditError(f"edit on line {edit.line} is outside the file")
        start = source.offset(edit.line, edit.column)
        end = source.offset(edit.end_line, edit.end_column)
        if end < start:
            raise EditError(f"edit on line {edit.line} ends before it starts")
        replacement = edit.replacement
        if source.newline != "\n":
            replacement = _NEWLINE.sub(source.newline, replacement)
        spans.append((start, end, order, replacement))
    spans.sort(key=lambda item: item[:3])
    pieces: list[str] = []
    position = 0
    for start, end, _, replacement in spans:
        if start < position:
            raise EditError("edits overlap")
        pieces.append(text[position:start])
        pieces.append(replacement)
        position = end
    pieces.append(text[position:])
    return "".join(pieces)
