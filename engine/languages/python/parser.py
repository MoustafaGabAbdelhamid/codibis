"""Python parsing with recovery from syntax errors.

While somebody is typing, a file is broken most of the time. ``ast.parse``
rejects the whole file for one bad line, which would make every marker vanish.
This parser replaces the broken line with a harmless one of the same
indentation and tries again, so the rest of the file is still analysed.
"""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, field

from ...deadline import Deadline
from ...models import FileIssue
from ...source import SourceFile

MAX_REPAIRS = 60
_BLOCK_OWNER = re.compile(r"on line (\d+)$")
_TRY = re.compile(r"\s*try\s*:")


@dataclass
class ParsedPython:
    tree: ast.Module
    issues: list[FileIssue] = field(default_factory=list)
    repaired: set[int] = field(default_factory=set)


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


# Odd escapes such as "\\p" in the scanned code are not our problem. A filter for this one name
# also works with several threads, where warnings.catch_warnings() does not.
_NAME = "scanned code"
warnings.filterwarnings("ignore", category=SyntaxWarning, module=_NAME)
warnings.filterwarnings("ignore", category=DeprecationWarning, module=_NAME)


def quiet_parse(text: str, mode: str = "exec") -> ast.AST:
    return ast.parse(text, filename=_NAME, mode=mode)


def _parse(text: str) -> ast.Module:
    tree = quiet_parse(text)
    assert isinstance(tree, ast.Module)
    return tree


class _Repair:
    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.touched: dict[int, int] = {}

    def _next_code(self, index: int) -> str:
        for line in self.lines[index + 1 :]:
            if line.strip() and not line.lstrip().startswith("#"):
                return line
        return ""

    def neutralise(self, number: int) -> bool:
        """Replace one line. Returns False when nothing is left to try there."""
        index = number - 1
        if not 0 <= index < len(self.lines):
            return False
        times = self.touched.get(number, 0)
        self.touched[number] = times + 1
        line = self.lines[index]
        if times == 0 and line.strip():
            indent = _indent(line)
            following = self._next_code(index)
            opens_block = len(_indent(following)) > len(indent)
            self.lines[index] = indent + ("if True:" if opens_block else "pass")
            return True
        if times <= 1:
            self.lines[index] = ""
            return True
        return False

    def fix(self, error: SyntaxError) -> bool:
        number = min(error.lineno or 1, len(self.lines))
        message = error.msg or ""
        owner = _BLOCK_OWNER.search(message)
        if message.startswith("expected an indented block") and owner:
            return self._empty_block(int(owner.group(1)))
        if "expected 'except' or 'finally' block" in message:
            for index in range(number - 1, -1, -1):
                if _TRY.match(self.lines[index]):
                    self.touched[index + 1] = 1
                    self.lines[index] = _indent(self.lines[index]) + "if True:"
                    return True
        if "unindent does not match" in message:
            self.touched[number] = 1
        while number > 1 and not self.lines[number - 1].strip():
            number -= 1
        return self.neutralise(number)

    def _empty_block(self, number: int) -> bool:
        index = number - 1
        if not 0 <= index < len(self.lines) or self.touched.get(number, 0) > 1:
            return False
        self.touched[number] = 2
        self.lines[index] = _indent(self.lines[index]) + "pass"
        return True


def parse_python(source: SourceFile, deadline: Deadline) -> ParsedPython:
    text = "\n".join(source.lines)
    first: SyntaxError | None = None
    try:
        return ParsedPython(_parse(text))
    except SyntaxError as exc:
        first = exc
    except (ValueError, RecursionError, MemoryError) as exc:
        issue = FileIssue(file=source.path, kind="syntax", message=f"The file cannot be parsed: {exc}")
        if "\0" not in text:
            return ParsedPython(ast.Module(body=[], type_ignores=[]), [issue])

    repair = _Repair(text.replace("\0", " ").split("\n"))
    error = first
    tree: ast.Module | None = None
    lowest = len(repair.lines)
    for _ in range(MAX_REPAIRS):
        if deadline.expired:
            break
        if error is not None:
            lowest = min(lowest, error.lineno or lowest)
            if not repair.fix(error):
                break
        try:
            tree = _parse("\n".join(repair.lines))
            break
        except SyntaxError as exc:
            error = exc
        except (ValueError, RecursionError, MemoryError):
            break

    partial = "The rest of the file was still checked."
    if tree is None:
        tree = _longest_prefix(source.lines, lowest)
        partial = "Only the lines before it were checked."
    line = first.lineno if first else None
    reason = (first.msg if first else "the file contains null bytes") or "invalid syntax"
    issue = FileIssue(
        file=source.path,
        kind="syntax",
        line=line,
        message=f"Syntax error{f' on line {line}' if line else ''}: {reason}. {partial}",
    )
    return ParsedPython(tree, [issue], set(repair.touched))


def _longest_prefix(lines: list[str], stop: int) -> ast.Module:
    """Parse as many lines from the top as possible."""
    for _ in range(MAX_REPAIRS):
        if stop <= 1:
            break
        try:
            return _parse("\n".join(lines[: stop - 1]))
        except SyntaxError as exc:
            stop = min(stop - 1, exc.lineno or 1)
        except (ValueError, RecursionError, MemoryError):
            break
    return ast.Module(body=[], type_ignores=[])


# --------------------------------------------------------------------------
# Imports: what a short name really refers to
# --------------------------------------------------------------------------

_USUAL_ALIASES = {"np": "numpy", "pd": "pandas"}


@dataclass
class Imports:
    """Maps local names to full names: ``import os as o`` gives ``o -> os``."""

    names: dict[str, str] = field(default_factory=dict)
    modules: set[str] = field(default_factory=set)

    def resolve(self, name: str) -> str:
        root, dot, rest = name.partition(".")
        target = self.names.get(root) or _USUAL_ALIASES.get(root)
        return f"{target}{dot}{rest}" if target else name

    def uses(self, *modules: str) -> bool:
        return any(module in self.modules for module in modules)


def collect_imports(tree: ast.Module) -> Imports:
    imports = Imports()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.modules.add(alias.name.split(".")[0])
                if alias.asname:
                    imports.names[alias.asname] = alias.name
                else:
                    root = alias.name.split(".")[0]
                    imports.names[root] = root
        elif isinstance(node, ast.ImportFrom):
            module = ("." * node.level) + (node.module or "")
            imports.modules.add((node.module or "").split(".")[0])
            for alias in node.names:
                if alias.name != "*":
                    imports.names[alias.asname or alias.name] = f"{module}.{alias.name}" if module else alias.name
    return imports
