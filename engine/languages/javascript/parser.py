"""Reads JavaScript with tree-sitter and turns the result into a small tree of our own.

tree-sitter also gives a tree for half-finished code, so live scans work while
you type. It only reads the text and never runs it.
"""

from __future__ import annotations

import re
from array import array
from collections.abc import Iterator

import tree_sitter
import tree_sitter_javascript

from ...deadline import Deadline, ScanTimeout
from ...models import FileIssue
from ...source import SourceFile

_LANGUAGE = tree_sitter.Language(tree_sitter_javascript.language())
_CHUNK = 65_536
_OPERATORS = {"binary_expression", "augmented_assignment_expression", "unary_expression", "update_expression"}
FUNCTIONS = frozenset(
    ["function_declaration", "generator_function_declaration", "function_expression", "generator_function"]
    + ["arrow_function", "method_definition"]
)
CLASSES = frozenset(["class_declaration", "class"])
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
MAX_ISSUES = 5


class Node:
    """One piece of syntax. ``start`` and ``end`` count characters, not bytes."""

    __slots__ = ("kind", "field", "start", "end", "line", "op", "parent", "children")

    def __init__(self, kind: str, field: str, start: int, end: int, line: int, parent: "Node | None") -> None:
        self.kind, self.field, self.start, self.end, self.line, self.parent = kind, field, start, end, line, parent
        self.op = ""
        self.children: list[Node] = []

    def get(self, field: str) -> "Node | None":
        for child in self.children:
            if child.field == field:
                return child
        return None

    def walk(self) -> Iterator["Node"]:
        """This node and everything below it, in the order of the text."""
        stack = [self]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed(node.children))


class ParsedJS:
    def __init__(self, tree: Node, comments: list[tuple[int, str, bool]], issues: list[FileIssue]) -> None:
        self.tree, self.comments, self.issues = tree, comments, issues


def _characters(text: str, data: bytes) -> "array[int] | None":
    """Byte position -> character position, or None when both are the same."""
    if len(text) == len(data):
        return None
    table = array("I")
    for index, char in enumerate(text):
        code = ord(char)
        size = 1 if code < 0x80 else 2 if code < 0x800 else 3 if code < 0x10000 else 4
        table.extend([index] * size)
    table.append(len(text))
    return table


def _tree(data: bytes, deadline: Deadline) -> tree_sitter.Tree:
    def read(offset: int, _point: object) -> bytes:
        return data[offset : offset + _CHUNK]

    try:
        tree = tree_sitter.Parser(_LANGUAGE).parse(read, progress_callback=lambda *_: deadline.expired)
    except ValueError as exc:
        raise ScanTimeout from exc
    if tree is None or deadline.expired:
        raise ScanTimeout
    return tree


def parse_javascript(source: SourceFile, deadline: Deadline) -> ParsedJS:
    text = source.text
    data = text.encode("utf-8", "replace")
    table = _characters(text, data)
    cursor = _tree(data, deadline).walk()
    comments: list[tuple[int, str, bool]] = []
    broken: list[int] = []
    root: Node | None = None
    parent: Node | None = None
    while True:
        deadline.check()
        raw = cursor.node
        kind = raw.type
        first, last = raw.start_byte, raw.end_byte
        start, end = (first, last) if table is None else (table[first], table[last])
        node: Node | None = None
        if raw.is_missing or kind == "ERROR":
            broken.append(start)
        if kind in {"comment", "html_comment"}:
            line, column = source.position(start)
            comments.append((line, text[start:end], not source.line(line)[:column].strip()))
        elif raw.is_named:
            node = Node(kind, cursor.field_name or "", start, end, source.position(start)[0], parent)
            if parent is None:
                root = node
            else:
                parent.children.append(node)
        elif parent is not None and cursor.field_name == "operator" and parent.kind in _OPERATORS:
            parent.op = text[start:end]
        if node is not None and cursor.goto_first_child():
            parent = node
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                assert root is not None
                return ParsedJS(root, comments, _issues(source, broken))
            assert parent is not None
            parent = parent.parent


def _issues(source: SourceFile, broken: list[int]) -> list[FileIssue]:
    lines = sorted({source.position(offset)[0] for offset in broken})
    return [
        FileIssue(
            file=source.path,
            kind="syntax",
            line=line,
            message=f"Line {line} is not valid JavaScript. The rest of the file was still checked.",
        )
        for line in lines[:MAX_ISSUES]
    ]


def _escape(text: str) -> str:
    body = text[1:]
    match = re.fullmatch(r"u\{([0-9a-fA-F]{1,6})\}|[ux]([0-9a-fA-F]{2,4})", body)
    if match:
        code = int(match[1] or match[2], 16)
        return chr(code) if code <= 0x10FFFF else ""
    return "" if body[:1] in {"\n", "\r"} else _ESCAPES.get(body, body)


def pieces(node: Node, source: SourceFile) -> Iterator["str | Node"]:
    """The constant texts of a string or template, and the expression nodes between them."""
    for child in node.children:
        if child.kind == "string_fragment":
            yield source.text[child.start : child.end]
        elif child.kind == "escape_sequence":
            yield _escape(source.text[child.start : child.end])
        elif child.kind == "template_substitution":
            yield from child.children[:1]


def literal(node: Node | None, source: SourceFile) -> str | None:
    """The text of ``"abc"`` or of a template without any ``${...}``."""
    if node is None or node.kind not in {"string", "template_string"}:
        return None
    found = list(pieces(node, source))
    return None if any(isinstance(piece, Node) for piece in found) else "".join(found)  # type: ignore[arg-type]


def unwrap(node: Node) -> Node:
    """``((x))`` and ``await x`` are ``x``."""
    while node.kind in {"parenthesized_expression", "await_expression"} and len(node.children) == 1:
        node = node.children[0]
    return node
