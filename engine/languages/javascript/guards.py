"""Checks in the code that make a value safe, such as ``if (!ALLOWED.includes(name)) return;``."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from ..python.guards import DIGITS, LETTERS, pattern_characters
from ..python.html_context import ADDRESS
from ..python.values import Env, Value
from .names import CHECKER, LOCAL, SAME_TEXT
from .parser import Node, literal, unwrap

if TYPE_CHECKING:
    from .taint import JavaScriptFlow

_HEX_AND_DASH = frozenset("0123456789abcdefABCDEF-")
_LIBRARY_CHECKS = {
    "Number.isInteger": DIGITS,
    "Number.isSafeInteger": DIGITS,
    "Number.isFinite": DIGITS,
    "validator.isInt": DIGITS,
    "validator.isNumeric": DIGITS,
    "validator.isAlpha": LETTERS,
    "validator.isAlphanumeric": LETTERS | DIGITS,
    "validator.isUUID": _HEX_AND_DASH,
    "uuid.validate": _HEX_AND_DASH,
}
_NOT_A_NUMBER = {"isNaN", "Number.isNaN"}
_EQUAL, _DIFFERENT = {"===", "=="}, {"!==", "!="}


@dataclass(frozen=True)
class Regex:
    """A regular expression in the scanned code. It is only read, never run."""

    pattern: str
    flags: str = ""

    def whole_text(self) -> frozenset[str] | None:
        """The characters a text can contain when this pattern matches all of it."""
        body = self.pattern
        if "m" in self.flags or not body.startswith("^") or not body.endswith("$") or body.endswith("\\$"):
            return None
        if _top_level_choice(body):
            return None
        return pattern_characters(body)


def _top_level_choice(body: str) -> bool:
    """``^a|b$`` ties each end to one half only, so it accepts almost anything."""
    depth, inside, index = 0, False, 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            index += 1
        elif inside:
            inside = char != "]"
        elif char == "[":
            inside = True
        elif char in "()":
            depth += 1 if char == "(" else -1
        elif char == "|" and depth == 0:
            return True
        index += 1
    return False


def harmless_for(flow: "JavaScriptFlow", allowed: Iterable[str]) -> frozenset[str]:
    """Rules whose attack is impossible with these characters alone."""
    characters = frozenset(allowed)
    danger = flow.rules.danger
    return frozenset(rule for rule in flow.rules.guarded("charset", javascript=True) if not danger[rule] & characters)


def prepare(flow: "JavaScriptFlow", test: Node, env: Env) -> None:
    """Give ``req.query.name`` an entry of its own, so that every branch knows whether it was checked there."""
    for node in reversed([*test.walk()]):  # setting req.query would forget req.query.name
        key = flow.key_of(node) if node.kind in {"member_expression", "subscript_expression"} else None
        if key is not None and env.get(key) is None:
            value = flow.ev(node, env)
            if value.taints:
                env.set(key, value)


def refine(flow: "JavaScriptFlow", test: Node | None, truth: bool, env: Env) -> None:
    """Remember in ``env`` what is known once ``test`` turned out to be ``truth``."""
    if test is None:
        return
    test = unwrap(test)
    if test.kind == "unary_expression" and test.op == "!" and test.children:
        refine(flow, test.children[0], not truth, env)
    elif test.kind == "binary_expression":
        left, right = test.get("left"), test.get("right")
        if left is None or right is None:
            return
        if test.op == "&&" and truth or test.op == "||" and not truth:
            refine(flow, left, truth, env)
            refine(flow, right, truth, env)
        elif test.op in {"&&", "||"}:  # either side alone can have decided: b === "x" || b === "y"
            other = env.copy()
            refine(flow, left, truth, env)
            refine(flow, left, not truth, other)
            refine(flow, right, truth, other)
            env.merge(other)
        else:
            _compare(flow, test.op, left, right, truth, env)
    elif test.kind == "call_expression":
        _call(flow, test, truth, env)
    elif test.kind == "subscript_expression" and truth:
        table, key = test.get("object"), test.get("index")
        if table is not None and key is not None:
            _member_of(flow, key, table, env)


def _subject(flow: "JavaScriptFlow", node: Node, env: Env) -> str | None:
    """The variable a check is about: ``name`` in ``name.trim().toLowerCase()``."""
    node = unwrap(node)
    while node.kind == "call_expression":
        function, arguments = node.get("function"), node.get("arguments")
        if function is None or arguments is None:
            return None
        if function.kind == "identifier" and flow.name_of(function, env) == "String" and arguments.children:
            node = unwrap(arguments.children[0])
            continue
        method = function.get("property")
        inner = function.get("object")
        if method is None or inner is None or flow.text(method) not in SAME_TEXT:
            return None
        node = unwrap(inner)
    return flow.key_of(node)


def _change(flow: "JavaScriptFlow", node: Node, env: Env, change) -> None:
    key = _subject(flow, node, env)
    if key is None:
        return
    value = env.get(key)
    if value is None:
        inner = unwrap(node)
        value = flow.ev(inner, env) if flow.key_of(inner) == key else None
    if value is None or not value.taints:
        return
    changed = value.with_taints(change(taint) for taint in value.taints)
    if "." in key or "[" in key:
        env.set(key, changed)
    else:
        env.update(key, changed)


def clear(flow: "JavaScriptFlow", node: Node, env: Env, rules: Iterable[str], by: str) -> None:
    ids = frozenset(rules)
    if ids:
        _change(flow, node, env, lambda taint: taint.clear(ids, by))


def _member_of(flow: "JavaScriptFlow", node: Node, table: Node, env: Env) -> None:
    """``ALLOWED.includes(name)``: a list that the visitor controls proves nothing."""
    if not flow.ev(table, env).taints:
        clear(flow, node, env, flow.rules.guarded("allow_list", javascript=True), "allow list")


def _compare(flow: "JavaScriptFlow", op: str, left: Node, right: Node, truth: bool, env: Env) -> None:
    left, right = unwrap(left), unwrap(right)
    if op == "in":
        if truth:
            _member_of(flow, left, right, env)
        return
    number = flow.text(right).replace(" ", "")
    index_call = left.kind == "call_expression" and flow.method_name(left) == "indexOf"
    if index_call:
        found = (op in _DIFFERENT or op == ">") and number == "-1" or op == ">=" and number == "0"
        missing = op in _EQUAL and number == "-1" or op == "<" and number == "0"
        if found or missing:
            _call(flow, left, found == truth, env, as_test="includes")
        return
    if not (op in _EQUAL and truth or op in _DIFFERENT and not truth):
        return
    for checked, other in ((left, right), (right, left)):
        if checked.kind == "unary_expression" and checked.op == "typeof" and checked.children:
            if literal(other, flow.source) in {"number", "boolean", "bigint"}:
                clear(flow, checked.children[0], env, harmless_for(flow, DIGITS), "type check")
            return
        if flow.ev(other, env).is_const:
            clear(flow, checked, env, flow.rules.guarded("allow_list", javascript=True), "comparison with a fixed value")
            return


def _call(flow: "JavaScriptFlow", node: Node, truth: bool, env: Env, as_test: str = "") -> None:
    function, arguments = node.get("function"), node.get("arguments")
    if function is None or arguments is None or not arguments.children:
        return
    function = unwrap(function)
    name = flow.name_of(function, env)
    method = as_test or flow.method_name(node)
    receiver = function.get("object")
    first = arguments.children[0]
    if name in _NOT_A_NUMBER:
        if not truth:
            clear(flow, first, env, harmless_for(flow, DIGITS), "number check")
        return
    if receiver is not None and method == "includes":
        if truth:
            _member_of(flow, first, receiver, env)
        elif literal(first, flow.source) in {"..", "../"}:
            clear(flow, receiver, env, flow.rules.guarded("contained_path", javascript=True), "check for ..")
        return
    if receiver is not None and method == "test":
        _pattern(flow, flow.ev(receiver, env), first, truth, env)
        return
    if receiver is not None and method == "match":
        _pattern(flow, flow.ev(first, env), receiver, truth, env)
        return
    if not truth:
        return
    if name in _LIBRARY_CHECKS:
        clear(flow, first, env, harmless_for(flow, _LIBRARY_CHECKS[name]), f"{name}()")
    elif receiver is not None and method in {"has", "hasOwnProperty"}:
        _member_of(flow, first, receiver, env)
    elif name in {"Object.hasOwn", "Object.prototype.hasOwnProperty.call"} and len(arguments.children) == 2:
        _member_of(flow, arguments.children[1], first, env)
    elif receiver is not None and method == "startsWith":
        _starts_with(flow, receiver, first, env)
    elif CHECKER.search(name.rsplit(".", 1)[-1]):
        shown = f"{name.removeprefix(LOCAL)}()"
        for argument in arguments.children:
            _change(flow, argument, env, lambda taint: replace(taint, checked_by=shown))


def _starts_with(flow: "JavaScriptFlow", subject: Node, prefix: Node, env: Env) -> None:
    start = flow.ev(prefix, env)
    if start.taints:
        return
    text = start.const if isinstance(start.const, str) else None
    if text is not None and text.lower().startswith(("http://", "https://", "/", "#", "?")):
        clear(flow, subject, env, [ADDRESS], "check of the address")
    if text is None or len(text) > 1:
        contained = flow.rules.guarded("contained_path", javascript=True)
        _change(flow, subject, env, lambda taint: taint.clear(contained, "folder check") if taint.normalized else taint)


def _pattern(flow: "JavaScriptFlow", pattern: Value, subject: Node, truth: bool, env: Env) -> None:
    regex = pattern.const
    if not isinstance(regex, Regex):
        return
    if truth:
        allowed = regex.whole_text()
        if allowed is not None:
            clear(flow, subject, env, harmless_for(flow, allowed), "pattern check")
    elif re.fullmatch(r"\(?(\\\.){2}\)?([\\/|\[\]]*)", regex.pattern):
        clear(flow, subject, env, flow.rules.guarded("contained_path", javascript=True), "check for ..")
