"""Checks in the code that make a value safe, such as ``if (!ALLOWED.includes(name)) return;``."""

from __future__ import annotations

import re
import string
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from ...flow import OPEN_FOLDER, PARAM, SOURCE
from ..python.guards import DIGITS, LETTERS, _character_class, kept_characters, pattern_characters
from ..python.html_context import ADDRESS
from ..python.values import FOLDER, Env, Value
from ..python.web_address import is_fixed_start
from .names import CHECKER, LOCAL, NO_DOUBLE_SLASH, SAME_TEXT
from .parser import Node, literal, unwrap

if TYPE_CHECKING:
    from ...flow import Taint
    from ...models import Guard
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
    "validator.isIP": LETTERS | DIGITS | frozenset(".:%-"),
    "net.isIP": LETTERS | DIGITS | frozenset(".:%-"),
    "net.isIPv4": DIGITS | frozenset("."),
    "net.isIPv6": LETTERS | DIGITS | frozenset(".:%-"),
    "semver.valid": LETTERS | DIGITS | frozenset(".+-="),
}
# /^\/[^\/]/, /^\/(?!\/)/ and /^https:\/\/shop\.example\// leave no choice of the server.
_OWN_SITE = re.compile(r"\^\(?(\\?/(\(\?!\(?(\\?/|\[)|\[\^[^\]]*/|\w)|https?\??:\\?/\\?/[\w-]+(\\?\.[\w-]+)*(:\d+)?\\?/)")
_CHARACTERS = frozenset(string.printable)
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
    elif not truth and flow.key_of(test) is not None:  # an empty text attacks nobody
        clear(flow, test, env, (*flow.rules.javascript_rules, ADDRESS), "check for an empty value")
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
    for name, other in list(env.vars.items()):  # zipped = file + ".gz" was made from it
        if len(other.parts) > 1 and name != key and _made_from(flow, other, key, value):
            env.vars[name] = other.with_taints(change(taint) for taint in other.taints)
    if "." in key or "[" in key:
        env.set(key, changed)
    else:
        env.update(key, changed)


def _made_from(flow: "JavaScriptFlow", value: Value, key: str, checked: Value) -> bool:
    """True when ``value`` is the checked variable, as it is now, with fixed text around it."""
    changing = [part for part in value.parts if part.text is None]
    if len(changing) != 1 or changing[0].node is None or flow.key_of(changing[0].node) != key:  # type: ignore[arg-type]
        return False
    return all(any(t.steps[: len(c.steps)] == c.steps for c in checked.taints) for t in value.taints)


def clear(flow: "JavaScriptFlow", node: Node, env: Env, rules: Iterable[str], by: str) -> None:
    ids = frozenset(rules)
    if ids:
        _change(flow, node, env, lambda taint: taint.clear(ids, by))


def _part_checked(flow: "JavaScriptFlow", node: Node, part: str, guard: Guard, env: Env) -> bool:
    """``if (!HOSTS.includes(new URL(link).hostname)) return;`` is a check of ``link`` itself."""
    origins = {taint.origin for taint in flow.ev(node, env).taints if taint.part == part}
    rules = flow.rules.guarded(guard, javascript=True)
    scope: Env | None = env
    seen: set[str] = set()
    while scope is not None and origins:
        for key, value in list(scope.vars.items()):
            if key not in seen and any(taint.origin in origins for taint in value.taints):
                env.vars[key] = value.with_taints(t.clear(rules, "check") if t.origin in origins else t for t in value.taints)
            seen.add(key)
        scope = scope.outer
    return bool(origins)


def _settled(value: Value) -> bool:
    """False for something the visitor chooses. A folder or list given as a parameter was chosen by the program."""
    return all(taint.kind == PARAM or taint.kind == SOURCE and taint.local for taint in value.taints)


def _member_of(flow: "JavaScriptFlow", node: Node, table: Node, env: Env) -> None:
    """``ALLOWED.includes(name)``: a list that the visitor controls proves nothing."""
    asked, listed = flow.ev(node, env), flow.ev(table, env)
    if not _settled(listed) or {taint.origin for taint in listed.taints} & {taint.origin for taint in asked.taints}:
        return
    if not _part_checked(flow, node, "host", "web_host", env):
        clear(flow, node, env, flow.rules.guarded("allow_list", javascript=True), "allow list")


def _compare(flow: "JavaScriptFlow", op: str, left: Node, right: Node, truth: bool, env: Env) -> None:
    left, right = unwrap(left), unwrap(right)
    if op == "in":
        if truth:
            _member_of(flow, left, right, env)
        return
    number = flow.text(right).replace(" ", "")
    index_call = left.kind == "call_expression" and flow.method_name(left) == "indexOf"
    if index_call and number == "0" and op in _EQUAL | _DIFFERENT:  # file.indexOf(folder) === 0
        function, arguments = left.get("function"), left.get("arguments")
        base = unwrap(function).get("object") if function is not None else None
        if base is not None and arguments is not None and arguments.children and (op in _EQUAL) == truth:
            _starts_with(flow, base, arguments.children[0], True, env)
        return
    if index_call:
        found = (op in _DIFFERENT or op == ">") and number == "-1" or op == ">=" and number == "0"
        missing = op in _EQUAL and number == "-1" or op == "<" and number == "0"
        if found or missing:
            _call(flow, left, found == truth, env, as_test="includes")
        return
    if not (op in _EQUAL and truth or op in _DIFFERENT and not truth):
        return
    if left.kind == "call_expression" and flow.method_name(left) in {"slice", "substr", "substring"}:
        function, arguments = left.get("function"), left.get("arguments")
        base = unwrap(function).get("object") if function is not None else None
        if base is not None and arguments is not None and len(arguments.children) == 2 and flow.text(arguments.children[0]) == "0":
            _starts_with(flow, base, right, True, env)  # file.slice(0, folder.length) === folder
            return
    for checked, other in ((left, right), (right, left)):
        if checked.kind == "unary_expression" and checked.op == "typeof" and checked.children:
            if literal(other, flow.source) in {"number", "boolean", "bigint"}:
                clear(flow, checked.children[0], env, harmless_for(flow, DIGITS), "type check")
            return
        known, asked = flow.ev(other, env), flow.ev(checked, env)
        if {t.origin for t in asked.taints if t.part == "host"} - {t.origin for t in known.taints}:
            _part_checked(flow, checked, "host", "web_host", env)  # also a comparison with the own server name
            return
        if known.is_const:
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
    if not as_test and flow.calls.check(node, function, truth, env):
        return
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
    if receiver is not None and method == "startsWith":
        _starts_with(flow, receiver, first, truth, env)
        return
    if not truth:
        return
    if name in _LIBRARY_CHECKS:
        clear(flow, first, env, harmless_for(flow, _LIBRARY_CHECKS[name]), f"{name}()")
    elif receiver is not None and method in {"has", "hasOwnProperty"}:
        _member_of(flow, first, receiver, env)
    elif name in {"Object.hasOwn", "Object.prototype.hasOwnProperty.call"} and len(arguments.children) == 2:
        _member_of(flow, arguments.children[1], first, env)
    elif receiver is not None and method == "endsWith" and str(flow.ev(first, env).const).startswith("."):
        _part_checked(flow, receiver, "host", "web_host", env)
    elif CHECKER.search(name.rsplit(".", 1)[-1]):
        shown = f"{name.removeprefix(LOCAL)}()"
        for argument in arguments.children:
            _change(flow, argument, env, lambda taint: replace(taint, checked_by=shown))


def _starts_with(flow: "JavaScriptFlow", subject: Node, prefix: Node, truth: bool, env: Env) -> None:
    start = flow.ev(prefix, env)
    if not _settled(start):
        return
    text = start.const if isinstance(start.const, str) else None
    hosts = flow.rules.guarded("web_host", javascript=True)
    seen = "^/" if truth and text == "/" else "^//" if not truth and text in {"//", "/\\"} else ""
    if seen:  # url.startsWith("/") && !url.startsWith("//") allows only pages of the same site

        def note(taint: Taint) -> Taint:
            taint = replace(taint, without=taint.without | {seen})
            return taint.clear(hosts, "startsWith()") if {"^/", "^//"} <= taint.without else taint

        _change(flow, subject, env, note)
    if not truth:
        if text in {"..", "../"}:
            _part_checked(flow, subject, "relative", "contained_path", env)
        return
    if text is not None and "/" in text[1:] and is_fixed_start(text):
        clear(flow, subject, env, hosts, "startsWith()")
    if text is not None and text.lower().startswith(("http://", "https://", "/", "#", "?")):
        clear(flow, subject, env, [ADDRESS], "check of the address")
    if text is None or len(text) > 1:
        contained = flow.rules.guarded("contained_path", javascript=True)
        # "/srv/up-old" starts with "/srv/up" as well, only "/srv/up/" at the start keeps the path inside.
        is_open = start.refs == FOLDER or flow.text(prefix) == "__dirname" if text is None else not text.endswith(("/", "\\"))

        def checked(taint: Taint) -> Taint:
            if not taint.normalized:
                return taint
            if is_open and taint.kind == SOURCE:
                return replace(taint, checked_by=OPEN_FOLDER)
            return taint.clear(contained, "folder check")

        _change(flow, subject, env, checked)


def _left_over(regex: Regex) -> frozenset[str] | None:
    """The characters of a text in which ``/[^a-z]/`` or ``/[;|&]/`` finds nothing."""
    kept = kept_characters(regex.pattern, "")
    if kept is not None:
        return kept | {char.swapcase() for char in kept} if "i" in regex.flags else kept
    body = regex.pattern.rstrip("+")
    found = _character_class(body, 0) if body.startswith("[") and not body.startswith("[^") else None
    return _CHARACTERS - found[0] if found is not None and found[1] == len(body) else None


def _pattern(flow: "JavaScriptFlow", pattern: Value, subject: Node, truth: bool, env: Env) -> None:
    regex = pattern.const
    if not isinstance(regex, Regex):
        return
    if truth:
        allowed = regex.whole_text()
        if allowed is not None:
            clear(flow, subject, env, harmless_for(flow, allowed), "pattern check")
        if _OWN_SITE.match(regex.pattern) and not _top_level_choice(regex.pattern):
            clear(flow, subject, env, flow.rules.guarded("web_host", javascript=True), "pattern check")
        return
    if regex.pattern.startswith("^") and NO_DOUBLE_SLASH.fullmatch(regex.pattern):  # /^\/\//.test(url)
        _change(flow, subject, env, lambda taint: replace(taint, without=taint.without | {"^//"}))
    left = _left_over(regex)
    if left is not None:
        clear(flow, subject, env, harmless_for(flow, left), "pattern check")
    if re.fullmatch(r"\(?(\\\.){2}\)?([\\/|\[\]]*)", regex.pattern):
        clear(flow, subject, env, flow.rules.guarded("contained_path", javascript=True), "check for ..")
