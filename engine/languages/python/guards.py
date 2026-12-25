"""Checks a program makes before it uses a value.

``if name in ALLOWED`` or ``if not re.fullmatch(r"\\w+", name): return`` make a
value safe on one side of the branch. This module reads such conditions, so
that careful code is not reported.
"""

from __future__ import annotations

import ast
import re
import string
from dataclasses import replace
from typing import TYPE_CHECKING

from ...flow import OPEN_FOLDER, SOURCE, Taint
from .html_context import ADDRESS
from .values import FOLDER, Env, Value, key_of
from .web_address import is_fixed_start

if TYPE_CHECKING:
    from .taint import FlowAnalyzer

LETTERS = frozenset(string.ascii_letters)
DIGITS = frozenset(string.digits)
SPACES = frozenset(" \t\n\r\f\v")
WORD = LETTERS | DIGITS | {"_"}

_TEXT_CHECKS = {
    "isdigit": DIGITS,
    "isdecimal": DIGITS,
    "isnumeric": DIGITS,
    "isalpha": LETTERS,
    "isalnum": LETTERS | DIGITS,
    "isidentifier": WORD,
}
MAX_ALTERNATIVES = 12
_CHECKER = re.compile(r"(?i)(valid|allowed|safe|permitted|whitelist|allowlist|verif|check|sanit|legal|trusted)")
_KNOWN_CHECKS = {"os.path.isfile", "os.path.exists"}
_HOST_CHECKS = {"url_has_allowed_host_and_scheme", "is_safe_url"}  # of Django
_SAME_TEXT = {"lower", "upper", "strip", "lstrip", "rstrip", "casefold", "title"}
_CLASS_ESCAPES = {"d": DIGITS, "w": WORD, "s": SPACES}


def refine(flow: "FlowAnalyzer", test: ast.expr, truth: bool, env: Env) -> None:
    """Record in ``env`` what is known once ``test`` turned out to be ``truth``."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        refine(flow, test.operand, not truth, env)
    elif isinstance(test, ast.BoolOp):
        # "a and b" is true only if both are; "a or b" is false only if both are.
        if isinstance(test.op, ast.And) == truth:
            for part in test.values:
                refine(flow, part, truth, env)
        elif len(test.values) <= MAX_ALTERNATIVES:  # one part decided: keep what all have in common
            options = []
            for part in test.values:
                option = env.copy()
                refine(flow, part, truth, option)
                options.append(option)
            for option in options[1:]:
                options[0].merge(option)
            env.replace_with(options[0])
    elif isinstance(test, ast.Compare):
        _compare(flow, test, truth, env)
    elif isinstance(test, ast.Call):
        if flow.name_of(test.func, env) == "bool" and len(test.args) == 1:
            refine(flow, test.args[0], truth, env)
        elif not flow.calls.check(test, truth, env):
            _start(flow, test, truth, env)
            if truth:
                _call(flow, test, env)
    elif isinstance(test, (ast.Name, ast.Attribute)) and not truth:
        _host_checked(flow, test, env)  # if urlparse(url).netloc: return
    elif isinstance(test, ast.NamedExpr):
        refine(flow, test.value, truth, env)


def _checked(node: ast.expr) -> str | None:
    """The variable a check is about: ``name`` in ``name.lower()`` or ``str(name)``."""
    while isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in _SAME_TEXT:
            node = func.value
        elif isinstance(func, ast.Name) and func.id in {"str", "int", "float"} and len(node.args) == 1:
            node = node.args[0]
        else:
            return None
    return key_of(node)


def _clear(flow: "FlowAnalyzer", key: str | None, env: Env, rule_ids: frozenset[str], by: str) -> None:
    value = env.get(key) if key else None
    if value is not None and value.taints and rule_ids:
        env.update(key, value.with_taints(taint.clear(rule_ids, by) for taint in value.taints))


def _host_checked(flow: "FlowAnalyzer", node: ast.expr, env: Env) -> None:
    """``if urlparse(url).hostname not in ALLOWED: return`` is a check of ``url`` itself."""
    origins = {taint.origin for taint in flow.ev(node, env).taints if taint.part == "host"}
    if not origins:
        return
    rules = flow.rules.guarded("web_host")
    for key, value in list(env.vars.items()):
        if any(taint.origin in origins for taint in value.taints):
            env.vars[key] = value.with_taints(t.clear(rules, "host check") if t.origin in origins else t for t in value.taints)


def _start(flow: "FlowAnalyzer", node: ast.Call, truth: bool, env: Env) -> None:
    """``url.startswith("/") and not url.startswith("//")`` allows only pages of the same site."""
    func, rules = node.func, flow.rules.guarded("web_host")
    if truth and flow.name_of(func, env).rsplit(".", 1)[-1] in _HOST_CHECKS and node.args:
        _clear(flow, _checked(node.args[0]), env, rules, "host check")
        return
    if not isinstance(func, ast.Attribute) or not node.args:
        return
    first = flow.ev(node.args[0], env)
    starts = [item.const for item in first.items or (first,)]
    if func.attr == "endswith" and truth and all(isinstance(text, str) and text.startswith(".") for text in starts):
        _host_checked(flow, func.value, env)
    key = _checked(func.value)
    value = env.get(key) if key else None
    if func.attr != "startswith" or value is None or not value.taints:
        return
    if truth and all(isinstance(text, str) and "/" in text[1:] and is_fixed_start(text) for text in starts):
        _clear(flow, key, env, rules, "startswith()")
        return
    seen = {"^/"} if truth and starts == ["/"] else {"^//"} if not truth and "//" in starts else set()
    taints = []
    for taint in value.taints:
        without = taint.without | seen
        taint = replace(taint, without=without)
        taints.append(taint.clear(rules, "startswith()") if {"^/", "^//"} <= without else taint)
    env.update(key or "", value.with_taints(taints))


def _allow_list(flow: "FlowAnalyzer", node: ast.expr, env: Env) -> None:
    _host_checked(flow, node, env)
    rules = flow.rules.guarded("allow_list")
    _clear(flow, _checked(node), env, rules, "allow-list")


def _compare(flow: "FlowAnalyzer", node: ast.Compare, truth: bool, env: Env) -> None:
    operands = [node.left, *node.comparators]
    if len(node.ops) == 1:
        operator, left, right = node.ops[0], operands[0], operands[1]
        if isinstance(left, ast.Call) and isinstance(right, ast.Constant) and right.value is None:
            if isinstance(operator, (ast.Is, ast.IsNot, ast.Eq, ast.NotEq)):  # re.fullmatch(...) is not None
                refine(flow, left, truth == isinstance(operator, (ast.IsNot, ast.NotEq)), env)
                return
        if isinstance(operator, (ast.In, ast.NotIn)):
            if isinstance(operator, ast.In) == truth:
                _membership(flow, left, right, env)
            else:
                _absent(flow, left, right, env)
            return
        if isinstance(operator, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
            if isinstance(operator, (ast.Eq, ast.Is)) == truth:
                _equal(flow, left, right, env)
                _equal(flow, right, left, env)
            return
        _bounds(flow, left, operator, right, truth, env)
    elif truth:
        for index, operator in enumerate(node.ops):
            _bounds(flow, operands[index], operator, operands[index + 1], True, env)


def _membership(flow: "FlowAnalyzer", left: ast.expr, right: ast.expr, env: Env) -> None:
    if isinstance(right, ast.Attribute) and right.attr == "parents":  # BASE in target.parents
        contained(flow, right.value, env)
        return
    container = flow.ev(right, env)
    if any(taint.kind == SOURCE for taint in container.taints):
        return
    _allow_list(flow, left, env)


def _absent(flow: "FlowAnalyzer", left: ast.expr, right: ast.expr, env: Env) -> None:
    """``if "/" in name or "\\\\" in name: return``: afterwards these characters are not in the name.

    That is enough for a file name. For SQL or a shell too many other characters are dangerous.
    """
    key = _checked(right)
    value = env.get(key) if key else None
    if value is None or not value.taints or not isinstance(left, ast.Constant) or not isinstance(left.value, str):
        return
    rules = flow.rules.guarded("contained_path")
    taints = []
    for taint in value.taints:
        without = taint.without | {left.value}
        taint = replace(taint, without=without)
        if {"/", "\\"} <= without or {"/", ".."} <= without:
            taint = taint.clear(rules, "no separators")
        taints.append(taint)
    env.update(key, value.with_taints(taints))


def _equal(flow: "FlowAnalyzer", checked: ast.expr, other: ast.expr, env: Env) -> None:
    if isinstance(checked, ast.Call):
        name = flow.name_of(checked.func, env)
        if name in {"os.path.commonpath", "os.path.commonprefix"} and checked.args:
            group = checked.args[0]
            is_open = name == "os.path.commonprefix" and _open_folder(flow, other, env)  # compares letters, not folders
            for element in getattr(group, "elts", []):
                contained(flow, element, env, is_open)
            return
        if name == "os.path.dirname" and checked.args:
            contained(flow, checked.args[0], env)
            return
    if isinstance(checked, ast.Attribute) and checked.attr == "parent":
        contained(flow, checked.value, env)
        return
    known = flow.ev(other, env)
    if known.is_const and known.const is not None:
        _allow_list(flow, checked, env)
    elif not any(taint.kind == SOURCE for taint in known.taints):
        _host_checked(flow, checked, env)  # urlparse(url).netloc == request.host


def _bounds(
    flow: "FlowAnalyzer", left: ast.expr, operator: ast.cmpop, right: ast.expr, truth: bool, env: Env
) -> None:
    less = isinstance(operator, (ast.Lt, ast.LtE))
    greater = isinstance(operator, (ast.Gt, ast.GtE))
    if not (less or greater):
        return
    bounded, limit = (left, right) if less == truth else (right, left)
    if any(taint.kind == SOURCE and taint.live("PY-VALID-001") for taint in flow.ev(limit, env).taints):
        return
    _clear(flow, _checked(bounded), env, flow.rules.guarded("range_check"), "range check")


def _open_folder(flow: "FlowAnalyzer", node: ast.expr, env: Env) -> bool:
    """True for ``"/srv/up"`` and ``os.path.realpath("up")``: ``/srv/up-old`` starts with them as well."""
    if isinstance(node, (ast.Tuple, ast.List)):
        return any(_open_folder(flow, element, env) for element in node.elts)
    if isinstance(node, ast.Call) and len(node.args) == 1 and flow.name_of(node.func, env) in {"str", "os.fspath"}:
        node = node.args[0]
    start = flow.ev(node, env)
    if isinstance(start.const, str):
        return len(start.const) > 1 and not start.const.endswith(("/", "\\"))
    return start.refs == FOLDER


def contained(flow: "FlowAnalyzer", node: ast.expr, env: Env, is_open: bool = False) -> None:
    """A containment check counts only when the path was resolved first.

    ``uploads/../../etc/passwd`` starts with ``uploads/`` too. ``is_open`` says that the
    folder was compared without a separator at its end, so its neighbours pass as well.
    """
    key = _checked(node)
    value = env.get(key) if key else None
    if value is None or not value.taints:
        return
    rules = flow.rules.guarded("contained_path")

    def checked(taint: Taint) -> Taint:
        if not taint.normalized:
            return taint
        if is_open and taint.kind == SOURCE:
            return replace(taint, checked_by=OPEN_FOLDER)
        return taint.clear(rules, "containment check")

    env.update(key, value.with_taints(checked(taint) for taint in value.taints))


def _call(flow: "FlowAnalyzer", node: ast.Call, env: Env) -> None:
    func = node.func
    name = flow.name_of(func, env)
    if isinstance(func, ast.Attribute):
        if func.attr in _TEXT_CHECKS and not node.args:
            _charset(flow, func.value, _TEXT_CHECKS[func.attr], env, f"{func.attr}()")
            return
        if func.attr in {"startswith", "is_relative_to"} and node.args:
            contained(flow, func.value, env, func.attr == "startswith" and _open_folder(flow, node.args[0], env))
            if _web_address_start(node.args[0]):
                _clear(flow, _checked(func.value), env, frozenset([ADDRESS]), "startswith()")
            return
        if func.attr in {"fullmatch", "match"} and node.args:
            pattern_text, subject = _pattern(flow, func, name, node, env)
            if pattern_text is None or subject is None:
                return
            if func.attr == "match" and not pattern_text.endswith(("$", r"\Z", "$)", r"\Z)")):
                return  # match() without an end anchor accepts anything after the start
            allowed = pattern_characters(pattern_text)
            if allowed is not None:
                _charset(flow, subject, allowed, env, "pattern check")
            return
    if _CHECKER.search(name.rsplit(".", 1)[-1]) and node.args and name not in _KNOWN_CHECKS:
        _checked_elsewhere(flow, node.args[0], name, env)
        return
    if name == "isinstance" and len(node.args) == 2:
        kinds = node.args[1].elts if isinstance(node.args[1], ast.Tuple) else [node.args[1]]
        if all(isinstance(kind, ast.Name) and kind.id in {"int", "float", "bool"} for kind in kinds):
            _charset(flow, node.args[0], DIGITS, env, "type check")
    elif name == "all" and len(node.args) == 1 and isinstance(node.args[0], ast.GeneratorExp):
        _every_character(flow, node.args[0], env)


def _web_address_start(node: ast.expr) -> bool:
    """``("http://", "https://")`` or ``"/"``: the address can no longer start with javascript:"""
    starts = node.elts if isinstance(node, ast.Tuple) else [node]
    return bool(starts) and all(
        isinstance(start, ast.Constant)
        and isinstance(start.value, str)
        and start.value.lower().startswith(("http://", "https://", "/", "#", "?"))
        for start in starts
    )


def _checked_elsewhere(flow: "FlowAnalyzer", node: ast.expr, name: str, env: Env) -> None:
    """``if is_valid_host(host):`` may be a real protection, so the finding becomes less certain."""
    key = _checked(node)
    value = env.get(key) if key else None
    if value is not None and value.taints:
        shown = f"{name.removeprefix('local:')}()"
        env.update(key, value.with_taints(replace(taint, checked_by=shown) for taint in value.taints))


def _pattern(
    flow: "FlowAnalyzer", func: ast.Attribute, name: str, node: ast.Call, env: Env
) -> tuple[str | None, ast.expr | None]:
    if name in {"re.fullmatch", "re.match"}:
        if len(node.args) < 2:
            return None, None
        value = flow.ev(node.args[0], env)
        return (value.const if isinstance(value.const, str) else None), node.args[1]
    compiled = flow.ev(func.value, env)
    return (compiled.text if compiled.kind == "regex" else None), node.args[0]


def _charset(flow: "FlowAnalyzer", node: ast.expr, allowed: frozenset[str], env: Env, by: str) -> None:
    _clear(flow, _checked(node), env, harmless_for(flow, allowed), by)


def harmless_for(flow: "FlowAnalyzer", allowed: frozenset[str]) -> frozenset[str]:
    """Rules whose attack is impossible with these characters alone."""
    danger = flow.rules.danger
    return frozenset(rule for rule in flow.rules.guarded("charset") if not danger[rule] & allowed)


def _every_character(flow: "FlowAnalyzer", generator: ast.GeneratorExp, env: Env) -> None:
    """``all(c in ALLOWED for c in name)`` or ``all(c.isalnum() for c in name)``."""
    if len(generator.generators) != 1:
        return
    loop = generator.generators[0]
    if not isinstance(loop.target, ast.Name) or loop.ifs:
        return
    inner = env.copy()
    subject = flow.ev(loop.iter, env)
    inner.set(loop.target.id, Value(taints=subject.taints))
    refine(flow, generator.elt, True, inner)
    checked = inner.get(loop.target.id)
    key = _checked(loop.iter)
    if checked is not None and key and env.get(key) is not None:
        env.update(key, env.get(key).with_taints(checked.taints))


# --------------------------------------------------------------------------
# Which characters can a regular expression match?
# --------------------------------------------------------------------------


def pattern_characters(text: str) -> frozenset[str] | None:
    """Characters the pattern can match, or None if it can match (almost) anything.

    The pattern is only read, never run, so a hostile pattern in scanned code
    cannot slow the tool down.
    """
    allowed: set[str] = set()
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if char == "\\":
            if index + 1 >= size:
                return None
            escaped = text[index + 1]
            index += 2
            if escaped in _CLASS_ESCAPES:
                allowed |= _CLASS_ESCAPES[escaped]
            elif escaped in "DWS" or escaped.isdigit():
                return None
            elif escaped not in "AZbB":
                allowed.add({"n": "\n", "t": "\t", "r": "\r"}.get(escaped, escaped))
        elif char == "[":
            found = _character_class(text, index)
            if found is None:
                return None
            characters, index = found
            allowed |= characters
        elif char == ".":
            return None
        elif char == "(":
            index += 1
            if text.startswith("?", index):
                if text.startswith("?:", index):
                    index += 2
                elif text.startswith("?P<", index) and ">" in text[index:]:
                    index = text.index(">", index) + 1
                else:
                    return None
        elif char == "{":
            end = text.find("}", index)
            if end == -1:
                return None
            index = end + 1
        else:
            if char not in "^$|)*+?":
                allowed.add(char)
            index += 1
    return frozenset(allowed)


def _character_class(text: str, start: int) -> tuple[set[str], int] | None:
    index = start + 1
    if text.startswith("^", index):
        return None
    allowed: set[str] = set()
    previous: str | None = None
    first = True
    while index < len(text) and (text[index] != "]" or first):
        first = False
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            escaped = text[index + 1]
            index += 2
            if escaped in _CLASS_ESCAPES:
                allowed |= _CLASS_ESCAPES[escaped]
                previous = None
                continue
            if escaped in "DWS":
                return None
            char = {"n": "\n", "t": "\t", "r": "\r"}.get(escaped, escaped)
        elif char == "-" and previous is not None and text[index + 1 : index + 2] not in {"]", ""}:
            index += 1
            end = text[index]
            index += 1
            if end == "\\" and index < len(text):
                end = text[index]
                index += 1
            if not previous <= end or ord(end) - ord(previous) > 0x3000:
                return None
            allowed |= {chr(code) for code in range(ord(previous), ord(end) + 1)}
            previous = None
            continue
        else:
            index += 1
        allowed.add(char)
        previous = char
    return (allowed, index + 1) if index < len(text) else None


def kept_characters(pattern_text: str, replacement: str) -> frozenset[str] | None:
    """What is left after ``re.sub(r"[^A-Za-z0-9]", "", text)``: the allowed characters."""
    body = pattern_text.rstrip("+*")
    if not (body.startswith("[^") and body.endswith("]")):
        return None
    found = _character_class("[" + body[2:], 0)
    if found is None or found[1] != len(body) - 1:
        return None
    return frozenset(found[0]) | frozenset(replacement)
