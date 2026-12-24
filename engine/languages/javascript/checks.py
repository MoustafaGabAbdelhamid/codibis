"""JavaScript checks that do not depend on taint: other arguments, dangerous calls and secrets."""

from __future__ import annotations

import re
from collections.abc import Iterator
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING

from ...flow import Hit, Step
from ...models import ArgCondition, Confidence, Rule, Sink
from ...secrets_check import judge_secret
from ...source import SourceFile
from .parser import Node, literal, unwrap

if TYPE_CHECKING:
    from .taint import Call, JavaScriptFlow

_STATEMENTS = {"expression_statement", "lexical_declaration", "variable_declaration", "return_statement", "pair"}
_TYPE_WORDS = {"string", "text", "number", "required", "hidden", "varchar", "bearer", "basic", "password", "same-origin", "include", "omit"}
_HEADER_NAME = re.compile(r"[A-Z][a-z]+(-[A-Z][A-Za-z]+)+")  # Access-Control-Allow-Origin
_WORDS_ONLY = re.compile(r"[^\W\d_]+([ '’,.!?-]+[^\W\d_]*)+")


def condition(sink: Sink, call: "Call") -> bool | None:
    """Do the other arguments match? None means "cannot tell"."""
    uncertain = False
    for tests, blocks in ((sink.when, False), (sink.unless, True)):
        for test in tests:
            outcome = _holds(test, call)
            if outcome is blocks:
                return False
            uncertain = uncertain or outcome is None
    return None if uncertain else True


def _holds(test: ArgCondition, call: "Call") -> bool | None:
    value = call.options.get(test.kw) if test.kw else None
    if value is None and test.arg is not None:
        value = call.argument(test.arg)[1]
    if value is None:
        return False
    if "*" in test.names:  # it only matters that the option is there
        return True
    if test.equals is not None:
        if not value.is_const:
            return None
        return bool(value.const) == test.equals if isinstance(test.equals, bool) else value.const == test.equals
    if isinstance(value.const, str):
        return any(fnmatchcase(value.const, wanted) for wanted in test.names)
    return False if value.is_const else None


def _context(flow: "JavaScriptFlow", node: Node) -> str:
    """Names around a call, which tell what it is used for."""
    root = node
    while root.parent is not None and root.kind not in _STATEMENTS and "function" not in root.kind:
        root = root.parent
    names = [flow.function_name(flow.function)] if flow.function else []
    for item in root.walk() if root.kind in _STATEMENTS else node.walk():
        if "identifier" in item.kind or item.kind == "string_fragment" and item.end - item.start < 40:
            names.append(flow.text(item))
    return " ".join(names)


def judge_call(flow: "JavaScriptFlow", rule: Rule, sink: Sink, call: "Call", uncertain: bool) -> None:
    """A call that is dangerous in itself, such as ``crypto.createHash("md5")``."""
    if uncertain:
        return  # createHash(algorithm): any name would match, so stay silent instead of guessing
    if sink.evidence:
        found = re.search(sink.evidence, _context(flow, call.node))
        if found is None and sink.evidence_required:
            return
        confidence = Confidence.HIGH if found else Confidence.MEDIUM
        reason = (
            f"The surrounding code mentions '{found.group()}', so the result protects something."
            if found
            else "Nothing nearby shows what the result is used for. It may be a harmless checksum."
        )
    else:
        confidence = sink.confidence or Confidence.HIGH
        reason = "The call is unsafe whatever data it gets."
    flow.report(rule, sink, call.node, None, None, None, confidence, reason, call.shown)


# --------------------------------------------------------------------------
# Hardcoded credentials
# --------------------------------------------------------------------------


def _name(node: Node | None, source: SourceFile) -> str:
    """The name a value gets: a variable, a property or a key in quotes."""
    if node is None:
        return ""
    if node.kind == "member_expression":
        node = node.get("property") or node
    elif node.kind == "subscript_expression":
        node = node.get("index") or node
    text = literal(node, source)
    if text is not None:
        return text
    return source.text[node.start : node.end].lstrip("#") if "identifier" in node.kind else ""


def _inner(node: Node, source: SourceFile) -> Node:
    """The text inside ``Buffer.from("...")``."""
    if node.kind == "call_expression":
        function, arguments = node.get("function"), node.get("arguments")
        if function is not None and arguments is not None and arguments.children:
            if source.text[function.start : function.end] == "Buffer.from":
                return arguments.children[0]
    return node


_NAMED = {
    "variable_declarator": ("name", "value", "assign"),
    "assignment_expression": ("left", "right", "assign"),
    "field_definition": ("property", "value", "assign"),
    "pair": ("key", "value", "entry"),
    "assignment_pattern": ("left", "right", "default"),
    "object_assignment_pattern": ("left", "right", "default"),
}


def _named_values(tree: Node, source: SourceFile) -> Iterator[tuple[str, Node, Node, str]]:
    """Every place where a constant text gets a name: ``(name, value, where, form)``."""
    for node in tree.walk():
        if node.kind in _NAMED:
            left, right, form = _NAMED[node.kind]
            name, value = _name(node.get(left), source), node.get(right)
            if not name or value is None:
                continue
            value = unwrap(value)
            if value.kind == "binary_expression" and value.op in {"||", "??"}:
                fallback = value.get("right")
                if fallback is not None:  # process.env.PASSWORD || "S3cr3t!"
                    yield name, unwrap(fallback), node, "fallback"
                continue
            inner = _inner(value, source)
            yield name, inner, node, form if inner is value else "wrapped"
        elif node.kind == "binary_expression" and node.op in {"===", "==", "!==", "!="}:
            left_side, right_side = node.get("left"), node.get("right")
            for first, second in ((left_side, right_side), (right_side, left_side)):
                if first is not None and second is not None and literal(first, source) is None:
                    yield _name(first, source), second, node, "compare"


def _is_wording(name: str, value: str) -> bool:
    """``{password: "Wrong password"}`` holds a text for people, and ``{password: "string"}`` a type."""
    if len(set(value)) <= 1 or _HEADER_NAME.fullmatch(value):
        return True
    return value.lower() in _TYPE_WORDS or " " in value and _WORDS_ONLY.fullmatch(value) is not None


def find_secrets(source: SourceFile, tree: Node, rule: Rule) -> list[Hit]:
    spec = rule.secret
    assert spec is not None
    hits: list[Hit] = []
    seen: set[int] = set()

    def report(name: str, value: Node, where: Node, form: str) -> None:
        text = literal(value, source)
        if text is None or value.start in seen or name and _is_wording(name, text):
            return
        verdict = judge_secret(name, text, spec, source.path, form)
        if verdict is None:
            return
        seen.add(value.start)
        step = Step(where.line, "sink", source.code(where.line), "the secret is stored in the source code")
        hits.append(
            Hit(
                rule=rule,
                sink=None,
                node=where,
                confidence=verdict.confidence,
                reason=verdict.reason,
                sink_name=name,
                source_phrase=f"'{name}'" if name else "this text",
                steps=(step,),
                arg=value,
                extra={"secret": text, "name": name, "form": form, "spans": [(value.start, value.end)]},
            )
        )

    for name, value, where, form in _named_values(tree, source):
        report(name, value, where, form)
    for node in tree.walk():  # known key formats count without a telling name
        if node.kind in {"string", "template_string"} and node.end - node.start >= 14:
            report("", node, node, "text")
    return hits
