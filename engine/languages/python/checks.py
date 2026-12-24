"""Python checks that do not depend on taint: dangerous calls and secrets."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING

from ...flow import PARAM, SOURCE, Hit, Step
from ...models import ArgCondition, Confidence, Rule, Sink
from ...secrets_check import judge_secret
from ...source import SourceFile
from . import knowledge as known
from .calls import FunctionInfo, Instance
from .values import Env, Value

if TYPE_CHECKING:
    from .taint import Call, FlowAnalyzer

_SIMPLE = (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Expr, ast.Return)


def condition(flow: "FlowAnalyzer", sink: Sink, call: "Call", env: Env) -> bool | None:
    """Do the other arguments match? None means "cannot tell"."""
    uncertain = False
    for test in sink.when:
        outcome = _holds(test, call)
        if outcome is False:
            return False
        uncertain = uncertain or outcome is None
    for test in sink.unless:
        outcome = _holds(test, call)
        if outcome is True:
            return False
        uncertain = uncertain or outcome is None
    return None if uncertain else True


def _holds(test: ArgCondition, call: "Call") -> bool | None:
    node, value = call.argument(test.arg, [test.kw] if test.kw else [])
    if node is None or value is None:
        return False
    if test.equals is not None:
        if not value.is_const:
            return None
        return bool(value.const) == test.equals if isinstance(test.equals, bool) else value.const == test.equals
    if value.refs == (known.DEFAULT_PARSER,):
        return False
    candidates = [*value.refs]
    if isinstance(value.link, Instance):
        candidates.append(value.link.info.name)
    if isinstance(value.const, str):
        candidates.append(value.const)
    if any(fnmatchcase(name, wanted) for name in candidates for wanted in test.names):
        return True
    return False if candidates or value.is_const else None


def _context(flow: "FlowAnalyzer", call: "Call") -> str:
    """Names around a call, which tell what it is used for."""
    root: ast.AST = flow.stmt if isinstance(flow.stmt, _SIMPLE) else call.node
    names = [flow.scope.function.name] if flow.scope.function else []
    for node in ast.walk(root):
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
        elif isinstance(node, ast.keyword) and node.arg:
            names.append(node.arg)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 40:
            names.append(node.value)
    return " ".join(names)


def judge_call(flow: "FlowAnalyzer", rule: Rule, sink: Sink, call: "Call", uncertain: bool) -> None:
    """A call that is dangerous in itself, such as ``pickle.loads`` or ``hashlib.md5``."""
    shown = flow._shown(call)
    node, value, taint = None, Value(), None
    phrase = ""
    if sink.arg is not None and not sink.when:
        node, value = call.argument(sink.arg, sink.kw)
        if node is None or value is None or value.is_const or value.kind == "own data":
            return
        taint = next((t for t in value.taints if t.kind == SOURCE), None) or next(iter(value.taints), None)
        outside = taint is not None and taint.kind == SOURCE and not (taint.local and rule.origins.local == "never")
        guess = sink.from_param is not None and taint is not None and taint.kind == PARAM
        if sink.sources_only and not outside and (uncertain or not guess):
            return
        phrase = taint.phrase if taint else "a fixed file or value"
        if sink.sources_only and guess and sink.from_param is not None:
            confidence = sink.from_param
            reason = sink.reason or "It depends on who calls this function."
        elif sink.confidence is not None:
            confidence = sink.confidence
            reason = sink.reason or f"{shown} is unsafe whatever data it gets, and a safe version exists."
        elif taint is not None and taint.kind == SOURCE:
            confidence = Confidence.HIGH
            reason = f"The value was followed from {taint.name} to {shown}."
        elif taint is None:
            confidence = Confidence.LOW
            reason = "The data comes from a fixed place, so an attacker first needs a way to change it."
        else:
            confidence = Confidence.MEDIUM
            reason = f"The data comes from {taint.name if taint.kind != 'param' else f'the parameter {taint.name!r}'}, whose origin is not known."
    elif sink.evidence:
        context = _context(flow, call)
        found = re.search(sink.evidence, context)
        if found is None and sink.evidence_required or sink.not_evidence and re.search(sink.not_evidence, context):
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
    if uncertain and confidence is Confidence.HIGH:
        confidence, reason = Confidence.MEDIUM, "One argument of the call is not constant, so the call may be safe."
    flow._report(rule, sink, call.node, node, value, taint, confidence, reason, shown)
    flow.hits[-1].source_phrase = phrase or flow.hits[-1].source_phrase
    if taint is not None and taint.kind == PARAM and (sink.confidence is None or sink.sources_only):
        flow.hits[-1].extra["params"] = [t.origin for t in value.taints if t.kind == PARAM]


# --------------------------------------------------------------------------
# Unpacking an archive
# --------------------------------------------------------------------------


_NAME_CHECK = re.compile(r"commonpath|commonprefix|startswith|relative_to|isabs|realpath|data_filter|tar_filter|\.\.[/'\"]", re.IGNORECASE)


def judge_unpacking(flow: "FlowAnalyzer", rule: Rule, sink: Sink, call: "Call") -> None:
    """``tar.extractall(folder)`` writes wherever the names inside the archive say."""
    options = call.kwargs
    if None in options or "members" in options or len(call.args) > 1 and call.name.endswith("extractall"):
        return  # only a selection is unpacked, or the options are not known
    if call.name == "shutil.unpack_archive" and (kind := call.argument(2, ["format"])[1]) is not None:
        if kind.const == "zip":
            return  # names in zip files are cleaned by Python itself
    chosen = options.get("filter")
    if chosen is not None and chosen.const != "fully_trusted":
        own = chosen.link.node if isinstance(chosen.link, FunctionInfo) else None
        if own is None or _NAME_CHECK.search(flow.source.segment(own)):
            return  # "data", "tar", or a filter that looks at the names
    function = flow.scope.function
    if function is not None and _NAME_CHECK.search(flow.source.segment(function)):
        return  # the program looks at the names itself
    shown = flow._shown(call)
    confidence = sink.confidence or Confidence.MEDIUM
    flow._report(rule, sink, call.node, None, Value(), None, confidence, sink.reason, shown)
    flow.hits[-1].extra["message"] = f"The call {shown} writes files where the names inside the archive say, which can be outside the intended folder."


# --------------------------------------------------------------------------
# Hardcoded credentials
# --------------------------------------------------------------------------


_DECODERS = {"b64decode", "urlsafe_b64decode", "b32decode", "a85decode", "fromhex", "unhexlify"}


def _inner(node: ast.AST | None) -> ast.AST | None:
    """The text inside ``base64.b64decode("...")`` or ``"...".encode()``."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in _DECODERS and len(node.args) == 1:
            return node.args[0]
        if node.func.attr == "encode" and isinstance(node.func.value, ast.Constant):
            return node.func.value
    return node


def _text(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes):
            return node.value.decode("latin-1")
    return None


def _target_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        return _text(node.slice)
    return None


def _named_values(tree: ast.Module) -> Iterator[tuple[str, ast.Constant, ast.AST, str]]:
    """Every place where a constant text gets a name: ``(name, value, where, form)``."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple):
                    for left, right in zip(target.elts, node.value.elts):
                        if (name := _target_name(left)) and _text(right) is not None:
                            yield name, right, right, "assign"
                elif (name := _target_name(target)) and _text(value := _inner(node.value)) is not None:
                    yield name, value, node, "assign" if value is node.value else "wrapped"
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            if (name := _target_name(node.target)) and _text(node.value) is not None:
                yield name, node.value, node, "assign"
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if (name := _text(key)) and _text(value) is not None:
                    yield name, value, key, "entry"
        elif isinstance(node, ast.keyword):
            if node.arg and _text(node.value) is not None:
                yield node.arg, node.value, node, "entry"
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            positional = node.args.posonlyargs + node.args.args
            pairs = [*zip(reversed(positional), reversed(node.args.defaults))]
            pairs += zip(node.args.kwonlyargs, node.args.kw_defaults)
            for argument, default in pairs:
                if _text(default) is not None:
                    yield argument.arg, default, argument, "default"
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            for left, right in ((node.left, node.comparators[0]), (node.comparators[0], node.left)):
                if (name := _target_name(left)) and _text(right) is not None:
                    yield name, right, node, "compare"
        elif isinstance(node, ast.Call) and len(node.args) == 2:
            func = ast.unparse(node.func)
            if func.endswith(("environ.get", "getenv")) and (name := _text(node.args[0])):
                if _text(node.args[1]) is not None:
                    yield name, node.args[1], node, "fallback"


def find_secrets(source: SourceFile, tree: ast.Module, rule: Rule) -> list[Hit]:
    spec = rule.secret
    assert spec is not None
    hits: list[Hit] = []
    seen: set[int] = set()

    documentation = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)}

    def report(name: str, value: ast.Constant, where: ast.AST, form: str) -> None:
        text = _text(value) or ""
        verdict = judge_secret(name, text, spec, source.path, form, is_text=id(value) in documentation)
        if verdict is None or id(value) in seen:
            return
        seen.add(id(value))
        line = getattr(where, "lineno", value.lineno)
        step = Step(line, "sink", source.code(line), "the secret is stored in the source code")
        phrase = f"'{name}'" if name else "this text"
        hits.append(
            Hit(
                rule=rule,
                sink=None,
                node=where,
                confidence=verdict.confidence,
                reason=verdict.reason,
                sink_name=name,
                source_phrase=phrase,
                steps=(step,),
                arg=value,
                extra={"secret": text, "name": name, "form": form, "spans": [source.offsets(value)]},
            )
        )

    for name, value, where, form in _named_values(tree):
        report(name, value, where, form)
    for node in ast.walk(tree):  # known key formats count without a telling name
        if isinstance(node, ast.Constant) and id(node) not in seen and len(_text(node) or "") >= 12:
            report("", node, node, "text")
    return hits
