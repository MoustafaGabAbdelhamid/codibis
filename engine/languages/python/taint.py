"""Taint tracking for Python: follows data from where it enters to where it hurts.

The analyzer walks the syntax tree in program order and keeps a ``Value`` for
every variable. Branches are followed separately and joined again, loops are
walked twice, and a check such as ``if name not in ALLOWED: return`` makes the
value safe afterwards. Calls to functions of the same file are followed, see
``calls.py``. What comes from code outside the file is reported with lower
confidence instead of being guessed.
"""

from __future__ import annotations

import ast
import logging
import re
import string
import sys
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from ...deadline import Deadline, ScanTimeout
from ...flow import OTHER, PARAM, SOURCE, Hit, Step, Taint, merge_taints
from ...loader import IndexedSink, RuleSet
from ...models import Confidence, Language, Rule, Sink
from ...names import matches_any
from ...source import SourceFile
from . import knowledge as known
from .calls import CallFollower, ClassInfo, FunctionInfo, Instance, read_fields
from .checks import condition, judge_call, judge_unpacking
from .guards import contained, harmless_for, kept_characters, refine
from .html_context import ADDRESS, WHY, places
from .parser import Imports, collect_imports
from .web_address import chosen_start
from .values import FOLDER, MAX_TEXT, SAFE, UNKNOWN, Env, Part, Value, join_values, key_of

log = logging.getLogger("codibis.engine")

MAX_LOOP_DEPTH = 3
MAX_PARTS = 400  # x = x + x in a loop doubles the pieces every time
_PERCENT = re.compile(r"%(?:\((?P<key>[^)]*)\))?[-+ #0]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[hlL]?(?P<type>[a-zA-Z%])")
_NUMERIC_FORMAT = re.compile(r"[bcdeEfFgGnoxX%]$")
_ROUTE_CONVERTER = re.compile(r"<(?:(?P<flask>\w+)(?:\([^)]*\))?:)?(?P<name>\w+)>|\{(?P<name2>\w+)(?::(?P<star>\w+))?\}")
_SAFE_CONVERTERS = {"int", "float", "uuid", "any"}
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}
_CLOSING = {"contextlib.closing", "closing"}
_JSON_KINDS = {"dict", "list", "json", "response", "num", "bool", "file", "rows"}
_QUERY_METHODS = {"execute", "executemany", "raw", "fetchall", "fetchone", "fetchmany", "fetchrow", "fetch_all", "fetch_one"}


@dataclass
class Call:
    """Everything a check needs to know about one call."""

    node: ast.Call
    name: str
    args: list[Value]
    kwargs: dict[str, Value]
    receiver: Value | None
    receiver_text: str
    local: bool = False
    starred: bool = False

    def argument(self, index: int | None, names: list[str] = ()) -> tuple[ast.expr | None, Value | None]:
        if index is not None and index < len(self.args) and not self.starred:
            return self.node.args[index], self.args[index]
        for keyword in self.node.keywords:
            if keyword.arg is not None and keyword.arg in names:
                return keyword.value, self.kwargs[keyword.arg]
        return None, None


@dataclass
class Scope:
    function: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    handler: str = ""  # "html" or "json" inside a web handler
    in_server: bool = False  # method of a BaseHTTPRequestHandler


@dataclass
class _Loop:
    breaks: list[Env] = field(default_factory=list)
    continues: list[Env] = field(default_factory=list)


class FlowAnalyzer:
    def __init__(self, source: SourceFile, tree: ast.Module, rules: RuleSet, deadline: Deadline) -> None:
        self.source = source
        self.tree = tree
        self.rules = rules
        self.deadline = deadline
        self.imports: Imports = collect_imports(tree)
        self.hits: list[Hit] = []
        self.failed_functions: list[tuple[str, int]] = []
        self.failed_lines: set[int] = set()
        self.scope = Scope()
        self.stmt: ast.stmt | None = None
        self._queue: list[tuple[ast.FunctionDef | ast.AsyncFunctionDef, Env, ClassInfo | None]] = []
        self._seen_functions: set[int] = set()
        self._functions: list[FunctionInfo] = []
        self._loops: list[_Loop] = []
        self._handled: list[set[str]] = []
        self.calls = CallFollower(self)
        config = rules.sources.python
        self._safe_options = self._read_options()
        self._json_framework = self.imports.uses(*config.json_frameworks) and not self.imports.uses("flask", "bottle")
        self._statements: dict[type, Callable[[ast.stmt, Env], bool | None]] = {
            ast.Assign: self._assign,
            ast.AnnAssign: self._ann_assign,
            ast.AugAssign: self._aug_assign,
            ast.Expr: self._expression,
            ast.Return: self._return,
            ast.If: self._if,
            ast.For: self._for,
            ast.AsyncFor: self._for,
            ast.While: self._while,
            ast.Try: self._try,
            ast.TryStar: self._try,
            ast.With: self._with,
            ast.AsyncWith: self._with,
            ast.Match: self._match,
            ast.Raise: self._raise,
            ast.Assert: self._assert,
            ast.Delete: self._delete,
            ast.Break: self._break,
            ast.Continue: self._continue,
            ast.FunctionDef: self._define,
            ast.AsyncFunctionDef: self._define,
            ast.ClassDef: self._class,
        }
        self._expressions: dict[type, Callable[..., Value]] = {
            ast.Constant: self._constant,
            ast.Name: self._name,
            ast.Attribute: self._attribute,
            ast.Subscript: self._subscript,
            ast.Call: self._call,
            ast.BinOp: self._binary,
            ast.BoolOp: self._bool,
            ast.Compare: self._compare,
            ast.UnaryOp: self._unary,
            ast.IfExp: self._if_expression,
            ast.JoinedStr: self._f_string,
            ast.FormattedValue: self._formatted,
            ast.List: self._sequence,
            ast.Tuple: self._sequence,
            ast.Set: self._sequence,
            ast.Dict: self._dict,
            ast.ListComp: self._comprehension,
            ast.SetComp: self._comprehension,
            ast.GeneratorExp: self._comprehension,
            ast.DictComp: self._dict_comprehension,
            ast.Lambda: self._lambda,
            ast.Await: self._inner,
            ast.Starred: self._inner,
            ast.Yield: self._yield,
            ast.YieldFrom: self._yield,
            ast.NamedExpr: self._walrus,
        }

    # ----------------------------------------------------------------------
    # Entry point
    # ----------------------------------------------------------------------

    def run(self) -> list[Hit]:
        module = Env()
        self._guarded_block(self.tree.body, module, "module level", 1)
        for name in self._global_names():
            value = module.get(name)
            unknown = self._outside(f"the global variable {name}", 1)
            module.set(name, unknown if value is None else join_values(value, unknown))
        self._drain()
        for node in ast.walk(self.tree):  # functions behind code that never continues
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and id(node) not in self._seen_functions:
                self._queue.append((node, module, None))
                self._drain()
        self.hits = self.calls.settle(self.hits, self._functions, self.source.used_elsewhere)
        return self._without_steps()

    def _without_steps(self) -> list[Hit]:
        """``stmt = text("..." + x)`` and ``session.execute(stmt)`` are one problem: keep the second."""
        passed = {
            (hit.rule.id, id(hit.function), step.line)
            for hit in self.hits
            for step in hit.steps[:-1]
            if step.label == "flows"
        }
        return [
            hit
            for hit in self.hits
            if not (hit.sink_name in {"text()", "sqlalchemy.text()"} and (hit.rule.id, id(hit.function), hit.steps[-1].line) in passed)
        ]

    def _drain(self) -> None:
        while self._queue:
            function, outer, owner = self._queue.pop(0)
            if id(function) in self._seen_functions:
                continue
            self._seen_functions.add(id(function))
            env = Env(outer)
            self.scope = replace(self.new_scope(FunctionInfo(function, outer, owner)), handler=self._handler_kind(function, owner))
            self._loops, self._handled = [], []
            self._bind_parameters(function, owner, env)
            if owner is not None:
                for key, value in owner.attributes.items():
                    env.set(key, value)
            self._guarded_block(function.body, env, f"{function.name}()", function.lineno)

    @staticmethod
    def new_scope(info: FunctionInfo) -> Scope:
        return Scope(info.node, "", info.owner is not None and info.owner.is_server)

    def _guarded_block(self, body: list[ast.stmt], env: Env, name: str, line: int) -> None:
        try:
            self.block(body, env)
        except RecursionError:
            self.failed_functions.append((name, line))

    def _read_options(self) -> set[str]:
        """Command line options that argparse itself limits to numbers, flags or fixed choices."""
        found: set[str] = set()
        for node in ast.walk(self.tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr != "add_argument":
                continue
            keywords = {keyword.arg: keyword.value for keyword in node.keywords}
            kind, action = keywords.get("type"), keywords.get("action")
            numeric = isinstance(kind, ast.Name) and kind.id in known.NUMBERS
            flag = isinstance(action, ast.Constant) and action.value in {"store_true", "store_false", "count"}
            if not (numeric or flag or "choices" in keywords):
                continue
            names = [arg.value for arg in node.args if isinstance(arg, ast.Constant) and isinstance(arg.value, str)]
            target = keywords.get("dest")
            if isinstance(target, ast.Constant):
                names = [str(target.value)]
            found.update(name.lstrip("-").replace("-", "_") for name in names)
        return found

    def _global_names(self) -> set[str]:
        return {name for node in ast.walk(self.tree) if isinstance(node, ast.Global) for name in node.names}

    # ----------------------------------------------------------------------
    # Functions and parameters
    # ----------------------------------------------------------------------

    def _handler_kind(self, function: ast.FunctionDef | ast.AsyncFunctionDef, owner: ClassInfo | None) -> str:
        """Who calls this function: a web framework that shows HTML ("html") or not ("json"), or an AI model ("tool")?"""
        for decorator in function.decorator_list:
            if self._is_route(decorator):
                if not self._json_framework:
                    return "html"
                return "html" if "HTMLResponse" in ast.dump(decorator) else "json"
        if owner is not None and owner.is_view and function.name in _HTTP_VERBS | {"dispatch_request"}:
            return "html" if not self._json_framework else "json"
        arguments = function.args.posonlyargs + function.args.args
        if owner is None and arguments and self.imports.uses("django"):
            if arguments[0].arg in self.rules.sources.python.request_objects:
                return "html"
        if owner is not None and owner.is_tool and function.name in {"_run", "_arun"}:
            return "tool"
        if any(self._decorator_name(decorator) in self.rules.sources.python.tool_decorators for decorator in function.decorator_list):
            return "tool"
        return ""

    def _decorator_name(self, decorator: ast.expr) -> str:
        """``tool`` for ``@tool``, ``@mcp.tool`` and ``@mcp.tool("name")``."""
        name = self.name_of(decorator.func if isinstance(decorator, ast.Call) else decorator, Env())
        return name.rsplit(".", 1)[-1]

    def _is_route(self, decorator: ast.expr) -> bool:
        call = decorator if isinstance(decorator, ast.Call) else None
        name = self.name_of(call.func if call else decorator, Env())
        tail = name.rsplit(".", 1)[-1]
        if tail not in self.rules.sources.python.route_decorators:
            return False
        if tail in _HTTP_VERBS:  # @mock.patch("module.name") is not a route
            first = call.args[0] if call and call.args else None
            return isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value.startswith("/")
        return True

    def _converters(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, str]:
        """URL parameters the framework converts itself, as in ``/user/<int:uid>``."""
        found: dict[str, str] = {}
        for decorator in function.decorator_list:
            if isinstance(decorator, ast.Call) and self._is_route(decorator):
                for arg in decorator.args[:1]:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        for match in _ROUTE_CONVERTER.finditer(arg.value):
                            name = match["name"] or match["name2"]
                            found[name] = match["flask"] or match["star"] or ""
        return found

    def _option_types(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, str]:
        """Types that click checks itself, as in ``@click.argument("days", type=int)``."""
        found: dict[str, str] = {}
        for decorator in function.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            kind = next((keyword.value for keyword in decorator.keywords if keyword.arg == "type"), None)
            if kind is None or self.name_of(decorator.func, Env()).rsplit(".", 1)[-1] not in {"argument", "option"}:
                continue
            shown = ast.unparse(kind.func if isinstance(kind, ast.Call) else kind).rsplit(".", 1)[-1]
            for argument in decorator.args:
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                    found[argument.value.lstrip("-").replace("-", "_").lower()] = shown
        return found

    def _bind_parameters(self, function, owner: ClassInfo | None, env: Env) -> None:
        arguments = function.args
        positional = arguments.posonlyargs + arguments.args
        defaults = dict(zip([a.arg for a in reversed(positional)], reversed(arguments.defaults)))
        defaults.update({a.arg: d for a, d in zip(arguments.kwonlyargs, arguments.kw_defaults) if d is not None})
        converters, options = self._converters(function), self._option_types(function)
        everything = positional + arguments.kwonlyargs
        everything += [extra for extra in (arguments.vararg, arguments.kwarg) if extra is not None]
        config = self.rules.sources.python
        for index, argument in enumerate(everything):
            name = argument.arg
            if index == 0 and owner is not None and name in {"self", "cls", "mcs"}:
                env.set(name, Value(kind="self", link=Instance(owner)))
                continue
            annotated, limits = self._annotated(argument.annotation)
            annotation = self._annotation(annotated)
            if name in config.request_objects and not annotation or annotation == "Request":
                env.set(name, Value(kind="request", refs=("request",)))
                continue
            if annotation in config.injected_types:
                env.set(name, SAFE)
                continue
            default = defaults.get(name)
            if any(
                isinstance(node, ast.Call) and self.name_of(node.func, env).endswith(("Depends", "Security"))
                for node in [default, *limits]
            ):
                env.set(name, SAFE)
                continue
            annotated_name = self.name_of(annotated, Env()) if isinstance(annotated, (ast.Name, ast.Attribute)) else ""
            if annotated_name in known.OBJECTS or annotated_name == "tarfile.TarFile":
                env.set(name, Value(refs=(f"{known.SAME_OBJECT.get(annotated_name, annotated_name)}()",)))
                continue
            taint = self._parameter(function, argument, self.scope.handler)
            if annotation in config.upload_types and taint.kind == PARAM:
                taint = self._parameter(function, argument, "upload")
            converter = converters.get(name, "")
            if annotation in known.NUMERIC_TYPES or converter in _SAFE_CONVERTERS:
                taint = replace(taint, numeric=annotation in {"int", "float", ""} and converter in {"", "int", "float"})
                taint = taint.clear(self.rules.sanitized_by_call("int"), annotation or f"<{converter}:{name}>")
            option = options.get(name, "")
            if option in known.OPTION_NUMBERS:
                taint = replace(taint, numeric=True).clear(self.rules.sanitized_by_call("int"), f"type={option}")
            if annotation.startswith(("Literal", "typing.Literal")) or option == "Choice":
                taint = taint.clear(self.rules.guarded("allow_list"), "fixed choices")
            if any(isinstance(node, ast.Call) and any(k.arg in {"le", "lt"} for k in node.keywords) for node in [default, *limits]):
                taint = taint.clear(self.rules.guarded("range_check"), "declared limit")
            kind = "list" if argument is arguments.vararg else ("dict" if argument is arguments.kwarg else "")
            env.set(name, Value(taints=(taint,), kind=kind))

    @staticmethod
    def _annotated(node: ast.expr | None) -> tuple[ast.expr | None, list[ast.expr]]:
        """Split ``Annotated[int, Query(le=100)]`` into the type and what is declared about it."""
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Tuple) and node.slice.elts:
            if ast.unparse(node.value).rsplit(".", 1)[-1] == "Annotated":
                return node.slice.elts[0], node.slice.elts[1:]
        return node, []

    @staticmethod
    def _annotation(node: ast.expr | None) -> str:
        if node is None:
            return ""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        text = ast.unparse(node)
        for wrapper in ("Optional[", "typing.Optional["):
            if text.startswith(wrapper):
                text = text[len(wrapper) : -1]
        return text.removesuffix(" | None").rsplit(".", 1)[-1] if "[" not in text else text

    def _parameter(self, function, argument: ast.arg, caller: str) -> Taint:
        line = argument.lineno
        code = self.source.code(line)
        name = argument.arg
        if caller == "tool":
            step = Step(line, "source", code, f"{name} is chosen by the AI model that calls this tool")
            return Taint(SOURCE, name, f"The tool argument '{name}'", (step,), is_text=True)
        if caller == "upload":
            step = Step(line, "source", code, f"{name} is a file that a visitor uploads, and its name is part of it")
            return Taint(SOURCE, name, f"The uploaded file '{name}'", (step,))
        if caller:
            step = Step(line, "source", code, f"{name} comes from the request")
            return Taint(SOURCE, name, f"The URL parameter '{name}'", (step,), is_text=True)
        step = Step(line, "source", code, f"{name} is a parameter; what callers pass is not known")
        return Taint(PARAM, name, f"The parameter '{name}'", (step,))

    def _outside(self, what: str, line: int, origin: tuple[Taint, ...] = ()) -> Value:
        """A value from code the engine cannot see into."""
        phrase = what[0].upper() + what[1:]
        step = Step(line, "source", self.source.code(line), f"{what} is not known to the engine")
        return Value(taints=(Taint(OTHER, what, phrase, (step,)),))

    # ----------------------------------------------------------------------
    # Statements. A handler returns True when the code after it is not reached.
    # ----------------------------------------------------------------------

    def block(self, body: list[ast.stmt], env: Env) -> bool:
        for stmt in body:
            self.deadline.check()
            self.calls.statements += bool(self.calls.frames)
            self.stmt = stmt
            handler = self._statements.get(type(stmt))
            try:
                if handler is not None and handler(stmt, env):
                    return True
            except (ScanTimeout, RecursionError):
                raise
            except Exception:  # a mistake in the engine costs one statement, not the whole file
                log.exception("analysis of %r failed at line %d", self.source.path, stmt.lineno)
                self.failed_lines.add(stmt.lineno)
        return False

    def _assign(self, stmt: ast.Assign, env: Env) -> None:
        value = self.ev(stmt.value, env)
        for target in stmt.targets:
            self.bind(target, value, stmt, env)

    def _ann_assign(self, stmt: ast.AnnAssign, env: Env) -> None:
        if stmt.value is not None:
            self.bind(stmt.target, self.ev(stmt.value, env), stmt, env)

    def _aug_assign(self, stmt: ast.AugAssign, env: Env) -> None:
        current = self.ev(stmt.target, env)
        added = self.ev(stmt.value, env)
        if isinstance(stmt.op, ast.Add):
            value = self._concat([current, added], [stmt.target, stmt.value], None)
        elif isinstance(stmt.op, ast.Mod) and (current.text or current.built):
            value = self._percent(stmt.target, current, stmt.value, added, None)
        else:
            value = self._arithmetic(stmt.op, current, added, stmt.target)
        self.bind(stmt.target, value, stmt, env)

    def bind(self, target: ast.expr, value: Value, stmt: ast.AST, env: Env) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            elements = target.elts
            exact = value.items is not None and len(value.items) == len(elements)
            for index, element in enumerate(elements):
                if exact and not any(isinstance(e, ast.Starred) for e in elements):
                    part = value.items[index]
                else:
                    part = Value(taints=value.taints)
                inner = element.value if isinstance(element, ast.Starred) else element
                self.bind(inner, part, stmt, env)
            return
        value = self._moved(value, target, stmt)
        key = key_of(target)
        if key is not None:
            env.set(key, value)
        if isinstance(target, ast.Subscript):
            index = self.ev(target.slice, env)
            self._check_index(target, self.ev(target.value, env), index, env)
            self._put_inside(target.value, target.slice, value, env)
        elif isinstance(target, ast.Attribute) and key is None:
            self.ev(target.value, env)

    def _moved(self, value: Value, target: ast.expr, stmt: ast.AST) -> Value:
        """Add this assignment to the path of every taint."""
        if not value.taints:
            return value
        line = getattr(stmt, "lineno", 0)
        code = self.source.code(line)
        note = f"assigned to {ast.unparse(target)}" if not isinstance(target, ast.Starred) else ""
        return value.with_taints(taint.step(line, "flows", code, note) for taint in value.taints)

    def _put_inside(
        self, container: ast.expr, index: ast.expr | None, value: Value, env: Env, method: str = ""
    ) -> None:
        """``d[k] = v`` and ``items.append(v)``: the container now holds the value too."""
        key = key_of(container)
        if key is None:
            return
        old = env.get(key) or SAFE
        mapping = None
        if old.mapping is not None and isinstance(index, ast.Constant):
            kept = tuple((k, v) for k, v in old.mapping if k != index.value)
            mapping = (*kept, (index.value, value))
        derived = {k: v for k, v in env.vars.items() if k.startswith((key + "[", key + "."))}
        items, lead = None, merge_taints(old.lead, value.taints)
        if old.kind == "list" and method in {"append", "extend"}:  # command = ["ping"]; command.append(host)
            added = (value,) if method == "append" else value.items
            if old.items is not None and added is not None and len(old.items) + len(added) <= MAX_PARTS:
                items = (*old.items, *added)
            first = items[0] if items else old.items[0] if old.items else None
            lead = first.taints if first is not None else old.lead if old.items is None else value.taints
        env.vars[key] = Value(
            taints=merge_taints(old.taints, value.taints),
            lead=lead,
            text=(old.text + value.text)[:MAX_TEXT],
            built=old.built or value.built or old.kind == "list",
            kind=old.kind,
            items=items,
            mapping=mapping,
        )
        env.vars.update(derived)

    def _expression(self, stmt: ast.Expr, env: Env) -> bool:
        result = self.ev(stmt.value, env)
        call = stmt.value.value if isinstance(stmt.value, ast.Await) else stmt.value
        if result.kind == "never":
            return True
        if not isinstance(call, ast.Call):
            return False
        name = self.name_of(call.func, env)
        if name in known.STOPPERS:
            return True
        if name in known.VALIDATORS and call.args:  # raises an error unless the text is valid
            key = key_of(call.args[0])
            value = env.get(key) if key else None
            if value is not None and value.taints:
                rules = self.rules.sanitized_by_call(name)
                env.update(key, value.with_taints(t.clear(rules, name) for t in value.taints))
        return False

    def _return(self, stmt: ast.Return, env: Env) -> bool:
        value = self.ev(stmt.value, env) if stmt.value is not None else Value(const=None, kind="bool")
        if self.calls.frames:
            self.calls.leave(stmt, value, env)
        elif stmt.value is not None:
            self._check_return(stmt, value)
        return True

    def _raise(self, stmt: ast.Raise, env: Env) -> bool:
        for part in (stmt.exc, stmt.cause):
            if part is not None:
                self.ev(part, env)
        return True

    def _assert(self, stmt: ast.Assert, env: Env) -> None:
        self.ev(stmt.test, env)  # no refinement: "python -O" removes assert statements

    def _delete(self, stmt: ast.Delete, env: Env) -> None:
        for target in stmt.targets:
            key = key_of(target)
            if key is not None:
                env.vars.pop(key, None)

    def _if(self, stmt: ast.If, env: Env) -> bool:
        rest = env.copy()  # what holds when no test so far was true
        states: list[Env] = []  # branches from which the program goes on
        while True:
            test = self.ev(stmt.test, rest)
            if not test.is_const or test.const:  # the body of "if False:" never runs
                inside = rest.copy()
                refine(self, stmt.test, True, inside)
                if not self.block(stmt.body, inside):
                    states.append(inside)
                refine(self, stmt.test, False, rest)
            if len(stmt.orelse) != 1 or not isinstance(stmt.orelse[0], ast.If):
                break
            stmt = stmt.orelse[0]  # elif: a loop, so a long chain needs no deep recursion
        if not self.block(stmt.orelse, rest):
            states.append(rest)
        env.replace_with(states[0] if states else rest)
        for state in states[1:]:
            env.merge(state)
        return not states

    def _passes(self) -> range:
        return range(2 if len(self._loops) <= MAX_LOOP_DEPTH else 1)

    def _for(self, stmt: ast.For | ast.AsyncFor, env: Env) -> None:
        element = self._element(self.ev(stmt.iter, env), stmt.lineno)
        loop = _Loop()
        self._loops.append(loop)
        for _ in self._passes():
            inner = env.copy()
            self.bind(stmt.target, element, stmt, inner)
            if not self.block(stmt.body, inner):
                env.merge(inner)
            while loop.continues:
                env.merge(loop.continues.pop())
        self._loops.pop()
        self.block(stmt.orelse, env)
        for state in loop.breaks:
            env.merge(state)

    def _while(self, stmt: ast.While, env: Env) -> bool:
        test = self.ev(stmt.test, env)
        endless = test.is_const and bool(test.const)
        loop = _Loop()
        self._loops.append(loop)
        for _ in self._passes():
            inner = env.copy()
            refine(self, stmt.test, True, inner)
            if not self.block(stmt.body, inner):
                env.merge(inner)
            while loop.continues:
                env.merge(loop.continues.pop())
        self._loops.pop()
        if endless:
            if not loop.breaks:
                return True
            env.replace_with(loop.breaks[0])
            for state in loop.breaks[1:]:
                env.merge(state)
            return False
        refine(self, stmt.test, False, env)
        self.block(stmt.orelse, env)
        for state in loop.breaks:
            env.merge(state)
        return False

    def _break(self, stmt: ast.Break, env: Env) -> bool:
        if self._loops:
            self._loops[-1].breaks.append(env.copy())
        return True

    def _continue(self, stmt: ast.Continue, env: Env) -> bool:
        if self._loops:
            self._loops[-1].continues.append(env.copy())
        return True

    def _try(self, stmt: ast.Try, env: Env) -> bool:
        before = env.copy()
        caught: set[str] = set()
        for handler in stmt.handlers:
            kinds = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
            caught.update("Exception" if kind is None else self.name_of(kind, env) for kind in kinds)
        self._handled.append(caught)
        ends = self.block(stmt.body, env)
        self._handled.pop()
        after_body = env.copy()
        if not ends:
            ends = self.block(stmt.orelse, env)
        states = [] if ends else [env.copy()]
        for handler in stmt.handlers:
            inner = before.copy()
            inner.merge(after_body)
            if handler.name:
                inner.set(handler.name, SAFE)
            if not self.block(handler.body, inner):
                states.append(inner)
        if states:
            env.replace_with(states[0])
            for state in states[1:]:
                env.merge(state)
        return self.block(stmt.finalbody, env) or not states

    def _with(self, stmt: ast.With | ast.AsyncWith, env: Env) -> bool:
        for item in stmt.items:
            value = self.ev(item.context_expr, env)
            if item.optional_vars is not None:
                self.bind(item.optional_vars, value, stmt, env)
        return self.block(stmt.body, env)

    def _match(self, stmt: ast.Match, env: Env) -> bool:
        subject = self.ev(stmt.subject, env)
        key = key_of(stmt.subject)
        states: list[Env] = []
        open_ended = True
        for case in stmt.cases:
            inner = env.copy()
            taints = subject.taints
            if self._constant_pattern(case.pattern):  # the value equals one of our own constants
                rules = self.rules.guarded("allow_list")
                taints = tuple(taint.clear(rules, "match") for taint in taints)
                if key and taints:
                    inner.update(key, subject.with_taints(taints))
            for node in ast.walk(case.pattern):
                name = getattr(node, "name", None) or getattr(node, "rest", None)
                if isinstance(name, str):
                    inner.set(name, Value(taints=taints))
            if case.guard is not None:
                self.ev(case.guard, inner)
                refine(self, case.guard, True, inner)
            elif isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None:
                open_ended = False
            if not self.block(case.body, inner):
                states.append(inner)
        if open_ended:
            states.append(env.copy())
        if states:
            env.replace_with(states[0])
            for state in states[1:]:
                env.merge(state)
        return not states

    def _constant_pattern(self, pattern: ast.pattern) -> bool:
        if isinstance(pattern, ast.MatchOr):
            return all(self._constant_pattern(p) for p in pattern.patterns)
        if isinstance(pattern, ast.MatchAs):
            return pattern.pattern is not None and self._constant_pattern(pattern.pattern)
        return isinstance(pattern, (ast.MatchValue, ast.MatchSingleton))

    def _define(self, stmt: ast.FunctionDef | ast.AsyncFunctionDef, env: Env) -> None:
        self._function(stmt, env)

    def _function(self, stmt: ast.FunctionDef | ast.AsyncFunctionDef, env: Env, owner: ClassInfo | None = None) -> FunctionInfo:
        for node in [*stmt.decorator_list, *stmt.args.defaults, *[d for d in stmt.args.kw_defaults if d]]:
            self.ev(node, env)
        info = FunctionInfo(stmt, env, owner, owner is not None)
        env.set(stmt.name, Value(kind="function", refs=(f"local:{stmt.name}",), link=info))
        if not self.calls.frames:  # otherwise the function around it is walked again on its own
            self._functions.append(info)
            self._queue.append((stmt, env, owner))
        return info

    def _class(self, stmt: ast.ClassDef, env: Env) -> None:
        bases = [self.name_of(base, env) for base in stmt.bases]
        inherited = [ref for base in stmt.bases for ref in self.ev(base, env).refs]
        for node in stmt.decorator_list:
            self.ev(node, env)
        config = self.rules.sources.python
        tails = {base.rsplit(".", 1)[-1] for base in bases}
        info = ClassInfo(stmt.name, bool(tails & {*config.view_classes}), bool(tails & {*config.server_classes}), bool(tails & {*config.tool_classes}))
        info.fields = read_fields(stmt)
        parents = [self.ev(base, env).link for base in stmt.bases]
        info.parents = [parent for parent in parents if isinstance(parent, ClassInfo)]
        info.foreign = any(not isinstance(parent, ClassInfo) for parent in parents)
        inner = Env(env)
        for child in stmt.body:
            self.stmt = child
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                static = any(self.name_of(d, env) == "staticmethod" for d in child.decorator_list)
                method = self._function(child, inner, None if static else info)
                method.env = env
                info.methods[child.name] = method
                if not self.calls.frames:
                    self._queue[-1] = (child, env, method.owner)
            else:
                self.block([child], inner)
        for name, value in inner.vars.items():
            if "." not in name and "[" not in name and value.kind != "function":
                info.attributes[f"self.{name}"] = info.attributes[f"cls.{name}"] = value
                env.set(f"{stmt.name}.{name}", value)
        self._constant_attributes(stmt, info)
        env.vars[stmt.name] = Value(kind="class", refs=(stmt.name, *bases, *inherited), link=info)

    def _constant_attributes(self, stmt: ast.ClassDef, info: ClassInfo) -> None:
        """``self.base = "/srv/files"`` set once in the class is a constant everywhere."""
        assigned: dict[str, list[ast.expr]] = {}
        for node in ast.walk(stmt):
            targets: list[ast.expr] = []
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                targets = [node.target]
            for target in targets:
                if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
                    assigned.setdefault(target.attr, []).append(node.value)
        for name, values in assigned.items():
            if len(values) == 1 and isinstance(values[0], ast.Constant):
                info.attributes[f"self.{name}"] = self._constant(values[0], Env())
            else:
                info.attributes.pop(f"self.{name}", None)

    # ----------------------------------------------------------------------
    # Expressions
    # ----------------------------------------------------------------------

    def ev(self, node: ast.AST, env: Env) -> Value:
        self.deadline.check()
        handler = self._expressions.get(type(node))
        return handler(node, env) if handler is not None else SAFE

    def _constant(self, node: ast.Constant, env: Env) -> Value:
        value = node.value
        if isinstance(value, str):
            return Value(const=value, text=value[:MAX_TEXT], parts=(Part(value, node),), origin=node)
        if isinstance(value, bool) or value is None:
            return Value(const=value, kind="bool")
        return Value(const=value, kind="num" if isinstance(value, (int, float)) else "")

    def _loaded(self, value: Value, node: ast.expr) -> Value:
        """Reading a variable. A built string keeps its pieces; anything else is one piece."""
        if value.built:
            return value
        if value.taints:
            return replace(value, parts=(Part(None, node, value.taints),), origin=None)
        if isinstance(value.const, str):
            return replace(value, parts=(Part(value.const, node),), origin=None)
        return value

    def _name(self, node: ast.Name, env: Env) -> Value:
        value = env.get(node.id)
        if value is not None:
            return self._loaded(value, node)
        return self._global(node, self.imports.resolve(node.id), node.id in self.imports.names)

    def _global(self, node: ast.expr, full: str, imported: bool) -> Value:
        """A name that is not a variable of this file: imported, built in or unknown."""
        source = self.rules.source_attribute(full)
        if source is not None:
            return self._input(node, source)
        last = full.rsplit(".", 1)[-1]
        root = full.split(".", 1)[0]
        if not last or not last.lstrip("_")[:1].islower() or last.startswith("__"):
            return Value(refs=(full,))  # CONSTANTS and Classes by naming convention
        if full in known.BUILTINS or root in sys.stdlib_module_names or full in self.imports.modules:
            return Value(refs=(full,))
        what = f"the imported name {last}" if imported else f"the name {full}"
        return replace(self._outside(what, node.lineno), refs=(full,), parts=(), kind="imported" if imported else "")

    def _input(self, node: ast.expr, pattern_name: str, kind: str = "", is_text: bool = False) -> Value:
        """A read of outside data: the start of an attack path."""
        line = node.lineno
        shown = pattern_name.removeprefix("*.")
        local = matches_any(pattern_name.removesuffix("()"), self.rules.sources.python.local)
        step = Step(line, "source", self.source.code(line), f"input enters through {shown}")
        taint = Taint(SOURCE, shown, f"Input from {shown}", (step,), local=local, is_text=is_text)
        return Value(taints=(taint,), parts=(Part(None, node, (taint,)),), kind=kind)

    def _inside_archive(self, line: int) -> Value:
        """The entries of an archive, or their names. Whoever made the archive chose them."""
        step = Step(line, "source", self.source.code(line), "the names inside an archive can be anything, such as ../../file")
        return Value(taints=(Taint(SOURCE, "the archive", "A name inside the archive", (step,), local=True, is_text=True),))

    def _attribute(self, node: ast.Attribute, env: Env) -> Value:
        key = key_of(node)
        if key is not None:
            value = env.get(key)
            if value is not None:
                return self._loaded(value, node)
        if self.scope.in_server and key in self.rules.sources.python.server_attributes:
            return self._input(node, key)
        full = self.name_of(node, env)
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        variable = env.get(root.id) if isinstance(root, ast.Name) else None
        if variable is None or variable.kind in {"request", "self"}:
            if matches_any(full, self.rules.sources.python.safe_attributes):
                return SAFE
            source = self.rules.source_attribute(full)
            if source is not None:
                return self._input(node, source)
        if variable is None and isinstance(root, ast.Name):
            return self._global(node, full, root.id in self.imports.names)
        base = self.ev(node.value, env)
        if isinstance(base.link, Instance) and (found := self._member(base, node)) is not None:
            return found
        if base.taints:
            taints = base.taints
            if node.attr in self._safe_options and all(taint.name.endswith("parse_args()") for taint in taints):
                return SAFE
            if base.kind == "path" and node.attr in {"name", "stem", "suffix"}:
                rules = self.rules.sanitized_by_call("os.path.basename")
                taints = tuple(taint.clear(rules, f".{node.attr}") for taint in taints)
            if node.attr in {"hostname", "netloc"}:
                taints = tuple(replace(taint, part="host") for taint in taints)
            kind = "path" if base.kind == "path" and node.attr == "parent" else ""
            return Value(taints=taints, parts=(Part(None, node, taints),), kind=kind)
        if base.kind == "self" and node.attr == "REQUEST":  # Zope
            return Value(kind="request", refs=("request",))
        if base.kind in {"self", "request"} and node.attr.lstrip("_")[:1].islower():
            what = f"the attribute {ast.unparse(node)}"
            value = self._outside(what, node.lineno)
            return replace(value, parts=(Part(None, node, value.taints),))
        return Value(refs=(full,), kind="path" if base.kind == "path" and node.attr == "parent" else "")

    def _member(self, base: Value, node: ast.Attribute) -> Value | None:
        """An attribute of an object whose class is in this file."""
        assert isinstance(base.link, Instance)
        method = base.link.info.method(node.attr)
        if method is not None and method.is_property:
            return self.calls.read_property(method, base.link, node)
        if base.kind == "self":
            return None  # the attributes of the own object are variables of the scope
        value = base.link.get(node.attr)
        if value is not None:
            return self._loaded(value, node)
        what = f"the attribute {ast.unparse(node)}"
        return self._outside(what, node.lineno) if node.attr[:1].islower() else SAFE

    def _subscript(self, node: ast.Subscript, env: Env) -> Value:
        key = key_of(node)
        if key is not None:
            value = env.get(key)
            if value is not None:
                return self._loaded(value, node)
        base = self.ev(node.value, env)
        if isinstance(node.slice, ast.Slice):
            for bound in (node.slice.lower, node.slice.upper, node.slice.step):
                if bound is not None:
                    self.ev(bound, env)
            return Value(taints=base.taints, parts=(Part(None, node, base.taints),), kind=base.kind)
        index = self.ev(node.slice, env)
        self._check_index(node, base, index, env)
        if base.mapping is not None:
            found = base.lookup(index.const) if index.is_const else None
            if found is not None:
                return self._loaded(found, node)
            # Looking a value up in a fixed table is an allow-list.
            return self._any_of([value for _, value in base.mapping], node)
        if base.items is not None:
            if isinstance(index.const, int) and -len(base.items) <= index.const < len(base.items):
                return self._loaded(base.items[index.const], node)
            return self._any_of(list(base.items), node)
        if not base.taints:
            return SAFE
        text = base.kind != "json" and all(t.is_text or t.kind == SOURCE for t in base.taints)
        taints = tuple(replace(t, numeric=False, is_text=text) for t in base.taints)
        return Value(taints=taints, parts=(Part(None, node, taints),))

    def _any_of(self, values: list[Value], node: ast.expr) -> Value:
        taints = merge_taints(*[value.taints for value in values])
        text = "" if taints else "\n".join(value.text for value in values)[:MAX_TEXT]
        return Value(taints=taints, parts=(Part(None, node, taints),) if taints else (), text=text)

    def _element(self, iterable: Value, line: int) -> Value:
        """What a loop variable holds."""
        if iterable.kind == "enumerate" and iterable.items:
            return Value(items=(SAFE, iterable.items[0]), kind="tuple", taints=iterable.items[0].taints)
        if iterable.kind == "paths":
            return replace(iterable, kind="path")
        if iterable.refs and iterable.refs[0] in self.rules.sources.python.archives:
            return self._inside_archive(line)
        if iterable.items is not None and iterable.items:
            result = iterable.items[0]
            for item in iterable.items[1:]:
                result = join_values(result, item)
            return result
        if iterable.mapping is not None:
            return SAFE
        return Value(taints=tuple(replace(t, numeric=False) for t in iterable.taints), text=iterable.text)

    # -- building strings --------------------------------------------------

    def _binary(self, node: ast.BinOp, env: Env) -> Value:
        if isinstance(node.op, ast.Add):
            operands: list[ast.expr] = []
            current: ast.expr = node
            while isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
                operands.append(current.right)
                current = current.left
            operands.append(current)
            operands.reverse()
            return self._concat([self.ev(operand, env) for operand in operands], operands, node)
        left, right = self.ev(node.left, env), self.ev(node.right, env)
        if left.kind == "markup":
            return self._escaped([left, right])
        if isinstance(node.op, ast.Mod) and self._is_text(left, node.left):
            return self._percent(node.left, left, node.right, right, node)
        if isinstance(node.op, ast.Mult):
            self._check_repeat(node, left, right)
        if isinstance(node.op, ast.Div) and self._is_path(left, right):
            return self._join_path([left, right], [node.left, node.right], node)
        return self._arithmetic(node.op, left, right, node)

    @staticmethod
    def _is_text(value: Value, node: ast.expr) -> bool:
        if value.kind in {"num", "bool"} or any(t.numeric for t in value.taints):
            return False
        return bool(value.text) or value.built or isinstance(node, (ast.JoinedStr,)) or not value.kind and not value.taints

    @staticmethod
    def _is_path(left: Value, right: Value) -> bool:
        if "path" in (left.kind, right.kind):
            return True
        numeric = left.kind == "num" or right.kind == "num" or any(t.numeric for t in left.taints + right.taints)
        return not numeric and (isinstance(right.const, str) or right.built or any(t.is_text for t in right.taints))

    def _arithmetic(self, operator: ast.operator, left: Value, right: Value, node: ast.AST) -> Value:
        if left.is_const and right.is_const and left.kind == right.kind == "num":
            return Value(kind="num")
        taints = merge_taints(left.taints, right.taints)
        if isinstance(operator, ast.Mult) and (left.text or right.text or "list" in (left.kind, right.kind)):
            sequence = left if (left.text or left.kind == "list") else right
            return Value(taints=sequence.taints, text=sequence.text, kind=sequence.kind, built=bool(sequence.taints))
        if not isinstance(operator, (ast.Mult, ast.BitOr, ast.BitAnd)):
            injection = self.rules.sanitized_by_call("int")
            taints = tuple(taint.clear(injection, "arithmetic") for taint in taints)
        if isinstance(operator, ast.Mod):  # x % len(items) is always inside the list
            limits = self.rules.guarded("range_check")
            taints = tuple(taint.clear(limits, "modulo") for taint in taints)
        return Value(taints=taints, kind="num" if left.kind == "num" or right.kind == "num" else "")

    def _concat(self, values: list[Value], nodes: list[ast.expr], origin: ast.expr | None) -> Value:
        """Join pieces with ``+``."""
        if any(value.kind == "markup" for value in values):
            return self._escaped(values)
        if all(isinstance(value.const, str) for value in values):
            text = "".join(value.const for value in values)
            if len(text) <= MAX_TEXT:
                return Value(const=text, text=text, parts=(Part(text, origin),), origin=origin)
        taints = merge_taints(*[value.taints for value in values])
        if any(value.kind == "num" or any(t.numeric for t in value.taints) for value in values):
            return Value(taints=taints, kind="num")
        if any(value.kind == "list" for value in values):
            first = values[0].items
            rest = Value(taints=merge_taints(*[value.taints for value in values[1:]]))
            items = (*first, rest) if first else None
            return Value(taints=taints, items=items, kind="list", lead=values[0].taints, built=bool(taints))
        parts: list[Part] = []
        for value, node in zip(values, nodes):
            parts.extend(value.parts or (Part(None, node, value.taints),))
        lead = values[0].lead if values[0].built else values[0].taints
        text = "".join(value.text for value in values)[:MAX_TEXT]
        known_parts = tuple(parts) if len(parts) <= MAX_PARTS else ()
        return Value(taints=taints, lead=lead, text=text, built=True, parts=known_parts, origin=origin)

    def _escaped(self, values: list[Value]) -> Value:
        """Markup objects escape plain text that is joined to them."""
        rules = self.rules.sanitized_by_call("markupsafe.escape")
        taints = [
            taint if value.kind == "markup" else taint.clear(rules, "Markup") for value in values for taint in value.taints
        ]
        return Value(taints=merge_taints(taints), text="".join(v.text for v in values)[:MAX_TEXT], kind="markup")

    def _from_parts(self, parts: list[Part], origin: ast.expr | None) -> Value:
        if all(part.text is not None for part in parts):
            text = "".join(part.text or "" for part in parts)
            return Value(const=text, text=text[:MAX_TEXT], parts=(Part(text, origin),), origin=origin)
        first = next((part for part in parts if part.text != ""), None)
        return Value(
            taints=merge_taints(*[part.taints for part in parts]),
            lead=first.taints if first is not None else (),
            text="".join(part.text or "" for part in parts)[:MAX_TEXT],
            built=True,
            parts=tuple(parts) if len(parts) <= MAX_PARTS else (),
            origin=origin,
        )

    def _f_string(self, node: ast.JoinedStr, env: Env) -> Value:
        parts: list[Part] = []
        for piece in node.values:
            if isinstance(piece, ast.Constant):
                parts.append(Part(str(piece.value), None))
            else:
                parts.extend(self._formatted(piece, env).parts)
        return self._from_parts(parts, node) if parts else Value(const="", origin=node)

    def _formatted(self, node: ast.FormattedValue, env: Env) -> Value:
        value = self.ev(node.value, env)
        taints, plain = value.taints, node.conversion == -1 and node.format_spec is None
        if node.format_spec is not None:
            spec = self.ev(node.format_spec, env)
            taints = merge_taints(taints, spec.taints)
            if isinstance(spec.const, str) and _NUMERIC_FORMAT.search(spec.const):
                taints = self._as_number(taints)
        if plain and value.parts and (value.built or value.is_const):
            return Value(taints=taints, parts=value.parts)
        if value.is_const and plain:
            return Value(parts=(Part(str(value.const), node.value),))
        return Value(taints=taints, parts=(Part(None, node.value, taints, plain),))

    def _as_number(self, taints: tuple[Taint, ...]) -> tuple[Taint, ...]:
        rules = self.rules.sanitized_by_call("int")
        return tuple(taint.clear(rules, "numeric format") for taint in taints)

    def _percent(
        self, left_node: ast.expr, left: Value, right_node: ast.expr, right: Value, origin: ast.expr | None
    ) -> Value:
        """``"... %s" % value`` with one value, a tuple or a dict."""
        fallback = Value(
            taints=merge_taints(left.taints, right.taints), text=left.text, built=True, lead=left.taints, origin=origin
        )
        if not isinstance(left.const, str):
            return fallback
        if isinstance(right_node, ast.Tuple) and right.items is not None:
            queue = list(zip(right_node.elts, right.items))
        else:
            queue = [(right_node, right)]
        named: dict[str, tuple[ast.expr, Value]] = {}
        if isinstance(right_node, ast.Dict) and right.mapping is not None:
            named = {
                key.value: (value, found)
                for key, value, (_, found) in zip(right_node.keys, right_node.values, right.mapping)
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            }
        parts: list[Part] = []
        position = 0
        for match in _PERCENT.finditer(left.const):
            parts.append(Part(left.const[position : match.start()], None))
            position = match.end()
            if match["type"] == "%":
                parts.append(Part("%", None))
                continue
            if match["key"] is not None:
                entry = named.get(match["key"])
            else:
                entry = queue.pop(0) if queue else None
            if entry is None:
                return fallback
            parts.extend(self._piece(entry, plain=match.group() == "%s" or match["key"] is not None and match["type"] == "s", numeric=match["type"] not in "sra"))
        parts.append(Part(left.const[position:], None))
        return self._from_parts([p for p in parts if p.text != ""] or [Part("", None)], origin)

    def _piece(self, entry: tuple[ast.expr, Value], plain: bool, numeric: bool) -> tuple[Part, ...]:
        node, value = entry
        taints = self._as_number(value.taints) if numeric else value.taints
        if plain and value.parts and (value.built or value.is_const):
            return value.parts
        if value.is_const and plain:
            return (Part(str(value.const), node),)
        return (Part(None, node, taints, plain),)

    def _format_method(self, call: Call, template: str, node: ast.Call) -> Value:
        """``"... {} {name}".format(a, name=b)``"""
        everything = merge_taints(*[v.taints for v in call.args], *[v.taints for v in call.kwargs.values()])
        fallback = Value(taints=everything, text=template[:MAX_TEXT], built=True, origin=node)
        if call.starred or None in call.kwargs:
            return fallback
        parts: list[Part] = []
        automatic = 0
        try:
            pieces = list(string.Formatter().parse(template))
        except ValueError:
            return fallback
        for literal, name, spec, conversion in pieces:
            if literal:
                parts.append(Part(literal, None))
            if name is None:
                continue
            if name == "":
                name, automatic = str(automatic), automatic + 1
            if name.isdigit() and int(name) < len(call.args):
                entry = (node.args[int(name)], call.args[int(name)])
            elif name in call.kwargs:
                entry = (next(k.value for k in node.keywords if k.arg == name), call.kwargs[name])
            else:
                return fallback
            numeric = bool(spec) and bool(_NUMERIC_FORMAT.search(spec))
            parts.extend(self._piece(entry, plain=not spec and not conversion, numeric=numeric))
        return self._from_parts(parts or [Part("", None)], node)

    def _join_path(self, values: list[Value], nodes: list[ast.expr], origin: ast.expr) -> Value:
        parts: list[Part] = []
        for value, node in zip(values, nodes):
            parts.append(Part(value.const if isinstance(value.const, str) else None, node, value.taints))
        first = values[0]
        return Value(
            taints=merge_taints(*[value.taints for value in values]),
            lead=first.lead if first.built and first.kind == "path" else first.taints,
            text="/".join(value.text for value in values)[:MAX_TEXT],
            built=len(values) > 1,
            parts=tuple(parts),
            kind="path",
            origin=origin,
        )

    # -- other expressions -------------------------------------------------

    def _bool(self, node: ast.BoolOp, env: Env) -> Value:
        inner = env.copy()
        result: Value | None = None
        for operand in node.values:
            value = self.ev(operand, inner)
            result = value if result is None else join_values(result, value)
            refine(self, operand, isinstance(node.op, ast.And), inner)
        result = result or SAFE
        if result.taints and not result.built:
            result = replace(result, parts=(Part(None, node, result.taints),), origin=None)
        return result

    def _compare(self, node: ast.Compare, env: Env) -> Value:
        for operand in (node.left, *node.comparators):
            self.ev(operand, env)
        return Value(kind="bool")

    def _unary(self, node: ast.UnaryOp, env: Env) -> Value:
        value = self.ev(node.operand, env)
        if isinstance(node.op, ast.Not):
            return Value(const=not value.const if value.is_const else UNKNOWN, kind="bool")
        if isinstance(node.op, ast.USub) and isinstance(value.const, (int, float)):
            return Value(const=-value.const, kind="num")
        return Value(taints=value.taints, kind=value.kind)

    def _if_expression(self, node: ast.IfExp, env: Env) -> Value:
        self.ev(node.test, env)
        yes, no = env.copy(), env.copy()
        refine(self, node.test, True, yes)
        refine(self, node.test, False, no)
        result = join_values(self.ev(node.body, yes), self.ev(node.orelse, no))
        if result.taints and not result.built:
            result = replace(result, parts=(Part(None, node, result.taints),), origin=None)
        return result

    def _sequence(self, node: ast.List | ast.Tuple | ast.Set, env: Env) -> Value:
        items = tuple(self.ev(element, env) for element in node.elts)
        kind = "tuple" if isinstance(node, ast.Tuple) else "list"
        starred = any(isinstance(element, ast.Starred) for element in node.elts)
        const = UNKNOWN
        return Value(
            taints=merge_taints(*[item.taints for item in items]),
            text="".join(item.text for item in items)[:MAX_TEXT],
            items=None if starred else items,
            kind=kind,
            const=const,
            origin=node,
        )

    def _dict(self, node: ast.Dict, env: Env) -> Value:
        values = [self.ev(value, env) for value in node.values]
        for key in node.keys:
            if key is not None:
                self.ev(key, env)
        exact = all(isinstance(key, ast.Constant) for key in node.keys)
        mapping = tuple((key.value, value) for key, value in zip(node.keys, values)) if exact else None
        return Value(taints=merge_taints(*[v.taints for v in values]), mapping=mapping, kind="dict")

    def _comprehension(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp, env: Env) -> Value:
        inner = self._loop_scope(node.generators, env)
        element = self.ev(node.elt, inner)
        taints = self._through(element.taints, node)
        return Value(taints=taints, text=element.text, built=element.built, kind="list")

    def _dict_comprehension(self, node: ast.DictComp, env: Env) -> Value:
        inner = self._loop_scope(node.generators, env)
        self.ev(node.key, inner)
        return Value(taints=self.ev(node.value, inner).taints, kind="dict")

    def _loop_scope(self, generators: list[ast.comprehension], env: Env) -> Env:
        inner = env.copy()
        for loop in generators:
            self.bind(loop.target, self._element(self.ev(loop.iter, inner), loop.iter.lineno), loop.iter, inner)
            for test in loop.ifs:
                self.ev(test, inner)
                refine(self, test, True, inner)
        return inner

    def _lambda(self, node: ast.Lambda, env: Env) -> Value:
        inner = Env(env)
        for argument in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            inner.set(argument.arg, Value(taints=(self._parameter(None, argument, ""),)))
        self.ev(node.body, inner)
        return Value(kind="function")

    def _inner(self, node: ast.Await | ast.Starred, env: Env) -> Value:
        return self.ev(node.value, env)

    def _yield(self, node: ast.Yield | ast.YieldFrom, env: Env) -> Value:
        value = self.ev(node.value, env) if node.value is not None else SAFE
        if self.calls.frames:
            self.calls.frames[-1].yields.append(self._element(value, node.lineno) if isinstance(node, ast.YieldFrom) else value)
        return SAFE

    def _walrus(self, node: ast.NamedExpr, env: Env) -> Value:
        value = self.ev(node.value, env)
        self.bind(node.target, value, node, env)
        return self._loaded(env.get(node.target.id) or value, node.target)

    def _through(self, taints: tuple[Taint, ...], node: ast.AST) -> tuple[Taint, ...]:
        return taints

    # ----------------------------------------------------------------------
    # Calls
    # ----------------------------------------------------------------------

    def name_of(self, node: ast.AST, env: Env) -> str:
        """The full dotted name of an expression, with import aliases resolved."""
        if isinstance(node, ast.Name):
            value = env.get(node.id)
            if value is not None:
                return value.refs[0] if value.refs and value.kind != "class" else node.id
            return self.imports.resolve(node.id)
        if isinstance(node, ast.Attribute):
            stored = env.get(key_of(node) or "")
            if stored is not None and stored.refs and stored.refs[0].removesuffix("()") in known.OBJECTS:
                return stored.refs[0]  # self.client = requests.Session()
            return f"{self.name_of(node.value, env)}.{node.attr}"
        if isinstance(node, ast.Call):
            return self.name_of(node.func, env) + "()"
        if isinstance(node, ast.Subscript):
            return self.name_of(node.value, env) + "[]"
        return "?"

    def _call(self, node: ast.Call, env: Env) -> Value:
        full = self.name_of(node.func, env)
        local = isinstance(node.func, ast.Name) and full.startswith("local:")
        name = full.replace("local:", "")
        receiver, receiver_text = None, ""
        if isinstance(node.func, ast.Attribute):
            receiver = self.ev(node.func.value, env)
            receiver_text = name.rsplit(".", 1)[0]
        elif not isinstance(node.func, ast.Name):
            self.ev(node.func, env)
        call = self._read(node, name, local, receiver, receiver_text, env)
        before = len(self.hits)
        if not local:
            for entry in self.rules.call_sinks(Language.PYTHON, name):
                self._check_call(entry, call, env)
        reported = {hit.rule.id for hit in self.hits[before:]}
        start = len(self.hits)
        result = self._result(call, env)
        if reported:  # db.execute(text) of a class in this file: the call was already reported
            self.hits[start:] = [hit for hit in self.hits[start:] if hit.rule.id not in reported]
        return result

    def read_call(self, node: ast.Call, env: Env, receiver: Value | None) -> Call:
        full = self.name_of(node.func, env)
        return self._read(node, full.replace("local:", ""), full.startswith("local:"), receiver, "", env)

    def _read(self, node: ast.Call, name: str, local: bool, receiver: Value | None, receiver_text: str, env: Env) -> Call:
        return Call(
            node=node,
            name=name,
            args=[self.ev(argument, env) for argument in node.args],
            kwargs={keyword.arg: self.ev(keyword.value, env) for keyword in node.keywords},
            receiver=receiver,
            receiver_text=receiver_text,
            local=local,
            starred=any(isinstance(argument, ast.Starred) for argument in node.args),
        )

    def _result(self, call: Call, env: Env) -> Value:
        """What a call returns, as far as the engine can tell."""
        node, name = call.node, call.name
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        receiver = call.receiver
        variable = env.get(node.func.id) if isinstance(node.func, ast.Name) else None

        if not call.local and (variable is None or variable.refs):
            source = self.rules.source_call(name)
            request = env.get(key_of(node.func.value) or "") if method else None
            any_object = source is not None and source.startswith("*.")
            if source is not None and (any_object or request is None or request.kind in {"request", "self"}):
                kind = "json" if name.endswith((".get_json", ".json")) else ""
                return self._input(node, source + "()", kind, is_text=kind == "")

        if name in self.rules.sources.python.archive_names:
            return self._inside_archive(node.lineno)
        if name in _CLOSING and call.args:
            return call.args[0]

        arguments = merge_taints(*[value.taints for value in call.args], *[v.taints for v in call.kwargs.values()])
        carried = merge_taints(receiver.taints if receiver else (), arguments)

        sanitized = self.rules.sanitized_by_call(name)
        if sanitized:
            taints = tuple(taint.clear(sanitized, name) for taint in carried)
            if name in known.NUMBERS:
                taints = tuple(replace(taint, numeric=True) for taint in taints)
            kind = "num" if name in known.NUMBERS or name in {"len", "bool"} else ""
            return Value(taints=() if name == "len" else taints, parts=(Part(None, node, taints),), kind=kind)

        followed = self.calls.call(call, env)
        if followed is not None:
            return self._loaded(followed, node)

        if name in {"os.path.join", "posixpath.join", "ntpath.join"} and call.args and not call.starred:
            return self._join_path(call.args, node.args, node)
        if name in known.SELF_ESCAPING:
            return Value(taints=arguments, text=call.args[0].text if call.args else "", kind="markup")
        if name in known.PATH_TYPES:
            if len(call.args) == 1:
                inner = call.args[0]
                return replace(inner, kind="path", const=UNKNOWN, origin=node, parts=inner.parts or (Part(None, node, inner.taints),))
            return self._join_path(call.args, node.args, node) if call.args else Value(kind="path")
        if name in known.NORMALIZERS and call.args:
            inner = call.args[0]
            taints = tuple(replace(taint, normalized=True) for taint in inner.taints)
            return replace(inner, taints=taints, const=UNKNOWN, kind="path", refs=inner.refs if taints else FOLDER)
        if name == "re.compile" and call.args:
            text = call.args[0].const
            return Value(kind="regex", text=text) if isinstance(text, str) else SAFE
        if name == "re.sub" and len(call.args) >= 3:
            return self._substitute(call)
        if name == "enumerate" and call.args:
            return Value(taints=call.args[0].taints, items=(self._element(call.args[0], node.lineno),), kind="enumerate")
        if name in {"open", "io.open", "codecs.open"} and not call.local:
            path = call.args[0] if call.args else SAFE
            return Value(kind="file", text="const" if path.is_const or path.is_safe else "", refs=("open file",))

        if name in known.OWN_DATA:
            return Value(kind="own data")
        if method in _QUERY_METHODS and (receiver is None or receiver.kind != "imported"):  # stored data, not the query itself
            rows = self._outside(f"the rows that {method}() returns", node.lineno)
            return replace(rows, parts=(Part(None, node, rows.taints),), kind="rows")
        if name.endswith("Response"):  # a response object; what it contains was checked at this call
            return Value(kind="response")

        if method:
            result = self._method(call, method, receiver or SAFE, arguments, env)
            if result is not None:
                return result

        if name in known.HARMLESS or name.split(".", 1)[0] in known.HARMLESS_MODULES:
            kind = "response" if name.rsplit(".", 1)[-1] in {"jsonify", "render_template", "redirect", "render"} else ""
            return Value(kind=kind)
        if name in known.PASS_THROUGH:
            kind = {"list": "list", "dict": "dict", "json.loads": "json"}.get(name, "")
            built = any(value.built for value in call.args)
            text = "".join(value.text for value in call.args)[:MAX_TEXT]
            taints = tuple(replace(t, is_text=name in {"str", "repr"} or t.is_text) for t in carried)
            single = call.args[0] if len(call.args) == 1 else SAFE
            return Value(
                taints=taints,
                lead=single.lead if name in {"str", "os.fspath"} else (),
                parts=(Part(None, node, taints),),
                text=text,
                built=built,
                kind=kind,
                passed=single.passed,
            )
        result = self._unknown_call(call, name, carried)
        if name.startswith("lxml.etree.") and name.endswith("XMLParser") and not {"resolve_entities", "load_dtd", None} & {*call.kwargs}:
            return replace(result, refs=(known.DEFAULT_PARSER,))
        return replace(result, refs=(f"{known.SAME_OBJECT.get(name, name)}()",)) if name in known.OBJECTS else result

    def _unknown_call(self, call: Call, name: str, carried: tuple[Taint, ...]) -> Value:
        """The engine does not look into other functions, so it says so instead of guessing."""
        shown = name.replace("[]", "").removesuffix("()")
        if len(shown) > 60:
            shown = "…" + shown[-58:]
        line = call.node.lineno
        traced = [taint for taint in carried if taint.kind == SOURCE]
        if traced:
            note = f"passes through {shown}(), which is not analysed"
            code = self.source.code(line)
            taints = tuple(
                replace(
                    taint.step(line, "flows", code, note),
                    kind=OTHER,
                    name=f"{shown}()",
                    phrase=f"The result of {shown}(), which received {taint.phrase[0].lower() + taint.phrase[1:]},",
                    numeric=False,
                    is_text=False,
                )
                for taint in traced
            )
            return Value(taints=taints, parts=(Part(None, call.node, taints),))
        root = name.split(".", 1)[0].removesuffix("()")
        constant_input = not carried and (call.args or call.kwargs or call.receiver is not None)
        if root in sys.stdlib_module_names and constant_input:
            return SAFE
        value = self._outside(f"the result of {shown}()", line)
        return replace(value, parts=(Part(None, call.node, value.taints),))

    def _method(
        self, call: Call, method: str, receiver: Value, arguments: tuple[Taint, ...], env: Env
    ) -> Value | None:
        node = call.node
        if receiver.kind == "imported":
            return None  # a function of an imported module, not a method of some data
        if receiver.refs and receiver.refs[0].removesuffix("()") in known.OBJECTS:
            return None  # the answer of a web request, not the address that was asked for
        if receiver.kind == "markup":
            return self._escaped([receiver, Value(taints=arguments)])
        if method == "format" and (receiver.text or receiver.built or receiver.is_const):
            if isinstance(receiver.const, str):
                return self._format_method(call, receiver.const, node)
            taints = merge_taints(receiver.taints, arguments)
            return Value(taints=taints, text=receiver.text, built=True, lead=receiver.lead, origin=node)
        separator = isinstance(receiver.const, str) or bool(receiver.refs) or bool(receiver.taints)
        if method == "join" and separator and len(call.args) == 1:
            pieces = call.args[0]
            if not pieces.taints and not receiver.taints:
                return Value(text=pieces.text)
            text = (receiver.text + pieces.text)[:MAX_TEXT]
            return Value(taints=merge_taints(pieces.taints, receiver.taints), text=text, built=True, origin=node)
        if method in known.MUTATORS and node.args and isinstance(node.func, ast.Attribute):
            for value in call.args:
                if value.taints or value.text:
                    self._put_inside(node.func.value, None, self._moved(value, node.func.value, node), env, method)
            if method != "setdefault":
                return SAFE
        if method in known.NORMALIZING_METHODS and (receiver.kind == "path" or not node.args):
            taints = tuple(replace(taint, normalized=True) for taint in receiver.taints)
            return replace(receiver, taints=taints, kind="path", refs=receiver.refs if taints else FOLDER)
        if method == "joinpath":
            return self._join_path([receiver, *call.args], [node.func.value, *node.args], node)
        if method in known.LISTING_METHODS and receiver.kind == "path":
            return replace(receiver, kind="paths", parts=(), origin=None)
        if method == "relative_to" and node.args and isinstance(node.func, ast.Attribute):
            contained(self, node.func.value, env)  # raises an error when the path is outside
            return SAFE
        if method in known.HARMLESS_METHODS:
            return SAFE
        if receiver.kind == "file":
            if method in {"read", "readline", "readlines"}:
                return self._outside("the contents of a file", node.lineno)
            return SAFE
        if method == "get" and receiver.mapping is not None:
            key = call.args[0] if call.args else SAFE
            found = receiver.lookup(key.const) if key.is_const else None
            values = [found] if found is not None else [value for _, value in receiver.mapping]
            return self._any_of([*values, *call.args[1:]], node)
        if receiver.taints:
            taints = merge_taints(receiver.taints, arguments)
            if any(isinstance(kw.value, ast.Name) and kw.arg == "type" and kw.value.id in known.NUMBERS for kw in node.keywords):
                rules = self.rules.sanitized_by_call("int")
                taints = tuple(replace(t.clear(rules, "type=int"), numeric=True) for t in taints)
                return Value(taints=taints, parts=(Part(None, node, taints),), kind="num")
            certain = method != "get" or len(call.args) > 1 and isinstance(call.args[1].const, str)
            text = receiver.kind != "json" and certain
            taints = tuple(replace(t, is_text=text and (t.kind == SOURCE or t.is_text)) for t in taints)
            keeps_shape = method in {"strip", "lower", "upper", "encode", "decode", "replace", "expandtabs"}
            built = receiver.built and keeps_shape or method == "replace" and bool(arguments)
            text_value = receiver.text if keeps_shape else ""
            passed = receiver.passed if keeps_shape else ""
            return Value(taints=taints, parts=(Part(None, node, taints),), text=text_value, built=built, passed=passed)
        if receiver.is_const or receiver.kind == "regex":
            return Value(taints=arguments, text=receiver.text, built=bool(arguments))
        if not receiver.taints and not arguments and not receiver.refs and receiver.kind != "self":
            return SAFE  # a harmless object stays harmless
        return None

    def _substitute(self, call: Call) -> Value:
        """``re.sub(r"[^A-Za-z0-9]", "", name)`` keeps only allowed characters."""
        pattern_value, replacement, subject = call.args[0], call.args[1], call.args[2]
        taints = subject.taints
        if isinstance(pattern_value.const, str) and isinstance(replacement.const, str):
            kept = kept_characters(pattern_value.const, replacement.const)
            if kept is not None:
                rules = harmless_for(self, kept)
                taints = tuple(taint.clear(rules, "re.sub filter") for taint in taints)
        taints = merge_taints(taints, replacement.taints)
        return Value(taints=taints, parts=(Part(None, call.node, taints),), text=subject.text)

    # ----------------------------------------------------------------------
    # Sinks
    # ----------------------------------------------------------------------

    def _check_call(self, entry: IndexedSink, call: Call, env: Env) -> None:
        rule, sink = entry.rule, entry.sink
        verdict = condition(self, sink, call, env)
        if verdict is False:
            return
        if sink.check == "unpack":
            judge_unpacking(self, rule, sink, call)
            return
        if rule.kind == "call":
            judge_call(self, rule, sink, call, verdict is None)
            return
        if sink.on_receiver:
            value = call.receiver
            if not isinstance(call.node.func, ast.Attribute) or value is None or value.kind != "path":
                return
            node = call.node.func.value
        else:
            node, value = call.argument(sink.arg, sink.kw)
            if node is None or value is None:
                return
        if sink.form != "value":
            value = self._program(sink, call, node, value)
            if value is None:
                return
        if rule.id in self.rules.parameterized and self._has_parameters(call):
            # execute(query, params) is the safe form, unless the text was still put together from a parameter.
            value = value.with_taints(t for t in value.taints if t.kind == SOURCE or t.kind == PARAM and value.built)
        self._judge(rule, sink, call.node, node, value, self._shown(call), call.receiver_text, verdict is None)

    def _program(self, sink: Sink, call: Call, node: ast.expr, value: Value) -> Value | None:
        """``["sh", "-c", text]`` still uses a shell; ``[text, ...]`` runs any program."""
        shell = call.kwargs.get("shell")
        if shell is not None and shell.const is not False:
            return None
        items = value.items
        if sink.form == "shell_args":  # create_subprocess_exec("sh", "-c", text)
            items = None if call.starred else tuple(call.args)
        if sink.form in {"shell_argv", "shell_args"}:
            start = known.shell_text_index([item.const if item.is_const else None for item in items or ()])
            return self._any_of(list((items or ())[start:]), node) if start is not None else None
        if items is not None:
            return items[0] if items else None
        return None if value.kind == "list" and not value.lead and value.built else value

    @staticmethod
    def _has_parameters(call: Call) -> bool:
        names = {"params", "parameters", "vars", "args", "seq_of_parameters", "seq_of_params", "bindparams"}
        return len(call.args) > 1 or any(name in names for name in call.kwargs)

    def _shown(self, call: Call) -> str:
        text = re.sub(r"\s+", " ", self.source.segment(call.node.func)).strip()
        return f"{text if len(text) <= 60 else '…' + text[-58:]}()"

    def _proof(self, sink: Sink, value: Value, receiver: str) -> bool | None:
        """Does the code look like the thing the rule is about? None: the rule does not ask."""
        if not sink.evidence and not sink.receiver:
            return None
        if sink.receiver and receiver and re.search(sink.receiver, receiver):
            return True
        return bool(sink.evidence and re.search(sink.evidence, value.text))

    def _judge(
        self,
        rule: Rule,
        sink: Sink,
        node: ast.AST,
        arg: ast.expr,
        value: Value,
        shown: str,
        receiver: str = "",
        uncertain: bool = False,
        strict: bool = False,
    ) -> None:
        reaching = chosen_start(value) if sink.address else value.taints
        live = [taint for taint in reaching if taint.live(rule.id, sink.ignore_sanitizers)]
        if sink.numeric:
            live = [taint for taint in live if taint.numeric]
        if not live:
            self._judge_place(rule, sink, node, arg, value, shown)
            return
        lead = {taint.origin for taint in value.lead}
        proof = self._proof(sink, value, receiver)
        if sink.evidence_required and not (sink.evidence and re.search(sink.evidence, value.text)):
            return
        if sink.receiver_required and not re.search(sink.receiver, receiver):
            return

        def allowed(taint: Taint, policy: str) -> bool:
            if policy == "never" or policy == "built" and not value.built:
                return False
            return not (rule.origins.skip_first and policy == "built" and taint.origin in lead)

        remote = [taint for taint in live if taint.kind == SOURCE and not taint.local]
        local = [taint for taint in live if taint.kind == SOURCE and taint.local and allowed(taint, rule.origins.local)]
        if sink.remote_only:
            local = []
        if remote or local:
            if strict and not proof:
                return
            taint = (remote or local)[0]
            if uncertain:
                confidence, reason = Confidence.MEDIUM, "One argument of the call is not constant, so the call may be safe."
            elif taint.checked_by:
                confidence = Confidence.MEDIUM
                reason = taint.doubt
            elif sink.receiver and not sink.receiver_required and proof is False:
                confidence, reason = Confidence.MEDIUM, "The input reaches this call, but it may not be a database call."
            else:
                confidence = Confidence.HIGH
                reason = f"The value was followed from {taint.name} to {shown} and passes no sanitizer on the way."
            self._report(rule, sink, node, arg, value, taint, confidence, reason, shown)
            return
        if proof is False:
            return
        if sink.from_param is not None:
            unknown = [taint for taint in live if taint.kind == PARAM]
            if unknown:
                reason = f"It depends on who calls this function: '{unknown[0].name}' is only dangerous when it comes from outside."
                self._report(rule, sink, node, arg, value, unknown[0], sink.from_param, reason, shown)
                self.hits[-1].extra["params"] = [taint.origin for taint in unknown]
            return
        if sink.sources_only:
            return
        for kind, policy in ((PARAM, rule.origins.param), (OTHER, rule.origins.other)):
            for taint in live:
                if taint.kind == kind and allowed(taint, policy):
                    if kind == PARAM:
                        reason = f"The value comes from the parameter '{taint.name}'. What callers pass is not known."
                    else:
                        reason = f"The value comes from {taint.name}, which the engine cannot see into."
                    self._report(rule, sink, node, arg, value, taint, Confidence.MEDIUM, reason, shown)
                    if kind == PARAM and not any(t.kind == OTHER and allowed(t, rule.origins.other) for t in live):
                        params = [t.origin for t in live if t.kind == PARAM and allowed(t, policy)]
                        self.hits[-1].extra["params"] = params
                    return

    def misplaced(self, rule: Rule, value: Value) -> tuple[Taint, str] | None:
        """Input that was escaped, but stands where escaping does not help, such as inside a script."""
        escapers = self.rules.escapers.get(rule.id)
        if not escapers:
            return None
        for part, place in zip(value.parts, places(value.parts)):
            if place not in WHY:
                continue
            for taint in part.taints:
                escaped = not taint.live(rule.id) and taint.live(rule.id, escapers)
                if escaped and taint.kind == SOURCE and not taint.local and (place != ADDRESS or taint.live(ADDRESS)):
                    return taint, place
        return None

    def _judge_place(self, rule: Rule, sink: Sink, node: ast.AST, arg: ast.expr, value: Value, shown: str) -> None:
        found = self.misplaced(rule, value)
        if found is None:
            return
        taint, place = found
        if place == ADDRESS:
            confidence, reason = Confidence.MEDIUM, "The address may be checked in a way the engine cannot follow."
        else:
            confidence, reason = Confidence.HIGH, f"The value was followed from {taint.name} to a place where escaping has no effect."
        self._report(rule, sink, node, arg, value, taint, confidence, reason, shown)
        self.hits[-1].extra["message"] = f"{taint.phrase} is escaped before it reaches {shown}, but {WHY[place]}."

    def _report(
        self,
        rule: Rule,
        sink: Sink,
        node: ast.AST,
        arg: ast.expr | None,
        value: Value,
        taint: Taint | None,
        confidence: Confidence,
        reason: str,
        shown: str,
    ) -> None:
        line = getattr(node, "lineno", 1)
        steps = taint.steps if taint else ()
        steps = (*steps, Step(line, "sink", self.source.code(line), f"reaches {shown}"))
        self.hits.append(
            Hit(
                rule=rule,
                sink=sink,
                node=node,
                confidence=confidence,
                reason=reason,
                sink_name=shown,
                source_phrase=taint.phrase if taint else "",
                steps=steps,
                arg=arg,
                value=value,
                function=self.scope.function,
                extra={"kind": taint.kind, "origin": taint.origin} if taint else {},
            )
        )

    def _check_return(self, stmt: ast.Return, value: Value) -> None:
        body_node, body = stmt.value, value
        if isinstance(body_node, ast.Tuple) and value.items:
            headers = " ".join(item.text for item in value.items[1:]) + " ".join(
                found.text for item in value.items[1:] for _, found in item.mapping or ()
            )
            if re.search(r"(?i)text/plain|application/|text/csv", headers):
                return
            body_node, body = body_node.elts[0], value.items[0]
        if body.kind in _JSON_KINDS or not body.taints or self.scope.handler in {"json", "tool"}:
            return
        function = self.scope.function
        if function is None or function.name in {"__repr__", "__str__", "__format__"}:
            return
        in_handler = self.scope.handler == "html"
        shown = f"the page returned by {function.name}()" if in_handler else f"the HTML returned by {function.name}()"
        for entry in self.rules.syntax_sinks("return_html"):
            self._judge(entry.rule, entry.sink, stmt, body_node, body, shown, strict=not in_handler)

    def _check_index(self, node: ast.Subscript, base: Value, index: Value, env: Env) -> None:
        if base.kind == "dict" or base.mapping is not None or not index.taints:
            return
        if any(self._handled) and set().union(*self._handled) & {"IndexError", "LookupError", "Exception", "KeyError"}:
            return
        for entry in self.rules.syntax_sinks("index"):
            shown = f"an index into {ast.unparse(node.value)[:40]}"
            before = len(self.hits)
            self._judge(entry.rule, entry.sink, node, node.slice, index, shown)
            for hit in self.hits[before:]:
                hit.extra["list"] = base.kind in {"list", "tuple"}

    def _check_repeat(self, node: ast.BinOp, left: Value, right: Value) -> None:
        for sequence, count, count_node in ((left, right, node.right), (right, left, node.left)):
            if isinstance(sequence.const, (str, bytes)) or sequence.kind == "list":
                for entry in self.rules.syntax_sinks("repeat"):
                    self._judge(entry.rule, entry.sink, node, count_node, count, "a repeat count")
