"""Follows data from one function of a file into another.

When the program calls a function whose code is in the same file, the analyzer
walks through that function again with the values of this call. So it sees that
``find_user(request.args["name"])`` puts input into the SQL text of
``find_user``, that ``clean(name)`` returns something harmless, and that
``if not is_local(url): return`` protects what follows.

The number of nested calls and the total work are limited. When a limit is
reached, a call counts as unknown again, and the finding says so.
"""

from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from ...flow import PARAM, SOURCE, Hit, Step, Taint, merge_taints
from ...models import Confidence
from .guards import refine
from .values import MAX_TEXT, SAFE, Env, Part, Value, join_values, key_of

if TYPE_CHECKING:
    from .taint import Call, FlowAnalyzer

MAX_CALL_DEPTH = 5
MAX_CALL_STATEMENTS = 15_000  # statements walked inside calls, for one file
MAX_QUIET_STATEMENTS = 3_000  # after this many, only calls that may carry input are followed
_CONTEXT_MANAGERS = {"contextmanager", "asynccontextmanager"}
_RECORDS = {"BaseModel", "NamedTuple", "Schema", "Struct"}  # classes that build __init__ from their fields
_FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(eq=False)
class FunctionInfo:
    """A function of this file, with the scope and the class it was defined in."""

    node: _FunctionNode
    env: Env
    owner: "ClassInfo | None" = None
    bound: bool = False  # the first parameter is the object or the class

    def __post_init__(self) -> None:
        names = [node.id for node in ast.walk(self.node) if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)]
        self.rebound = frozenset(names)
        tails = {ast.unparse(d.func if isinstance(d, ast.Call) else d).rsplit(".", 1)[-1] for d in self.node.decorator_list}
        self.is_context = bool(tails & _CONTEXT_MANAGERS)
        self.is_property = bool(tails & {"property", "cached_property"})


@dataclass(eq=False)
class ClassInfo:
    name: str
    is_view: bool = False
    is_server: bool = False
    is_tool: bool = False  # its _run() is called by an AI model
    attributes: dict[str, Value] = field(default_factory=dict)
    methods: dict[str, FunctionInfo] = field(default_factory=dict)
    parents: list["ClassInfo"] = field(default_factory=list)
    fields: list[tuple[str, ast.expr | None]] | None = None  # of a data class
    foreign: bool = False  # has a base class that is not in this file

    def method(self, name: str, depth: int = 0) -> FunctionInfo | None:
        if name in self.methods:
            return self.methods[name]
        found = (parent.method(name, depth + 1) for parent in self.parents if depth < 5)
        return next((item for item in found if item is not None), None)


@dataclass(frozen=True)
class Instance:
    """An object of a class of this file, with what is known about its attributes."""

    info: ClassInfo
    fields: tuple[tuple[str, Value], ...] = ()

    def get(self, name: str) -> Value | None:
        for known, value in self.fields:
            if known == name:
                return value
        return self.info.attributes.get(f"self.{name}")


@dataclass
class Frame:
    """One call that is being followed."""

    info: FunctionInfo
    truth: bool | None = None  # set when only the paths that return True (or False) matter
    returns: list[Value] = field(default_factory=list)
    yields: list[Value] = field(default_factory=list)
    exits: list[Env] = field(default_factory=list)


@dataclass
class Outcome:
    """What a call did: its result, what it proved about its arguments, and the object afterwards."""

    value: Value
    proved: dict[str, dict[tuple, frozenset]]
    fields: tuple[tuple[str, Value], ...] = ()


def read_fields(stmt: ast.ClassDef) -> list[tuple[str, ast.expr | None]] | None:
    """The fields of a data class or a pydantic model, in order."""
    tails = {ast.unparse(node.func if isinstance(node, ast.Call) else node).rsplit(".", 1)[-1] for node in stmt.decorator_list}
    bases = {ast.unparse(node).rsplit(".", 1)[-1] for node in stmt.bases}
    if not ("dataclass" in tails or bases & _RECORDS):
        return None
    return [
        (child.target.id, child.value) for child in stmt.body if isinstance(child, ast.AnnAssign) and isinstance(child.target, ast.Name)
    ]


def _carries_input(values: list[Value], depth: int = 0) -> bool:
    """True when one of the values, or something inside it, comes from a known input."""
    for value in values:
        if any(taint.kind == SOURCE for taint in value.taints):
            return True
        inner = [*(value.items or ()), *(item for _, item in value.mapping or ())]
        if isinstance(value.link, Instance):
            inner += [item for _, item in value.link.fields]
        if inner and (depth >= 4 or _carries_input(inner, depth + 1)):
            return True
    return False


def _bare(value: Value, passed: str = "", depth: int = 0) -> Value:
    """The value without links to the code that built it: a fix must not mix the code of two functions."""
    parts = tuple(Part(part.text, None, part.taints, part.plain) for part in value.parts) if value.built else ()
    items = mapping = None
    if depth < 4:
        if value.items is not None:
            items = tuple(_bare(item, "", depth + 1) for item in value.items)
        if value.mapping is not None:
            mapping = tuple((key, _bare(item, "", depth + 1)) for key, item in value.mapping)
    return replace(value, parts=parts, origin=None, items=items, mapping=mapping, passed=passed if value.built else "")


def _with_step(value: Value, move, depth: int = 0) -> Value:
    """Apply ``move`` to every taint of the value, also inside lists, dictionaries and objects."""
    changes: dict[str, object] = {}
    if value.taints:
        changes["taints"] = tuple(move(taint) for taint in value.taints)
    if value.lead:
        changes["lead"] = tuple(move(taint) for taint in value.lead)
    if value.parts and value.taints:
        changes["parts"] = tuple(replace(p, taints=tuple(move(t) for t in p.taints)) if p.taints else p for p in value.parts)
    if depth < 4:
        if value.items is not None:
            changes["items"] = tuple(_with_step(item, move, depth + 1) for item in value.items)
        if value.mapping is not None:
            changes["mapping"] = tuple((key, _with_step(item, move, depth + 1)) for key, item in value.mapping)
        if isinstance(value.link, Instance):
            moved = tuple((name, _with_step(item, move, depth + 1)) for name, item in value.link.fields)
            changes["link"] = Instance(value.link.info, moved)
    return replace(value, **changes) if changes else value


def _is_fixed(value: Value, depth: int = 0) -> bool:
    """Is this surely written in the program, and not only something the engine has no opinion about?"""
    if value.taints or depth > 4:
        return False
    if value.is_const or value.text or value.refs or value.link is not None or value.kind in {"num", "bool"}:
        return True
    inside = [*(value.items or ()), *[item for _, item in value.mapping or ()]]
    return (value.items is not None or value.mapping is not None) and all(_is_fixed(item, depth + 1) for item in inside)


def _own(vars_: dict[str, Value]) -> tuple[tuple[str, Value], ...]:
    """The attributes of ``self`` in a scope."""
    return tuple((key[5:], _bare(value)) for key, value in vars_.items() if key.startswith("self.") and "[" not in key and "." not in key[5:])


class CallFollower:
    """Runs the functions of one file with the values of each call."""

    def __init__(self, flow: "FlowAnalyzer") -> None:
        self.flow = flow
        self.frames: list[Frame] = []
        self.statements = 0
        self._known: dict[tuple, Outcome] = {}
        self._quiet: set[int] = set()  # functions that brought no input when they were followed
        self._followed: dict[int, set[int]] = defaultdict(set)  # function -> calls that were followed
        self._received: dict[tuple[str, int], set[object]] = defaultdict(set)  # parameter -> origins it got
        self._relocated: set[tuple[str, int]] = set()  # helper lines that are reported at the caller
        self._calls: dict[str, set[int]] = defaultdict(set)
        self._mentioned: set[str] = set()
        called = set()
        for node in ast.walk(flow.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)):
                called.add(id(node.func))
                self._calls[node.func.id if isinstance(node.func, ast.Name) else node.func.attr].add(id(node))
        for node in ast.walk(flow.tree):
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load) and id(node) not in called:
                self._mentioned.add(node.id if isinstance(node, ast.Name) else node.attr)

    # -- which function is it? ---------------------------------------------

    def target(self, node: ast.Call, env: Env, receiver: Value | None) -> tuple[FunctionInfo | ClassInfo, Instance | None] | None:
        """The function or class of this file that a call uses, and the object it is called on."""
        func = node.func
        if isinstance(func, ast.Name):
            value = env.get(func.id)
            if value is not None and isinstance(value.link, (FunctionInfo, ClassInfo)):
                return value.link, None
            return None
        if not isinstance(func, ast.Attribute) or receiver is None:
            return None
        if isinstance(receiver.link, Instance):
            found = receiver.link.info.method(func.attr)
            if found is None:
                return None
            instance = receiver.link
            if receiver.kind == "self":  # what this function knows about its own object
                instance = Instance(instance.info, self._self_fields(env))
            return found, instance
        if isinstance(receiver.link, ClassInfo):
            found = receiver.link.method(func.attr)
            if found is not None:
                return found, Instance(receiver.link) if found.bound else None
        return None

    @staticmethod
    def _self_fields(env: Env) -> tuple[tuple[str, Value], ...]:
        scope: Env | None = env
        while scope is not None:
            if "self" in scope.vars:
                return _own(scope.vars)
            scope = scope.outer
        return ()

    # -- calls -------------------------------------------------------------

    def call(self, call: "Call", env: Env) -> Value | None:
        """The result of a call to a function of this file, or None when it cannot be followed."""
        found = self.target(call.node, env, call.receiver)
        if found is None or call.starred or None in call.kwargs:
            return None
        info, instance = found
        if isinstance(info, ClassInfo):
            return self._create(info, call, env)
        outcome = self._run(info, call, instance, None)
        if outcome is None:
            return None
        self._learn(info, call, outcome, env)
        if instance is not None and info.bound and isinstance(call.node.func, ast.Attribute):
            self._update_object(call.node.func.value, call.receiver, outcome.fields, env)
        return outcome.value

    def read_property(self, info: FunctionInfo, instance: Instance, node: ast.Attribute) -> Value | None:
        from .taint import Call

        empty = Call(ast.Call(node, [], [], lineno=node.lineno, col_offset=node.col_offset), info.node.name, [], {}, None, "")
        outcome = self._run(info, empty, instance, None)
        return outcome.value if outcome is not None else None

    def _create(self, info: ClassInfo, call: "Call", env: Env) -> Value | None:
        fields: tuple[tuple[str, Value], ...] = ()
        init = info.method("__init__")
        if init is not None:
            outcome = self._run(init, call, Instance(info), None)
            if outcome is None:
                return None
            self._learn(init, call, outcome, env)
            fields = outcome.fields
        elif info.fields is not None:
            values = dict(zip([name for name, _ in info.fields], call.args)) | {k: v for k, v in call.kwargs.items() if k}
            named = []
            for name, default in info.fields:
                value = values.get(name)
                if value is None:
                    value = self.flow.ev(default, env) if default is not None else SAFE
                line, code = call.node.lineno, self.flow.source.code(call.node.lineno)
                note = f"stored in {info.name}.{name}"
                named.append((name, _with_step(_bare(value), lambda t: t.step(line, "flows", code, note))))
            fields = tuple(named)
        elif info.foreign:
            return None
        inside = merge_taints(*[[t for t in value.taints if t.kind == SOURCE] for _, value in fields])
        return Value(taints=inside, kind="object", link=Instance(info, fields))

    @staticmethod
    def _update_object(node: ast.expr, receiver: Value | None, fields: tuple[tuple[str, Value], ...], env: Env) -> None:
        """``job.load(name)`` may have changed the attributes of ``job``."""
        key = key_of(node)
        if key is None or receiver is None or not isinstance(receiver.link, Instance):
            return
        if receiver.kind == "self":
            for name, value in fields:
                env.vars[f"{key}.{name}"] = value
        elif (known := env.get(key)) is not None:
            env.update(key, replace(known, link=Instance(receiver.link.info, fields)))

    def _bind(self, info: FunctionInfo, call: "Call", bound: bool) -> dict[str, Value] | None:
        """The parameters of the function with the values of this call."""
        arguments = info.node.args
        positional = [argument.arg for argument in arguments.posonlyargs + arguments.args]
        if info.bound and positional:
            positional = positional[1:] if bound else positional
        values: dict[str, Value] = dict(zip(positional, call.args))
        rest = call.args[len(positional) :]
        named = {*positional, *[argument.arg for argument in arguments.kwonlyargs]}
        others = {name: value for name, value in call.kwargs.items() if name not in named}
        values.update({str(name): value for name, value in call.kwargs.items() if name in named})
        if rest and arguments.vararg is None or others and arguments.kwarg is None:
            return None  # the call does not fit: probably another function is meant
        if arguments.vararg is not None:
            taints, text = merge_taints(*[value.taints for value in rest]), "".join(value.text for value in rest)[:MAX_TEXT]
            values[arguments.vararg.arg] = Value(taints=taints, text=text, items=tuple(rest), kind="tuple")
        if arguments.kwarg is not None:
            taints = merge_taints(*[value.taints for value in others.values()])
            values[arguments.kwarg.arg] = Value(taints=taints, mapping=tuple(others.items()), kind="dict")
        everything = arguments.posonlyargs + arguments.args
        defaults = [*zip(reversed(everything), reversed(arguments.defaults)), *zip(arguments.kwonlyargs, arguments.kw_defaults)]
        for argument, default in defaults:
            if argument.arg not in values and default is not None:
                values[argument.arg] = self.flow.ev(default, info.env)
        for name in named:
            values.setdefault(name, SAFE)
        return values

    def _enter(self, info: FunctionInfo, values: dict[str, Value], line: int) -> dict[str, Value]:
        """Add the step into the function to the path of every value."""
        code = self.flow.source.code(line)
        arguments = info.node.args
        everything = arguments.posonlyargs + arguments.args + arguments.kwonlyargs
        lines = {a.arg: a.lineno for a in [*everything, arguments.vararg, arguments.kwarg] if a is not None}
        entered: dict[str, Value] = {}
        for name, value in values.items():
            place = lines.get(name, info.node.lineno)
            there = self.flow.source.code(place)

            def move(taint: Taint, name: str = name, place: int = place, there: str = there) -> Taint:
                moved = taint.step(line, "flows", code, f"passed to {info.node.name}()")
                return moved.step(place, "flows", there, f"arrives in {info.node.name}() as {name}")

            received = self._received[(name, place)]
            received.update(taint.origin if taint.kind == PARAM else ("cleared", taint.cleared) for taint in value.taints)
            if not value.taints and not _is_fixed(value):
                received.add("outside")
            value = _with_step(_bare(value, passed=name), move)
            if value.refs and value.refs[0].rsplit(".", 1)[-1] == "request" and not value.kind:
                value = replace(value, kind="request")
            entered[name] = value
        return entered

    def _run(self, info: FunctionInfo, call: "Call", instance: Instance | None, truth: bool | None) -> Outcome | None:
        flow = self.flow
        if any(frame.info is info for frame in self.frames) or len(self.frames) >= MAX_CALL_DEPTH:
            return None
        if self.statements > MAX_CALL_STATEMENTS:
            return None
        bound = info.bound and instance is not None
        given = self._bind(info, call, bound)
        if given is None:
            return None
        line = call.node.lineno
        values = self._enter(info, given, line)
        fields = instance.fields if bound and instance is not None else ()
        try:
            memo = (id(info), tuple(sorted(values.items(), key=lambda item: item[0])), fields, truth, any(f.truth is not None for f in self.frames))
            known = self._known.get(memo)
        except TypeError:  # an odd constant that cannot be compared
            memo, known = None, None
        if known is None:
            quiet = not _carries_input([*given.values(), *(value for _, value in fields)])
            if quiet and self.statements > MAX_QUIET_STATEMENTS and id(info) in self._quiet:
                return None  # a long file: spend the time on calls that can lead to a finding
            hits = len(flow.hits)
            known = self._walk(info, values, fields, instance if bound else None, given, call, truth)
            if known is None:
                return None
            if quiet and len(flow.hits) == hits and not _carries_input([known.value, *(value for _, value in known.fields)]):
                self._quiet.add(id(info))
            if memo is not None:
                self._known[memo] = known
        if truth is None:
            self._followed[id(info.node)].add(id(call.node))
        return known

    def _walk(
        self,
        info: FunctionInfo,
        values: dict[str, Value],
        fields: tuple[tuple[str, Value], ...],
        instance: Instance | None,
        given: dict[str, Value],
        call: "Call",
        truth: bool | None,
    ) -> Outcome | None:
        flow = self.flow
        env = Env(info.env)
        env.vars.update(values)
        if instance is not None:
            arguments = info.node.args.posonlyargs + info.node.args.args
            if arguments:
                env.vars[arguments[0].arg] = Value(kind="self", link=Instance(instance.info))
            env.vars.update(instance.info.attributes)
            for name, value in fields:
                env.set(f"self.{name}", value)
        frame = Frame(info, truth)
        kept = flow.scope, flow.stmt, flow._loops, len(flow.hits)
        flow.scope = flow.new_scope(info)
        flow._loops = []
        self.frames.append(frame)
        try:
            if not flow.block(info.node.body, env):
                frame.exits += [env] if truth is not True else []
                frame.returns.append(SAFE)
        except RecursionError:
            del flow.hits[kept[3] :]
            return None
        finally:
            self.frames.pop()
            flow.scope, flow.stmt, flow._loops = kept[:3]
        inner = flow.hits[kept[3] :]
        del flow.hits[kept[3] :]
        if truth is None:
            flow.hits.extend(self._place(hit, given, call) for hit in inner if hit.extra.get("kind") == SOURCE)
        elif not frame.exits:
            return Outcome(SAFE, {})
        if not frame.exits and not frame.yields:
            return Outcome(Value(kind="never"), {})  # it always stops the program or raises an error
        after = frame.exits[0].copy() if frame.exits else env
        for other in frame.exits[1:]:
            after.merge(other)
        proved: dict[str, dict[tuple, frozenset]] = {}
        for name in given:
            value = after.vars.get(name)
            if value is not None and name not in info.rebound:
                found: dict[tuple, frozenset] = {}
                for taint in value.taints:  # on every path that comes back
                    found[taint.origin] = found.get(taint.origin, taint.cleared) & taint.cleared
                proved[name] = found
        return Outcome(self._result(info, frame), proved, _own(after.vars))

    def _result(self, info: FunctionInfo, frame: Frame) -> Value:
        if frame.yields:
            result = frame.yields[0]
            for value in frame.yields[1:]:
                result = join_values(result, value)
            if not info.is_context:
                return Value(taints=result.taints, text=result.text, kind="list")
            return _bare(result)
        real = [value for value in frame.returns if not (value.is_const and value.const is None)] or frame.returns
        result = real[0] if real else SAFE
        for value in real[1:]:
            result = join_values(result, value)
        return result

    def leave(self, stmt: ast.Return, value: Value, env: Env) -> None:
        """A return statement inside a call that is being followed."""
        frame = self.frames[-1]
        if frame.truth is not None:
            if value.is_const and bool(value.const) is not frame.truth or stmt.value is None and frame.truth:
                return
            state = env.copy()
            if stmt.value is not None:
                refine(self.flow, stmt.value, frame.truth, state)
            frame.exits.append(state)
            return
        code, note = self.flow.source.code(stmt.lineno), f"returned by {frame.info.node.name}()"
        frame.returns.append(_with_step(_bare(value), lambda taint: taint.step(stmt.lineno, "flows", code, note)))
        frame.exits.append(env.copy())

    def _place(self, hit: Hit, given: dict[str, Value], call: "Call") -> Hit:
        """Report at the call when the dangerous text was put together there.

        ``run_query("SELECT ... " + name)`` has to be repaired by the caller. The
        helper that only runs the text it gets is fine for everybody else.
        """
        value = hit.value
        if not isinstance(value, Value) or not value.passed or value.passed not in given or hit.extra.get("kind") != SOURCE:
            return hit
        original = given[value.passed]
        origin = hit.extra.get("origin")
        taint = next((taint for taint in original.taints if taint.origin == origin), None)
        if taint is None:
            return hit
        line = call.node.lineno
        self._relocated.add((hit.rule.id, hit.extra.get("helper_line", hit.steps[-1].line)))
        where = hit.extra.get("helper_line", hit.steps[-1].line)
        note = f"passed to {call.name.replace('local:', '')}(), and line {where} hands it to {hit.sink_name}"
        steps = (*taint.steps, Step(line, "sink", self.flow.source.code(line), note))
        advice = f"The text is built here and used in line {where}. Change both places together, as shown in the advice."
        extra = {**hit.extra, "advice": advice, "helper_line": where}
        return replace(hit, node=call.node, steps=steps, value=original, arg=None, function=self.flow.scope.function, extra=extra)

    # -- checks ------------------------------------------------------------

    def _learn(self, info: FunctionInfo, call: "Call", outcome: Outcome, env: Env) -> None:
        """``check_name(name)`` raises an error for bad names, so the name is safe afterwards."""
        for name, node in self._argument_nodes(info, call).items():
            key, proved = key_of(node), outcome.proved.get(name)
            value = env.get(key) if key else None
            if key is None or not proved or value is None or not value.taints:
                continue
            taints = tuple(
                replace(taint, cleared=taint.cleared | proved[taint.origin]) if taint.origin in proved else taint
                for taint in value.taints
            )
            if taints != value.taints:
                env.update(key, value.with_taints(taints))

    @staticmethod
    def _argument_nodes(info: FunctionInfo, call: "Call") -> dict[str, ast.expr]:
        positional = [argument.arg for argument in info.node.args.posonlyargs + info.node.args.args]
        if info.bound and isinstance(call.node.func, (ast.Attribute, ast.Name)):
            positional = positional[1:]
        nodes = dict(zip(positional, call.node.args))
        nodes.update({keyword.arg: keyword.value for keyword in call.node.keywords if keyword.arg})
        return nodes

    def check(self, node: ast.Call, truth: bool, env: Env) -> bool:
        """Use what ``is_allowed(name)`` proves about ``name`` when it returns ``truth``."""
        receiver = self.flow.ev(node.func.value, env) if isinstance(node.func, ast.Attribute) else None
        found = self.target(node, env, receiver)
        if found is None or isinstance(found[0], ClassInfo):
            return False
        info, instance = found
        call = self.flow.read_call(node, env, receiver)
        if call.starred or None in call.kwargs or not any(value.taints for value in [*call.args, *call.kwargs.values()]):
            return False
        outcome = self._run(info, call, instance, truth)
        if outcome is None:
            return False
        before = {key_of(n): env.get(key_of(n) or "") for n in [*node.args, *[k.value for k in node.keywords]]}
        self._learn(info, call, outcome, env)
        return any(key and env.get(key) is not value for key, value in before.items())

    # -- after the whole file ----------------------------------------------

    def _only_safe(self, functions: list[FunctionInfo], used_elsewhere: frozenset[str], rule: str) -> set[tuple[str, int]]:
        """Parameters for which every call in the project passes something harmless for this rule."""
        closed: dict[tuple[str, int], str] = {}
        for info in functions:
            node, name = info.node, info.node.name
            if name in self._mentioned or name in used_elsewhere or info.is_property or name.startswith("__"):
                continue
            decorators = [d for d in node.decorator_list if ast.unparse(d) not in {"staticmethod", "classmethod"}]
            calls = self._calls.get(name, set())
            if decorators or not calls or not calls <= self._followed.get(id(node), set()):
                continue
            arguments = node.args
            for argument in arguments.posonlyargs + arguments.args + arguments.kwonlyargs:
                closed[(argument.arg, argument.lineno)] = name
        safe = set(closed)

        def harmful(origin: object) -> bool:
            if not isinstance(origin, tuple):
                return True  # "outside"
            if origin[0] == "cleared":
                return all(name != rule for name, _ in origin[1])
            return origin[1:] not in safe

        while True:
            wrong = {key for key in safe if any(harmful(origin) for origin in self._received.get(key, ()))}
            if not wrong:
                return safe
            safe -= wrong

    def settle(self, hits: list[Hit], functions: list[FunctionInfo], used_elsewhere: frozenset[str]) -> list[Hit]:
        """Drop guesses about parameters when all calls are known, and double reports of one problem."""
        safe: dict[str, set[tuple[str, int]]] = {}
        passed = {
            (hit.rule.id, step.line)
            for hit in hits
            if hit.extra.get("kind") == SOURCE
            for step in hit.steps[:-1]
            if step.label == "flows"
        }
        kept = []
        for hit in hits:
            if hit.confidence is not Confidence.HIGH and hit.extra.get("kind") != SOURCE:
                params = hit.extra.get("params")
                if params and hit.rule.id not in safe:
                    safe[hit.rule.id] = self._only_safe(functions, used_elsewhere, hit.rule.id)
                if params and all(origin[1:] in safe[hit.rule.id] for origin in params):  # type: ignore[attr-defined]
                    continue
                if (hit.rule.id, hit.steps[-1].line) in passed | self._relocated:
                    continue
            kept.append(hit)
        return kept
