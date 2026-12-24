"""Follows data from one function of a JavaScript file into another.

When the code calls a function that is written in the same file, the analyzer
walks through that function again with the values of this call. So it sees that
``sendFile(path.join(root, req.url))`` puts input into the ``fs.readFile`` of
``sendFile``, that ``clean(name)`` returns something harmless, and that
``if (!isLocal(url)) return;`` protects what follows.

The number of nested calls and the total work are limited. When a limit is
reached, a call counts as unknown again, and the finding says so.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from ...flow import PARAM, SOURCE, Hit, Step, Taint
from ...models import Confidence
from ..python.html_context import ADDRESS
from ..python.values import SAFE, Env, Part, Value
from .names import CLEANER
from .parser import FUNCTIONS, Node, unwrap

if TYPE_CHECKING:
    from .taint import Call, JavaScriptFlow

MAX_CALL_DEPTH = 5
MAX_CALL_STATEMENTS = 10_000  # statements walked inside calls, for one file
_MODULE = re.compile(r"\brequire\s*\(|\bmodule\.exports\b|\bexports\.\w|^\s*(import|export)\b", re.MULTILINE)
_ASSIGNMENTS = {"assignment_expression": "left", "augmented_assignment_expression": "left", "for_in_statement": "left"}
_FIXED_NAMES = {"__dirname", "__filename"}


@dataclass(eq=False)
class FunctionInfo:
    """A function of this file and the variables around it."""

    node: Node
    env: Env
    name: str


@dataclass(eq=False)
class LocalObject:
    """An object made by a class or a constructor of this file."""


@dataclass(eq=False)
class Capture:
    """The ``resolve`` of ``new Promise((resolve) => ...)``: what it gets is the result."""

    values: list[Value] = field(default_factory=list)


LOCAL_CLASS = object()


@dataclass
class Frame:
    """One call that is being followed."""

    node: Node
    hits: dict[tuple[str, int, int], Hit] = field(default_factory=dict)


@dataclass
class Outcome:
    """What a call did: its result, what it proved about its arguments, and what it reported."""

    value: Value
    proved: dict[str, dict[tuple, frozenset]]
    hits: list[Hit]
    returns: bool = True


def leaves(target: Node) -> Iterator[Node]:
    """The names a parameter such as ``{ id, owner: { name } }`` creates."""
    for node in target.walk():
        if node.kind in {"identifier", "shorthand_property_identifier_pattern"} and node.field != "right":
            yield node


def parameters(function: Node) -> list[Node]:
    single, listed = function.get("parameter"), function.get("parameters")
    return [single] if single is not None else listed.children if listed is not None else []


def _bare(value: Value, passed: str = "", depth: int = 0) -> Value:
    """The value without links to the code that built it: a fix must not mix the code of two functions."""
    parts = tuple(Part(part.text, None, part.taints) for part in value.parts) if value.built else ()
    items = mapping = None
    if depth < 4:
        if value.items is not None:
            items = tuple(_bare(item, "", depth + 1) for item in value.items)
        if value.mapping is not None:
            mapping = tuple((key, _bare(item, "", depth + 1)) for key, item in value.mapping)
    return replace(value, parts=parts, items=items, mapping=mapping, passed=passed if value.built else "")


def _with_step(value: Value, move, depth: int = 0) -> Value:
    """Apply ``move`` to every taint of the value, also inside lists and objects."""
    changes: dict[str, object] = {}
    if value.taints:
        changes["taints"] = tuple(move(taint) for taint in value.taints)
        changes["parts"] = tuple(replace(p, taints=tuple(move(t) for t in p.taints)) if p.taints else p for p in value.parts)
    if value.lead:
        changes["lead"] = tuple(move(taint) for taint in value.lead)
    if depth < 4:
        if value.items is not None:
            changes["items"] = tuple(_with_step(item, move, depth + 1) for item in value.items)
        if value.mapping is not None:
            changes["mapping"] = tuple((key, _with_step(item, move, depth + 1)) for key, item in value.mapping)
    return replace(value, **changes) if changes else value  # type: ignore[arg-type]


def _is_fixed(value: Value, depth: int = 0) -> bool:
    """Is this surely written in the program, and not only something the engine has no opinion about?"""
    if value.taints or depth > 4:
        return False
    if value.is_const or value.link is not None or value.refs[:1] and value.refs[0] in _FIXED_NAMES:
        return True
    if value.built and value.parts:
        return all(part.text is not None for part in value.parts)
    inside = [*(value.items or ()), *[item for _, item in value.mapping or ()]]
    return (value.items is not None or value.mapping is not None) and all(_is_fixed(item, depth + 1) for item in inside)


class CallFollower:
    """Runs the functions of one file with the values of each call."""

    def __init__(self, flow: "JavaScriptFlow") -> None:
        self.flow = flow
        self.frames: list[Frame] = []
        self.statements = 0
        self._infos: dict[tuple[int, int], FunctionInfo] = {}
        self._methods: dict[str, dict[int, FunctionInfo]] = defaultdict(dict)
        self._known: dict[tuple, Outcome] = {}
        self._rebound: dict[int, frozenset[str]] = {}
        self._followed: dict[int, set[int]] = defaultdict(set)  # function -> calls that were followed
        self._received: dict[tuple[str, int], set[object]] = defaultdict(set)  # parameter -> origins it got
        self._relocated: set[tuple[str, int, int]] = set()  # dangerous calls that are reported at the caller
        self.others: dict[tuple[str, int, int], list[Hit]] = defaultdict(list)  # the same report, reached from elsewhere

    # -- which function is it? ---------------------------------------------

    def info(self, node: Node, env: Env) -> FunctionInfo:
        key = node.start, id(env)
        if key not in self._infos:
            self._infos[key] = FunctionInfo(node, env, self.flow.function_name(node))
        return self._infos[key]

    def value(self, node: Node, env: Env) -> Value:
        """The function itself as a value."""
        return Value(kind="function", link=self.info(node, env))

    def add_method(self, name: str, info: FunctionInfo) -> None:
        self._methods[name].setdefault(info.node.start, info)

    def method(self, name: str) -> FunctionInfo | None:
        """The method of this name, if the file has only one."""
        found = self._methods.get(name, {})
        return next(iter(found.values())) if len(found) == 1 else None

    def target(self, function: Node, env: Env, receiver: Value | None) -> object:
        """The function of this file that a call uses."""
        function = unwrap(function)
        key = self.flow.key_of(function)
        value = env.get(key) if key else None
        if value is not None:
            return value.link
        if receiver is None:
            return None
        name = self.flow._property(function)
        if name is None:
            return None
        held = receiver.lookup(name)
        if held is not None:
            return held.link
        if receiver.refs[:1] == ("this",) or isinstance(receiver.link, LocalObject):
            return self.method(name)
        return None

    # -- calls -------------------------------------------------------------

    def call(self, call: "Call", function: Node, env: Env) -> Value | None:
        """The result of a call to a function of this file, or None when it cannot be followed."""
        args = call.args
        found = self.target(function, env, call.receiver)
        if found is None and call.method == "call" and call.receiver is not None:
            found, args = call.receiver.link, args[1:]
        if isinstance(found, Capture):
            found.values.extend(value for _, value in args[:1])
            return SAFE
        creates = call.node.kind == "new_expression"
        if found is LOCAL_CLASS and creates:
            return Value(kind="object", link=LocalObject())
        if not isinstance(found, FunctionInfo) or any(node.kind == "spread_element" for node, _ in args):
            return None
        outcome = self._run(found, call.node, args, env)
        if outcome is None:
            return Value(kind="object", link=LocalObject()) if creates else None
        self._followed[found.node.start].add(call.node.start)
        self._learn(found, args, outcome, env)
        if creates:
            return Value(kind="object", link=LocalObject())
        if not outcome.returns:
            return Value(kind="never")
        value = outcome.value
        if CLEANER.search(found.name):  # what the engine did not understand in there may still protect
            shown = f"{found.name}()"
            value = value.with_taints(t if t.cleared or t.checked_by else replace(t, checked_by=shown) for t in value.taints)
        return value if value.built else replace(value, parts=(Part(None, call.node, value.taints),))  # type: ignore[arg-type]

    def callback(self, info: FunctionInfo, values: list[Value]) -> Value | None:
        """A function that is given to another one by its name, such as ``fs.stat(file, answer)``."""
        if not self._may_enter(info):
            return None
        outcome = self._walk(info, values, [], None, exact=False)
        if outcome is None:
            return None
        for hit in outcome.hits:
            self.flow.keep(hit)
        return outcome.value

    def _may_enter(self, info: FunctionInfo) -> bool:
        if len(self.frames) >= MAX_CALL_DEPTH or self.statements > MAX_CALL_STATEMENTS:
            return False
        return all(frame.node is not info.node for frame in self.frames)

    def _run(self, info: FunctionInfo, node: Node, args: list[tuple[Node, Value]], env: Env, truth: bool | None = None) -> Outcome | None:
        if not self._may_enter(info):
            return None
        values, fields = self._enter(info, node.line, args, env)
        try:
            memo = (info.node.start, id(info.env), tuple(values), tuple(fields), truth)
            known = self._known.get(memo)
        except TypeError:  # an odd constant that cannot be compared
            memo, known = None, None
        if known is None:
            known = self._walk(info, values, fields, truth, exact=True)
            if known is None:
                return None
            if memo is not None:
                self._known[memo] = known
        if truth is None:
            for hit in known.hits:
                self.flow.keep(self._place(hit, info, node, args))
        return known

    def _enter(
        self, info: FunctionInfo, line: int, args: list[tuple[Node, Value]], env: Env
    ) -> tuple[list[Value], list[tuple[str, str, Value]]]:
        """Add the step into the function to the path of every value."""
        source = self.flow.source
        targets = parameters(info.node)
        values: list[Value] = []
        fields: list[tuple[str, str, Value]] = []
        for index, (node, value) in enumerate(args):
            target = targets[index] if index < len(targets) else None
            named = target.get("left") if target is not None and target.kind == "assignment_pattern" else target
            name = self.flow.text(named) if named is not None and named.kind == "identifier" else ""
            place = named.line if named is not None else info.node.line

            def move(taint: Taint, name: str = name, place: int = place) -> Taint:
                moved = taint.step(line, "flows", source.code(line), f"passed to {info.name}()")
                note = f"arrives in {info.name}(){' as ' + name if name else ''}"
                return moved.step(place, "flows", source.code(place), note)

            values.append(_with_step(_bare(value, passed=name), move))
            key = self.flow.key_of(node) if name else None
            if key is not None:  # request.file = ...; send(request)
                fields.extend((name, rest, _with_step(_bare(held), move)) for rest, held in self._fields(key, env))
        return values, fields

    @staticmethod
    def _fields(key: str, env: Env) -> list[tuple[str, Value]]:
        found: dict[str, Value] = {}
        scope: Env | None = env
        while scope is not None:
            for known in scope.dotted(key):
                if scope.vars[known].taints:
                    found.setdefault(known[len(key) :], scope.vars[known])
            scope = scope.outer
        return sorted(found.items(), key=lambda item: item[0])

    def _walk(
        self, info: FunctionInfo, values: list[Value], fields: list[tuple[str, str, Value]], truth: bool | None, exact: bool
    ) -> Outcome | None:
        frame = Frame(info.node)
        self.frames.append(frame)
        try:
            value, entry, exits = self.flow.walk(info.node, info.env, values, truth, exact, fields)
        except RecursionError:
            return None
        finally:
            self.frames.pop()
        return Outcome(value, self._proved(info, entry, exits), list(frame.hits.values()), returns=bool(exits))

    def leave(self, value: Value, line: int) -> Value:
        """What a followed function returns, without links to its code."""
        if not self.frames or self.frames[-1].node is not self.flow.function:
            return value
        code, note = self.flow.source.code(line), f"returned by {self.flow.function_name(self.flow.function)}()"
        return _with_step(_bare(value), lambda taint: taint.step(line, "flows", code, note))

    def received(self, function: Node, env: Env) -> None:
        """Remember what a parameter got, to judge guesses about it at the end."""
        for target in parameters(function):
            for leaf in leaves(target):
                value = env.vars.get(self.flow.text(leaf), SAFE)
                held = self._received[(self.flow.text(leaf), leaf.line)]
                held.update(taint.origin if taint.kind == PARAM and not taint.cleared else ("cleared", taint.cleared) for taint in value.taints)
                if not value.taints and not _is_fixed(value):
                    held.add("outside")

    # -- checks ------------------------------------------------------------

    def _names(self, function: Node) -> frozenset[str]:
        """Variables that the function gives a new value."""
        if function.start not in self._rebound:
            names = set()
            for node in function.walk():
                target = node.get(_ASSIGNMENTS[node.kind]) if node.kind in _ASSIGNMENTS else None
                if target is not None:
                    names.update(self.flow.text(leaf) for leaf in leaves(target) if target.kind != "member_expression")
            self._rebound[function.start] = frozenset(names)
        return self._rebound[function.start]

    def _proved(self, info: FunctionInfo, entry: Env, exits: list[Env]) -> dict[str, dict[tuple, frozenset]]:
        """What is known about each parameter on every way out of the function."""
        proved: dict[str, dict[tuple, frozenset]] = {}
        for target in parameters(info.node) if exits else ():
            named = target.get("left") if target.kind == "assignment_pattern" else target
            name = self.flow.text(named) if named is not None and named.kind == "identifier" else ""
            start = entry.vars.get(name)
            if not name or start is None or not start.taints or name in self._names(info.node):
                continue
            proved[name] = {
                origin: self._on_every_way([value for state in exits for value in [state.vars.get(name, start)]], origin)
                for origin in {taint.origin for taint in start.taints}
            }
        return proved

    def _on_every_way(self, values: list[Value], origin: tuple) -> frozenset:
        found = [taint.cleared for value in values for taint in value.taints if taint.origin == origin]
        if not found:  # nothing of it is left, because only an empty value gets here
            return frozenset((rule, "a check") for rule in (*self.flow.rules.javascript_rules, ADDRESS))
        rules = set.intersection(*({rule for rule, _ in cleared} for cleared in found))
        return frozenset(pair for cleared in found for pair in cleared if pair[0] in rules)

    def _learn(self, info: FunctionInfo, args: list[tuple[Node, Value]], outcome: Outcome, env: Env) -> bool:
        """``assertName(name)`` throws for bad names, so the name is safe afterwards."""
        learned = False
        for target, (node, given) in zip(parameters(info.node), args):
            named = target.get("left") if target.kind == "assignment_pattern" else target
            proved = outcome.proved.get(self.flow.text(named)) if named is not None else None
            key = self.flow.key_of(node)
            if not proved or key is None:
                continue
            value = env.get(key) or given
            taints = tuple(
                replace(taint, cleared=taint.cleared | proved[taint.origin]) if taint.origin in proved else taint for taint in value.taints
            )
            if taints == value.taints:
                continue
            learned = True
            if "." in key:
                env.set(key, value.with_taints(taints))
            else:
                env.update(key, value.with_taints(taints))
        return learned

    def check(self, node: Node, function: Node, truth: bool, env: Env) -> bool:
        """Use what ``isAllowed(name)`` proves about ``name`` when it returns ``truth``."""
        arguments, base = node.get("arguments"), function.get("object")
        found = self.target(function, env, self.flow.ev(base, env) if base is not None else None)
        if not isinstance(found, FunctionInfo) or arguments is None:
            return False
        args = [(item, self.flow.ev(item, env)) for item in arguments.children if unwrap(item).kind not in FUNCTIONS]
        if len(args) != len(arguments.children) or any(item.kind == "spread_element" for item, _ in args):
            return False
        if not any(value.taints for _, value in args):
            return False
        outcome = self._run(found, node, args, env, truth)
        return outcome is not None and self._learn(found, args, outcome, env)

    # -- reports -----------------------------------------------------------

    def _place(self, hit: Hit, info: FunctionInfo, node: Node, args: list[tuple[Node, Value]]) -> Hit:
        """Report at the call when the dangerous text was put together there.

        ``run("SELECT ... " + name)`` has to be repaired by the caller. The helper
        that only runs the text it gets is fine for everybody else.
        """
        value = hit.value
        if not isinstance(value, Value) or not value.passed or hit.extra.get("kind") != SOURCE:
            return hit
        if hit.rule.id in self.flow.rules.guarded("contained_path", javascript=True):
            return hit  # a path can be checked right where the file is opened
        names = [self.flow.text(t.get("left") or t if t.kind == "assignment_pattern" else t) for t in parameters(info.node)]
        original = next((given for name, (_, given) in zip(names, args) if name == value.passed), None)
        taint = next((t for t in original.taints if t.origin == hit.extra.get("origin")), None) if original is not None else None
        if original is None or taint is None:
            return hit
        assert isinstance(hit.node, Node)
        self._relocated.add((hit.rule.id, hit.node.start, hit.node.end))
        code = self.flow.source.code
        last = hit.steps[-1]
        inner = hit.extra.get("inner") or (last,)
        steps = (*taint.steps, Step(node.line, "flows", code(node.line), f"passed to {info.name}()"), *inner)  # type: ignore[misc]
        where = inner[-1].line  # type: ignore[index]
        advice = f"The text is built here and used in line {where}. Change both places together, as shown in the advice."
        extra = {**hit.extra, "advice": advice, "inner": inner}
        return replace(hit, node=node, steps=steps, value=original, arg=None, function=self.flow.function, extra=extra)

    # -- after the whole file ----------------------------------------------

    def _closed(self) -> set[tuple[str, int]]:
        """Parameters of functions that only this file can call, when all their calls were followed."""
        flow = self.flow
        calls: dict[str, set[int]] = defaultdict(set)
        functions: dict[str, list[Node]] = defaultdict(list)
        mentioned: set[str] = set()
        for node in flow.tree.walk():
            if node.kind not in {"identifier", "shorthand_property_identifier"}:
                continue
            name, parent = flow.text(node), node.parent
            if parent is None:
                continue
            if parent.kind in {"call_expression", "new_expression"} and node.field in {"function", "constructor"}:
                calls[name].add(parent.start)
                continue
            held = parent if parent.kind in FUNCTIONS else None
            if parent.kind == "variable_declarator" and node.field == "name":
                inner = parent.get("value")
                held = unwrap(inner) if inner is not None and unwrap(inner).kind in FUNCTIONS else None
            if held is None or node.field != "name":
                mentioned.add(name)
                continue
            above = [parent, parent.parent, parent.parent.parent if parent.parent is not None else None]
            if any(item is not None and item.kind == "export_statement" for item in above):
                mentioned.add(name)
            functions[name].append(held)
        shared = frozenset() if _MODULE.search(flow.source.text) else flow.source.used_elsewhere
        closed = set()
        for name, found in functions.items():
            if len(found) != 1 or name in mentioned or name in shared or not calls[name]:
                continue
            if calls[name] <= self._followed.get(found[0].start, set()):
                closed.update((flow.text(leaf), leaf.line) for target in parameters(found[0]) for leaf in leaves(target))
        return closed

    def _only_safe(self, closed: set[tuple[str, int]], rule: str) -> set[tuple[str, int]]:
        """Parameters for which every call passes something harmless for this rule."""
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

    def settle(self, hits: list[Hit]) -> list[Hit]:
        """Drop guesses about parameters when all calls are known, and double reports of one problem."""
        closed: set[tuple[str, int]] | None = None
        safe: dict[str, set[tuple[str, int]]] = {}
        kept = []
        for hit in hits:
            if hit.confidence is not Confidence.HIGH and hit.extra.get("kind") == PARAM and isinstance(hit.node, Node):
                key = hit.rule.id, hit.node.start, hit.node.end
                if key in self._relocated:
                    continue
                if closed is None:
                    closed = self._closed()
                if hit.rule.id not in safe:
                    safe[hit.rule.id] = self._only_safe(closed, hit.rule.id)
                harmless = safe[hit.rule.id]
                left = (each for each in (hit, *self.others[key]) if not self._answered(each, harmless))
                hit = next(left, None)  # type: ignore[assignment]
            if hit is not None:
                kept.append(hit)
        return kept

    @staticmethod
    def _answered(hit: Hit, harmless: set[tuple[str, int]]) -> bool:
        """True for a guess about parameters that never get anything dangerous."""
        origins = hit.extra.get("params") or ()
        return bool(origins) and all(origin[1:] in harmless for origin in origins)  # type: ignore[attr-defined,index]
