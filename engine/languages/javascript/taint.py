"""Follows outside data through JavaScript code.

The analyzer walks each function in order and keeps, for every variable, where
its value came from and which checks it passed. Callbacks run at the place where
they are written, because that is where they see the variables around them.
Other functions are not followed: the result of ``clean(name)`` is reported with
less confidence, and values from callers with "Medium" at most.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from ...deadline import Deadline
from ...flow import OTHER, PARAM, SOURCE, Hit, Step, Taint, merge_taints
from ...loader import IndexedSink, RuleSet
from ...models import Confidence, Language, Rule, Sink
from ...names import matches_any
from ...source import SourceFile
from ..python.guards import kept_characters
from ..python.html_context import ADDRESS, WHY, places
from ..python.knowledge import shell_text_index
from ..python.values import MAX_TEXT, SAFE, UNKNOWN, Env, Part, Value, join_values
from . import names as known
from .checks import condition, judge_call
from .guards import Regex, clear, harmless_for, prepare, refine
from .parser import CLASSES, FUNCTIONS, Node, literal, pieces, unwrap

MAX_LOOP_DEPTH = 3
_GAP = "?"  # stands for a value in the text that the evidence patterns look at


@dataclass(slots=True)
class Call:
    node: Node
    name: str
    shown: str
    args: list[tuple[Node, Value]]
    receiver: Value | None = None
    receiver_text: str = ""
    options: dict[str, Value] = field(default_factory=dict)

    def argument(self, index: int | None) -> tuple[Node | None, Value | None]:
        """The argument at ``index``; -1 is the last one."""
        if index is None or not self.args or index >= len(self.args):
            return None, None
        node, value = self.args[index]
        return (None, None) if value.kind == "function" else (node, value)

    @property
    def method(self) -> str:
        return self.name.rsplit(".", 1)[-1]


@dataclass(slots=True)
class _Loop:
    is_switch: bool
    exits: list[Env] = field(default_factory=list)


class JavaScriptFlow:
    def __init__(self, source: SourceFile, tree: Node, rules: RuleSet, deadline: Deadline) -> None:
        self.source, self.tree, self.rules, self.deadline = source, tree, rules, deadline
        self.known = rules.sources.javascript
        self.hits: list[Hit] = []
        self.failed: list[tuple[str, int]] = []
        self.function: Node | None = None
        self._plain = False  # the response was declared as JSON or plain text
        self._loops: list[_Loop] = []
        self._returned: list[Value] = []
        self._queue: list[tuple[Node, Env, list[Value] | None]] = []
        self._seen: set[int] = set()
        self._reported: dict[tuple[str, int, int], int] = {}

    # ----------------------------------------------------------------------
    # Entry point
    # ----------------------------------------------------------------------

    def run(self) -> list[Hit]:
        module = Env()
        self._guarded(lambda: self.block(self.tree.children, module), "The file", 1)
        self._drain()
        for node in self.tree.walk():  # functions behind code that never continues
            if node.kind in FUNCTIONS and node.start not in self._seen:
                self._later(node, module)
                self._drain()
        return self.hits

    def _guarded(self, work, name: str, line: int) -> None:
        try:
            work()
        except RecursionError:
            self.failed.append((name, line))

    def _later(self, node: Node, env: Env, known_values: list[Value] | None = None) -> None:
        if node.start not in self._seen:
            self._seen.add(node.start)
            self._queue.append((node, env, known_values))

    def _drain(self) -> None:
        while self._queue:
            node, outer, values = self._queue.pop(0)
            self._plain = False
            self._guarded(lambda: self._run(node, outer, values), f"{self.function_name(node)}()", node.line)

    def _run(self, node: Node, outer: Env, values: list[Value] | None) -> Value:
        """Walk through one function and give back what it returns."""
        self._seen.add(node.start)
        before = self.function, self._loops, self._returned, self._plain
        self.function, self._loops, self._returned = node, [], []
        try:
            env = Env(outer)
            self._bind_parameters(node, values, env)
            body = node.get("body")
            if body is not None and body.kind == "statement_block":
                self.block(body.children, env)
            elif body is not None:
                self._returned.append(self.ev(body, env))
            result = self._returned[0] if self._returned else SAFE
            for other in self._returned[1:]:
                result = join_values(result, other)
            return result
        finally:
            self.function, self._loops, self._returned, self._plain = before

    # ----------------------------------------------------------------------
    # Names and text
    # ----------------------------------------------------------------------

    def text(self, node: Node) -> str:
        return self.source.text[node.start : node.end]

    def function_name(self, node: Node | None) -> str:
        if node is None:
            return ""
        name = node.get("name")
        if name is None and node.parent is not None:
            name = node.parent.get("name") or node.parent.get("key") or node.parent.get("left")
        return re.sub(r"\s+", " ", self.text(name))[:60] if name is not None else "function"

    def key_of(self, node: Node | None) -> str | None:
        """The key of a variable, ``a.b`` and ``a["b"]`` being the same one."""
        if node is None:
            return None
        node = unwrap(node)
        if node.kind in {"identifier", "this", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}:
            return self.text(node)
        if node.kind in {"member_expression", "subscript_expression"}:
            base, name = self.key_of(node.get("object")), self._property(node)
            return f"{base}.{name}" if base and name is not None else None
        return None

    def _property(self, node: Node) -> str | None:
        """The name behind the dot or between the brackets, if it is constant."""
        prop = node.get("property")
        if prop is not None:
            return self.text(prop)
        index = node.get("index")
        if index is None:
            return None
        return self.text(index) if index.kind == "number" else literal(index, self.source)

    def name_of(self, node: Node | None, env: Env) -> str:
        """A dotted name with imports resolved: ``cp.exec`` becomes ``child_process.exec``."""
        if node is None:
            return ""
        node = unwrap(node)
        key = self.key_of(node)
        value = env.get(key) if key else None
        if value is not None and value.refs:
            return value.refs[0]
        if node.kind in {"member_expression", "subscript_expression"}:
            name = self._property(node)
            return known.canonical(f"{self.name_of(node.get('object'), env)}{'[]' if name is None else '.' + name}")
        if node.kind in {"call_expression", "new_expression"}:
            function = node.get("function") or node.get("constructor")
            name = self.name_of(function, env)
            arguments = node.get("arguments")
            if name == "require" and arguments is not None and arguments.children:
                module = literal(arguments.children[0], self.source)
                if module:
                    return known.module_name(module)
            if name.startswith("res.") and name[4:] in known.RESPONSE_CHAIN:
                return "res"  # res.status(404).send(text)
            return f"{name}()"
        if node.kind in {"identifier", "this"}:
            return known.canonical(self.text(node))
        return ""

    def method_name(self, call: Node) -> str:
        function = call.get("function")
        prop = unwrap(function).get("property") if function is not None else None
        return self.text(prop) if prop is not None else ""

    def is_callback(self, node: Node) -> bool:
        """The last argument of ``db.query(text, done)`` is a function, not a list of values."""
        return unwrap(node).kind in FUNCTIONS or known.CALLBACK_NAME.match(self.text(node)) is not None

    def _shown(self, node: Node, end: str = "()") -> str:
        text = re.sub(r"\s+", " ", self.text(node)).strip()
        return f"{text if len(text) <= 60 else '…' + text[-58:]}{end}"

    # ----------------------------------------------------------------------
    # Where data comes from
    # ----------------------------------------------------------------------

    def _input(self, node: Node, shown: str, kind: str = "") -> Value:
        """A read of outside data: the start of an attack path."""
        step = Step(node.line, "source", self.source.code(node.line), f"input enters through {shown}")
        local = matches_any(shown.removesuffix("()"), self.known.local)
        taint = Taint(SOURCE, shown, f"Input from {shown}", (step,), local=local)
        return Value(taints=(taint,), parts=(Part(None, node, (taint,)),), kind=kind)  # type: ignore[arg-type]

    def _bind_parameters(self, function: Node, values: list[Value] | None, env: Env) -> None:
        single = function.get("parameter")
        listed = function.get("parameters")
        parameters = [single] if single is not None else listed.children if listed is not None else []
        names = [self.text(item) for item in parameters]
        for index, item in enumerate(parameters):
            value = values[index] if values is not None and index < len(values) else None
            target = item
            if target.kind == "assignment_pattern":
                target = item.get("left") or item
            if target.kind == "rest_pattern" and target.children:
                target = target.children[-1]
            meaning = self.known.parameters.get(self.text(target)) if target.kind == "identifier" else None
            if meaning is None and index == 0 and target.kind == "object_pattern" and len(names) > 1:
                if self.known.parameters.get(names[1]) == "res":  # ({ query }, res) => ...
                    meaning = "req"
            if value is not None and (value.taints or value.refs or value.mapping):
                self._store(target, value, item, env, declare=True)
            elif meaning is not None:
                self._store(target, Value(refs=(meaning,)), item, env, declare=True)
            elif values is not None:
                self._store(target, SAFE, item, env, declare=True)
            else:
                self._store_unknown(target, env)

    def _store_unknown(self, target: Node, env: Env) -> None:
        """The parameters of a function whose callers are not known."""
        for node in target.walk():
            if node.kind not in {"identifier", "shorthand_property_identifier_pattern"} or node.field == "right":
                continue
            name = self.text(node)
            step = Step(node.line, "source", self.source.code(node.line), f"{name} is a parameter; what callers pass is not known")
            taint = Taint(PARAM, name, f"The parameter '{name}'", (step,))
            env.set(name, Value(taints=(taint,), parts=(Part(None, node, (taint,)),)))  # type: ignore[arg-type]

    # ----------------------------------------------------------------------
    # Statements. A handler returns True when the code after it is not reached.
    # ----------------------------------------------------------------------

    def block(self, body: list[Node], env: Env) -> bool:
        for statement in body:  # a function can be called above the line where it is written
            inner = statement.get("declaration") if statement.kind == "export_statement" else statement
            name = inner.get("name") if inner is not None and inner.kind in FUNCTIONS else None
            if name is not None:
                env.set(self.text(name), Value(refs=(known.LOCAL + self.text(name),), kind="function"))
        return any(self._statement(statement, env) for statement in body)

    def _statement(self, node: Node | None, env: Env) -> bool:
        if node is None:
            return False
        self.deadline.check()
        handler = getattr(self, f"_s_{node.kind}", None)
        if handler is not None:
            return bool(handler(node, env))
        if node.kind in FUNCTIONS:
            self._later(node, env)
        elif node.kind in {"ERROR", "else_clause", "labeled_statement", "with_statement", "finally_clause"}:
            return self.block(node.children, env)
        else:
            self.ev(node, env)
        return False

    def _s_statement_block(self, node: Node, env: Env) -> bool:
        return self.block(node.children, env)

    def _s_expression_statement(self, node: Node, env: Env) -> bool:
        for child in node.children:
            self.ev(child, env)
        inner = unwrap(node.children[0]) if node.children else node
        return inner.kind == "call_expression" and self.name_of(inner.get("function"), env) in known.STOPPERS

    def _s_lexical_declaration(self, node: Node, env: Env) -> None:
        for item in node.children:
            target, value = item.get("name"), item.get("value")
            if item.kind == "variable_declarator" and target is not None:
                self._store(target, self.ev(value, env) if value is not None else SAFE, item, env, declare=True)

    _s_variable_declaration = _s_lexical_declaration

    def _s_import_statement(self, node: Node, env: Env) -> None:
        module = known.module_name(literal(node.get("source"), self.source) or "")
        for item in node.walk() if module else ():
            if item.kind == "import_specifier":
                name = item.get("name")
                if name is not None:
                    env.set(self.text(item.get("alias") or name), Value(refs=(f"{module}.{self.text(name)}",)))
            elif item.kind == "identifier" and item.parent is not None and item.parent.kind in {"import_clause", "namespace_import"}:
                env.set(self.text(item), Value(refs=(module,)))

    def _s_export_statement(self, node: Node, env: Env) -> None:
        for child in node.children:
            self._statement(child, env)

    def _s_class_declaration(self, node: Node, env: Env) -> None:
        self.ev(node, env)

    def _s_return_statement(self, node: Node, env: Env) -> bool:
        self._returned.append(self.ev(node.children[0], env) if node.children else SAFE)
        return True

    def _s_throw_statement(self, node: Node, env: Env) -> bool:
        for child in node.children:
            self.ev(child, env)
        return True

    def _s_break_statement(self, node: Node, env: Env) -> bool:
        if self._loops:
            self._loops[-1].exits.append(env.copy())
        return True

    def _s_continue_statement(self, node: Node, env: Env) -> bool:
        loop = next((loop for loop in reversed(self._loops) if not loop.is_switch), None)
        if loop is not None:
            loop.exits.append(env.copy())
        return True

    def _s_if_statement(self, node: Node, env: Env) -> bool:
        test = node.get("condition")
        if test is not None:
            self.ev(test, env)
            prepare(self, test, env)
        other = env.copy()
        refine(self, test, True, env)
        refine(self, test, False, other)
        first = self._statement(node.get("consequence"), env)
        second = self._statement(node.get("alternative"), other)
        if first and not second:
            env.replace_with(other)
        elif not first and not second:
            env.merge(other)
        return first and second

    def _repeat(self, env: Env, body: list[Node], bind=None) -> None:
        """A loop: twice, so that a value from the end of the body reaches its start."""
        after = env.copy()
        for _ in range(2 if len(self._loops) < MAX_LOOP_DEPTH else 1):
            inside = after.copy()
            loop = _Loop(is_switch=False)
            self._loops.append(loop)
            try:
                if bind is not None:
                    bind(inside)
                ended = self.block(body, inside)
            finally:
                self._loops.pop()
            for state in [*([] if ended else [inside]), *loop.exits]:
                after.merge(state)
        env.replace_with(after)

    def _s_for_statement(self, node: Node, env: Env) -> None:
        self._statement(node.get("initializer"), env)
        test, step, body = node.get("condition"), node.get("increment"), node.get("body")
        self._repeat(env, [item for item in (test, body, step) if item is not None])

    def _s_while_statement(self, node: Node, env: Env) -> None:
        test, body = node.get("condition"), node.get("body")
        if test is not None:
            self.ev(test, env)
            prepare(self, test, env)
        self._repeat(env, [body] if body is not None else [], lambda inside: refine(self, test, True, inside))

    def _s_do_statement(self, node: Node, env: Env) -> None:
        self._repeat(env, [item for item in (node.get("body"), node.get("condition")) if item is not None])

    def _s_for_in_statement(self, node: Node, env: Env) -> None:
        left, right, body = node.get("left"), node.get("right"), node.get("body")
        items = self.ev(right, env) if right is not None else SAFE

        def bind(inside: Env) -> None:
            if left is not None:
                self._store(left, self._element(items), node, inside, declare=True)

        self._repeat(env, [body] if body is not None else [], bind)

    def _s_switch_statement(self, node: Node, env: Env) -> bool:
        subject, body = node.get("value"), node.get("body")
        if subject is not None:
            self.ev(subject, env)
            prepare(self, subject, env)
        loop = _Loop(is_switch=True)
        self._loops.append(loop)
        falling: Env | None = None
        has_default = False
        try:
            for case in body.children if body is not None else ():
                test = case.get("value")
                has_default = has_default or case.kind == "switch_default"
                state = env.copy()
                if test is not None and subject is not None and self.ev(test, env).is_const:
                    clear(self, subject, state, self.rules.guarded("allow_list", javascript=True), "comparison with a fixed value")
                if falling is not None:
                    state.merge(falling)
                ended = self.block([item for item in case.children if item is not test], state)
                falling = None if ended else state
        finally:
            self._loops.pop()
        ends = [*loop.exits, *([falling] if falling is not None else []), *([] if has_default else [env.copy()])]
        if not ends:
            return True
        env.replace_with(ends[0])
        for state in ends[1:]:
            env.merge(state)
        return False

    def _s_try_statement(self, node: Node, env: Env) -> bool:
        body, handler, final = node.get("body"), node.get("handler"), node.get("finalizer")
        failed = env.copy()
        ended = self._statement(body, env)
        if handler is not None:
            failed.merge(env)
            parameter = handler.get("parameter")
            if parameter is not None:
                self._store(parameter, SAFE, handler, failed, declare=True)
            caught = self._statement(handler.get("body"), failed)
            if ended and not caught:
                env.replace_with(failed)
            elif not caught:
                env.merge(failed)
            ended = ended and caught
        return self._statement(final, env) or ended

    # ----------------------------------------------------------------------
    # Assignments
    # ----------------------------------------------------------------------

    def _store(self, target: Node, value: Value, where: Node, env: Env, declare: bool = False) -> None:
        target = unwrap(target)
        if target.kind in {"identifier", "shorthand_property_identifier_pattern"}:
            self._write(self.text(target), self._moved(value, target, where), env, declare)
        elif target.kind in {"member_expression", "subscript_expression"}:
            self._put_inside(target, value, where, env)
        elif target.kind in {"assignment_pattern", "object_assignment_pattern"}:
            left, default = target.get("left"), target.get("right")
            if default is not None:
                value = join_values(value, self.ev(default, env)) if value.taints or value.is_const else value
            if left is not None:
                self._store(left, value, where, env, declare)
        elif target.kind == "rest_pattern" and target.children:
            self._store(target.children[-1], value, where, env, declare)
        elif target.kind == "array_pattern":
            for child in target.children:
                self._store(child, self._element(value), where, env, declare)
        elif target.kind == "object_pattern":
            for child in target.children:
                self._destructure(child, value, where, env, declare)

    def _destructure(self, item: Node, value: Value, where: Node, env: Env, declare: bool) -> None:
        """``const { id, q: term = "" } = req.query``"""
        key, target = item, item
        if item.kind == "pair_pattern":
            key, target = item.get("key") or item, item.get("value") or item
        elif item.kind == "object_assignment_pattern":
            key = item.get("left") or item
        elif item.kind == "rest_pattern":
            self._store(item, value, where, env, declare)
            return
        name = literal(key, self.source) or self.text(key)
        self._store(target, self._member(value, name, item), where, env, declare)

    def _write(self, name: str, value: Value, env: Env, declare: bool) -> None:
        env.set(name, value)
        if declare:
            return
        outer = env.outer
        while outer is not None:  # a callback changes a variable of the function around it
            if outer.is_local(name):
                outer.set(name, join_values(outer.vars[name], value))
                return
            outer = outer.outer

    def _moved(self, value: Value, target: Node, where: Node) -> Value:
        if not value.taints:
            return value
        note = f"stored in {self.text(target)}"
        return value.with_taints(t.step(where.line, "flows", self.source.code(where.line), note) for t in value.taints)

    def _put_inside(self, target: Node, value: Value, where: Node, env: Env) -> None:
        name = self.name_of(target, env)
        for entry in self.rules.assign_sinks(name):
            if where.kind in {"assignment_expression", "augmented_assignment_expression"} and value.kind != "object":
                arg = where.get("right")
                self._judge(entry.rule, entry.sink, where, arg, value, self._shown(target, ""), name.rsplit(".", 1)[0])
        key = self.key_of(target)
        if key is not None:
            env.set(key, self._moved(value, target, where))
            return
        base = self.key_of(target.get("object"))  # table[x] = value
        held = env.get(base) if base else None
        if base and held is not None and value.taints:
            env.set(base, replace(held, taints=merge_taints(held.taints, value.taints), const=UNKNOWN, items=None))

    # ----------------------------------------------------------------------
    # Expressions
    # ----------------------------------------------------------------------

    def ev(self, node: Node, env: Env) -> Value:
        self.deadline.check()
        handler = getattr(self, f"_e_{node.kind}", None)
        if handler is not None:
            return handler(node, env)
        if node.kind in FUNCTIONS:
            self._later(node, env)
            return Value(kind="function")
        if node.kind in CLASSES:
            return self._class(node, env)
        for child in node.children:
            self._statement(child, env)
        return SAFE

    def _class(self, node: Node, env: Env) -> Value:
        body = node.get("body")
        for item in body.children if body is not None else ():
            value = item.get("value")
            if item.kind in FUNCTIONS:
                self._later(item, env)
            elif value is not None:
                self.ev(value, env)
        return SAFE

    def _e_parenthesized_expression(self, node: Node, env: Env) -> Value:
        return self.ev(node.children[0], env) if node.children else SAFE

    _e_await_expression = _e_spread_element = _e_parenthesized_expression
    _e_jsx_expression = _e_parenthesized_expression

    def _e_sequence_expression(self, node: Node, env: Env) -> Value:
        return [SAFE, *(self.ev(child, env) for child in node.children)][-1]

    def _e_string(self, node: Node, env: Env) -> Value:
        text = literal(node, self.source) or ""
        return Value(const=text, text=text[:MAX_TEXT])

    def _e_number(self, node: Node, env: Env) -> Value:
        text = self.text(node).replace("_", "")
        try:
            return Value(const=int(text) if text.isdigit() else float(text))
        except ValueError:
            return SAFE

    def _e_true(self, node: Node, env: Env) -> Value:
        return Value(const=True)

    def _e_false(self, node: Node, env: Env) -> Value:
        return Value(const=False)

    def _e_null(self, node: Node, env: Env) -> Value:
        return Value(const=None)

    _e_undefined = _e_null

    def _e_regex(self, node: Node, env: Env) -> Value:
        pattern, flags = node.get("pattern"), node.get("flags")
        return Value(const=Regex(self.text(pattern) if pattern else "", self.text(flags) if flags else ""), kind="regex")

    def _e_identifier(self, node: Node, env: Env) -> Value:
        name = self.text(node)
        value = env.get(name)
        if value is None:
            return Value(refs=(known.canonical(name),))
        return replace(value, parts=(Part(None, node, value.taints),)) if value.taints and not value.parts else value  # type: ignore[arg-type]

    _e_shorthand_property_identifier = _e_identifier

    def _e_this(self, node: Node, env: Env) -> Value:
        return env.get("this") or Value(refs=("this",))

    def _e_member_expression(self, node: Node, env: Env) -> Value:
        key = self.key_of(node)
        value = env.get(key) if key else None
        base = node.get("object")
        if value is not None or base is None:
            return value or SAFE
        return self._member(self.ev(base, env), self._property(node) or "", node)

    def _e_subscript_expression(self, node: Node, env: Env) -> Value:
        name = self._property(node)
        if name is not None:
            return self._e_member_expression(node, env)
        base, index = node.get("object"), node.get("index")
        if index is not None:
            self.ev(index, env)
        held = self.ev(base, env) if base is not None else SAFE
        return self._member(held, "[]", node) if held.refs else self._element(held)

    def _member(self, base: Value, name: str, node: Node) -> Value:
        """``base.name``, also when it is taken apart with ``const { name } = base``."""
        if name == "length" or name in {"0", "1"} and base.refs[:1] == ("process.argv",):
            return SAFE  # argv[0] and argv[1] are node and the script itself
        if base.refs:
            full = known.canonical(f"{base.refs[0]}.{name}")
            found = self.rules.js_source_attribute(full)
            if found is not None:
                read = self._input(node, found, "object" if name in known.OBJECTS else "")
                return replace(read, refs=(full,)) if full == "process.argv" else read
            if not base.taints:
                return Value(refs=(full,))
        if base.kind == "element" and name == "value":
            return self._input(node, "an input field")
        held = base.lookup(name)
        if held is not None:
            return held
        if base.items is not None and name.isdigit():
            return base.items[int(name)] if int(name) < len(base.items) else SAFE
        return self._element(base, "object" if name in known.OBJECTS else "", node)

    @staticmethod
    def _element(value: Value, kind: str = "", node: Node | None = None) -> Value:
        """Something out of a list or an object: it comes from the same place."""
        if not value.taints:
            return SAFE
        parts = (Part(None, node, value.taints),) if node is not None else ()  # type: ignore[arg-type]
        return Value(taints=value.taints, parts=parts, kind=kind)

    # -- text ---------------------------------------------------------------

    def _concat(self, values: list[Value], nodes: list[Node | None]) -> Value:
        if values and all(isinstance(value.const, (str, int)) for value in values):
            joined = "".join(str(value.const) for value in values)[:MAX_TEXT]
            return Value(const=joined, text=joined)
        parts: list[Part] = []
        for value, node in zip(values, nodes, strict=True):
            if value.is_const:
                parts.append(Part(str(value.const), None))
            elif len(value.parts) > 1:
                parts.extend(value.parts)
            else:
                parts.append(Part(None, node, value.taints))  # type: ignore[arg-type]
        leading = next((value for value in values if value.const != ""), SAFE)
        return Value(
            taints=merge_taints(*(value.taints for value in values)),
            lead=leading.lead if leading.built else leading.taints,
            text="".join(str(value.const) if value.is_const else value.text or _GAP for value in values)[:MAX_TEXT],
            built=True,
            parts=tuple(parts),
        )

    def _e_template_string(self, node: Node, env: Env) -> Value:
        values: list[Value] = []
        nodes: list[Node | None] = []
        for piece in pieces(node, self.source):
            is_node = isinstance(piece, Node)
            values.append(self.ev(piece, env) if is_node else Value(const=piece, text=piece[:MAX_TEXT]))  # type: ignore[arg-type,index]
            nodes.append(piece if is_node else None)  # type: ignore[arg-type]
        return self._concat(values, nodes) if values else Value(const="")

    def _e_binary_expression(self, node: Node, env: Env) -> Value:
        left, right = node.get("left"), node.get("right")
        if left is None or right is None:
            return SAFE
        if node.op == "+":
            operands: list[Node] = [right]
            first = left
            while first.kind == "binary_expression" and first.op == "+":  # long chains must not nest
                inner_left, inner_right = first.get("left"), first.get("right")
                if inner_left is None or inner_right is None:
                    break
                operands.append(inner_right)
                first = inner_left
            operands.append(first)
            operands.reverse()
            return self._concat([self.ev(item, env) for item in operands], list(operands))
        if node.op in {"&&", "||", "??"}:
            first_value = self.ev(left, env)
            inside = env.copy()
            if node.op != "??":
                refine(self, left, node.op == "&&", inside)
            second_value = self.ev(right, inside)
            return second_value if node.op == "&&" else join_values(first_value, second_value)
        self.ev(left, env)
        self.ev(right, env)
        return SAFE  # a number or a yes/no answer

    def _e_unary_expression(self, node: Node, env: Env) -> Value:
        for child in node.children:
            self.ev(child, env)
        return SAFE

    _e_update_expression = _e_unary_expression

    def _e_ternary_expression(self, node: Node, env: Env) -> Value:
        test, first, second = node.get("condition"), node.get("consequence"), node.get("alternative")
        if test is None or first is None or second is None:
            return SAFE
        self.ev(test, env)
        prepare(self, test, env)
        yes, no = env.copy(), env.copy()
        refine(self, test, True, yes)
        refine(self, test, False, no)
        return join_values(self.ev(first, yes), self.ev(second, no))

    def _e_assignment_expression(self, node: Node, env: Env) -> Value:
        left, right = node.get("left"), node.get("right")
        value = self.ev(right, env) if right is not None else SAFE
        if left is not None:
            self._store(left, value, node, env)
        return value

    def _e_augmented_assignment_expression(self, node: Node, env: Env) -> Value:
        left, right = node.get("left"), node.get("right")
        if left is None or right is None:
            return SAFE
        old, new = self.ev(left, env), self.ev(right, env)
        if node.op == "+=":
            value = self._concat([old, new], [left, right]) if not old.refs else new
        elif node.op in {"||=", "??=", "&&="}:
            value = join_values(old, new)
        else:
            value = SAFE
        self._store(left, value, node, env)
        return value

    # -- objects, lists, JSX ------------------------------------------------

    def _e_object(self, node: Node, env: Env) -> Value:
        mapping: list[tuple[object, Value]] = []
        spread: tuple[Taint, ...] = ()
        for item in node.children:
            if item.kind == "pair":
                key, value = item.get("key"), item.get("value")
                if key is not None and value is not None:
                    name = literal(key, self.source) or self.text(key)
                    mapping.append((name, self.ev(value, env)))
            elif item.kind == "shorthand_property_identifier":
                mapping.append((self.text(item), self.ev(item, env)))
            elif item.kind == "spread_element":
                spread = merge_taints(spread, self.ev(item, env).taints)
            elif item.kind in FUNCTIONS:
                self._later(item, env)
        taints = merge_taints(spread, *(value.taints for _, value in mapping))
        return Value(taints=taints, mapping=tuple(mapping), kind="object")

    def _e_array(self, node: Node, env: Env) -> Value:
        values = [self.ev(child, env) for child in node.children]
        fixed = not any(child.kind == "spread_element" for child in node.children)
        return Value(
            taints=merge_taints(*(value.taints for value in values)),
            text=" ".join(value.text for value in values if value.text)[:MAX_TEXT],
            built=any(value.built for value in values),
            items=tuple(values) if fixed else None,
            kind="list",
        )

    def _e_jsx_attribute(self, node: Node, env: Env) -> Value:
        """``<p dangerouslySetInnerHTML={{ __html: text }} />`` writes HTML like innerHTML does."""
        if len(node.children) < 2:
            return SAFE
        name, value = self.text(node.children[0]), self.ev(node.children[1], env)
        for key, inner in value.mapping or ():
            for entry in self.rules.assign_sinks(f"{name}.{key}"):
                self._judge(entry.rule, entry.sink, node, node.children[1], inner, name)
        return SAFE

    # ----------------------------------------------------------------------
    # Calls
    # ----------------------------------------------------------------------

    def _e_call_expression(self, node: Node, env: Env) -> Value:
        function = node.get("function") or node.get("constructor")
        arguments = node.get("arguments")
        if function is None:
            return SAFE
        function = unwrap(function)
        if function.kind == "sequence_expression" and function.children:  # Babel writes (0, _fs.readFile)(name)
            function = unwrap(function.children[-1])
        if arguments is not None and arguments.kind == "template_string":
            text = self._e_template_string(arguments, env)
            return text if self.name_of(function, env) == "String.raw" else SAFE  # sql`...${id}` keeps values apart
        given = arguments.children if arguments is not None else []
        args = [(item, Value(kind="function") if unwrap(item).kind in FUNCTIONS else self.ev(item, env)) for item in given]
        if function.kind in FUNCTIONS:  # (function () { ... })()
            return self._run(function, env, [value for _, value in args])
        receiver, receiver_node = None, function.get("object")
        if receiver_node is not None:
            receiver = self.ev(receiver_node, env)
        elif function.kind != "identifier":
            self.ev(function, env)
        call = Call(node, self.name_of(function, env), self._shown(function), args, receiver)
        if receiver_node is not None:
            call.receiver_text = self.name_of(receiver_node, env)
        for _, value in args:
            call.options.update({str(key): held for key, held in value.mapping or ()})
        if node.kind == "new_expression":
            call.shown = f"new {call.shown}"
        self._note_content_type(call)
        found = self.rules.call_sinks(Language.JAVASCRIPT, call.name)
        for entry in found:
            self._check_call(entry, call)
        returned = self._callbacks(call, env)
        return self._result(call, env, returned, bool(found))

    _e_new_expression = _e_call_expression

    def _note_content_type(self, call: Call) -> None:
        if call.method in known.CONTENT_TYPE_CALLS and call.receiver is not None and call.receiver.refs[:1] == ("res",):
            texts = [value.const for _, value in call.args] + [value.const for value in call.options.values()]
            declared = [text for text in texts if isinstance(text, str)]
            if any(known.PLAIN_CONTENT.search(text) for text in declared):
                self._plain = True
            elif any("html" in text for text in declared):
                self._plain = False

    # -- callbacks ----------------------------------------------------------

    def _callbacks(self, call: Call, env: Env) -> Value | None:
        """Walk through the functions given to a call, with what is known about their parameters."""
        returned: Value | None = None
        for index, (item, _) in enumerate(call.args):
            function = unwrap(item)
            if function.kind not in FUNCTIONS:
                continue
            values = self._callback_values(call, function, index)
            if call.method not in known.ITERATORS | {"reduce"} and env.outer is None and self.function is None:
                self._later(function, env, values)
            else:
                returned = self._run(function, env, values)
        return returned

    def _callback_values(self, call: Call, function: Node, index: int) -> list[Value]:
        if call.method in known.ITERATORS | known.PROMISES and call.receiver is not None:
            return [self._element(call.receiver)]
        if call.method == "reduce" and call.receiver is not None:
            return [call.args[1][1] if len(call.args) > 1 else SAFE, self._element(call.receiver)]
        event = call.args[0][1].const if index > 0 else None
        for entry in self.known.callbacks:
            if matches_any(call.name, [entry.call]) and (entry.event is None or entry.event == event):
                value = self._input(call.node, entry.shown)
                return [Value(mapping=((entry.attribute, value),)) if entry.attribute else value]
        return self._handler_values(call, function)

    def _handler_values(self, call: Call, function: Node) -> list[Value]:
        """``app.get("/x", (a, b) => ...)``: a is the request, whatever its name is."""
        routed = call.method in known.ROUTE_METHODS and known.ROUTER.search(call.receiver_text)
        listed = function.get("parameters")
        names = [self.text(item) for item in listed.children] if listed is not None else []
        if not (routed or call.name in known.SERVERS) or len(names) < 2 or names[0] in self.known.parameters:
            return []
        response = Value(refs=("res",)) if names[1] not in {"reply", "h"} else SAFE
        pair = [Value(refs=("req",)), response]
        return [SAFE, *pair] if len(names) == 4 else pair

    # -- results ------------------------------------------------------------

    def _result(self, call: Call, env: Env, returned: Value | None, is_sink: bool) -> Value:
        name, method, receiver, node = call.name.removeprefix(known.LOCAL), call.method, call.receiver, call.node
        values = [value for _, value in call.args]
        carried = merge_taints(*(value.taints for value in values))
        if name == "require" and values and isinstance(values[0].const, str):
            return Value(refs=(known.module_name(values[0].const),))
        if name in {"util.promisify", "promisify"} and values:
            return values[0]
        if method in known.RESPONSE_CHAIN and receiver is not None and receiver.refs[:1] == ("res",):
            return receiver
        if receiver is None or receiver.refs or name.startswith("process."):
            found = self.rules.js_source_call(name)
            if found is not None:
                return self._input(node, found.removeprefix("*.") + "()")
        if method in known.ELEMENT_LOOKUPS:
            return Value(kind="element")
        cleaned = self.rules.sanitized_by_call(name, javascript=True)
        if cleaned:
            taints = tuple(taint.clear(cleaned, name) for taint in carried)
            return Value(taints=taints, parts=(Part(None, node, taints),), text=_GAP)  # type: ignore[arg-type]
        if name in known.PATH_CALLS:
            return self._path(call, method)
        if name in known.THROUGH:
            kind = "object" if name in known.OBJECT_RESULTS else ""
            first = values[0] if values else SAFE
            if len(values) == 1 and not kind:
                return replace(first, parts=(Part(None, node, first.taints),), const=UNKNOWN)  # type: ignore[arg-type]
            return Value(taints=carried, parts=(Part(None, node, carried),), kind=kind)  # type: ignore[arg-type]
        if name == "RegExp" and values and isinstance(values[0].const, str):
            return Value(const=Regex(values[0].const), kind="regex")
        if name in {"Set", "Map"}:
            return Value(taints=carried, kind="list")
        if receiver is not None:
            answer = self._method(call, method, receiver, values, carried, env, returned)
            if answer is not None:
                return answer
        if is_sink or known.OUTSIDE_WORLD.search(name):
            return SAFE
        return self._unknown(call, merge_taints(carried, receiver.taints if receiver is not None else ()))

    def _path(self, call: Call, method: str) -> Value:
        """``path.join(base, name)`` resolves ``..`` but can still end up outside of ``base``."""
        joined = self._concat([value for _, value in call.args], [item for item, _ in call.args])
        if not joined.taints:
            return replace(joined, parts=(), built=False, const=UNKNOWN)
        taints = tuple(replace(taint, normalized=True) for taint in joined.taints)
        lead = {taint.origin for taint in joined.lead}
        return Value(
            taints=taints,
            lead=tuple(taint for taint in taints if taint.origin in lead),
            text=joined.text,
            built=len(call.args) > 1,
            kind="path",
        )

    def _method(
        self, call: Call, method: str, receiver: Value, values: list[Value], carried: tuple[Taint, ...], env: Env, returned: Value | None
    ) -> Value | None:
        node = call.node
        if method in known.HARMLESS_METHODS:
            return SAFE
        if method in known.GROWERS:
            self._grow(call, values, env)
            return SAFE
        if method in {"map", "flatMap", "reduce"} | known.PROMISES:
            if returned is not None:
                return replace(returned, const=UNKNOWN, items=None, parts=(), text=str(returned.const) if returned.is_const else returned.text)
            if call.args and call.args[0][1].refs:  # names.map(escapeHtml)
                cleaned = self.rules.sanitized_by_call(call.args[0][1].refs[0].removeprefix(known.LOCAL), javascript=True)
                return Value(taints=tuple(taint.clear(cleaned, "map()") for taint in receiver.taints))
        if method in known.ITERATORS:
            return receiver
        if method == "join" and receiver.kind != "path":
            return replace(receiver, built=receiver.built or len(receiver.items or ()) > 1, kind="", items=None, parts=())
        if method == "concat":
            return self._concat([receiver, *values], [None, *(item for item, _ in call.args)])
        if method in {"replace", "replaceAll"} and len(values) > 1 and values[1].taints:
            return self._filled(call, receiver, values)
        if method in {"replace", "replaceAll"} and receiver.taints:
            return self._replaced(call, method, receiver, values)
        if method == "match" and receiver.taints:
            return self._matched(receiver, values)
        if method in {"bind", "call", "apply"}:
            return receiver if method == "bind" else None
        if method in known.TEXT_METHODS and receiver.taints:
            kept = receiver.parts if method in known.SAME_TEXT and len(receiver.parts) > 1 else (Part(None, node, receiver.taints),)
            return replace(receiver, parts=kept, kind="", items=None, mapping=None)  # type: ignore[arg-type]
        return None

    def _grow(self, call: Call, values: list[Value], env: Env) -> None:
        """``rows.push("<li>" + name)``"""
        function = call.node.get("function")
        key = self.key_of(unwrap(function).get("object")) if function is not None else None
        held = env.get(key) if key else None
        if not key or held is None or held.refs:
            return
        joined = held
        for value in values:
            text = str(value.const) if value.is_const else value.text
            joined = Value(
                taints=merge_taints(joined.taints, value.taints),
                lead=joined.lead,
                text=f"{joined.text} {text}"[:MAX_TEXT],
                built=joined.built or value.built,
                kind="list",
            )
        if "." in key:
            env.set(key, joined)
        else:
            self._write(key, joined, env, declare=False)

    def _filled(self, call: Call, receiver: Value, values: list[Value]) -> Value:
        """``"ping {host}".replace("{host}", host)`` puts a value into a text."""
        text, wanted, new = receiver.const, values[0].const, values[1]
        filled = call.args[1][0]
        if isinstance(text, str) and isinstance(wanted, str) and wanted in text:
            before, _, after = text.partition(wanted)
            pieces = [Value(const=before, text=before), new, Value(const=after, text=after)]
            return self._concat(pieces, [None, filled, None])
        joined = self._concat([receiver, new], [None, filled])
        return replace(joined, parts=(Part(None, call.node, joined.taints),))  # type: ignore[arg-type]

    def _matched(self, receiver: Value, values: list[Value]) -> Value:
        """``url.match(/^([^?]*)/)[1]`` is still a piece of the input, but the pattern may have limited it."""
        wanted = values[0].const if values else None
        allowed = wanted.whole_text() if isinstance(wanted, Regex) else None
        cleared = harmless_for(self, allowed) if allowed is not None else frozenset()
        taints = tuple(replace(taint.clear(cleared, "match()"), checked_by="match()") for taint in receiver.taints)
        return Value(taints=taints, kind="list")

    def _replaced(self, call: Call, method: str, receiver: Value, values: list[Value]) -> Value:
        """``text.replace(/[^a-z]/g, "")`` keeps only harmless characters; without ``g`` it changes just the first."""
        result = replace(receiver, parts=(Part(None, call.node, receiver.taints),))  # type: ignore[arg-type]
        if len(values) < 2:
            return result
        wanted, new = values[0].const, values[1].const
        everywhere = method == "replaceAll" or isinstance(wanted, Regex) and "g" in wanted.flags
        if not everywhere:
            return result
        cleared: frozenset[str] = frozenset()
        if isinstance(wanted, Regex) and isinstance(new, str):
            kept = kept_characters(wanted.pattern, new)
            if kept is not None and "i" in wanted.flags:
                kept |= {char.swapcase() for char in kept}
            if kept is not None:
                cleared = harmless_for(self, kept)
        pattern = wanted.pattern if isinstance(wanted, Regex) else wanted
        if isinstance(pattern, str) and re.fullmatch(r"<|\[[^\]^][^\]]*\]", pattern) and "<" in pattern and new != "<":
            cleared |= frozenset(self.rules.escapers)
        return result.with_taints(taint.clear(cleared, f"{method}()") for taint in result.taints) if cleared else result

    def _unknown(self, call: Call, carried: tuple[Taint, ...]) -> Value:
        """The engine does not look into other functions, so it says so instead of guessing."""
        traced = [taint for taint in carried if taint.kind != PARAM]
        if not traced:
            return SAFE
        shown, line = call.shown, call.node.line
        code = self.source.code(line)
        taints = tuple(
            replace(
                taint.step(line, "flows", code, f"passes through {shown}, which is not analysed"),
                kind=OTHER,
                name=shown,
                phrase=f"The result of {shown}, which received {taint.phrase[0].lower() + taint.phrase[1:]},",
                normalized=False,
            )
            if taint.kind == SOURCE
            else taint
            for taint in traced
        )
        return Value(taints=taints, parts=(Part(None, call.node, taints),))  # type: ignore[arg-type]

    # ----------------------------------------------------------------------
    # Sinks
    # ----------------------------------------------------------------------

    def _check_call(self, entry: IndexedSink, call: Call) -> None:
        rule, sink = entry.rule, entry.sink
        verdict = condition(sink, call)
        if verdict is False or self._plain and call.name.startswith("res."):
            return
        if rule.kind == "call":
            judge_call(self, rule, sink, call, verdict is None)
            return
        node, value = call.argument(sink.arg)
        if node is None or value is None:
            return
        if sink.form == "shell_argv":
            value = self._shell_text(call)
        elif value.kind == "object" and (value.mapping is not None or rule.id in self.rules.escapers):
            value = value.lookup("sql") or value.lookup("text")  # query({ sql: ..., values: [...] })
        if value is None:
            return
        if rule.id in self.rules.parameterized and any(held.kind != "function" and not self.is_callback(item) for item, held in call.args[1:]):
            # query(text, values) is the safe form, unless the text was still put together from a parameter.
            value = value.with_taints(t for t in value.taints if t.kind == SOURCE or value.built)
        self._judge(rule, sink, call.node, node, value, call.shown, call.receiver_text, verdict is None)

    @staticmethod
    def _shell_text(call: Call) -> Value | None:
        """``spawn("sh", ["-c", text])`` still uses a shell."""
        if len(call.args) < 2 or call.args[1][1].items is None:
            return None
        words = [call.args[0][1], *(call.args[1][1].items or ())]
        start = shell_text_index([word.const if word.is_const else None for word in words])
        if start is None:
            return None
        rest = words[start:]
        return Value(taints=merge_taints(*(word.taints for word in rest)), built=any(word.built for word in rest))

    @staticmethod
    def _proof(sink: Sink, value: Value, receiver: str) -> bool | None:
        """Does the code look like the thing the rule is about? None: the rule does not ask."""
        if not sink.evidence and not sink.receiver:
            return None
        if sink.receiver and receiver and re.search(sink.receiver, receiver):
            return True
        return bool(sink.evidence and re.search(sink.evidence, value.text))

    def _judge(
        self, rule: Rule, sink: Sink, node: Node, arg: Node | None, value: Value, shown: str, receiver: str = "", uncertain: bool = False
    ) -> None:
        if sink.evidence_required and not re.search(sink.evidence, value.text):
            return
        if sink.receiver_required and not re.search(sink.receiver, receiver):
            return
        live = [taint for taint in value.taints if taint.live(rule.id, sink.ignore_sanitizers)]
        if not live:
            self._judge_place(rule, sink, node, arg, value, shown)
            return
        lead = {taint.origin for taint in value.lead}
        proof = self._proof(sink, value, receiver)

        def allowed(taint: Taint, policy: str) -> bool:
            if policy == "never" or policy == "built" and not value.built:
                return False
            return not (rule.origins.skip_first and policy == "built" and taint.origin in lead)

        inputs = [t for t in live if t.kind == SOURCE and (not t.local or allowed(t, rule.origins.local))]
        if inputs:
            taint = min(inputs, key=lambda item: item.local)
            if uncertain:
                confidence, reason = Confidence.MEDIUM, "One argument of the call is not constant, so the call may be safe."
            elif taint.checked_by:
                confidence = Confidence.MEDIUM
                reason = f"The value is checked by {taint.checked_by}, but the engine cannot see what that check does."
            elif sink.receiver and proof is False:
                confidence, reason = Confidence.MEDIUM, "The input reaches this call, but it may not be a database call."
            else:
                confidence = Confidence.HIGH
                reason = f"The value was followed from {taint.name} to {shown} and passes no sanitizer on the way."
            self.report(rule, sink, node, arg, value, taint, confidence, reason, shown)
            return
        if sink.sources_only or proof is False:
            return
        for kind, policy in ((PARAM, rule.origins.param), (OTHER, rule.origins.other)):
            for taint in live:
                if taint.kind == kind and allowed(taint, policy):
                    if kind == PARAM:
                        reason = f"The value comes from the parameter '{taint.name}'. What callers pass is not known."
                    else:
                        reason = f"The value comes from {taint.name}, which the engine cannot see into."
                    self.report(rule, sink, node, arg, value, taint, Confidence.MEDIUM, reason, shown)
                    return

    def _judge_place(self, rule: Rule, sink: Sink, node: Node, arg: Node | None, value: Value, shown: str) -> None:
        """Input that was escaped, but stands where escaping does not help, such as inside a script."""
        escapers = self.rules.escapers.get(rule.id)
        if not escapers:
            return
        for part, place in zip(value.parts, places(value.parts), strict=True):
            if place not in WHY:
                continue
            for taint in part.taints:
                escaped = not taint.live(rule.id) and taint.live(rule.id, escapers)
                if not escaped or taint.kind != SOURCE or taint.local or place == ADDRESS and not taint.live(ADDRESS):
                    continue
                if place == ADDRESS:
                    confidence, reason = Confidence.MEDIUM, "The address may be checked in a way the engine cannot follow."
                else:
                    confidence = Confidence.HIGH
                    reason = f"The value was followed from {taint.name} to a place where escaping has no effect."
                message = f"{taint.phrase} is escaped before it reaches {shown}, but {WHY[place]}."
                self.report(rule, sink, node, arg, value, taint, confidence, reason, shown, message)
                return

    def report(
        self,
        rule: Rule,
        sink: Sink,
        node: Node,
        arg: Node | None,
        value: Value | None,
        taint: Taint | None,
        confidence: Confidence,
        reason: str,
        shown: str,
        message: str = "",
    ) -> None:
        steps = taint.steps if taint else ()
        # The end of a chain such as $("#a").html(x) can stand many lines below its start.
        line = arg.line if arg is not None else node.line
        hit = Hit(
            rule=rule,
            sink=sink,
            node=node,
            confidence=confidence,
            reason=reason,
            sink_name=shown,
            source_phrase=taint.phrase if taint else "",
            steps=(*steps, Step(line, "sink", self.source.code(line), f"reaches {shown}")),
            arg=arg,
            value=value,
            function=self.function,
            extra={"message": message} if message else {},
        )
        key = rule.id, node.start, node.end
        known_at = self._reported.get(key)
        if known_at is None:  # loops are walked through twice
            self._reported[key] = len(self.hits)
            self.hits.append(hit)
        elif confidence.rank < self.hits[known_at].confidence.rank:
            self.hits[known_at] = hit
