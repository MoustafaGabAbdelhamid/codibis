"""Follows C values from one function of a file into another.

A call such as ``copy_name(name, argv[1])`` is walked with the buffers and texts
of this call, so ``strcpy(out, in)`` inside is judged with the real size of
``name``. What the function writes through its pointers, and what it frees,
is known to the caller afterwards.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

from ...flow import PARAM, Hit, Taint
from ...models import Confidence
from .lexer import IDENT, STRING, Token
from .parser import Function, Range
from .state import CValue, Scope, State, join, merge

if TYPE_CHECKING:
    from .checks import CCall, CFlow

MAX_CALL_DEPTH = 5
MAX_CALL_STATEMENTS = 12_000  # statements walked inside calls, for one file
_CHANGES = {"=", "+=", "-=", "++", "--"}


@dataclass
class Frame:
    function: Function
    returns: list[CValue] = field(default_factory=list)
    exits: list[State] = field(default_factory=list)
    spans: list[Range] = field(default_factory=list)  # what each return statement gives back


@dataclass
class Outcome:
    value: CValue
    state: State
    returns: bool = True


class CCallFollower:
    def __init__(self, flow: "CFlow", functions: list[Function]) -> None:
        self.flow = flow
        self.frames: list[Frame] = []
        self.statements = 0
        self.globals: set[str] = set()
        self.stopped: set[int] = set()  # calls that never come back
        names = [function.name for function in functions]
        self.functions = {function.name: function for function in functions if names.count(function.name) == 1}
        self._known: dict[tuple, Outcome] = {}
        self._followed: dict[str, set[int]] = defaultdict(set)
        self._calls: dict[str, set[int]] = defaultdict(set)
        self._mentioned: set[str] = set()
        self._in_macros: set[str] = set()
        self._bodies = {f.name: self._body(f) for f in functions}
        definitions = {(f.name, f.line) for f in functions}
        tokens = flow.tokens
        for index, token in enumerate(tokens):
            if token.kind != IDENT or token.text not in self.functions:
                continue
            if index + 1 < len(tokens) and tokens[index + 1].text == "(":
                if any(low <= index < high for low, high in self._bodies.values()):
                    self._calls[token.text].add(index)
            elif (token.text, token.line) not in definitions:
                self._mentioned.add(token.text)
        for macro in flow.macros.values():
            self._in_macros.update(token.text for token in macro.body if token.kind == IDENT)
        self._reassigned = {f.name: self._pointers_moved(f) for f in functions}

    @staticmethod
    def _body(function: Function) -> tuple[int, int]:
        spans, waiting = [], list(function.body)
        while waiting:
            stmt = waiting.pop()
            spans += [span for span in (stmt.span, stmt.cond, stmt.init, stmt.step) if span and span[0] < span[1]]
            waiting += stmt.body + stmt.orelse
        return (min(low for low, _ in spans), max(high for _, high in spans)) if spans else (0, 0)

    def _pointers_moved(self, function: Function) -> set[str]:
        """Parameters that point somewhere else at the end: ``s++`` or ``s = next``."""
        low, high = self._bodies[function.name]
        high = min(high, len(self.flow.tokens))  # a file somebody is still typing can end early
        tokens, names, moved = self.flow.tokens, {parameter.name for parameter in function.params}, set()
        for index in range(low, high):
            if tokens[index].text not in names or index and tokens[index - 1].text in {".", "->"}:
                continue
            before = tokens[index - 1].text if index > low else ""
            after = tokens[index + 1].text if index + 1 < high else ""
            if (after in _CHANGES or before in {"++", "--"}) and not (before == "*" and after == "="):
                moved.add(tokens[index].text)
        return moved

    # -- one call ----------------------------------------------------------

    def call(self, call: "CCall", state: State) -> CValue | None:
        """The result of a call to a function of this file, or None when it cannot be followed."""
        function = self.functions.get(call.name)
        if function is None or len(self.frames) >= MAX_CALL_DEPTH or self.statements > MAX_CALL_STATEMENTS:
            return None
        if any(frame.function is function for frame in self.frames):
            return None
        if len(call.args) < len(function.params) or len(call.args) > len(function.params) and not function.variadic:
            return None
        entered, keys = self._enter(function, call, state)
        given = dict(entered)
        inside = any(frame for frame in self.frames)
        memo = (function.name, tuple(sorted(entered.items(), key=lambda item: item[0])), inside)
        outcome = self._known.get(memo)
        if outcome is None:
            outcome = self._walk(function, entered)
            if outcome is None:
                return None
            self._known[memo] = outcome
        self._followed[call.name].add(call.index)
        if not outcome.returns:
            self.stopped.add(call.index)
            return outcome.value
        self.flow.memory.after_call(call, function, keys, outcome.state, state)
        changed = {key: value for key, value in outcome.state.items() if given.get(key) != value}
        self._leave(function, call, keys, changed, state)
        return self.flow.memory.renewed(outcome.value, call, state)

    def _enter(self, function: Function, call: "CCall", state: State) -> tuple[State, dict[str, str]]:
        flow = self.flow
        line = flow.tokens[call.index].line
        code = flow.source.code(line)
        entered: State = {key: value for key, value in state.items() if re.split(r"[.\[]", key, maxsplit=1)[0] in self.globals}
        keys: dict[str, str] = {}  # parameter -> variable of the caller
        for parameter, span, value in zip(function.params, call.args, call.values):
            there = flow.source.code(parameter.line)

            def move(taint: Taint, name: str = parameter.name, place: int = parameter.line, there: str = there) -> Taint:
                moved = taint.step(line, "flows", code, f"passed to {function.name}()")
                return moved.step(place, "flows", there, f"arrives in {function.name}() as {name}")

            def carry(value: CValue) -> CValue:
                return replace(value, taints=tuple(move(t) for t in value.taints), alias="", fits=frozenset(), tight=frozenset(), counts=frozenset(), assumed=False)

            # A pointer that was freed before is reported at the call, not inside the function.
            entered[parameter.name] = replace(carry(value), is_array=False, freed=None)
            key = flow.key(*span)
            if key is None:
                continue
            keys[parameter.name] = key
            for known, inner in state.items():
                if known.startswith((key + ".", key + "[")):
                    field = carry(inner)  # what a freed block contained counts as freed with it, and is reported once
                    entered[parameter.name + known[len(key) :]] = field if value.freed is None else replace(field, freed=None)
        return entered, keys

    def _walk(self, function: Function, state: State, frame: Frame | None = None) -> Outcome | None:
        flow = self.flow
        frame = frame or Frame(function)
        kept = flow.function, flow._statement, flow._breaks, flow._continues, flow._gotos, flow._checked, flow._seen
        start = len(flow.hits)
        flow.function, flow._breaks, flow._continues, flow._gotos, flow._checked, flow._seen = function, [], [], {}, [], set()
        self.frames.append(frame)
        flow._scopes.append(Scope())
        try:
            if not flow.walk(function.body, state):
                frame.exits.append(state)
        except RecursionError:
            del flow.hits[start:]
            return None
        finally:
            self.frames.pop()
            flow._scopes.pop()
            flow.function, flow._statement, flow._breaks, flow._continues, flow._gotos, flow._checked, flow._seen = kept
        if not frame.exits:
            return Outcome(CValue(), {}, returns=False)
        final = dict(frame.exits[0])
        for other in frame.exits[1:]:
            merge(final, other)
        value = frame.returns[0] if frame.returns else CValue()
        for other_value in frame.returns[1:]:
            value = join(value, other_value)
        return Outcome(replace(value, alias="", fits=frozenset(), tight=frozenset(), counts=frozenset(), assumed=False), final)

    def check(self, call: "CCall", truth: bool, state: State) -> None:
        """``if (!valid_index(i)) return 1;``: what the function compared is known afterwards."""
        function, flow = self.functions.get(call.name), self.flow
        if function is None or len(self.frames) >= MAX_CALL_DEPTH or self.statements > MAX_CALL_STATEMENTS:
            return
        if any(frame.function is function for frame in self.frames) or len(call.args) != len(function.params):
            return
        entered, keys = self._enter(function, call, state)
        start, frame = len(flow.hits), Frame(function)
        if self._walk(function, entered, frame) is None or len(frame.spans) != len(frame.exits):
            del flow.hits[start:]
            return
        possible: list[State] = []
        kept, flow._checked = flow._checked, []
        for span, value, after in zip(frame.spans, frame.returns, frame.exits):
            if value.number is None:
                flow.refine(*span, truth, after)
            elif bool(value.number) != truth:
                continue
            possible.append(after)
        flow._checked = kept
        del flow.hits[start:]
        if not possible:
            return
        names = {parameter.name for parameter in function.params}
        if not any(v.freed and re.split(r"[.\[]", key, maxsplit=1)[0] in names for after in possible for key, v in after.items()):
            for key, value in list(state.items()):  # if (load(&text)) return 1; load() frees the text only when it fails
                if value.freed is not None and value.freed.index == call.index:
                    state[key] = replace(value, freed=None)
        final = possible[0]
        for other in possible[1:]:
            merge(final, other)
        moved = self._reassigned[function.name]
        for parameter, span in zip(function.params, call.args):
            key, new = keys.get(parameter.name), final.get(parameter.name)
            if key is None or new is None or parameter.name in moved:
                continue
            old = state.get(key) or replace(flow.value(*span, dict(state)), assumed=True)
            cleared = frozenset.intersection(*[t.cleared for t in new.taints]) if new.taints else frozenset()
            state[key] = replace(
                old,
                most=new.most if old.most is None else old.most,
                bounded=old.bounded or new.bounded,
                length=new.length if old.length is None else old.length,
                taints=tuple(replace(t, cleared=t.cleared | cleared) for t in old.taints) if new.taints else (),
            )

    def leave(self, value: CValue, state: State, line: int, span: Range) -> None:
        """A return statement inside a function that is being followed."""
        frame = self.frames[-1]
        code, note = self.flow.source.code(line), f"returned by {frame.function.name}()"
        frame.returns.append(replace(value, is_array=False, taints=tuple(t.step(line, "flows", code, note) for t in value.taints)))
        frame.exits.append(dict(state))
        frame.spans.append(span)

    def _leave(self, function: Function, call: "CCall", keys: dict[str, str], final: State, state: State) -> None:
        """Copy back what the function changed through its pointers and in global variables."""
        for key, value in final.items():
            if re.split(r"[.\[]", key, maxsplit=1)[0] in self.globals:
                state[key] = value
        moved = self._reassigned[function.name]
        for number, parameter in enumerate(function.params):
            name, key = parameter.name, keys.get(parameter.name)
            if key is None or name in moved:
                continue
            by_address = self.flow.tokens[call.args[number][0]].text == "&"
            old, new = state.get(key), final.get(name)
            if new is not None and not (parameter.numeric and not by_address):
                before = old if old is not None else call.values[number]
                if before.numeric == new.numeric or by_address or before.empty:
                    changed = replace(
                        new, is_array=before.is_array, capacity=before.capacity, alias=before.alias, fits=before.fits, spare=before.spare, exact=before.exact, tight=before.tight,
                        block=new.block if by_address else before.block or new.block,
                        freed=None if by_address and new.freed is None else before.freed,
                        null=new.null if by_address else before.null,
                        assumed=old is None or before.assumed,
                    )  # fmt: skip
                    if old is not None or changed.taints != before.taints:
                        state[key] = changed
            for known, value in final.items():
                if known.startswith((name + ".", name + "[")):
                    if "[]" in key and value.freed is not None:  # one of many elements was freed
                        continue
                    state[key + known[len(name) :]] = value

    # -- after the whole file ----------------------------------------------

    def _macro_calls(self, name: str, depth: int = 0) -> list[list[list[Token]]] | None:
        """The arguments ``name`` gets through macros such as ``#define FAIL(why) fail(1, why)``, None if that is not clear."""
        found: list[list[list[Token]]] = []
        tokens, match = self.flow.tokens, self.flow.match
        for title, macro in self.flow.macros.items():
            places = [index for index, token in enumerate(macro.body) if token.text == name]
            if not places or title == name:
                continue
            uses = [index for index, token in enumerate(tokens) if token.text == title]
            spans = [self.flow.parser.split(index + 2, match.get(index + 1, index + 2), ",") for index in uses]
            outer = self._macro_calls(title, depth + 1) if depth < 5 else None  # one macro may use another
            if outer is None:
                return None
            calls = [[tokens[low:high] for low, high in args] for args in spans] + outer
            if calls and (len(places) > 1 or macro.params is None):
                return None
            wanted = _arguments(macro.body, places[0] + 1)
            for args in calls:
                given = dict(zip(macro.params or [], args))
                found.append([[piece for token in argument for piece in given.get(token.text, [token])] for argument in wanted])
        return found

    def settle(self, hits: list[Hit], used_elsewhere: frozenset[str]) -> list[Hit]:
        """Drop guesses about parameters when every call was followed with its real values."""
        closed: set[tuple[str, int]] = set()
        tokens, match = self.flow.tokens, self.flow.match
        for name, function in self.functions.items():
            calls = self._calls.get(name, set())
            if name in self._mentioned or name in used_elsewhere or name == "main":
                continue
            private = function.static and not self.flow.source.path.endswith((".h", ".hpp"))
            if not calls and not private or name in self._in_macros and not private:
                continue
            missed = calls - self._followed.get(name, set())  # not reached, or too deep
            spans = [self.flow.parser.split(index + 2, match.get(index + 1, index + 2), ",") for index in missed]
            given = [[tokens[low:high] for low, high in args] for args in spans]
            if name in self._in_macros:
                expanded = self._macro_calls(name)
                if expanded is None:
                    continue
                given += expanded
            for number, parameter in enumerate(function.params):
                if all(number < len(args) and all(t.kind == STRING for t in args[number]) for args in given):
                    closed.add((parameter.name, parameter.line))
        return [
            hit
            for hit in hits
            if hit.confidence is Confidence.HIGH and not hit.extra.get("only_params")
            or getattr(hit.arg, "name", "") == "vsprintf" and hit.sink and hit.sink.dst is not None  # the values behind "..." are not followed
            or not any(origin[1:] in closed for origin in hit.extra.get("params", ()))  # type: ignore[attr-defined]
        ]


def _arguments(tokens: list[Token], opening: int) -> list[list[Token]]:
    """The arguments of a call in the body of a macro, where brackets are not matched yet."""
    found: list[list[Token]] = [[]]
    depth = 0
    for token in tokens[opening:]:
        depth += (token.text in {"(", "[", "{"}) - (token.text in {")", "]", "}"})
        if depth <= 0:
            break
        if token.text == "," and depth == 1:
            found.append([])
        elif depth > 1 or token.text != "(":
            found[-1].append(token)
    return found


def parameters_of(*values: CValue | None) -> list[tuple[str, str, int]]:
    """The parameters that these values come from."""
    return [taint.origin for value in values if value is not None for taint in value.taints if taint.kind == PARAM]
