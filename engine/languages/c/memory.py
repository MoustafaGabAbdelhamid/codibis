"""Memory that was given back: use after free and double free.

Every pointer carries the number of the block it points to, so copies of a
pointer are known to be freed together. ``p = NULL`` or a new value ends the
danger. A free that happens on one of several paths gives Medium confidence.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from ...flow import Hit, Step
from ...models import Confidence, Rule, Sink
from .lexer import IDENT
from .parser import Function, Range
from .state import CValue, Freed, State

if TYPE_CHECKING:
    from .checks import CCall, CFlow

NULLS = frozenset(["NULL", "nullptr", "0"])
_PRINTS_ADDRESS = "%p"


class MemoryChecks:
    def __init__(self, flow: "CFlow") -> None:
        self.flow = flow
        self.quiet = 0  # inside sizeof, where nothing is read
        self._blocks = 0
        self._used: set[tuple[int, str]] = set()  # one report for each free and function

    def is_null(self, low: int, high: int) -> bool:
        low, high = self.flow.trim(low, high)
        return high == low + 1 and self.flow.tokens[low].text in NULLS

    def linked(self, span: Range, value: CValue, state: State) -> CValue:
        """Give a pointer a block number, and the variable it was copied from the same one."""
        if value.numeric or value.block or value.literal or value.null:
            return value
        self._blocks += 1
        value = replace(value, block=self._blocks)
        key = self.flow.key(*span) if span[0] < span[1] else None
        if key is not None and "[]" not in key and not self._starts_with(span, "*") and not value.is_array:
            known = state.get(key)
            state[key] = replace(known if known is not None else replace(value, assumed=True), block=value.block)
        return value

    def differs(self, left: Range, right: Range, state: State) -> bool:
        """``if (now != before) free(now);``: here the two do not point to the same memory, so one of them was replaced."""
        one, two = self.flow.key(*left), self.flow.key(*right)
        value, other = state.get(one or ""), state.get(two or "")
        if one is None or value is None or other is None or not value.block or value.block != other.block:
            return False
        self._blocks += 1
        state[one] = replace(value, block=self._blocks, freed=None)
        return True

    def renewed(self, value: CValue, call: "CCall", state: State) -> CValue:
        """Two calls of the same function return two different pieces of memory."""
        if not value.block or any(argument.block == value.block for argument in call.values):
            return value
        if any(known.block == value.block for key, known in state.items() if key in self.flow.calls.globals):
            return value
        self._blocks += 1
        return replace(value, block=self._blocks)

    def _stars(self, low: int, high: int) -> int:
        """How often a pointer is followed: 1 for ``*p`` and -1 for ``&p``."""
        low, high = self.flow.trim(low, high)
        stars = 0
        while low < high and self.flow.tokens[low].text in {"*", "&"}:
            stars += 1 if self.flow.tokens[low].text == "*" else -1
            low, high = self.flow.trim(low + 1, high)
        return stars

    def _starts_with(self, span: Range, text: str) -> bool:
        low, high = self.flow.trim(*span)
        return low < high and self.flow.tokens[low].text == text

    # -- free --------------------------------------------------------------

    def check_free(self, rule: Rule, sink: Sink, call: "CCall", state: State) -> None:
        position = sink.arg or 0
        value = call.value(position)
        if value is None or value.numeric or value.null or value.is_array:
            return
        span = call.args[position]
        depth = max(self._stars(*span), 0)
        if value.freed is not None and value.freed.depth == depth:
            name = self.flow._shown(*span)
            self._report(rule, sink, call.index, call.span, name, value.freed, f"{name} was already released", state)
        self._mark(self.flow.key(*span), value, Freed(call.index, self.flow.tokens[call.index].line, depth=depth), state)

    def _mark(self, key: str | None, value: CValue, freed: Freed, state: State) -> None:
        if value.block and not freed.depth:
            for known, other in list(state.items()):
                if other.block == value.block and not other.is_array and "[]" not in known:
                    state[known] = replace(other, freed=freed)
        if key is not None and "[]" not in key:
            known_value = state.get(key) or replace(value, assumed=True)
            state[key] = replace(known_value, freed=freed)

    def after_call(self, call: "CCall", function: Function, keys: dict[str, str], final: State, state: State) -> None:
        """A function of this file may free what it gets, or use what was freed before."""
        flow = self.flow
        low, high = flow.calls._bodies[function.name]
        used = {token.text for token in flow.tokens[low:high] if token.kind == IDENT}
        for parameter, span, value in zip(function.params, call.args, call.values):
            after = final.get(parameter.name)
            released = after.freed if after is not None else None
            if value.freed is not None and not value.numeric and parameter.name in used:
                kind = "release" if released is not None else "use"
                by_address = self._stars(*span) < 0  # reset(&p) may well give p a new value
                for rule, sink in self._sinks(kind) if kind == "release" or not by_address else ():
                    name = flow._shown(*span)
                    why = f"{call.name}() frees {name} again" if kind == "release" else f"{call.name}() uses {name}"
                    self._report(rule, sink, call.index, call.span, name, value.freed, why, state)
            if released is not None and not value.numeric and parameter.name not in flow.calls._reassigned[function.name]:
                line = flow.tokens[call.index].line
                self._mark(keys.get(parameter.name), value, Freed(call.index, line, released.maybe, call.name, max(released.depth + min(self._stars(*span), 0), 0)), state)

    def _sinks(self, kind: str) -> list[tuple[Rule, Sink]]:
        if kind == "use":
            return [(entry.rule, entry.sink) for entry in self.flow.rules.syntax_sinks("freed_memory")]
        return [
            (entry.rule, entry.sink)
            for entry in self.flow.rules.call_sinks(self.flow.language, "free")
            if entry.sink.check == "free"
        ]

    # -- use ---------------------------------------------------------------

    def check_arguments(self, call: "CCall", state: State) -> None:
        """``puts(p)`` reads the memory that ``p`` points to."""
        formats = [value.text for value in call.values if value.text and "%" in value.text]
        if any(_PRINTS_ADDRESS in text and "%s" not in text for text in formats):
            return
        for span, value in zip(call.args, call.values):
            if value.freed is not None and not value.numeric and self._stars(*span) >= value.freed.depth:
                self._use(span, value.freed, f"{call.name}() uses it", state)

    def check_access(self, low: int, high: int, state: State) -> None:
        """``p->name`` and ``p[i]`` read or write the memory that ``p`` points to."""
        if self.quiet:
            return
        flow = self.flow
        low, high = flow.trim(low, high)
        if low < high and flow.tokens[low].text == "*":
            value = state.get(flow.key(low + 1, high) or "")
            if value is not None and value.freed is not None and not value.numeric and self._stars(low, high) > value.freed.depth:
                self._use((low, high), value.freed, "its memory is accessed", state)
            low += 1
        elif low < high and flow.tokens[low].text == "&":
            return
        index = low + 1
        while index < high:
            text = flow.tokens[index].text
            if text in {"->", "["}:
                value = state.get(flow.key(low, index) or "")
                if value is not None and value.freed is not None and self._stars(low, index) >= value.freed.depth:
                    self._use((low, index), value.freed, "its memory is accessed", state)
                    return
            index = flow.match.get(index, index) + 1 if text == "[" else index + 1

    def check_return(self, span: Range, value: CValue, state: State) -> None:
        if value.freed is None or value.numeric or span[0] >= span[1] or not self.flow.key(*span):
            return
        if self._stars(*span) >= value.freed.depth:
            self._use(span, value.freed, "the caller gets a pointer to freed memory", state)

    def _use(self, span: Range, freed: Freed, why: str, state: State) -> None:
        if self.quiet:
            return
        mark = (freed.index, self.flow.function.name if self.flow.function else "")
        if mark in self._used:
            return
        self._used.add(mark)
        for rule, sink in self._sinks("use"):
            self._report(rule, sink, span[0], span, self.flow._shown(*span), freed, why, state)

    def _report(self, rule: Rule, sink: Sink, index: int, span: Range, name: str, freed: Freed, why: str, state: State) -> None:
        flow = self.flow
        if (rule.id, index) in flow._seen:
            return
        flow._seen.add((rule.id, index))
        line = flow.tokens[index].line
        by = f"{freed.by}() frees it" if freed.by else "the memory is given back here"
        steps = (Step(freed.line, "source", flow.source.code(freed.line), by), Step(line, "sink", flow.source.code(line), why))
        if freed.maybe:
            confidence = Confidence.MEDIUM
            reason = f"The memory is freed in line {freed.line} on some paths, and the engine cannot rule out that one of them leads here."
        else:
            confidence, reason = Confidence.HIGH, f"Every path to this line first frees the memory in line {freed.line}."
        flow.hits.append(
            Hit(
                rule=rule,
                sink=sink,
                node=(flow.tokens[span[0]].start, flow.tokens[span[1] - 1].end),
                confidence=confidence,
                reason=reason,
                sink_name=name,
                source_phrase=f"line {freed.line}",
                steps=steps,
                function=flow.function,
                extra={"statement": flow._statement, "freed": freed.index, "split": freed.split, "kind": "memory", "message": f"The memory of {name} was freed in line {freed.line}, and then {why}."},
            )
        )
