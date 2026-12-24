"""Types shared by the analyzers of all languages: origins of data and hits."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from .models import Confidence, Rule, Sink

SOURCE = "source"  # known input: request.args, input(), argv ...
PARAM = "param"  # parameter of a normal function, caller unknown
OTHER = "other"  # result of code the engine cannot see into

MAX_TAINTS = 8
MAX_STEPS = 25


@dataclass(frozen=True, slots=True)
class Step:
    line: int
    label: str
    code: str
    note: str = ""


@dataclass(frozen=True, slots=True)
class Taint:
    """One origin of outside data and the way it took to get here."""

    kind: str
    name: str
    phrase: str
    steps: tuple[Step, ...] = ()
    local: bool = False
    cleared: frozenset[tuple[str, str]] = frozenset()
    numeric: bool = False
    normalized: bool = False
    is_text: bool = False
    without: frozenset[str] = frozenset()  # characters a check has ruled out
    checked_by: str = ""  # a function such as is_valid_host() that the engine cannot see into
    part: str = ""  # "host" for the server name inside a web address

    def live(self, rule_id: str, ignore: Iterable[str] = ()) -> bool:
        """True when no sanitizer accepted by this rule was passed."""
        return not any(rule == rule_id and used not in ignore for rule, used in self.cleared)

    def clear(self, rule_ids: Iterable[str], by: str) -> "Taint":
        added = frozenset((rule, by) for rule in rule_ids)
        return self if added <= self.cleared else replace(self, cleared=self.cleared | added)

    def step(self, line: int, label: str, code: str, note: str = "") -> "Taint":
        if len(self.steps) >= MAX_STEPS or any(s.line == line for s in self.steps):
            return self
        return replace(self, steps=(*self.steps, Step(line, label, code, note)))

    @property
    def origin(self) -> tuple[str, str, int]:
        return self.kind, self.name, self.steps[0].line if self.steps else 0


def merge_taints(*groups: Iterable[Taint]) -> tuple[Taint, ...]:
    """Union that keeps one entry per origin and protection, known sources first."""
    seen: dict[tuple, Taint] = {}
    for group in groups:
        for taint in group:
            key = (taint.origin, taint.cleared, taint.numeric, taint.normalized)
            if key not in seen or len(taint.steps) < len(seen[key].steps):
                seen[key] = taint
    if len(seen) <= 1:
        return tuple(seen.values())
    order = {SOURCE: 0, PARAM: 1, OTHER: 2}
    ranked = sorted(seen.values(), key=lambda t: (order[t.kind], len(t.cleared)))
    return tuple(ranked[:MAX_TAINTS])


@dataclass
class Hit:
    """A sink that received something dangerous, before it becomes a Finding.

    ``node`` is a syntax node in Python and JavaScript and a token range in C; only the
    analyzer that made the hit looks inside it.
    """

    rule: Rule
    sink: Sink | None
    node: object
    confidence: Confidence
    reason: str
    sink_name: str
    source_phrase: str
    steps: tuple[Step, ...] = ()
    arg: object = None
    value: object = None
    function: object = None
    extra: dict[str, object] = field(default_factory=dict)
