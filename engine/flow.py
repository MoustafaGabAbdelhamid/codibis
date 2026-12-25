"""Types shared by the analyzers of all languages: origins of data and hits."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from .models import Confidence, Rule, Sink

SOURCE = "source"  # known input: request.args, input(), argv ...
PARAM = "param"  # parameter of a normal function, caller unknown
OTHER = "other"  # result of code the engine cannot see into

# How a check looks that compares with "/srv/up" and not with "/srv/up/".
OPEN_FOLDER = "a folder name without a separator at the end"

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
        return self if added <= self.cleared else self._with(self.steps, self.cleared | added)

    def step(self, line: int, label: str, code: str, note: str = "") -> "Taint":
        if len(self.steps) >= MAX_STEPS or any(s.line == line for s in self.steps):
            return self
        return self._with((*self.steps, Step(line, label, code, note)), self.cleared)

    def _with(self, steps: tuple[Step, ...], cleared: frozenset[tuple[str, str]]) -> "Taint":
        """Like ``dataclasses.replace``, but several times faster. This runs for every assignment and every check."""
        return Taint(
            self.kind, self.name, self.phrase, steps, self.local, cleared, self.numeric, self.normalized,
            self.is_text, self.without, self.checked_by, self.part,
        )  # fmt: skip

    @property
    def doubt(self) -> str:
        """Why a checked value is still reported, with less confidence."""
        if self.checked_by == OPEN_FOLDER:
            return "The check also accepts neighbours: /srv/up-old starts with /srv/up too. Compare with the folder plus a separator."
        return f"The value is checked by {self.checked_by}, but the engine cannot see what that check does."

    @property
    def origin(self) -> tuple[str, str, int]:
        return self.kind, self.name, self.steps[0].line if self.steps else 0


def merge_taints(*groups: Iterable[Taint]) -> tuple[Taint, ...]:
    """Union that keeps one entry per origin and protection, known sources first."""
    taints = [taint for group in groups for taint in group]
    if len(taints) <= 1:
        return tuple(taints)
    seen: dict[tuple, Taint] = {}
    for taint in taints:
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
