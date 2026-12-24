"""What the engine knows about a C variable: origin, size and length."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from ...flow import SOURCE, Taint, merge_taints


@dataclass(frozen=True, slots=True)
class Freed:
    """Where the memory behind a pointer was given back."""

    index: int  # token of the call
    line: int
    maybe: bool = False  # only on some paths
    by: str = ""  # function of this file that did it
    split: bool = False  # another branch gave it back in another place
    depth: int = 0  # stars in front of the name: 1 for free(*out)


@dataclass(frozen=True, slots=True)
class CValue:
    taints: tuple[Taint, ...] = ()
    literal: bool = False  # constant text or number, whatever branch was taken
    text: str | None = None  # the exact text, if there is only one
    numeric: bool = False
    number: int | None = None  # exact value
    most: int | None = None  # largest possible value, known from a check
    capacity: int | None = None  # bytes available at this address
    is_array: bool = False  # sizeof gives the size of the storage
    length: int | None = None  # longest text stored here
    fits: frozenset[str] = frozenset()  # storage was made with strlen() of these texts, plus one
    spare: int = 0  # how much more than that: 1 is enough for the zero at the end
    counts: frozenset[str] = frozenset()  # this number is at least the strlen() of these texts, plus ``spare``
    exact: bool = False  # exactly that much, not only at least
    tight: frozenset[str] = frozenset()  # storage with no room for the zero at the end of these texts
    alias: str = ""  # pointer that started as a copy of this variable
    empty: bool = False  # declared but never filled
    measured: bool = False  # strlen() was compared with a size that is only known at run time
    assumed: bool = False  # never assigned here: all that is known comes from a condition
    bounded: bool = False  # compared with an upper limit whose value is not known
    block: int = 0  # which piece of memory a pointer points to
    freed: Freed | None = None
    null: bool = False

    @property
    def limit(self) -> int | None:
        return self.number if self.number is not None else self.most

    def content(self, **changes: object) -> "CValue":
        """The same storage with new contents."""
        fresh = {"taints": (), "literal": False, "text": None, "length": None, "empty": False, "assumed": False}
        return replace(self, **{**fresh, **changes})  # type: ignore[arg-type]


NOTHING = CValue()
CONSTANT = CValue(literal=True)
NUMBER = CValue(numeric=True)
State = dict[str, CValue]


@dataclass(slots=True)
class Scope:
    """A block in braces: what the names that are declared in it meant outside, and the ``goto`` targets in it."""

    hidden: dict[str, State] = field(default_factory=dict)
    labels: frozenset[str] | None = None  # None: the whole function


def _largest(a: int | None, b: int | None) -> int | None:
    return None if a is None or b is None else max(a, b)


def _joined_free(a: CValue, b: CValue) -> Freed | None:
    if a.freed is None and b.freed is None:
        return None
    if a.freed is not None and b.freed is not None:
        chosen = a.freed if a.freed.maybe or not b.freed.maybe else b.freed
        return chosen if a.freed.index == b.freed.index else replace(chosen, split=True)
    freed, other = (a.freed, b) if a.freed is not None else (b.freed, a)
    assert freed is not None
    return freed if other.null else replace(freed, maybe=True)


def limited(value: CValue) -> bool:
    """No number from outside, or one that was compared with an upper limit."""
    return value.bounded or value.limit is not None or not any(taint.kind == SOURCE for taint in value.taints)


def join(a: CValue, b: CValue) -> CValue:
    """The value after two branches meet again."""
    if a is b or a == b:
        return a
    return CValue(
        taints=merge_taints(a.taints, b.taints),
        literal=(a.literal or a.empty) and (b.literal or b.empty),
        text=a.text if a.text == b.text else None,
        numeric=a.numeric and b.numeric,
        number=a.number if a.number == b.number else None,
        most=_largest(a.limit, b.limit),
        capacity=a.capacity if a.capacity == b.capacity else None,
        is_array=a.is_array and b.is_array,
        length=_largest(0 if a.empty else a.length, 0 if b.empty else b.length),
        fits=a.fits & b.fits,
        spare=min(a.spare, b.spare),
        counts=a.counts if a.counts == b.counts else frozenset(),
        exact=a.exact and b.exact,
        tight=a.tight & b.tight,
        alias=a.alias if a.alias == b.alias else "",
        empty=a.empty and b.empty,
        measured=a.measured and b.measured,
        assumed=a.assumed and b.assumed,
        bounded=limited(a) and limited(b),
        block=a.block if a.block == b.block else 0,
        freed=_joined_free(a, b),
        null=a.null and b.null,
    )


def merge(target: State, other: State) -> None:
    for key in [key for key, value in target.items() if value.assumed and key not in other]:
        freed = target[key].freed
        if freed is None:
            del target[key]  # the condition held on one of the two paths only
        else:
            target[key] = replace(target[key], freed=replace(freed, maybe=True))
    for key, value in other.items():
        mine = target.get(key)
        if mine is not None:
            target[key] = join(mine, value)
        elif not value.assumed or value.freed is not None:
            target[key] = value if value.freed is None else replace(value, freed=replace(value.freed, maybe=True))
