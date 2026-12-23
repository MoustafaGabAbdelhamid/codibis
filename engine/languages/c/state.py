"""What the engine knows about a C variable: origin, size and length."""

from __future__ import annotations

from dataclasses import dataclass, replace

from ...flow import Taint, merge_taints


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
    alias: str = ""  # pointer that started as a copy of this variable
    empty: bool = False  # declared but never filled
    measured: bool = False  # strlen() was compared with a size that is only known at run time
    assumed: bool = False  # never assigned here: all that is known comes from a condition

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


def _largest(a: int | None, b: int | None) -> int | None:
    return None if a is None or b is None else max(a, b)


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
        alias=a.alias if a.alias == b.alias else "",
        empty=a.empty and b.empty,
        measured=a.measured and b.measured,
        assumed=a.assumed and b.assumed,
    )


def merge(target: State, other: State) -> None:
    for key in [key for key, value in target.items() if value.assumed and key not in other]:
        del target[key]  # the condition held on one of the two paths only
    for key, value in other.items():
        mine = target.get(key)
        if mine is not None:
            target[key] = join(mine, value)
        elif not value.assumed:
            target[key] = value
