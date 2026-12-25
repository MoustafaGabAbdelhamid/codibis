"""What the engine knows about a value at one point of the program.

The taint tracker does not run code. It walks over it and keeps, for every
variable, a ``Value``: whether it is constant, where it came from, which
sanitizers it passed and how it was put together.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable
from dataclasses import dataclass, replace

from ...flow import Taint, merge_taints

MAX_TEXT = 4000


class _Unknown:
    __slots__ = ()

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()


@dataclass(frozen=True, slots=True)
class Part:
    """A piece of a built string: constant text, or an expression."""

    text: str | None
    node: ast.expr | None
    taints: tuple[Taint, ...] = ()
    plain: bool = True  # False when a format such as {x!r} or {x:>10} is applied


@dataclass(frozen=True, slots=True)
class Value:
    taints: tuple[Taint, ...] = ()
    lead: tuple[Taint, ...] = ()
    const: object = UNKNOWN
    text: str = ""
    built: bool = False
    parts: tuple[Part, ...] = ()
    kind: str = ""
    refs: tuple[str, ...] = ()
    items: tuple["Value", ...] | None = None
    mapping: tuple[tuple[object, "Value"], ...] | None = None
    origin: ast.expr | None = None
    link: object = None  # the function, class or object of this file that the value stands for
    passed: str = ""  # parameter through which a finished text came in from the caller

    @property
    def is_const(self) -> bool:
        return self.const is not UNKNOWN

    @property
    def is_safe(self) -> bool:
        return not self.taints

    def with_taints(self, taints: Iterable[Taint]) -> "Value":
        # Like dataclasses.replace(), but several times faster. This runs for every assignment and every call.
        return Value(
            tuple(taints), self.lead, self.const, self.text, self.built, self.parts, self.kind, self.refs,
            self.items, self.mapping, self.origin, self.link, self.passed,
        )  # fmt: skip

    def lookup(self, key: object) -> "Value | None":
        for known, value in self.mapping or ():
            if type(known) is type(key) and known == key:
                return value
        return None


SAFE = Value()
FOLDER = ("resolved folder",)  # refs of a path of the program itself that never ends with a separator


def join_values(first: Value, second: Value) -> Value:
    """The value after two branches of the program meet again."""
    if first is second:
        return first
    same_const = first.is_const and second.is_const and _same(first.const, second.const)
    return Value(
        taints=merge_taints(first.taints, second.taints),
        lead=merge_taints(first.lead, second.lead),
        const=first.const if same_const else UNKNOWN,
        text=first.text if first.text == second.text else (first.text + "\n" + second.text)[:MAX_TEXT],
        built=first.built or second.built,
        parts=first.parts if first.parts == second.parts else (),
        kind=first.kind if first.kind == second.kind else "",
        refs=first.refs if first.refs == second.refs else (),
        origin=first.origin if first.origin is second.origin else None,
        link=first.link if first.link is second.link else None,
        passed=first.passed if first.passed == second.passed else "",
    )


def _same(a: object, b: object) -> bool:
    try:
        return type(a) is type(b) and bool(a == b)
    except Exception:  # comparing odd constants must never stop a scan
        return False


class Env:
    """Variables of one scope. Keys are ``name``, ``obj.attr`` or ``d['key']``."""

    __slots__ = ("vars", "outer", "_derived")

    def __init__(self, outer: "Env | None" = None) -> None:
        self.vars: dict[str, Value] = {}
        self.outer = outer
        self._derived: set[str] = set()

    def get(self, key: str) -> Value | None:
        scope: Env | None = self
        while scope is not None:
            if key in scope.vars:
                return scope.vars[key]
            scope = scope.outer
        return None

    def is_local(self, name: str) -> bool:
        return name in self.vars

    def set(self, key: str, value: Value) -> None:
        for known in [k for k in self._derived if k.startswith((key + ".", key + "["))]:
            self._derived.discard(known)
            self.vars.pop(known, None)
        self.vars[key] = value
        if "." in key or "[" in key:
            self._derived.add(key)

    def dotted(self, key: str) -> list[str]:
        """What this scope knows about the attributes of ``key``."""
        return [known for known in self._derived if known.startswith(f"{key}.") and known in self.vars]

    def update(self, key: str, value: Value) -> None:
        """Refine what is known about a variable without treating it as a new value."""
        self.vars[key] = value

    def copy(self) -> "Env":
        twin = Env(self.outer)
        twin.vars = dict(self.vars)
        twin._derived = set(self._derived)
        return twin

    def merge(self, other: "Env") -> None:
        """Combine with the state of another branch."""
        for key, value in other.vars.items():
            mine = self.vars.get(key)
            if mine is None and self.outer is not None:
                mine = self.outer.get(key)
            self.vars[key] = value if mine is None else join_values(mine, value)
        for key, value in list(self.vars.items()):
            if key not in other.vars and other.outer is not None:
                theirs = other.outer.get(key)
                if theirs is not None:
                    self.vars[key] = join_values(value, theirs)
        self._derived |= other._derived

    def replace_with(self, other: "Env") -> None:
        self.vars = other.vars
        self._derived = other._derived


def key_of(node: ast.AST | None) -> str | None:
    """The variable key of an expression, or None when it is not a variable."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = key_of(node.value)
        return f"{base}.{node.attr}" if base else None
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        base = key_of(node.value)
        return f"{base}[{node.slice.value!r}]" if base else None
    if isinstance(node, ast.NamedExpr):
        return key_of(node.target)
    return None
