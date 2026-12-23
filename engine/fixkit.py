"""Shared pieces for the fix builders of both languages."""

from __future__ import annotations

import textwrap
from dataclasses import dataclass, field

from .models import TextEdit
from .source import MAX_LINE, SourceFile, apply_edits


class NoFix(Exception):
    """No safe automatic change exists. The message tells the developer why."""


@dataclass
class FixPlan:
    """Edits for one finding. ``setup`` holds imports and helpers, ``main`` the changed code."""

    main: list[TextEdit] = field(default_factory=list)
    setup: list[TextEdit] = field(default_factory=list)
    note: str = ""
    warning: str = ""  # what the program will do differently for normal input

    @property
    def edits(self) -> list[TextEdit]:
        return [*self.setup, *self.main]


def unique_name(base: str, around: list[str], used: set[str], others: set[str]) -> str:
    """An environment variable of its own for every secret: two secrets must never share one.

    ``around`` holds names from the surrounding code, the first one for the
    dictionary the secret stands in. ``used`` are variables the file reads
    already, ``others`` the names of different secrets in the same file.
    """
    dictionary = around[0] if around else ""
    candidates = [f"{dictionary}_{base}"] if dictionary and not base.startswith(dictionary) else [base]
    candidates += [f"{name}_{base}" for name in around[1:] if name and name != base]
    for name in candidates:
        if name not in used and name not in others:
            return name
    raise NoFix(f"Another secret in this file already uses the name {base}. Choose a different environment variable for this one.")


def preview(source: SourceFile, plan: FixPlan) -> tuple[str, str]:
    """The changed lines before and after, without imports and helpers."""
    regions: list[list[int]] = []
    if any(len(source.line(edit.line)) > MAX_LINE for edit in plan.main):
        raise NoFix("The line is too long to show and change safely.")
    for edit in sorted(plan.main, key=lambda item: item.line):
        if regions and edit.line <= regions[-1][1] + 1:
            regions[-1][1] = max(regions[-1][1], edit.end_line)
        else:
            regions.append([edit.line, edit.end_line])
    before, after = [], []
    for first, last in regions:
        old = "\n".join(source.lines[first - 1 : last])
        inside = [
            edit.model_copy(update={"line": edit.line - first + 1, "end_line": edit.end_line - first + 1})
            for edit in plan.main
            if first <= edit.line <= last
        ]
        before.append(textwrap.dedent(old))
        after.append(textwrap.dedent(apply_edits(old, inside)))
    return "\n".join(before), "\n".join(after)
