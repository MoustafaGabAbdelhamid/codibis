"""``# sca-ignore: CWE-89 reason`` comments.

A suppressed finding is not deleted: it stays in the result, marked as
suppressed with its reason, so nothing is hidden silently.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_MARK = re.compile(r"sca-ignore\b(?:\s*:\s*(?P<ids>CWE-\d+(?:\s*,\s*CWE-\d+)*))?(?P<reason>[^\r\n]*)", re.IGNORECASE)
NO_REASON = "No reason given."


@dataclass(frozen=True)
class Suppression:
    cwes: frozenset[str]  # empty: every CWE on this line
    reason: str

    def covers(self, cwes: set[str]) -> bool:
        return not self.cwes or bool(self.cwes & cwes)


def read_suppressions(comments: list[tuple[int, str, bool]]) -> dict[int, list[Suppression]]:
    """Map line numbers to suppressions.

    ``comments`` holds ``(line, text, alone)``. A comment that stands alone on
    its line also covers the line below it.
    """
    found: dict[int, list[Suppression]] = {}
    for line, text, alone in comments:
        match = _MARK.search(text)
        if match is None:
            continue
        ids = frozenset(part.strip().upper() for part in (match["ids"] or "").split(",") if part.strip())
        reason = match["reason"].strip().removesuffix("*/").strip(" -:.–—")
        entry = Suppression(ids, reason or NO_REASON)
        found.setdefault(line, []).append(entry)
        if alone:
            found.setdefault(line + 1, []).append(entry)
    return found
