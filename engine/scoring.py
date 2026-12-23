"""Security score and grade.

The score starts at 100 and drops for every open finding: Critical 25, High 15,
Medium 8, Low 3. It never goes below 0. The formula is printed in every report,
so the number is never a black box.
"""

from __future__ import annotations

from collections.abc import Iterable

from .models import Finding, Severity, Summary

PENALTY = {Severity.CRITICAL: 25, Severity.HIGH: 15, Severity.MEDIUM: 8, Severity.LOW: 3}
GRADES = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))
FORMULA = "100 minus 25 per Critical, 15 per High, 8 per Medium and 3 per Low problem, never below 0"


def score(findings: Iterable[Finding]) -> int:
    lost = sum(PENALTY[finding.severity] for finding in findings if not finding.suppressed)
    return max(0, 100 - lost)


def grade(points: int) -> str:
    return next(letter for minimum, letter in GRADES if points >= minimum)


def summarise(findings: Iterable[Finding]) -> Summary:
    summary = Summary()
    for finding in findings:
        if finding.suppressed:
            summary.suppressed += 1
            continue
        name = finding.severity.value
        setattr(summary, name, getattr(summary, name) + 1)
        summary.total += 1
    return summary
