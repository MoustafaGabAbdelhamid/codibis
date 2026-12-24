"""Compares two scans of the same project: what was fixed, what is new, what is left."""

from __future__ import annotations

import re

from pydantic import BaseModel, Field

from engine.models import Finding, ScanResult
from engine.scoring import grade, score, summarise

NEARBY = 5


class Comparison(BaseModel):
    before: ScanResult
    after: ScanResult
    fixed: list[Finding] = Field(default_factory=list)
    new: list[Finding] = Field(default_factory=list)
    remaining: list[Finding] = Field(default_factory=list)

    @property
    def score_change(self) -> int:
        return self.after.score - self.before.score


def _code(finding: Finding) -> tuple[str, str, str]:
    return finding.file, finding.rule_id, re.sub(r"\s+", "", finding.snippet)


def compare(before: ScanResult, after: ScanResult) -> Comparison:
    """Match findings by file, rule and code, so moved lines still count as the same finding."""
    result = Comparison(before=before, after=after)
    left = list(after.open_findings)
    unmatched: list[Finding] = []
    for old in before.open_findings:
        twin = next((new for new in left if _code(new) == _code(old)), None)
        if twin is None:
            unmatched.append(old)
        else:
            left.remove(twin)
            result.remaining.append(twin)
    for old in unmatched:  # the line was edited, but the same problem is still next to it
        near = [
            new
            for new in left
            if new.file == old.file and new.rule_id == old.rule_id and abs(new.line - old.line) <= NEARBY
        ]
        if near:
            twin = min(near, key=lambda new: abs(new.line - old.line))
            left.remove(twin)
            result.remaining.append(twin)
        else:
            result.fixed.append(old)
    result.new = left
    return result


def only_new(before: ScanResult, after: ScanResult) -> ScanResult:
    """The second scan without the findings that the first one already had.

    Score, grade and counts then describe the new findings only.
    """
    comparison = compare(before, after)
    shown = {id(finding) for finding in comparison.new}
    result = after.model_copy()
    result.findings = [finding for finding in after.findings if finding.suppressed or id(finding) in shown]
    result.known = len(comparison.remaining)
    result.summary = summarise(result.findings)
    result.score = score(result.findings)
    result.grade = grade(result.score)  # type: ignore[assignment]
    result.files = []
    for stat in after.files:
        own = [finding for finding in result.open_findings if finding.file == stat.file]
        points = score(own)
        worst = min((finding.severity for finding in own), key=lambda severity: severity.rank, default=None)
        result.files.append(
            stat.model_copy(update={"findings": len(own), "worst": worst, "score": points, "grade": grade(points)})
        )
    return result
