"""Applies a fix and proves that it works.

A fix counts as verified only when a rescan shows that the finding is gone, no
new finding appeared and the file still parses. Otherwise nothing changes and
the developer keeps the written advice.
"""

from __future__ import annotations

import difflib
from collections import Counter
from time import perf_counter
from typing import Literal

from pydantic import BaseModel, Field

from .core import FILE_TIMEOUT, analyze
from .languages.python.parser import quiet_parse
from .loader import RuleSet
from .models import Finding, Language, ScanResult
from .source import EditError, apply_edits

FIX_BUDGET = 30.0
MAX_FIXES = 200
FixStatus = Literal["verified", "rejected", "unavailable", "not_found"]


class FixOutcome(BaseModel):
    status: FixStatus
    message: str
    finding_id: str = ""
    code: str
    diff: str = ""
    before: str = ""
    after: str = ""
    note: str = ""
    warning: str = ""
    result: ScanResult = Field(description="Scan of the returned code")


def _parses(text: str, language: Language) -> bool:
    if language is not Language.PYTHON:
        return True  # the C and JavaScript analyzers report broken code as an issue
    try:
        quiet_parse(text)
    except (SyntaxError, ValueError):
        return False
    return True


def unified_diff(path: str, old: str, new: str) -> str:
    lines = difflib.unified_diff(
        old.splitlines(), new.splitlines(), fromfile=f"a/{path}", tofile=f"b/{path}", lineterm="", n=2
    )
    return "\n".join(lines)


def _signature(result: ScanResult) -> Counter:
    return Counter(finding.rule_id for finding in result.findings)


def _still_there(finding: Finding, before: ScanResult, after: ScanResult) -> bool:
    return _signature(after)[finding.rule_id] >= _signature(before)[finding.rule_id]


def _verify(finding: Finding, before: ScanResult, after: ScanResult, new: str, language: Language) -> str | None:
    """Return the reason why a fix must be rejected, or None when it is fine."""
    if _still_there(finding, before, after):
        return "the problem was still there after the change"
    grown = _signature(after) - _signature(before)
    if grown:
        return f"the change would introduce {', '.join(sorted(grown))}"
    broken_before = sum(issue.kind == "syntax" for issue in before.errors)
    broken_after = sum(issue.kind == "syntax" for issue in after.errors)
    if broken_after > broken_before or (not broken_before and not _parses(new, language)):
        return "the changed file would no longer parse"
    if any(issue.kind in {"timeout", "internal"} for issue in after.errors):
        return "the changed file could not be checked"
    return None


def fix_finding(
    path: str,
    text: str,
    language: Language,
    finding_id: str,
    *,
    rules: RuleSet | None = None,
    timeout: float = FILE_TIMEOUT,
) -> FixOutcome:
    """Apply the fix of one finding, rescan, and return the new text only if it is better."""
    text = text.removeprefix("\ufeff")
    before = analyze({path: text}, language.value, rules=rules, timeout=timeout)
    finding = next((item for item in before.findings if item.id == finding_id), None)
    if finding is None:
        message = "The code changed since the last scan. Scan it again and retry."
        return FixOutcome(status="not_found", message=message, finding_id=finding_id, code=text, result=before)
    return _apply(path, text, language, finding, before, rules, timeout)


def _apply(
    path: str,
    text: str,
    language: Language,
    finding: Finding,
    before: ScanResult,
    rules: RuleSet | None,
    timeout: float,
) -> FixOutcome:
    fix = finding.autofix
    common = {
        "finding_id": finding.id,
        "before": fix.before,
        "after": fix.after,
        "note": fix.note,
        "warning": fix.warning,
    }
    if not fix.available:
        return FixOutcome(status="unavailable", message=fix.note or "No automatic fix.", code=text, result=before, **common)
    try:
        new = apply_edits(text, fix.edits)
    except EditError as exc:
        message = f"The fix was not applied: {exc}."
        return FixOutcome(status="rejected", message=message, code=text, result=before, **common)
    after = analyze({path: new}, language.value, rules=rules, timeout=timeout)
    problem = _verify(finding, before, after, new, language)
    if problem is not None:
        message = f"The fix was rolled back, because {problem}. Follow the written advice instead."
        return FixOutcome(status="rejected", message=message, code=text, result=before, **common)
    return FixOutcome(
        status="verified",
        message=f"Fixed and verified: a rescan no longer finds {finding.name} here.",
        code=new,
        diff=unified_diff(path, text, new),
        result=after,
        **common,
    )


def fix_all(
    path: str,
    text: str,
    language: Language,
    *,
    rules: RuleSet | None = None,
    timeout: float = FILE_TIMEOUT,
    budget: float = FIX_BUDGET,
    with_warnings: bool = False,
) -> tuple[str, list[FixOutcome], ScanResult]:
    """Apply every available fix, one at a time, each verified by its own rescan.

    A fix with a warning changes what the program accepts, so it is left out unless
    ``with_warnings`` says that the developer has read it. Stops after ``budget`` seconds; what was fixed until then is
    complete and verified.
    """
    end = perf_counter() + budget
    text = text.removeprefix("\ufeff")
    outcomes: list[FixOutcome] = []
    refused: set[tuple[str, str]] = set()
    result = analyze({path: text}, language.value, rules=rules, timeout=timeout)
    while len(outcomes) < MAX_FIXES and perf_counter() < end:
        candidate = next(
            (
                item
                for item in result.findings
                if item.autofix.available
                and (with_warnings or not item.autofix.warning)
                and not item.suppressed
                and (item.rule_id, item.snippet) not in refused
            ),
            None,
        )
        if candidate is None:
            break
        outcome = _apply(path, text, language, candidate, result, rules, timeout)
        outcomes.append(outcome)
        if outcome.status == "verified":
            text, result = outcome.code, outcome.result
        else:
            refused.add((candidate.rule_id, candidate.snippet))
    return text, outcomes, result
