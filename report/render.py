"""Turns a ScanResult into HTML, JSON or SARIF.

The HTML is one self-contained file without scripts. Jinja2 autoescape is on
and a content security policy blocks everything else, so code that contains
``<script>`` is shown as text and can never run inside a report.
"""

from __future__ import annotations

import base64
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Literal

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from engine.links import cwe_url, owasp_url
from engine.loader import default_rules
from engine.models import Finding, Language, ScanResult, Severity
from engine.scoring import FORMULA, PENALTY

from .compare import Comparison
from .sarif import to_sarif

ReportFormat = Literal["html", "json", "sarif"]
FORMATS: dict[str, tuple[str, str]] = {
    "html": ("text/html; charset=utf-8", "html"),
    "json": ("application/json", "json"),
    "sarif": ("application/sarif+json", "sarif"),
}
SEVERITY_SCALE = [
    (Severity.CRITICAL, "A remote attacker gets code execution or full data access with no special conditions."),
    (Severity.HIGH, "Serious compromise that needs one condition, such as a specific input path or a login."),
    (Severity.MEDIUM, "Weakens security or leaks data. Needs extra steps to exploit."),
    (Severity.LOW, "Bad practice or a hardening issue with little direct impact."),
]
CONFIDENCE_SCALE = [
    ("High", "A known input reaches the dangerous call unprotected, or the call is unsafe whatever data it gets."),
    ("Medium", "The value is not constant, but where it comes from could not be proven."),
    ("Low", "The pattern matches, but little else supports it."),
]
_LANGUAGE_NAMES = {Language.PYTHON: "Python", Language.C: "C"}
_FOLDER = Path(__file__).resolve().parent


@lru_cache(maxsize=1)
def _fonts() -> list[dict[str, str]]:
    """Fonts are built into the file, so the report looks the same offline."""
    faces = []
    for file_name, family, weight in (
        ("atkinson-next.woff2", "Atkinson Hyperlegible Next", "200 800"),
        ("atkinson-mono.woff2", "Atkinson Hyperlegible Mono", "200 800"),
    ):
        path = _FOLDER / "assets" / file_name
        if path.is_file():
            data = base64.b64encode(path.read_bytes()).decode("ascii")
            faces.append({"family": family, "weight": weight, "data": data})
    return faces


def _date(value: str) -> str:
    try:
        moment = datetime.fromisoformat(value).astimezone()
    except ValueError:
        return value
    return f"{moment.day} {moment:%B %Y, %H:%M}"


def _context_lines(finding: Finding) -> list[dict[str, object]]:
    """The code around a finding, with the reported lines marked."""
    return [
        {"number": number, "code": code, "hit": finding.line <= number <= finding.end_line}
        for number, code in enumerate(finding.context.split("\n"), finding.context_line)
    ]


@lru_cache(maxsize=1)
def _environment() -> Environment:
    environment = Environment(
        loader=FileSystemLoader(_FOLDER / "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.filters["date"] = _date
    environment.filters["context_lines"] = _context_lines
    environment.globals.update(
        cwe_url=cwe_url,
        owasp_url=owasp_url,
        formula=FORMULA,
        penalty={severity.value: points for severity, points in PENALTY.items()},
        severities=[severity.value for severity in Severity],
        severity_scale=SEVERITY_SCALE,
        confidence_scale=CONFIDENCE_SCALE,
        fonts=_fonts,
    )
    return environment


def points_spent(result: ScanResult) -> list[dict[str, object]]:
    """How the 100 points were used: what each severity cost and what is left."""
    costs = {severity: getattr(result.summary, severity.value) * points for severity, points in PENALTY.items()}
    total = sum(costs.values())
    scale = 100 / total if total > 100 else 1
    parts = [
        {"name": severity.value, "points": cost, "width": round(cost * scale, 2)}
        for severity, cost in costs.items()
        if cost
    ]
    return parts


def _view(result: ScanResult) -> dict[str, object]:
    rules = default_rules()
    findings = result.open_findings
    by_severity = [(severity, [f for f in findings if f.severity is severity]) for severity in Severity]
    worst_first = sorted(
        (stat for stat in result.files if stat.findings),
        key=lambda stat: (stat.worst.rank if stat.worst else 9, -stat.findings, stat.file),
    )
    top: list[Finding] = []
    for finding in findings:
        if finding.rule_id not in {known.rule_id for known in top}:
            top.append(finding)
        if len(top) == 3:
            break
    return {
        "result": result,
        "groups": [(severity, group) for severity, group in by_severity if group],
        "suppressed": [finding for finding in result.findings if finding.suppressed],
        "files": worst_first,
        "clean_files": [stat.file for stat in result.files if not stat.findings],
        "top": top,
        "spent": points_spent(result),
        "lost": sum(PENALTY[finding.severity] for finding in findings),
        "languages": ", ".join(_LANGUAGE_NAMES[language] for language in result.languages) or "none",
        "language_names": {language.value: name for language, name in _LANGUAGE_NAMES.items()},
        "rules": rules.rules,
        "rules_run": set(result.rules_run),
    }


def render_html(result: ScanResult, large: bool = False) -> str:
    """``large`` makes everything bigger, for a projector."""
    return _environment().get_template("report.html").render(**_view(result), large=large)


def render_comparison(comparison: Comparison, large: bool = False) -> str:
    return (
        _environment()
        .get_template("compare.html")
        .render(
            comparison=comparison,
            before=comparison.before,
            after=comparison.after,
            spent_before=points_spent(comparison.before),
            spent_after=points_spent(comparison.after),
            large=large,
        )
    )


def _shareable(result: ScanResult) -> ScanResult:
    """Reports are passed on, so they must not contain a secret, not even inside a fix."""
    if not any(finding.autofix.private for finding in result.findings):
        return result
    findings = [
        finding.model_copy(update={"autofix": finding.autofix.model_copy(update={"edits": [], "available": False})})
        if finding.autofix.private
        else finding
        for finding in result.findings
    ]
    return result.model_copy(update={"findings": findings})


def render(result: ScanResult, report_format: ReportFormat, large: bool = False) -> str:
    result = _shareable(result)
    if report_format == "html":
        return render_html(result, large)
    if report_format == "json":
        return result.model_dump_json(indent=2)
    return to_sarif(result)
