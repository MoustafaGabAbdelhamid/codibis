"""The endpoints. Each one validates its input, calls the engine and returns JSON or a report."""

from __future__ import annotations

import re
from typing import Annotated, Literal

import anyio
from fastapi import APIRouter, File, Form, HTTPException, Query, Request, Response, UploadFile
from pydantic import BaseModel, ConfigDict, Field

from engine import (
    FixOutcome,
    Language,
    ScanResult,
    analyze,
    default_rules,
    detect_language,
    fix_all,
    fix_finding,
    unified_diff,
)
from engine.collect import display_name
from engine.decode import decode
from engine.links import cwe_url, owasp_url
from engine.models import LanguageChoice
from engine.scoring import FORMULA, GRADES, PENALTY
from engine.version import TOOL_NAME, VERSION
from report import FORMATS, compare, render, render_comparison
from report.render import CONFIDENCE_SCALE, SEVERITY_SCALE, ReportFormat

from .guard import REPORT_POLICY
from .settings import Settings
from .store import ScanStore
from .upload import UploadError, gather

router = APIRouter(prefix="/api")
MAX_CODE = 1_000_000
ScanId = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{8,64}$")]


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(max_length=MAX_CODE)
    filename: str = Field(default="", max_length=400)


class SnippetRequest(_Body):
    language: LanguageChoice = "auto"
    report: bool = Field(default=False, description="Keep the result so that a report can be opened")


class FixRequest(_Body):
    language: LanguageChoice = "auto"
    finding_id: str = Field(pattern=r"^f-[0-9a-f]{4,32}$")


class FixAllRequest(_Body):
    language: LanguageChoice = "auto"


class ProjectResult(ScanResult):
    sources: dict[str, str] = Field(default_factory=dict, description="Text of every scanned file")


class FixAllResult(BaseModel):
    code: str
    diff: str
    outcomes: list[FixOutcome]
    result: ScanResult


def _settings(request: Request) -> Settings:
    return request.app.state.settings


def _store(request: Request) -> ScanStore:
    return request.app.state.store


async def _run(request: Request, function, *args, **kwargs):
    """Run a scan in a worker thread, with a limit on scans at the same time."""
    return await anyio.to_thread.run_sync(
        lambda: function(*args, **kwargs), limiter=request.app.state.scan_slots, abandon_on_cancel=False
    )


def _file_name(filename: str, language: LanguageChoice) -> str:
    name = display_name(filename) if filename else ""
    return name or {"c": "snippet.c"}.get(language, "snippet.py")


def _language(filename: str, language: LanguageChoice) -> Language:
    chosen = Language(language) if language != "auto" else detect_language(filename)
    if chosen is None:
        raise HTTPException(415, "Only Python (.py) and C (.c, .h) files are supported.")
    return chosen


@router.get("/health")
def health() -> dict[str, object]:
    rules = default_rules().rules
    notes = sum(rule.hardening for rule in rules)
    return {
        "status": "ok",
        "tool": TOOL_NAME,
        "version": VERSION,
        "rules": len(rules) - notes,
        "hardening_notes": notes,
    }


@router.post("/analyze", response_model=ProjectResult)
async def analyze_upload(
    request: Request,
    files: Annotated[list[UploadFile], File(description="Source files or one .zip archive")],
    language: Annotated[LanguageChoice, Form()] = "auto",
    project: Annotated[str, Form(max_length=120)] = "",
) -> ProjectResult:
    settings = _settings(request)
    if len(files) > settings.max_files:
        raise HTTPException(413, f"The project has more than {settings.max_files} files.")
    uploads = [(upload.filename or "", await upload.read()) for upload in files]
    if sum(len(data) for _, data in uploads) > settings.max_upload_bytes:
        raise HTTPException(413, f"The upload is larger than {settings.max_upload_bytes // 1_000_000} MB.")
    try:
        gathered = await _run(request, gather, uploads, settings)
    except UploadError as exc:
        raise HTTPException(exc.status, exc.message) from exc
    name = display_name(project) if project else gathered.project
    result = await _run(
        request,
        analyze,
        gathered.files,
        language,
        project=name,
        timeout=settings.file_timeout,
        budget=settings.project_timeout,
    )
    result.errors = [*gathered.issues, *result.errors]
    _store(request).add(result)
    sources = {
        stat.file: decode(gathered.files[stat.file], stat.language)[0]
        for stat in result.files
        if stat.file in gathered.files
    }
    return ProjectResult(**dict(result), sources=sources)


@router.post("/analyze/snippet")
async def analyze_snippet(request: Request, body: SnippetRequest) -> ScanResult:
    name = _file_name(body.filename, body.language)
    _language(name, body.language)
    result = await _run(request, analyze, {name: body.code}, body.language, timeout=_settings(request).snippet_timeout)
    if body.report:
        _store(request).add(result)
    return result


@router.post("/fix")
async def fix(request: Request, body: FixRequest) -> FixOutcome:
    name = _file_name(body.filename, body.language)
    language = _language(name, body.language)
    timeout = _settings(request).snippet_timeout
    return await _run(request, fix_finding, name, body.code, language, body.finding_id, timeout=timeout)


@router.post("/fix/all")
async def fix_everything(request: Request, body: FixAllRequest) -> FixAllResult:
    name = _file_name(body.filename, body.language)
    language = _language(name, body.language)
    settings = _settings(request)
    code, outcomes, result = await _run(
        request, fix_all, name, body.code, language, timeout=settings.snippet_timeout, budget=settings.fix_all_timeout
    )
    return FixAllResult(code=code, diff=unified_diff(name, body.code, code), outcomes=outcomes, result=result)


def _stored(request: Request, scan_id: str) -> ScanResult:
    result = _store(request).get(scan_id)
    if result is None:
        raise HTTPException(404, "This scan is no longer available. Reports are kept for one hour. Scan again.")
    return result


def _report(content: str, media_type: str, file_name: str, download: bool) -> Response:
    disposition = "attachment" if download else "inline"
    return Response(
        content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'{disposition}; filename="{file_name}"',
            "Content-Security-Policy": REPORT_POLICY,
        },
    )


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").lower()[:60] or "scan"


@router.get("/report/compare")
def comparison_report(
    request: Request, before: ScanId, after: ScanId, download: bool = False, large: bool = False
) -> Response:
    result = compare(_stored(request, before), _stored(request, after))
    return _report(render_comparison(result, large), FORMATS["html"][0], "codibis-before-after.html", download)


@router.get("/report/compare/summary")
def comparison_summary(request: Request, before: ScanId, after: ScanId) -> dict[str, object]:
    result = compare(_stored(request, before), _stored(request, after))
    return {
        "before": {"score": result.before.score, "grade": result.before.grade, "total": result.before.summary.total},
        "after": {"score": result.after.score, "grade": result.after.grade, "total": result.after.summary.total},
        "fixed": len(result.fixed),
        "remaining": len(result.remaining),
        "new": len(result.new),
    }


@router.get("/report/{scan_id}")
def report(
    request: Request,
    scan_id: ScanId,
    report_format: Annotated[ReportFormat, Query(alias="format")] = "html",
    download: bool = False,
    large: bool = False,
) -> Response:
    result = _stored(request, scan_id)
    media_type, extension = FORMATS[report_format]
    name = f"codibis-{_slug(result.project or 'scan')}.{extension}"
    return _report(render(result, report_format, large), media_type, name, download or report_format != "html")


@router.get("/rules")
def rules(kind: Literal["all", "main", "hardening"] = "all") -> dict[str, object]:
    wanted = [rule for rule in default_rules().rules if kind == "all" or rule.hardening == (kind == "hardening")]
    return {
        "rules": [
            {
                "id": rule.id,
                "name": rule.name,
                "languages": rule.language,
                "cwe": [{"id": cwe, "url": cwe_url(cwe)} for cwe in [rule.cwe, *rule.also_cwe]],
                "owasp": {"name": rule.owasp, "url": owasp_url(rule.owasp), "note": rule.owasp_note.strip()},
                "severity": rule.severity,
                "severity_reason": rule.severity_reason,
                "kind": rule.kind,
                "hardening": rule.hardening,
                "explanation": rule.explanation.strip(),
                "exploit": rule.exploit.strip(),
                "impact": rule.impact.strip(),
                "fix": rule.fix.strip(),
                "autofix": rule.autofix.strategy,
                "autofix_note": rule.autofix.note.strip(),
                "examples": _examples(rule),
                "references": rule.references,
            }
            for rule in wanted
        ],
        "severity_scale": [
            {"name": severity.value, "meaning": meaning, "points": PENALTY[severity]}
            for severity, meaning in SEVERITY_SCALE
        ],
        "confidence_scale": [{"name": name, "meaning": meaning} for name, meaning in CONFIDENCE_SCALE],
        "formula": FORMULA,
        "grades": [{"minimum": minimum, "grade": letter} for minimum, letter in GRADES],
    }


def _examples(rule) -> list[dict[str, str]]:
    main = Language.PYTHON if Language.PYTHON in rule.language else Language.C
    pairs = [(main, rule.example_vulnerable, rule.example_fixed)]
    if rule.example_vulnerable_c:
        pairs.append((Language.C, rule.example_vulnerable_c, rule.example_fixed_c))
    return [
        {"language": language.value, "vulnerable": bad.rstrip(), "fixed": good.rstrip()} for language, bad, good in pairs
    ]
