"""``analyze(files, language) -> ScanResult``: the one entry point of the engine.

The web app, the VS Code extension and the command line all call this function,
so they always show the same result. Code is only read, never executed.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath
from time import perf_counter

from .deadline import Deadline, ScanTimeout
from .decode import decode
from .fixkit import FixPlan, NoFix, preview
from .flow import Hit
from .languages.c import CAnalysis
from .languages.javascript import JavaScriptAnalysis
from .languages.python import PythonAnalysis
from .links import cwe_url
from .loader import RuleSet, default_rules
from .models import (
    Autofix,
    Confidence,
    FileIssue,
    FileStat,
    Finding,
    Language,
    LanguageChoice,
    PathStep,
    ScanResult,
)
from .scoring import grade, score, summarise
from .secrets_check import cover, mask, reveal_mask
from .source import SourceFile
from .suppress import read_suppressions

log = logging.getLogger("codibis.engine")

EXTENSIONS = {
    ".py": Language.PYTHON,
    ".c": Language.C,
    ".h": Language.C,
    ".js": Language.JAVASCRIPT,
    ".mjs": Language.JAVASCRIPT,
    ".cjs": Language.JAVASCRIPT,
    ".jsx": Language.JAVASCRIPT,
}
LANGUAGE_NAMES = {Language.PYTHON: "Python", Language.C: "C", Language.JAVASCRIPT: "JavaScript"}
SUPPORTED = "Python (.py), C (.c, .h) and JavaScript (.js, .mjs, .cjs, .jsx)"
MAX_FILE_BYTES = 1_000_000
FILE_TIMEOUT = 10.0
SCAN_BUDGET = 120.0
MAX_UNSUPPORTED_LISTED = 200
MAX_FINDINGS_PER_FILE = 1000
MAX_FINDINGS = 5000
MAX_SAME_LINE = 5
CONTEXT_LINES = 2

Files = Mapping[str, "str | bytes"] | Iterable[tuple[str, "str | bytes"]]
Analysis = PythonAnalysis | CAnalysis | JavaScriptAnalysis
ANALYZERS = {Language.PYTHON: PythonAnalysis, Language.C: CAnalysis, Language.JAVASCRIPT: JavaScriptAnalysis}


def detect_language(path: str) -> Language | None:
    return EXTENSIONS.get(PurePosixPath(path.replace("\\", "/")).suffix.lower())


def analyze(
    files: Files,
    language: LanguageChoice = "auto",
    *,
    project: str = "",
    rules: RuleSet | None = None,
    timeout: float = FILE_TIMEOUT,
    budget: float = SCAN_BUDGET,
) -> ScanResult:
    """Scan source files given as ``{path: content}`` or ``[(path, content), ...]``.

    ``language`` is "auto" to go by file extension, or a language
    such as "python" to scan only that one. A single file is always read as the chosen language,
    whatever its name. ``timeout`` limits the seconds for one file, ``budget``
    the seconds for the whole scan.
    """
    started = perf_counter()
    rules = rules or default_rules()
    entries = list(files.items() if isinstance(files, Mapping) else files)
    result = ScanResult(project=project, language=language)
    unsupported = 0
    shared = _SharedNames(entries, language)
    for path, content in entries:
        chosen = _choose(path, language, single=len(entries) == 1)
        if chosen is None:
            unsupported += 1
            if unsupported <= MAX_UNSUPPORTED_LISTED:
                result.errors.append(_unsupported(path, language))
            continue
        remaining = budget - (perf_counter() - started)
        if remaining <= 0:
            message = "Not scanned, because the time for the whole project was used up."
            result.errors.append(FileIssue(file=path, kind="timeout", message=message))
            continue
        _scan_file(result, path, content, chosen, rules, min(timeout, remaining), shared.outside(path))
    if unsupported > MAX_UNSUPPORTED_LISTED:
        more = unsupported - MAX_UNSUPPORTED_LISTED
        result.errors.append(FileIssue(file="", kind="unsupported", message=f"{more} more files were skipped."))

    result.findings.sort(key=_order)
    if len(result.findings) > MAX_FINDINGS:
        del result.findings[MAX_FINDINGS:]
        message = f"Only the {MAX_FINDINGS:,} most severe findings of the project are listed."
        result.errors.append(FileIssue(file="", kind="limit", message=message))
    result.files_scanned = len(result.files)
    result.languages = [item for item in Language if any(stat.language is item for stat in result.files)]
    ran = result.languages or ([Language(language)] if language != "auto" else list(Language))
    result.rules_run = [rule.id for rule in rules.rules if any(item in rule.language for item in ran)]
    result.summary = summarise(result.findings)
    result.score = score(result.findings)
    result.grade = grade(result.score)  # type: ignore[assignment]
    result.duration_ms = round((perf_counter() - started) * 1000, 1)
    return result


def _is_minified(path: str) -> bool:
    return path.lower().endswith((".min.js", ".min.mjs", ".min.cjs"))


class _SharedNames:
    """Which functions of a file may be called from the other files of the project?

    A function that only its own file calls is judged by those calls. If another
    file names it, its parameters stay unknown.
    """

    _PYTHON = re.compile(r"\.[ \t]*([A-Za-z_]\w*)|^[ \t]*from[ \t]+\S+[ \t]+import[ \t]+(\([^)]*\)|[^\n]*)", re.MULTILINE)
    _C = re.compile(r"[A-Za-z_]\w*")
    _JAVASCRIPT = re.compile(r"[A-Za-z_$][\w$]*")  # scripts of one page share their functions

    def __init__(self, entries: list[tuple[str, str | bytes]], language: LanguageChoice) -> None:
        self._files: dict[str, tuple[Language, set[str]]] = {}
        self._counts: dict[Language, Counter[str]] = {item: Counter() for item in Language}
        if len(entries) < 2:
            return
        for path, content in entries:
            chosen = _choose(path, language, single=False)
            if chosen is None or len(content) > MAX_FILE_BYTES:
                continue
            text = content.decode("utf-8", "replace") if isinstance(content, bytes) else content
            names: set[str] = set()
            if chosen is Language.PYTHON:
                for member, imported in self._PYTHON.findall(text):
                    names.update([member] if member else self._C.findall(imported))
            else:
                names.update((self._C if chosen is Language.C else self._JAVASCRIPT).findall(text))
            self._files[path] = chosen, names
            self._counts[chosen].update(names)

    def outside(self, path: str) -> frozenset[str]:
        if path not in self._files:
            return frozenset()
        language, own = self._files[path]
        return frozenset(name for name, count in self._counts[language].items() if count > (name in own))


def _choose(path: str, language: LanguageChoice, single: bool) -> Language | None:
    detected = detect_language(path)
    if _is_minified(path) and not single:
        return None
    if language == "auto":
        return detected
    wanted = Language(language)
    return wanted if detected is wanted or single else None


def _unsupported(path: str, language: LanguageChoice) -> FileIssue:
    if _is_minified(path):
        message = "Skipped, because it is minified. Scan the original source instead."
    elif language != "auto" and detect_language(path) is not None:
        message = f"Skipped, because only {LANGUAGE_NAMES[Language(language)]} files were selected."
    else:
        message = f"Skipped, because only {SUPPORTED} files are supported."
    return FileIssue(file=path, kind="unsupported", message=message)


def _scan_file(
    result: ScanResult,
    path: str,
    content: str | bytes,
    language: Language,
    rules: RuleSet,
    timeout: float,
    used_elsewhere: frozenset[str] = frozenset(),
) -> None:
    started = perf_counter()
    size = len(content) if isinstance(content, bytes) else len(content.encode("utf-8", "surrogatepass"))
    if size > MAX_FILE_BYTES:
        message = f"Skipped, because the file is larger than {MAX_FILE_BYTES // 1_000_000} MB."
        result.errors.append(FileIssue(file=path, kind="too_large", message=message))
        return
    text = ""
    findings: list[Finding] = []
    try:
        text, note = decode(content, language)
        if note:
            result.errors.append(FileIssue(file=path, kind="encoding", message=note))
        findings, issues = scan_text(path, text, language, rules, timeout, used_elsewhere)
        result.errors.extend(issues)
    except ScanTimeout:
        message = f"Stopped after {timeout:g} seconds, so this file has no findings in the report."
        result.errors.append(FileIssue(file=path, kind="timeout", message=message))
    except Exception:  # one odd file must never stop the whole scan
        log.exception("analysis of %r failed", path)
        message = "The analyzer failed on this file, so it has no findings in the report."
        result.errors.append(FileIssue(file=path, kind="internal", message=message))
    result.findings.extend(findings)
    open_findings = [finding for finding in findings if not finding.suppressed]
    result.files.append(
        FileStat(
            file=path,
            language=language,
            lines=text.count("\n") + (0 if text.endswith("\n") or not text else 1),
            findings=len(open_findings),
            worst=min((f.severity for f in open_findings), key=lambda s: s.rank, default=None),
            score=score(open_findings),
            grade=grade(score(open_findings)),  # type: ignore[arg-type]
            duration_ms=round((perf_counter() - started) * 1000, 1),
        )
    )


def scan_text(
    path: str,
    text: str,
    language: Language,
    rules: RuleSet,
    timeout: float = FILE_TIMEOUT,
    used_elsewhere: frozenset[str] = frozenset(),
) -> tuple[list[Finding], list[FileIssue]]:
    """Analyse one file and return its findings and problems."""
    source = SourceFile(path, text, used_elsewhere)
    deadline = Deadline(timeout)
    analysis = ANALYZERS[language](source, rules, deadline)
    hits, left_out = _select(analysis.hits, analysis)
    if left_out:
        message = f"Only the first {MAX_FINDINGS_PER_FILE:,} findings of this file are listed."
        analysis.issues.append(FileIssue(file=path, kind="limit", message=message))
    builder = _FindingBuilder(source, analysis, deadline)
    return _merge([builder.build(hit) for hit in hits]), analysis.issues


def mask_secrets(path: str, text: str, language: Language) -> str:
    """The same text with every recognised secret hidden, for output that others may read."""
    source = SourceFile(path, text)
    try:
        analysis = ANALYZERS[language](source, default_rules(), Deadline(FILE_TIMEOUT))
    except ScanTimeout:
        return "(hidden, because the file could not be checked for secrets)"
    builder = _FindingBuilder(source, analysis, Deadline(FILE_TIMEOUT))
    return builder.hide(builder.shown.text)


def _select(hits: list[Hit], analysis: Analysis) -> tuple[list[Hit], bool]:
    """Drop repeated hits before the expensive part: a few per line and rule are enough."""
    counts: Counter[tuple[str, int]] = Counter()
    lines: set[tuple[str, int]] = set()
    kept: list[Hit] = []
    for hit in sorted(hits, key=lambda item: item.confidence.rank):
        key = (hit.rule.id, analysis.span(hit)[0])
        counts[key] += 1
        if counts[key] > MAX_SAME_LINE:
            continue
        if key not in lines and len(lines) >= MAX_FINDINGS_PER_FILE:
            return kept, True
        lines.add(key)
        kept.append(hit)
    return kept, False


# --------------------------------------------------------------------------
# From a hit to a finding
# --------------------------------------------------------------------------


class _FindingBuilder:
    """Turns the hits of one file into findings: rule text, positions, masking and fixes."""

    def __init__(self, source: SourceFile, analysis: Analysis, deadline: Deadline) -> None:
        self.source = source
        self.analysis = analysis
        self.deadline = deadline
        spans = [span for hit in analysis.hits for span in hit.extra.get("spans", ())]
        self.shown = SourceFile(source.path, cover(source.text, spans)) if spans else source
        values = {str(hit.extra["secret"]) for hit in analysis.hits if hit.extra.get("secret")}
        self._secrets = sorted((value for value in values if len(value) >= 4), key=len, reverse=True)
        self._suppressions = read_suppressions(analysis.comments()) if "sca-ignore" in source.text.lower() else {}

    def hide(self, text: str) -> str:
        """Finish the masking, and also hide copies of a secret in comments or on other lines."""
        for secret in self._secrets:
            if secret in text:
                text = text.replace(secret, mask(secret))
        return reveal_mask(text)

    def build(self, hit: Hit) -> Finding:
        rule, sink, shown = hit.rule, hit.sink, self.shown
        line, column, end_line, end_column = self.analysis.span(hit)
        snippet = self.hide(shown.snippet(line, end_line))
        first = max(1, line - CONTEXT_LINES)
        last = min(end_line, line + 11, len(shown.lines)) + CONTEXT_LINES
        cwe = (sink.cwe if sink else None) or rule.cwe
        references = list(rule.references)
        if cwe_url(cwe) not in references:
            references.insert(0, cwe_url(cwe))
        message = str(hit.extra.get("message") or "") or rule.message.format(
            source=hit.source_phrase or "a value", sink=hit.sink_name, target=hit.extra.get("target", "the buffer")
        )
        if sink is not None and sink.note:
            message = f"{message} {sink.note}"
        fix = self._autofix(hit)
        vulnerable, fixed = rule.examples(self.analysis.language)
        finding = Finding(
            id=_identity(self.source.path, rule.id, line, column, snippet),
            rule_id=rule.id,
            name=rule.name,
            cwe=cwe,
            owasp=rule.owasp,
            owasp_note=rule.owasp_note,
            severity=rule.severity,
            severity_reason=rule.severity_reason,
            confidence=hit.confidence,
            confidence_reason=hit.reason,
            file=self.source.path,
            line=line,
            column=column,
            end_line=end_line,
            end_column=end_column,
            snippet=snippet,
            context=self.hide("\n".join(shown.shown(first, last))),
            context_line=first,
            message=message[0].upper() + message[1:] if rule.message.startswith("{source}") else message,
            path=[PathStep(line=s.line, label=s.label, code=self.hide(shown.code(s.line)), note=s.note) for s in hit.steps],
            explanation=rule.explanation,
            exploit=rule.exploit,
            impact=rule.impact,
            fix=rule.fix,
            vulnerable_example=fix.before or vulnerable.rstrip("\n"),
            fixed_example=fix.after or fixed.rstrip("\n"),
            autofix=fix,
            references=references,
            hardening=rule.hardening,
        )
        self._suppress(finding, {cwe, rule.cwe, *rule.also_cwe})
        return finding

    def _suppress(self, finding: Finding, cwes: set[str]) -> None:
        for number in range(finding.line, finding.end_line + 1):
            for entry in self._suppressions.get(number, ()):
                if entry.covers(cwes):
                    finding.suppressed, finding.suppress_reason = True, self.hide(entry.reason)
                    return

    def _autofix(self, hit: Hit) -> Autofix:
        """Build the edit for the developer's own line.

        The rewritten line is always shown when it exists. Applying it with one
        click is offered only for High confidence.
        """
        strategy = (hit.sink.strategy if hit.sink else None) or hit.rule.autofix.strategy
        if strategy is None or (hit.sink is not None and not hit.sink.autofix):
            return Autofix(note="There is no automatic fix for this. Follow the advice above.")
        if self.deadline.expired:  # the findings are complete, only the ready-made fixes stop here
            return Autofix(strategy=strategy, note="No fix was prepared, because this file takes too long to analyse.")
        try:
            plan: FixPlan = self.analysis.fix(strategy, hit)
            if not plan.main:
                raise NoFix("No safe change was found.")
            before, after = preview(self.shown, plan)
        except NoFix as exc:
            return Autofix(strategy=strategy, note=str(exc))
        except ScanTimeout:
            return Autofix(strategy=strategy, note="No fix was prepared, because this file takes too long to analyse.")
        except Exception:  # a finding without a ready-made fix is better than no finding
            log.exception("fix builder %s failed", strategy)
            return Autofix(strategy=strategy, note="No safe automatic change was found.")
        available = hit.confidence is Confidence.HIGH
        note = plan.note
        if not available:
            note = "Shown as an example. One-click fixes are offered only for High confidence. " + note
        return Autofix(
            available=available,
            strategy=strategy,
            edits=plan.edits,
            private=any(secret in edit.replacement for secret in self._secrets for edit in plan.edits),
            before=self.hide(before),
            after=self.hide(after),
            note=note.strip(),
            warning=plan.warning,
        )


def _identity(path: str, rule_id: str, line: int, column: int, snippet: str) -> str:
    """The same file text always gives the same id, so a client can ask for a fix by id."""
    text = "|".join([path, rule_id, str(line), str(column), snippet])
    return "f-" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:10]


def _merge(findings: list[Finding]) -> list[Finding]:
    """Keep one finding per line and rule: the one with the best confidence."""
    best: dict[tuple[str, int], Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.line)
        known = best.get(key)
        if known is None:
            best[key] = finding
            continue
        first, second = (finding, known) if finding.confidence.rank < known.confidence.rank else (known, finding)
        if (first.column, first.end_column) != (second.column, second.end_column):
            _combine_edits(first, second)
        best[key] = first
    return list(best.values())


def _combine_edits(first: Finding, second: Finding) -> None:
    """Two problems of one kind on one line are fixed together."""
    if not (first.autofix.available and second.autofix.edits):
        return
    edits = list(first.autofix.edits)
    for edit in second.autofix.edits:
        if edit in edits:
            continue
        start, end = (edit.line, edit.column), (edit.end_line, edit.end_column)
        if any(start < (e.end_line, e.end_column) and (e.line, e.column) < end for e in edits):
            return
        edits.append(edit)
    first.autofix.edits = edits


def _order(finding: Finding) -> tuple:
    return finding.severity.rank, finding.confidence.rank, finding.file, finding.line, finding.column
