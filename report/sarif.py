"""SARIF 2.1.0 export, for GitHub code scanning and other SAST dashboards."""

from __future__ import annotations

import json
from urllib.parse import quote

from engine.links import cwe_url
from engine.loader import default_rules
from engine.models import Finding, Rule, ScanResult, Severity
from engine.version import TOOL_NAME

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}
_SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0"}


def _rule(rule: Rule) -> dict:
    cwes = [rule.cwe, *rule.also_cwe]
    help_text = f"{rule.explanation.strip()}\n\nExample attack: {rule.exploit.strip()}\n\nFix: {rule.fix.strip()}"
    return {
        "id": rule.id,
        "name": rule.name.replace(" ", ""),
        "shortDescription": {"text": rule.name},
        "fullDescription": {"text": rule.explanation.strip()},
        "helpUri": rule.references[0],
        "help": {"text": help_text, "markdown": help_text},
        "defaultConfiguration": {"level": _LEVEL[rule.severity]},
        "properties": {
            "tags": ["security", *[f"external/cwe/cwe-{int(cwe[4:]):03d}" for cwe in cwes]],
            "security-severity": _SCORE[rule.severity],
        },
    }


def _artifact(path: str) -> dict:
    return {"uri": quote(path.replace("\\", "/")), "uriBaseId": "%SRCROOT%"}


def _region(finding: Finding) -> dict:
    region = {"startLine": finding.line, "startColumn": finding.column + 1, "endLine": finding.end_line}
    if finding.end_line > finding.line or finding.end_column > finding.column:
        region["endColumn"] = finding.end_column + 1
    region["snippet"] = {"text": finding.snippet}
    return region


def _location(path: str, line: int, message: str) -> dict:
    return {
        "location": {
            "physicalLocation": {"artifactLocation": _artifact(path), "region": {"startLine": line}},
            "message": {"text": message},
        }
    }


def _result(finding: Finding, rule_index: dict[str, int]) -> dict:
    result: dict = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index[finding.rule_id],
        "level": _LEVEL[finding.severity],
        "message": {"text": f"{finding.name}: {finding.message}"},
        "locations": [{"physicalLocation": {"artifactLocation": _artifact(finding.file), "region": _region(finding)}}],
        "partialFingerprints": {"codibisFindingId/v1": finding.id},
        "properties": {
            "severity": finding.severity.value,
            "confidence": finding.confidence.value,
            "cwe": finding.cwe,
            "cweUrl": cwe_url(finding.cwe),
            "owasp": finding.owasp,
        },
    }
    if len(finding.path) > 1:
        steps = [_location(finding.file, step.line, f"{step.label}: {step.note or step.code}") for step in finding.path]
        result["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
    if finding.autofix.available:
        replacements = [
            {
                "deletedRegion": {
                    "startLine": edit.line,
                    "startColumn": edit.column + 1,
                    "endLine": edit.end_line,
                    "endColumn": edit.end_column + 1,
                },
                "insertedContent": {"text": edit.replacement},
            }
            for edit in finding.autofix.edits
        ]
        result["fixes"] = [
            {
                "description": {"text": finding.fix.strip()},
                "artifactChanges": [{"artifactLocation": _artifact(finding.file), "replacements": replacements}],
            }
        ]
    if finding.suppressed:
        result["suppressions"] = [{"kind": "inSource", "justification": finding.suppress_reason}]
    return result


def to_sarif(result: ScanResult) -> str:
    by_id = default_rules().by_id
    rules = [by_id[rule_id] for rule_id in result.rules_run if rule_id in by_id]
    for finding in result.findings:
        if finding.rule_id in by_id and by_id[finding.rule_id] not in rules:
            rules.append(by_id[finding.rule_id])
    index = {rule.id: position for position, rule in enumerate(rules)}
    notifications = [
        {
            "level": "note" if issue.kind == "unsupported" else "warning",
            "message": {"text": issue.message},
            **({"locations": [{"physicalLocation": {"artifactLocation": _artifact(issue.file)}}]} if issue.file else {}),
        }
        for issue in result.errors
    ]
    run = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": result.tool_version,
                "semanticVersion": result.tool_version,
                "rules": [_rule(rule) for rule in rules],
            }
        },
        "columnKind": "unicodeCodePoints",
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notifications}],
        "results": [_result(finding, index) for finding in result.findings if finding.rule_id in index],
    }
    return json.dumps({"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2, ensure_ascii=False)
