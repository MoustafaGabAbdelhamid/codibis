"""Codibis analysis engine.

Pure Python with no web or command-line code. Start here::

    from engine import analyze
    result = analyze({"app.py": source_text})
"""

from .autofix import FixOutcome, fix_all, fix_finding, unified_diff
from .core import EXTENSIONS, MAX_FILE_BYTES, analyze, detect_language, mask_secrets
from .loader import RuleError, RuleSet, default_rules, load_rules
from .models import Confidence, Finding, Language, Rule, ScanResult, Severity
from .version import TOOL_NAME, VERSION

__all__ = [
    "EXTENSIONS",
    "MAX_FILE_BYTES",
    "TOOL_NAME",
    "VERSION",
    "Confidence",
    "Finding",
    "FixOutcome",
    "Language",
    "Rule",
    "RuleError",
    "RuleSet",
    "ScanResult",
    "Severity",
    "analyze",
    "default_rules",
    "detect_language",
    "fix_all",
    "fix_finding",
    "load_rules",
    "mask_secrets",
    "unified_diff",
]
