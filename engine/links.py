"""Web pages for CWE entries and OWASP Top 10:2025 categories."""

from __future__ import annotations

_TOP10 = "https://top10.owasp.org/2025/"
_CATEGORIES = {
    "A01": "A01_2025-Broken_Access_Control",
    "A02": "A02_2025-Security_Misconfiguration",
    "A03": "A03_2025-Software_Supply_Chain_Failures",
    "A04": "A04_2025-Cryptographic_Failures",
    "A05": "A05_2025-Injection",
    "A06": "A06_2025-Insecure_Design",
    "A07": "A07_2025-Authentication_Failures",
    "A08": "A08_2025-Software_or_Data_Integrity_Failures",
    "A09": "A09_2025-Security_Logging_and_Alerting_Failures",
    "A10": "A10_2025-Mishandling_of_Exceptional_Conditions",
}


def cwe_url(cwe: str) -> str:
    return f"https://cwe.mitre.org/data/definitions/{cwe.removeprefix('CWE-')}.html"


def owasp_url(category: str) -> str:
    page = _CATEGORIES.get(category[:3])
    return f"{_TOP10}{page}/" if page else _TOP10


def owasp_label(category: str) -> str:
    """The exact official name for a category code, used to catch typing mistakes."""
    page = _CATEGORIES[category[:3]]
    return f"{category[:3]}:2025 {page.split('-', 1)[1].replace('_', ' ')}"
