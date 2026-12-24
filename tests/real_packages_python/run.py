"""Measures Python scanning on real packages with a published security problem.

    python tests/real_packages_python/run.py             download the packages and print the result
    python tests/real_packages_python/run.py --verbose   also print one line per package

How the packages were chosen: from the published advisories for PyPI packages, a random draw
took packages with a problem of a kind Codibis looks for, an archive with source code, and a
repair that changes at most 260 lines. That gave 259 packages. In 114 of them the problem ends
in a call that a rule could name, such as open() or eval(). The others are left out: there the
repair adds a header, changes a template or a setting, or the call is in another file.

The dangerous lines of all 114 packages were written down by Claude, which also wrote parts of
Codibis, from the advisory and the repair, before Codibis scanned any of them. A second draw
split them into two halves. Set 1 was scanned first, and general causes of its misses
were corrected. Only then set 2 was scanned for the first time. Two things were changed after
the first scan of set 1: one wrong line number, and template injection counts as found when the
rule for templates reports it, whatever its name says.

The code of the packages is not part of this repository. It is downloaded from PyPI, checked
against the stored checksum and only read, never run.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import sys
import tarfile
import urllib.request
import warnings
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from engine import analyze  # noqa: E402

RULES = {
    "path": ("PY-PATH-001", "path traversal"),
    "deser": ("PY-DESER-001", "insecure deserialization"),
    "sql": ("PY-SQLI-001", "SQL injection"),
    "command": ("PY-CMDI-001", "command injection"),
    "code": ("PY-CODEI-001", "code injection"),
    "template": ("PY-XSS-001", "template injection"),
    "xss": ("PY-XSS-001", "cross-site scripting"),
    "ssrf": ("PY-SSRF-001", "server-side request forgery"),
    "redirect": ("PY-REDIR-001", "open redirect"),
    "xxe": ("PY-XXE-001", "XML external entities"),
}


def inside(name: str, wanted: list[str]) -> str | None:
    """The name without the folder that source archives have around everything and wheels do not."""
    return next((short for short in (name, name.split("/", 1)[-1]) if short in wanted), None)


def download(url: str, checksum: str, wanted: list[str]) -> dict[str, bytes]:
    """The named files of a package."""
    with urllib.request.urlopen(url, timeout=120) as answer:  # noqa: S310 - addresses come from packages.json
        data = answer.read()
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError(f"{url} is not the file that was measured")
    files = {}
    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for name in archive.namelist():
                if (short := inside(name, wanted)) is not None:
                    files[short] = archive.read(name)
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for member in archive:
                short = inside(member.name.removeprefix("./"), wanted) if member.isfile() else None
                if short is not None and (content := archive.extractfile(member)):
                    files[short] = content.read()
    return files


def statement(code: bytes, line: int) -> tuple[int, int]:
    """First and last line of the statement on this line, because a call can take several lines."""
    found = (line, line)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
    except (SyntaxError, ValueError):  # old Python 2 code
        return line, line + 1
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and not hasattr(node, "body") and node.lineno <= line <= (node.end_lineno or 0):
            found = (node.lineno, node.end_lineno or line)
    return found


def reports(files: dict[str, bytes], rule: str) -> list:
    return [finding for name, code in files.items() for finding in analyze({name: code}).findings if finding.rule_id == rule]


def measure(package: dict) -> dict:
    """Was the known problem found, and is its file still reported in the repaired version?"""
    rule = RULES[package["kind"]][0]
    names = list(package["lines"])
    files = download(package["url"], package["sha256"], names)
    places = {name: [statement(files[name], line) for line in lines] for name, lines in package["lines"].items()}
    found = [f for f in reports(files, rule) if any(first <= f.line <= last for first, last in places[f.file])]
    repaired = package["repaired"]
    return {
        "found": bool(found),
        "confidence": max((f.confidence.value for f in found), default=None, key="Low Medium High".split().index),
        "still_reported": bool(reports(download(repaired["url"], repaired["sha256"], names), rule)),
    }


def line(title: str, results: list[dict]) -> str:
    levels = Counter(result.get("confidence") for result in results if result["found"])
    shown = ", ".join(f"{levels[level]} {level}" for level in ("High", "Medium", "Low") if levels[level])
    text = f"{sum(r['found'] for r in results):3} of {len(results):3} found, "
    return f"  {title:26}{text}{sum(r['still_reported'] for r in results):3} repaired versions still reported   {shown}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--verbose", action="store_true")
    options = parser.parse_args()
    packages = json.loads((HERE / "packages.json").read_text(encoding="utf-8"))
    with ThreadPoolExecutor(8) as pool:
        now = list(pool.map(measure, packages))
    for title, numbers in (("Set 1", {1}), ("Set 2", {2}), ("Both sets", {1, 2})):
        chosen = [(package, result) for package, result in zip(packages, now, strict=True) if package["set"] in numbers]
        print(f"\n{title}")
        print(line("Codibis, first run", [package["first_run"] for package, _ in chosen]))
        print(line("Codibis before the fixes", [package["before"] for package, _ in chosen]))
        print(line("Codibis, this version", [result for _, result in chosen]))
        print(line("Bandit 1.9", [package["bandit"] for package, _ in chosen]))
    print("\nThis version, by kind of problem")
    for kind, (_, name) in RULES.items():
        chosen = [result for package, result in zip(packages, now, strict=True) if package["kind"] == kind]
        print(f"  {name:30}{sum(r['found'] for r in chosen):3} of {len(chosen):3}")
    if options.verbose:
        print()
        for package, result in zip(packages, now, strict=True):
            print("found " if result["found"] else "missed", package["name"], package["version"], package["advisory"])


if __name__ == "__main__":
    main()
