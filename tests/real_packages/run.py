"""Measures JavaScript scanning on real npm packages with a published security problem.

    python tests/real_packages/run.py             download the packages and print the result
    python tests/real_packages/run.py --verbose   also print one line per package

How the packages were chosen: from a list of about 480 names, every package counts that has
a published advisory of a kind Codibis looks for and at most 60 kB of JavaScript. A random
draw picked 74 of them (set 1). After set 1 was scanned, general causes of its misses were
fixed. Then 49 other packages were drawn (set 2), so that the fixes are not judged on the
packages that led to them.

Sets 3 and 4 were drawn later from all npm packages with such an advisory, open redirects and
SSRF included. They are harder: in about half of the packages no single call can be named, for
example because a check is missing somewhere else. Set 3 was scanned after Codibis learned to
follow calls to functions of the same file, and set 4 after fixing what set 3 showed.

packages.json holds the place of the dangerous call for every package. These places come from
the advisory, the code and the version that repaired it, and were written down before Codibis
scanned the package. "first_run" is what Codibis said the first time.

The code of the packages is not part of this repository. It is downloaded from the npm
registry, checked against the stored checksum and only read, never run.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from engine import analyze  # noqa: E402

RULES = {
    "command": "JS-CMDI-001",
    "code": "JS-CODEI-001",
    "path": "JS-PATH-001",
    "sql": "JS-SQLI-001",
    "xss": "JS-XSS-001",
    "ssrf": "JS-SSRF-001",
    "redirect": "JS-REDIR-001",
}
SCOPES = {
    "one function": "data and dangerous call in one function",
    "several functions": "data passes through another function first",
    "no dangerous call": "no call that a rule could name",
}
NOT_THE_PRODUCT = re.compile(
    r"(^|/)(node_modules|tests?|__tests__|spec|examples?|demos?|docs?|coverage|bench(marks?)?|\.github)(/|$)"
    r"|\.min\.js$|(^|/)(gruntfile|gulpfile|test|karma\.conf|webpack[^/]*)\.js$",
    re.IGNORECASE,
)


def download(url: str, checksum: str) -> dict[str, bytes]:
    """The JavaScript files of a package, without its tests and examples."""
    with urllib.request.urlopen(url, timeout=60) as answer:  # noqa: S310 - addresses come from packages.json
        data = answer.read()
    if base64.b64encode(hashlib.sha512(data).digest()).decode() != checksum:
        raise ValueError(f"{url} is not the file that was measured")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            name = member.name.split("/", 1)[-1]
            if member.isfile() and re.search(r"\.(js|mjs|cjs|jsx)$", name) and not NOT_THE_PRODUCT.search(name):
                content = archive.extractfile(member)
                files[name] = content.read() if content else b""
    return files


def names(finding, places: dict[str, list[int]]) -> bool:
    """Does the finding point at one of the places, or does its path end there?

    When a text is put together in one function and used in another, Codibis reports
    the place where it is put together, and the path ends at the dangerous call.
    """
    lines = places.get(finding.file, [])
    ends = finding.path[-1].line if finding.path else finding.line
    return any(finding.line <= line <= max(finding.line, finding.end_line) or line == ends for line in lines)


def reports(files: dict[str, bytes], rule: str) -> list:
    return [finding for finding in analyze(files).findings if finding.rule_id == rule]


def measure(package: dict) -> dict:
    """Was the known problem found, and is it still reported in the repaired version?"""
    rule = RULES[package["kind"]]
    found = [f for f in reports(download(package["url"], package["sha512"]), rule) if names(f, package["lines"])]
    result = {"found": bool(found), "confidence": max((f.confidence.value for f in found), default=None, key="Low Medium High".split().index)}
    if package.get("repaired"):
        repaired = package["repaired"]
        again = [f for f in reports(download(repaired["url"], repaired["sha512"]), rule) if f.file in package["lines"]]
        result["still_reported"] = bool(again)
    return result


def table(title: str, packages: list[dict], results: list[dict]) -> None:
    print(f"\n{title}")
    for scope, meaning in SCOPES.items():
        chosen = [result for package, result in zip(packages, results, strict=True) if package["scope"] == scope]
        print(f"  {sum(r['found'] for r in chosen):3} of {len(chosen):3}  {meaning}")
    print(f"  {sum(r['found'] for r in results):3} of {len(results):3}  all packages")
    levels = Counter(result["confidence"] for result in results if result["found"])
    print(f"  confidence: {levels['High']} High, {levels['Medium']} Medium")
    repaired = [result["still_reported"] for result in results if "still_reported" in result]
    print(f"  repaired versions that are still reported: {sum(repaired)} of {len(repaired)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--verbose", action="store_true")
    options = parser.parse_args()
    packages = json.loads((HERE / "packages.json").read_text(encoding="utf-8"))
    with ThreadPoolExecutor(8) as pool:
        now = list(pool.map(measure, packages))
    for number in sorted({package["set"] for package in packages}):
        chosen = [index for index, package in enumerate(packages) if package["set"] == number]
        mine = [packages[index] for index in chosen]
        table(f"Set {number}, first run", mine, [package["first_run"] for package in mine])
        table(f"Set {number}, this version", mine, [now[index] for index in chosen])
    if options.verbose:
        print()
        for package, result in zip(packages, now, strict=True):
            print("found " if result["found"] else "missed", package["name"], package["version"], package["advisory"])


if __name__ == "__main__":
    main()
