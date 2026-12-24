"""Measures C scanning on real packages with a published memory problem.

    python tests/real_packages_c/run.py             download the packages and print the result
    python tests/real_packages_c/run.py --verbose   also print one line per problem

How the packages were chosen: every published advisory for packages of PyPI, npm and RubyGems
was searched for memory problems. Left out were packages without C source code in the archive, problems
in C++ or in a library that the package only carries along, and repairs in which the dangerous
place could not be made out. 69 problems were left. Set 1 has the 36 from PyPI and npm, and
set 2 the 33 from RubyGems.

The dangerous lines were written down by Claude, which also wrote parts of Codibis, from the
advisory and the repair. Set 1 was used to find and correct general causes of wrong reports.
Set 2 was written down before Codibis scanned any of it.

The code of the packages is not part of this repository. It is downloaded from the three registries,
checked against the stored checksum and only read, never compiled or run.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import io
import json
import sys
import tarfile
import time
import urllib.request
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from engine import analyze  # noqa: E402

KINDS = {
    "copy": "Copy without a size check",
    "format": "Format string",
    "size": "Wrong calculation of a size or an index",
    "lifetime": "Freed memory, across several functions or the garbage collector",
}


def download(url: str, checksum: str, attempts: int = 4) -> bytes:
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(url, timeout=120) as answer:  # noqa: S310 - addresses come from packages.json
                data = answer.read()
            break
        except (http.client.HTTPException, OSError):
            if attempt == attempts:
                raise
            time.sleep(2 * attempt)
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError(f"{url} is not the file that was measured")
    return data


def unpack(data: bytes, wanted: list[str]) -> dict[str, bytes]:
    """The named files of a package. Archives have one more folder around everything, gems a second archive inside."""
    files: dict[str, bytes] = {}

    def keep(name: str, read) -> None:  # noqa: ANN001
        name = name.removeprefix("./")
        for short in (name, name.split("/", 1)[-1]):
            if short in wanted and short not in files:
                files[short] = read()

    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for name in archive.namelist():
                keep(name, lambda name=name: archive.read(name))
        return files
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive:
            if member.name == "data.tar.gz":
                return unpack(archive.extractfile(member).read(), wanted)  # type: ignore[union-attr]
            if member.isfile():
                keep(member.name, lambda member=member: archive.extractfile(member).read())  # type: ignore[union-attr]
    return files


def fetch(problems: list[dict]) -> dict[str, dict[str, bytes]]:
    """The files of every archive, by address. Several problems can be in one package."""
    wanted: dict[tuple[str, str], set[str]] = defaultdict(set)
    for problem in problems:
        for archive in (problem, problem["repaired"]):
            wanted[archive["url"], archive["sha256"]].update(problem["lines"])
    with ThreadPoolExecutor(4) as pool:
        unpacked = pool.map(lambda entry: unpack(download(*entry[0]), list(entry[1])), wanted.items())
        return {url: files for (url, _), files in zip(wanted, unpacked, strict=True)}


def measure(problem: dict, archives: dict[str, dict[str, bytes]]) -> dict:
    """Was the known problem found, and does the same rule still report its file in the repaired version?"""
    wanted = list(problem["lines"])
    files = {name: code for name, code in archives[problem["url"]].items() if name in wanted}
    if missing := set(wanted) - set(files):
        raise ValueError(f"{problem['name']}: {missing} is not in the archive")
    found = [
        finding
        for name, code in files.items()
        for finding in analyze({name: code}).findings
        if any(line <= finding.line <= line + 3 for line in problem["lines"][name])  # a call can take several lines
    ]
    still = False
    if found:
        repaired = {name: code for name, code in archives[problem["repaired"]["url"]].items() if name in wanted}
        rules = {(finding.file, finding.rule_id) for finding in found}
        still = any((f.file, f.rule_id) in rules for name, code in repaired.items() for f in analyze({name: code}).findings)
    return {"found": found, "still_reported": still}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--verbose", action="store_true")
    options = parser.parse_args()
    problems = json.loads((HERE / "packages.json").read_text(encoding="utf-8"))
    archives = fetch(problems)
    now = [measure(problem, archives) for problem in problems]
    pairs = list(zip(problems, now, strict=True))
    for title, numbers in (("Set 1", {1}), ("Set 2", {2}), ("Both sets", {1, 2})):
        chosen = [(problem, result) for problem, result in pairs if problem["set"] in numbers]
        print(f"\n{title}, {len(chosen)} problems")
        for name, count in (
            ("Codibis before the changes", sum(p["before"] for p, _ in chosen)),
            ("Codibis, first run", sum(p["first_run"] for p, _ in chosen)),
            ("Codibis, this version", sum(bool(r["found"]) for _, r in chosen)),
            ("Flawfinder 2", sum(p["flawfinder"] for p, _ in chosen)),
        ):
            print(f"  {name:28}{count:3} found")
    print("\nThis version, by kind of problem")
    total = Counter(problem["kind"] for problem in problems)
    found = Counter(problem["kind"] for problem, result in pairs if result["found"])
    for kind, name in KINDS.items():
        print(f"  {name:66}{found[kind]:3} of {total[kind]:3}")
    print(f"\nRepaired versions where the same rule still reports the file: {sum(r['still_reported'] for r in now)}")
    if options.verbose:
        print()
        for problem, result in pairs:
            places = ", ".join(f"{f.file}:{f.line} {f.rule_id} {f.confidence.value}" for f in result["found"])
            print(f"{'found ' if places else 'missed'} {problem['name']} {problem['version']} {problem['advisory']} {places}")


if __name__ == "__main__":
    main()
