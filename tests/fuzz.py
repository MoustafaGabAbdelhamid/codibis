"""Tries to make the engine stumble. Not part of pytest, because it needs minutes.

    python tests/fuzz.py cuts              every C file cut off at every character, Python samples at every third
    python tests/fuzz.py random            random mixtures of code lines, one minute for each language
    python tests/fuzz.py random --seconds 300 --seed 7

No input may cause an internal error or a timeout, and a fix that is offered has to pass its second scan.
"""

from __future__ import annotations

import argparse
import logging
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import Language, analyze, fix_finding  # noqa: E402

PIECES = ["", "(", ")", "{", "}", '"', "'", "\\", "%s", "=", ",", "\n", "/*", "#if 0\n", "*", "&", "[", "]"]
SAMPLES = sorted(p for p in (ROOT / "samples").rglob("*") if p.suffix in {".py", ".c"} and "robustness" not in p.parts)
BLIND_C = sorted((ROOT / "tests").glob("blind*/c/*.c"))


def check(name: str, text: str) -> tuple[float, list[str], object]:
    started = time.perf_counter()
    result = analyze({name: text})
    problems = [f"{issue.kind} in line {issue.line}" for issue in result.errors if issue.kind in {"internal", "timeout"}]
    return time.perf_counter() - started, problems, result


def cut(path: Path) -> tuple[int, float, list[str]]:
    text = path.read_bytes().decode("utf-8", "replace")
    ends = range(0, len(text), 1 if path.suffix == ".c" else 3)
    slowest, problems = 0.0, []
    for end in ends:
        seconds, found, _ = check(f"file{path.suffix}", text[:end])
        slowest = max(slowest, seconds)
        problems += [f"{path.name} cut at {end}: {problem}" for problem in found]
    return len(ends), slowest, problems


def mix(job: tuple[str, int, float]) -> tuple[int, float, list[str], Counter]:
    suffix, seed, seconds = job
    dice = random.Random(seed)
    texts = [p.read_bytes().decode("utf-8", "replace") for p in SAMPLES if p.suffix == suffix]
    lines = [line for text in texts for line in text.splitlines()]
    language = Language.C if suffix == ".c" else Language.PYTHON
    count, slowest, problems, fixes = 0, 0.0, [], Counter()
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        if dice.random() < 0.5:
            text = "\n".join(dice.choices(lines, k=dice.randint(1, 40)))
        else:  # one damaged place in a real file
            text = dice.choice(texts)
            start = dice.randrange(len(text) + 1)
            text = text[:start] + dice.choice(PIECES) + text[start + dice.randint(0, 30) :]
        used, found, result = check(f"file{suffix}", text)
        count, slowest = count + 1, max(slowest, used)
        problems += [f"seed {seed}, input {count}: {problem}" for problem in found]
        offered = [finding for finding in result.findings if finding.autofix.available]  # type: ignore[attr-defined]
        if offered and dice.random() < 0.25:
            outcome = fix_finding(f"file{suffix}", text, language, dice.choice(offered).id)
            fixes[outcome.status] += 1
            if outcome.status != "verified":
                problems.append(f"seed {seed}, input {count}: fix {outcome.status}, {outcome.message}")
    return count, slowest, problems, fixes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("mode", choices=["cuts", "random"])
    parser.add_argument("--seconds", type=float, default=60, help="for each language (random)")
    parser.add_argument("--seed", type=int, default=1)
    options = parser.parse_args()
    logging.disable(logging.CRITICAL)
    workers = max(1, (os.cpu_count() or 2) // 2)
    fixes: Counter = Counter()
    with ProcessPoolExecutor(workers) as pool:
        if options.mode == "cuts":
            results = list(pool.map(cut, [*SAMPLES, *BLIND_C]))
        else:
            half = max(1, workers // 2)
            jobs = [(suffix, options.seed * 100 + n, options.seconds) for suffix in (".py", ".c") for n in range(half)]
            mixed = list(pool.map(mix, jobs))
            results = [entry[:3] for entry in mixed]
            for entry in mixed:
                fixes.update(entry[3])
    problems = [problem for _, _, found in results for problem in found]
    print(f"{sum(count for count, _, _ in results):,} inputs, slowest {max(slowest for _, slowest, _ in results):.2f} s, {len(problems)} problems")
    if fixes:
        print("fixes:", ", ".join(f"{number:,} {status}" for status, number in fixes.items()))
    for problem in problems[:20]:
        print("  " + problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
