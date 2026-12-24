"""Measures accuracy and speed and compares Codibis with Bandit and Flawfinder.

    python tests/evaluate.py             print all tables
    python tests/evaluate.py --write     also write docs/evaluation/results.json and results.md

Three kinds of test data are used:

* our own samples, written together with the rules. They show that every rule works,
  but a good result there proves little, because the tool was built with them.
* blind sets in tests/blind*, written and labelled by somebody who had not seen the
  tool or its samples. These numbers are the honest ones. After the first run of a
  set, its mistakes were studied and general causes were fixed, so the first run is
  kept in first_run.json and reported on its own.
* a held-out set in tests/heldout for what version 1.1 added. It was written before
  the new code, but by the same assistant that built it, so it counts less than the
  blind sets and is never mixed with them.

How reports are counted: Codibis must name the right rule on the right line.
The other tools often report a different line of the same problem, so for them any
matching report inside the same function counts. Only checks that correspond to one
of our 18 main rules are counted, and Bandit's low-severity shell notes are left out,
because Bandit itself calls those lines probably safe.
"""

from __future__ import annotations

import argparse
import ast
import csv
import io
import json
import platform
import statistics
import subprocess
import sys
import sysconfig
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import Language, ScanResult, analyze, default_rules, detect_language  # noqa: E402
from engine.deadline import Deadline  # noqa: E402
from engine.languages.c.lexer import lex  # noqa: E402
from engine.languages.c.parser import CParser  # noqa: E402
from engine.source import SourceFile  # noqa: E402

SAMPLES = ROOT / "samples"
OUTPUT = ROOT / "docs" / "evaluation"
MAIN_RULES = [rule for rule in default_rules().rules if not rule.hardening]

BANDIT_TESTS = {
    "PY-SQLI-001": {"B608", "B610", "B611"},
    "PY-CMDI-001": {"B602", "B604", "B605", "B609"},
    "PY-DESER-001": {"B301", "B302", "B506"},
    "PY-CODEI-001": {"B102", "B307"},
    "PY-XSS-001": {"B308", "B703", "B704"},
    "PY-SSRF-001": {"B310"},
    "PY-XXE-001": {"B313", "B314", "B315", "B316", "B317", "B318", "B319", "B320"},
    "ALL-SECRET-001": {"B105", "B106", "B107"},
    "ALL-CRYPTO-001": {"B303", "B304", "B305", "B324", "B413"},
}
NEW_IN_1_1 = {"PY-SSRF-001", "PY-REDIR-001", "PY-XXE-001", "C-UAF-001", "C-DFREE-001", "C-VALID-001"}
FLAWFINDER_NAMES = {
    "C-BOF-001": set("gets strcpy strcat sprintf vsprintf scanf fscanf sscanf memcpy strncpy strncat read recv snprintf fgets fread".split()),
    "C-FMT-001": set("printf fprintf sprintf snprintf vprintf vfprintf vsprintf vsnprintf syslog".split()),
    "C-CMDI-001": {"system", "popen"},
    "ALL-CRYPTO-001": set("crypt DES_ecb_encrypt EVP_des_ecb EVP_des_cbc EVP_rc4_40 EVP_rc2_40_cbc".split()),
}  # fmt: skip


@dataclass(frozen=True)
class Report:
    file: str
    line: int
    rule: str
    end_line: int = 0


@dataclass
class Label:
    file: str
    line: int
    rule: str
    kind: str  # vulnerable, unclear or safe
    cross: bool = False  # the data passes through another function first, which is outside the design


@dataclass
class Corpus:
    name: str
    folder: Path
    files: list[str]
    labels: list[Label]


@dataclass
class Score:
    found: int = 0
    missed: int = 0
    false_alarms: int = 0

    @property
    def precision(self) -> float | None:
        total = self.found + self.false_alarms
        return self.found / total if total else None

    @property
    def recall(self) -> float | None:
        total = self.found + self.missed
        return self.found / total if total else None

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        return None if p is None or r is None or p + r == 0 else 2 * p * r / (p + r)

    def as_dict(self) -> dict:
        digits = {key: None if value is None else round(value, 6) for key, value in
                  (("precision", self.precision), ("recall", self.recall), ("f1", self.f1))}  # fmt: skip
        return {"found": self.found, "missed": self.missed, "false_alarms": self.false_alarms, **digits}


@dataclass
class Outcome:
    per_rule: dict[str, Score] = field(default_factory=lambda: defaultdict(Score))
    missed: list[Label] = field(default_factory=list)
    false_alarms: list[Report] = field(default_factory=list)

    @property
    def total(self) -> Score:
        scores = self.per_rule.values()
        return Score(sum(s.found for s in scores), sum(s.missed for s in scores), sum(s.false_alarms for s in scores))


# --------------------------------------------------------------------------
# Test data
# --------------------------------------------------------------------------


def own_samples() -> Corpus:
    labels, files = [], []
    main = {rule.id for rule in MAIN_RULES}
    for path in sorted((ROOT / "tests" / "expected").rglob("*.json")):
        golden = json.loads(path.read_text(encoding="utf-8"))
        files.append(golden["sample"])
        labels += [Label(golden["sample"], f["line"], f["rule_id"], "vulnerable") for f in golden["findings"] if f["rule_id"] in main]
    return Corpus("own samples", SAMPLES, files, labels)


def blind_sets() -> list[Corpus]:
    return [_labelled(folder, f"blind set {number}") for number, folder in enumerate(sorted((ROOT / "tests").glob("blind*")), 1)]


def held_out() -> Corpus:
    """Written before version 1.1 was built, by the assistant that built it: less independent than the blind sets."""
    return _labelled(ROOT / "tests" / "heldout", "held-out set for version 1.1")


def _labelled(folder: Path, name: str) -> Corpus:
    labels, files = [], []
    for path in sorted((folder / "labels").rglob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        files.append(data["file"])
        for kind in ("vulnerable", "unclear", "safe"):
            labels += [
                Label(data["file"], item["line"], item["rule_id"], kind, item.get("scope") == "cross")
                for item in data.get(kind, [])
            ]
    return Corpus(name, folder, files, labels)


# --------------------------------------------------------------------------
# Running the tools
# --------------------------------------------------------------------------


def run_codibis(corpus: Corpus) -> list[Report]:
    result = analyze({name: (corpus.folder / name).read_bytes() for name in corpus.files})
    return [Report(f.file, f.line, f.rule_id, f.end_line) for f in result.findings if not f.hardening]


def _relative(corpus: Corpus, name: str) -> str:
    return Path(name).resolve().relative_to(corpus.folder.resolve()).as_posix()


def run_bandit(corpus: Corpus) -> list[Report] | None:
    files = [str(corpus.folder / name) for name in corpus.files if name.endswith(".py")]
    done = _tool([sys.executable, "-m", "bandit", "-f", "json", "-q", *files])
    if done is None:
        return None
    rules = {test: rule for rule, tests in BANDIT_TESTS.items() for test in tests}
    return [
        Report(_relative(corpus, item["filename"]), item["line_number"], rules[item["test_id"]])
        for item in json.loads(done)["results"]
        if item["test_id"] in rules
        and not (item["test_id"] in {"B602", "B604", "B605"} and item["issue_severity"] == "LOW")
    ]


def run_flawfinder(corpus: Corpus, minimum: int = 1) -> list[Report] | None:
    files = [str(corpus.folder / name) for name in corpus.files if name.endswith(".c")]
    program = Path(sys.executable).with_name("flawfinder.exe" if sys.platform == "win32" else "flawfinder")
    done = _tool([str(program), "--csv", "--quiet", f"--minlevel={minimum}", *files])
    if done is None:
        return None
    reports = []
    for row in csv.DictReader(io.StringIO(done)):
        for rule, names in FLAWFINDER_NAMES.items():
            category = {"C-BOF-001": "buffer", "C-FMT-001": "format", "C-CMDI-001": "shell"}.get(rule, "crypto")
            if row["Name"] in names and row["Category"] == category:
                reports.append(Report(_relative(corpus, row["File"]), int(row["Line"]), rule))
    return reports


def _tool(command: list[str]) -> str | None:
    try:
        done = subprocess.run(command, capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = done.stdout.decode("utf-8", "replace")
    return output if output.strip() else None


# --------------------------------------------------------------------------
# Counting
# --------------------------------------------------------------------------


def functions_of(path: Path) -> list[tuple[int, int]]:
    """Line ranges of all functions, innermost last."""
    text = path.read_bytes().decode("utf-8", "replace")
    if detect_language(path.name) is Language.PYTHON:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []
        nodes = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        return sorted((n.lineno, n.end_lineno or n.lineno) for n in nodes)
    lexed = lex(SourceFile(path.name, text), Deadline(10))
    parser = CParser(lexed, Deadline(10))
    ranges = []
    for function in parser.parse().functions:
        last = function.body[-1].span[1] if function.body else 0
        ranges.append((function.line, lexed.tokens[min(last, len(lexed.tokens) - 1)].line))
    return ranges


def judge(corpus: Corpus, reports: list[Report], suffix: str, by_function: bool) -> Outcome:
    outcome = Outcome()
    ranges = {name: functions_of(corpus.folder / name) for name in corpus.files if by_function}

    def place(name: str, line: int) -> tuple[int, int] | None:
        inside = [r for r in ranges.get(name, []) if r[0] <= line <= r[1]]
        return inside[-1] if inside else None

    def same(report: Report, label: Label) -> bool:
        if report.file != label.file or report.rule != label.rule:
            return False
        if report.line <= label.line <= max(report.line, report.end_line):
            return True
        return by_function and place(report.file, report.line) == place(label.file, label.line) is not None

    used: set[int] = set()
    for label in corpus.labels:
        if label.kind != "vulnerable" or not label.file.endswith(suffix):
            continue
        hits = [index for index, report in enumerate(reports) if same(report, label)]
        if hits:
            outcome.per_rule[label.rule].found += 1
            used.update(hits)
        else:
            outcome.per_rule[label.rule].missed += 1
            outcome.missed.append(label)
    unclear = [label for label in corpus.labels if label.kind == "unclear"]
    for index, report in enumerate(reports):
        if index in used or not report.file.endswith(suffix) or any(same(report, label) for label in unclear):
            continue
        outcome.per_rule[report.rule].false_alarms += 1
        outcome.false_alarms.append(report)
    return outcome


# --------------------------------------------------------------------------
# Speed
# --------------------------------------------------------------------------


def measure_speed() -> dict[str, float]:
    """Median times in milliseconds. Targets from the project plan: 300, 150 and 10 000 ms."""

    def median(files: dict[str, bytes], rounds: int) -> float:
        times = []
        for _ in range(rounds):
            started = time.perf_counter()
            analyze(files)
            times.append((time.perf_counter() - started) * 1000)
        return round(statistics.median(times), 1)

    app = (SAMPLES / "project/vulnerable/app.py").read_bytes()
    paths = [p for p in sorted(SAMPLES.rglob("*")) if p.suffix in {".py", ".c"} and "robustness" not in p.parts]
    project = {f"module{n}/{paths[n % len(paths)].name}": paths[n % len(paths)].read_bytes() for n in range(200)}
    block = "def f{0}(cur, uid):\n    v = uid.strip()\n    if v:\n        cur.execute('SELECT * FROM t WHERE id=' + v)\n    return v\n"
    long_file = "".join(block.format(n) for n in range(1000)).encode()
    analyze({"warm.py": app})
    return {
        "live_snippet_ms": median({"app.py": app}, 25),
        "single_file_ms": median({"label_printer.c": (SAMPLES / "project/vulnerable/tools/label_printer.c").read_bytes()}, 25),
        "project_200_files_ms": median(project, 3),
        "file_5000_lines_ms": median({"long.py": long_file}, 3),
    }


def _scan_one(path: Path, name: str) -> ScanResult:
    return analyze({name: path.read_bytes()})


def scan_library() -> dict[str, object]:
    """Python's own standard library: mature code, so nearly every High report would be a false alarm."""
    folder = Path(sysconfig.get_paths()["stdlib"])
    skipped = {"test", "tests", "idlelib", "site-packages", "dist-packages", "lib2to3", "__pycache__"}
    files = [path for path in sorted(folder.rglob("*.py")) if not skipped & set(path.relative_to(folder).parts)]
    counts: Counter[str] = Counter()
    high, lines, slowest = [], 0, 0.0
    started = time.perf_counter()
    names = [path.relative_to(folder).as_posix() for path in files]
    with ProcessPoolExecutor() as pool:
        results = list(pool.map(_scan_one, files, names, chunksize=8))
    for name, result in zip(names, results):
        lines += sum(stat.lines for stat in result.files)
        slowest = max(slowest, result.duration_ms)
        for finding in result.findings:
            counts[finding.confidence.value] += 1
            if finding.confidence.value == "High" and not finding.hardening:
                high.append({"file": name, "line": finding.line, "rule": finding.rule_id})
    return {
        "files": len(files),
        "lines": lines,
        "seconds": round(time.perf_counter() - started, 1),
        "slowest_file_ms": round(slowest),
        "by_confidence": dict(counts),
        "high": high,
    }


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------


def percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def table(rows: list[list[str]]) -> str:
    """A Markdown table that is also easy to read in the terminal."""
    widths = [max(len(row[column]) for row in rows) for column in range(len(rows[0]))]
    lines = ["| " + " | ".join(cell.ljust(width) for cell, width in zip(row, widths)) + " |" for row in rows]
    return "\n".join([lines[0], "|" + "|".join("-" * (width + 2) for width in widths) + "|", *lines[1:]])


def rule_table(outcome: Outcome) -> str:
    rows = [["Rule", "Problem", "Found", "Missed", "False alarms", "Precision", "Recall", "F1"]]
    for rule in MAIN_RULES:
        score = outcome.per_rule.get(rule.id)
        if score:
            rows.append([rule.id, rule.name, str(score.found), str(score.missed), str(score.false_alarms),
                         percent(score.precision), percent(score.recall), percent(score.f1)])  # fmt: skip
    total = outcome.total
    rows.append(["All", "", str(total.found), str(total.missed), str(total.false_alarms), percent(total.precision), percent(total.recall), percent(total.f1)])
    return table(rows)


def supported(outcome: Outcome, rules: set[str]) -> Score:
    """The score for only those problems that a tool has checks for."""
    scores = [score for rule, score in outcome.per_rule.items() if rule in rules]
    return Score(sum(s.found for s in scores), sum(s.missed for s in scores), sum(s.false_alarms for s in scores))


def first_run_score(record: dict, language: str) -> Score:
    """Our first contact with a blind set, for the files of one language."""
    prefix = "PY-" if language == "Python" else "C-"
    parts = [value for rule, value in record["per_rule"].items() if rule.startswith(prefix) or rule.endswith(f"({language.lower()})")]
    return Score(sum(p["tp"] for p in parts), sum(p["fn"] for p in parts), sum(p["fp"] for p in parts))


def fair_table(corpora: dict) -> str:
    """Every tool as it was when it saw the code for the first time."""
    rows = [["Test set", "Files", "Tool", "Found", "False alarms", "Precision", "Recall"]]
    for name, entry in corpora.items():
        for language, other in (("Python", "bandit"), ("C", "flawfinder")):
            pairs = [("Codibis, first run", entry.get("first_run_by_language", {}).get(language)), (other.capitalize(), entry.get(other))]
            for tool, score in pairs:
                if score:
                    rows.append([name, language, tool, f"{score['found']} of {score['found'] + score['missed']}", str(score["false_alarms"]),
                                 percent(score["precision"]), percent(score["recall"])])  # fmt: skip
    return table(rows)


def comparison_table(ours: Outcome, other: Outcome | None, name: str, rules: set[str]) -> str:
    rows = [["Problem", "Codibis found", "Codibis false alarms", f"{name} found", f"{name} false alarms"]]
    for rule in MAIN_RULES:
        mine = ours.per_rule.get(rule.id)
        if not mine:
            continue
        theirs = other.per_rule.get(rule.id, Score(0, mine.found + mine.missed, 0)) if other else None
        total = mine.found + mine.missed
        rows.append([rule.name, f"{mine.found} of {total}", str(mine.false_alarms),
                     f"{theirs.found} of {total}" if theirs else "not run", str(theirs.false_alarms) if theirs else ""])  # fmt: skip
    if other:
        a, b = ours.total, other.total
        rows.append(["All", f"{a.found} of {a.found + a.missed}", str(a.false_alarms), f"{b.found} of {b.found + b.missed}", str(b.false_alarms)])
        a, b = supported(ours, rules), supported(other, rules)
        rows.append([f"Only what {name} looks for", f"{a.found} of {a.found + a.missed}", str(a.false_alarms), f"{b.found} of {b.found + b.missed}", str(b.false_alarms)])
    return table(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description="Accuracy, speed and tool comparison")
    parser.add_argument("--write", action="store_true", help="write docs/evaluation/results.json and results.md")
    options = parser.parse_args()
    data: dict = {"python": platform.python_version(), "system": platform.system(), "corpora": {}}
    text: list[str] = ["# Evaluation results", "", "Made by `python tests/evaluate.py --write`.", ""]

    for corpus in [own_samples(), *blind_sets(), held_out()]:
        reports = run_codibis(corpus)
        overall = judge(corpus, reports, "", by_function=False)
        vulnerable = [label for label in corpus.labels if label.kind == "vulnerable"]
        safe = sum(label.kind == "safe" for label in corpus.labels)
        text += [f"## {corpus.name}", "", f"{len(corpus.files)} files, {len(vulnerable)} vulnerable places" + (f", {safe} labelled safe look-alikes." if safe else "."), ""]
        entry: dict = {
            "files": len(corpus.files),
            "vulnerable": len(vulnerable),
            "safe": safe,
            "codibis": {**overall.total.as_dict(), "per_rule": {k: v.as_dict() for k, v in overall.per_rule.items()}},
            "missed": [vars(label) for label in overall.missed],
            "false_alarms": [vars(report) for report in overall.false_alarms],
        }
        first = corpus.folder / "first_run.json"
        if first.is_file():
            record = json.loads(first.read_text(encoding="utf-8"))
            entry["first_run"] = {key: record[key] for key in ("total", "precision", "recall", "f1", "per_rule")}
            entry["first_run_by_language"] = {name: first_run_score(record, name).as_dict() for name in ("Python", "C")}
            text += [
                f"**First run, before anything was changed:** precision {percent(record['precision'])}, "
                f"recall {percent(record['recall'])}, F1 {percent(record['f1'])}.",
                "",
                "Now:",
                "",
            ]
        text += [rule_table(overall), ""]
        crossing = [label for label in vulnerable if label.cross]
        if crossing:
            lost = sum(label.cross for label in overall.missed)
            inside = Score(overall.total.found - (len(crossing) - lost), overall.total.missed - lost, overall.total.false_alarms)
            entry["inside_one_function"] = inside.as_dict()
            text += [f"{len(crossing)} of the vulnerable places need data to be followed through another function. Codibis found {len(crossing) - lost} of them. "
                     f"Without them the recall is {percent(inside.recall)}.", ""]  # fmt: skip
        tools = (("Bandit", ".py", run_bandit(corpus), set(BANDIT_TESTS)), ("Flawfinder", ".c", run_flawfinder(corpus), set(FLAWFINDER_NAMES)))
        for name, suffix, reported, rules in tools:
            ours = judge(corpus, reports, suffix, by_function=False)
            if reported is not None and corpus.name.startswith("blind"):  # nobody labelled these kinds of problems there
                reported = [report for report in reported if report.rule not in NEW_IN_1_1]
            other = judge(corpus, reported, suffix, by_function=True) if reported is not None else None
            language = "Python" if suffix == ".py" else "C"
            text += [f"### {language} files: Codibis and {name}", "", comparison_table(ours, other, name, rules), ""]
            if other:
                t = other.total
                text += [f"{name}: precision {percent(t.precision)}, recall {percent(t.recall)}. "
                         f"Codibis on the same files: precision {percent(ours.total.precision)}, recall {percent(ours.total.recall)}.", ""]  # fmt: skip
                entry[f"{name.lower()}_supported"] = {"codibis": supported(ours, rules).as_dict(), "other": supported(other, rules).as_dict()}
                entry[name.lower()] = {**t.as_dict(), "per_rule": {k: v.as_dict() for k, v in other.per_rule.items()}}
                entry[f"codibis_{language.lower()}"] = {**ours.total.as_dict(), "per_rule": {k: v.as_dict() for k, v in ours.per_rule.items()}}
        strict = run_flawfinder(corpus, 3)
        if strict is not None:
            entry["flawfinder_level3"] = judge(corpus, strict, ".c", by_function=True).total.as_dict()
        data["corpora"][corpus.name] = entry

    blind = {name: entry for name, entry in data["corpora"].items() if "first_run" in entry and name.startswith("blind")}
    if blind:
        totals = [sum(entry["first_run"]["total"][key] for entry in blind.values()) for key in ("tp", "fn", "fp")]
        together = data["first_runs_together"] = Score(*totals).as_dict()
        text[4:4] = [
            "## The honest comparison: first contact with unseen code", "",
            "These are the first runs of version 1.0. Codibis was improved after each blind set, and the other tools were not. So this table uses the saved first run of Codibis. "
            "The tables further down show the current version.", "", fair_table(blind), "",
            f"All first runs together: precision {percent(together['precision'])}, recall {percent(together['recall'])}.", "",
        ]  # fmt: skip

    speed = measure_speed()
    data["speed"] = speed
    text += ["## Speed", "", table([
        ["What", "Measured", "Target"],
        ["Live scan of an 80-line file", f"{speed['live_snippet_ms']} ms", "under 150 ms"],
        ["Single C file", f"{speed['single_file_ms']} ms", "under 300 ms"],
        ["Project with 200 files", f"{speed['project_200_files_ms'] / 1000:.2f} s", "under 10 s"],
        ["One file with 5,000 lines and 1,000 findings", f"{speed['file_5000_lines_ms'] / 1000:.2f} s", "no target"],
    ]), ""]  # fmt: skip
    library = data["library"] = scan_library()
    text += ["## Real code: the Python standard library", "",
             f"{library['files']:,} files with {library['lines']:,} lines were scanned in {library['seconds']} seconds "
             f"(slowest file: {library['slowest_file_ms']} ms). This code is old and well reviewed, so a High report is most likely a false alarm. "
             f"Codibis gave {len(library['high'])} of them:", "",  # type: ignore[arg-type]
             *[f"* {item['file']}, line {item['line']}: {item['rule']}" for item in library["high"]], ""]  # type: ignore[attr-defined]  # fmt: skip
    print("\n".join(text))
    if options.write:
        OUTPUT.mkdir(parents=True, exist_ok=True)
        (OUTPUT / "results.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        (OUTPUT / "results.md").write_text("\n".join(text), encoding="utf-8")
        print(f"Written to {OUTPUT.relative_to(ROOT).as_posix()}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
