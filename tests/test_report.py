"""HTML, JSON and SARIF output, and the comparison of two scans."""

from __future__ import annotations

import json
import re

import pytest
from conftest import SAMPLES

from engine import ScanResult, analyze
from report import compare, render, render_comparison


def scan(version: str) -> ScanResult:
    folder = SAMPLES / "project" / version
    files = {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}
    return analyze(files, project="shop")


@pytest.fixture(scope="module")
def before() -> ScanResult:
    return scan("vulnerable")


@pytest.fixture(scope="module")
def after() -> ScanResult:
    return scan("fixed")


def visible(html: str) -> str:
    body = html[html.index("<body") :]
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", body))


class TestHtml:
    def test_has_every_part_of_the_layout(self, before):
        text = visible(render(before, "html"))
        for part in ("Security report for shop", "Fix these first", "Attack path", "Problems by file", "Coverage",
                     "Suppressed problems", "Rules", "Scales", "Codibis 1.1.0", "Python, C"):  # fmt: skip
            assert part in text, part

    def test_shows_every_finding_with_its_facts(self, before):
        text = visible(render(before, "html"))
        for finding in before.findings:
            assert f"{finding.file}:{finding.line}" in text
        for fact in ("CWE-89", "A05:2025 Injection", "Confidence: high", "Your code, fixed"):
            assert fact in text

    def test_critical_comes_first(self, before):
        text = visible(render(before, "html"))
        positions = [text.index(f"{level} (") for level in ("Critical", "High", "Medium", "Low")]
        assert positions == sorted(positions)

    def test_states_the_formula(self, before):
        assert "100 minus 25 per Critical" in visible(render(before, "html"))

    def test_works_without_a_network(self, before):
        html = render(before, "html")
        assert not re.search(r'(?:src|@import|url\()\s*=?\s*["\']?https?:', html)
        assert "<script" not in html

    def test_a_clean_result_promises_nothing(self, after):
        text = visible(render(after, "html"))
        assert "No problems were found" in text
        assert "does not prove that the code is secure" in text

    def test_lists_suppressed_and_skipped_files(self):
        code = "import os\ndef f(x):\n    os.system('a' + x)  # sca-ignore: CWE-78 internal tool\n"
        text = visible(render(analyze({"a.py": code, "b.txt": ""}), "html"))
        assert "internal tool" in text
        assert "b.txt" in text


def test_json_can_be_read_back(before):
    assert ScanResult.model_validate_json(render(before, "json")) == before


@pytest.fixture(scope="module")
def log(before):
    return json.loads(render(before, "sarif"))


class TestSarif:
    def test_header(self, log):
        assert log["version"] == "2.1.0"
        assert log["$schema"].endswith("sarif-schema-2.1.0.json")
        assert log["runs"][0]["tool"]["driver"]["name"] == "Codibis"

    def test_results_point_to_their_rule_and_place(self, log, before):
        run = log["runs"][0]
        assert len(run["results"]) == len(before.findings)
        for result, finding in zip(run["results"], before.findings, strict=True):
            assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"] == finding.rule_id
            region = result["locations"][0]["physicalLocation"]["region"]
            assert (region["startLine"], region["startColumn"]) == (finding.line, finding.column + 1)
            assert result["level"] in {"error", "warning", "note"}

    def test_attack_paths_and_fixes_are_included(self, log):
        results = log["runs"][0]["results"]
        assert any("codeFlows" in result for result in results)
        assert any("fixes" in result for result in results)

    def test_github_can_sort_by_severity(self, log):
        for rule in log["runs"][0]["tool"]["driver"]["rules"]:
            assert 0 < float(rule["properties"]["security-severity"]) <= 10

    def test_suppressed_results_are_marked(self):
        result = analyze({"a.py": "eval(input())  # sca-ignore: CWE-95 test\n"})
        assert json.loads(render(result, "sarif"))["runs"][0]["results"][0]["suppressions"] == [
            {"kind": "inSource", "justification": "test"}
        ]


class TestComparison:
    def test_everything_fixed(self, before, after):
        result = compare(before, after)
        assert (len(result.fixed), len(result.remaining), len(result.new)) == (25, 0, 0)
        assert result.score_change == 100
        text = visible(render_comparison(result))
        assert "25 fixed" in text and "+100 points" in text

    def test_moved_lines_are_still_the_same_finding(self):
        code = "import os\ndef f(x):\n    os.system('ls ' + x)\n"
        result = compare(analyze({"a.py": code}), analyze({"a.py": "# new comment\n\n\n\n\n\n\n" + code}))
        assert (len(result.fixed), len(result.remaining), len(result.new)) == (0, 1, 0)

    def test_an_edited_line_with_the_same_problem_is_still_open(self):
        first = analyze({"a.py": "import os\ndef f(x):\n    os.system('ls ' + x)\n"})
        second = analyze({"a.py": "import os\ndef f(folder):\n    os.system('ls -l ' + folder)\n"})
        result = compare(first, second)
        assert (len(result.fixed), len(result.remaining), len(result.new)) == (0, 1, 0)

    def test_a_new_problem_is_new(self):
        result = compare(analyze({"a.py": "eval(input())\n"}), analyze({"a.py": "exec(input())\nimport os\nos.system(input())\n"}))
        assert [finding.rule_id for finding in result.new] == ["PY-CMDI-001"]
