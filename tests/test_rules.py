"""Rule files, samples and golden files."""

from __future__ import annotations

import shutil

import pytest
from conftest import EXPECTED, ROOT, SAMPLES, golden_files

from engine import RuleError, analyze, default_rules, load_rules
from engine.links import owasp_label
from engine.models import STRATEGIES, Language

RULES = default_rules().rules
GOLDEN = golden_files()
SUFFIXES = {Language.PYTHON: ".py", Language.C: ".c", Language.JAVASCRIPT: ".js"}


def findings_of(sample: str) -> list[tuple[int, str, str]]:
    result = analyze({sample: (SAMPLES / sample).read_bytes()})
    return sorted((f.line, f.rule_id, f.confidence.value) for f in result.findings)


@pytest.mark.parametrize("golden", GOLDEN, ids=[item["sample"] for item in GOLDEN])
def test_sample_matches_its_golden_file(golden):
    """Exactly the expected findings: nothing missing and nothing extra."""
    expected = sorted((f["line"], f["rule_id"], f["confidence"]) for f in golden["findings"])
    assert findings_of(golden["sample"]) == expected


def test_every_sample_has_a_golden_file():
    samples = {p.relative_to(SAMPLES).as_posix() for p in SAMPLES.rglob("*") if p.suffix in SUFFIXES.values()}
    assert samples == {item["sample"] for item in GOLDEN}


def test_there_are_twenty_five_rules_of_sixteen_types_and_three_notes():
    main = [rule for rule in RULES if not rule.hardening]
    assert len(main) == 25
    assert len({rule.name for rule in main}) == 16
    assert len(RULES) - len(main) == 3


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.id)
class TestEveryRule:
    def test_has_three_samples_per_language(self, rule):
        folder = rule.id.rsplit("-", 1)[0].lower()
        for language in rule.language:
            suffix = SUFFIXES[language]
            for kind in ("vulnerable", "fixed", "safe_lookalike"):
                name = f"{language.value}/{folder}/{kind}{suffix}"
                assert (SAMPLES / name).is_file(), name
                assert (EXPECTED / f"{name}.json").is_file(), name

    def test_detects_its_vulnerable_sample_and_nothing_else(self, rule):
        folder = rule.id.rsplit("-", 1)[0].lower()
        for language in rule.language:
            suffix = SUFFIXES[language]
            found = {rule_id for _, rule_id, _ in findings_of(f"{language.value}/{folder}/vulnerable{suffix}")}
            assert found == {rule.id}

    def test_carries_the_required_text(self, rule):
        for text in (rule.explanation, rule.exploit, rule.impact, rule.fix, rule.severity_reason):
            assert len(text.split()) >= 5
        assert rule.owasp == owasp_label(rule.owasp)
        assert any("cwe.mitre.org" in link for link in rule.references)
        assert any("owasp.org" in link or "cmu-sei" in link for link in rule.references)

    def test_mapping_that_owasp_does_not_publish_is_marked(self, rule):
        """OWASP lists these in no category of its 2025 Top 10, so the rule must say that the mapping is ours."""
        assert bool(rule.owasp_note) == (rule.cwe in {"CWE-120", "CWE-134", "CWE-415", "CWE-416"})


SETUP = {
    "PY-SQLI-001": "def view(cursor, uid):\n",
    "PY-XSS-001": "import html\ndef view(name):\n",
    "PY-CMDI-001": "import os, subprocess\ndef view(host):\n",
    "PY-PATH-001": "def view(name):\n",
    "PY-DESER-001": "import json, pickle, yaml\ndef view(text, data):\n",
    "PY-CODEI-001": "import ast\ndef view(expr):\n",
    "PY-VALID-001": "from flask import Flask, abort, request\napp = Flask(__name__)\n@app.route('/')\ndef view():\n    items = []\n",
    "PY-SSRF-001": "import requests\nfrom urllib.parse import urlparse\nfrom flask import Flask, abort, request\nALLOWED_HOSTS = {'a.example'}\napp = Flask(__name__)\n@app.route('/')\ndef view():\n",
    "PY-REDIR-001": "from flask import Flask, redirect, request\napp = Flask(__name__)\n@app.route('/')\ndef view():\n",
    "PY-XXE-001": "from lxml import etree\ndef view(body):\n",
    "ALL-SECRET-001": "import os\nif True:\n",
    "ALL-CRYPTO-001": "import hashlib\ndef view(password):\n",
    "PY-TLS-001": "import requests\ndef view(url):\n",
    "PY-RANDOM-001": "import random, secrets\ndef view(letters):\n",
    "PY-DEBUG-001": "def view(app):\n",
}


@pytest.mark.parametrize("rule", [r for r in RULES if r.id in SETUP], ids=lambda rule: rule.id)
def test_the_examples_in_the_rule_text_are_true(rule):
    """The vulnerable example must be reported and the fixed one must be clean."""

    def scan(example: str) -> set[str]:
        body = "".join(f"    {line}\n" for line in example.splitlines())
        return {f.rule_id for f in analyze({"example.py": SETUP[rule.id] + body}).findings}

    assert rule.id in scan(rule.example_vulnerable)
    assert rule.id not in scan(rule.example_fixed)


@pytest.mark.parametrize("rule", [r for r in RULES if Language.C in r.language], ids=lambda rule: rule.id)
def test_the_c_examples_are_true(rule):
    vulnerable = rule.example_vulnerable_c or rule.example_vulnerable
    fixed = rule.example_fixed_c or rule.example_fixed

    def scan(example: str) -> set[str]:
        before = "char cmd[64];\n" if "cmd[" not in example else ""
        code = f"#include <stdio.h>\nvoid view(int argc, char *argv[], char *message, char *password) {{\n{before}{example}\n}}\n"
        code = code.replace("char *password) {\n" + before + "const char *password", "char *other) {\nconst char *password")
        code = code.replace("void view(int argc, char *argv[]", "int main(int argc, char *argv[]")
        return {f.rule_id for f in analyze({"example.c": code}).findings}

    assert rule.id in scan(vulnerable)
    assert rule.id not in scan(fixed)


@pytest.mark.parametrize("rule", [r for r in RULES if Language.JAVASCRIPT in r.language], ids=lambda rule: rule.id)
def test_the_javascript_examples_are_true(rule):
    def scan(example: str) -> set[str]:
        code = (
            'const { exec, execFile } = require("child_process");\nconst crypto = require("crypto");\n'
            'const fs = require("fs");\nconst path = require("path");\n'
            f"function view(req, res) {{\n{example}\n}}\n"
        )
        result = analyze({"example.js": code})
        assert result.errors == []
        return {f.rule_id for f in result.findings}

    vulnerable, fixed = rule.examples(Language.JAVASCRIPT)
    assert rule.id in scan(vulnerable)
    assert rule.id not in scan(fixed)


def test_javascript_functions_mean_nothing_in_the_other_languages():
    """``escape()`` of a JavaScript driver must not change how Python code is read or fixed."""
    rules = default_rules()
    for name in ("db.escape", "encodeURIComponent", "parseInt"):
        assert rules.sanitized_by_call(name, javascript=True)
        assert not any(rule.startswith("JS-") for rule in rules.sanitized_by_call(name))
    for guard in ("allow_list", "charset", "contained_path", "web_host"):
        assert {rule.split("-")[0] for rule in rules.guarded(guard, javascript=True)} == {"JS"}
        assert "JS" not in {rule.split("-")[0] for rule in rules.guarded(guard)}


def test_every_strategy_in_the_model_is_used_by_a_rule():
    used = {rule.autofix.strategy for rule in RULES} | {sink.strategy for rule in RULES for sink in rule.sinks}
    assert used - {None} == STRATEGIES


class TestBrokenRuleFilesFailLoudly:
    @pytest.fixture
    def folder(self, tmp_path):
        target = tmp_path / "rules"
        shutil.copytree(ROOT / "rules", target)
        return target

    def break_rule(self, folder, old: str, new: str, name: str = "py-sqli.yaml") -> str:
        path = folder / name
        text = path.read_text(encoding="utf-8")
        assert old in text
        path.write_text(text.replace(old, new, 1), encoding="utf-8")
        with pytest.raises(RuleError) as error:
            load_rules(folder)
        return str(error.value)

    def test_the_untouched_copy_loads(self, folder):
        assert len(load_rules(folder).rules) == len(RULES)

    @pytest.mark.parametrize(
        ("old", "new", "hint"),
        [
            ("severity: Critical", "severity: Terrible", "severity"),
            ("severity: Critical", "severity: Critical\nseverty: High", "severty"),
            ("impact:", "impct:", "impact"),
            ("strategy: parameterize_query", "strategy: magic", "magic"),
            ('owasp: "A05:2025 Injection"', 'owasp: "A05:2025 Injections"', "A05:2025 Injection"),
            ("cwe: CWE-89", "cwe: 89", "cwe"),
            ("cwe: CWE-89", "cwe: CWE-90", "CWE-90"),
            ("kind: taint", "kind: taint\nkind: call", "duplicate key"),
            ("kind: taint", "kind: guess", "kind"),
            ("id: PY-SQLI-001", "id: C-SQLI-001", "language"),
            ("- guard: allow_list", "- guard: hope", "guard"),
            ("name: SQL Injection", "name: ''", "name"),
            ("name: SQL Injection", "name: [", "cannot be read"),
        ],
    )
    def test_mistakes_are_reported_with_the_file_name(self, folder, old, new, hint):
        message = self.break_rule(folder, old, new)
        assert "py-sqli.yaml" in message
        assert hint in message

    def test_a_bad_regular_expression_is_found_at_the_start(self, folder):
        assert "regular expression" in self.break_rule(folder, "evidence: &sql '(?is)\\b(", "evidence: &sql '(?is)\\b((")

    def test_the_same_id_twice(self, folder):
        shutil.copy(folder / "py-sqli.yaml", folder / "py-sqli2.yaml")
        with pytest.raises(RuleError, match="already used"):
            load_rules(folder)

    def test_an_empty_folder(self, tmp_path):
        with pytest.raises(RuleError):
            load_rules(tmp_path)
