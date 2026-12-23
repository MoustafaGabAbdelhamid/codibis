"""Runs small JavaScript programs before and after their automatic fix. Needs Node.js, otherwise the tests are skipped.

Only the programs in this file are run, never code from the samples or from a user.
"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from engine import Language, analyze, fix_finding

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")

# A stand-in for Express and a database driver: it calls the handler and shows what reached the outside.
FRAME = """
const seen = [];
const app = {{ get: (path, handler) => handler({{ query: {query} }}, {{ send: (page) => seen.push(page) }}) }};
const db = {{ query: (text, values = []) => seen.push([text, values]) }};
{code}
console.log(JSON.stringify(seen));
"""
DRIVER = '// uses "mysql2"\n'


def fixed(code: str) -> str:
    [finding] = analyze({"a.js": code}).findings
    outcome = fix_finding("a.js", code, Language.JAVASCRIPT, finding.id)
    assert outcome.status == "verified", outcome.message
    return outcome.code


def run(code: str, **query: str) -> list:
    program = FRAME.format(query=json.dumps(query), code=code)
    done = subprocess.run([NODE, "-"], input=program, capture_output=True, text=True, encoding="utf-8", timeout=30, check=True)
    return json.loads(done.stdout)


def test_the_page_stays_the_same_and_the_script_becomes_text():
    code = "app.get('/', (req, res) => {\n  res.send(`<p title=\"${req.query.name}\">Hello</p>`);\n});\n"
    safe = fixed(code)
    assert run(code, name="Zoé 1") == run(safe, name="Zoé 1") == ['<p title="Zoé 1">Hello</p>']
    attack = '"><script>alert(1)</script>'
    assert "<script>" in run(code, name=attack)[0]
    [page] = run(safe, name=attack)
    assert "<script>" not in page and page.count('"') == 2


@pytest.mark.parametrize(
    ("query", "text", "values"),
    [
        ("`SELECT * FROM users WHERE id = ${req.query.a}`", "SELECT * FROM users WHERE id = ?", ["1 OR 1=1"]),
        ("'SELECT * FROM users WHERE name = \\'' + req.query.a + '\\' LIMIT 1'", "SELECT * FROM users WHERE name = ? LIMIT 1", ["1 OR 1=1"]),
        ("`SELECT * FROM users WHERE name LIKE '%${req.query.a}%'`", "SELECT * FROM users WHERE name LIKE ?", ["%1 OR 1=1%"]),
    ],
)
def test_the_value_leaves_the_sql_text(query, text, values):
    code = f"{DRIVER}app.get('/', (req, res) => {{\n  db.query({query});\n}});\n"
    assert "1 OR 1=1" in run(code, a="1 OR 1=1")[0][0]
    assert run(fixed(code), a="1 OR 1=1") == [[text, values]]
