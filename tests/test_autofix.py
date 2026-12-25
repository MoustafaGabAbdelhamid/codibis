"""Every automatic fix must remove the finding, add no new one and keep the file valid."""

from __future__ import annotations

import ast
import sqlite3
import subprocess
import sys

import pytest
from conftest import SAMPLES

from engine import Language, analyze, detect_language, fix_all, fix_finding
from engine.models import STRATEGIES

FLASK = "from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/')\ndef view():\n"

# strategy -> (language, code before, text that must appear in the fixed code)
STRATEGY_CASES = {
    "parameterize_query": (Language.PYTHON, 'import psycopg2\ndef f(cur):\n    uid = input()\n    cur.execute("SELECT * FROM u WHERE id=" + uid)\n', 'cur.execute("SELECT * FROM u WHERE id=%s", (uid,))'),
    "escape_output": (Language.PYTHON, FLASK + '    name = request.args["n"]\n    return f"<p>{name}</p>"\n', 'return f"<p>{html.escape(name)}</p>"'),
    "argv_no_shell": (Language.PYTHON, 'import os\nhost = input()\nos.system("ping " + host)\n', 'subprocess.run(["ping", host])'),
    "safe_path": (Language.PYTHON, 'name = input()\nopen("uploads/" + name)\n', 'open(safe_join("uploads", name))'),
    "safe_loader": (Language.PYTHON, "import yaml\nyaml.load(input())\n", "yaml.safe_load(input())"),
    "literal_eval": (Language.PYTHON, "eval(input())\n", "ast.literal_eval(input())"),
    "strong_hash": (Language.PYTHON, "import hashlib\ndef f(password):\n    return hashlib.md5(password)\n", "hashlib.sha256(password)"),
    "env_secret": (Language.PYTHON, 'PASSWORD = "S3cr3t!"\n', 'PASSWORD = os.environ["PASSWORD"]'),
    "set_argument": (Language.PYTHON, "import requests\nrequests.get('https://a', verify=False)\n", "verify=True"),
    "secure_random": (Language.PYTHON, "import random\ntoken = random.choice('abc')\n", "secrets.choice('abc')"),
    "check_range": (Language.PYTHON, FLASK + "    n = int(request.args['n'])\n    return {'n': [0 for _ in range(n)]}\n", "range(min(n, 1000))"),
    "null_after_free": (Language.C, "#include <stdlib.h>\nint main(void) {\n    char *p = malloc(8);\n    free(p);\n    free(p);\n}\n", "free(p); p = NULL;"),
    "bounded_copy": (Language.C, "#include <stdio.h>\nint main(int argc, char **argv) {\n    char b[8];\n    strcpy(b, argv[1]);\n}\n", 'snprintf(b, sizeof b, "%s", argv[1]);'),
    "replace_gets": (Language.C, "#include <stdio.h>\nint main(void) {\n    char b[8];\n    gets(b);\n}\n", "if (fgets(b, sizeof b, stdin) != NULL)\n        b[strcspn(b, \"\\n\")] = '\\0';"),
    "literal_format": (Language.C, "#include <stdio.h>\nint main(int argc, char **argv) {\n    printf(argv[1]);\n}\n", 'printf("%s", argv[1]);'),
}  # fmt: skip


def name_for(language: Language) -> str:
    return {Language.PYTHON: "case.py", Language.C: "case.c", Language.JAVASCRIPT: "case.js"}[language]


def test_every_strategy_is_tested():
    assert set(STRATEGY_CASES) == STRATEGIES


@pytest.mark.parametrize("strategy", STRATEGY_CASES)
def test_strategy(strategy):
    language, code, expected = STRATEGY_CASES[strategy]
    name = name_for(language)
    finding = analyze({name: code}).findings[0]
    assert finding.autofix.strategy == strategy
    assert finding.autofix.available
    outcome = fix_finding(name, code, language, finding.id)
    assert outcome.status == "verified", outcome.message
    assert expected in outcome.code
    assert outcome.result.findings == []
    assert outcome.diff.startswith(f"--- a/{name}")


JS_ROUTE = "app.get('/x', (req, res) => {{\n  {}\n}});\n"
JS_FIXES = {
    "mysql": ('const mysql = require("mysql2");\n' + JS_ROUTE.format("db.query('SELECT * FROM u WHERE id = ' + req.query.id, done);"), "db.query('SELECT * FROM u WHERE id = ?', [req.query.id], done);"),
    "postgres": ('import pg from "pg";\n' + JS_ROUTE.format("pool.query(`SELECT * FROM u WHERE a = ${req.query.a} AND b = '${req.query.b}'`);"), "pool.query('SELECT * FROM u WHERE a = $1 AND b = $2', [req.query.a, req.query.b]);"),
    "like": ('const mysql = require("mysql");\n' + JS_ROUTE.format("db.query(`SELECT * FROM u WHERE a LIKE '%${req.query.a}%' LIMIT 5`);"), "db.query('SELECT * FROM u WHERE a LIKE ? LIMIT 5', [`%${req.query.a}%`]);"),
    "row count": ('const mysql = require("mysql2");\n' + JS_ROUTE.format("db.query('SELECT * FROM u LIMIT ' + req.query.n);"), "db.query('SELECT * FROM u LIMIT ?', [Number(req.query.n)]);"),
    "text in a list": ('const mysql = require("mysql2");\n' + JS_ROUTE.format("db.query(`SELECT * FROM u WHERE a IN ('${req.query.a}')`);"), "db.query('SELECT * FROM u WHERE a IN (?)', [req.query.a]);"),
    "page": (JS_ROUTE.format("res.send(`<p>${req.query.name}</p>`);"), "res.send(`<p>${escapeHtml(req.query.name)}</p>`);"),
    "element": ("box.innerHTML = location.hash;\n", "box.textContent = location.hash;"),
    "eval": (JS_ROUTE.format("res.json(eval(req.query.x));"), "res.json(JSON.parse(req.query.x));"),
    "hash": ("const token = require('crypto').createHash('md5');\n", "createHash('sha256')"),
    "secret": ('const c = connect({ password: "S3cr3t!x" });\n', "connect({ password: process.env.C_PASSWORD })"),
    "fallback": ('const password = process.env.PW || "S3cr3t!x";\n', "const password = process.env.PW;"),
}  # fmt: skip


@pytest.mark.parametrize("name", JS_FIXES)
def test_javascript_fixes(name):
    code, expected = JS_FIXES[name]
    [finding] = analyze({"a.js": code}).findings
    outcome = fix_finding("a.js", code, Language.JAVASCRIPT, finding.id)
    assert outcome.status == "verified", outcome.message
    assert expected in outcome.code
    assert outcome.result.findings == [] and outcome.result.errors == []


JS_REFUSED = {
    "unknown driver": (JS_ROUTE.format("db.query('SELECT * FROM u WHERE id = ' + req.query.id);"), "placeholder"),
    "list": ('const mysql = require("mysql2");\n' + JS_ROUTE.format("db.query(`SELECT * FROM u WHERE id IN (${req.query.ids})`);"), "one placeholder per element"),
    "end of a list": ('const pg = require("pg");\n' + JS_ROUTE.format("db.query(`SELECT * FROM u WHERE id IN (1, ${req.query.ids})`);"), "one placeholder per element"),
    "row count, prepared": ('const mysql = require("mysql2");\n' + JS_ROUTE.format("db.execute('SELECT * FROM u LIMIT ' + req.query.n);"), "Number()"),
    "table name": ('const mysql = require("mysql");\n' + JS_ROUTE.format("db.query('SELECT * FROM ' + req.query.t);"), "table"),
    "part of a text": ('const mysql = require("mysql");\n' + JS_ROUTE.format("db.query(`SELECT * FROM u WHERE a = 'x-${req.query.t}'`);"), "part of a text"),
    "script": (JS_ROUTE.format("res.send(`<script>let a = '${req.query.t}'</script>`);"), "script"),
    "browser secret": ('const password = "S3cr3t!x";\ndocument.title = "a";\n', "browser"),
    "command": ('const cp = require("child_process");\n' + JS_ROUTE.format("cp.exec('ls ' + req.query.t);"), "no automatic fix"),
}  # fmt: skip


@pytest.mark.parametrize("name", JS_REFUSED)
def test_javascript_fixes_that_would_be_a_guess_are_not_offered(name):
    code, reason = JS_REFUSED[name]
    [finding] = analyze({"a.js": code}).findings
    assert not finding.autofix.available
    assert reason in finding.autofix.note


def test_a_secret_in_a_template_string_is_hidden():
    [finding] = analyze({"a.js": "const password = `S3cr3t!x`;\n"}).findings
    assert "S3cr3t!x" not in finding.model_dump_json(exclude={"autofix"})
    assert "S3********" in finding.snippet


VULNERABLE = sorted(p.relative_to(SAMPLES).as_posix() for p in SAMPLES.rglob("*") if p.suffix in {".py", ".c", ".js"})


@pytest.mark.parametrize("sample", VULNERABLE)
def test_no_offered_fix_is_ever_rejected(sample):
    """For every sample: apply all offered fixes. Each one must survive its own rescan."""
    language = detect_language(sample)
    text = (SAMPLES / sample).read_bytes().decode("utf-8", "replace")
    broken = bool(analyze({sample: text}).errors)
    offered = sum(finding.autofix.available for finding in analyze({sample: text}).findings)
    fixed, outcomes, result = fix_all(sample, text, language, with_warnings=True)
    assert [outcome.message for outcome in outcomes if outcome.status != "verified"] == []
    assert len(outcomes) == offered
    assert not any(finding.autofix.available for finding in result.findings)
    if language is Language.PYTHON and not broken:
        ast.parse(fixed)


class TestSafeRefusal:
    """When a correct rewrite is not certain, the tool must say why instead of guessing."""

    @pytest.mark.parametrize(
        ("code", "reason"),
        [
            ('import sqlite3\ndef f(c):\n    t = input()\n    c.execute("SELECT * FROM " + t)\n', "table name"),
            ('import sqlite3\ndef f(c):\n    i = input()\n    c.execute(f"SELECT * FROM u WHERE id IN ({i})")\n', "one placeholder per element"),
            ('import os\nos.system(input())\n', "which program runs"),
            ('import os\nos.system("cat " + input() + " | sort")\n', "pipes"),
            ("exec(input())\n", "no automatic fix"),
        ],
    )
    def test_python(self, code, reason):
        fix = analyze({"a.py": code}).findings[0].autofix
        assert not fix.available
        assert reason in fix.note

    def test_a_pointer_has_no_known_size(self):
        code = "void f(char *out, const char *text) {\n    strcpy(out, text);\n}\n"
        fix = analyze({"a.c": code}).findings[0].autofix
        assert not fix.available
        assert "pointer" in fix.note

    def test_medium_confidence_shows_the_change_but_does_not_offer_it(self):
        fix = analyze({"a.py": 'import sqlite3\ndef f(c, uid):\n    c.execute("SELECT * FROM u WHERE id=" + uid)\n'}).findings[0].autofix
        assert not fix.available
        assert "(uid,)" in fix.after

    def test_an_outdated_id_changes_nothing(self):
        code = "eval(input())\n"
        outcome = fix_finding("a.py", code, Language.PYTHON, "f-0000000000")
        assert (outcome.status, outcome.code) == ("not_found", code)


class TestSurroundings:
    def fix(self, code: str, name: str = "a.py", language: Language = Language.PYTHON) -> str:
        text, outcomes, _ = fix_all(name, code, language, with_warnings=True)
        assert outcomes and all(outcome.status == "verified" for outcome in outcomes)
        return text

    def test_windows_line_endings_stay(self):
        fixed = self.fix("import os\r\nhost = input()\r\nos.system('ping ' + host)\r\n")
        assert "\r\n" in fixed
        assert "\n" not in fixed.replace("\r\n", "")

    def test_an_existing_import_is_used(self):
        assert self.fix("import ast as a\neval(input())\n") == "import ast as a\na.literal_eval(input())\n"

    def test_an_import_is_added_once(self):
        assert self.fix("eval(input())\neval(input())\n").count("import ast") == 1

    def test_the_import_goes_below_the_docstring_and_future_imports(self):
        fixed = self.fix('"""Doc."""\nfrom __future__ import annotations\n\neval(input())\n')
        assert fixed.startswith('"""Doc."""\nfrom __future__ import annotations\nimport ast\n')
        ast.parse(fixed)

    def test_a_variable_named_like_the_module_is_respected(self):
        fixed = self.fix(FLASK + '    html = "<p>" + request.args["n"] + "</p>"\n    return html\n')
        assert "import html as html_module" in fixed
        assert "html_module.escape(" in fixed

    def test_quotes_around_a_like_pattern_move_into_the_value(self):
        fixed = self.fix('import pymysql\ndef f(c):\n    t = input()\n    c.execute(f"SELECT * FROM p WHERE n LIKE \'%{t}%\'")\n')
        assert '"SELECT * FROM p WHERE n LIKE %s", (f"%{t}%",)' in fixed

    def test_a_percent_sign_in_the_sql_text_is_doubled_for_drivers_that_need_it(self):
        fixed = self.fix("import pymysql\ndef f(c):\n    t = input()\n    c.execute(\"SELECT * FROM p WHERE n LIKE 'a%' AND i=\" + t)\n")
        assert "LIKE 'a%%' AND i=%s" in fixed

    def test_characters_outside_the_basic_plane_do_not_shift_the_edit(self):
        assert "x = '😀'; ast.literal_eval(input())" in self.fix("x = '😀'; eval(input())\n")

    def test_a_missing_c_header_is_added(self):
        code = "#include <stdio.h>\nint main(void) {\n    const char *password = \"S3cr3t!x\";\n    return puts(password);\n}\n"
        assert self.fix(code, "a.c", Language.C).startswith("#include <stdio.h>\n#include <stdlib.h>\n")


class TestTheFixedCodeReallyWorks:
    """Run the code that the tool wrote, with a normal value and with an attack."""

    def load(self, code: str) -> dict:
        fixed, outcomes, _ = fix_all("a.py", code, Language.PYTHON)
        assert outcomes and all(outcome.status == "verified" for outcome in outcomes)
        scope: dict = {}
        exec(compile(fixed, "fixed.py", "exec"), scope)  # our own test code, never user code
        return scope

    def test_sql(self):
        code = (
            "import sqlite3, sys\n"
            "def find(connection):\n"
            "    name = sys.argv[1]\n"
            "    return connection.execute(\"SELECT id FROM users WHERE name='\" + name + \"'\").fetchall()\n"
        )
        find = self.load(code)["find"]
        database = sqlite3.connect(":memory:")
        database.executescript("CREATE TABLE users(id INTEGER, name TEXT); INSERT INTO users VALUES (1,'ann'),(2,'bob');")
        original, sys.argv = sys.argv, ["x", "ann"]
        try:
            assert find(database) == [(1,)]
            sys.argv = ["x", "' OR '1'='1"]
            assert find(database) == []
        finally:
            sys.argv = original

    def test_path(self, tmp_path):
        (tmp_path / "up").mkdir()
        (tmp_path / "up" / "a.txt").write_text("inside", encoding="utf-8")
        (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
        base = (tmp_path / "up").as_posix() + "/"
        code = f"import sys\ndef read():\n    name = sys.argv[1]\n    with open('{base}' + name) as f:\n        return f.read()\n"
        read = self.load(code)["read"]
        original, sys.argv = sys.argv, ["x", "a.txt"]
        try:
            assert read() == "inside"
            sys.argv = ["x", "../secret.txt"]
            with pytest.raises(ValueError, match="leaves the base folder"):
                read()
        finally:
            sys.argv = original

    def test_command(self, tmp_path):
        marker = tmp_path / "attacked"
        script = f'import os, sys\nvalue = sys.argv[1]\nos.system("{sys.executable.replace(chr(92), "/")} -c pass " + value)\n'
        fixed, outcomes, _ = fix_all("a.py", script, Language.PYTHON)
        assert [outcome.status for outcome in outcomes] == ["verified"]
        target = tmp_path / "fixed.py"
        target.write_text(fixed, encoding="utf-8")
        attack = f"& echo x > {marker}" if sys.platform == "win32" else f"; touch {marker}"
        subprocess.run([sys.executable, str(target), attack], check=True, timeout=30)
        assert not marker.exists()

    def test_html(self):
        pytest.importorskip("html")
        code = "import sys\nfrom markupsafe import Markup\ndef page():\n    name = sys.argv[1]\n    return Markup('<p>' + name + '</p>')\n"
        page = self.load(code)["page"]
        original, sys.argv = sys.argv, ["x", "<script>alert(1)</script>"]
        try:
            assert "<script>" not in str(page())
        finally:
            sys.argv = original
