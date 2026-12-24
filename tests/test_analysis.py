"""Detection cases: what must be reported, with which confidence, and what must stay clean."""

from __future__ import annotations

import pytest
from conftest import load_cases

from engine import analyze


def reported(name: str, code: str) -> list[str]:
    result = analyze({name: code})
    assert result.errors == []
    return sorted({f"{f.rule_id}:{f.confidence.value}" for f in result.findings})


@pytest.mark.parametrize(("code", "expect"), load_cases("python.yaml"))
def test_python(code, expect):
    assert reported("case.py", code) == expect


@pytest.mark.parametrize(("code", "expect"), load_cases("c.yaml"))
def test_c(code, expect):
    assert reported("case.c", code) == expect


@pytest.mark.parametrize(("code", "expect"), load_cases("javascript.yaml"))
def test_javascript(code, expect):
    assert reported("case.js", code) == expect


def only(result):
    assert len(result.findings) == 1
    return result.findings[0]


def test_the_attack_path_goes_from_source_to_sink():
    code = (
        "from flask import request\n"
        "def view(cursor):\n"
        "    uid = request.args['id']\n"
        "    query = 'SELECT * FROM users WHERE id=' + uid\n"
        "    cursor.execute(query)\n"
    )
    finding = only(analyze({"app/users.py": code}))
    assert [(step.line, step.label) for step in finding.path] == [(3, "source"), (4, "flows"), (5, "sink")]
    assert finding.path[0].code == "uid = request.args['id']"
    assert (finding.line, finding.column, finding.end_line) == (5, 4, 5)
    assert finding.snippet == "cursor.execute(query)"
    assert finding.file == "app/users.py"


def test_every_finding_carries_name_severity_explanation_and_fix():
    finding = only(analyze({"a.py": "import os\nos.system('ls ' + input())\n"}))
    assert finding.name == "OS Command Injection"
    assert finding.severity.value == "Critical"
    assert finding.cwe == "CWE-78"
    for text in (finding.explanation, finding.exploit, finding.impact, finding.fix, finding.confidence_reason):
        assert text


def test_columns_count_characters_not_bytes():
    code = "import os\ndef f(x):\n    name = 'é😀'; os.system('echo ' + x)\n"
    finding = only(analyze({"a.py": code}))
    line = code.splitlines()[2]
    assert line[finding.column : finding.end_column] == "os.system('echo ' + x)"


class TestSuppression:
    CODE = "import os\ndef f(x):\n    os.system('ls ' + x){}\n"

    def scan(self, comment: str):
        return analyze({"a.py": self.CODE.format(comment)})

    def test_the_right_cwe_hides_the_finding_but_keeps_it_listed(self):
        result = self.scan("  # sca-ignore: CWE-78 only used by the build server")
        finding = only(result)
        assert finding.suppressed
        assert finding.suppress_reason == "only used by the build server"
        assert (result.score, result.summary.total, result.summary.suppressed) == (100, 0, 1)

    def test_another_cwe_does_not(self):
        assert not only(self.scan("  # sca-ignore: CWE-89")).suppressed

    def test_a_list_of_cwes(self):
        assert only(self.scan("  # sca-ignore: CWE-89, CWE-78")).suppressed

    def test_a_missing_reason_is_stated(self):
        assert only(self.scan("  # sca-ignore: CWE-78")).suppress_reason == "No reason given."

    def test_text_in_a_string_is_not_a_comment(self):
        code = "import os\ndef f(x):\n    os.system('ls ' + x); y = '# sca-ignore: CWE-78'\n"
        assert not only(analyze({"a.py": code})).suppressed

    def test_a_comment_on_the_line_above(self):
        code = "import os\ndef f(x):\n    # sca-ignore: CWE-78 checked by hand\n    os.system('ls ' + x)\n"
        assert only(analyze({"a.py": code})).suppressed

    @pytest.mark.parametrize("comment", ["// sca-ignore: CWE-120 ok", "/* sca-ignore: CWE-120 ok */"])
    def test_c_comments(self, comment):
        code = f"void f(const char *s) {{\n    char b[8];\n    strcpy(b, s); {comment}\n}}\n"
        finding = only(analyze({"a.c": code}))
        assert finding.suppressed and finding.suppress_reason == "ok"


    @pytest.mark.parametrize("comment", ["// sca-ignore: CWE-95 ok", "/* sca-ignore: CWE-95 ok */"])
    def test_javascript_comments(self, comment):
        finding = only(analyze({"a.js": f"eval(location.hash); {comment}\n"}))
        assert finding.suppressed and finding.suppress_reason == "ok"


class TestLanguageChoice:
    def test_auto_goes_by_extension(self):
        result = analyze({"a.py": "", "b.c": "", "c.h": "", "d.js": "", "e.rb": ""})
        assert result.files_scanned == 4
        assert [issue.file for issue in result.errors] == ["e.rb"]

    @pytest.mark.parametrize("name", ["a.js", "a.mjs", "a.cjs", "a.jsx", "A.JS"])
    def test_javascript_extensions(self, name):
        assert analyze({name: "eval(location.hash)"}).summary.total == 1

    def test_minified_libraries_are_skipped_and_named(self):
        result = analyze({"a.js": "", "jquery.min.js": "eval(location.hash)"})
        assert result.files_scanned == 1
        assert "minified" in result.errors[0].message

    def test_a_language_filters_a_project(self):
        result = analyze({"a.py": "", "b.c": ""}, "c")
        assert [stat.file for stat in result.files] == ["b.c"]
        assert "only C files were selected" in result.errors[0].message

    def test_a_single_file_is_read_as_the_chosen_language(self):
        assert analyze({"script.txt": "eval(input())"}, "python").summary.total == 1


def test_the_attack_path_in_javascript():
    code = (
        "app.get('/x', (req, res) => {\n"
        "  const { id } = req.query;\n"
        "  const sql = `SELECT * FROM users WHERE id = ${id}`;\n"
        "  db.query(sql);\n"
        "});\n"
    )
    finding = only(analyze({"a.js": code}))
    assert [(step.line, step.label) for step in finding.path] == [(2, "source"), (3, "flows"), (4, "sink")]
    assert finding.snippet == "db.query(sql);"


def test_javascript_columns_count_characters_not_bytes():
    code = "const name = 'é😀'; eval(location.hash)\n"
    finding = only(analyze({"a.js": code}))
    assert code[finding.column : finding.end_column] == "eval(location.hash)"


def test_two_findings_of_one_rule_on_one_line_are_merged():
    result = analyze({"a.py": "def f(x, y):\n    return eval(x) + eval(y)\n"})
    assert len(result.findings) == 1


def test_the_result_does_not_depend_on_the_client():
    """The web app sends text, the command line sends bytes. Both must give the same findings."""
    code = "import os\r\nos.system('ls ' + input())\r\n"
    first, second = analyze({"a.py": code}), analyze({"a.py": code.encode()})
    assert [f.model_dump() for f in first.findings] == [f.model_dump() for f in second.findings]


@pytest.mark.parametrize(
    ("counts", "score", "grade"),
    [((0, 0, 0, 0), 100, "A"), ((0, 0, 1, 0), 92, "A"), ((1, 0, 0, 0), 75, "B"), ((1, 1, 0, 0), 60, "C"),
     ((2, 0, 1, 0), 42, "D"), ((2, 1, 0, 0), 35, "F"), ((9, 9, 9, 9), 0, "F")],
)  # fmt: skip
def test_score_and_grade(counts, score, grade):
    from engine.models import Severity
    from engine.scoring import grade as grade_of
    from engine.scoring import score as score_of

    template = only(analyze({"a.py": "eval(input())"}))
    findings = [
        template.model_copy(update={"severity": severity})
        for severity, count in zip(Severity, counts, strict=True)
        for _ in range(count)
    ]
    assert score_of(findings) == score
    assert grade_of(score) == grade


def test_a_function_that_another_file_calls_keeps_its_unknown_parameters():
    helper = "import os\n\n\ndef run(name):\n    os.system('ls ' + name)\n\n\nrun('fixed')\n"
    assert analyze({"helper.py": helper}).findings == []
    [finding] = analyze({"helper.py": helper, "app.py": "from helper import run\nrun(load())\n"}).findings
    assert (finding.file, finding.line, finding.confidence.value) == ("helper.py", 5, "Medium")
    assert analyze({"helper.py": helper, "app.py": "import json\nprint(json)\n"}).findings == []


def test_the_path_of_a_finding_leads_through_both_functions():
    code = (
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n\ndef ping(host):\n    os.system('ping ' + host)\n\n\n"
        "@app.route('/')\ndef view():\n    ping(request.args['h'])\n    return {}\n"
    )
    [finding] = analyze({"app.py": code}).findings
    assert finding.line == 7 and finding.confidence.value == "High"
    assert [step.line for step in finding.path] == [12, 6, 7]
    assert "arrives in ping() as host" in [step.note for step in finding.path]


# --- JavaScript: how calls and addresses are reported


def lines_of(code: str, name: str = "case.js") -> list[tuple[int, str]]:
    result = analyze({name: code})
    assert result.errors == []
    return [(finding.line, finding.rule_id) for finding in result.findings]


def test_every_way_to_give_the_address_of_a_request_is_known():
    code = """const axios = require("axios"), got = require("got"), http = require("http"), request = require("request");
app.post("/", async (req, res) => {
  axios({ url: req.body.a });
  got.post(req.body.b, { json: true });
  http.get({ hostname: req.body.c, path: "/" });
  request({ uri: "http://" + req.body.d + "/x" });
  fetch(new URL(req.body.e));
  await page.goto(req.body.f);
});
"""
    assert lines_of(code) == [(line, "JS-SSRF-001") for line in range(3, 9)]


def test_every_way_to_redirect_is_known():
    code = """app.get("/", (req, res) => {
  res.redirect(301, req.query.a);
  res.setHeader("Location", req.query.b);
  res.writeHead(302, { "Location": req.query.c });
  res.status(302).location(req.query.d);
});
const next = new URLSearchParams(location.search).get("next");
if (a) window.location = next;
if (b) window.location.href = next;
if (c) location.replace(next);
"""
    assert lines_of(code) == [(line, "JS-REDIR-001") for line in (2, 3, 4, 5, 8, 9, 10)]


def test_a_text_built_by_the_caller_is_reported_at_the_call():
    code = """const { exec } = require("child_process");
function run(command) {
  return exec(command);
}
app.get("/", (req, res) => {
  run("ls " + req.query.dir);
  run("uptime");
});
"""
    finding = only(analyze({"case.js": code}))
    assert (finding.line, finding.path[-1].line) == (6, 3)
    assert [step.note for step in finding.path] == [
        "input enters through req.query",
        "passed to run()",
        "reaches exec()",
    ]


def test_a_script_of_the_same_page_can_call_a_function_too():
    """Browser scripts share their functions, and modules do not."""
    show = 'function show(text) { box.innerHTML = "<b>" + text + "</b>"; }\nshow("hello");\n'
    assert analyze({"a.js": show, "b.js": "start();"}).findings == []
    shared = analyze({"a.js": show, "b.js": "show(name);"})
    assert [(f.file, f.line, f.confidence.value) for f in shared.findings] == [("a.js", 1, "Medium")]
    module = 'const fs = require("fs");\n' + show
    assert analyze({"a.js": module, "b.js": "show(name);"}).findings == []
