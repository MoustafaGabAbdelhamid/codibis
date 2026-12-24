"""Strange input must never crash the engine or block it."""

from __future__ import annotations

import time

import pytest
from conftest import SAMPLES
from hypothesis import given, settings
from hypothesis import strategies as st

from engine import Language, analyze, fix_all
from engine.models import TextEdit
from engine.source import EditError, SourceFile, apply_edits


def kinds(result) -> list[str]:
    return [issue.kind for issue in result.errors]


def test_an_empty_file():
    result = analyze({"a.py": "", "b.c": b""})
    assert (result.files_scanned, result.findings, result.errors, result.score) == (2, [], [], 100)


def test_no_files_at_all():
    assert analyze({}).files_scanned == 0


def test_a_syntax_error_still_gives_partial_results():
    result = analyze({"a.py": (SAMPLES / "robustness/syntax_error.py").read_bytes()})
    assert kinds(result) == ["syntax"]
    assert result.errors[0].line == 8
    assert [finding.line for finding in result.findings] == [5, 13]


@pytest.mark.parametrize("line", ['os.system("ls " +', "x = [1, 2", "def g(", "if a", 'y = """open', "return )", "else:", "class"])
def test_a_half_typed_line_does_not_hide_other_findings(line):
    """In live mode the file is broken most of the time."""
    code = f"import os\ndef f(p):\n    os.system('ls ' + p)\n\n{line}\n\ndef h(q):\n    return eval(q)\n"
    found = {finding.rule_id for finding in analyze({"a.py": code}).findings}
    assert "PY-CMDI-001" in found


def test_latin_1_and_utf_16_files():
    result = analyze({"a.py": 'password = "Caf\xe9-S3cret!"\n'.encode("latin-1")})
    assert kinds(result) == ["encoding"]
    assert result.summary.total == 1
    assert analyze({"a.py": "eval(input())\n".encode("utf-16")}).summary.total == 1
    assert analyze({"a.py": b"\xef\xbb\xbfeval(input())\n"}).summary.total == 1


def test_an_unsupported_extension():
    result = analyze({"photo.png": b"\x89PNG"})
    assert (result.files_scanned, kinds(result)) == (0, ["unsupported"])


def test_a_file_that_is_too_large():
    result = analyze({"a.py": "x = 1\n" * 200_000, "b.py": "eval(input())"})
    assert kinds(result) == ["too_large"]
    assert result.summary.total == 1


def test_a_file_with_5000_lines_is_fast():
    block = "def f{0}(cursor, uid):\n    value = uid.strip()\n    if value:\n        cursor.execute('SELECT * FROM t WHERE id=' + value)\n    return value\n"
    code = "".join(block.format(number) for number in range(1000))
    started = time.perf_counter()
    result = analyze({"big.py": code})
    assert result.summary.total == 1000
    assert time.perf_counter() - started < 10


def test_very_many_findings_are_cut_with_a_note():
    result = analyze({"a.py": "".join(f"eval(a{n})\n" for n in range(1500))})
    assert result.summary.total == 1000
    assert "limit" in kinds(result)


def test_a_huge_line_does_not_fill_the_report():
    code = "import os\ndef f(x):\n    y = '" + "a" * 100_000 + "'; os.system('ls ' + x)\n"
    finding = analyze({"a.py": code}).findings[0]
    assert len(finding.context) < 2000 and len(finding.snippet) < 1000


def test_the_time_budget_of_a_project():
    result = analyze({f"{n}.py": "eval(input())\n" * 50 for n in range(40)}, budget=0.05)
    assert "timeout" in kinds(result)
    assert 0 < result.files_scanned < 40


@pytest.mark.parametrize(
    "code",
    [
        "x = " + "(" * 3000 + "1" + ")" * 3000,
        "x = " + "+".join(["a"] * 20_000),
        "x = " + "[" * 90 + "]" * 90,
        "if a:\n  pass\n" + "elif a:\n  pass\n" * 1500,
        "x" + ".a" * 5000,
        "f" + "()" * 2000,
        "lambda: " * 500 + "0",
        "\x00\x00\x00",
        "a = 'x' * 10 ** 12",
        "a = 'x' % (" + "1," * 5000 + ")",
    ],
    ids=["parentheses", "long sum", "lists", "elif chain", "attributes", "calls", "lambdas", "null bytes", "huge repeat", "long tuple"],
)
def test_python_that_is_nested_or_huge(code):
    result = analyze({"a.py": code}, timeout=8)
    assert result.files_scanned == 1


@pytest.mark.parametrize(
    "code",
    [
        "int main(void) {" + "{" * 5000,
        "int x = " + "(" * 5000 + "1" + ")" * 5000 + ";",
        "void f(void) { x = " + "+".join(["a"] * 20_000) + "; }",
        "void f(void) {" + "if (a) " * 2000 + ";}",
        "/*" * 10_000,
        '"' * 9999,
        "#if 1\n" * 3000,
        "#define A A\nchar b[A];",
        "#define A B\n#define B A\nvoid f(void) { char b[A]; strcpy(b, c); }",
        "char b[1 << 99999]; char c[1/0];",
        "}" * 5000 + ")" * 5000,
    ],
)
def test_c_that_is_nested_or_broken(code):
    result = analyze({"a.c": code}, timeout=8)
    assert result.files_scanned == 1


def test_the_time_limit_stops_a_slow_file_and_the_scan_goes_on():
    slow = "def f(x):\n" + "    x = x + str(x)\n" * 20_000
    result = analyze({"slow.py": slow, "ok.py": "eval(input())\n"}, timeout=0.05)
    assert "timeout" in kinds(result)
    assert result.summary.total == 1


class TestRandomInput:
    @settings(max_examples=150, deadline=None)
    @given(st.text(max_size=300))
    def test_python(self, text):
        result = analyze({"a.py": text})
        assert "internal" not in kinds(result)

    @settings(max_examples=150, deadline=None)
    @given(st.text(alphabet="abc(){}[];,*&\"'\\/#%s0 =<>!+-\n", max_size=300))
    def test_c(self, text):
        result = analyze({"a.c": text})
        assert "internal" not in kinds(result)

    @settings(max_examples=100, deadline=None)
    @given(st.binary(max_size=200))
    def test_bytes(self, data):
        analyze({"a.py": data, "b.c": data})

    @settings(max_examples=60, deadline=None)
    @given(st.data())
    def test_cut_anywhere(self, data):
        """Every beginning of a real file, as if somebody were still typing it."""
        name = data.draw(st.sampled_from(["project/vulnerable/app.py", "c/c-bof/vulnerable.c", "tricky/positives/hidden_names.py"]))
        text = (SAMPLES / name).read_text(encoding="utf-8")
        cut = data.draw(st.integers(0, len(text)))
        result = analyze({name: text[:cut]})
        assert "internal" not in kinds(result)

    @settings(max_examples=40, deadline=None)
    @given(st.data())
    def test_fixes_on_damaged_files_never_crash(self, data):
        name = data.draw(st.sampled_from(["project/vulnerable/app.py", "c/c-bof/vulnerable.c"]))
        text = (SAMPLES / name).read_text(encoding="utf-8")
        start = data.draw(st.integers(0, len(text)))
        damaged = text[:start] + text[start + data.draw(st.integers(1, 30)) :]
        fix_all(name, damaged, Language.PYTHON if name.endswith(".py") else Language.C)


class TestPositionsAndEdits:
    @settings(max_examples=200, deadline=None)
    @given(st.text(alphabet="aé😀\n\r\t", max_size=60), st.data())
    def test_offset_and_position_are_inverse(self, text, data):
        source = SourceFile("a", text)
        offset = data.draw(st.integers(0, len(text)))
        assert source.offset(*source.position(offset)) == offset

    @settings(max_examples=100, deadline=None)
    @given(st.text(alphabet="ab\n", max_size=40), st.data())
    def test_an_edit_changes_only_its_range(self, text, data):
        source = SourceFile("a", text)
        start = data.draw(st.integers(0, len(text)))
        end = data.draw(st.integers(start, len(text)))
        (line, column), (end_line, end_column) = source.position(start), source.position(end)
        edit = TextEdit(line=line, column=column, end_line=end_line, end_column=end_column, replacement="X")
        assert apply_edits(text, [edit]) == text[:start] + "X" + text[end:]

    def test_overlapping_edits_are_refused(self):
        first = TextEdit(line=1, column=0, end_line=1, end_column=3, replacement="a")
        second = TextEdit(line=1, column=2, end_line=1, end_column=4, replacement="b")
        with pytest.raises(EditError):
            apply_edits("abcdef", [first, second])


@pytest.mark.parametrize("call", ["gets(", "gets(b", "strcpy(b", "strcpy(b,", "snprintf(b", "snprintf(b, 8", "memcpy(b, a", "sprintf(", "scanf(", "strncat(b, a,"])
@pytest.mark.parametrize("end", ["", "}", ")", ";}", ");}"])
def test_a_c_call_that_is_still_being_typed(call, end):
    result = analyze({"a.c": f"void f(char *a) {{ char b[8]; {call}{end}\n"})
    assert not [issue for issue in result.errors if issue.kind == "internal"]


def test_text_that_doubles_in_every_line_stays_fast():
    for line in ("x = x + x\n", "x = f'{x}{x}'\n", "x = os.path.join(x, x)\n"):
        result = analyze({"a.py": "import os\nx = input()\n" + line * 60 + "os.system(x)\n"}, timeout=2)
        assert not result.errors
        assert [finding.rule_id for finding in result.findings] == ["PY-CMDI-001"]


@pytest.mark.engine_error
@pytest.mark.parametrize(("name", "code"), [("a.py", "import os\nx = 1\nos.system(input())\n"), ("a.c", "void f(char *a) {\n    int x = 1;\n    char b[4]; gets(b);\n}\n")])
def test_a_mistake_in_the_engine_costs_one_statement(name, code, monkeypatch):
    """The rest of the file is still checked, and the report says what was left out."""
    from engine.languages.c.checks import CFlow
    from engine.languages.python.taint import FlowAnalyzer

    def broken(self, first, *rest):
        line = first.lineno if name == "a.py" else self.tokens[first[0]].line
        if line == 2:
            raise ValueError("a mistake")
        return original(self, first, *rest)

    owner, method = (FlowAnalyzer, "_constant") if name == "a.py" else (CFlow, "_expression")
    original = getattr(owner, method)
    monkeypatch.setattr(owner, method, broken)
    result = analyze({name: code})
    assert [(issue.kind, issue.line) for issue in result.errors] == [("internal", 2)]
    assert len(result.findings) == 1


class TestJavaScript:
    SAMPLES = sorted(path.relative_to(SAMPLES).as_posix() for path in SAMPLES.glob("javascript/*/vulnerable.js"))

    @pytest.mark.parametrize("sample", SAMPLES)
    def test_every_cut_off_sample_is_survived(self, sample):
        text = (SAMPLES / sample).read_text(encoding="utf-8")
        for end in range(0, len(text), 7):
            assert "internal" not in kinds(analyze({"a.js": text[:end]})), text[:end]

    @pytest.mark.parametrize(
        "code",
        ["(" * 20000, "a{" * 20000, "`${" * 5000, "[" * 20000, "x" + "+a" * 20000, "f(" * 3000 + ")" * 3000, "a" + ".b()" * 5000,
         "if(a){" * 3000, "\ud800", "\x00", "<a>" * 3000, "for(;;)" * 500 + "x()", "(()=>" * 500],
        ids=range(13),
    )  # fmt: skip
    def test_strange_code_neither_crashes_nor_hangs(self, code):
        result = analyze({"a.js": code, "b.js": "eval(location.hash)"}, timeout=8)
        assert result.summary.total == 1

    def test_a_long_chain_of_text_is_followed(self):
        code = "eval('a'" + " + 'b'" * 5000 + " + location.hash)"
        assert analyze({"a.js": code}).summary.total == 1

    @settings(max_examples=150, deadline=None)
    @given(st.text(alphabet="abeval(){}[]`$'\"\\/=>.,;:+-*!?<&| \n\ré😀0", max_size=80))
    def test_any_text(self, text):
        assert "internal" not in kinds(analyze({"a.js": text}))


@pytest.mark.parametrize("sample", sorted(path.relative_to(SAMPLES).as_posix() for path in SAMPLES.glob("c/*/vulnerable.c")))
def test_a_c_file_can_end_at_any_character(sample):
    """What the live scan sees while somebody types the file from top to bottom."""
    text = (SAMPLES / sample).read_text(encoding="utf-8")
    for end in range(len(text)):
        assert "internal" not in kinds(analyze({"a.c": text[:end]})), text[:end]
