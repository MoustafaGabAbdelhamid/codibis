"""The command line: output, formats, exit codes and fixes."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from conftest import ROOT, SAMPLES

from cli.sca import main

VULNERABLE = str(SAMPLES / "project" / "vulnerable")
FIXED = str(SAMPLES / "project" / "fixed")


@pytest.mark.parametrize(
    ("path", "limit", "code"),
    [
        (VULNERABLE, "critical", 1), (VULNERABLE, "high", 1), (VULNERABLE, "low", 1), (FIXED, "low", 0),
        (str(SAMPLES / "python/py-debug/vulnerable.py"), "low", 1),
        (str(SAMPLES / "python/py-debug/vulnerable.py"), "medium", 0),
        (str(SAMPLES / "python/py-valid/vulnerable.py"), "high", 0),
        (str(SAMPLES / "python/py-valid/vulnerable.py"), "medium", 1),
    ],
)  # fmt: skip
def test_fail_on(path, limit, code, capsys):
    assert main(["scan", path, "--fail-on", limit]) == code


def test_without_fail_on_findings_are_not_an_error(capsys):
    assert main(["scan", VULNERABLE]) == 0


def test_text_output(capsys):
    main(["scan", VULNERABLE])
    out = capsys.readouterr().out
    for part in ("SQL Injection", "CWE-89, high confidence", "comes in", "does damage", "Fix: ", "Score 0/100, grade F", "9 Critical"):
        assert part in out
    assert "\033[" not in out  # no colours when the output is not a terminal


def test_brief_output_has_one_line_per_finding(capsys):
    main(["scan", str(SAMPLES / "python/py-sqli/vulnerable.py"), "--brief"])
    assert capsys.readouterr().out.count("SQL Injection") == 3


def test_a_missing_path(capsys):
    assert main(["scan", "does-not-exist"]) == 2
    assert "does not exist" in capsys.readouterr().err


@pytest.mark.parametrize("report_format", ["html", "json", "sarif", "text"])
def test_report_files(report_format, tmp_path, capsys):
    target = tmp_path / f"report.{report_format}"
    assert main(["scan", VULNERABLE, "--format", report_format, "-o", str(target)]) == 0
    text = target.read_text(encoding="utf-8")
    assert "SQL Injection" in text
    if report_format in {"json", "sarif"}:
        json.loads(text)


def test_language_option(capsys):
    main(["scan", VULNERABLE, "--lang", "c", "--brief"])
    out = capsys.readouterr().out
    assert "Buffer Overflow" in out and "SQL Injection" not in out


def test_rules(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert out.count("CWE-") == 15


def test_compare(tmp_path, capsys):
    before, after, page = tmp_path / "before.json", tmp_path / "after.json", tmp_path / "page.html"
    main(["scan", VULNERABLE, "--format", "json", "-o", str(before)])
    main(["scan", FIXED, "--format", "json", "-o", str(after)])
    capsys.readouterr()
    assert main(["compare", str(before), str(after), "-o", str(page)]) == 0
    assert "Score 0 (F) -> 100 (A)" in capsys.readouterr().out
    assert "Before and after" in page.read_text(encoding="utf-8")
    assert main(["compare", str(page), str(after)]) == 2


class TestFix:
    CODE = 'import os\nhost = input()\nos.system("ping " + host)\n'

    def test_shows_the_change_without_writing(self, tmp_path, capsys):
        file = tmp_path / "a.py"
        file.write_text(self.CODE, encoding="utf-8")
        assert main(["fix", str(file)]) == 0
        assert "+subprocess.run" in capsys.readouterr().out
        assert file.read_text(encoding="utf-8") == self.CODE

    def test_writes_on_request(self, tmp_path, capsys):
        file = tmp_path / "a.py"
        file.write_bytes(self.CODE.replace("\n", "\r\n").encode())
        assert main(["fix", str(tmp_path), "--write"]) == 0
        assert b'subprocess.run(["ping", host])\r\n' in file.read_bytes()
        assert main(["scan", str(file), "--fail-on", "low"]) == 0

    def test_a_fix_with_a_warning_needs_a_decision(self, tmp_path, capsys):
        file = tmp_path / "a.py"
        file.write_text("eval(input())\n", encoding="utf-8")
        main(["fix", str(file), "--write"])
        assert "--with-warnings" in capsys.readouterr().out
        assert file.read_text(encoding="utf-8") == "eval(input())\n"
        main(["fix", str(file), "--write", "--with-warnings"])
        assert "2*3" in capsys.readouterr().out
        assert "ast.literal_eval(input())" in file.read_text(encoding="utf-8")

    def test_secrets_are_hidden_in_the_printed_change(self, tmp_path, capsys):
        (tmp_path / "a.py").write_text('PASSWORD = "Zq8#kLm2Vx9Tq"\n', encoding="utf-8")
        main(["fix", str(tmp_path)])
        out = capsys.readouterr().out
        assert 'os.environ["PASSWORD"]' in out
        assert "kLm2Vx9Tq" not in out

    def test_a_file_in_another_encoding_is_not_damaged(self, tmp_path, capsys):
        data = "# coding: latin-1\nimport os\nname = 'caf\xe9'\nos.system('ping ' + input())\n".encode("latin-1")
        (tmp_path / "a.py").write_bytes(data)
        main(["fix", str(tmp_path), "--write"])
        assert (tmp_path / "a.py").read_bytes() == data
        assert "Not changed" in capsys.readouterr().out


class TestLinks:
    """A downloaded folder must not make the tool read or change files somewhere else."""

    CODE = "import os\nos.system('ping ' + input())\n"

    @pytest.fixture
    def places(self, tmp_path):
        project, outside = tmp_path / "project", tmp_path / "outside"
        project.mkdir()
        outside.mkdir()
        (outside / "mine.py").write_text(self.CODE, encoding="utf-8")
        return project, outside

    def link_folder(self, link, target):
        if sys.platform == "win32":
            import _winapi

            _winapi.CreateJunction(str(target), str(link))
        else:
            link.symlink_to(target, target_is_directory=True)

    def test_a_linked_folder_is_not_followed(self, places, capsys):
        project, outside = places
        self.link_folder(project / "link", outside)
        assert main(["scan", str(project), "--fail-on", "low"]) == 0
        main(["fix", str(project), "--write"])
        assert (outside / "mine.py").read_text(encoding="utf-8") == self.CODE

    def test_a_file_with_a_second_name_is_not_changed(self, places, capsys):
        project, outside = places
        os.link(outside / "mine.py", project / "a.py")
        main(["fix", str(project), "--write"])
        assert (outside / "mine.py").read_text(encoding="utf-8") == self.CODE
        assert "hard link" in capsys.readouterr().out


def test_suppressed_findings_can_still_fail_a_build(tmp_path, capsys):
    (tmp_path / "a.py").write_text("eval(input())  # sca-ignore: CWE-95 trust me\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--fail-on", "low"]) == 0
    assert main(["scan", str(tmp_path), "--fail-on", "low", "--no-ignore"]) == 1


def test_the_server_is_not_opened_to_the_network_by_accident(capsys):
    assert main(["serve", "--host", "0.0.0.0"]) == 2
    assert "--allow-network" in capsys.readouterr().err


def test_an_error_message_cannot_control_the_terminal(capsys):
    main(["scan", "missing\x1b]0;hacked\x07"])
    assert "\x1b" not in capsys.readouterr().err


def test_scanned_code_cannot_control_the_terminal(tmp_path, capsys):
    (tmp_path / "a.py").write_text("import os\nos.system('\x1b[2J\x1b]0;hacked\x07' + input())\n", encoding="utf-8")
    main(["scan", str(tmp_path)])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out


def test_runs_as_a_program_and_needs_no_server():
    command = [sys.executable, "-m", "cli.sca", "scan", FIXED, "--fail-on", "low"]
    done = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert "Score 100/100, grade A" in done.stdout


def test_the_engine_knows_nothing_about_its_clients():
    """engine/ never imports from api/, web/, cli/ or report/."""
    for path in (ROOT / "engine").rglob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            words = line.split()
            if words[:1] in (["from"], ["import"]):
                assert words[1].split(".")[0] not in {"api", "cli", "report", "web", "fastapi"}, path
