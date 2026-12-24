"""Every endpoint with normal and with wrong input."""

from __future__ import annotations

import io
import zipfile

import pytest
from conftest import SAMPLES

CODE = "import os\nos.system('ls ' + input())\n"


def project_zip(version: str) -> bytes:
    folder = SAMPLES / "project" / version
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                archive.write(path, f"shop/{path.relative_to(folder).as_posix()}")
    return buffer.getvalue()


def upload(client, *files, **form):
    return client.post("/api/analyze", files=[("files", item) for item in files], data=form)


@pytest.fixture
def scans(client):
    return [upload(client, ("shop.zip", project_zip(version))).json() for version in ("vulnerable", "fixed")]


def test_health(client):
    assert client.get("/api/health").json() == {
        "status": "ok",
        "tool": "Codibis",
        "version": "1.1.0",
        "rules": 18,
        "hardening_notes": 3,
    }


class TestUpload:
    def test_a_single_file(self, client):
        result = upload(client, ("app.py", CODE.encode())).json()
        assert result["files_scanned"] == 1
        assert result["findings"][0]["rule_id"] == "PY-CMDI-001"
        assert result["sources"] == {"app.py": CODE}
        assert result["scan_id"]

    def test_a_zip_project_covers_all_eighteen_rules(self, scans):
        before, after = scans
        rules = {finding["rule_id"] for finding in before["findings"] if not finding["hardening"]}
        assert len(rules) == 18
        assert before["project"] == "shop"
        assert set(before["sources"]) == {"app.py", "accounts.py", "tools/label_printer.c"}
        assert (before["score"], before["grade"]) == (0, "F")
        assert (after["score"], after["grade"], after["findings"]) == (100, "A", [])

    def test_several_files_at_once(self, client):
        result = upload(client, ("src/a.py", b"eval(input())"), ("src/b.c", b"void f(void) { char b[4]; gets(b); }")).json()
        assert {finding["file"] for finding in result["findings"]} == {"src/a.py", "src/b.c"}

    @pytest.mark.parametrize(("language", "expected"), [("auto", 2), ("python", 1), ("c", 1)])
    def test_language_choice(self, client, language, expected):
        result = upload(client, ("a.py", b""), ("b.c", b""), language=language).json()
        assert result["files_scanned"] == expected

    def test_an_unsupported_file_gives_a_warning_not_an_error(self, client):
        response = upload(client, ("photo.png", b"\x89PNG"))
        assert response.status_code == 200
        assert response.json()["errors"][0]["kind"] == "unsupported"

    def test_no_file(self, client):
        response = client.post("/api/analyze", data={"language": "auto"})
        assert response.status_code == 422
        assert isinstance(response.json()["detail"], str)

    def test_an_unknown_language(self, client):
        assert upload(client, ("a.py", b""), language="java").status_code == 422


class TestSnippet:
    def test_result(self, client):
        result = client.post("/api/analyze/snippet", json={"code": CODE, "language": "python"}).json()
        assert result["summary"]["Critical"] == 1
        assert result["scan_id"] == ""

    def test_language_by_file_name(self, client):
        body = {"code": "void f(void) { char b[4]; gets(b); }", "filename": "a.c"}
        assert client.post("/api/analyze/snippet", json=body).json()["findings"][0]["rule_id"] == "C-BOF-001"

    def test_a_report_can_be_asked_for(self, client):
        result = client.post("/api/analyze/snippet", json={"code": CODE, "report": True}).json()
        assert client.get(f"/api/report/{result['scan_id']}").status_code == 200

    @pytest.mark.parametrize(
        ("body", "status"),
        [
            ({"code": "x", "language": "java"}, 422),
            ({"language": "python"}, 422),
            ({"code": "x", "extra": 1}, 422),
            ({"code": 5}, 422),
            ({"code": "x", "filename": "a.rb"}, 415),
        ],
    )
    def test_wrong_input(self, client, body, status):
        assert client.post("/api/analyze/snippet", json=body).status_code == status

    def test_the_submitted_code_is_not_sent_back_in_an_error(self, client):
        response = client.post("/api/analyze/snippet", json={"code": "my secret code", "language": "java"})
        assert "my secret code" not in response.text


class TestFix:
    def scan(self, client, code=CODE):
        return client.post("/api/analyze/snippet", json={"code": code, "filename": "a.py"}).json()["findings"][0]["id"]

    def test_a_fix_comes_with_its_diff_and_the_new_scan(self, client):
        body = {"finding_id": self.scan(client), "code": CODE, "filename": "a.py"}
        result = client.post("/api/fix", json=body).json()
        assert result["status"] == "verified"
        assert 'subprocess.run(["ls", input()])' in result["code"]
        assert "+import subprocess" in result["diff"]
        assert result["result"]["findings"] == []

    def test_changed_code_is_noticed(self, client):
        body = {"finding_id": self.scan(client), "code": "\n" + CODE, "filename": "a.py"}
        assert client.post("/api/fix", json=body).json()["status"] == "not_found"

    def test_a_malformed_id(self, client):
        assert client.post("/api/fix", json={"finding_id": "../../x", "code": CODE}).status_code == 422

    def test_fix_all(self, client):
        code = (SAMPLES / "project/vulnerable/app.py").read_text(encoding="utf-8")
        result = client.post("/api/fix/all", json={"code": code, "filename": "app.py"}).json()
        assert [outcome["status"] for outcome in result["outcomes"]] == ["verified"] * 7
        left = {finding["rule_id"]: finding["autofix"]["warning"] for finding in result["result"]["findings"]}
        assert set(left) == {"PY-CODEI-001", "PY-DESER-001", "PY-VALID-001", "PY-SSRF-001", "PY-REDIR-001"}
        # these three change what the program accepts, so "fix all" leaves them to the developer
        assert {rule for rule, warning in left.items() if warning} == {"PY-CODEI-001", "PY-DESER-001", "PY-VALID-001"}
        assert result["diff"].count("\n@@ ") >= 5


class TestReports:
    @pytest.mark.parametrize(
        ("report_format", "content_type", "ending"),
        [("html", "text/html", ".html"), ("json", "application/json", ".json"), ("sarif", "application/sarif+json", ".sarif")],
    )
    def test_formats(self, client, scans, report_format, content_type, ending):
        response = client.get(f"/api/report/{scans[0]['scan_id']}", params={"format": report_format})
        assert response.status_code == 200
        assert response.headers["content-type"].startswith(content_type)
        assert f'filename="codibis-shop{ending}"' in response.headers["content-disposition"]

    def test_comparison(self, client, scans):
        ids = {"before": scans[0]["scan_id"], "after": scans[1]["scan_id"]}
        page = client.get("/api/report/compare", params=ids)
        assert page.status_code == 200
        assert "Grade F" in page.text and "Grade A" in page.text
        summary = client.get("/api/report/compare/summary", params=ids).json()
        assert (summary["fixed"], summary["remaining"], summary["new"]) == (25, 0, 0)

    def test_an_unknown_scan(self, client):
        assert client.get("/api/report/abcdefgh12345678").status_code == 404
        assert client.get("/api/report/x").status_code == 422

    def test_an_unknown_format(self, client, scans):
        assert client.get(f"/api/report/{scans[0]['scan_id']}", params={"format": "exe"}).status_code == 422


def test_rules(client):
    catalogue = client.get("/api/rules").json()
    assert len(catalogue["rules"]) == 21
    first = catalogue["rules"][0]
    assert first["explanation"] and first["examples"][0]["vulnerable"] and first["cwe"][0]["url"]
    assert len(client.get("/api/rules", params={"kind": "main"}).json()["rules"]) == 18
