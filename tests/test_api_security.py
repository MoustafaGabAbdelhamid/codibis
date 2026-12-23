"""The tool must follow the rules it enforces. Each test is one attack that has to fail."""

from __future__ import annotations

import io
import random
import stat
import tempfile
import threading
import time
import tracemalloc
import zipfile
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from api import upload as upload_module
from api.main import create_app
from api.settings import Settings
from engine import analyze

EVIL = "<script>alert('xss')</script>"


def make_zip(*entries: tuple[str | zipfile.ZipInfo, bytes], compression=zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return buffer.getvalue()


def send(client, data: bytes, name: str = "project.zip"):
    return client.post("/api/analyze", files=[("files", (name, data))])


class TestArchives:
    @pytest.mark.parametrize(
        "name",
        ["../../etc/cron.d/evil.py", "a/../../evil.py", "/etc/evil.py", "C:\\Windows\\evil.py", "..\\..\\evil.py", "C:evil.py"],
    )
    def test_zip_slip(self, client, name):
        """One entry that leaves the folder and the whole archive is refused."""
        response = send(client, make_zip(("good.py", b"x = 1"), (name, b"x = 1")))
        assert response.status_code == 400
        assert "outside its own folder" in response.json()["detail"]

    def test_a_symbolic_link(self, client):
        link = zipfile.ZipInfo("link.py")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        response = send(client, make_zip((link, b"/etc/passwd")))
        assert response.status_code == 400
        assert "symbolic link" in response.json()["detail"]

    def test_a_zip_bomb_with_honest_sizes(self, client):
        response = send(client, make_zip(*[(f"f{n}.py", b"\0" * 1_000_000) for n in range(51)]))
        assert response.status_code == 413

    def test_a_zip_bomb_that_lies_about_its_size(self, client):
        """The header claims 10 bytes, the data unpacks to 40 MB."""
        data = bytearray(make_zip(("bomb.py", b"\0" * 40_000_000)))
        real = (40_000_000).to_bytes(4, "little")
        while (position := data.find(real)) != -1:
            data[position : position + 4] = (10).to_bytes(4, "little")
        response = send(client, bytes(data))
        assert response.status_code in {200, 400, 413}
        if response.status_code == 200:
            assert sum(len(text) for text in response.json()["sources"].values()) <= 10

    @pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["bzip2", "lzma"])
    def test_a_zip_bomb_with_another_compression_method(self, client, method):
        """200 MB of zeros in a few hundred bytes. Python unpacks these methods in one go."""
        data = bytearray(make_zip(("bomb.py", b"\0" * 60_000_000), compression=method))
        real = (60_000_000).to_bytes(4, "little")
        while (position := data.find(real)) != -1:
            data[position : position + 4] = (1000).to_bytes(4, "little")
        tracemalloc.start()
        response = send(client, bytes(data))
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        assert response.status_code == 400
        assert peak < 5_000_000

    def test_too_many_files(self, client):
        assert send(client, make_zip(*[(f"{n}.py", b"") for n in range(501)])).status_code == 413

    def test_a_large_file_inside_is_skipped_and_reported(self, client):
        result = send(client, make_zip(("big.py", b"x = 1\n" * 200_000), ("ok.py", b"eval(input())"))).json()
        assert [(issue["file"], issue["kind"]) for issue in result["errors"]] == [("big.py", "too_large")]
        assert result["summary"]["total"] == 1

    @pytest.mark.parametrize("data", [b"PK\x03\x04 not really", b"", b"plain text"])
    def test_a_damaged_archive(self, client, data):
        response = send(client, data)
        assert response.status_code == 400
        assert response.json()["detail"] == "The archive is damaged or is not a real .zip file."

    def test_dependency_folders_are_left_out(self, client):
        result = send(client, make_zip(("app.py", b""), ("node_modules/x.py", b"eval(input())"), (".git/y.py", b""))).json()
        assert result["files_scanned"] == 1

    def test_nothing_is_written_to_disk(self, client, monkeypatch):
        def forbidden(*_, **__):
            raise AssertionError("the upload was written to disk")

        monkeypatch.setattr(zipfile.ZipFile, "extract", forbidden)
        monkeypatch.setattr(zipfile.ZipFile, "extractall", forbidden)
        monkeypatch.setattr(upload_module, "open", forbidden, raising=False)
        assert send(client, make_zip(("a.py", b"eval(input())"))).status_code == 200

    def test_a_large_upload_stays_in_memory_too(self, client, monkeypatch):
        """Above 1 MB the web framework would normally use a temporary file."""

        def forbidden(*_, **__):
            raise AssertionError("the upload was written to a temporary file")

        monkeypatch.setattr(tempfile.SpooledTemporaryFile, "rollover", forbidden)
        data = make_zip(*[(f"{n}.py", b"# private\n" * 90_000) for n in range(5)], compression=zipfile.ZIP_STORED)
        assert len(data) > 4_000_000
        assert send(client, data).status_code == 200

    def test_two_uploads_with_one_name_are_both_scanned(self, client):
        """Otherwise a clean file could hide a dangerous one."""
        files = [("files", ("app.py", b"eval(input())")), ("files", ("app.py", b"x = 1"))]
        result = client.post("/api/analyze", files=files).json()
        assert result["files_scanned"] == 2
        assert result["summary"]["total"] == 1
        twice = [("files", (f"{n}.zip", make_zip((f"p{n}/a.py", b"eval(input())")))) for n in range(2)]
        assert client.post("/api/analyze", files=twice).json()["summary"]["total"] == 2


class TestSizeLimits:
    def test_an_oversized_upload(self, client):
        response = send(client, b"x" * 10_300_000, "a.py")
        assert response.status_code == 413
        assert response.json()["detail"] == "The upload is larger than 10 MB."

    def test_an_oversized_upload_without_a_declared_length(self, client):
        def body():
            for _ in range(12):
                yield b"x" * 1_000_000

        headers = {"Content-Type": "application/json"}
        response = client.post("/api/analyze/snippet", content=body(), headers=headers)
        assert response.status_code == 413

    def test_a_single_file_over_one_megabyte(self, client):
        assert send(client, b"x" * 1_500_000, "a.py").json()["errors"][0]["kind"] == "too_large"

    def test_a_snippet_over_one_megabyte(self, client):
        assert client.post("/api/analyze/snippet", json={"code": "x" * 1_000_001}).status_code == 422


class TestScriptInOurOwnPages:
    @pytest.fixture
    def page(self, client):
        code = f"import os\nname = \"{EVIL}\"\nos.system('echo {EVIL}' + input())  # {EVIL}\n"
        result = client.post("/api/analyze", files=[("files", (f"{EVIL}.py", code.encode()))], data={"project": EVIL}).json()
        return client.get(f"/api/report/{result['scan_id']}")

    def test_the_report_shows_it_as_text(self, page):
        assert "<script" not in page.text.lower()
        assert "&lt;script&gt;" in page.text

    def test_the_report_may_not_run_scripts_at_all(self, page):
        policy = page.headers["content-security-policy"]
        assert "sandbox" in policy and "default-src 'none'" in policy
        assert "script-src" not in policy

    def test_the_file_name_of_a_download_is_harmless(self, page):
        assert page.headers["content-disposition"] == 'inline; filename="codibis-script-alert-xss-script.html"'

    def test_the_web_app_policy_allows_only_own_scripts(self, client):
        policy = client.get("/").headers["content-security-policy"]
        assert "script-src 'self';" in policy
        assert "object-src 'none'" in policy


class TestNames:
    def test_names_are_cleaned_for_display(self, client):
        result = client.post("/api/analyze/snippet", json={"code": "eval(input())", "filename": "../../\x1b[31m/etc/a.py"}).json()
        assert result["findings"][0]["file"] == "?[31m/etc/a.py"


class TestCrossSite:
    @pytest.mark.parametrize("origin", ["https://evil.example", "null", "http://localhost:9999", "vscode-webview://0a1b2c"])
    def test_other_websites_are_refused(self, client, origin):
        response = client.post("/api/analyze/snippet", json={"code": ""}, headers={"Origin": origin})
        assert response.status_code == 403
        assert "access-control-allow-origin" not in response.headers

    @pytest.mark.parametrize("origin", ["http://localhost", "http://127.0.0.1:5173"])
    def test_our_own_web_app_is_allowed(self, client, origin):
        assert client.post("/api/analyze/snippet", json={"code": ""}, headers={"Origin": origin}).status_code == 200

    def test_the_vs_code_extension_sends_no_origin(self, client):
        assert client.post("/api/analyze/snippet", json={"code": ""}).status_code == 200

    def test_dns_rebinding(self, client):
        """evil.example may point to 127.0.0.1, but the Host header gives it away."""
        assert client.get("/api/rules", headers={"Host": "evil.example"}).status_code == 400


class TestAvailability:
    def test_the_rate_limit(self):
        with TestClient(create_app(Settings(live_scans_per_minute=3)), base_url="http://localhost") as client:
            answers = [client.post("/api/analyze/snippet", json={"code": ""}) for _ in range(4)]
        assert [answer.status_code for answer in answers] == [200, 200, 200, 429]
        assert int(answers[-1].headers["retry-after"]) > 0

    def test_the_rate_limit_comes_before_the_body_is_read(self):
        with TestClient(create_app(Settings(scans_per_minute=1)), base_url="http://localhost") as client:
            assert send(client, b"", "a.py").status_code == 200
            read = []

            def body():
                read.append(1)
                yield b"x"

            response = client.post("/api/analyze", content=body(), headers={"Content-Type": "multipart/form-data; boundary=x"})
            assert response.status_code == 429

    def test_reading_reports_is_limited_too(self):
        with TestClient(create_app(Settings(reads_per_minute=2)), base_url="http://localhost") as client:
            assert [client.get("/api/rules").status_code for _ in range(3)] == [200, 200, 429]
            assert client.get("/api/health").status_code == 200

    @pytest.mark.parametrize(
        "code",
        [
            "eval(input())\n" * 1000,
            "; ".join(["eval(input())"] * 400),
            "".join(f'password{n} = "S3cr3t-{n}-x"\n' for n in range(1200)),
            "import os\n" + "os.system('ping ' + input())\n" * 1000,
        ],
        ids=["many lines", "one long line", "many secrets", "many commands"],
    )
    def test_many_findings_do_not_block_the_server(self, client, code):
        """Building fixes used to cost more with every finding, outside the time limit."""
        started = time.perf_counter()
        assert client.post("/api/analyze/snippet", json={"code": code}).status_code == 200
        assert time.perf_counter() - started < 7

    def test_a_slow_file_is_stopped(self):
        slow = "def f(x):\n" + "    x = x + str(x)\n" * 20_000
        with TestClient(create_app(Settings(snippet_timeout=0.05)), base_url="http://localhost") as client:
            result = client.post("/api/analyze/snippet", json={"code": slow}).json()
        assert result["errors"][0]["kind"] == "timeout"

    def test_old_scans_are_forgotten(self):
        with TestClient(create_app(Settings(stored_scans=2)), base_url="http://localhost") as client:
            ids = [send(client, b"", f"{n}.py").json()["scan_id"] for n in range(3)]
            assert [client.get(f"/api/report/{scan}").status_code for scan in ids] == [404, 200, 200]

    def test_scan_ids_cannot_be_guessed(self, client):
        ids = {send(client, b"", "a.py").json()["scan_id"] for _ in range(5)}
        assert len(ids) == 5 and all(len(scan) >= 20 for scan in ids)


class TestErrors:
    def test_details_stay_on_the_server(self, client, monkeypatch):
        def broken(*_, **__):
            raise RuntimeError("password of the database is hunter2")

        monkeypatch.setattr("api.routes.analyze", broken)
        response = client.post("/api/analyze/snippet", json={"code": ""})
        assert response.status_code == 500
        assert response.json() == {"detail": "Something went wrong on the server."}

    def test_a_secret_is_masked_in_every_output(self, client):
        secret = "S3cr3t-Value-42"
        result = send(client, f'PASSWORD = "{secret}"\n'.encode(), "a.py").json()
        assert secret not in str(result["findings"])
        for report_format in ("html", "json", "sarif"):
            assert secret not in client.get(f"/api/report/{result['scan_id']}", params={"format": report_format}).text

    @pytest.mark.parametrize(
        ("name", "code"),
        [
            ("a.py", 'password = "Zq8#kL\\x6d2Vx9Tq"'),
            ("a.py", 'password = "Zq8#kLm2\\"Vx9Tq"'),
            ("a.py", 'password = "Zq8#kLm2" "Vx9TqAbc7"'),
            ("a.py", 'password = (\n    "Zq8#kLm2"\n    "Vx9TqAbc7"\n)'),
            ("a.py", 'password = """Zq8#kLm2Vx9Tq"""'),
            ("a.py", 'password = "Zq8#kLm2Vx9Tq"  # sca-ignore: CWE-798 old value Zq8#kLm2Vx9Tq'),
            ("a.py", 'password = "Zq8#kLm2Vx9Tq"\nprint("Zq8#kLm2Vx9Tq"); eval(input("Zq8#kLm2Vx9Tq"))'),
            ("a.c", 'const char *password = "Zq8#kL\\x6d2Vx9Tq";'),
            ("a.c", 'const char *password = "Zq8#kLm2" "Vx9TqAbc7";'),
            ("a.c", '#define DB_PASSWORD "Zq8#kLm2" "Vx9TqAbc7"\n'),
        ],
    )
    def test_a_secret_is_masked_however_it_is_written(self, client, name, code):
        result = send(client, code.encode(), name).json()
        assert any(finding["rule_id"] == "ALL-SECRET-001" for finding in result["findings"])
        for report_format in ("html", "json", "sarif"):
            text = client.get(f"/api/report/{result['scan_id']}", params={"format": report_format}).text
            for piece in ("kLm2", "Vx9T", "kL\\x6d", "2Vx9", "AbC7", "Abc7"):
                assert piece not in text, (report_format, piece)

    @pytest.mark.parametrize("line", ["# coding: undefined", "# coding: rot13", "# coding: zip", "# coding: no-such-codec"])
    def test_one_strange_file_does_not_stop_the_scan(self, client, line):
        files = [("files", ("bad.py", line.encode() + b"\n# \xff\n")), ("files", ("ok.py", b"eval(input())"))]
        response = client.post("/api/analyze", files=files)
        assert response.status_code == 200
        assert response.json()["summary"]["total"] == 1

    def test_scanned_code_is_never_run(self, client, tmp_path):
        marker = tmp_path / "ran"
        code = f"open({str(marker)!r}, 'w').close()\nimport os\nos.system('echo ' + input())\n"
        client.post("/api/analyze/snippet", json={"code": code})
        assert not marker.exists()


def test_a_damaged_archive_is_refused_and_never_an_error():
    """A few random bytes of a good archive are changed, many times."""
    dice, outcomes = random.Random(3), set()
    for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        good = make_zip(("a.py", b"x = eval(input())\n" * 30), ("b/c.c", b"int main() { gets(0); }\n" * 20), compression=method)
        for _ in range(1500):
            damaged = bytearray(good)
            for _ in range(dice.randint(1, 4)):
                damaged[dice.randrange(len(damaged))] = dice.randrange(256)
            try:
                upload_module.unpack(bytes(damaged), Settings())
                outcomes.add("read")
            except upload_module.UploadError as problem:
                outcomes.add(str(problem.status))
    assert outcomes <= {"read", "400", "413"}


def test_only_four_scans_run_at_the_same_time(client, monkeypatch):
    running, most, lock = [0], [0], threading.Lock()

    def slow(files, *_, **__):
        with lock:
            running[0] += 1
            most[0] = max(most[0], running[0])
        time.sleep(0.15)
        with lock:
            running[0] -= 1
        return analyze(files)

    monkeypatch.setattr("api.routes.analyze", slow)
    with ThreadPoolExecutor(10) as visitors:
        answers = list(visitors.map(lambda _: client.post("/api/analyze/snippet", json={"code": "x = 1", "filename": "a.py"}), range(10)))
    assert [answer.status_code for answer in answers] == [200] * 10
    assert most[0] == Settings().parallel_scans == 4
