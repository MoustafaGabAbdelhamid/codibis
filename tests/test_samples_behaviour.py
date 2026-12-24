"""The samples of the newer rules are run, so the labels do not depend on our own opinion.

The C samples are built with AddressSanitizer of gcc, which stops a program at the
first wrong use of memory. The Python samples are attacked through their web pages.
"""

from __future__ import annotations

import http.server
import importlib.util
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from conftest import SAMPLES


def _can_sanitize() -> bool:
    if sys.platform == "win32" or shutil.which("gcc") is None:
        return False
    command = ["gcc", "-fsanitize=address", "-x", "c", "-", "-o", os.devnull]
    return subprocess.run(command, input=b"int main(void) { return 0; }", capture_output=True, check=False).returncode == 0


C_RUNS = {
    # sample: (arguments, standard input, what AddressSanitizer calls the mistake, or nothing)
    "c-uaf/vulnerable.c": ([], "", "heap-use-after-free"),
    "c-uaf/fixed.c": ([], "", ""),
    "c-uaf/safe_lookalike.c": (["title"], "", ""),
    "c-dfree/vulnerable.c": ([], "", "double-free"),
    "c-dfree/fixed.c": ([], "", ""),
    "c-dfree/safe_lookalike.c": (["name"], "", ""),
    "c-valid/vulnerable.c": (["5000", "8"], "1\n", "SEGV|global-buffer-overflow"),
    "c-valid/fixed.c": (["5000", "8"], "1\n", ""),
    "c-valid/safe_lookalike.c": (["5000"], "", ""),
}


@pytest.mark.skipif(not _can_sanitize(), reason="needs gcc with AddressSanitizer")
@pytest.mark.parametrize("name", C_RUNS)
def test_address_sanitizer_agrees_with_the_label(name: str, tmp_path: Path) -> None:
    arguments, text, mistake = C_RUNS[name]
    program = tmp_path / "program"
    source = SAMPLES / "c" / name
    subprocess.run(["gcc", "-g", "-fsanitize=address", "-w", str(source), "-o", str(program)], check=True, timeout=60)
    environment = {**os.environ, "ASAN_OPTIONS": "detect_leaks=0"}
    done = subprocess.run([str(program), *arguments], input=text, capture_output=True, text=True, env=environment, timeout=20, check=False)
    found = "AddressSanitizer" in done.stderr
    assert found == bool(mistake), done.stderr[-2000:]
    if mistake:
        assert any(word in done.stderr for word in mistake.split("|")), done.stderr[-2000:]


def client(sample: str):
    path = SAMPLES / "python" / sample
    spec = importlib.util.spec_from_file_location("sample_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.app.logger.disabled = True
    module.app.config["PROPAGATE_EXCEPTIONS"] = False
    return module.app.test_client()


@pytest.mark.parametrize("target", ["https://evil.example/login", "//evil.example/login"])
def test_only_the_vulnerable_redirect_leaves_the_site(target: str) -> None:
    pages = {"vulnerable.py": 0, "fixed.py": 0}
    for sample in pages:
        app = client(f"py-redir/{sample}")
        answers = [app.post("/login", query_string={"next": target}), app.get("/logout", query_string={"back": target})]
        pages[sample] = sum("evil.example" in answer.headers["Location"] for answer in answers)
    assert pages["vulnerable.py"] >= 1 and pages["fixed.py"] == 0


def test_only_the_vulnerable_preview_reaches_an_internal_server(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("requests")
    asked: list[str] = []

    class Internal(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            asked.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"internal page")

        def log_message(self, *_: object) -> None:
            pass

    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    server = http.server.HTTPServer(("127.0.0.1", 0), Internal)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        address = f"http://127.0.0.1:{server.server_port}/keys"
        assert client("py-ssrf/vulnerable.py").get("/preview", query_string={"url": address}).get_json() == {"length": 13}
        assert asked == ["/keys"]
        assert client("py-ssrf/fixed.py").get("/preview", query_string={"url": address}).status_code == 400
        assert client("py-ssrf/fixed.py").get("/size", query_string={"file": address}).status_code == 500
        assert asked == ["/keys"]
    finally:
        server.shutdown()
        server.server_close()


def test_only_the_vulnerable_import_opens_a_file_for_the_document(tmp_path: Path) -> None:
    etree = pytest.importorskip("lxml.etree")
    secret = tmp_path / "secret.txt"
    secret.write_text("s3cret")
    text = f'<!DOCTYPE o [<!ENTITY x SYSTEM "{secret.as_uri()}">]><o>&x;</o>'.encode()
    assert etree.fromstring(text, etree.XMLParser(resolve_entities=True)).text == "s3cret"
    assert etree.fromstring(text, etree.XMLParser(resolve_entities=False)).text is None
