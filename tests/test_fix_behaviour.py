"""Runs programs before and after their automatic fix.

A rescan proves that a finding is gone. It does not prove that the program
still works, or that the attack has really stopped. So here every strategy is
tested by running programs twice: normal input has to give the same result
before and after, and the attack has to work before and fail after. Only the
three fixes that carry a warning may change something, and then exactly that.
"""

from __future__ import annotations

import json
import os
import pickle
import random
import shutil
import sqlite3
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from engine import analyze, fix_all, fix_finding
from engine.models import STRATEGIES, Language

COVERED: set[str] = set()


def repair(code: str, rule: str, language: Language = Language.PYTHON) -> str:
    """Apply every fix offered for one rule. Each one has to pass its own rescan."""
    path = "app.py" if language is Language.PYTHON else "main.c"
    for _ in range(10):
        found = [f for f in analyze({path: code}).findings if f.rule_id == rule and f.autofix.available]
        if not found:
            break
        outcome = fix_finding(path, code, language, found[0].id)
        assert outcome.status == "verified", outcome.message
        COVERED.add(found[0].autofix.strategy or "")
        code = outcome.code
    left = [f"{f.line}: {f.autofix.note}" for f in analyze({path: code}).findings if f.rule_id == rule]
    assert not left, f"not fixed: {left}\n{code}"
    return code


def page(body: str, imports: str = "") -> str:
    """A small Flask application. ``q`` is what the visitor sends."""
    lines = textwrap.indent(textwrap.dedent(body).strip(), "    ")
    return (
        f"{imports}\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
        f'@app.route("/")\ndef show():\n    q = request.args["q"]\n{lines}\n'
    )


def visit(code: str, q: str) -> tuple[int, str]:
    namespace: dict[str, object] = {"__name__": "app_under_test"}
    exec(compile(code, "app.py", "exec"), namespace)
    app = namespace["app"]
    app.config["PROPAGATE_EXCEPTIONS"] = False
    app.logger.disabled = True
    answer = app.test_client().get("/", query_string={"q": q})
    return answer.status_code, answer.get_data(as_text=True)


@pytest.fixture(autouse=True)
def workplace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
    return tmp_path


# --------------------------------------------------------------------------
# SQL
# --------------------------------------------------------------------------

ROWS = 'return "|".join(f"{row[0]},{row[1]}" for row in rows)'
DB = 'db = sqlite3.connect("users.db")\n'
TEXTS, NUMBERS = ["alice", "bob", "nobody", "100%"], ["1", "2", "77"]
OR_TRUE, OR_ONE = "x' OR '1'='1", "77 OR 1=1"
QUERIES = {
    "f-string": ('rows = db.execute(f"SELECT id, name FROM users WHERE name = \'{q}\'")', TEXTS, OR_TRUE),
    "plus": ('rows = db.execute("SELECT id, name FROM users WHERE name = \'" + q + "\'")', TEXTS, OR_TRUE),
    "percent": ('rows = db.execute("SELECT id, name FROM users WHERE name = \'%s\'" % q)', TEXTS, OR_TRUE),
    "format": ('rows = db.execute("SELECT id, name FROM users WHERE name = \'{}\'".format(q))', TEXTS, OR_TRUE),
    "number": ('rows = db.execute("SELECT id, name FROM users WHERE id = " + q)', NUMBERS, OR_ONE),
    "two steps": ('sql = f"SELECT id, name FROM users WHERE name = \'{q}\'"\nrows = db.execute(sql)', TEXTS, OR_TRUE),
    "used twice": ('sql = f"SELECT id, name FROM users WHERE name = \'{q}\'"\nprint(sql)\nrows = db.execute(sql)', TEXTS, OR_TRUE),
    "in pieces": ('sql = "SELECT id, name FROM users"\nsql += f" WHERE name = \'{q}\'"\nrows = db.execute(sql)', TEXTS, OR_TRUE),
    "like": ('rows = db.execute(f"SELECT id, name FROM users WHERE name LIKE \'%{q}%\'")', ["li", "o", "zz"], "zz' OR 1=1 --"),
    "fixed like": ('rows = db.execute(f"SELECT id, name FROM users WHERE name LIKE \'a%\' AND id = {q}")', NUMBERS, OR_ONE),
    "limit": ('rows = db.execute(f"SELECT id, name FROM users LIMIT {q}")', ["1", "2"], "1 OFFSET 2"),
    "two values": ('rows = db.execute(f"SELECT id, name FROM users WHERE name = \'{q}\' AND name = \'{q}\'")', TEXTS, OR_TRUE),
    "multi-line": ('rows = db.execute(f"""SELECT id, name\n    FROM users\n    WHERE name = \'{q}\'""")', TEXTS, OR_TRUE),
    "request again": ('sql = f"SELECT id, name FROM users WHERE name = \'{request.args[\'q\']}\'"\nrows = db.execute(sql)', TEXTS, OR_TRUE),
    "str()": ('rows = db.execute("SELECT id, name FROM users WHERE id = " + str(q))', NUMBERS, OR_ONE),
}


@pytest.fixture
def database(workplace: Path) -> None:
    with sqlite3.connect("users.db") as db:
        db.execute("CREATE TABLE users (id INTEGER, name TEXT)")
        db.executemany("INSERT INTO users VALUES (?, ?)", [(1, "alice"), (2, "bob"), (3, "hidden")])


@pytest.mark.parametrize("name", QUERIES)
def test_sql_fix_keeps_the_answers_and_stops_the_injection(name: str, database: None) -> None:
    query, normal, attack = QUERIES[name]
    code = page(DB + query + "\n" + ROWS, "import sqlite3")
    fixed = repair(code, "PY-SQLI-001")
    for value in normal:
        assert visit(fixed, value) == visit(code, value), value
    assert "hidden" in visit(code, attack)[1]
    assert "hidden" not in visit(fixed, attack)[1]


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

PAGES = {
    "text": 'return f"<p>Hello {q}</p>"',
    "attribute": "return '<input value=\"' + q + '\">'",
    "part of an address": "return f'<a href=\"/user/{q}\">profile</a>'",
    "two steps": 'body = "<h1>%s</h1>" % q\nreturn "<html>" + body + "</html>"',
    "function called html": 'return f"<p>{q}</p>"\n\n\ndef html(text):\n    return text',
    "class called html": 'return f"<p>{q}</p>"\n\n\nclass html:\n    pass',
    "checked address": "if not q.startswith((\"https://\", \"http://\")):\n    q = \"/\"\nreturn f'<a href=\"{q}\">go</a>'",
}


@pytest.mark.parametrize("name", PAGES)
def test_html_fix_keeps_the_page_and_stops_the_script(name: str) -> None:
    code = page(PAGES[name])
    fixed = repair(code, "PY-XSS-001")
    for value in ["Bob", "https://example.org/a", "x-1"]:
        assert visit(fixed, value) == visit(code, value)
    attack = 'https://x"><script>alert(1)</script>'
    assert "<script>" in visit(code, attack)[1]
    assert "<script>" not in visit(fixed, attack)[1]


def test_template_fix_no_longer_runs_the_input() -> None:
    code = page('return render_template_string("<p>" + q + "</p>")', "from flask import render_template_string")
    fixed = repair(code, "PY-XSS-001")
    assert visit(fixed, "Bob") == visit(code, "Bob")
    assert "49" in visit(code, "{{ 7*7 }}")[1]
    assert "49" not in visit(fixed, "{{ 7*7 }}")[1]


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

COMMANDS = {
    "os.system": ('os.system("python show.py " + q)\nreturn "done"', "import os"),
    "exit code": ('code = os.system("python show.py " + q)\nreturn str(code)', "import os"),
    "failing program": ('os.system(f"python fail.py {q}")\nreturn "done"', "import os"),
    "os.popen": ('return os.popen("python show.py " + q).read()', "import os"),
    "run": ('answer = subprocess.run("python show.py " + q, shell=True, capture_output=True, text=True)\nreturn answer.stdout', "import subprocess"),
    "check_output": ('return subprocess.check_output(f"python show.py --name={q}", shell=True, text=True)', "import subprocess"),
    "two steps": ('command = f"python show.py {q}"\nsubprocess.call(command, shell=True)\nreturn "done"', "import subprocess"),
    "number": (
        'n = int(len(q))\nreturn subprocess.check_output(f"python show.py {n} {q}", shell=True, text=True)',
        "import subprocess",
    ),
}


@pytest.fixture
def programs(workplace: Path) -> None:
    log = "import sys, json\nwith open('log.txt', 'a') as f:\n    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
    Path("show.py").write_text(log + "print('shown', *sys.argv[1:])\n", encoding="utf-8")
    Path("fail.py").write_text(log + "sys.exit(3)\n", encoding="utf-8")


def started(expected: int = 0) -> list[list[str]]:
    """The arguments of every program start since the last call. A program in the background may need a moment."""
    log = Path("log.txt")
    for _ in range(100):
        if not expected or log.exists() and len(log.read_text().splitlines()) >= expected:
            break
        time.sleep(0.05)
    lines = log.read_text().splitlines() if log.exists() else []
    log.unlink(missing_ok=True)
    return [json.loads(line) for line in lines]


@pytest.mark.parametrize("name", COMMANDS)
def test_command_fix_starts_the_same_program_and_only_that(name: str, programs: None) -> None:
    body, imports = COMMANDS[name]
    code = page(body, imports)
    fixed = repair(code, "PY-CMDI-001")
    for value in ["report", "file.txt"]:
        before = visit(code, value), started()
        assert (visit(fixed, value), started()) == before
        assert before[1]
    attack = "x & python show.py injected"
    visit(code, attack)
    assert ["injected"] in started(2)
    visit(fixed, attack)
    calls = started()
    assert ["injected"] not in calls and len(calls) == 1


# --------------------------------------------------------------------------
# Numbers
# --------------------------------------------------------------------------

LIMITS = {
    # name: (body, numbers that must work as before, attack, what the original answers to the attack)
    "position": ('items = ["pen", "book", "lamp"]\nn = int(q)\nreturn {"item": items[n]}', ["0", "2"], "-1", 200),
    "position in two steps": ('items = ["pen", "book"]\nn = int(q)\nname = items[n]\nreturn {"item": name}', ["0", "1"], "-2", 200),
    "loop": ("n = int(q)\nreturn {'sum': sum(1 for _ in range(n))}", ["0", "7"], "2000", 200),
    "repeat": ("n = int(q)\nreturn {'line': '-' * n}", ["0", "7"], "2000", 200),
}


@pytest.mark.parametrize("name", LIMITS)
def test_range_fix_keeps_normal_numbers_and_stops_the_rest(name: str) -> None:
    body, normal, attack, status = LIMITS[name]
    code = page(body)
    fixed = repair(code, "PY-VALID-001")
    for value in normal:
        assert visit(fixed, value) == visit(code, value)
    assert visit(code, attack)[0] == status
    assert visit(fixed, attack) != visit(code, attack)


# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------

FILES = {
    "plus": ('return open("uploads/" + q).read()', ""),
    "os.path.join": ('return open(os.path.join("uploads", q)).read()', "import os"),
    "prefix": ('return open(f"uploads/user_{q}").read()', ""),
    "pathlib": ('return (Path("uploads") / q).read_text()', "from pathlib import Path"),
    "two steps": ('path = "uploads/" + q\nwith open(path) as file:\n    return file.read()', ""),
    "send_file": ('return send_file("uploads/" + q)', "from flask import send_file"),
    "helper name in a class": ('return open("uploads/" + q).read()\n\n\nclass Store:\n    def safe_join(self, name):\n        return name', ""),
}


@pytest.mark.parametrize("name", FILES)
def test_path_fix_opens_the_same_files_but_nothing_outside(name: str, workplace: Path) -> None:
    (workplace / "uploads" / "sub").mkdir(parents=True)
    for place in ("a.txt", "sub/b.txt", "user_a.txt"):
        (workplace / "uploads" / place).write_text(f"content of {place}")
    (workplace / "secret.txt").write_text("hidden")
    body, imports = FILES[name]
    code = page(body, imports).replace("Flask(__name__)", f"Flask(__name__, root_path={str(workplace)!r})")
    fixed = repair(code, "PY-PATH-001")
    values = ["a.txt"] if name == "prefix" else ["a.txt", "sub/b.txt"]
    for value in values:
        assert visit(code, value)[0] == 200
        assert visit(fixed, value) == visit(code, value)
    for attack in ("../secret.txt", str(workplace / "secret.txt")):
        assert "hidden" not in visit(fixed, attack)[1]
    if name != "prefix":
        assert "hidden" in visit(code, "../secret.txt")[1]


def test_send_file_fix_looks_in_the_folder_of_the_application(workplace: Path) -> None:
    """Flask reads relative paths next to the application, not in the current folder."""
    (workplace / "site" / "uploads").mkdir(parents=True)
    (workplace / "site" / "uploads" / "a.txt").write_text("right file")
    code = page('return send_file("uploads/" + q)', "from flask import send_file")
    code = code.replace("Flask(__name__)", f"Flask(__name__, root_path={str(workplace / 'site')!r})")
    assert visit(repair(code, "PY-PATH-001"), "a.txt") == visit(code, "a.txt") == (200, "right file")


# --------------------------------------------------------------------------
# Loaders, eval, hashes, secrets, settings, random numbers
# --------------------------------------------------------------------------


def run(code: str) -> dict[str, object]:
    namespace: dict[str, object] = {"__name__": "program"}
    exec(compile(code, "program.py", "exec"), namespace)
    return namespace


def test_yaml_fix_reads_the_same_data_but_builds_no_objects() -> None:
    code = "import yaml\n\n\ndef read(text):\n    return yaml.load(text, Loader=yaml.UnsafeLoader)\n"
    fixed = repair(code, "PY-DESER-001")
    data = "name: test\nitems: [1, 2.5, true, null]\n"
    assert run(fixed)["read"](data) == run(code)["read"](data)
    attack = "!!python/object/apply:builtins.eval ['40 + 2']"
    assert run(code)["read"](attack) == 42
    with pytest.raises(Exception, match="python/object"):
        run(fixed)["read"](attack)


class _Bomb:
    def __reduce__(self):
        return eval, ("40 + 2",)


def test_pickle_fix_warns_and_no_longer_runs_code() -> None:
    code = "import pickle\nfrom flask import request\n\n\ndef read():\n    return pickle.loads(request.data)\n"
    [finding] = analyze({"app.py": code}).findings
    assert "JSON" in finding.autofix.warning
    fixed = repair(code, "PY-DESER-001")
    for text, data in ((code, pickle.dumps({"a": [1, 2]})), (fixed, b'{"a": [1, 2]}')):
        program = run(text)
        program["request"] = type("Request", (), {"data": data})
        assert program["read"]() == {"a": [1, 2]}
    before, after = run(code), run(fixed)
    before["request"] = after["request"] = type("Request", (), {"data": pickle.dumps(_Bomb())})
    assert before["read"]() == 42  # the code inside the data was run
    with pytest.raises(ValueError):
        after["read"]()


def test_eval_fix_warns_and_reads_only_values() -> None:
    code = page("return str(eval(q))")
    [finding] = [f for f in analyze({"app.py": code}).findings if f.rule_id == "PY-CODEI-001"]
    assert "2*3" in finding.autofix.warning
    fixed = repair(code, "PY-CODEI-001")
    for value in ["42", "[1, 2, 'a']", "{'a': None}"]:
        assert visit(fixed, value) == visit(code, value)
    assert visit(code, "__import__('os').getcwd()")[0] == 200
    assert visit(fixed, "__import__('os').getcwd()")[0] == 500


# Two different blocks with the same MD5 value, published by Wang and others in 2004.
COLLISION = (
    "d131dd02c5e6eec4693d9a0698aff95c2fcab5{}712467eab4004583eb8fb7f8955ad340609f4b30283e4888325{}1415a085125e8f7cdc99fd91dbd{}80373c5b"
    "d8823e3156348f5bae6dacd436c919c6dd53e2{}487da03fd02396306d248cda0e99f33420f577ee8ce54b67080{}80d1ec69821bcb6a8839396f965{}b6ff72a70"
)


def test_hash_fix_warns_and_ends_the_collision() -> None:
    code = "import hashlib\n\n\ndef fingerprint(data):\n    return hashlib.md5(data).hexdigest()\n"
    [finding] = analyze({"app.py": code}).findings
    assert not finding.autofix.available  # without a hint what it protects, this could be a checksum
    code = code.replace("fingerprint", "sign")
    [finding] = analyze({"app.py": code}).findings
    assert "already stored" in finding.autofix.warning
    before, after = run(code)["sign"], run(repair(code, "ALL-CRYPTO-001"))["sign"]
    assert (len(before(b"x")), len(after(b"x"))) == (32, 64)  # other values, as the warning says
    one = bytes.fromhex(COLLISION.format("8", "7", "f2", "b", "a", "2"))
    two = bytes.fromhex(COLLISION.format("0", "f", "72", "3", "2", "a"))
    assert one != two and before(one) == before(two)
    assert after(one) != after(two)


def test_secret_fix_reads_every_secret_from_its_own_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    code = textwrap.dedent(
        '''
        db_prod = {"password": "Pr0dPassw0rd!x"}
        db_test = {"password": "T3stPassw0rd!y"}
        settings = {"mail": {"password": "M4ilPassw0rd!z"}, "queue": {"password": "Qu3uePassw0rd!q"}}


        def login():
            password = "L0ginPassw0rd!a"
            return password


        def backup():
            password = "B4ckupPassw0rd!b"
            return password
        '''
    ).lstrip()
    names = ["DB_PROD_PASSWORD", "DB_TEST_PASSWORD", "SETTINGS_MAIL_PASSWORD", "SETTINGS_QUEUE_PASSWORD", "LOGIN_PASSWORD", "PASSWORD"]
    before, fixed = run(code), repair(code, "ALL-SECRET-001")
    secrets = [before["db_prod"]["password"], before["db_test"]["password"], *[v["password"] for v in before["settings"].values()]]
    for name, secret in zip(names, [*secrets, before["login"](), before["backup"]()]):
        assert f'os.environ["{name}"]' in fixed, fixed
        monkeypatch.setenv(name, secret)
    for secret in [*secrets, before["login"](), before["backup"]()]:  # who reads the file no longer finds them
        assert secret in code and secret not in fixed
    after = run(fixed)
    assert [after[name] for name in ("db_prod", "db_test", "settings")] == [before[n] for n in ("db_prod", "db_test", "settings")]
    assert (after["login"](), after["backup"]()) == (before["login"](), before["backup"]())


class _Requests:
    """Stands in for the requests library. The server "evil" shows a certificate that is not valid."""

    @staticmethod
    def get(url: str, timeout: float, verify: bool = True) -> str:
        if verify and "evil" in url:
            raise OSError("certificate verify failed")
        return f"answer of {url}"


def test_certificate_fix_refuses_the_wrong_server(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "requests", _Requests)
    code = "import requests\n\n\ndef load(url):\n    return requests.get(url, timeout=5, verify=False)\n"
    fixed = repair(code, "PY-TLS-001")
    assert fixed == code.replace("verify=False", "verify=True")
    before, after = run(code)["load"], run(fixed)["load"]
    assert after("https://good.example") == before("https://good.example")
    assert before("https://evil.example") == "answer of https://evil.example"
    with pytest.raises(OSError, match="certificate"):
        after("https://evil.example")


def test_random_fix_draws_from_the_same_values_but_cannot_be_predicted() -> None:
    code = 'import random\n\nletters = "abcdef"\ntoken = "".join(random.choice(letters) for _ in range(40))\npin_code = random.randint(5, 7)\n'
    fixed = repair(code, "PY-RANDOM-001")

    def tokens(text: str) -> list[str]:
        """What an attacker sees who knows the state of the random module."""
        found = []
        for _ in range(2):
            random.seed(7)
            program = run(text)
            assert len(program["token"]) == 40 and set(program["token"]) <= set("abcdef")
            assert program["pin_code"] in {5, 6, 7}
            found.append(program["token"])
        return found

    assert len(set(tokens(code))) == 1
    assert len(set(tokens(fixed))) == 2


@pytest.mark.parametrize(
    "code",
    [
        "import os; x = ast_input = eval(input())\n",
        "x = eval(input())\nimport ast\nprint(ast)\n",
        "import os\nx = eval(input())\n\n\ndef ast():\n    return 1\n",
        '"""Text."""\nx = eval(input())\n',
        "from __future__ import annotations\nx = eval(input())\n",
        "try:\n    x = eval(input())\nexcept KeyError as ast:\n    pass\n",
        "import html as ast\nx = eval(input())\nprint(ast)\n",
    ],
)
def test_added_import_is_there_in_time_and_means_the_module(code: str, monkeypatch: pytest.MonkeyPatch) -> None:
    fixed = repair(code, "PY-CODEI-001")
    monkeypatch.setattr("builtins.input", lambda *_: "[1, 2]")
    assert run(fixed)["x"] == run(code)["x"] == [1, 2]
    monkeypatch.setattr("builtins.input", lambda *_: "__import__('os').getcwd()")
    assert run(code)["x"] == os.getcwd()
    with pytest.raises(ValueError):
        run(fixed)


# --------------------------------------------------------------------------
# Programs that must keep their code: a fix would change or break them
# --------------------------------------------------------------------------

SQL_START = 'from flask import request\n{imports}\n\n\ndef show(db):\n    q = request.args["q"]\n'
REFUSED = {
    "unknown driver": ("PY-SQLI-001", "", 'get_db().execute(f"SELECT 1 FROM t WHERE a = \'{q}\'")', "does not import the database driver"),
    "two drivers": ("PY-SQLI-001", "import psycopg2, sqlite3", 'db.execute(f"SELECT 1 FROM t WHERE a = \'{q}\'")', "several database drivers"),
    "asyncpg": ("PY-SQLI-001", "import asyncpg", 'db.execute(f"SELECT 1 FROM t WHERE a = \'{q}\'")', "$1"),
    "list of ids": ("PY-SQLI-001", "import sqlite3", 'db.execute("SELECT 1 FROM t WHERE id IN (1," + q + ")")', "one placeholder per element"),
    "table name": ("PY-SQLI-001", "import sqlite3", 'db.execute(f"SELECT 1 FROM {q}")', "fixed list"),
    "calculated number": ("PY-SQLI-001", "import sqlite3", 'db.execute(f"SELECT a FROM t GROUP BY a HAVING count(*) > {q}")', "int()"),
    "changed list": (
        "PY-SQLI-001",
        "import sqlite3",
        'a = [q]\nsql = f"SELECT 1 FROM t WHERE a = \'{a[0]}\'"\na[0] = "other"\ndb.execute(sql)',
        "read a second time",
    ),
    "asked twice": ("PY-SQLI-001", "import sqlite3", 'sql = f"SELECT 1 FROM t WHERE a = \'{input()}\'"\nprint(sql)\ndb.execute(sql)', "read a second time"),
    "web address": ("PY-XSS-001", "", "return f'<a href=\"{q}\">go</a>'", "https://"),
    "no quotes": ("PY-XSS-001", "", 'return "<div class=" + q + ">x</div>"', "quotes"),
    "script": ("PY-XSS-001", "", 'return "<script>var x = " + q + ";</script>"', "script"),
    "event": ("PY-XSS-001", "", "return f'<b onclick=\"go({q})\">x</b>'", "script"),
    "json text": ("PY-XSS-001", "import json", 'return json.dumps({"n": q})', "jsonify"),
    "ssh": ("PY-CMDI-001", "import os", 'os.system("ssh admin@server uptime " + q)', "shell again"),
    "sudo sh": ("PY-CMDI-001", "import os", 'os.system("sudo sh -c " + q)', "shell again"),
    "variable first": ("PY-CMDI-001", "import subprocess", 'subprocess.check_output("LANG=C python -V " + q, shell=True)', "environment variable"),
    "shell command": ("PY-CMDI-001", "import subprocess", 'subprocess.check_output("type data.txt " + q, shell=True)', "command of the shell"),
    "getoutput": ("PY-CMDI-001", "import subprocess", 'subprocess.getoutput("python show.py " + q)', "getoutput()"),
    "pipe": ("PY-CMDI-001", "import os", 'os.system("cat log | grep " + q)', "pipes"),
    "windows variable": ("PY-CMDI-001", "import os", 'os.system("python %HOME%/a.py " + q)', "variable of the shell"),
    "own names": ("PY-CODEI-001", "", 'print(eval(q, {"x": 5}))', "its own names"),
}


@pytest.mark.parametrize("name", REFUSED)
def test_no_fix_when_the_program_would_change(name: str) -> None:
    rule, imports, body, reason = REFUSED[name]
    lines = textwrap.indent(body, "    ")
    code = page(body, imports) if rule == "PY-XSS-001" else SQL_START.format(imports=imports) + lines + "\n"
    found = [f for f in analyze({"app.py": code}).findings if f.rule_id == rule]
    assert found, "the problem itself must be reported"
    assert not any(f.autofix.available for f in found)
    assert reason in found[0].autofix.note, found[0].autofix.note


def test_seeded_random_values_stay_repeatable() -> None:
    code = "import random\n\nrandom.seed(42)\ntoken = random.randint(0, 10**9)\n"
    [finding] = analyze({"app.py": code}).findings
    assert not finding.autofix.available and "seed" in finding.autofix.note


def test_fix_all_leaves_fixes_with_a_warning_to_the_developer() -> None:
    code = page("return str(eval(q)) + f'<p>{q}</p>'")
    fixed, outcomes, result = fix_all("app.py", code, Language.PYTHON)
    assert "html.escape" in fixed and "eval(q)" in fixed
    assert [outcome.status for outcome in outcomes] == ["verified"]
    assert [f.rule_id for f in result.findings] == ["PY-CODEI-001"]


# --------------------------------------------------------------------------
# C, where a compiler is installed
# --------------------------------------------------------------------------

HEAD = "#include <stdio.h>\n#include <string.h>\n\n"
C_PROGRAMS = {
    # name: (rule, code, arguments, standard input)
    "gets": (
        "C-BOF-001",
        HEAD + 'int main(void) {\n    char name[32];\n    gets(name);\n    if (strcmp(name, "admin") == 0) puts("welcome");\n    printf("[%s]\\n", name);\n    return 0;\n}\n',
        [],
        "admin\n",
    ),
    "strcpy": ("C-BOF-001", HEAD + 'int main(int argc, char *argv[]) {\n    char b[8];\n    strcpy(b, argv[1]);\n    puts(b);\n    return 0;\n}\n', ["short"], ""),
    "strcat": (
        "C-BOF-001",
        '#include <stdio.h>\n#ifdef _WIN32\n#include <windows.h>\n#endif\nchar *strcat(char *, const char *);\n\nint main(int argc, char *argv[]) {\n    char b[12] = "a-";\n    strcat(b, argv[1]);\n    puts(b);\n    return 0;\n}\n',
        ["short"],
        "",
    ),
    "sprintf": ("C-BOF-001", HEAD + 'int main(int argc, char *argv[]) {\n    char b[16];\n    sprintf(b, "id=%s", argv[1]);\n    puts(b);\n    return 0;\n}\n', ["7"], ""),
    "scanf": ("C-BOF-001", HEAD + 'int main(void) {\n    char word[16];\n    int n = 0;\n    scanf("%d %s", &n, word);\n    printf("%d %s\\n", n, word);\n    return 0;\n}\n', [], "5 apple\n"),
    "memcpy of text": (
        "C-BOF-001",
        HEAD + "int main(int argc, char *argv[]) {\n    char d[8];\n    memcpy(d, argv[1], strlen(argv[1]) + 1);\n    puts(d);\n    return 0;\n}\n",
        ["abc"],
        "",
    ),
    "printf": ("C-FMT-001", HEAD + "int main(int argc, char *argv[]) {\n    printf(argv[1]);\n    return 0;\n}\n", ["plain text"], ""),
    "double free": (
        "C-DFREE-001",
        HEAD + '#include <stdlib.h>\nint main(int argc, char *argv[]) {\n    char *b = malloc(400);\n    snprintf(b, 400, "%s", argv[1]);\n    puts(b);\n    free(b);\n    if (strlen(argv[1]) > 20) {\n        free(b);\n    }\n    return 0;\n}\n',
        ["short"],
        "",
    ),
    "secret": (
        "ALL-SECRET-001",
        HEAD + 'int main(void) {\n    const char *password = "S3cretPassw0rd!";\n    puts(password);\n    return 0;\n}\n',
        [],
        "",
    ),
}


@pytest.mark.parametrize("name", C_PROGRAMS)
def test_c_fix_applies(name: str) -> None:
    rule, code, _, _ = C_PROGRAMS[name]
    assert repair(code, rule, Language.C) != code


@pytest.mark.skipif(shutil.which("gcc") is None, reason="needs gcc")
@pytest.mark.parametrize("name", C_PROGRAMS)
def test_c_fix_keeps_the_output_and_bounds_long_input(name: str, workplace: Path) -> None:
    rule, code, arguments, text = C_PROGRAMS[name]
    fixed = repair(code, rule, Language.C)
    environment = {**os.environ, "PASSWORD": "S3cretPassw0rd!"}

    def build(label: str, source: str, *flags: str) -> str:
        Path(f"{label}.c").write_text(source)
        command = ["gcc", "-std=gnu99", "-w", "-fpermissive", *flags, f"{label}.c", "-o", f"./{label}"]
        subprocess.run(command, check=True, capture_output=True, timeout=60)
        return f"./{label}"

    def start(program: str, args: list[str], given: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([program, *args], input=given, capture_output=True, text=True, env=environment, timeout=5)

    before, after = build("before", code), build("after", fixed, "-fstack-protector-all")
    expected, got = start(before, arguments, text), start(after, arguments, text)
    assert (got.stdout, got.returncode) == (expected.stdout, expected.returncode), got.stderr
    long = "%x%x%n" + "A" * 300
    attack = [long] if arguments else [], f"5 {long}\n" if name == "scanf" else long + "\n"
    if name != "secret":
        broken = start(before, *attack)
        # The original crashes. On Windows, printf() stops at %n instead, after it has printed values from memory.
        leaked = name == "printf" and long not in broken.stdout
        assert broken.returncode != 0 or leaked, broken.stdout
    result = start(after, *attack)
    assert result.returncode == 0, result.stderr  # writing past a buffer would stop the program


C_REFUSED = {
    "used and freed again": ("C-DFREE-001", "int main(void) { char *p = malloc(8); free(p); puts(p); free(p); return 0; }\n"),
    "freed in two branches": ("C-DFREE-001", "int main(int c, char **v) { char *p = malloc(8); if (c > 1) { free(p); } else { free(p); } free(p); return 0; }\n"),
    "two names for one memory": ("C-DFREE-001", "int main(void) { char *p = malloc(8); char *q = p; free(p); free(q); return 0; }\n"),
    "static secret": ("ALL-SECRET-001", 'void f(void) { static const char *password = "S3cretPassw0rd!"; use(password); }\n'),
    "secret in a table": ("ALL-SECRET-001", '#define API_KEY "sk-live-abcdef1234567890"\nstatic const char *creds[] = { API_KEY };\n'),
    "glued text": ("ALL-SECRET-001", 'void f(void) { const char *password = "S3cretPass" "w0rd!"; use(password); }\n'),
    "wide text": ("ALL-SECRET-001", 'void f(void) { const wchar_t *password = L"S3cretPassw0rd!"; use(password); }\n'),
    "open array": ("C-BOF-001", "struct m { int n; char data[1]; };\nvoid f(struct m *p, int argc, char *argv[]) { strcpy(p->data, argv[1]); }\n"),
    "text without its end": ("C-BOF-001", "int main(int argc, char *argv[]) { char d[8]; memcpy(d, argv[1], strlen(argv[1])); puts(d); return 0; }\n"),
    "counting size": ("C-BOF-001", "int main(int argc, char *argv[]) { char d[8]; int n = atoi(argv[1]); memcpy(d, argv[2], n++); return 0; }\n"),
    "gets in a condition": ("C-BOF-001", "int main(void) { char line[80]; while (gets(line)) puts(line); return 0; }\n"),
}


@pytest.mark.parametrize("name", C_REFUSED)
def test_no_c_fix_when_it_would_not_compile_or_lose_data(name: str) -> None:
    rule, code = C_REFUSED[name]
    found = [f for f in analyze({"main.c": code}).findings if f.rule_id == rule]
    assert found, "the problem itself must be reported"
    assert not any(f.autofix.available for f in found), found[0].autofix.after


def test_every_strategy_was_run() -> None:
    """Needs the whole file: each strategy the rules can name has a program above."""
    if len(COVERED) < 5:
        pytest.skip("only a part of this file was run")
    assert STRATEGIES - COVERED == set()
