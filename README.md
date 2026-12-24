# Codibis

Codibis finds security problems in Python, C and JavaScript code, explains each one, and offers a fix that it checks with a second scan.
One analysis engine works behind three front ends: a web app, a VS Code extension and a command line tool.
The name joins *code* and *ibis*, the bird of Thoth, the Egyptian god of writing.

![The web app shows how a value from the visitor reaches an SQL query](docs/images/web-finding.png)

* **28 rules**: 25 main rules for 16 kinds of vulnerabilities, plus 3 small hardening notes. All are mapped to CWE and OWASP Top 10:2025.
* **It follows data** from where it comes in to where it does damage, also from one function to another in the same file, and shows that path. Code that checks or escapes its input stays clean.
* **Fixes are checked.** A fix counts only if the problem is gone, nothing new appeared and the file still parses. If a fix changes what your program accepts, you see a warning first.
* **Only what is new.** In an older project, a baseline hides the known problems, so a build fails only for new ones.
* **Live.** The web editor and VS Code mark problems while you type.
* **Your code stays on your computer.** It is read, never run, and never saved to disk.

## Quick start

You need [Python 3.11 or newer](https://www.python.org/downloads/). Nothing else: the web app is already built.

**Windows (PowerShell)**, in the folder of this README:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pip install --no-deps .
.venv\Scripts\sca serve
```

**macOS and Linux:**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install --no-deps .
.venv/bin/sca serve
```

Then open <http://127.0.0.1:8000> and choose **Open the demo project**. Stop the server with Ctrl+C.

## Web app

| Do this | How |
|---|---|
| Scan files | Choose files, or drop files, a folder or a .zip on the page (up to 10 MB) |
| Understand a problem | Click it in the table. The right side shows the attack path, the reason and the fix |
| Fix one problem | **Fix it**, look at the change, **Apply the fix** |
| Fix a whole file | **Fix 7 of 12 in app.py**. Fixes with a warning are left for you to decide |
| Next or previous problem | F8 and Shift+F8 |
| Scan again | Ctrl+Enter |
| Save the result | **Report**: HTML (print it to get a PDF), JSON or SARIF |
| Show your progress | Scan again after fixing, then **Report**, **Before and after** |

**Large text** makes everything bigger for a projector, also inside the report.

## Command line

The command line needs no server. The program is `.venv\Scripts\sca` on Windows and `.venv/bin/sca` elsewhere.
To write only `sca`, run this once in the terminal window:

```powershell
$env:Path = "$PWD\.venv\Scripts;" + $env:Path
```

On macOS and Linux: `source .venv/bin/activate`.

```text
sca scan ./project                                  coloured list of problems
sca scan app.py --brief                             one line per problem
sca scan ./project --format html -o report.html     also: json, sarif
sca scan ./project --fail-on high                   exit code 1 if something is High or Critical
sca scan ./project --baseline before.json           only problems that are not in this older JSON report
sca fix ./project                                   show verified fixes, change nothing
sca fix ./project --write                           apply them
sca compare before.json after.json -o progress.html before and after
sca rules                                           list all rules
```

**Only new problems.** Save a report once with `--format json -o before.json`. With `--baseline before.json`, later scans list and count
only what was added since then. Moved lines still count as known. The note at the end says how many known problems were left out.

Exit codes: 0 is fine, 1 means `--fail-on` found something, 2 is a wrong command or path.

**In a build pipeline** (GitHub Actions):

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
- run: pip install ./codibis          # the folder of this README
- run: sca scan . --fail-on high --format sarif -o codibis.sarif
```

## VS Code extension

```powershell
code --install-extension vscode-extension\codibis-1.1.0.vsix
```

Start the backend with `.venv\Scripts\sca serve` and open a Python, C or JavaScript file. If you want to start it from inside VS Code, put the full path
into the setting `codibis.startCommand`, for example `C:\Codibis\.venv\Scripts\sca.exe serve`. You get squiggles while typing, a hover card with the attack path,
a quick fix (Ctrl+.), entries in the Problems panel and the score in the status bar.
More in [vscode-extension/README.md](vscode-extension/README.md).

![Hover card in VS Code](docs/images/vscode-hover.png)

## What it finds

| Rule | Problem | CWE | Language | Severity | Automatic fix |
|---|---|---|---|---|---|
| PY-SQLI-001 | SQL Injection | 89 | Python | Critical | yes |
| PY-CMDI-001 | OS Command Injection | 78 | Python | Critical | yes |
| PY-CODEI-001 | Code Injection | 94, 95 | Python | Critical | yes, with a warning |
| PY-DESER-001 | Insecure Deserialization | 502 | Python | Critical | yes (pickle: with a warning) |
| C-BOF-001 | Buffer Overflow | 120, 787 | C | Critical | yes |
| C-CMDI-001 | OS Command Injection | 78 | C | Critical | advice only |
| JS-SQLI-001 | SQL Injection | 89 | JavaScript | Critical | yes |
| JS-CMDI-001 | OS Command Injection | 78 | JavaScript | Critical | advice only |
| JS-CODEI-001 | Code Injection | 94, 95 | JavaScript | Critical | yes, with a warning |
| PY-XSS-001 | Cross-Site Scripting | 79 | Python | High | yes |
| PY-SSRF-001 | Server-Side Request Forgery | 918 | Python | High | advice only |
| PY-XXE-001 | XML External Entities | 611 | Python | High | yes |
| PY-PATH-001 | Path Traversal | 22 | Python | High | yes |
| JS-XSS-001 | Cross-Site Scripting | 79 | JavaScript | High | yes |
| JS-PATH-001 | Path Traversal | 22 | JavaScript | High | advice only |
| JS-SSRF-001 | Server-Side Request Forgery | 918 | JavaScript | High | advice only |
| C-FMT-001 | Format String | 134 | C | High | yes |
| C-UAF-001 | Use After Free | 416 | C | High | advice only |
| C-DFREE-001 | Double Free | 415 | C | High | yes |
| C-VALID-001 | Improper Input Validation | 20, 129, 789 | C | High | advice only |
| ALL-SECRET-001 | Hardcoded Credentials | 798 | all | High | yes |
| ALL-CRYPTO-001 | Weak Cryptography | 327, 328 | all | Medium | yes, with a warning |
| PY-REDIR-001 | Open Redirect | 601 | Python | Medium | advice only |
| JS-REDIR-001 | Open Redirect | 601 | JavaScript | Medium | advice only |
| PY-VALID-001 | Improper Input Validation | 20 | Python | Medium | yes, with a warning |
| PY-TLS-001 | TLS certificate check disabled | 295 | Python | Low | yes |
| PY-RANDOM-001 | Predictable random value | 330 | Python | Low | yes |
| PY-DEBUG-001 | Debug mode enabled | 489 | Python | Low | yes |

**JavaScript** means `.js`, `.mjs`, `.cjs` and `.jsx` files: Node.js servers (Express, Koa, the `http` module, AWS Lambda) and code in the browser.
TypeScript, scripts inside HTML files and minified libraries (`.min.js`) are not scanned. Values are followed through callbacks and through calls to functions
and methods of the same file, not from one file to another. Not covered in JavaScript: NoSQL injection, prototype pollution and slow regular expressions.

**Confidence.** High: a known input reaches the dangerous call unprotected, or the call is always unsafe.
Medium: the value is not constant, but its origin is not known. Low: only the pattern matches, or it depends on who calls the function.
One-click fixes are offered only for High.

**Score.** You start with 100 points. A Critical problem costs 25, High 15, Medium 8 and Low 3. A is 90 or more, B 75, C 60, D 40, below that F.

**A false alarm?** Add a comment with the reason. The report lists every line that was hidden this way.

```python
os.system(command)  # sca-ignore: CWE-78 command comes from our own config file
```

## How well it works

**Python and C, version 1.0, on code it had never seen.** 114 files, which a separate AI assistant wrote and labelled without having seen the tool. All numbers are from the first contact with the code:

| Test set | Codibis | Bandit (Python files) | Flawfinder (C files) |
|---|---|---|---|
| Blind set 1 | precision 95.8%, recall 94.4% | 71.8%, 58.9% | 64.3%, 73.5% |
| Blind set 2, harder frameworks | 87.7%, 81.6% | 73.2%, 53.6% | 62.2%, 74.2% |
| Blind set 3, after the improvements | 97.4%, 88.1% | 71.4%, 51.7% | 67.9%, 73.1% |

All three sets together: precision 94.0%, recall 89.2%.

**What version 1.1 added.** Before the new code was written, 22 new files with 43 problems were prepared and locked. On the first run version 1.1
found 41 of them with 3 false alarms, and version 1.0 finds 12 with 3. The same assistant wrote these files and the new code, so this test counts less than the blind sets.
On the blind sets, 7 of the 8 problems that version 1.0 missed in set 3 are now found.

**Real Python packages.** 114 packages from PyPI with a published security problem were scanned, each in the version with the problem and in the repaired one.
In the second half, which was scanned only after the fixes for the first half, Codibis found 33 of 57 problems on the first run and Bandit 17.
Now it finds 67 of all 114, Bandit 35. It misses most problems where the dangerous value is only a parameter of a function: [details](docs/evaluation/real-python-code.md).

**Real C packages.** Of 69 published memory problems in packages from PyPI, npm and RubyGems, Codibis finds 6 and Flawfinder 14, but Flawfinder gives 495 reports in these files and Codibis 35.
The 6 are all the copies without a size check and the one format string problem. The other 63 are wrong size calculations or freed memory shared by several functions, and Codibis finds none of them.
In 745,615 other lines of C from 25 packages it gives 69 reports. We read the 33 with High confidence or about freed memory: 9 are right, 7 need an extremely long folder name, 17 are wrong.
In psutil 7.2.2 four reports about freed memory are real mistakes: [details](docs/evaluation/real-c-code.md).

**Python's standard library.** In 540 files with 278,201 lines (without its tests and IDLE) Codibis gives 9 reports with High and 136 with Medium confidence.

A live scan of an 80-line file takes about 13 ms, a project with 200 files about 0.6 seconds.
All tables, also per rule, are in [docs/evaluation/results.md](docs/evaluation/results.md).

**JavaScript.** Measured in another way, on 214 real npm packages with a published security problem, so the numbers cannot be compared with the table above.
The packages were written by their own authors. An AI assistant (Claude, which also wrote the JavaScript part) marked the dangerous lines from the published advisories before the scan ran.
"Found" means that the right problem is named on the line of the dangerous call. "First contact" is the result on packages that Codibis had never seen.
Between two sets, general causes of the misses were fixed, so the last column shows what those fixes did for packages that are already known:

| Test set | A dangerous call exists | Found at first contact | [njsscan](https://github.com/ajinabraham/njsscan) | Found by this version |
|---|---|---|---|---|
| Set 1, 74 packages, drawn from a list of 480 names | 64 | 46 | 19 (23) | 58 |
| Set 2, 49 packages, drawn from the same list | 45 | 35 | 16 (17) | 38 |
| Set 3, 50 packages, drawn from all npm advisories | 25 | 12 | 5 | 18 |
| Set 4, 41 packages, also from all npm advisories | 20 | 6 | 3 | 11 |
| Repaired version still reported | | 18 of 60 | 4 of 60 | 21 of 60 |

In brackets: every report of the right kind in the same file counts, because njsscan often names an earlier line.
In the other 60 packages no single call is wrong, for example because a check is missing somewhere else. Codibis and njsscan find none of them.
**Expect the numbers of sets 3 and 4 on code that is new to Codibis: about 4 of 10 dangerous calls.** In sets 1 and 2 it was 7 of 10.
What is still missed most often: data that passes through another file, and libraries that Codibis does not know.
Libraries take their data as function parameters. Codibis reports these with Medium confidence and njsscan does not, which explains most of the difference in both directions.
In 6,342 other JavaScript files from npm (web servers, build tools, database drivers) Codibis gives 69 reports, 5 of them with High confidence.
`python tests/real_packages/run.py` repeats the measurement of Codibis. It downloads the packages and only reads them.

## How it works

![Architecture](docs/diagrams/architecture.png)

1. **Parse.** Python with the standard `ast` module, C with our own lexer, JavaScript with [tree-sitter](https://tree-sitter.github.io/). Half-finished code is repaired line by line, so live scans work while you type.
2. **Follow data.** Each variable knows where its value came from, how it was built and which checks it passed. A call to a function of the same file is followed with the values of that call. In C, each pointer also knows whether its memory was freed.
3. **Match rules.** Rules are YAML files in [rules/](rules). They name dangerous calls and the functions that make a value safe.
4. **Explain and fix.** The finding gets its text from the rule. The fix is built from the syntax tree, applied to a copy and scanned again.

| Folder | Content |
|---|---|
| `engine/` | The analysis. `analyze(files, language)` is the only entry point and knows nothing about its clients |
| `rules/` | One YAML file per rule |
| `api/` | FastAPI service for the web app and VS Code |
| `web/` | React web app with the Monaco editor. `web/dist` is the finished build |
| `vscode-extension/` | VS Code extension and the finished `.vsix` |
| `cli/` | The `sca` command |
| `report/` | HTML, JSON and SARIF reports |
| `samples/` | Vulnerable, fixed and safe look-alike code for every rule. **Insecure on purpose, do not run it** |
| `tests/` | Tests, expected results, the blind test sets and the list of npm packages |
| `docs/` | Report, slides, demo script, checklists, evaluation, and two videos: [demo-video.mp4](docs/demo-video.mp4) (3 minutes) and [demo-reel.mp4](docs/demo-reel.mp4) (1 minute, vertical) |

### Add a rule

1. Copy the closest file in `rules/` and name it after the new id: `PY-LDAP-001` belongs in `py-ldap.yaml`.
2. Fill in `sinks` (dangerous calls), `sanitizers` (what makes a value safe) and the texts. A mistake in the file stops the tool with a clear message.
3. Add `vulnerable`, `fixed` and `safe_lookalike` samples in `samples/`, and the expected lines in `tests/expected/`.
4. Run the tests. They fail if a sample is missing.

No Python code is needed unless the rule needs a new kind of check or an automatic fix.

## Tests

```powershell
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
.venv\Scripts\python tests\evaluate.py --write
```

The evaluation takes about a minute. `tests/test_fix_behaviour.py` runs small programs before and after their automatic fix:
normal input must give the same result, and the attack must work before and fail after. For C this needs `gcc`; without it these tests are skipped. The same check for JavaScript, `tests/test_javascript_behaviour.py`, needs Node.js.
`tests/test_samples_behaviour.py` attacks the samples of the new rules and runs the C samples with AddressSanitizer, so their labels are not only our opinion.
`python tests/fuzz.py cuts` and `python tests/fuzz.py random` try to make the engine stumble with broken and random files.

The web app and the extension need [Node.js 22](https://nodejs.org/):

```powershell
cd web
npm ci
npm run build
npm run e2e

cd ..\vscode-extension
npm ci
npm test
npm run package
```

`npm run e2e` starts the real server and an installed Edge or Chrome. If the Python environment is not in `.venv`, set `CODIBIS_PYTHON`.

## Security of the tool itself

The server listens only on your own computer and answers only its own page (and port 5173, where the web app runs during development). Uploads are limited (10 MB, 50 MB unpacked,
500 files), archives with odd paths, links or passwords are refused, every file has a time limit, and nothing is written to disk.
Reports contain no scripts, and secrets in scanned code are hidden in reports and in the terminal.
Codibis scans its own code without a finding.

**Do not open the server to a network.** It has no login. That is why `sca serve --host` with another address also needs `--allow-network`.

## Limits

* Data is followed inside one file, through at most 5 calls. A problem spread over several files can be missed, or is reported with Medium confidence.
* Use after free is followed through local variables, fields and functions of the same file, not through lists of pointers or other files.
* C-VALID-001 looks for an upper limit. A missing check for negative numbers alone is not reported.
* A function that only hands its parameter on, such as `def load(url): return requests.get(url)`, is not reported when nothing in the file calls it with input.
* Code that builds names while it runs (`getattr`, reflection) cannot be followed.
* In C, the size of a buffer behind a pointer is not known, and wrong calculations of a size or an index are not looked for. Most published memory problems in C packages are of this kind.
* A check that Codibis does not know can cause a false alarm. Use `sca-ignore` for it.
* Not covered: other languages, race conditions, missing login checks and mistakes in the design of a program.
* No findings does not mean that the code is secure.

## If something does not work

| Problem | Solution |
|---|---|
| `python` is not found | Install Python and tick "Add python.exe to PATH", or use `py` instead of `python` |
| `sca` is not found | Use `.venv\Scripts\sca`, or see "Command line" above |
| Port 8000 is in use | `sca serve --port 8010`, and change `codibis.backendUrl` in VS Code |
| "The backend is not running" | Start `sca serve` again. The page connects by itself |
| VS Code shows "Codibis offline" | Start `sca serve`, or choose **Start backend** in the message |

## Licence

MIT, see [LICENSE](LICENSE). The Atkinson Hyperlegible fonts have their own licence in [report/assets/FONT-LICENSE.txt](report/assets/FONT-LICENSE.txt).
