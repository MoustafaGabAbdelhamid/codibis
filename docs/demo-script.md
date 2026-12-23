# Demo script

About 9 minutes with the slides. It covers all 12 rules and the whole loop: scan, explain, fix, scan again.
Record the same steps once before the presentation, as a backup. Save the video as `docs/demo-recording.mp4`.

## Before you start

* [ ] In the terminal, once per window: `$env:Path = "$PWD\.venv\Scripts;" + $env:Path`, so that `sca` is found
* [ ] `sca serve` is running and <http://127.0.0.1:8000> opens
* [ ] The browser is in light mode, zoom 100%. Try **Large text** on the projector
* [ ] The two zip files are on the desktop: `samples/demo/corner-shop.zip` and `samples/demo/corner-shop-fixed.zip`
* [ ] VS Code has the extension, and `samples/project/vulnerable` is open in it
* [ ] A terminal is open in the project folder
* [ ] Your recording is on a USB stick, in case the network, the projector or the laptop fails

## Steps

| Time | Do | Say |
|---|---|---|
| 0:00 | Slide 2 | Most security holes are written in ordinary lines of code. We catch them while the line is being written, and we help to fix them. |
| 0:30 | Web app, **Choose files**, `corner-shop.zip` | A small shop: a Flask app and a C program for labels. The language is found automatically. Score 0, grade F, 19 problems. |
| 1:15 | Click **SQL Injection**, `app.py:26` | The red line is the attack path. The id comes in on line 24, is passed on in line 25 and reaches the database in line 26. On the right: why this is dangerous, an example attack, and our own line in its safe form. |
| 2:15 | Click **Cross-Site Scripting**, then **Buffer Overflow** in `label_printer.c` | The same view works for C. The tool knows that `typed` holds 16 bytes. |
| 2:45 | Filter **Problem**, go through the list | All 12 rules appear in this one project: SQL injection, command injection in Python and in C, code injection, deserialization, buffer overflow, format string, cross-site scripting, path traversal, hardcoded credentials, weak cryptography, missing input validation. |
| 3:30 | Back to SQL Injection, **Fix it**, read the change, **Apply the fix** | The new file was already scanned before we saw this window. The problem is gone and nothing new appeared. Nothing changes until we agree. |
| 4:00 | **Code Injection**, **Fix it**, show the yellow box, **Keep my code** | Some fixes change what a program accepts. The tool says so and leaves the decision to us. |
| 4:20 | **All problems**, **Fix … in app.py**, **Apply all fixes** | Every change got its own scan. |
| 4:45 | **Upload**, `corner-shop-fixed.zip` | The corrected version: 100 points, grade A. |
| 5:00 | **Report**, **Before and after** | 19 fixed, 0 open, 0 new. The report can be saved as HTML, PDF, JSON or SARIF. |
| 5:30 | **Scan**, **Upload** `samples/python/py-sqli/safe_lookalike.py` | This looks risky but is safe: placeholders, a fixed list, a number. No false alarm. |
| 6:00 | **Close all**, choose **Python**, type the live example below | We only type. The line is marked half a second later. **Fix it**, and the mark disappears. |
| 7:00 | VS Code: hover over line 26, then Ctrl+. and **Apply secure fix** | The same engine inside the editor: squiggles, the attack path, a quick fix, the Problems panel and the score at the bottom. |
| 7:50 | Terminal: the two commands below | The same engine in a build pipeline. Exit code 1 stops the merge, exit code 0 lets it through. |
| 8:20 | Slide with the results | On code we had never seen, 94% of the reports were right and 89% of the problems were found. Then the limits. |

**Live example**

```python
import os
host = input()
os.system("ping " + host)
```

**Terminal** (Windows)

```powershell
sca scan samples\project\vulnerable --brief --fail-on high; $LASTEXITCODE
sca scan samples\project\fixed --brief --fail-on high; $LASTEXITCODE
```

## If something goes wrong

| Problem | Do |
|---|---|
| The page says the backend is not running | Start `sca serve` again. The page comes back by itself, and the code stays |
| VS Code shows no squiggles | Save the file once, or look at the status bar: "offline" means the backend is not running |
| No time left | Skip 5:30 and 7:50 |
| Nothing works | Play your recording |

## Questions to expect

* **Why not use Bandit?** It finds patterns, not data flow. On the same unseen Python files it found 30 of 58 problems with 12 false alarms. Codibis found 50 with 2. Bandit knows more kinds of problems, and we say so.
* **How do you know that a fix is right?** Two ways. The tool scans the changed file again. And our tests run programs before and after each kind of fix: normal input gives the same result, and the attack stops working.
* **What does it miss?** Problems where the data goes through several functions, and kinds of problems that have no rule, such as use after free.
* **Is the tool itself safe?** It never runs the code, writes nothing to disk, listens only on this computer, and scans its own source without a finding.
