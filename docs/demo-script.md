# Demo script

About 10 minutes with the slides. It covers all 18 main rules and the whole loop: scan, explain, fix, scan again.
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
| 0:30 | Web app, **Choose files**, `corner-shop.zip` | A small shop: a Flask app and a C program for labels. The language is found automatically. Score 0, grade F, 25 problems. |
| 1:15 | Click **SQL Injection**, `app.py:28` | The red line is the attack path. The id comes in on line 26, is passed on in line 27 and reaches the database in line 28. On the right: why this is dangerous, an example attack, and our own line in its safe form. |
| 2:15 | Click **Cross-Site Scripting**, then **Buffer Overflow** in `label_printer.c` | The same view works for C. The tool knows that `typed` holds 16 bytes. |
| 2:45 | Click **Server-Side Request Forgery**, `app.py:82` | New in version 1.1. The visitor's address comes in on line 87, is passed to another function on line 81 and is opened in line 82. The path leads through both functions. |
| 3:05 | Click **Use After Free**, `label_printer.c:43` | Also new. The loop frees the job and then reads its next pointer from the freed memory. |
| 3:20 | Filter **Problem**, go through the list | All 18 main rules appear in this one project: injection, deserialization, cross-site scripting, path traversal, SSRF, open redirect, XML entities, buffer overflow, format string, use after free, double free, credentials, weak cryptography and unchecked numbers. |
| 3:45 | Back to SQL Injection, **Fix it**, read the change, **Apply the fix** | The new file was already scanned before we saw this window. The problem is gone and nothing new appeared. Nothing changes until we agree. |
| 4:15 | **Code Injection**, **Fix it**, show the yellow box, **Keep my code** | Some fixes change what a program accepts. The tool says so and leaves the decision to us. |
| 4:35 | **All problems**, **Fix … in app.py**, **Apply all fixes** | Every change got its own scan. |
| 5:00 | **Upload**, `corner-shop-fixed.zip` | The corrected version: 100 points, grade A. |
| 5:15 | **Report**, **Before and after** | 25 fixed, 0 open, 0 new. The report can be saved as HTML, PDF, JSON or SARIF. |
| 5:40 | **Scan**, **Upload** `samples/python/py-sqli/safe_lookalike.py` | This looks risky but is safe: placeholders, a fixed list, a number. No false alarm. |
| 6:10 | **Close all**, choose **Python**, type the live example below | We only type. The line is marked half a second later. **Fix it**, and the mark disappears. |
| 7:10 | VS Code: hover over line 28, then Ctrl+. and **Apply secure fix** | The same engine inside the editor: squiggles, the attack path, a quick fix, the Problems panel and the score at the bottom. |
| 8:00 | Terminal: the first two commands below | The same engine in a build pipeline. Exit code 1 stops the merge, exit code 0 lets it through. |
| 8:20 | Terminal: the baseline commands | New in version 1.1, for projects that already have problems. The 25 known ones are hidden, and only a new one stops the merge. |
| 9:00 | Slide with the results | On code we had never seen, 94% of the reports of version 1.0 were right and 89% of the problems were found. The new rules were also run on 336,000 lines of real C, and found 4 mistakes. Then the limits. |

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

# Only new problems
sca scan samples\project\vulnerable --format json -o before.json
sca scan samples\project\vulnerable --baseline before.json --brief --fail-on high; $LASTEXITCODE
Copy-Item -Recurse samples\project\vulnerable shop
Add-Content shop\app.py "eval(input())"
sca scan shop --baseline before.json --brief --fail-on high; $LASTEXITCODE
```

## If something goes wrong

| Problem | Do |
|---|---|
| The page says the backend is not running | Start `sca serve` again. The page comes back by itself, and the code stays |
| VS Code shows no squiggles | Save the file once, or look at the status bar: "offline" means the backend is not running |
| No time left | Skip 5:40 and 8:20 |
| Nothing works | Play your recording |

## Questions to expect

* **Why not use Bandit?** It finds patterns, not data flow. On the same unseen Python files it found 30 of 58 problems with 12 false alarms. Codibis found 50 with 2. Bandit knows more kinds of problems, and we say so.
* **How do you know that a fix is right?** Two ways. The tool scans the changed file again. And our tests run programs before and after each kind of fix: normal input gives the same result, and the attack stops working.
* **What does it miss?** Problems where the data goes through several files, and kinds of problems that have no rule, such as race conditions and missing login checks.
* **Is the tool itself safe?** It never runs the code, writes nothing to disk, listens only on this computer, and scans its own source without a finding.
