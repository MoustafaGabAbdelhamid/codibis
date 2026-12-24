# Real Python code: 114 packages with a published problem

The other test sets were written for testing. This one is code that people really used: Python packages from PyPI for which a security
advisory was published. For each package the version with the problem and the repaired version were scanned on 24 December 2026.

| | Codibis before the fixes | Codibis, first run | Codibis now | Bandit 1.9 |
|---|---|---|---|---|
| Set 1, 57 packages | 24 found | the same scan | 32 | 18 |
| Set 2, 57 packages | 28 found | **33** | 35 | 17 |
| Both sets | 52 found | | 67 (59%) | 35 (31%) |
| Repaired versions where the same rule still reports something in the same file | 30 | | 37 | 27 |

Of the 67 reports, 21 have High confidence, 40 Medium and 6 Low.

**The number to trust most is 33 of 57 (58%).** Set 1 showed which general causes led to misses, and the fixes were written for them.
Set 2 was then scanned once. Afterwards a few more causes were fixed, so the column "now" is a result after tuning on both sets.

| Kind of problem | Found now |
|---|---|
| Insecure deserialization | 14 of 15 |
| SQL injection | 7 of 8 |
| Code injection | 7 of 9 |
| Template injection | 3 of 4 |
| Open redirect | 6 of 9 |
| Command injection | 3 of 5 |
| Path traversal | 19 of 38 |
| Cross-site scripting | 4 of 8 |
| XML external entities | 3 of 8 |
| Server-side request forgery | 1 of 10 |

## What it still misses, and why

* **The value is only a parameter.** In a library, `def read(path): return open(path).read()` is normal. Codibis stays quiet, because it cannot see
  who calls the function. In a package with an advisory exactly this can be the problem. This is most of the missed request forgery and part of the missed path traversal.
  We tried to report such addresses with Low confidence: 7 more packages would be found, for 41 more reports in 624,000 lines of other code
  and two false alarms in the blind sets. We decided against it.
* **The data comes through another file**, or through a library that Codibis does not know.
* **The advisory is about a setting or an old version**, such as an XML parser that is safe since a later version of Python or lxml.

A report in the repaired version is not always a false alarm. Many repairs add a check that Codibis does not know, and often the same file has a
second place that is reported for the same rule.

## Does it report too much?

From every one of the 259 drawn packages, up to 12 random files of the repaired version were scanned, 624,000 lines in total. Codibis gives
462 reports there: 120 High, 306 Medium and 36 Low, less than one per 1,000 lines. Before the fixes there were 442.
Nobody has checked which of these are right.

## How the packages were chosen

1. From all advisories for PyPI packages in the [OSV database](https://osv.dev), a random draw took packages with a problem of a kind Codibis looks for,
   an archive with source code, and a repair that changes at most 260 lines. That gave 259 packages.
2. In 114 of them the problem ends in a call that a rule could name, such as `open()` or `eval()`. The other 145 are left out. There the repair
   adds a header, changes a template, a setting or a list, or is not visible in the Python code. So the numbers above say how often Codibis finds a problem
   **that it could find in principle**, not how many of all published problems it finds.
3. The dangerous lines were written down from the advisory and the repair before Codibis scanned any package. **This was done by Claude, the same
   AI assistant that wrote parts of Codibis**, so the test counts less than one that other people had prepared. Claude also saw the lines of set 2 when marking them, before writing the fixes.
4. A second random draw split the packages into the two sets, evenly for every kind.
5. A problem counts as found when the rule for its kind reports the statement that was written down.

Two things were changed after the first scan of set 1: one wrong line number was corrected (the package was missed before and after), and a template
that the attacker controls counts as found when the rule for templates reports it. That raised the first result from 23 to 24.

[tests/real_packages_python/run.py](../../tests/real_packages_python/run.py) repeats the measurement. It downloads the packages from PyPI, compares their checksums
and only reads them. The places and the first results are in `packages.json` next to it.
