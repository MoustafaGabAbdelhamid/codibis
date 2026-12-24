# Real C code

Three measurements on C code that people really use, made on 24 December 2026. In short:

* Codibis finds copies into a buffer without a size check, and formats that come from outside. Published problems of these two kinds were found in 6 of 6 cases.
* Most published memory problems in C are of another kind, a wrong calculation of a size or memory that several functions share. Codibis found **0 of 63** of those.
* On code it had never seen, most of its warnings about freed memory were wrong. General causes were fixed, and there are now 9 instead of 38 of them in 745,615 lines.

The places were written down and the reports were read by Claude, the same AI assistant that wrote parts of Codibis. That counts less than a check by other people.

## 1. 69 published memory problems

From all advisories for packages of PyPI, npm and RubyGems, the memory problems in C code of the package itself were taken, 69 in total.
Not included are C++ code, libraries that a package only carries along, and repairs in which the dangerous place could not be made out.
The dangerous lines were written down from the advisory and the repair.

| | Codibis before the changes | Codibis, first run | Codibis now | Flawfinder 2.0 |
|---|---|---|---|---|
| Set 1: 36 problems in packages from PyPI and npm | 3 | the same scan | 4 | 12 |
| Set 2: 33 problems in packages from RubyGems | 1 | **1** | 2 | 2 |
| All reports in the same 65 files, 73,000 lines | 41 | | 35 | 495 |

| Kind of problem | Found now |
|---|---|
| Copy without a size check | 5 of 5 |
| Format string | 1 of 1 |
| Wrong calculation of a size or an index | 0 of 48 |
| Freed memory, across several functions or the garbage collector of Python and Ruby | 0 of 15 |

Flawfinder finds more of them, because it marks every `memcpy()` and every fixed buffer: it gives 495 reports in these files, Codibis 35.
Set 1 was used to find general causes of misses and wrong reports. The two additional finds came from such causes: both branches of `#if` are
read now (Pillow, CVE-2021-34552), and the format functions of Python and Ruby modules are known (json, CVE-2026-33210).

[tests/real_packages_c/run.py](../../tests/real_packages_c/run.py) repeats this measurement. It downloads the packages, compares their checksums and only reads them.

## 2. Wrong reports: 25 packages Codibis had never seen

1,728 C files with 745,615 lines from 25 PyPI packages. Reports of the C rules:

| Rule | At first contact | Now |
|---|---|---|
| Buffer overflow | 61 | 47 |
| Format string | 35 | 9 |
| Double free | 22 | 5 |
| Use after free | 16 | 4 |
| Improper input validation | 3 | 3 |
| OS command injection | 1 | 1 |
| All | **138** | 69 |

So Codibis now gives about one report per 11,000 lines. The right column is a result after tuning on this code. We read all 24 reports with High confidence that are left, and all 9 about freed memory:

| Reports | What we found |
|---|---|
| High, 8 reports | Right: text of any length goes into a fixed buffer. 7 of them are in demo and test programs of the packages |
| High, 7 reports | Possible only with an extremely long folder name, all in test programs of libuv |
| High, 9 reports | Wrong: the limit is there, but Codibis does not understand it, for example a one-byte index into a table with 256 entries |
| Freed memory, 1 report | Right: uWSGI 2.0.31, `plugins/python/python_plugin.c` line 506 writes a file name to the log after `free()` |
| Freed memory, 8 reports | Wrong: two conditions belong together, and Codibis checks each of them alone |

The other 36 reports, all with Medium confidence, were not checked one by one.

## 3. Freed memory and unchecked numbers: 20 Python packages

This was the first measurement, for the three rules that are new in version 1.1. 388 C files with 336,545 lines were scanned (two files over 1 MB were skipped).
The three rules gave **4 reports. All 4 describe a path that the code really allows.** They are in psutil 7.2.2, in code that is only compiled for the systems named below.
We did not run the four places, because that needs those systems.

| File in psutil 7.2.2 | Rule | Confidence | What the code does |
|---|---|---|---|
| `psutil/arch/windows/cpu.c`, line 357 | Use after free | High | `free(spi)` in line 352, then `spi->ContextSwitches` and `spi->SystemCalls` are read for the result |
| `psutil/arch/windows/proc.c`, line 806 | Double free | Medium | After a buffer that was too small, both buffers are freed and the loop starts again. If the first `malloc()` then fails, the error branch frees the second buffer again |
| `psutil/arch/netbsd/mem.c`, line 107 | Double free | Medium | `free(swdev)` in line 87. If the call after it fails, the error branch frees `swdev` again |
| `psutil/arch/sunos/net.c`, line 562 | Double free | Medium | The buffer is freed at the end of each round of a loop. If the next round fails early, the error branch frees it again |

An earlier state of the rules gave 14 reports on the same code, most of them wrong. So this too is a result **after** tuning on this code. It says nothing about problems that were missed,
and section 2 shows what to expect on other code. The buffer overflow and format rules give 11 more reports here, 2 of them High. Before the changes of section 1 there were 28.

## The packages

* Section 1: named in `tests/real_packages_c/packages.json`, with version and checksum.
* Section 2: M2Crypto 0.51.0, PyAudio 0.2.14, PyNaCl 1.6.2, RPi.GPIO 0.7.1, apsw 3.55.0.0, evdev 2.0.0, gevent 26.9.0, mmh3 5.3.2, mod_wsgi 6.1.2,
  posix_ipc 1.3.2, PyBluez 0.23, pycosat 0.6.6, pylibmc 1.8.0, pylzma 0.6.1, pysha3 1.0.2, pysqlite3 0.6.2, python-prctl 1.8.1, pyxattr 0.9.0,
  pyzmq 27.3.0, scrypt 0.9.4, spidev 3.8, sysv_ipc 1.2.0, uWSGI 2.0.31, uvloop 0.24.0, xxhash 4.1.0. Files that occur twice are counted once.
* Section 3: zstandard 0.26.0, lz4 4.4.5, psutil 7.2.2, ujson 6.1.0, msgpack 1.2.4, regex 2026.12.23, cffi 2.1.1,
  greenlet 3.5.6, simplejson 4.3.0, setproctitle 1.3.8, pycurl 7.49.1, hiredis 3.5.0, Brotli 1.2.1, mysqlclient 2.3.2,
  psycopg2 2.9.13, Pillow 13.0.0, python-ldap 3.4.8, crcmod 1.7, netifaces 0.11.0, pycairo 1.29.2.
