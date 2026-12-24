# Real C code: 20 Python packages

Version 1.1 finds use after free, double free and unchecked numbers in C. To see how often these rules are wrong in real
programs, the C files (`*.c`) of 20 packages from PyPI were scanned on 24 December 2026. Nobody labelled this code before,
so every report was read by hand, with the source next to it. The reading was done by the same AI assistant that built the rules.

**Result:** 388 C files with 336,545 lines (two files over 1 MB were skipped). The three new rules gave **4 reports. All 4 describe a path that
the code really allows**. They are in psutil 7.2.2, in code that is only compiled for the systems named below.
We did not run the four places, because that needs those systems.

| File in psutil 7.2.2 | Rule | Confidence | What the code does |
|---|---|---|---|
| `psutil/arch/windows/cpu.c`, line 357 | Use after free | High | `free(spi)` in line 352, then `spi->ContextSwitches` and `spi->SystemCalls` are read for the result |
| `psutil/arch/windows/proc.c`, line 806 | Double free | Medium | After a buffer that was too small, both buffers are freed and the loop starts again. If the first `malloc()` then fails, the error branch frees the second buffer again |
| `psutil/arch/netbsd/mem.c`, line 107 | Double free | Medium | `free(swdev)` in line 87. If the call after it fails, the error branch frees `swdev` again |
| `psutil/arch/sunos/net.c`, line 562 | Double free | Medium | The buffer is freed at the end of each round of a loop. If the next round fails early, the error branch frees it again |

An earlier state of the rules gave 14 reports on the same code, most of them wrong. The causes were general (memory from two calls of
the same function counted as one block, `goto` and `continue` were not followed, a macro that returns was not known), and they were fixed.
So the result above is a result **after** tuning on this code, not a first run. It also says nothing about problems that were missed.

Packages: zstandard 0.26.0, lz4 4.4.5, psutil 7.2.2, ujson 6.1.0, msgpack 1.2.4, regex 2026.12.23, cffi 2.1.1,
greenlet 3.5.6, simplejson 4.3.0, setproctitle 1.3.8, pycurl 7.49.1, hiredis 3.5.0, Brotli 1.2.1, mysqlclient 2.3.2,
psycopg2 2.9.13, Pillow 13.0.0, python-ldap 3.4.8, crcmod 1.7, netifaces 0.11.0, pycairo 1.29.2.
