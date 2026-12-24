# Held-out set

22 files with 43 vulnerable places, 10 unclear ones and 54 safe look-alikes. They cover what version 1.1 adds: data that
passes through helper functions, SSRF, open redirects, unsafe XML parsing, freed memory and unchecked numbers in C.

The files and labels were written and committed **before** any of that was built, so the first run shows how the new code
deals with programs it was not made for. They were written by the same AI assistant that then built the new version.
That makes this set less independent than the three blind sets, whose author had never seen the tool.

`first_run.json` keeps the result of the first run. It is never changed.
