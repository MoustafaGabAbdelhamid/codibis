"""Turns file bytes into text without ever failing."""

from __future__ import annotations

import codecs
import re

from .models import Language

_COOKIE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)", re.ASCII)
_BOMS = ((codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))


def is_plain_utf8(data: bytes) -> bool:
    """True when the bytes can be written back as UTF-8 without changing anything else."""
    try:
        return data.decode("utf-8").encode("utf-8") == data and not data.startswith(codecs.BOM_UTF8)
    except UnicodeDecodeError:
        return False


def decode(data: bytes | str, language: Language) -> tuple[str, str | None]:
    """Return the text and, if the encoding had to be guessed, a note about it."""
    if isinstance(data, str):
        return data.removeprefix("\ufeff"), None
    for mark, name in _BOMS:
        if data.startswith(mark):
            return data.decode(name, "replace").removeprefix("\ufeff"), None
    try:
        return data.decode("utf-8"), None
    except UnicodeDecodeError:
        pass
    if language is Language.PYTHON:
        for line in data.split(b"\n", 2)[:2]:
            match = _COOKIE.match(line)
            if match:
                try:
                    return data.decode(match.group(1).decode("ascii")), None
                except (LookupError, UnicodeError, ValueError, TypeError):  # unknown or unusable codec
                    break
    return data.decode("cp1252", "replace"), "The file is not valid UTF-8. It was read as Windows-1252."
