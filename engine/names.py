"""Matching of dotted names such as ``os.system`` or ``*.execute``."""

from __future__ import annotations

from functools import lru_cache
from fnmatch import fnmatchcase


class NamePattern:
    """A dotted name from a rule file.

    * ``os.system``  matches ``os.system`` and ``anything.os.system``
    * ``*.execute``  matches ``execute`` called on any receiver
    * ``sql.*``      matches every member of ``sql``
    * ``open``       matches only the bare name, never ``Image.open``
    """

    __slots__ = ("text", "tail", "_suffix", "_mode")

    def __init__(self, text: str) -> None:
        self.text = text
        self.tail = text.rsplit(".", 1)[-1]
        if text.startswith("*."):
            self._mode, self._suffix = "receiver", text[1:]
        elif "*" in text:
            self._mode, self._suffix = "glob", "*." + text
        elif "." in text:
            self._mode, self._suffix = "dotted", "." + text
        else:
            self._mode, self._suffix = "bare", ""

    def matches(self, name: str) -> bool:
        if self._mode == "receiver":
            return name.endswith(self._suffix) and len(name) > len(self._suffix)
        if self._mode == "glob":
            return fnmatchcase(name, self.text) or fnmatchcase(name, self._suffix)
        if self._mode == "dotted":
            return name == self.text or name.endswith(self._suffix)
        return name == self.text

    def __repr__(self) -> str:
        return f"NamePattern({self.text!r})"


@lru_cache(maxsize=None)
def pattern(text: str) -> NamePattern:
    return NamePattern(text)


def matches_any(name: str, patterns: list[str] | tuple[str, ...]) -> bool:
    return any(pattern(p).matches(name) for p in patterns)
