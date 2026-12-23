"""Where in an HTML page a value lands.

``html.escape()`` protects text and quoted attributes. It does not help inside
a script, in an attribute without quotes, or where the value is a whole
address: ``javascript:alert(1)`` contains nothing that needs escaping.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from .values import Part

SAFE_AFTER_ESCAPING = "text"
ADDRESS = "address"  # also the name under which a check such as url.startswith("https://") is remembered
WHY = {
    ADDRESS: "the value is a whole web address, and an address such as javascript:alert(1) runs code without any special character",
    "unquoted": "the attribute has no quotes around the value, so a space is enough to start a new attribute such as onmouseover",
    "tag": "the value is part of the tag itself",
    "script": "the value is part of JavaScript code",
    "style": "the value is part of a style sheet",
}
ADVICE = {
    ADDRESS: "Check that the address starts with https:// before you use it. Escaping does not stop javascript: addresses.",
    "unquoted": "Put quotes around the attribute value first. Without quotes, escaping does not help.",
    "tag": "Do not build tag or attribute names from input. Choose them from a fixed list.",
    "script": "Do not put input into a script. Put it in a quoted data- attribute and read it from there.",
    "style": "Do not put input into a style. Choose the value from a fixed list.",
}

_ADDRESS_ATTRIBUTES = {"href", "src", "action", "formaction", "data", "poster", "background", "xlink:href"}
_TOKEN = re.compile(r"<!--|</?(?P<tag>[a-zA-Z][\w:-]*)|<")
_GAP = re.compile(r"[\s/]*")
_NAME = re.compile(r"[^\s=>\"'/]+")
_EQUALS = re.compile(r"\s*=\s*")
_BARE_VALUE = re.compile(r"[^\s>]*")
_CLOSING = {tag: re.compile(f"</{tag}", re.IGNORECASE) for tag in ("script", "style")}


def _match_end(pattern: re.Pattern[str], text: str, position: int) -> int:
    match = pattern.match(text, position)
    return match.end() if match else position


class _Page:
    """Reads the constant pieces of a page in order and remembers the current place."""

    def __init__(self) -> None:
        self.place = "text"  # text, comment, tag, quoted, unquoted, raw
        self.tag = ""
        self.attribute = ""
        self.quote = ""
        self.started = False  # the attribute value already has some text

    def feed(self, text: str) -> None:
        position = 0
        while position < len(text):
            position = getattr(self, f"_{self.place}")(text, position)

    def _text(self, text: str, position: int) -> int:
        match = _TOKEN.search(text, position)
        if match is None:
            return len(text)
        if match.group() == "<!--":
            self.place = "comment"
        elif match["tag"]:
            self.place, self.tag, self.attribute = "tag", "" if match.group()[1] == "/" else match["tag"].lower(), ""
        return match.end()

    def _comment(self, text: str, position: int) -> int:
        end = text.find("-->", position)
        if end < 0:
            return len(text)
        self.place = "text"
        return end + 3

    def _tag(self, text: str, position: int) -> int:
        position = _match_end(_GAP, text, position)
        if text[position : position + 1] == ">":
            self.place = "raw" if self.tag in _CLOSING else "text"
            return position + 1
        name = _NAME.match(text, position)
        if name is None:
            return position + 1  # a stray quote or equals sign
        self.attribute = name.group().lower()
        equals = _EQUALS.match(text, name.end())
        if equals is None:
            return name.end()
        self.quote, self.started = text[equals.end() : equals.end() + 1], False
        if self.quote in {'"', "'"}:
            self.place = "quoted"
            return equals.end() + 1
        self.place = "unquoted"
        return equals.end()

    def _quoted(self, text: str, position: int) -> int:
        end = text.find(self.quote, position)
        inside = text[position : end if end >= 0 else len(text)]
        self.started = self.started or bool(inside.strip())
        if end < 0:
            return len(text)
        self.place = "tag"
        return end + 1

    def _unquoted(self, text: str, position: int) -> int:
        end = _match_end(_BARE_VALUE, text, position)
        self.started = self.started or end > position
        if end < len(text):
            self.place = "tag"
        return end

    def _raw(self, text: str, position: int) -> int:
        closing = _CLOSING[self.tag].search(text, position)
        if closing is None:
            return len(text)
        self.place = "text"
        return closing.start()

    def value(self) -> str:
        """The kind of place where a value stands now."""
        if self.place in {"text", "comment"}:
            return SAFE_AFTER_ESCAPING
        if self.place == "raw":
            return self.tag
        if self.place == "tag":
            return "tag"
        started, self.started = self.started, True
        if self.attribute.startswith("on") or self.attribute == "srcdoc":
            return "script"
        if self.attribute == "style":
            return "style"
        if self.place == "unquoted":
            return "unquoted"
        return ADDRESS if self.attribute in _ADDRESS_ATTRIBUTES and not started else SAFE_AFTER_ESCAPING


def places(parts: Iterable[Part]) -> list[str]:
    """For every part of a page the place it stands in. Constant text gives ""."""
    page, found = _Page(), []
    for part in parts:
        if part.text is not None:
            page.feed(part.text)
            found.append("")
        else:
            found.append(page.value())
    return found
