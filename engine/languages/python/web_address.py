"""Who decides which server a web address points to?

In ``"https://api.example/users/" + name`` the server is fixed, whatever the
name is. In ``"https://" + name`` or in ``name`` alone, the visitor chooses it.
"""

from __future__ import annotations

import re

from ...flow import SOURCE, Taint
from .values import Value

_SERVER_IS_FIXED = re.compile(r"(?i)([a-z][a-z0-9+.-]*:)?//[^/?#\\]+[/?#]|/[^/\\]|[?#]|[\w.-]+/")


_OWN_ADDRESS = {"request.url", "request.path", "request.full_path"}  # the page that was just asked for


def is_fixed_start(text: str) -> bool:
    """``https://shop.example/`` or ``/start``: what follows cannot change the server."""
    return _SERVER_IS_FIXED.match(text) is not None


def chosen_start(value: Value) -> tuple[Taint, ...]:
    """Origins that can choose the server, or none when the start of the address is fixed."""
    if not value.built:
        return tuple(taint for taint in value.taints if taint.name not in _OWN_ADDRESS)
    if not value.parts:
        return value.lead
    text = ""
    for part in value.parts:
        if part.text is not None:
            text += part.text
            if is_fixed_start(text):
                return ()
        elif any(taint.kind == SOURCE and not taint.local for taint in part.taints):
            return part.taints
        else:
            return ()  # a setting of the program comes first
    return ()
