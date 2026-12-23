"""Decides whether a named text value looks like a real credential.

Shared by both languages. A finding needs a telling name, a value that is not
an obvious placeholder, and enough randomness. Known key formats count on
their own, whatever the variable is called.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePosixPath

from .models import Confidence, SecretSpec

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_ENV_NAME = re.compile(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)+")
_FILE = re.compile(r"(^[./~\\]|^[A-Za-z]:\\|\.(pem|key|crt|txt|json|ya?ml|ini|cfg|conf|env|toml|py|c|h|html?)$)")
_HEX = re.compile(r"[0-9a-fA-F]{32,}")
_GLUED = ("password", "passwd", "passphrase", "secret", "apikey", "credentials")
_TEST_PARTS = {"test", "tests", "testing", "fixtures"}
_DOTTED = re.compile(r"[a-z_]+\.[a-z_]+|[a-z_]\w*(\.[A-Za-z_]\w*){2,}")  # user.password, django.contrib.auth.hashers.Hasher
_LOGIN = re.compile(r"://(?P<user>[^\s:/@]+):(?P<password>[^\s@/]+)@")
_EXAMPLE_PASSWORDS = {"pass", "password", "passwd", "pwd", "pw", "secret", "example", "changeme", "xxx", "xxxx", "test", "bar"}


@dataclass(frozen=True)
class SecretVerdict:
    confidence: Confidence
    reason: str


@lru_cache(maxsize=256)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def entropy(text: str) -> float:
    """Shannon entropy in bits per character: 0 for "aaaa", about 4 for a random key."""
    if not text:
        return 0.0
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def normalise(name: str) -> str:
    """``dbPassword``, ``DB-PASSWORD`` and ``db_password2`` all become ``db_password``."""
    text = _CAMEL.sub("_", name).lower()
    return re.sub(r"_+", "_", re.sub(r"[^a-z0-9]+", "_", text)).strip("_").rstrip("0123456789").rstrip("_")


def is_credential_name(name: str, spec: SecretSpec) -> bool:
    text = normalise(name)
    if not text or any(_compiled(p).search(text) for p in spec.not_names):
        return False
    padded = f"_{text}_"
    if any(f"_{word}_" in padded for word in spec.names):
        return True
    return any(part.endswith(_GLUED) for part in text.split("_"))


def known_token(value: str, spec: SecretSpec, is_text: bool = False) -> str | None:
    """The name of a real key format in ``value``. ``is_text`` marks documentation, where addresses are examples."""
    for label, pattern in spec.tokens.items():
        if not _compiled(pattern).search(value):
            continue
        login = _LOGIN.search(value) if "://" in value else None
        if login and "connection" in label:
            password = login["password"].lower()
            if is_text or password in _EXAMPLE_PASSWORDS or password == login["user"].lower():
                continue
        return label
    return None


def _character_classes(value: str) -> int:
    tests = (str.islower, str.isupper, str.isdigit, lambda c: not c.isalnum())
    return sum(any(test(char) for char in value) for test in tests)


def _looks_generated(value: str) -> bool:
    return bool(_HEX.fullmatch(value)) or len(value) >= 12 and _character_classes(value) >= 3 and entropy(value) >= 3.0


def judge_secret(
    name: str, value: str, spec: SecretSpec, path: str, form: str = "", is_text: bool = False
) -> SecretVerdict | None:
    """Return how sure we are that ``name = value`` is a credential, or None."""
    token = known_token(value, spec, is_text)
    if token is not None:
        return SecretVerdict(Confidence.HIGH, f"The value has the format of a real secret ({token}).")
    if not is_credential_name(name, spec):
        return _random_key(name, value)
    if any(_compiled(pattern).search(value) for pattern in spec.placeholders):
        return None
    if normalise(value) in {normalise(name), *spec.names} or _ENV_NAME.fullmatch(value) or _FILE.search(value):
        return None
    if _DOTTED.fullmatch(value):
        return None  # the name of a class or a setting
    if form == "compare" and normalise(name).endswith("token") and not _looks_generated(value):
        return None  # a parser asks for the kind of a token: if token == "begin"
    if len(value.split()) >= 3 or value.endswith((":", ": ", "?")) or not value.isprintable():
        return None  # a message or a prompt, not a password

    bits = entropy(value)
    if len(value) < spec.min_length:
        verdict = SecretVerdict(Confidence.LOW, "The name suggests a credential, but the value is very short.")
    elif bits < spec.min_entropy:
        verdict = SecretVerdict(Confidence.LOW, "The name suggests a credential, but the value repeats a few characters.")
    elif _character_classes(value) >= 2:
        verdict = SecretVerdict(
            Confidence.HIGH, f"The name marks a credential and the value looks like one ({bits:.1f} bits per character)."
        )
    else:
        verdict = SecretVerdict(Confidence.MEDIUM, "The name suggests a credential, but the value could be a normal word.")
    parts = PurePosixPath(path.replace("\\", "/")).parts
    if parts and (_TEST_PARTS & set(parts[:-1]) or parts[-1].startswith("test_")):
        return SecretVerdict(Confidence.LOW, "The file looks like a test, where fixed passwords are common.")
    return verdict


def _random_key(name: str, value: str) -> SecretVerdict | None:
    """``pad_key = "9fK2..."``: the name alone proves little, but the value looks generated."""
    if not normalise(name).endswith("key") or len(value) < 16 or not value.isascii() or any(c.isspace() for c in value):
        return None
    generated = _HEX.fullmatch(value) or (_character_classes(value) >= 3 and entropy(value) >= 3.5 and "/" not in value[:1])
    if not generated or _FILE.search(value) or "://" in value:
        return None
    return SecretVerdict(Confidence.MEDIUM, "The name ends with 'key' and the value looks randomly generated.")


def judge_key_bytes(name: str, values: list[int], spec: SecretSpec) -> SecretVerdict | None:
    """A key written as numbers: ``{0x5a, 0x1f, ...}``."""
    text = normalise(name)
    named = is_credential_name(name, spec) or text.endswith(("key", "secret")) or text in {"key", "iv_key"}
    if not named or len(values) < 8 or len(set(values)) < min(6, len(values)):
        return None
    return SecretVerdict(Confidence.HIGH, f"The name marks a key, and {len(values)} fixed bytes are stored in it.")


_HIDDEN = "\ue000"  # private character: marks hidden text until everything has been cut out
_HIDDEN_RUN = re.compile(_HIDDEN + "+")


def mask(value: str) -> str:
    """Enough to recognise a secret, not enough to use it. The length is not shown either."""
    return value[:2] + "********"


def cover(text: str, spans: list[tuple[int, int]]) -> str:
    """Hide the inside of string literals without moving any other character.

    Working on positions also covers escapes, joined literals and literals over
    several lines, where a search for the value would find nothing.
    """
    characters = list(text)
    for start, end in spans:
        shown = 0
        inside = False
        for index in range(start, min(end, len(characters))):
            char = characters[index]
            if char in "\"'" and (index == start or not inside or index == end - 1):
                inside = True
                continue
            if not inside or char in "\r\n":
                continue
            shown += 1
            if shown > 2:
                characters[index] = _HIDDEN
    return "".join(characters)


def reveal_mask(text: str) -> str:
    return _HIDDEN_RUN.sub("********", text)
