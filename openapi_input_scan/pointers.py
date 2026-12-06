"""JSON pointers: rendering for output, parsing of `#/...` references, lookup."""

import re
from typing import Any, Optional, Tuple

Tokens = Tuple[str, ...]
MISSING = object()

_UNSAFE = re.compile("[\\x00-\\x1f\\x7f-\\x9f" + chr(0x2028) + chr(0x2029) + chr(0xD800) + "-" + chr(0xDFFF) + "]")
_PERCENT = re.compile(rb"%([0-9A-Fa-f]{2})")
_INDEX = re.compile(r"0|[1-9][0-9]*")


def esc(text: str) -> str:
    """Make document text safe for one output line: control characters become <U+XXXX>, a space becomes %20."""
    return _UNSAFE.sub(lambda m: "<U+%04X>" % ord(m.group(0)), text).replace(" ", "%20")


def render(tokens: Tokens) -> str:
    """A JSON pointer for output; the whole document is `(root)`."""
    if not tokens:
        return "(root)"
    return "".join("/" + esc(token.replace("~", "~0").replace("/", "~1")) for token in tokens)


def percent_decode(text: str) -> str:
    raw = text.encode("utf-8", "surrogatepass")
    return _PERCENT.sub(lambda m: bytes([int(m.group(1), 16)]), raw).decode("utf-8", "replace")


def fragment_tokens(ref: str) -> Optional[Tokens]:
    """Tokens of an internal `#...` reference, or None when the fragment is not a JSON pointer."""
    fragment = ref[1:]
    if fragment == "":
        return ()
    if not fragment.startswith("/"):
        return None
    return tuple(percent_decode(part).replace("~1", "/").replace("~0", "~") for part in fragment[1:].split("/"))


def lookup(doc: Any, tokens: Tokens) -> Any:
    """The value at `tokens`, or MISSING."""
    current = doc
    for token in tokens:
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list) and _INDEX.fullmatch(token) and int(token) < len(current):
            current = current[int(token)]
        else:
            return MISSING
    return current
