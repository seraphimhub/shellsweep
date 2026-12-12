"""Safe rendering of text that came from a scanned file.

A file name or an excerpt is attacker-controlled. If it is printed as-is, a
terminal will obey the escape sequences in it: an OSC title change, a cursor
move, or an SGR reset can hide a finding or make output look like another
program wrote it. NUL and other control bytes are just as bad for a log.

Everything that reaches a terminal, a JSON document, or a SARIF file goes
through :func:`sanitize_text` first. It replaces control characters with a
visible ``\\x1b``-style escape and trims long excerpts.
"""

from __future__ import annotations

DEFAULT_EXCERPT_LIMIT = 200

#: Characters below this value are C0 controls. DEL and the C1 block are
#: controls too, so the check covers all three ranges.
_ESCAPE_NAMES = {
    "\t": " ",
    "\n": " ",
}


def _is_control(char: str) -> bool:
    value = ord(char)
    return value < 0x20 or 0x7F <= value <= 0x9F


def sanitize_text(text: str, limit: int | None = DEFAULT_EXCERPT_LIMIT) -> str:
    """Return ``text`` with control characters made visible and length capped.

    Each control character becomes a literal backslash escape (``\\x1b``,
    ``\\x00``, ``\\x9b``), so it prints as ordinary text and cannot reach the
    terminal as a command. Tabs and line breaks become a space, because a
    table row or a log line must stay on one line. Invalid UTF-8 has already
    been replaced when the file was read.

    ``limit`` caps the result near 200 characters by default and appends
    ``...`` when it cuts. Pass ``None`` to keep the full text.
    """
    if not text:
        return ""

    # A lone surrogate cannot be encoded to UTF-8 and would break JSON output;
    # replacing it keeps every later step simple.
    text = text.encode("utf-8", errors="replace").decode("utf-8", errors="replace")

    cleaned = []
    for char in text:
        if char in _ESCAPE_NAMES:
            cleaned.append(_ESCAPE_NAMES[char])
        elif _is_control(char):
            cleaned.append(f"\\x{ord(char):02x}")
        else:
            cleaned.append(char)
    result = "".join(cleaned)

    if limit is not None and len(result) > limit:
        if limit <= 3:
            return result[:limit]
        result = result[: limit - 3].rstrip() + "..."
    return result


def excerpt_bytes(text: str) -> int:
    """Return the byte length of an excerpt before sanitising."""
    return len(text.encode("utf-8", errors="replace"))


__all__ = ["DEFAULT_EXCERPT_LIMIT", "excerpt_bytes", "sanitize_text"]
