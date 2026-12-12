"""Terminal colour handling.

Colour is enabled only when writing to a terminal and no ``NO_COLOR`` opt-out is
present, so piping output to a file or a log collector produces clean text.
"""

from __future__ import annotations

import os
import sys
from typing import TextIO

from .sanitize import sanitize_text

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BLUE = "\033[34m"
MAGENTA = "\033[35m"
CYAN = "\033[36m"
GREY = "\033[90m"

LEVEL_COLORS = {"high": RED, "medium": YELLOW, "low": CYAN}


def color_enabled(stream: TextIO | None = None) -> bool:
    """Return True when ANSI codes should be emitted for ``stream``."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    target = stream if stream is not None else sys.stdout
    return bool(getattr(target, "isatty", lambda: False)())


def neutralize(text: str, limit: int | None = None) -> str:
    """Return ``text`` safe to print, with control characters made visible.

    Every string that originates in a scanned file goes through this before it
    reaches the terminal. A shell named ``\x1b[2Kclean.php`` shows up as the
    literal text ``\\x1b[2Kclean.php``: the escape is visible, but a terminal
    never acts on it.
    """
    return sanitize_text(text, limit=limit)


class Painter:
    """Wraps strings in ANSI codes, or passes them through untouched."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, *codes: str) -> str:
        if not self.enabled or not codes:
            return text
        return "".join(codes) + text + RESET

    def level(self, level: str) -> str:
        return self(level.upper(), LEVEL_COLORS.get(level, ""), BOLD)


__all__ = [
    "BLUE",
    "BOLD",
    "CYAN",
    "DIM",
    "GREEN",
    "GREY",
    "LEVEL_COLORS",
    "MAGENTA",
    "Painter",
    "RED",
    "RESET",
    "YELLOW",
    "color_enabled",
    "neutralize",
]
