"""Terminal colour handling.

Colour is enabled only when writing to a terminal and no ``NO_COLOR`` opt-out is
present, so piping output to a file or a log collector produces clean text.
"""

from __future__ import annotations

import os
import sys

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


def color_enabled(stream=None) -> bool:
    """Return True when ANSI codes should be emitted for ``stream``."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    target = stream if stream is not None else sys.stdout
    return bool(getattr(target, "isatty", lambda: False)())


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
]
