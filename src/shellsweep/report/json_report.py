"""JSON output.

The shape is stable and documented so that a cron job or a log pipeline can
consume it without pinning a minor version.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from .. import __version__


def envelope(tool_command: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Wrap a report payload with tool identity and a timestamp.

    Exposed publicly so the CLI can hand in a payload it has already adjusted
    (for example after applying a baseline diff).
    """
    return {
        "tool": "shellsweep",
        "version": __version__,
        "command": tool_command,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **payload,
    }


def hunt_document(result: Any) -> dict[str, Any]:
    """Build the JSON document for a hunt run."""
    return envelope("hunt", result.as_dict())


def exposed_document(url: str, results: list[Any]) -> dict[str, Any]:
    """Build the JSON document for an exposed check."""
    return envelope(
        "exposed",
        {
            "target": url,
            "checked": len(results),
            "exposed": [item.as_dict() for item in results],
        },
    )


def dumps(document: dict[str, Any], *, indent: int | None = 2) -> str:
    """Serialise a report document."""
    return json.dumps(document, indent=indent, sort_keys=False)


__all__ = ["dumps", "envelope", "exposed_document", "hunt_document"]
