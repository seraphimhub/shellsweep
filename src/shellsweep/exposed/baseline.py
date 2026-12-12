"""Baseline storage for exposed-path runs.

A nightly check reports the same known exposures every night and gets ignored.
A baseline records what is already known, so ``--diff`` can report only the
paths that appeared since, or that got worse.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path

from .checker import CheckResult, ExposedReport
from .validators import CONFIRMED, LIKELY, POSSIBLE

BASELINE_VERSION = 1

#: Confidence order, so a path that got worse still counts as new.
_CONFIDENCE_RANK = {POSSIBLE: 1, LIKELY: 2, CONFIRMED: 3}


@dataclass(frozen=True)
class Baseline:
    """A previous run: the target it covered and what it found."""

    target: str = ""
    entries: dict[str, str] = field(default_factory=dict)

    @property
    def paths(self) -> set[str]:
        return set(self.entries)


def write_baseline(report: ExposedReport, path: Path | str) -> None:
    """Persist a report as a baseline document."""
    document = {
        "version": BASELINE_VERSION,
        "target": report.target,
        "generated": time.time(),
        "exposed": [
            {"path": result.path, "confidence": result.confidence} for result in report.results
        ],
    }
    Path(path).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path | str) -> Baseline:
    """Read a baseline document back.

    A baseline is JSON that a person may edit by hand and a backup may
    truncate, so every shape error becomes a :class:`ValueError` naming the
    file; the CLI turns that into exit code 2 instead of a traceback.

    Raises:
        OSError: the file could not be read.
        ValueError: the document is not a valid baseline.
    """
    source = Path(path)
    text = source.read_text(encoding="utf-8")
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"baseline is not valid JSON: {exc}") from exc

    if not isinstance(document, dict):
        raise ValueError("baseline top level must be an object")
    items = document.get("exposed", [])
    if not isinstance(items, list):
        raise ValueError("baseline 'exposed' must be a list")

    entries: dict[str, str] = {}
    for index, item in enumerate(items):
        if not isinstance(item, dict) or "path" not in item:
            raise ValueError(f"baseline finding #{index} needs a 'path'")
        confidence = str(item.get("confidence", POSSIBLE))
        if confidence not in _CONFIDENCE_RANK:
            raise ValueError(f"baseline finding #{index} has an unknown confidence")
        entries[str(item["path"]).lower()] = confidence

    return Baseline(target=str(document.get("target", "")), entries=entries)


def filter_new(results: Iterable[CheckResult], baseline: Baseline) -> list[CheckResult]:
    """Return results that are new or stronger than in the baseline."""
    changed: list[CheckResult] = []
    for result in results:
        previous = baseline.entries.get(result.path.lower())
        if previous is None:
            changed.append(result)
            continue
        if _CONFIDENCE_RANK.get(result.confidence, 0) > _CONFIDENCE_RANK.get(previous, 0):
            changed.append(result)
    return changed


def replace_results(report: ExposedReport, results: list[CheckResult]) -> ExposedReport:
    """Return a copy of ``report`` with a different result list."""
    return replace(report, results=results)


__all__ = [
    "BASELINE_VERSION",
    "Baseline",
    "filter_new",
    "load_baseline",
    "replace_results",
    "write_baseline",
]
