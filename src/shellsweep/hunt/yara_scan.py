"""Optional YARA rules as an additional scoring signal.

This module is not imported by the scanner itself. The CLI loads it only when
``--yara-rules`` is given, and a missing ``yara-python`` produces a clear error
instead of a traceback. Rules are compiled from ``*.yar`` / ``*.yara`` files in
one directory; a broken file is named in the error and exits 2.

Meta keys the scanner understands:

* ``weight`` (0-100) or ``severity`` (critical/high/medium/low/info) decides the
  contribution;
* ``description`` becomes the reason shown in the report;
* ``author`` and ``reference`` are carried into the JSON signal.

A rule id is ``yara.<file stem>_<short hash>.<rule name>`` so it cannot collide
with a built-in id, and two files whose stems differ only by punctuation still
get distinct ids.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .heuristics import Signal, excerpt_at

try:
    import yara  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - depends on the extra being installed
    yara = None

RULE_SUFFIXES = (".yar", ".yara")
SEVERITY_WEIGHTS = {
    "critical": 60,
    "high": 45,
    "medium": 25,
    "low": 10,
    "info": 5,
}
DEFAULT_WEIGHT = 20
#: Seconds one rule file may spend matching one scanned file. A pathological
#: user-supplied rule must not hang a scan; on timeout that file's YARA
#: signals for that rule file are skipped, built-in signals still count.
MATCH_TIMEOUT_SECONDS = 10


class YaraRuleError(ValueError):
    """A rule set is unusable: missing extra, bad file, or bad syntax."""


@dataclass(frozen=True)
class _Compiled:
    prefix: str
    rules: Any
    meta: Mapping[str, Mapping[str, Any]]


@dataclass
class YaraRuleSet:
    """Compiled YARA rules, grouped by source file."""

    groups: list[_Compiled] = field(default_factory=list)

    @property
    def rule_count(self) -> int:
        return sum(len(group.meta) for group in self.groups)

    @classmethod
    def from_directory(cls, directory: Path | str) -> YaraRuleSet:
        if yara is None:
            raise YaraRuleError(
                "YARA rules need the optional extra: pip install 'shellsweep[yara]'"
            )
        base = Path(directory)
        if not base.is_dir():
            raise FileNotFoundError(f"YARA rules directory not found: {base}")

        groups: list[_Compiled] = []
        for path in sorted(base.iterdir()):
            if path.suffix.lower() not in RULE_SUFFIXES or path.name.startswith("."):
                continue
            try:
                compiled = yara.compile(filepath=str(path))
            except Exception as exc:  # noqa: BLE001 - yara.Error is not a ValueError
                raise YaraRuleError(f"{path.name}: invalid YARA rule: {exc}") from exc
            stem = re.sub(r"[^A-Za-z0-9_]", "_", path.stem.lower())
            digest = hashlib.sha256(path.name.encode("utf-8")).hexdigest()[:6]
            prefix = f"{stem}_{digest}"
            meta = {rule.identifier: dict(rule.meta) for rule in compiled}
            groups.append(_Compiled(prefix=prefix, rules=compiled, meta=meta))
        return cls(groups=groups)

    def signals(self, data: bytes) -> list[Signal]:
        """Return one signal per matching rule in ``data``.

        Each rule file gets at most :data:`MATCH_TIMEOUT_SECONDS` per file. A
        timeout skips that rule file for this file only; it never aborts the
        scan and never changes a built-in score.
        """
        signals: list[Signal] = []
        text = data[: 16 * 1024].decode("utf-8", errors="replace")
        for group in self.groups:
            try:
                matches = group.rules.match(data=data, timeout=MATCH_TIMEOUT_SECONDS)
            except yara.TimeoutError:
                continue
            for match in matches:
                meta = group.meta.get(match.rule, {})
                first = next(
                    (instance.offset for string in match.strings for instance in string.instances),
                    0,
                )
                line = data.count(b"\n", 0, first) + 1
                signals.append(
                    Signal(
                        rule_id=f"yara.{group.prefix}.{match.rule}",
                        description=str(meta.get("description") or match.rule),
                        weight=_weight(meta),
                        line=line,
                        excerpt=excerpt_at(text, line),
                        author=str(meta.get("author", "")),
                        reference=str(meta.get("reference", "")),
                    )
                )
        return signals


def _weight(meta: Mapping[str, Any]) -> int:
    """Turn a rule's ``weight`` or ``severity`` meta into a score contribution."""
    raw = meta.get("weight")
    if raw is not None:
        try:
            return max(0, min(100, int(raw)))
        except (TypeError, ValueError):
            pass
    severity = str(meta.get("severity", "")).lower()
    return SEVERITY_WEIGHTS.get(severity, DEFAULT_WEIGHT)


__all__ = [
    "DEFAULT_WEIGHT",
    "RULE_SUFFIXES",
    "SEVERITY_WEIGHTS",
    "YaraRuleError",
    "YaraRuleSet",
]
