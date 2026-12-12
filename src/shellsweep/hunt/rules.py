"""Rule loading and validation.

Rules live as YAML (or JSON) documents under ``shellsweep/rules``. A rule file
is a mapping with a ``version`` and a ``rules`` list. Each rule describes one
signal and the weight it contributes to a file's score.

Keeping rules out of the Python source means a contributor can add a detection
pattern in a pull request without touching the scoring engine.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .._yaml import safe_load

DEFAULT_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

#: Rule kinds the engine knows how to evaluate. Each one has a matching
#: ``RuleSet.match_*`` evaluator reached from ``score_file``; a type listed here
#: without one would load cleanly and then do nothing on every file.
RULE_TYPES = frozenset({"regex", "entropy", "path"})

#: Regex flags a rule may ask for. Anything else would be ignored by the
#: compiler, so the rule would silently mean something other than it says.
RULE_FLAGS = frozenset("imsx")


class RuleError(ValueError):
    """Raised when a rule document is malformed."""


@dataclass(frozen=True)
class Rule:
    """A single detection rule.

    Attributes:
        id: Stable identifier, unique across all loaded rule files.
        description: Human-readable explanation shown in reports.
        weight: Score contributed when the rule matches.
        type: One of :data:`RULE_TYPES`, selects the evaluator.
        patterns: Regex patterns (for ``type: regex``) or globs (``type: path``).
        tags: Free-form labels used for filtering and grouping.
        file_types: Optional extension filter, e.g. ``["php", "phtml"]``.
        negate: For ``type: path``, invert the glob match.
        threshold: Entropy bits-per-char threshold for ``type: entropy``.
        min_length: Minimum token length for the entropy evaluator.
        flags: Regex flags, given as ``i``, ``m``, ``s`` or ``x``.
        source: Rule file the rule was loaded from, for diagnostics.
    """

    id: str
    description: str
    weight: int
    type: str = "regex"
    patterns: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    file_types: tuple[str, ...] = ()
    negate: bool = False
    threshold: float = 4.5
    min_length: int = 40
    flags: str = ""
    source: str = ""

    def applies_to(self, suffix: str) -> bool:
        """Return True if this rule should be evaluated for ``suffix``.

        ``suffix`` is a lowercase extension without the dot. An empty
        ``file_types`` means the rule applies to every file.
        """
        if not self.file_types:
            return True
        return suffix in self.file_types


def _as_tuple(value: Any, field_name: str, rule_id: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value)
    raise RuleError(f"rule {rule_id!r}: {field_name} must be a string or list of strings")


def _parse_rule(raw: dict[str, Any], source: str) -> Rule:
    if not isinstance(raw, dict):
        raise RuleError(f"{source}: each entry under 'rules' must be a mapping")

    try:
        rule_id = str(raw["id"])
    except KeyError as exc:
        raise RuleError(f"{source}: a rule is missing the required 'id' field") from exc

    rule_type = str(raw.get("type", "regex"))
    if rule_type not in RULE_TYPES:
        raise RuleError(
            f"rule {rule_id!r}: unknown type {rule_type!r} "
            f"(expected one of {', '.join(sorted(RULE_TYPES))})"
        )

    patterns = _as_tuple(raw.get("patterns"), "patterns", rule_id)
    if rule_type in ("regex", "path") and not patterns:
        raise RuleError(f"rule {rule_id!r}: type {rule_type!r} requires at least one pattern")

    try:
        weight = int(raw.get("weight", 0))
    except (TypeError, ValueError) as exc:
        raise RuleError(f"rule {rule_id!r}: weight must be an integer") from exc
    if not 0 <= weight <= 100:
        raise RuleError(f"rule {rule_id!r}: weight must be between 0 and 100")

    flags = str(raw.get("flags", ""))
    unknown_flags = sorted(set(flags.lower()) - RULE_FLAGS)
    if unknown_flags:
        raise RuleError(
            f"rule {rule_id!r}: unknown regex flag(s) {', '.join(unknown_flags)} "
            f"(expected any of {', '.join(sorted(RULE_FLAGS))})"
        )

    negate = raw.get("negate", False)
    if not isinstance(negate, bool):
        raise RuleError(f"rule {rule_id!r}: negate must be true or false")
    if negate and rule_type != "path":
        raise RuleError(f"rule {rule_id!r}: 'negate' only applies to type 'path'")

    try:
        threshold = float(raw.get("threshold", 4.5))
        min_length = int(raw.get("min_length", 40))
    except (TypeError, ValueError) as exc:
        raise RuleError(
            f"rule {rule_id!r}: threshold must be a number and min_length an integer"
        ) from exc
    if not 0.0 <= threshold <= 8.0:
        raise RuleError(f"rule {rule_id!r}: threshold must be between 0 and 8 bits per character")
    if min_length < 1:
        raise RuleError(f"rule {rule_id!r}: min_length must be at least 1")

    return Rule(
        id=rule_id,
        description=str(raw.get("description", rule_id)),
        weight=weight,
        type=rule_type,
        patterns=patterns,
        tags=_as_tuple(raw.get("tags"), "tags", rule_id),
        file_types=tuple(
            t.lower().lstrip(".") for t in _as_tuple(raw.get("file_types"), "file_types", rule_id)
        ),
        negate=negate,
        threshold=threshold,
        min_length=min_length,
        flags=flags,
        source=source,
    )


def load_rule_file(path: Path) -> list[Rule]:
    """Load and validate every rule in a single YAML or JSON file.

    A syntax error in the document is reported as a :class:`RuleError`, the
    same way a bad rule inside it is. ``yaml.YAMLError`` is not a
    ``ValueError``, so letting it escape would print a traceback and break the
    documented exit code 2 for a rule set the operator was told to fix.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise RuleError(f"{path.name}: not valid UTF-8: {exc}") from exc

    try:
        if path.suffix.lower() == ".json":
            document = json.loads(text)
        else:
            document = safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise RuleError(f"{path.name}: not a valid rule document: {exc}") from exc

    if document is None:
        return []
    if not isinstance(document, dict):
        raise RuleError(f"{path.name}: top level document must be a mapping")

    raw_rules = document.get("rules", [])
    if not isinstance(raw_rules, list):
        raise RuleError(f"{path.name}: 'rules' must be a list")

    return [_parse_rule(item, path.name) for item in raw_rules]


def load_rules(directory: Path | str | None = None) -> list[Rule]:
    """Load every rule file in ``directory``.

    Files are read in sorted order so the resulting rule order is stable.
    Duplicate rule ids are rejected: a silent collision would make the score
    depend on file ordering.

    Raises:
        FileNotFoundError: the directory does not exist.
        RuleError: a file is malformed or two files define the same id.
    """
    base = Path(directory) if directory is not None else DEFAULT_RULES_DIR
    if not base.is_dir():
        raise FileNotFoundError(f"rules directory not found: {base}")

    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for path in sorted(base.iterdir()):
        if path.suffix.lower() not in (".yaml", ".yml", ".json") or path.name.startswith("."):
            continue
        for rule in load_rule_file(path):
            if rule.id in seen:
                raise RuleError(
                    f"duplicate rule id {rule.id!r} in {path.name} "
                    f"(already defined in {seen[rule.id]})"
                )
            seen[rule.id] = path.name
            rules.append(rule)
    return rules


def rule_ids(rules: Iterable[Rule]) -> list[str]:
    """Return the ids of ``rules``, used by tests and ``--list-rules``."""
    return [rule.id for rule in rules]


__all__ = [
    "DEFAULT_RULES_DIR",
    "RULE_TYPES",
    "Rule",
    "RuleError",
    "load_rule_file",
    "load_rules",
    "rule_ids",
]
