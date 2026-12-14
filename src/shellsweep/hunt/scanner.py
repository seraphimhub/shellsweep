"""The hunt scanner: walk a web root, score every file, report the suspects.

Scoring model
-------------

Every signal contributes weight. Signals are grouped so that one weak match
never convicts a file:

* ``content`` - regex rules from ``rules/*.yaml``.
* ``heuristic`` - taint flow, obfuscation, entropy.
* ``context`` - location, filename, permissions, magic bytes.

Signals on the same line from the same rule family are one piece of evidence:
the heaviest counts completely and the rest add 25% (see :func:`combine`). A
finding built only from ``context`` signals is capped at medium. The total is
capped at 100. Levels:

===========  =====
Score        Level
===========  =====
0            clean (not reported)
1 - 24       low
25 - 59      medium
60 - 100     high
===========  =====

A single rule id only counts once per file, which stops a file that repeats one
suspicious call forty times from outranking a file with five distinct problems.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import archives as archives_mod
from . import context as context_mod
from . import heuristics as heur
from .rules import Rule, RuleError, load_rules
from .walker import BINARY_EXTENSIONS, FileEntry, Walker, WalkStats

LEVEL_LOW = "low"
LEVEL_MEDIUM = "medium"
LEVEL_HIGH = "high"

#: An optional extra-scanner hook. The core never imports an optional library;
#: the CLI passes a callback when ``--yara-rules`` is used. The argument is the
#: file's readable content (the head window for media and archives).
ExtraSignals = Callable[[bytes], list[heur.Signal]]

SCORE_MAX = 100
THRESHOLD_MEDIUM = 25
THRESHOLD_HIGH = 60

#: Files smaller than this are still read, but the entropy check needs volume
#: to be meaningful, so it is skipped below this size.
MIN_SIZE_FOR_ENTROPY = 1024

#: How many leading bytes the magic-byte check needs. The first block of a
#: file is enough to identify every signature the loader knows.
HEAD_BYTES = 512

#: How many bytes to read from each edge of a media or archive file when
#: looking for an embedded payload. Payloads are appended right after the
#: header or at the end of the file, so a few kilobytes on both sides is
#: generous; reading the middle would only add I/O on large assets.
MAGIC_WINDOW = 8192

#: Suffixes that hold PHP source. Their comments are blanked before the rules
#: run, so a docblock that quotes ``system($_GET['cmd'])`` cannot score a file.
PHP_SOURCE_SUFFIXES = frozenset(
    {"php", "php3", "php4", "php5", "php7", "php8", "phtml", "phar", "pht", "inc", "module"}
)

_FLAG_MAP = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}


@dataclass
class Finding:
    """One suspicious file and the evidence against it."""

    path: str
    score: int
    level: str
    reasons: list[heur.Signal] = field(default_factory=list)
    size: int = 0
    mtime: float = 0.0
    context_only: bool = False
    active: bool = False
    access: dict[str, object] | None = None

    def as_dict(self) -> dict[str, object]:
        """Serialise to a plain dict for JSON and SARIF reporters."""
        payload: dict[str, object] = {
            "path": self.path,
            "score": self.score,
            "level": self.level,
            "size": self.size,
            "mtime": self.mtime,
            "context_only": self.context_only,
            "active": self.active,
            "reasons": [reason.as_dict() for reason in self.reasons],
        }
        if self.access is not None:
            payload["access"] = self.access
        return payload

    @property
    def rule_ids(self) -> list[str]:
        return sorted({reason.rule_id for reason in self.reasons})

    @property
    def summary(self) -> str:
        """A one-line description of the strongest reason, for table output."""
        if not self.reasons:
            return ""
        top = max(self.reasons, key=lambda reason: reason.weight)
        extra = len(self.reasons) - 1
        if extra:
            return f"{top.description} (+{extra} more)"
        return top.description


@dataclass
class ScanResult:
    """Everything a scan produced."""

    root: str
    findings: list[Finding]
    rules_loaded: int
    stats: WalkStats
    duration: float
    errors: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        tally = {LEVEL_HIGH: 0, LEVEL_MEDIUM: 0, LEVEL_LOW: 0}
        for finding in self.findings:
            tally[finding.level] = tally.get(finding.level, 0) + 1
        return tally

    def as_dict(self) -> dict[str, object]:
        return {
            "root": self.root,
            "scanned": self.stats.scanned,
            "rules_loaded": self.rules_loaded,
            "duration_seconds": round(self.duration, 3),
            "counts": self.counts,
            # The table's closing summary tells the operator to "use --json for
            # detail" about unreadable paths, so the detail has to be here. The
            # exposed report already ships its errors; this one fell behind.
            "errors": list(self.errors),
            "findings": [finding.as_dict() for finding in self.findings],
        }


def level_for_score(score: int) -> str:
    """Map a numeric score to a level name."""
    if score >= THRESHOLD_HIGH:
        return LEVEL_HIGH
    if score >= THRESHOLD_MEDIUM:
        return LEVEL_MEDIUM
    return LEVEL_LOW


def _compile(rule: Rule) -> list[re.Pattern[str]]:
    """Compile a regex rule's patterns, raising RuleError on bad syntax."""
    flags = 0
    for letter in rule.flags.lower():
        flags |= _FLAG_MAP.get(letter, 0)
    compiled: list[re.Pattern[str]] = []
    for pattern in rule.patterns:
        try:
            compiled.append(re.compile(pattern, flags))
        except re.error as exc:
            raise RuleError(f"rule {rule.id!r}: invalid regex {pattern!r}: {exc}") from exc
    return compiled


class RuleSet:
    """Compiled rules, indexed by the file types they apply to."""

    def __init__(self, rules: Sequence[Rule]) -> None:
        self.rules: list[Rule] = list(rules)
        self._compiled: dict[str, list[re.Pattern[str]]] = {
            rule.id: _compile(rule) for rule in self.rules if rule.type == "regex"
        }
        self._path_globs: dict[str, list[re.Pattern[str]]] = {
            rule.id: [self._glob_to_regex(pattern) for pattern in rule.patterns]
            for rule in self.rules
            if rule.type == "path"
        }

    @staticmethod
    def _glob_to_regex(pattern: str) -> re.Pattern[str]:
        """Translate a shell-style glob containing ``**`` into a regex.

        ``fnmatch`` does not treat ``**`` as "any directory depth", so the
        translation is done by hand.
        """
        out = []
        index = 0
        while index < len(pattern):
            char = pattern[index]
            if pattern.startswith("**/", index):
                out.append("(?:.*/)?")
                index += 3
                continue
            if pattern.startswith("**", index):
                out.append(".*")
                index += 2
                continue
            if char == "*":
                out.append("[^/]*")
            elif char == "?":
                out.append("[^/]")
            else:
                out.append(re.escape(char))
            index += 1
        return re.compile("^" + "".join(out) + "$", re.IGNORECASE)

    @classmethod
    def from_directory(cls, directory: Path | str | None = None) -> RuleSet:
        return cls(load_rules(directory))

    def applicable(self, suffix: str) -> Iterable[Rule]:
        for rule in self.rules:
            if rule.type in ("regex", "path", "entropy") and rule.applies_to(suffix):
                yield rule

    def match_regex(self, rule: Rule, text: str, relative: str) -> list[heur.Signal]:
        """Evaluate a regex rule against a file's text."""
        signals: list[heur.Signal] = []
        for pattern in self._compiled.get(rule.id, []):
            match = pattern.search(text)
            if not match:
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            signals.append(
                heur.Signal(
                    rule_id=rule.id,
                    description=rule.description,
                    weight=rule.weight,
                    line=line_no,
                    excerpt=heur.excerpt_at(text, line_no),
                )
            )
            # One hit per rule per file keeps the score interpretable.
            break
        return signals

    def match_path(self, rule: Rule, relative: str) -> list[heur.Signal]:
        """Evaluate a path-glob rule against a file's relative path."""
        haystack = relative.replace("\\", "/")
        hit = any(glob.match(haystack) for glob in self._path_globs.get(rule.id, []))
        if rule.negate:
            hit = not hit
        if not hit:
            return []
        return [
            heur.Signal(
                rule_id=rule.id,
                description=rule.description,
                weight=rule.weight,
                line=0,
                excerpt=haystack,
            )
        ]

    def match_entropy(self, rule: Rule, text: str) -> list[heur.Signal]:
        """Evaluate an entropy rule: the highest-entropy long token in a file.

        ``threshold`` is in bits per character and ``min_length`` is the
        shortest token considered. A rule that sets neither falls back to the
        defaults a contributor would expect from the entropy heuristic.
        """
        score, token = heur.max_token_entropy(text, min_length=rule.min_length)
        if not token or score < rule.threshold:
            return []
        line_no = text.count("\n", 0, text.find(token)) + 1
        return [
            heur.Signal(
                rule_id=rule.id,
                description=rule.description,
                weight=rule.weight,
                line=line_no,
                excerpt=f"{score:.2f} bits/char over {len(token)} chars",
            )
        ]


def _read_bytes(path: Path, max_bytes: int) -> bytes | None:
    """Read at most ``max_bytes`` from one file, or None when it cannot be read.

    The decoded text and the magic-byte head come from this one read. Opening
    the file a second time for its first 512 bytes did the same I/O twice and
    added a second failure path to keep consistent.
    """
    try:
        with path.open("rb") as handle:
            return handle.read(max_bytes)
    except OSError:
        return None


def _read_media(path: Path, size: int) -> tuple[bytes, str] | None:
    """Read the readable edges of a media or archive file.

    Returns ``(head, text)`` where ``head`` is the leading window used for the
    magic-byte checks and ``text`` is both windows decoded for the embedded
    source check. Returns None when the file cannot be read.

    Both edges are read on purpose. Only the head used to be, and a shell
    appended after the image data - the usual way to hide one in a real photo -
    sits at the end of the file, past the first window. The middle holds pixel
    or compressed data, carries no evidence, and stays unread.
    """
    try:
        with path.open("rb") as handle:
            head = handle.read(MAGIC_WINDOW)
            tail = b""
            if size > 2 * MAGIC_WINDOW:
                handle.seek(size - MAGIC_WINDOW)
                tail = handle.read(MAGIC_WINDOW)
    except OSError:
        return None

    text = head.decode("utf-8", errors="replace")
    if tail:
        # The newline keeps the two windows from forming one token, so a
        # high-entropy boundary cannot look like a payload.
        text = text + "\n" + tail.decode("utf-8", errors="replace")
    return head, text


def _embedded_php_block(text: str) -> tuple[str, int] | None:
    """Return the embedded PHP block and the lines before it, or None.

    The block starts at the first PHP open tag and ends at ``?>`` or at the end
    of the file. The second item is a 0-based line offset, so a signal reported
    against the block can be moved back to the line it came from in the real
    file.
    """
    lowered = text.lower()
    start = lowered.find("<?php")
    if start < 0:
        start = lowered.find("<?=")
    if start < 0:
        return None
    end = lowered.find("?>", start)
    block = text[start : end + 2] if end >= 0 else text[start:]
    return block, text.count("\n", 0, start)


def _shift_lines(signals: Sequence[heur.Signal], offset: int) -> list[heur.Signal]:
    """Move block-relative line numbers back onto the original file."""
    if not offset:
        return list(signals)
    return [
        replace(
            signal,
            line=signal.line + offset if signal.line else 0,
            source_line=signal.source_line + offset if signal.source_line else 0,
        )
        for signal in signals
    ]


def _embedded_php_signals(text: str, ruleset: RuleSet, relative: str) -> list[heur.Signal]:
    """Score the PHP block hidden behind an image header.

    A polyglot file used to stop at ``context.polyglot``: the header proved the
    file was built to pass a format check, but the payload itself was never
    read. The payload is the dangerous part, so the block is run through the
    PHP rules and the PHP heuristics exactly as a ``.php`` file would be. Line
    numbers are shifted back to the position in the real file.
    """
    found = _embedded_php_block(text)
    if found is None:
        return []
    block, offset = found
    code = heur.mask_php_comments(block)
    signals: list[heur.Signal] = []
    for rule in ruleset.applicable("php"):
        if rule.type == "regex":
            signals.extend(ruleset.match_regex(rule, code, relative))
        elif rule.type == "entropy":
            signals.extend(ruleset.match_entropy(rule, code))
    signals.extend(heur.detect_taint_flow(code))
    signals.extend(heur.detect_obfuscation(code))
    return _shift_lines(signals, offset)


def score_file(
    entry: FileEntry,
    text: str,
    head: bytes,
    ruleset: RuleSet,
    *,
    enable_context: bool = True,
    now: float | None = None,
) -> list[heur.Signal]:
    """Collect every signal for one file. Returns an empty list when clean.

    Media and archive files take a different route. Running source-code rules
    and entropy analysis over compressed data produces nothing but noise (every
    JPEG is "high entropy"), so for those files only the header is inspected,
    which is exactly where an embedded payload would show up.
    """
    signals: list[heur.Signal] = []
    suffix = entry.suffix

    if entry.binary:
        # Path rules still apply - the filename itself can be the disguise.
        for rule in ruleset.applicable(suffix):
            if rule.type == "path":
                signals.extend(ruleset.match_path(rule, entry.relative))
        if enable_context:
            signals.extend(context_mod.context_signals(entry, head, text, now=now))
        # Source rules are skipped over compressed bytes, but PHP source in a
        # media or archive file is the evasion the extension filter cannot see.
        # When the header is valid the payload behind it is read and scored as
        # PHP source; otherwise the file only has to look like a renamed shell.
        if any(signal.rule_id == "context.polyglot" for signal in signals):
            signals.extend(_embedded_php_signals(text, ruleset, entry.relative))
        else:
            signals.extend(heur.detect_embedded_php(text, suffix))
        return signals

    php_source = suffix in PHP_SOURCE_SUFFIXES
    php_shaped = php_source or heur.looks_like_php(text)
    # Comments are not executed: a docblock quoting a shell call is
    # documentation, and a commented-out copy of old code is not a payload.
    # Blanking them keeps every offset and line number, so excerpts and SARIF
    # line numbers stay correct. The PHP heuristic is gated on the suffix as
    # well as the open tag, because a short tag (``<?system(...)``) has no
    # ``php`` and used to skip the check entirely.
    code = heur.mask_php_comments(text) if php_shaped else text

    for rule in ruleset.applicable(suffix):
        if rule.type == "regex":
            haystack = code if php_source else text
            signals.extend(ruleset.match_regex(rule, haystack, entry.relative))
        elif rule.type == "path":
            signals.extend(ruleset.match_path(rule, entry.relative))
        elif rule.type == "entropy":
            signals.extend(ruleset.match_entropy(rule, code))

    # Taint flow and obfuscation speak PHP: superglobals, variable variables,
    # chr() chains. Running them over a minified JavaScript bundle only buys
    # false positives, so they run only where PHP is plausible.
    # The entropy check is language-neutral and stays on for every text file,
    # which is how an injected blob in a script is still caught.
    if php_shaped:
        signals.extend(heur.detect_taint_flow(code))
        signals.extend(heur.detect_obfuscation(code))
    # The same request-to-process flow exists in JSP, ASP/ASPX, and CGI. The
    # PHP heuristic cannot see those languages, and a shell in any of them is
    # just as direct, so each gets its own line-based flow check.
    if suffix in heur.JSP_SUFFIXES:
        signals.extend(heur.detect_jsp_taint_flow(text))
    elif suffix in heur.ASP_SUFFIXES:
        signals.extend(heur.detect_asp_taint_flow(text))
    elif suffix in heur.CGI_SUFFIXES:
        signals.extend(heur.detect_cgi_taint_flow(text))
    if entry.size >= MIN_SIZE_FOR_ENTROPY:
        signals.extend(heur.detect_high_entropy(text))

    if enable_context:
        signals.extend(context_mod.context_signals(entry, head, text, now=now))

    return signals


#: Fraction of the secondary weights that still counts when several rules
#: describe the same construct on the same line (or the same file-level
#: category). The heaviest rule already carries the evidence, so the rest add
#: context rather than a second full conviction.
OVERLAP_FACTOR = 0.25

#: A finding built only from context can say "this file is in the wrong place"
#: but not what it does. It stays at MEDIUM however many context checks fire.
CONTEXT_ONLY_CEILING = THRESHOLD_HIGH - 1


def _rule_category(rule_id: str) -> str:
    """Return the family of a rule id, e.g. ``php`` or ``context``."""
    return rule_id.split(".", 1)[0]


def combine(signals: Iterable[heur.Signal]) -> tuple[int, list[heur.Signal]]:
    """Deduplicate signals by rule id and total their weight.

    When a rule fires more than once in a file the heaviest instance is kept,
    so the report shows representative evidence rather than every repetition.

    Overlapping evidence is not summed in full. Signals are grouped by line and
    rule family (``php.obfuscation.*``, ``heuristic.*``, ``context.*``); inside
    a group the heaviest weight counts completely and the others add
    ``OVERLAP_FACTOR`` of their weight. This is what stops one line such as
    ``eval(gzinflate(base64_decode(...)))`` - five rules describing one call -
    from scoring as five separate problems. Signals with no line number are
    file-level facts (an untrusted directory, a disguised name) and form one
    group per family.
    """
    best: dict[str, heur.Signal] = {}
    for signal in signals:
        existing = best.get(signal.rule_id)
        if existing is None or signal.weight > existing.weight:
            best[signal.rule_id] = signal
    ordered = sorted(best.values(), key=lambda s: (-s.weight, s.rule_id))

    groups: dict[tuple[int, str], list[int]] = {}
    for signal in ordered:
        key = (signal.line, _rule_category(signal.rule_id))
        groups.setdefault(key, []).append(signal.weight)

    raw = 0.0
    for weights in groups.values():
        heaviest = max(weights)
        raw += heaviest + OVERLAP_FACTOR * (sum(weights) - heaviest)

    total = min(int(round(raw)), SCORE_MAX)
    if ordered and all(signal.rule_id.startswith("context.") for signal in ordered):
        total = min(total, CONTEXT_ONLY_CEILING)
    return total, ordered


def _archive_findings(
    entry: FileEntry,
    ruleset: RuleSet,
    min_score: int,
    max_bytes: int,
    now: float | None,
) -> tuple[list[Finding], list[str]]:
    """Score source members inside an archive and return findings and errors.

    Members are scored with context checks off: location, mode, and mtime describe
    the container, not its members, and counting them twice would punish a clean
    archive for where it sits. Each finding carries an ``archive!member`` path so
    the report points at the payload inside the container.
    """
    findings: list[Finding] = []
    inspected = archives_mod.inspect_archive(entry.path, max_bytes=max_bytes)
    errors = [f"archive {entry.relative}: {item}" for item in inspected.errors]
    for member in inspected.members:
        member_entry = FileEntry(
            path=entry.path,
            relative=f"{entry.relative}!{member.name}",
            size=member.size,
            mtime=entry.mtime,
            mode=0,
            suffix=member.suffix,
        )
        signals = score_file(
            member_entry,
            member.text,
            member.head,
            ruleset,
            enable_context=False,
            now=now,
        )
        if not signals:
            continue
        score, reasons = combine(signals)
        if score < min_score:
            continue
        findings.append(
            Finding(
                path=member_entry.relative,
                score=score,
                level=level_for_score(score),
                reasons=reasons,
                size=member.size,
                mtime=entry.mtime,
                context_only=False,
            )
        )
    return findings, errors


def scan(
    root: Path | str,
    *,
    ruleset: RuleSet | None = None,
    rules_dir: Path | str | None = None,
    min_score: int = 1,
    enable_context: bool = True,
    extensions: frozenset[str] | None = None,
    excludes: frozenset[str] | None = None,
    max_bytes: int | None = None,
    follow_symlinks: bool = False,
    sniff_binaries: bool = True,
    scan_archives: bool = True,
    extra_signals: ExtraSignals | None = None,
    now: float | None = None,
) -> ScanResult:
    """Scan ``root`` and return findings at or above ``min_score``.

    ``scan_archives`` inspects archive members as in-memory source, reporting
    them as ``archive!member``. It is on by default; pass False for a scan that
    should only look at files as they appear on disk.

    Raises:
        FileNotFoundError: ``root`` is not a directory.
        RuleError: the rules are malformed.
    """
    started = time.time()
    base = Path(root)
    if not base.is_dir():
        raise FileNotFoundError(f"scan root is not a directory: {base}")

    active_rules = ruleset or RuleSet.from_directory(rules_dir)

    walker_kwargs: dict[str, object] = {"root": base, "follow_symlinks": follow_symlinks}
    if extensions is not None:
        walker_kwargs["extensions"] = extensions
        # An explicit extension list means the caller wants exactly those
        # types. Quietly reading every image anyway, or peeking at files with
        # other extensions to see whether they hold code, would contradict the
        # flag.
        walker_kwargs["sniff_binaries"] = sniff_binaries and bool(
            extensions & set(BINARY_EXTENSIONS)
        )
        walker_kwargs["sniff_unknown"] = False
    else:
        walker_kwargs["sniff_binaries"] = sniff_binaries
    if excludes is not None:
        walker_kwargs["excludes"] = excludes
    if max_bytes is not None:
        walker_kwargs["max_bytes"] = max_bytes

    walker = Walker(**walker_kwargs)  # type: ignore[arg-type]
    findings: list[Finding] = []
    errors: list[str] = []

    for entry in walker.walk():
        if entry.binary:
            # Media and archives are read at their edges only; see _read_media.
            payload = _read_media(entry.path, entry.size)
            if payload is None:
                walker.stats.skipped_unreadable += 1
                errors.append(f"unreadable: {entry.relative}")
                continue
            head, text = payload
            raw = head
        else:
            file_bytes = _read_bytes(entry.path, walker.max_bytes)
            if file_bytes is None:
                walker.stats.skipped_unreadable += 1
                errors.append(f"unreadable: {entry.relative}")
                continue
            # Errors are replaced rather than raised: a partly corrupted shell
            # is still evidence, and one bad byte must not end the scan.
            text = file_bytes.decode("utf-8", errors="replace")
            head = file_bytes[:HEAD_BYTES]
            raw = file_bytes

        signals = score_file(
            entry, text, head, active_rules, enable_context=enable_context, now=now
        )
        if extra_signals is not None:
            signals.extend(extra_signals(raw))
        if signals:
            score, reasons = combine(signals)
            if score >= min_score:
                findings.append(
                    Finding(
                        path=entry.relative,
                        score=score,
                        level=level_for_score(score),
                        reasons=reasons,
                        size=entry.size,
                        mtime=entry.mtime,
                        context_only=all(
                            reason.rule_id.startswith("context.") for reason in reasons
                        ),
                    )
                )

        if scan_archives and entry.binary and entry.suffix in archives_mod.ARCHIVE_SUFFIXES:
            nested, archive_errors = _archive_findings(
                entry,
                active_rules,
                min_score,
                walker.max_bytes,
                now,
            )
            findings.extend(nested)
            errors.extend(archive_errors)

    findings.sort(key=lambda finding: (-finding.score, finding.path))
    return ScanResult(
        root=str(base),
        findings=findings,
        rules_loaded=len(active_rules.rules),
        stats=walker.stats,
        duration=time.time() - started,
        errors=errors,
    )


def diff_findings(
    current: Iterable[Finding],
    baseline: Iterable[Finding],
) -> list[Finding]:
    """Return findings in ``current`` that are new or worse than in ``baseline``.

    A file already known and unchanged in score is suppressed; a file whose
    score went up is reported, because it got worse since the baseline.
    """
    known = {finding.path: finding for finding in baseline}
    changed: list[Finding] = []
    for finding in current:
        previous = known.get(finding.path)
        if previous is None or finding.score > previous.score:
            changed.append(finding)
    return changed


def write_baseline(result: ScanResult, path: Path | str) -> None:
    """Persist a scan result as a baseline document."""
    import json

    document = {
        "version": 1,
        "root": result.root,
        "generated": time.time(),
        "findings": [
            {"path": finding.path, "score": finding.score, "level": finding.level}
            for finding in result.findings
        ],
    }
    Path(path).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path | str) -> list[Finding]:
    """Read a baseline document back into lightweight findings.

    A baseline is JSON that a human may hand-edit or a backup may truncate, so
    every shape error is reported as a :class:`ValueError` naming the file. The
    caller catches that and exits 2; letting a ``KeyError`` or ``TypeError``
    escape instead would print a traceback and violate the documented exit
    codes.

    Raises:
        OSError: the file could not be read.
        ValueError: the document is not a valid baseline.
    """
    import json

    source = Path(path)
    text = source.read_text(encoding="utf-8")
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"baseline is not valid JSON: {exc}") from exc

    if not isinstance(document, dict):
        raise ValueError("baseline top level must be an object")
    items = document.get("findings", [])
    if not isinstance(items, list):
        raise ValueError("baseline 'findings' must be a list")

    baseline: list[Finding] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict) or "path" not in item:
            raise ValueError(f"baseline finding #{index} needs a 'path'")
        try:
            score = int(item.get("score", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"baseline finding #{index} has a non-numeric score") from exc
        baseline.append(
            Finding(
                path=str(item["path"]),
                score=score,
                level=str(item.get("level", LEVEL_LOW)),
            )
        )
    return baseline


__all__ = [
    "ExtraSignals",
    "Finding",
    "LEVEL_HIGH",
    "LEVEL_LOW",
    "LEVEL_MEDIUM",
    "RuleSet",
    "ScanResult",
    "SCORE_MAX",
    "THRESHOLD_HIGH",
    "THRESHOLD_MEDIUM",
    "combine",
    "diff_findings",
    "level_for_score",
    "load_baseline",
    "scan",
    "score_file",
    "write_baseline",
]
