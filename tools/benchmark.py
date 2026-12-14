"""Measure the hunt heuristics against a labelled corpus.

The corpus is not part of this repository: the samples are live malware and the
legitimate code belongs to other projects. Point the harness at directories of
collected PHP and non-PHP web shells and of ordinary web code, and it reports
recall, false-positive rate and precision on two disjoint splits.

Splitting works per shell group (repository plus the subfolder its file sits
in) and per clean project, never per file: no part of a group the rules were
tuned on can leak into the holdout measurement. The split is seeded, so the
same corpus always produces the same two halves.

Two numbers are kept apart on purpose. ``content_score`` is the score with the
location, filename, permission and magic-byte checks disabled; it is the
primary figure, because it is the score a shell earns from its own bytes.
``context_score`` is the ordinary score, and the difference between the two is
reported so a corpus that happens to sit in suspicious directories cannot
inflate the recall.

Labels come from the source, not from the scanner's own heuristics: a sample is
independent when a repository name, subfolder, or an advertised banner names
its family. A file that only the scanner's dangerous-call heuristic calls a
shell is still measured, but in its own bucket, so the circular part of recall
is visible.

Two label rules are applied to every sample before any score is computed. A file
whose extension claims source code is classified by its content, so a
``.php``-named file that holds classic ASP, JSP, or a Perl script joins the
non-PHP set. A file whose first bytes are an image or archive signature is a
shell only when it holds a code block for its language; a full ``<?php`` is a
block on its own, and a short ``<?`` followed by code counts too. A picture in a
shell collection is still a picture. Both rules read bytes and names only, so
they cannot favour a file the scanner happens to catch.

Nothing here executes a sample. Files are read as bytes and decoded with
errors replaced; the scan itself only ever reads.

Usage::

    python tools/benchmark.py \\
        --shells /path/to/shell/collections \\
        --clean /path/to/legitimate/code \\
        [--wordpress /path/to/wordpress] \\
        [--seed 20261210] [--dev-fraction 0.7] \\
        [--manifest corpus-manifest.json] [--out report.json] [--comparators]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from shellsweep import __version__
from shellsweep.hunt import cms
from shellsweep.hunt import heuristics as heur
from shellsweep.hunt.scanner import (
    HEAD_BYTES,
    THRESHOLD_HIGH,
    THRESHOLD_MEDIUM,
    FileEntry,
    RuleSet,
    _read_bytes,
    _read_media,
    combine,
    score_file,
)
from shellsweep.hunt.walker import (
    BINARY_EXTENSIONS,
    DEFAULT_EXTENSIONS,
    NOISE_NAMES,
    Walker,
)

MAX_BYTES = 2 * 1024 * 1024
THRESHOLDS = (THRESHOLD_MEDIUM, 40, THRESHOLD_HIGH)

#: Where each corpus group came from. The pins are the ones the corpus was
#: collected with, so a report can be tied back to exact sources without the
#: files ever entering the repository.
CORPUS_SOURCES: dict[str, dict[str, dict[str, object]]] = {
    "shells": {
        "tennc-webshell": {
            "kind": "git",
            "url": "https://github.com/tennc/webshell",
            "commit": "6b17eae4a0bc792f996a38ce32772e4db9c7c799",
            "license": "MIT",
        },
        "blackarch-webshells": {
            "kind": "git",
            "url": "https://github.com/BlackArch/webshells",
            "commit": "e8e1a379c38240ec0db89f01be6175012d72a0e8",
            "license": "none",
        },
        "johntroony-php-webshells": {
            "kind": "git",
            "url": "https://github.com/JohnTroony/php-webshells",
            "commit": "226a15d0684e2f893caed0b94fbbf0037b89adea",
            "license": "none",
        },
        "landgrey-bypass": {
            "kind": "git",
            "url": "https://github.com/LandGrey/webshell-detect-bypass",
            "commit": "a7057c5c54e03c9f2a1afe0b5546ef14b8e81bc6",
            "license": "none",
        },
    },
    "clean": {
        "wordpress-6.8.2": {
            "kind": "archive",
            "url": "https://wordpress.org/wordpress-6.8.2.tar.gz",
            "sha256": "d85a72e392bfe866816b3c2ebc6a44699072aa50cc3a620f1c4ed2f13b645e2b",
            "verified": "every core file compared against api.wordpress.org checksums",
            "plugins": [
                {"name": "akismet", "version": "5.7.2"},
                {"name": "contact-form-7", "version": "6.2.6"},
                {"name": "woocommerce", "version": "11.3.2"},
                {"name": "wordpress-seo", "version": "29.0"},
            ],
        },
        "phpmyadmin-5.2.3": {
            "kind": "archive",
            "url": "https://files.phpmyadmin.net/phpMyAdmin/5.2.3/phpMyAdmin-5.2.3-all-languages.tar.gz",
            "sha256": "12ba1c425fa4071abbd4e7668c9ebdeac0b0755a467a6d6d5026122bb47c102b",
        },
        "matomo-6.0.0": {
            "kind": "archive",
            "url": "https://github.com/matomo-org/matomo/releases/download/6.0.0/matomo-6.0.0.tar.gz",
            "sha256": "9ac196f8ee12e261c251daf49dd1c64417197bbd18283280698a3fcca73541f0",
        },
        "laravel-framework-13.46.0": {
            "kind": "git",
            "url": "https://github.com/laravel/framework",
            "commit": "7129f8a374a0fa604800440050edb827a3d9113e",
            "license": "MIT",
        },
        "symfony-8.2.1": {
            "kind": "git",
            "url": "https://github.com/symfony/symfony",
            "commit": "e3dca25ba97618da33820190af2402b7c518e6ba",
            "license": "MIT",
        },
    },
}

#: Repositories collected to probe evasion, not to measure ordinary recall.
#: Their samples are reported separately and never enter the main numbers.
EVASION_REPOS = frozenset({"landgrey-bypass"})

#: Signatures a shell advertises about itself: banners, panel titles, project
#: names. These label a sample, and they are deliberately *not* the shapes the
#: scanner's own rules look for, so a file proven hostile this way is an
#: independent positive.
FAMILY_MARKERS: tuple[tuple[str, str], ...] = (
    ("c99", r"c99(?:shell|_shell)?\b|c99\.php"),
    ("r57", r"\br57(?:shell)?\b"),
    ("wso", r"\bWSO\s*\d|FilesMan|wso(?:shell)?\b"),
    ("b374k", r"b374k"),
    ("indoxploit", r"indoxploit"),
    ("alfa", r"alfa\s*(?:team|shell)|alfashell"),
    ("phpspy", r"phpspy"),
    ("godzilla", r"godzilla"),
    ("behinder", r"behinder"),
    ("antsword", r"antsword"),
    ("jspspy", r"jspspy"),
    ("aspxspy", r"aspxspy"),
    ("upfile", r"move_uploaded_file\s*\("),
)

_FAMILY_RES = tuple((name, re.compile(pattern, re.IGNORECASE)) for name, pattern in FAMILY_MARKERS)

#: Suffix (without the dot, as ``Walker._suffix`` returns it) to language.
SUFFIX_LANGUAGE: dict[str, str] = {
    "php": "php",
    "php3": "php",
    "php4": "php",
    "php5": "php",
    "php7": "php",
    "php8": "php",
    "phtml": "php",
    "phar": "php",
    "pht": "php",
    "inc": "php",
    "module": "php",
    "theme": "php",
    "jsp": "jsp",
    "jspx": "jsp",
    "asp": "asp",
    "aspx": "aspx",
    "cgi": "perl",
    "pl": "perl",
    "rb": "ruby",
    "py": "python",
    "cfm": "cfm",
    "sh": "shell",
}

#: Image formats that PHP web shells are commonly smuggled inside.
POLYGLOT_SUFFIXES = {"gif", "jpg", "jpeg", "png", "bmp", "ico", "webp"}

#: Subfolder names that name a language when the extension does not.
SUBGROUP_LANGUAGE: dict[str, str] = {
    "php": "php",
    "jsp": "jsp",
    "jspx": "jsp",
    "asp": "asp",
    "aspx": "aspx",
    "perl": "perl",
    "pl": "perl",
    "ruby": "ruby",
    "py": "python",
    "python": "python",
    "cfm": "cfm",
}

#: Language-specific sinks, used only to include a non-PHP sample that names no
#: family. They never score; they decide what enters the measured set.
_LANGUAGE_INDICATORS: dict[str, re.Pattern[str]] = {
    "jsp": re.compile(
        r"Runtime\.getRuntime\(\)\s*\.\s*exec|ProcessBuilder|request\.getParameter",
        re.IGNORECASE,
    ),
    "asp": re.compile(r"CreateObject\s*\(\s*[\"']WScript\.Shell|eval\s*\(\s*Request", re.I),
    "aspx": re.compile(r"Process\.Start|HttpContext\.Current\.Request", re.IGNORECASE),
    "perl": re.compile(r"\bsystem\s*\(|\bexec\s*\(|open\s*\([^)]*\|", re.IGNORECASE),
    "ruby": re.compile(r"\bsystem\s*\(|\bexec\s*\(|`[^`]+`|%x\s*[{(]", re.IGNORECASE),
    "python": re.compile(r"os\.(?:system|popen)\s*\(|subprocess\.|eval\s*\(|exec\s*\(", re.I),
    "cfm": re.compile(r"<cfexecute|CreateObject", re.IGNORECASE),
    "shell": re.compile(r"\$\(|\bexec\b|\bsystem\b", re.IGNORECASE),
}


@dataclass
class Sample:
    """One file from either corpus, with everything the metrics need."""

    path: Path
    relative: str
    key: str
    repo: str
    group: str
    digest: str
    size: int
    language: str = "php"
    family: str = ""
    label_source: str = "unlabelled"
    independent: bool = False
    evasion: bool = False
    scannable: bool = True
    content_score: int = 0
    context_score: int = 0
    split: str = ""


@dataclass
class CorpusStats:
    """File accounting for one corpus, before and after deduplication."""

    repo_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    rejected_labels: list[dict[str, str]] = field(default_factory=list)

    def bump(self, repo: str, field_name: str, amount: int = 1) -> None:
        entry = self.repo_counts.setdefault(repo, {"seen": 0, "kept": 0, "duplicate": 0})
        entry[field_name] = entry.get(field_name, 0) + amount


def sha256_file(path: Path) -> str:
    """Return the hex digest of ``path``."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_text(path: Path) -> str:
    """Decode a file for inspection. Never raises."""
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    return raw[:MAX_BYTES].decode("utf-8", errors="replace")


#: Container signatures that cannot start a server-side code block on their own.
_CONTAINER_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"BM", "bmp"),
    (b"II*\x00", "tiff"),
    (b"MM\x00*", "tiff"),
    (b"PK\x03\x04", "zip"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf'\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bz2"),
    (b"\xfd7zXZ\x00", "xz"),
)

#: A PHP open tag, short form included. The tag must be followed by whitespace or
#: an ASCII character, so a stray ``<?`` inside binary data does not count.
#: ``<?xml`` is an XML declaration, not PHP, so it does not count either.
_SHORT_PHP_TAG = re.compile(r"<\?(?!xml)[\x09\x0a\x0d\x20-\x7e]", re.IGNORECASE)

#: Inside an image or archive, a random ``<?`` is common, so the container rule
#: asks for a form that starts PHP source: a full tag, an echo tag, or a short
#: tag followed by whitespace or a variable. The closing ``?>`` is not required.
_CONTAINER_PHP_BLOCK = re.compile(rb"(?is)<\?php\b|<\?=|<\?[\x09\x0a\x0d\x20$]")

#: A code block for the container rule.
_COMPLETE_BLOCK: dict[str, re.Pattern[bytes]] = {
    "php": _CONTAINER_PHP_BLOCK,
    "asp": re.compile(rb"(?is)<%.*?%>"),
    "aspx": re.compile(rb"(?is)<%.*?%>"),
    "jsp": re.compile(rb"(?is)<%.*?%>"),
    "cfm": re.compile(rb"(?is)<cf.*?>"),
}


def container_kind(path: Path) -> str | None:
    """Return the image or archive type the file starts with, if any."""
    try:
        with path.open("rb") as handle:
            head = handle.read(16)
    except OSError:
        return None
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "webp"
    for magic, kind in _CONTAINER_MAGIC:
        if head.startswith(magic):
            return kind
    return None


def is_plausible_shell(path: Path, language: str) -> bool:
    """Apply the outcome-blind label rule to one file.

    An image or archive is a shell only when a code block for its language
    follows the header. A PHP block starts at ``<?php``, ``<?=`` or a short tag
    followed by whitespace or a variable; the closing ``?>`` is not required.
    The rule uses bytes and the declared language only, never a score, so the
    same file is kept or dropped in every run.
    """
    kind = container_kind(path)
    if kind is None:
        return True
    try:
        data = path.read_bytes()
    except OSError:
        return True
    pattern = _COMPLETE_BLOCK.get(language)
    if pattern is None:
        return data.startswith(b"#!")
    return pattern.search(data) is not None


#: Directives and APIs that name the language of a file whose extension lies.
_CONTENT_LANGUAGE_RES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "aspx",
        re.compile(r"(?i)<%@\s*page\b[^>]*language\s*=\s*[\"']?c#|<%\s*@\s*(?:import|assembly)\b"),
    ),
    (
        "jsp",
        re.compile(
            r"(?i)runtime\s*\.\s*getruntime|processbuilder|request\.getparameter"
            r"|\bimport\s+java|language\s*=\s*[\"']?java"
        ),
    ),
    (
        "asp",
        re.compile(
            r"(?i)<%@\s*language\s*=\s*[\"']?(?:vbscript|jscript)"
            r"|\bcreateobject\s*\(|response\.write"
            r"|request\.(?:form|querystring|servervariables)"
        ),
    ),
)


def content_language(text: str) -> str | None:
    """Return the language the content itself names, or None.

    Only a block, a directive, or an interpreter line counts, so a file renamed
    with the wrong extension is classified by what it holds. The check reads
    text, never a score.
    """
    head = text[:16384]
    if _SHORT_PHP_TAG.search(head):
        return "php"
    lowered = head.lower()
    if lowered.startswith("#!"):
        first = lowered.splitlines()[0]
        for name in ("python", "perl", "ruby"):
            if name in first:
                return name
        return "shell"
    if "<cf" in lowered:
        return "cfm"
    for language, pattern in _CONTENT_LANGUAGE_RES:
        if pattern.search(head):
            return language
    if "<%" in head and "%>" in head:
        return "asp"
    return None


def detect_language(relative: str, text: str, subgroup: str) -> str:
    """Return the language of a file, from its extension, folder, or content.

    A source extension is a claim, not proof: when a file named ``.php`` holds
    another language, the content wins and the sample joins the non-PHP set.
    For an extension that makes no source claim, or no extension at all, a
    header or content marker still names the language.
    """
    name = Path(relative).name.lower()
    suffix = Walker._suffix(name)
    if suffix in SUFFIX_LANGUAGE:
        declared = SUFFIX_LANGUAGE[suffix]
        if declared == "php":
            return content_language(text) or "php"
        return declared
    if subgroup in SUBGROUP_LANGUAGE:
        return SUBGROUP_LANGUAGE[subgroup]
    head = text[:512].lower()
    if "<?php" in head or "<?=" in head:
        return "php"
    if suffix in POLYGLOT_SUFFIXES and "<?php" in text[:16384].lower():
        return "php"
    return "unknown"


def detect_family(relative: str, text: str) -> tuple[str, str] | None:
    """Return the shell family and the source that named it, or None.

    ``banner`` means the file advertises its family; ``path`` means a
    repository or subfolder names it. Both are independent of the scanner.
    """
    for name, pattern in _FAMILY_RES:
        if pattern.search(text):
            return name, "banner"
    parts = [part.lower() for part in re.split(r"[/\\]", relative)]
    for name, _ in FAMILY_MARKERS:
        if any(name in part for part in parts):
            return name, "path"
    return None


def heuristic_family(text: str) -> str:
    """Name a family the scanner's own call heuristic recognised, if any."""
    names = heur.dangerous_call_names(text) | heur.obfuscation_call_names(text)
    return "heuristic:" + ",".join(sorted(names)) if names else ""


def looks_like_code(text: str, language: str, polyglot: bool = False) -> bool:
    """Return True when a file plausibly holds source of ``language``."""
    if not text.strip():
        return False
    if "\x00" in text and not polyglot:
        return False
    if language == "php":
        head = text[:16384]
        if _SHORT_PHP_TAG.search(head):
            return True
        return heur.looks_like_php(text)
    head = text[:512].lower()
    if head.startswith("#!"):
        return True
    markers = {
        "jsp": "<%",
        "asp": "<%",
        "aspx": "<%",
        "perl": "",
        "ruby": "",
        "python": "",
        "cfm": "<cf",
        "shell": "",
    }
    marker = markers.get(language, "")
    return marker in text if marker else bool(text.strip())


def is_scannable(path: Path) -> bool:
    """Return True when the walker would read a file of this name.

    An unknown suffix is not a rejection: the walker sniffs the first bytes for
    a PHP open tag or a shebang, so an extensionless shell is scanned.
    """
    name = path.name.lower()
    if name in NOISE_NAMES:
        return False
    suffix = Walker._suffix(name)
    if suffix in DEFAULT_EXTENSIONS or suffix in BINARY_EXTENSIONS:
        return True
    return Walker._sniff(str(path)) is not None


def _subgroup(relative: str) -> str:
    """Return the repository subfolder a relative path sits in."""
    parts = relative.split("/")
    return parts[0] if len(parts) > 1 else "_root"


def collect_shells(roots: list[Path]) -> tuple[list[Sample], Counter[str], CorpusStats]:
    """Label every web shell under ``roots``, split by repository and folder."""
    dropped: Counter[str] = Counter()
    kept: dict[str, Sample] = {}
    stats = CorpusStats()
    seen = 0
    for root in roots:
        repo = root.name
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            seen += 1
            stats.bump(repo, "seen")
            relative = path.relative_to(root).as_posix()
            if any(part in Walker.excludes for part in relative.split("/")[:-1]):
                dropped["excluded directory"] += 1
                continue
            try:
                size = path.stat().st_size
            except OSError:
                dropped["unreadable"] += 1
                continue
            if size == 0 or size > MAX_BYTES:
                dropped["empty or oversized"] += 1
                continue
            text = load_text(path)
            subgroup = _subgroup(relative)
            suffix = Walker._suffix(Path(relative).name.lower())
            language = detect_language(relative, text, subgroup)
            if language == "unknown":
                dropped["unknown language"] += 1
                continue
            if not looks_like_code(text, language, suffix in POLYGLOT_SUFFIXES):
                dropped["not code"] += 1
                continue
            if not is_plausible_shell(path, language):
                kind = container_kind(path) or "container"
                dropped["container without a code block"] += 1
                stats.rejected_labels.append(
                    {
                        "repo": repo,
                        "relative": relative,
                        "magic": kind,
                        "language": language,
                        "reason": f"{kind} header without a complete {language} code block",
                    }
                )
                continue
            marker = detect_family(relative, text)
            if marker is not None:
                family, label_source = marker
                independent = True
            else:
                family = heuristic_family(text) or "unlabelled"
                label_source = "collection"
                independent = False
            digest = sha256_file(path)
            dedup_key = f"evasion:{digest}" if repo in EVASION_REPOS else digest
            if dedup_key in kept:
                dropped["duplicate"] += 1
                stats.bump(repo, "duplicate")
                continue
            kept[dedup_key] = Sample(
                path=path,
                relative=relative,
                key=f"{repo}/{relative}",
                repo=repo,
                group=f"{repo}/{subgroup}",
                digest=digest,
                size=size,
                language=language,
                family=family,
                label_source=label_source,
                independent=independent,
                evasion=repo in EVASION_REPOS,
                scannable=is_scannable(path),
            )
            stats.bump(repo, "kept")
    dropped["seen"] = seen
    return sorted(kept.values(), key=lambda sample: sample.key), dropped, stats


def collect_clean(roots: list[Path]) -> tuple[list[Sample], Counter[str], CorpusStats]:
    """Collect legitimate files, grouped by the project they came from."""
    dropped: Counter[str] = Counter()
    kept: dict[str, Sample] = {}
    stats = CorpusStats()
    seen = 0
    for root in roots:
        project = root.name
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            seen += 1
            stats.bump(project, "seen")
            relative = path.relative_to(root).as_posix()
            if any(part in Walker.excludes for part in relative.split("/")[:-1]):
                dropped["excluded directory"] += 1
                continue
            if not is_scannable(path):
                dropped["not scanned by the walker"] += 1
                continue
            try:
                size = path.stat().st_size
            except OSError:
                dropped["unreadable"] += 1
                continue
            if size == 0 or size > MAX_BYTES:
                dropped["empty or oversized"] += 1
                continue
            digest = sha256_file(path)
            if digest in kept:
                dropped["duplicate"] += 1
                stats.bump(project, "duplicate")
                continue
            kept[digest] = Sample(
                path=path,
                relative=relative,
                key=f"{project}/{relative}",
                repo=project,
                group=project,
                digest=digest,
                size=size,
                language=SUFFIX_LANGUAGE.get(Walker._suffix(path.name.lower()), "unknown"),
            )
            stats.bump(project, "kept")
    dropped["seen"] = seen
    return sorted(kept.values(), key=lambda sample: sample.key), dropped, stats


def split_groups(sizes: dict[str, int], fraction: float, seed: int) -> tuple[set[str], set[str]]:
    """Split whole groups into dev and holdout, balancing the sample counts.

    Groups are never broken, so a shell family (or a clean project) cannot leak
    across the split. Within that constraint the largest group goes to whichever
    side is furthest below its target, which keeps the holdout large enough to
    measure instead of leaving it with a handful of tiny groups.
    """
    if not sizes:
        return set(), set()
    names = sorted(sizes)
    random.Random(seed).shuffle(names)
    names.sort(key=lambda name: -sizes[name])
    total = sum(sizes.values())
    dev_capacity = total * fraction
    holdout_capacity = total - dev_capacity
    dev: set[str] = set()
    holdout: set[str] = set()
    for name in names:
        if dev_capacity >= holdout_capacity:
            dev.add(name)
            dev_capacity -= sizes[name]
        else:
            holdout.add(name)
            holdout_capacity -= sizes[name]
    if len(sizes) > 1 and not holdout:
        name = min(dev, key=lambda item: sizes[item])
        dev.remove(name)
        holdout.add(name)
    elif len(sizes) > 1 and not dev:
        name = min(holdout, key=lambda item: sizes[item])
        holdout.remove(name)
        dev.add(name)
    return dev, holdout


def score_samples(samples: list[Sample], ruleset: RuleSet) -> dict[str, tuple[int, int]]:
    """Return ``key`` -> ``(content_score, context_score)`` with one read each.

    Both figures come from a single pass. Context signals live in their own rule
    family, so dropping ``context.*`` and combining again gives exactly the
    score the scanner would report with context checks disabled.
    """
    scores: dict[str, tuple[int, int]] = {}
    for sample in samples:
        if not sample.scannable:
            scores[sample.key] = (0, 0)
            continue
        suffix = Walker._suffix(sample.path.name.lower())
        binary = suffix in BINARY_EXTENSIONS
        if suffix not in DEFAULT_EXTENSIONS and not binary:
            sniffed = Walker._sniff(str(sample.path))
            if sniffed is not None:
                suffix = sniffed
        try:
            size = sample.path.stat().st_size
        except OSError:
            scores[sample.key] = (0, 0)
            continue
        if binary:
            payload = _read_media(sample.path, size)
            if payload is None:
                scores[sample.key] = (0, 0)
                continue
            head, text = payload
        else:
            raw = _read_bytes(sample.path, MAX_BYTES)
            if raw is None:
                scores[sample.key] = (0, 0)
                continue
            head = raw[:HEAD_BYTES]
            text = raw.decode("utf-8", errors="replace")
        entry = FileEntry(
            path=sample.path,
            relative=sample.relative,
            size=size,
            mtime=sample.path.stat().st_mtime,
            mode=sample.path.stat().st_mode,
            suffix=suffix,
            binary=binary,
        )
        signals = score_file(entry, text, head, ruleset, enable_context=True)
        content_signals = [s for s in signals if not s.rule_id.startswith("context.")]
        content_score, _ = combine(content_signals)
        context_score, _ = combine(signals)
        scores[sample.key] = (content_score, context_score)
    return scores


def metrics(
    shells: list[Sample], clean: list[Sample], threshold: int, score_attr: str
) -> dict[str, object]:
    """Recall, false-positive rate and precision at one score threshold."""
    positives = [s for s in shells if getattr(s, score_attr) >= threshold]
    negatives = [s for s in clean if getattr(s, score_attr) >= threshold]
    flagged = len(positives) + len(negatives)
    return {
        "threshold": threshold,
        "labelled_shells": len(shells),
        "recalled": len(positives),
        "recall": len(positives) / len(shells) if shells else 0.0,
        "clean_files": len(clean),
        "clean_flagged": len(negatives),
        "false_positive_rate": len(negatives) / len(clean) if clean else 0.0,
        "precision": len(positives) / flagged if flagged else 0.0,
        "unscannable_shells": sum(1 for sample in shells if not sample.scannable),
    }


def context_bias(samples: list[Sample]) -> dict[str, object]:
    """How many files cross the medium threshold only because of context."""
    content_flags = [s for s in samples if s.content_score >= THRESHOLD_MEDIUM]
    context_only = [s for s in samples if s.content_score < THRESHOLD_MEDIUM <= s.context_score]
    return {
        "files": len(samples),
        "content_flagged": len(content_flags),
        "context_only_flagged": len(context_only),
        "context_only_share": len(context_only) / len(samples) if samples else 0.0,
        "context_only_examples": [
            {"path": s.relative, "content": s.content_score, "context": s.context_score}
            for s in context_only[:25]
        ],
    }


def run(args: argparse.Namespace) -> dict[str, object]:
    """Collect both corpora, score them, and build the report document."""
    shell_roots = [Path(path).resolve() for path in args.shells]
    clean_roots = [Path(path).resolve() for path in args.clean]
    started = time.time()
    shells, shells_dropped, shell_stats = collect_shells(shell_roots)
    _log(f"labelled {len(shells)} shells out of {shells_dropped['seen']} collected files")
    clean, clean_dropped, clean_stats = collect_clean(clean_roots)
    _log(f"collected {len(clean)} legitimate files in {time.time() - started:.0f}s")

    ruleset = RuleSet.from_directory()
    _log("scoring the shell and clean corpora")
    scores = score_samples(shells + clean, ruleset)
    for sample in shells + clean:
        sample.content_score, sample.context_score = scores.get(sample.key, (0, 0))
    flagged = sum(1 for sample in shells if sample.content_score >= THRESHOLD_MEDIUM)
    _log(f"scored the corpora, {flagged} shells flagged at medium")

    main_shells = [s for s in shells if not s.evasion and s.language == "php"]
    independent = [s for s in main_shells if s.independent]
    heuristic_only = [s for s in main_shells if not s.independent]
    evasion = [s for s in shells if s.evasion]
    nonphp = [s for s in shells if s.language != "php" and not s.evasion]

    dev_groups, holdout_groups = split_groups(
        dict(Counter(s.group for s in independent)), args.dev_fraction, args.seed
    )
    dev_projects, holdout_projects = split_groups(
        dict(Counter(s.group for s in clean)), args.dev_fraction, args.seed
    )
    for sample in independent:
        sample.split = "dev" if sample.group in dev_groups else "holdout"
    for sample in clean:
        sample.split = "dev" if sample.group in dev_projects else "holdout"

    splits = {
        "dev": (
            [s for s in independent if s.split == "dev"],
            [s for s in clean if s.split == "dev"],
        ),
        "holdout": (
            [s for s in independent if s.split == "holdout"],
            [s for s in clean if s.split == "holdout"],
        ),
    }

    def group_sizes(samples: list[Sample]) -> dict[str, int]:
        return dict(Counter(s.group for s in samples).most_common())

    document: dict[str, object] = {
        "tool": "shellsweep",
        "version": __version__,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "seed": args.seed,
        "dev_fraction": args.dev_fraction,
        "corpus": {
            "shell_roots": [str(root) for root in shell_roots],
            "clean_roots": [str(root) for root in clean_roots],
        },
        "shells": {
            "labelled": len(shells),
            "php": len([s for s in shells if s.language == "php"]),
            "non_php": len([s for s in shells if s.language != "php"]),
            "evasion": len(evasion),
            "main_php": len(main_shells),
            "independent": len(independent),
            "heuristic_only": len(heuristic_only),
            "label_sources": dict(Counter(s.label_source for s in shells).most_common()),
            "languages": dict(Counter(s.language for s in shells).most_common()),
            "families": dict(Counter(s.family for s in independent).most_common()),
            "groups": group_sizes(main_shells),
            "unscannable": [s.relative for s in shells if not s.scannable][:50],
            "dropped": dict(shells_dropped.most_common()),
            "rejected_labels": shell_stats.rejected_labels,
            "per_repo": shell_stats.repo_counts,
        },
        "clean": {
            "files": len(clean),
            "projects": group_sizes(clean),
            "dropped": dict(clean_dropped.most_common()),
            "per_project": clean_stats.repo_counts,
        },
        "split": {
            "dev": {
                "groups": sorted(dev_groups),
                "group_sizes": group_sizes([s for s in independent if s.split == "dev"]),
                "projects": sorted(dev_projects),
                "project_sizes": group_sizes([s for s in clean if s.split == "dev"]),
            },
            "holdout": {
                "groups": sorted(holdout_groups),
                "group_sizes": group_sizes([s for s in independent if s.split == "holdout"]),
                "projects": sorted(holdout_projects),
                "project_sizes": group_sizes([s for s in clean if s.split == "holdout"]),
            },
        },
        "measurements": {
            name: {
                "content": [
                    metrics(positive, negative, threshold, "content_score")
                    for threshold in THRESHOLDS
                ],
                "context": [
                    metrics(positive, negative, threshold, "context_score")
                    for threshold in THRESHOLDS
                ],
            }
            for name, (positive, negative) in splits.items()
        },
        "heuristic_only_measurements": [
            metrics(
                heuristic_only,
                [s for s in clean if s.split == "dev"],
                threshold,
                "content_score",
            )
            for threshold in THRESHOLDS
        ],
        "context_bias": {
            "shells": context_bias(independent),
            "clean": context_bias([s for s in clean if s.split == "holdout"]),
        },
        "evasion": {
            "samples": len(evasion),
            "groups": group_sizes(evasion),
            "measurements": [
                metrics(evasion, [], threshold, "content_score") for threshold in THRESHOLDS
            ],
            "misses": [s.relative for s in evasion if s.content_score < THRESHOLD_MEDIUM][:50],
        },
        "non_php": {
            "samples": len(nonphp),
            "languages": dict(Counter(s.language for s in nonphp).most_common()),
            "measurements": [
                metrics(nonphp, [], threshold, "content_score") for threshold in THRESHOLDS
            ],
            "misses": [s.relative for s in nonphp if s.content_score < THRESHOLD_MEDIUM][:50],
        },
        "misses": {name: misses(*pair) for name, pair in splits.items()},
    }
    if args.comparators:
        document["comparators"] = probe_comparators(shells, clean)
    if args.wordpress:
        _log("checking the WordPress tree against the published core checksums")
        document["wordpress"] = wordpress_checks(Path(args.wordpress).resolve(), clean)
    if args.manifest:
        write_manifest(
            document,
            shells + clean,
            Path(args.manifest),
            shell_stats.rejected_labels,
        )
        _log(f"corpus manifest written to {args.manifest}")
    return document


def misses(shells: list[Sample], clean: list[Sample]) -> dict[str, object]:
    """Shells that stay below the medium threshold, and the clean files that do not."""
    undetected = [s for s in shells if s.content_score < THRESHOLD_MEDIUM]
    flagged = [s for s in clean if s.content_score >= THRESHOLD_MEDIUM]
    flagged.sort(key=lambda sample: -sample.content_score)
    return {
        "undetected": len(undetected),
        "undetected_by_family": dict(Counter(s.family for s in undetected).most_common()),
        "undetected_by_group": dict(Counter(s.group for s in undetected).most_common()),
        "undetected_examples": [
            {"path": s.relative, "family": s.family, "score": s.content_score}
            for s in undetected[:25]
        ],
        "clean_flagged_examples": [
            {"path": s.relative, "score": s.content_score} for s in flagged[:25]
        ],
    }


#: Places ClamAV keeps its signature database by default.
_CLAM_DB_DIRS = ("/var/lib/clamav", "/usr/local/share/clamav", "/opt/homebrew/var/lib/clamav")


def clam_database() -> Path | None:
    """Return a ClamAV database folder that holds signatures, or None."""
    for name in _CLAM_DB_DIRS:
        directory = Path(name)
        try:
            if any(directory.glob("*.cvd")) or any(directory.glob("*.cld")):
                return directory
        except OSError:
            continue
    return None


def run_clamscan(paths: list[Path], database: Path) -> dict[str, object]:
    """Scan every path with ClamAV and report what it calls malicious.

    The scan uses the same file size limit as the harness and reads the file
    list from a temporary file, because the corpus paths hold spaces and
    non-ASCII characters. No number is invented: a file counts only when
    clamscan prints ``FOUND`` for it.
    """
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
        for path in paths:
            handle.write(f"{path}\n")
        list_path = Path(handle.name)
    try:
        proc = subprocess.run(
            [
                "clamscan",
                f"--file-list={list_path}",
                f"--database={database}",
                "--no-summary",
                "--infected",
                "--max-filesize=2M",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        list_path.unlink(missing_ok=True)
    version = subprocess.run(
        ["clamscan", "--version"], capture_output=True, text=True, check=False
    ).stdout.strip()
    detected: set[str] = set()
    for line in proc.stdout.splitlines():
        if line.endswith(" FOUND"):
            detected.add(line[: -len(" FOUND")].rsplit(": ", 1)[0])
    errors = sum(1 for line in proc.stderr.splitlines() if "ERROR" in line)
    return {
        "status": "ran",
        "version": version,
        "database": str(database),
        "scanned": len(paths),
        "detected": len(detected),
        "errors": errors,
        "detected_paths": sorted(detected),
    }


def probe_comparators(shells: list[Sample], clean: list[Sample]) -> dict[str, object]:
    """Compare with other scanners when they are installed and ready.

    ClamAV runs on the corpus only when its binary and signature database are
    both present. A missing tool, or one this harness has no recipe for, is
    marked ``skipped`` with the reason; no number is invented for it.
    """
    tools = {"clamscan": "clamscan", "maldet": "maldet", "yara": "yara"}
    report: dict[str, object] = {"available": {}, "notes": {}}
    for key, binary in tools.items():
        found = shutil.which(binary)
        available = report["available"]
        notes = report["notes"]
        assert isinstance(available, dict) and isinstance(notes, dict)
        if found is None:
            available[key] = None
            notes[key] = "not installed; skipped"
            continue
        available[key] = found
        if key != "clamscan":
            notes[key] = "installed; no corpus recipe in this harness yet, skipped"
            continue
        database = clam_database()
        if database is None:
            notes[key] = "installed but no signature database; skipped"
            continue
        _log(f"scanning {len(shells) + len(clean)} files with ClamAV")
        result = run_clamscan([s.path for s in shells + clean], database)
        detected = set(result.pop("detected_paths"))
        report["clamscan"] = {
            **result,
            "shells": {
                "scanned": len(shells),
                "detected": sum(1 for s in shells if str(s.path) in detected),
            },
            "clean": {
                "scanned": len(clean),
                "flagged": sum(1 for s in clean if str(s.path) in detected),
            },
            "by_set": {
                name: {
                    "scanned": len(group),
                    "detected": sum(1 for s in group if str(s.path) in detected),
                }
                for name, group in (
                    ("main_php", [s for s in shells if not s.evasion and s.language == "php"]),
                    ("non_php", [s for s in shells if s.language != "php"]),
                    ("evasion", [s for s in shells if s.evasion]),
                )
            },
        }
        notes[key] = "ran on the corpus"
    return report


def wordpress_checks(wp_root: Path, clean: list[Sample]) -> dict[str, object]:
    """Run the core integrity check and report what it proves about the tree."""
    base = cms.find_wordpress_root(wp_root)
    if base is None:
        return {"error": f"no WordPress installation found under {wp_root}"}
    version = cms.read_version(base)
    try:
        table = cms.fetch_checksums(version or "")
    except (OSError, ValueError) as exc:
        return {"version": version, "error": str(exc)}

    # The tarball ships bundled plugins (Akismet, Hello Dolly) whose files are
    # in the checksum table but are expected to be replaced by the plugin zips
    # in this corpus. Core integrity means everything outside wp-content.
    core_table = {
        relative: expected
        for relative, expected in table.items()
        if not relative.startswith("wp-content/")
    }
    verified: set[str] = set()
    plugin_mismatches = 0
    for relative, expected in table.items():
        target = base / relative
        try:
            actual = hashlib.md5(target.read_bytes()).hexdigest()  # noqa: S324 - comparing published checksums
        except OSError:
            continue
        if actual == expected:
            verified.add(relative)
        elif relative.startswith("wp-content/"):
            plugin_mismatches += 1
    report = cms.check_wordpress(base, version=version, checksums=table)

    project = wp_root.name
    dismissed = 0
    flagged_heuristic = 0
    for sample in clean:
        if sample.group != project:
            continue
        if sample.content_score >= THRESHOLD_MEDIUM:
            flagged_heuristic += 1
            if sample.relative in verified:
                dismissed += 1
    return {
        "version": version,
        "core_files_in_checksum_table": len(core_table),
        "core_files_matching_checksum": len(verified & set(core_table)),
        "bundled_plugin_files_modified": plugin_mismatches,
        "heuristic_findings_in_project": flagged_heuristic,
        "heuristic_findings_dismissed_by_checksum": dismissed,
        "checksum_findings": [finding.path for finding in report.findings],
        "checksum_errors": list(report.errors),
    }


def write_manifest(
    document: dict[str, object],
    samples: list[Sample],
    path: Path,
    rejected_labels: list[dict[str, str]] | None = None,
) -> None:
    """Write the corpus provenance manifest. It never contains file bytes."""
    samples_doc = [
        {
            "repo": sample.repo,
            "relative": sample.relative,
            "sha256": sample.digest,
            "size": sample.size,
            "language": sample.language,
            "family": sample.family,
            "label_source": sample.label_source,
            "split": sample.split or "n/a",
            "evasion": sample.evasion,
        }
        for sample in samples
    ]
    body = {
        "tool": document["tool"],
        "version": document["version"],
        "generated": document["generated"],
        "seed": document["seed"],
        "dev_fraction": document["dev_fraction"],
        "sources": CORPUS_SOURCES,
        "samples": samples_doc,
        "rejected_labels": rejected_labels or [],
    }
    path.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _log(message: str) -> None:
    """Report progress on stderr, so it stays out of the report itself."""
    print(f"[benchmark] {message}", file=sys.stderr, flush=True)


def _share(value: object) -> str:
    """Format a ratio as a percentage."""
    return f"{float(value) * 100:.2f}%"


def print_report(document: dict[str, object]) -> None:
    """Print the corpus summary and the measurement tables."""
    shells = document["shells"]
    clean = document["clean"]
    assert isinstance(shells, dict) and isinstance(clean, dict)
    print(
        f"shell corpus: {shells['labelled']} files "
        f"(php {shells['php']}, non-php {shells['non_php']}, evasion {shells['evasion']})"
    )
    print(
        f"  main php {shells['main_php']}: {shells['independent']} independent, "
        f"{shells['heuristic_only']} heuristic-only"
    )
    print(f"  label sources: {shells['label_sources']}")
    print(f"  languages: {shells['languages']}")
    print(f"  groups: {shells['groups']}")
    print(f"  dropped: {shells['dropped']}")
    print(f"  rejected labels: {len(shells['rejected_labels'])}")
    print(f"  per repo (seen/kept/dedup): {shells['per_repo']}")
    print(f"clean corpus: {clean['files']} files in {len(clean['projects'])} projects")
    print(f"  projects: {clean['projects']}")
    print(f"  dropped: {clean['dropped']}")
    print(f"  per project (seen/kept/dedup): {clean['per_project']}")
    split = document["split"]
    assert isinstance(split, dict)
    print(f"split seed {document['seed']}, dev fraction {document['dev_fraction']}")
    for name in ("dev", "holdout"):
        entry = split[name]
        assert isinstance(entry, dict)
        print(f"  {name} groups: {entry['group_sizes']}")
        print(f"  {name} projects: {entry['project_sizes']}")

    print("\ncontent-only score (primary)")
    print("| split | threshold | recall | clean flagged | FP rate | precision |")
    print("| ----- | --------- | ------ | ------------- | ------- | --------- |")
    measurements = document["measurements"]
    assert isinstance(measurements, dict)
    for name in ("dev", "holdout"):
        for row in measurements[name]["content"]:
            print(
                f"| {name} | >={row['threshold']} | "
                f"{row['recalled']}/{row['labelled_shells']} = {_share(row['recall'])} | "
                f"{row['clean_flagged']}/{row['clean_files']} | "
                f"{_share(row['false_positive_rate'])} | {_share(row['precision'])} |"
            )
    print("\nfull score with context (secondary)")
    print("| split | threshold | recall | clean flagged | FP rate |")
    print("| ----- | --------- | ------ | ------------- | ------- |")
    for name in ("dev", "holdout"):
        for row in measurements[name]["context"]:
            print(
                f"| {name} | >={row['threshold']} | "
                f"{row['recalled']}/{row['labelled_shells']} = {_share(row['recall'])} | "
                f"{row['clean_flagged']}/{row['clean_files']} | "
                f"{_share(row['false_positive_rate'])} |"
            )

    print("\nheuristic-only labels (circular, reported apart)")
    for row in document["heuristic_only_measurements"]:
        print(f"  >={row['threshold']}: {row['recalled']}/{row['labelled_shells']} recalled")

    bias = document["context_bias"]
    assert isinstance(bias, dict)
    print(
        f"\ncontext bias, independent shells: {bias['shells']['context_only_flagged']} "
        f"cross medium only with context ({_share(bias['shells']['context_only_share'])})"
    )
    print(
        f"context bias, clean holdout: {bias['clean']['context_only_flagged']} "
        f"cross medium only with context"
    )

    evasion = document["evasion"]
    assert isinstance(evasion, dict)
    print(f"\nevasion set: {evasion['samples']} samples, groups {evasion['groups']}")
    for row in evasion["measurements"]:
        print(f"  >={row['threshold']}: {row['recalled']}/{row['labelled_shells']} recalled")

    nonphp = document["non_php"]
    assert isinstance(nonphp, dict)
    print(f"\nnon-php set: {nonphp['samples']} samples, languages {nonphp['languages']}")
    for row in nonphp["measurements"]:
        print(f"  >={row['threshold']}: {row['recalled']}/{row['labelled_shells']} recalled")

    for name in ("dev", "holdout"):
        summary = document["misses"][name]
        print(f"\n{name} misses at medium: {summary['undetected']}")
        print(f"  by family: {summary['undetected_by_family']}")
        print(f"  by group: {summary['undetected_by_group']}")
    if "comparators" in document:
        print(f"\ncomparators: {document['comparators']}")
    if "wordpress" in document:
        print(f"\nWordPress core checks: {document['wordpress']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Measure the hunt heuristics on a corpus")
    parser.add_argument(
        "--shells",
        action="append",
        required=True,
        metavar="DIR",
        help="collected web shells (repeatable)",
    )
    parser.add_argument(
        "--clean",
        action="append",
        required=True,
        metavar="DIR",
        help="legitimate code used to measure false positives (repeatable)",
    )
    parser.add_argument(
        "--wordpress",
        metavar="DIR",
        help="a WordPress tree to check against the published core checksums",
    )
    parser.add_argument("--seed", type=int, default=20261210, help="split seed")
    parser.add_argument(
        "--dev-fraction", type=float, default=0.7, help="share of groups given to dev"
    )
    parser.add_argument("--out", metavar="FILE", help="write the full report as JSON")
    parser.add_argument(
        "--manifest",
        metavar="FILE",
        help="write a corpus provenance manifest (sources, hashes, labels, split)",
    )
    parser.add_argument(
        "--comparators",
        action="store_true",
        help="report which comparison scanners are installed and skip the rest",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not 0.0 < args.dev_fraction < 1.0:
        print("--dev-fraction must be between 0 and 1", file=sys.stderr)
        return 2
    document = run(args)
    print_report(document)
    if args.out:
        body = json.dumps(document, indent=2, sort_keys=True) + "\n"
        Path(args.out).write_text(body, encoding="utf-8")
        print(f"\nfull report written to {args.out}")
    if args.manifest:
        print(f"corpus manifest written to {args.manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
