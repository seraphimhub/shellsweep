"""Measure the hunt heuristics against a labelled corpus.

The corpus is not part of this repository: the samples are live malware and the
legitimate code belongs to other projects. Point the harness at directories of
collected PHP web shells and of ordinary PHP and web code, and it reports
recall, false-positive rate and precision on two disjoint splits.

Splitting works per shell family and per clean project, never per file: no
sample from a family the rules were tuned on can leak into the holdout
measurement. The split is seeded, so the same corpus always produces the same
two halves.

Nothing here executes a sample. Files are read as bytes and decoded with
errors replaced; the scan itself only ever reads.

Usage::

    python tools/benchmark.py \\
        --shells /path/to/shell/collections \\
        --clean /path/to/legitimate/code \\
        [--wordpress /path/to/wordpress] \\
        [--seed 20261210] [--dev-fraction 0.7] [--out report.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from shellsweep.hunt import cms
from shellsweep.hunt import heuristics as heur
from shellsweep.hunt.scanner import THRESHOLD_HIGH, THRESHOLD_MEDIUM, RuleSet, scan
from shellsweep.hunt.walker import (
    BINARY_EXTENSIONS,
    DEFAULT_EXTENSIONS,
    NOISE_NAMES,
    Walker,
)

MAX_BYTES = 2 * 1024 * 1024
THRESHOLDS = (THRESHOLD_MEDIUM, 40, THRESHOLD_HIGH)

#: Signatures a shell advertises about itself: banners, panel titles, project
#: names. These label a sample, and they are deliberately *not* the shapes the
#: scanner's own rules look for, so a file proven hostile this way is an
#: independent positive. The share of labelled samples that carry one is
#: reported as ``independent_share``; samples labelled by a dangerous call
#: alone (which is also what the taint rule keys on) are flagged so the recall
#: figure can be read with that bias in mind.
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
    ("upfile", r"move_uploaded_file\s*\("),
)

_FAMILY_RES = tuple((name, re.compile(pattern, re.IGNORECASE)) for name, pattern in FAMILY_MARKERS)


@dataclass
class Sample:
    """One file from either corpus, with everything the metrics need."""

    path: Path
    relative: str
    key: str
    group: str
    digest: str
    size: int
    family: str = ""
    independent: bool = False
    scannable: bool = True
    score: int = 0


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


def detect_family(relative: str, text: str) -> str | None:
    """Return the shell family of a file, from its banner or its path."""
    for name, pattern in _FAMILY_RES:
        if pattern.search(text):
            return name
    parts = [part.lower() for part in re.split(r"[/\\]", relative)]
    for name, _ in FAMILY_MARKERS:
        if any(name in part for part in parts):
            return name
    return None


def has_shell_indicator(text: str) -> bool:
    """Return True when the file holds code a web shell is made of."""
    if heur.dangerous_call_names(text) or heur.obfuscation_call_names(text):
        return True
    return any(pattern.search(text) for _, pattern in _FAMILY_RES)


def discard_reason(text: str) -> str | None:
    """Return why a collected file is not a PHP shell, or None to keep it."""
    if not text.strip():
        return "empty"
    if "\x00" in text:
        return "binary"
    if not heur.looks_like_php(text):
        return "not php"
    if not has_shell_indicator(text):
        return "benign php"
    return None


def is_scannable(path: Path) -> bool:
    """Return True when the walker would read a file of this name."""
    name = path.name.lower()
    if name in NOISE_NAMES:
        return False
    suffix = Walker._suffix(name)
    return suffix in DEFAULT_EXTENSIONS or suffix in BINARY_EXTENSIONS


def collect_shells(roots: list[Path]) -> tuple[list[Sample], Counter[str]]:
    """Label every PHP web shell under ``roots``, and count the rest."""
    dropped: Counter[str] = Counter()
    kept: dict[str, Sample] = {}
    seen = 0
    known = {name for name, _ in FAMILY_MARKERS}
    for root in roots:
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            seen += 1
            try:
                size = path.stat().st_size
            except OSError:
                dropped["unreadable"] += 1
                continue
            if size == 0 or size > MAX_BYTES:
                dropped["empty or oversized"] += 1
                continue
            text = load_text(path)
            reason = discard_reason(text)
            if reason is not None:
                dropped[reason] += 1
                continue
            digest = sha256_file(path)
            if digest in kept:
                dropped["duplicate"] += 1
                continue
            relative = path.relative_to(root).as_posix()
            family = detect_family(relative, text) or "unlabelled"
            kept[digest] = Sample(
                path=path,
                relative=relative,
                key=f"{root.name}/{relative}",
                group=family,
                digest=digest,
                size=size,
                family=family,
                independent=family in known,
                scannable=is_scannable(path),
            )
    dropped["seen"] = seen
    return sorted(kept.values(), key=lambda sample: sample.key), dropped


def collect_clean(roots: list[Path]) -> tuple[list[Sample], Counter[str]]:
    """Collect legitimate files, grouped by the project they came from."""
    dropped: Counter[str] = Counter()
    kept: dict[str, Sample] = {}
    seen = 0
    for root in roots:
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            seen += 1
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
                continue
            kept[digest] = Sample(
                path=path,
                relative=relative,
                key=f"{root.name}/{relative}",
                group=relative.split("/", 1)[0],
                digest=digest,
                size=size,
            )
    dropped["seen"] = seen
    return sorted(kept.values(), key=lambda sample: sample.key), dropped


def split_groups(groups: set[str], fraction: float, seed: int) -> tuple[set[str], set[str]]:
    """Split group names into development and holdout sets, deterministically."""
    ordered = sorted(groups)
    random.Random(seed).shuffle(ordered)
    cut = round(len(ordered) * fraction)
    if len(ordered) > 1:
        cut = min(max(cut, 1), len(ordered) - 1)
    return set(ordered[:cut]), set(ordered[cut:])


def score_corpus(roots: list[Path], ruleset: RuleSet) -> dict[str, int]:
    """Scan each root once and return ``root/relative`` -> score."""
    scores: dict[str, int] = {}
    for root in roots:
        result = scan(root, ruleset=ruleset, min_score=1)
        for finding in result.findings:
            scores[f"{root.name}/{finding.path}"] = finding.score
    return scores


def metrics(shells: list[Sample], clean: list[Sample], threshold: int) -> dict[str, object]:
    """Recall, false-positive rate and precision at one score threshold."""
    positives = [sample for sample in shells if sample.score >= threshold]
    negatives = [sample for sample in clean if sample.score >= threshold]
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


def run(args: argparse.Namespace) -> dict[str, object]:
    """Collect both corpora, score them, and build the report document."""
    shell_roots = [Path(path).resolve() for path in args.shells]
    clean_roots = [Path(path).resolve() for path in args.clean]
    started = time.time()
    shells, shells_dropped = collect_shells(shell_roots)
    _log(f"labelled {len(shells)} PHP shells out of {shells_dropped['seen']} collected files")
    clean, clean_dropped = collect_clean(clean_roots)
    _log(f"collected {len(clean)} legitimate files in {time.time() - started:.0f}s")

    ruleset = RuleSet.from_directory()
    scores = score_corpus(shell_roots, ruleset)
    _log(f"scored the shell corpus, {len(scores)} files flagged")
    before = len(scores)
    scores.update(score_corpus(clean_roots, ruleset))
    _log(f"scored the clean corpus, {len(scores) - before} files flagged")
    for sample in shells + clean:
        sample.score = scores.get(sample.key, 0)

    dev_families, holdout_families = split_groups(
        {sample.group for sample in shells}, args.dev_fraction, args.seed
    )
    dev_projects, holdout_projects = split_groups(
        {sample.group for sample in clean}, args.dev_fraction, args.seed
    )
    splits = {
        "dev": (
            [sample for sample in shells if sample.group in dev_families],
            [sample for sample in clean if sample.group in dev_projects],
        ),
        "holdout": (
            [sample for sample in shells if sample.group in holdout_families],
            [sample for sample in clean if sample.group in holdout_projects],
        ),
    }
    document: dict[str, object] = {
        "seed": args.seed,
        "dev_fraction": args.dev_fraction,
        "corpus": {
            "shell_roots": [str(root) for root in shell_roots],
            "clean_roots": [str(root) for root in clean_roots],
        },
        "shells": {
            "labelled": len(shells),
            "labelled_by_family_signature": sum(1 for s in shells if s.independent),
            "unscannable": [s.relative for s in shells if not s.scannable][:50],
            "families": dict(Counter(s.group for s in shells).most_common()),
            "dropped": dict(shells_dropped.most_common()),
        },
        "clean": {
            "files": len(clean),
            "projects": dict(Counter(s.group for s in clean).most_common()),
            "dropped": dict(clean_dropped.most_common()),
        },
        "split": {
            "dev": {"families": sorted(dev_families), "projects": sorted(dev_projects)},
            "holdout": {
                "families": sorted(holdout_families),
                "projects": sorted(holdout_projects),
            },
        },
        "measurements": {
            name: [metrics(positive, negative, threshold) for threshold in THRESHOLDS]
            for name, (positive, negative) in splits.items()
        },
        "misses": {name: misses(*pair) for name, pair in splits.items()},
    }
    if args.wordpress:
        _log("checking the WordPress tree against the published core checksums")
        document["wordpress"] = wordpress_checks(Path(args.wordpress).resolve(), clean)
    return document


def misses(shells: list[Sample], clean: list[Sample]) -> dict[str, object]:
    """Shells that stay below the medium threshold, and the clean files that do not."""
    undetected = [sample for sample in shells if sample.score < THRESHOLD_MEDIUM]
    flagged = [sample for sample in clean if sample.score >= THRESHOLD_MEDIUM]
    flagged.sort(key=lambda sample: -sample.score)
    return {
        "undetected": len(undetected),
        "undetected_by_family": dict(Counter(s.family for s in undetected).most_common()),
        "undetected_examples": [
            {"path": sample.relative, "family": sample.family, "score": sample.score}
            for sample in undetected[:25]
        ],
        "clean_flagged_examples": [
            {"path": sample.relative, "score": sample.score} for sample in flagged[:25]
        ],
    }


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

    verified: set[str] = set()
    for relative, expected in table.items():
        target = base / relative
        try:
            actual = hashlib.md5(target.read_bytes()).hexdigest()  # noqa: S324 - comparing published checksums
        except OSError:
            continue
        if actual == expected:
            verified.add(relative)
    report = cms.check_wordpress(base, version=version, checksums=table)

    project = wp_root.name
    prefix = f"{project}/"
    dismissed = 0
    flagged_heuristic = 0
    for sample in clean:
        if not sample.relative.startswith(prefix):
            continue
        inside = sample.relative[len(prefix) :]
        if sample.score >= THRESHOLD_MEDIUM:
            flagged_heuristic += 1
            if inside in verified:
                dismissed += 1
    return {
        "version": version,
        "core_files_in_checksum_table": len(table),
        "files_matching_checksum": len(verified),
        "heuristic_findings_in_project": flagged_heuristic,
        "heuristic_findings_dismissed_by_checksum": dismissed,
        "checksum_findings": [finding.path for finding in report.findings],
        "checksum_errors": list(report.errors),
    }


def _log(message: str) -> None:
    """Report progress on stderr, so it stays out of the report itself."""
    print(f"[benchmark] {message}", file=sys.stderr, flush=True)


def _share(value: object) -> str:
    """Format a ratio as a percentage."""
    return f"{float(value) * 100:.2f}%"


def print_report(document: dict[str, object]) -> None:
    """Print the corpus summary and the measurement table."""
    shells = document["shells"]
    clean = document["clean"]
    if not isinstance(shells, dict) or not isinstance(clean, dict):
        raise TypeError("malformed report document")
    print(
        f"shell corpus: {shells['labelled']} labelled files "
        f"({shells['labelled_by_family_signature']} by family signature)"
    )
    print(f"  dropped: {shells['dropped']}")
    print(f"  families: {shells['families']}")
    print(f"  never scanned by the walker: {len(shells['unscannable'])}")
    print(f"clean corpus: {clean['files']} files in {len(clean['projects'])} projects")
    print(f"  dropped: {clean['dropped']}")
    print(f"split seed {document['seed']}, dev fraction {document['dev_fraction']}")
    print("\n| split | threshold | recall | clean flagged | FP rate | precision |")
    print("| ----- | --------- | ------ | ------------- | ------- | --------- |")
    measurements = document["measurements"]
    for name in ("dev", "holdout"):
        for row in measurements[name]:
            print(
                f"| {name} | >={row['threshold']} | "
                f"{row['recalled']}/{row['labelled_shells']} = {_share(row['recall'])} | "
                f"{row['clean_flagged']}/{row['clean_files']} | "
                f"{_share(row['false_positive_rate'])} | {_share(row['precision'])} |"
            )
    for name in ("dev", "holdout"):
        summary = document["misses"][name]
        print(f"\n{name} misses at medium: {summary['undetected']}")
        print(f"  by family: {summary['undetected_by_family']}")
    if "wordpress" in document:
        print(f"\nWordPress core checks: {document['wordpress']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Measure the hunt heuristics on a corpus")
    parser.add_argument(
        "--shells",
        action="append",
        required=True,
        metavar="DIR",
        help="collected PHP web shells (repeatable)",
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
        "--dev-fraction", type=float, default=0.7, help="share of families given to dev"
    )
    parser.add_argument("--out", metavar="FILE", help="write the full report as JSON")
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
