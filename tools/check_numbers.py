"""Check that published numbers match the JSON measurements they claim.

The docs are written by hand; this tool reads the reports and verifies that the
exact figures appear in README.md, docs/BENCHMARK.md, and CHANGELOG.md. It does
not scan a corpus, so it runs in milliseconds in CI.

Usage::

    python tools/check_numbers.py \
        --report report-final.json --baseline report-0.3.1.json \
        --fp-gate fp-gate-wordpress.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

DOCS = ("README.md", "docs/BENCHMARK.md", "CHANGELOG.md", "SECURITY.md")


def load(path: str) -> dict[str, Any]:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return document


def row(report: dict[str, Any], split: str, threshold: int) -> dict[str, Any]:
    measurements = report["measurements"]
    assert isinstance(measurements, dict)
    for entry in measurements[split]["content"]:
        if entry["threshold"] == threshold:
            return entry
    raise KeyError(f"{split} threshold {threshold} is missing")


def percentage(value: float, digits: int = 2) -> str:
    return f"{value * 100:.{digits}f}%"


def build_checks(
    report: dict[str, Any], baseline: dict[str, Any], gate: dict[str, Any]
) -> list[tuple[str, str]]:
    """Return ``(label, exact text)`` pairs that must appear in the docs."""
    checks: list[tuple[str, str]] = []
    for split in ("dev", "holdout"):
        for threshold in (25, 40, 60):
            current = row(report, split, threshold)
            checks.append(
                (
                    f"{split} recall at >={threshold}",
                    f"{current['recalled']}/{current['labelled_shells']} = "
                    f"{percentage(current['recall'], 1)}",
                )
            )
            checks.append(
                (
                    f"{split} clean flagged at >={threshold}",
                    f"{current['clean_flagged']}/{current['clean_files']}",
                )
            )
            if current["clean_flagged"]:
                checks.append(
                    (
                        f"{split} FP rate at >={threshold}",
                        percentage(current["false_positive_rate"]),
                    )
                )

    shells = report["shells"]
    clean = report["clean"]
    assert isinstance(shells, dict) and isinstance(clean, dict)
    checks.append(("shell corpus size", f"{shells['labelled']}"))
    checks.append(("clean corpus size", f"{clean['files']}"))

    checks.append(("gate findings", f"{gate['findings']} finding(s)"))
    checks.append(("gate scanned", f"{gate['scanned']:,}"))
    checks.append(("gate limit", f"--max {gate['limit']}"))

    old = row(baseline, "holdout", 25)
    new = row(report, "holdout", 25)
    checks.append(
        (
            "before/after holdout FP at >=25",
            f"{old['clean_flagged']}/{old['clean_files']} to "
            f"{new['clean_flagged']}/{new['clean_files']}",
        )
    )
    return checks


def fresh_checks(document: dict[str, Any], label: str) -> list[tuple[str, str]]:
    """Return the combined fresh-clean fragment that must appear in the docs."""
    scanned = sum(int(entry["scanned"]) for entry in document.values())
    flagged = sum(int(entry["flagged"]["25"]) for entry in document.values())
    return [(f"{label} fresh-clean combined at >=25", f"{flagged}/{scanned}")]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--fp-gate", required=True)
    parser.add_argument("--fresh", default=None, help="fresh-clean measurement JSON (candidate)")
    parser.add_argument(
        "--fresh-baseline", default=None, help="fresh-clean measurement JSON (previous release)"
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)

    try:
        report = load(args.report)
        baseline = load(args.baseline)
        gate = load(args.fp_gate)
        checks = build_checks(report, baseline, gate)
        if args.fresh:
            checks.extend(fresh_checks(load(args.fresh), "candidate"))
        if args.fresh_baseline:
            checks.extend(fresh_checks(load(args.fresh_baseline), "baseline"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"check-numbers: cannot build the checks: {exc}", file=sys.stderr)
        return 2

    documents = {name: args.root.joinpath(name).read_text(encoding="utf-8") for name in DOCS}
    joined = " ".join("\\n".join(documents.values()).split())
    failures = [(label, text) for label, text in checks if text not in joined]

    # The version is a claim too, and the release version must agree with the
    # package and the changelog heading.
    init_text = args.root.joinpath("src/shellsweep/__init__.py").read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*"([^"]+)"', init_text)
    if match is None:
        print("check-numbers: cannot read the package version", file=sys.stderr)
        return 2
    version = match.group(1)
    if version != report["version"]:
        failures.append(("report version", f"report says {report['version']}, code says {version}"))
    if f"## [{version}] - " not in documents["CHANGELOG.md"]:
        failures.append(("changelog version", f"## [{version}] - <date>"))

    if failures:
        for label, text in failures:
            print(f"MISMATCH {label}: expected {text!r}", file=sys.stderr)
        print(f"{len(failures)} number(s) do not match the JSON reports", file=sys.stderr)
        return 1
    print(f"check-numbers: {len(checks)} figures agree with the JSON reports")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
