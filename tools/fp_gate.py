"""Fail a CI job when a clean tree crosses a pinned false-positive limit.

The limit is a number measured on a real run, not a guess. The job downloads a
clean tree from an official source, checks its hash, and calls this tool with
the limit recorded in docs/BENCHMARK.md. The tool reads files only.

Usage::

    python tools/fp_gate.py /path/to/clean --max 3 --json-out fp.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from shellsweep.hunt.scanner import THRESHOLD_MEDIUM, scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clean", type=Path, help="clean tree to scan")
    parser.add_argument(
        "--max",
        type=int,
        required=True,
        metavar="N",
        help="largest allowed number of findings at >=25",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="write the measurement here")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.clean.is_dir():
        print(f"fp-gate: not a directory: {args.clean}", file=sys.stderr)
        return 2
    if args.max < 0:
        print("fp-gate: --max must not be negative", file=sys.stderr)
        return 2

    result = scan(args.clean, min_score=THRESHOLD_MEDIUM)
    count = len(result.findings)
    print(
        f"fp-gate: {count} finding(s) at >={THRESHOLD_MEDIUM} in "
        f"{result.stats.scanned} scanned file(s); limit {args.max}"
    )
    for finding in result.findings[:25]:
        print(f"  {finding.score:3d}  {finding.path}")

    if args.json_out is not None:
        document = {
            "clean": str(args.clean),
            "scanned": result.stats.scanned,
            "threshold": THRESHOLD_MEDIUM,
            "findings": count,
            "limit": args.max,
            "paths": [finding.path for finding in result.findings],
        }
        args.json_out.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return 1 if count > args.max else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
