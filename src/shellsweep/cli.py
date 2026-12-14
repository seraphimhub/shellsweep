"""Command line entry point.

Exit codes are meaningful so the tool can run unattended:

* ``0`` - clean, nothing at or above the ``--fail-on`` level
* ``1`` - at least one finding at or above ``--fail-on`` (default ``low``)
* ``2`` - usage or runtime error
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__, update
from .exposed import baseline as exposed_baseline
from .exposed import check_paths as check_exposed
from .hunt import cms, logs
from .hunt.scanner import (
    Finding,
    RuleSet,
    diff_findings,
    load_baseline,
    scan,
    write_baseline,
)
from .hunt.yara_scan import YaraRuleError, YaraRuleSet
from .report import json_report, sarif, table, theme

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

PROG = "shellsweep"

#: Severity order used by ``--fail-on``. A finding fails the run when its level
#: is at or above the chosen one.
LEVEL_RANK = {"low": 1, "medium": 2, "high": 3}
CONFIDENCE_LEVEL = {"confirmed": "high", "likely": "medium", "possible": "low"}


class _VersionAction(argparse.Action):
    """Print the version, then give the same update notice as a scan.

    ``argparse``'s built-in version action exits during parsing, before the
    post-command check runs. Users type ``--version`` to see whether they are
    current, so this action must report a newer release as well.
    """

    def __init__(
        self,
        option_strings: Sequence[str],
        dest: str,
        default: str | None = None,
        help: str | None = None,
    ) -> None:
        super().__init__(option_strings, dest, nargs=0, default=default, help=help)

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        print(f"{PROG} {__version__}")
        update.maybe_notify_update()
        parser.exit()


def _add_update_flags(parser: argparse.ArgumentParser) -> None:
    """Add the opt-out and force-check flags shared by both subcommands."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--check-update",
        action="store_true",
        help="check PyPI for a newer release now and print the result",
    )
    group.add_argument(
        "--no-update-check",
        action="store_true",
        help="skip the cached release check after this run",
    )


def _fail_on_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high"),
        default="low",
        help=(
            "return exit code 1 only for findings at or above this level "
            "(default: low, so any finding fails)"
        ),
    )


def exits_nonzero(levels: Sequence[str], fail_on: str) -> bool:
    """Return True when any level is at or above ``fail_on``."""
    floor = LEVEL_RANK.get(fail_on, 1)
    return any(LEVEL_RANK.get(level, 1) >= floor for level in levels)


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Scan a web root for web shells and suspicious files, "
            "or check a domain for publicly exposed sensitive paths."
        ),
        epilog="Read-only: hunt never modifies or deletes anything it scans.",
    )
    parser.add_argument("--version", action=_VersionAction, help="show the version and exit")
    subparsers = parser.add_subparsers(dest="command", required=True)

    _add_hunt_parser(subparsers)
    _add_exposed_parser(subparsers)
    return parser


def _add_hunt_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    hunt = subparsers.add_parser(
        "hunt",
        help="scan a local web root for web shells",
        description="Walk a directory tree and score every file for web shell indicators.",
    )
    hunt.add_argument(
        "path",
        type=Path,
        nargs="?",
        default=None,
        help="web root to scan",
    )
    hunt.add_argument(
        "--list-rules",
        action="store_true",
        help="print the loaded rules (id, weight, type, description) and exit",
    )
    hunt.add_argument(
        "--min-score",
        type=int,
        default=25,
        metavar="N",
        help="only report files scoring at least N (default: 25, i.e. medium and above)",
    )
    hunt.add_argument(
        "--rules",
        type=Path,
        default=None,
        metavar="DIR",
        help="load detection rules from DIR instead of the bundled set",
    )
    hunt.add_argument(
        "--ext",
        default=None,
        metavar="LIST",
        help="comma-separated extensions to scan, e.g. 'php,js' (default: built-in set)",
    )
    hunt.add_argument(
        "--exclude",
        default=None,
        metavar="LIST",
        help="comma-separated directory names to skip (added to the default set)",
    )
    hunt.add_argument(
        "--max-size",
        type=int,
        default=None,
        metavar="BYTES",
        help="skip files larger than BYTES (default: 2 MiB)",
    )
    hunt.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="follow symlinked directories (off by default; avoids symlink loops)",
    )
    hunt.add_argument(
        "--no-context",
        action="store_true",
        help="disable location, filename, permission, and magic-byte checks",
    )
    hunt.add_argument(
        "--yara-rules",
        type=Path,
        default=None,
        metavar="DIR",
        help=(
            "add signals from YARA rules in DIR (needs the optional "
            "shellsweep[yara] extra; experimental)"
        ),
    )
    hunt.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    hunt.add_argument("--sarif", action="store_true", help="emit SARIF 2.1.0")
    hunt.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="list every reason per finding, not just the strongest",
    )
    hunt.add_argument(
        "--wordpress",
        action="store_true",
        help="verify WordPress core files against the official checksum API",
    )
    hunt.add_argument(
        "--wp-locale",
        default="en_US",
        metavar="LOCALE",
        help="locale used for the WordPress checksum lookup (default: en_US)",
    )
    hunt.add_argument(
        "--access-log",
        type=Path,
        default=None,
        metavar="FILE",
        help="correlate findings with an nginx or Apache access log",
    )
    hunt.add_argument(
        "--baseline",
        type=Path,
        default=None,
        metavar="FILE",
        help="write the current findings to FILE as a baseline",
    )
    hunt.add_argument(
        "--diff",
        type=Path,
        default=None,
        metavar="FILE",
        help="compare against a baseline and report only new or worsened findings",
    )
    _fail_on_argument(hunt)
    _add_update_flags(hunt)


def _add_exposed_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    exposed = subparsers.add_parser(
        "exposed",
        help="check a domain for publicly exposed sensitive paths",
        description=(
            "Request a catalogue of sensitive paths and validate the response body. "
            "Only use this against domains you own or have written permission to test."
        ),
    )
    exposed.add_argument("url", help="target base URL, e.g. https://example.com")
    exposed.add_argument(
        "--paths",
        type=Path,
        default=None,
        metavar="FILE",
        help="load a custom path catalogue instead of the bundled one",
    )
    exposed.add_argument(
        "--path",
        dest="extra_paths",
        action="append",
        default=None,
        metavar="PATH",
        help="also check PATH, on top of the catalogue (repeatable)",
    )
    exposed.add_argument(
        "--wordlist",
        type=Path,
        default=None,
        metavar="FILE",
        help=(
            "also check every path in FILE, one per line, optionally followed by a validator kind"
        ),
    )
    exposed.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        metavar="SECONDS",
        help="per-request timeout (default: 10)",
    )
    exposed.add_argument(
        "--concurrency",
        type=int,
        default=4,
        metavar="N",
        help="parallel requests (default: 4)",
    )
    exposed.add_argument(
        "--delay",
        type=float,
        default=0.2,
        metavar="SECONDS",
        help="minimum gap between requests (default: 0.2)",
    )
    exposed.add_argument(
        "--retries",
        type=int,
        default=1,
        metavar="N",
        help=(
            "retry a failed connection or a 429/5xx response N times (default: 1, set 0 to disable)"
        ),
    )
    exposed.add_argument(
        "--insecure",
        action="store_true",
        help="skip TLS certificate verification (lab and self-signed hosts only)",
    )
    exposed.add_argument(
        "--baseline",
        type=Path,
        default=None,
        metavar="FILE",
        help="write the current exposures to FILE as a baseline",
    )
    exposed.add_argument(
        "--diff",
        type=Path,
        default=None,
        metavar="FILE",
        help="report only exposures that are new or worse than in a baseline",
    )
    exposed.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    exposed.add_argument("--sarif", action="store_true", help="emit SARIF 2.1.0")
    exposed.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="show the matched evidence for every result",
    )
    _fail_on_argument(exposed)
    _add_update_flags(exposed)


def _parse_list(value: str | None) -> frozenset[str] | None:
    """Parse a comma-separated CLI list into a lowercase set."""
    if not value:
        return None
    items = [item.strip().lower().lstrip(".") for item in value.split(",")]
    return frozenset(item for item in items if item)


def _list_rules(rules_dir: Path | None) -> int:
    """Print the rules that a hunt run would load."""
    try:
        ruleset = RuleSet.from_directory(rules_dir)
    except (FileNotFoundError, ValueError) as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    header = f"{'ID':<38} {'WEIGHT':>6}  {'TYPE':<7} DESCRIPTION"
    print(header)
    print("-" * len(header))
    for rule in sorted(ruleset.rules, key=lambda item: item.id):
        print(f"{rule.id:<38} {rule.weight:>6}  {rule.type:<7} {rule.description}")
    print(f"\n{len(ruleset.rules)} rule(s) loaded.")
    return EXIT_CLEAN


def run_hunt(args: argparse.Namespace) -> int:
    """Execute the ``hunt`` subcommand and return an exit code."""
    if args.list_rules:
        return _list_rules(args.rules)
    if args.path is None:
        print(
            f"{PROG}: error: hunt needs a path to scan (or --list-rules)",
            file=sys.stderr,
        )
        return EXIT_ERROR
    if not args.path.exists():
        print(f"{PROG}: error: path does not exist: {args.path}", file=sys.stderr)
        return EXIT_ERROR
    if not args.path.is_dir():
        print(f"{PROG}: error: not a directory: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    try:
        ruleset = RuleSet.from_directory(args.rules)
    except (FileNotFoundError, ValueError) as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    extra_signals = None
    if args.yara_rules is not None:
        try:
            yara_rules = YaraRuleSet.from_directory(args.yara_rules)
        except (FileNotFoundError, YaraRuleError) as exc:
            print(f"{PROG}: error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        extra_signals = yara_rules.signals

    try:
        result = scan(
            args.path,
            ruleset=ruleset,
            min_score=max(args.min_score, 1),
            enable_context=not args.no_context,
            extensions=_parse_list(args.ext),
            excludes=_coerce_excludes(args.exclude),
            max_bytes=args.max_size,
            follow_symlinks=args.follow_symlinks,
            extra_signals=extra_signals,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print(f"{PROG}: interrupted", file=sys.stderr)
        return EXIT_ERROR

    cms_report = None
    if args.wordpress:
        try:
            cms_report = cms.check_wordpress(args.path, locale=args.wp_locale)
        except (FileNotFoundError, OSError, ValueError) as exc:
            print(f"{PROG}: warning: WordPress check skipped: {exc}", file=sys.stderr)
        else:
            result.findings.extend(cms_report.findings)
            result.findings.sort(key=lambda finding: (-finding.score, finding.path))

    findings = result.findings
    if args.diff is not None:
        try:
            baseline = load_baseline(args.diff)
        except (OSError, ValueError) as exc:
            print(f"{PROG}: error: cannot read baseline {args.diff}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        findings = diff_findings(findings, baseline)

    if args.baseline is not None:
        try:
            write_baseline(result, args.baseline)
        except OSError as exc:
            print(f"{PROG}: error: cannot write baseline: {exc}", file=sys.stderr)
            return EXIT_ERROR
        if not args.json and not args.sarif:
            print(f"Baseline written to {args.baseline} ({len(result.findings)} finding(s)).")

    access = None
    if args.access_log is not None:
        try:
            access = logs.correlate(findings, args.access_log)
        except OSError as exc:
            print(f"{PROG}: error: cannot read access log: {exc}", file=sys.stderr)
            return EXIT_ERROR
        # A successful POST (or a shell parameter in a 2xx request) is proof
        # that the file ran, so it raises the score and sorts the file first.
        logs.apply_access(findings, access)

    if args.sarif:
        document = sarif.build(findings, result.root)
        print(sarif.dumps(document))
    elif args.json:
        payload = result.as_dict()
        # A diff rewrites the finding list and the level tally, so rebuild both
        # from the post-diff set rather than reporting the raw scan.
        payload["findings"] = [finding.as_dict() for finding in findings]
        payload["counts"] = _recount(findings)
        payload["diff_applied"] = args.diff is not None
        if access is not None:
            payload["access_log"] = {
                path: record.as_dict() for path, record in sorted(access.items())
            }
        if cms_report is not None:
            payload["wordpress"] = {
                "version": cms_report.version,
                "core_files_verified": cms_report.checksums_checked,
                "issues": len(cms_report.findings),
                "errors": cms_report.errors,
            }
        print(json_report.dumps(json_report.envelope("hunt", payload)))
    else:
        painter = theme.Painter(theme.color_enabled())
        print(table.render_findings(findings, painter, verbose=args.verbose, access=access))
        print()
        print(table.render_scan_summary(result, painter))
        if cms_report is not None:
            print(
                f"WordPress {cms_report.version}: "
                f"{cms_report.checksums_checked} core file(s) verified, "
                f"{len(cms_report.findings)} issue(s)."
            )
        if access is not None:
            hits = sum(record.count for record in access.values())
            print(f"Access log: {hits} request(s) matched flagged file(s).")

    return (
        EXIT_FINDINGS
        if exits_nonzero([finding.level for finding in findings], args.fail_on)
        else EXIT_CLEAN
    )


def run_exposed(args: argparse.Namespace) -> int:
    """Execute the ``exposed`` subcommand and return an exit code."""
    print(
        f"{PROG}: only scan domains you own or have written authorisation to test.",
        file=sys.stderr,
    )
    try:
        report = check_exposed(
            args.url,
            paths_file=args.paths,
            timeout=args.timeout,
            concurrency=args.concurrency,
            delay=args.delay,
            verify_tls=not args.insecure,
            extra_paths=args.extra_paths or (),
            wordlist_file=args.wordlist,
            retries=max(args.retries, 0),
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.baseline is not None:
        try:
            exposed_baseline.write_baseline(report, args.baseline)
        except OSError as exc:
            print(f"{PROG}: error: cannot write baseline: {exc}", file=sys.stderr)
            return EXIT_ERROR
        if not args.json and not args.sarif:
            print(f"Baseline written to {args.baseline} ({len(report.results)} finding(s)).")

    suppressed = 0
    if args.diff is not None:
        try:
            baseline = exposed_baseline.load_baseline(args.diff)
        except (OSError, ValueError) as exc:
            print(f"{PROG}: error: cannot read baseline {args.diff}: {exc}", file=sys.stderr)
            return EXIT_ERROR
        fresh = exposed_baseline.filter_new(report.results, baseline)
        suppressed = len(report.results) - len(fresh)
        if baseline.target and baseline.target != report.target:
            print(
                f"{PROG}: warning: baseline covers {baseline.target}, not {report.target}",
                file=sys.stderr,
            )
        report = exposed_baseline.replace_results(report, fresh)

    if args.sarif:
        print(sarif.dumps(sarif.build_exposed(report.results, report.target)))
    elif args.json:
        payload = report.as_dict()
        payload["diff_applied"] = args.diff is not None
        payload["suppressed"] = suppressed
        print(json_report.dumps(json_report.envelope("exposed", payload)))
    else:
        painter = theme.Painter(theme.color_enabled())
        print(table.render_exposed(report.results, painter, verbose=args.verbose))
        print()
        print(table.render_exposed_summary(report, painter))
        if args.diff is not None:
            print(f"Diff: {suppressed} known finding(s) suppressed.")

    return (
        EXIT_FINDINGS
        if exits_nonzero(
            [CONFIDENCE_LEVEL.get(result.confidence, "low") for result in report.results],
            args.fail_on,
        )
        else EXIT_CLEAN
    )


def _coerce_excludes(value: str | None) -> frozenset[str] | None:
    """Merge user-supplied excludes with the defaults."""
    from .hunt.walker import DEFAULT_EXCLUDES

    extra = _parse_list(value)
    if not extra:
        return None
    return frozenset(DEFAULT_EXCLUDES | set(extra))


def _recount(findings: Sequence[Finding]) -> dict[str, int]:
    """Recount levels after a diff, so the JSON summary matches the output."""
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.level] = counts.get(finding.level, 0) + 1
    return counts


def main(argv: Sequence[str] | None = None) -> int:
    """Program entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "hunt":
        code = run_hunt(args)
    elif args.command == "exposed":
        code = run_exposed(args)
    else:
        parser.print_help(sys.stderr)
        return EXIT_ERROR
    # A usage error is not the moment to talk about updates. Every other mode,
    # including --list-rules and --version, reports a newer release.
    if code != EXIT_ERROR:
        update.maybe_notify_update(
            force=args.check_update,
            enabled=not args.no_update_check,
        )
    return code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
