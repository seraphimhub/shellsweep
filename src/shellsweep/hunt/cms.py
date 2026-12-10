"""WordPress core integrity checks.

The official checksum API tells us the MD5 of every file in a given core
release. Comparing a local tree against that list is the one part of a hunt
that is authoritative rather than heuristic: a modified ``wp-admin`` file is
not a suspicion, it is a fact.

The network call is opt-in. ``checksums`` can be injected, which keeps the
comparison testable and lets a caller use a cached response on an air-gapped
host.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .heuristics import Signal
from .scanner import Finding, level_for_score

CHECKSUM_URL = "https://api.wordpress.org/core/checksums/1.0/"
DEFAULT_LOCALE = "en_US"
DEFAULT_TIMEOUT = 15.0

#: Directories that belong to WordPress core. A stray file in either is worth
#: reporting; ``wp-content`` is deliberately excluded because users and plugins
#: are supposed to write there.
CORE_DIRS = ("wp-admin", "wp-includes")

#: Only executable or server-config files are reported as unknown. Core trees
#: occasionally accumulate editor swap files and thumbnails, and flagging those
#: would bury the real finding.
EXECUTABLE_SUFFIXES = frozenset(
    {"php", "php3", "php4", "php5", "php7", "php8", "phtml", "pht", "phar", "inc"}
)

_VERSIONS_TMPL = re.compile(r"\$wp_version\s*=\s*'([^']+)'")


@dataclass
class CmsReport:
    """Outcome of one WordPress integrity check."""

    version: str
    checksums_checked: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def find_wordpress_root(path: Path | str) -> Path | None:
    """Return the WordPress root under ``path``, or None.

    Both a web root and a parent directory containing a ``wordpress/`` folder
    are accepted, which covers the common layouts.
    """
    base = Path(path)
    for candidate in (base, base / "wordpress"):
        if (candidate / "wp-includes" / "version.php").is_file():
            return candidate
    return None


def read_version(root: Path | str) -> str | None:
    """Read ``$wp_version`` from ``wp-includes/version.php``."""
    version_file = Path(root) / "wp-includes" / "version.php"
    try:
        text = version_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = _VERSIONS_TMPL.search(text)
    return match.group(1).strip() if match else None


def fetch_checksums(
    version: str,
    *,
    locale: str = DEFAULT_LOCALE,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, str]:
    """Fetch the official core checksums for ``version``.

    Raises:
        OSError: the API could not be reached.
        ValueError: the response was not a checksum document.
    """
    query = urllib.parse.urlencode({"version": version, "locale": locale})
    request = urllib.request.Request(
        f"{CHECKSUM_URL}?{query}",
        headers={"User-Agent": "shellsweep", "Accept": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = response.read().decode("utf-8", errors="replace")

    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ValueError(f"checksum API returned invalid JSON: {exc}") from exc

    checksums = document.get("checksums") if isinstance(document, dict) else None
    if not isinstance(checksums, dict) or not checksums:
        raise ValueError(f"no checksums published for WordPress {version} ({locale})")
    return {str(name): str(digest) for name, digest in checksums.items()}


def _md5(path: Path) -> str | None:
    digest = hashlib.md5()  # noqa: S324 - verifying a published checksum, not securing data
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def _finding(root: Path, relative: str, score: int, reason: Signal) -> Finding:
    target = root / relative
    try:
        stat = target.stat()
        size, mtime = stat.st_size, stat.st_mtime
    except OSError:
        size, mtime = 0, 0.0
    return Finding(
        path=relative,
        score=score,
        level=level_for_score(score),
        reasons=[reason],
        size=size,
        mtime=mtime,
    )


def _scan_unknown(root: Path, known: dict[str, str]) -> list[Finding]:
    """Find executable files in core directories that WordPress does not ship."""
    findings: list[Finding] = []
    for directory in CORE_DIRS:
        base = root / directory
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(root).as_posix()
            if relative in known:
                continue
            suffix = path.suffix.lower().lstrip(".")
            name = path.name.lower()
            if suffix not in EXECUTABLE_SUFFIXES and name not in (".htaccess", ".user.ini"):
                continue
            findings.append(
                _finding(
                    root,
                    relative,
                    45,
                    Signal(
                        rule_id="cms.wordpress_unknown_file",
                        description="file is not part of WordPress core",
                        weight=45,
                        line=0,
                        excerpt=relative,
                    ),
                )
            )
    return findings


def check_wordpress(
    root: Path | str,
    *,
    version: str | None = None,
    checksums: dict[str, str] | None = None,
    locale: str = DEFAULT_LOCALE,
    timeout: float = DEFAULT_TIMEOUT,
) -> CmsReport:
    """Compare a WordPress tree against the official core checksums.

    Args:
        root: WordPress root, or a directory containing one.
        version: Core version; read from ``version.php`` when omitted.
        checksums: Pre-fetched checksum map. When omitted the API is queried.
        locale: Locale used when fetching checksums.
        timeout: Network timeout for the checksum request.

    Raises:
        FileNotFoundError: no WordPress installation was found.
        ValueError: the core version could not be determined, or no checksums
            are available for it.
        OSError: the checksum API was unreachable.
    """
    base = find_wordpress_root(root)
    if base is None:
        raise FileNotFoundError(f"no WordPress installation found under {root}")

    detected = version or read_version(base)
    if not detected:
        raise ValueError("could not determine the WordPress core version")

    table = checksums if checksums is not None else fetch_checksums(detected, locale=locale)
    report = CmsReport(version=detected)

    for relative, expected in table.items():
        target = base / relative
        if not target.is_file():
            report.findings.append(
                _finding(
                    base,
                    relative,
                    50,
                    Signal(
                        rule_id="cms.wordpress_missing_file",
                        description="core file is missing from the installation",
                        weight=50,
                        line=0,
                        excerpt=relative,
                    ),
                )
            )
            continue
        report.checksums_checked += 1
        actual = _md5(target)
        if actual is None:
            report.errors.append(f"unreadable: {relative}")
            continue
        if actual != expected:
            report.findings.append(
                _finding(
                    base,
                    relative,
                    70,
                    Signal(
                        rule_id="cms.wordpress_modified_file",
                        description="core file has been modified",
                        weight=70,
                        line=0,
                        excerpt=relative,
                    ),
                )
            )

    report.findings.extend(_scan_unknown(base, table))
    report.findings.sort(key=lambda finding: (-finding.score, finding.path))
    return report


__all__ = [
    "CHECKSUM_URL",
    "CORE_DIRS",
    "CmsReport",
    "check_wordpress",
    "fetch_checksums",
    "find_wordpress_root",
    "read_version",
]
