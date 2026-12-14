"""Check PyPI for a newer release and print a short upgrade hint.

The check is deliberately small and polite:

* it stores the answer in the user's cache directory, so the ordinary run does
  not wait on a request every time. A known update is kept for
  :data:`CACHE_TTL_SECONDS`, an "up to date" answer is rechecked after
  :data:`UP_TO_DATE_TTL_SECONDS`, and a failed request after
  :data:`FAILED_TTL_SECONDS`;
* by default it only runs on an interactive terminal, and never under CI, so
  scripts and pipelines are unaffected;
* a failure of any kind is silent, because a scan must not fail over an update
  notice;
* the notice goes to stderr, leaving ``--json`` and ``--sarif`` on stdout
  untouched.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import IO

from . import __version__

PYPI_URL = "https://pypi.org/pypi/shellsweep/json"
CACHE_TTL_SECONDS = 24 * 60 * 60
#: A release published minutes after an "up to date" answer must not stay
#: invisible for a whole day, so the quiet answer is short-lived.
UP_TO_DATE_TTL_SECONDS = 60 * 60
#: Offline and blocked requests are common on a server. Retry soon, and never
#: remember a failure for as long as a real answer.
FAILED_TTL_SECONDS = 15 * 60
HTTP_TIMEOUT_SECONDS = 1.5
ENV_DISABLE = "SHELLSWEEP_NO_UPDATE_CHECK"

_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+)*)")

Fetcher = Callable[[], "str | None"]


def parse_version(value: str) -> tuple[int, ...] | None:
    """Return the numeric parts of a release string, or None when unparseable.

    Only the leading ``X.Y.Z`` is used. A pre-release suffix is ignored on
    purpose: a scanner does not need to reason about release candidates.
    """
    match = _VERSION_RE.match(value.strip())
    if match is None:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def is_newer(latest: str, current: str) -> bool:
    """Return True when ``latest`` is a higher version than ``current``."""
    new = parse_version(latest)
    old = parse_version(current)
    if new is None or old is None:
        return False
    width = max(len(new), len(old))
    return new + (0,) * (width - len(new)) > old + (0,) * (width - len(old))


def cache_file() -> Path:
    """Return the cache path used to remember the last PyPI answer."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "shellsweep" / "update.json"
    base = os.environ.get("XDG_CACHE_HOME")
    if base:
        return Path(base) / "shellsweep" / "update.json"
    return Path.home() / ".cache" / "shellsweep" / "update.json"


def _read_cache(path: Path) -> tuple[float, str | None] | None:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    checked_at = document.get("checked_at")
    latest = document.get("latest")
    if not isinstance(checked_at, (int, float)) or isinstance(checked_at, bool):
        return None
    if latest is not None and not isinstance(latest, str):
        return None
    return float(checked_at), latest


def _write_cache(path: Path, checked_at: float, latest: str | None) -> None:
    payload = json.dumps({"checked_at": checked_at, "latest": latest})
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(payload, encoding="utf-8")
        os.replace(temporary, path)
    except OSError:
        try:
            temporary.unlink()
        except OSError:
            pass


def fetch_latest(timeout: float = HTTP_TIMEOUT_SECONDS) -> str | None:
    """Return the newest release on PyPI, or None when it cannot be read."""
    request = urllib.request.Request(
        PYPI_URL,
        headers={
            "Accept": "application/json",
            "User-Agent": f"shellsweep/{__version__}",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if getattr(response, "status", 200) != 200:
                return None
            document = json.loads(response.read(200_000).decode("utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(document, dict):
        return None
    info = document.get("info")
    if not isinstance(info, dict):
        return None
    version = info.get("version")
    return version if isinstance(version, str) else None


def latest_version(
    *,
    now: float | None = None,
    ttl: float = CACHE_TTL_SECONDS,
    fetch: Fetcher | None = None,
    cache_path: Path | None = None,
) -> str | None:
    """Return the newest known version, using the cache while it is fresh."""
    moment = time.time() if now is None else now
    path = cache_file() if cache_path is None else cache_path
    cached = _read_cache(path)
    if ttl > 0 and cached is not None:
        checked_at, cached_latest = cached
        if cached_latest is None:
            max_age = min(ttl, FAILED_TTL_SECONDS)
        elif is_newer(cached_latest, __version__):
            max_age = ttl
        else:
            max_age = min(ttl, UP_TO_DATE_TTL_SECONDS)
        if moment - checked_at < max_age:
            return cached_latest
    fetcher = fetch_latest if fetch is None else fetch
    latest = fetcher()
    _write_cache(path, moment, latest)
    return latest


def format_notice(latest: str, current: str) -> str:
    """Build the two-line message shown when a newer release exists."""
    return (
        f"Update available: shellsweep {latest} (installed {current})\n"
        "Upgrade: pipx upgrade shellsweep  or  pip install --upgrade shellsweep"
    )


def maybe_notify_update(
    *,
    force: bool = False,
    enabled: bool = True,
    stream: IO[str] | None = None,
    current: str | None = None,
    now: float | None = None,
    fetch: Fetcher | None = None,
    cache_path: Path | None = None,
) -> str | None:
    """Print an upgrade hint when PyPI has a newer release.

    ``force`` (the ``--check-update`` flag) skips the terminal/CI guard and the
    cache, and reports an up-to-date or failed check instead of staying quiet.
    Returns the notice that was printed, or None.
    """
    if not enabled or os.environ.get(ENV_DISABLE):
        return None
    out = sys.stderr if stream is None else stream
    if not force:
        if os.environ.get("CI"):
            return None
        isatty = getattr(out, "isatty", None)
        try:
            if isatty is None or not isatty():
                return None
        except OSError:
            return None
    installed = __version__ if current is None else current
    latest = latest_version(
        now=now,
        ttl=0.0 if force else CACHE_TTL_SECONDS,
        fetch=fetch,
        cache_path=cache_path,
    )
    if latest is None:
        if force:
            print("shellsweep: could not check PyPI for updates.", file=out)
        return None
    if not is_newer(latest, installed):
        if force:
            print(f"shellsweep {installed} is up to date.", file=out)
        return None
    notice = format_notice(latest, installed)
    print(notice, file=out)
    return notice


__all__ = [
    "CACHE_TTL_SECONDS",
    "ENV_DISABLE",
    "FAILED_TTL_SECONDS",
    "PYPI_URL",
    "UP_TO_DATE_TTL_SECONDS",
    "cache_file",
    "fetch_latest",
    "format_notice",
    "is_newer",
    "latest_version",
    "maybe_notify_update",
    "parse_version",
]
