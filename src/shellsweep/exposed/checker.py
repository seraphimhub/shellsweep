"""HTTP checker for publicly exposed paths.

Requests are deliberately boring: ``GET`` only, a truthful ``User-Agent``,
a timeout, a global delay between requests, and a small worker pool. The
checker makes one control request to a random path first, so a site that
answers ``200`` to everything does not produce a page of false positives.
"""

from __future__ import annotations

import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import __version__
from .._yaml import YAMLError, safe_load
from . import soft404, validators

DEFAULT_PATHS_FILE = Path(__file__).resolve().parent.parent / "data" / "paths.yaml"
USER_AGENT = f"shellsweep/{__version__}"
DEFAULT_TIMEOUT = 10.0
DEFAULT_CONCURRENCY = 4
DEFAULT_DELAY = 0.2
DEFAULT_MAX_BYTES = 64 * 1024
DEFAULT_RETRIES = 1
#: Status codes that mean "try again", not "this is what the file says".
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
#: Longest Retry-After the checker will honour; a hostile header must not stall a run.
MAX_RETRY_AFTER = 5.0
#: Kind used for paths that arrive without a validator, from ``--path`` or a
#: wordlist line with no second column.
EXTRA_KIND = "auto"


@dataclass(frozen=True)
class PathSpec:
    """One catalogue entry."""

    path: str
    kind: str
    description: str = ""


@dataclass
class CheckResult:
    """A path that is actually exposed."""

    url: str
    path: str
    status: int
    confidence: str
    reason: str
    evidence: str = ""
    content_type: str = ""
    length: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "path": self.path,
            "status": self.status,
            "confidence": self.confidence,
            "reason": self.reason,
            "evidence": self.evidence,
            "content_type": self.content_type,
            "length": self.length,
        }


@dataclass
class ExposedReport:
    """Everything one exposed-path check produced."""

    target: str
    results: list[CheckResult] = field(default_factory=list)
    checked: int = 0
    errors: list[str] = field(default_factory=list)
    duration: float = 0.0

    @property
    def counts(self) -> dict[str, int]:
        tally = {validators.CONFIRMED: 0, validators.LIKELY: 0, validators.POSSIBLE: 0}
        for result in self.results:
            tally[result.confidence] = tally.get(result.confidence, 0) + 1
        return tally

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "checked": self.checked,
            "errors": self.errors,
            "counts": self.counts,
            "duration_seconds": round(self.duration, 3),
            "exposed": [result.as_dict() for result in self.results],
        }


class RateLimiter:
    """Space requests evenly, across all workers."""

    def __init__(self, delay: float) -> None:
        self.delay = max(delay, 0.0)
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if self.delay <= 0:
            return
        with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._next)
            self._next = scheduled + self.delay
            sleep_for = scheduled - now
        if sleep_for > 0:
            time.sleep(sleep_for)


@dataclass
class _RawResponse:
    status: int
    content_type: str
    headers: dict[str, str]
    raw: bytes
    body: str
    final_url: str


def load_catalogue(path: Path | str | None = None) -> list[PathSpec]:
    """Load the path catalogue from YAML.

    Raises:
        FileNotFoundError: the file does not exist.
        ValueError: the document is malformed.
    """
    source = Path(path) if path is not None else DEFAULT_PATHS_FILE
    if not source.is_file():
        raise FileNotFoundError(f"path catalogue not found: {source}")

    try:
        document = safe_load(source.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, YAMLError) as exc:
        # The CLI catches ValueError and exits 2; a YAMLError would print a
        # traceback instead, for a file the operator was asked to fix.
        raise ValueError(f"{source.name}: not a valid path catalogue: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"{source.name}: top level must be a mapping")
    entries = document.get("paths")
    if not isinstance(entries, list):
        raise ValueError(f"{source.name}: 'paths' must be a list")

    catalogue: list[PathSpec] = []
    for item in entries:
        if not isinstance(item, dict) or "path" not in item or "kind" not in item:
            raise ValueError(f"{source.name}: each entry needs 'path' and 'kind'")
        kind = str(item["kind"])
        if kind not in validators.VALIDATORS:
            raise ValueError(f"{source.name}: unknown validator kind {kind!r}")
        catalogue.append(
            PathSpec(
                path=str(item["path"]).lstrip("/"),
                kind=kind,
                description=str(item.get("description", "")),
            )
        )
    return catalogue


def _spec_from_line(line: str) -> PathSpec | None:
    """Parse one wordlist line: ``path`` or ``path kind``."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    parts = text.split()
    path = parts[0].lstrip("/")
    kind = parts[1] if len(parts) > 1 else EXTRA_KIND
    if not path:
        raise ValueError("empty path")
    if kind not in validators.VALIDATORS:
        raise ValueError(f"unknown validator kind {kind!r}")
    return PathSpec(path=path, kind=kind)


def load_wordlist(path: Path | str) -> list[PathSpec]:
    """Load extra paths from a wordlist file.

    Each line is a path, optionally followed by a validator kind. Blank lines
    and lines starting with ``#`` are skipped. Without a kind the line gets
    ``auto``, which tries every validator and keeps the strongest result.

    Raises:
        FileNotFoundError: the file does not exist.
        ValueError: a line names an unknown kind.
    """
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"wordlist not found: {source}")
    try:
        text = source.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{source.name}: not valid UTF-8: {exc}") from exc

    specs: list[PathSpec] = []
    for number, line in enumerate(text.splitlines(), start=1):
        try:
            spec = _spec_from_line(line)
        except ValueError as exc:
            raise ValueError(f"{source.name}: line {number}: {exc}") from exc
        if spec is not None:
            specs.append(spec)
    return specs


def merge_specs(catalogue: Sequence[PathSpec], extras: Sequence[PathSpec]) -> list[PathSpec]:
    """Append extras to the catalogue, keeping only the first of each path."""
    merged: list[PathSpec] = []
    seen: set[str] = set()
    for spec in [*catalogue, *extras]:
        key = spec.path.lower()
        if key in seen:
            continue
        seen.add(key)
        merged.append(spec)
    return merged


def normalise_target(target: str) -> str:
    """Return ``target`` as a base URL without a trailing slash."""
    value = target.strip()
    if "://" not in value:
        value = "https://" + value
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme: {parsed.scheme}")
    if not parsed.netloc:
        raise ValueError(f"invalid target: {target}")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def _header(headers: dict[str, str], name: str) -> str:
    """Read a header without depending on its capitalisation."""
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return ""


def retry_delay(response: _RawResponse | None, attempt: int, base: float) -> float:
    """Return how long to wait before retry number ``attempt`` (1-based).

    The wait doubles with each attempt and never falls below the configured
    request delay. A ``Retry-After`` in the response wins when it is longer,
    but is capped so a broken server cannot park the scanner.
    """
    wait = base * (2 ** (attempt - 1)) if base > 0 else 0.0
    if response is None:
        return wait
    header = _header(response.headers, "Retry-After").strip()
    if not header.isdigit():
        return wait
    return max(wait, min(float(header), MAX_RETRY_AFTER))


def _fetch(
    url: str,
    *,
    timeout: float,
    max_bytes: int,
    limiter: RateLimiter,
    context: ssl.SSLContext,
    retries: int = DEFAULT_RETRIES,
) -> _RawResponse:
    """Fetch ``url``, retrying a rate-limited or temporarily broken answer.

    A retry applies to a connection failure, a timeout, and the status codes in
    :data:`RETRY_STATUSES`. A 404 or a 403 is an answer about the path, so it is
    never retried.
    """
    attempt = 0
    while True:
        try:
            response = _fetch_once(
                url,
                timeout=timeout,
                max_bytes=max_bytes,
                limiter=limiter,
                context=context,
            )
        except (urllib.error.URLError, OSError) as exc:
            # A refused redirect is a policy decision, not a transient failure;
            # retrying it would only ask the target to redirect again.
            if isinstance(exc, _BlockedRedirect) or attempt >= max(retries, 0):
                raise
            attempt += 1
            wait = retry_delay(None, attempt, limiter.delay)
            if wait > 0:
                time.sleep(wait)
            continue

        if response.status not in RETRY_STATUSES or attempt >= max(retries, 0):
            return response
        attempt += 1
        wait = retry_delay(response, attempt, limiter.delay)
        if wait > 0:
            time.sleep(wait)


def _fetch_once(
    url: str,
    *,
    timeout: float,
    max_bytes: int,
    limiter: RateLimiter,
    context: ssl.SSLContext,
) -> _RawResponse:
    limiter.wait()
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        },
    )
    try:
        response = _opener(context).open(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        # 4xx/5xx responses are still evidence: a 403 on .env means the file
        # exists but is protected, which is not an exposure.
        raw = error.read(max_bytes)
        return _RawResponse(
            status=error.code,
            content_type=error.headers.get("Content-Type", "") if error.headers else "",
            headers=dict(error.headers.items()) if error.headers else {},
            raw=raw,
            body=raw.decode("utf-8", errors="replace"),
            final_url=error.geturl(),
        )

    with response:
        raw = response.read(max_bytes)
        return _RawResponse(
            status=response.status,
            content_type=response.headers.get("Content-Type", ""),
            headers=dict(response.headers.items()),
            raw=raw,
            body=raw.decode("utf-8", errors="replace"),
            final_url=response.geturl(),
        )


def _host_port(url: str) -> tuple[str, int]:
    """Return the effective host and port, ignoring userinfo and default ports."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    return host, port


def _same_host(url: str, base: str) -> bool:
    # Compare host and port, not the raw netloc: ``user:secret@host`` and an
    # explicit :80 are the same destination and must not be refused or logged.
    left, right = _host_port(url), _host_port(base)
    return bool(left[0]) and left == right


class _BlockedRedirect(urllib.error.URLError):
    """A redirect that would leave the target host, so it is never followed."""


class _SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects to another host before a request is sent there.

    ``urlopen`` follows redirects on its own. Checking the final URL afterwards
    is too late: a target that redirects to ``169.254.169.254`` or to an
    internal hostname has already been fetched, which turns a read-only check
    into an SSRF probe. The handler compares each redirect target with the URL
    that was requested; only an exact host match is followed.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        if not _same_host(newurl, req.full_url):
            # Report the host and port only. A URL can carry user info or a
            # token in its query string, and neither belongs in an error log.
            host, port = _host_port(newurl)
            raise _BlockedRedirect(f"refusing cross-host redirect to {host}:{port}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)  # type: ignore[arg-type]


def _opener(context: ssl.SSLContext) -> urllib.request.OpenerDirector:
    """Build the opener used for every request, with redirect guards and TLS."""
    return urllib.request.build_opener(
        _SameHostRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
    )


def _check_one(
    base: str,
    spec: PathSpec,
    *,
    timeout: float,
    max_bytes: int,
    limiter: RateLimiter,
    context: ssl.SSLContext,
    control: soft404.SoftNotFound,
    control_token: str,
    retries: int = DEFAULT_RETRIES,
) -> CheckResult | None:
    url = f"{base}/{urllib.parse.quote(spec.path, safe='/~')}"
    response = _fetch(
        url,
        timeout=timeout,
        max_bytes=max_bytes,
        limiter=limiter,
        context=context,
        retries=retries,
    )

    if response.status == 404:
        return None
    if not _same_host(response.final_url, base):
        return None
    if control.matches(
        response.status, response.content_type, response.body, control_token, spec.path
    ):
        return None

    validator = validators.VALIDATORS[spec.kind]
    validation = validator(
        validators.Response(
            status=response.status,
            content_type=response.content_type,
            body=response.body,
            raw=response.raw,
            final_url=response.final_url,
            headers=response.headers,
        )
    )
    if validation is None:
        return None

    return CheckResult(
        url=url,
        path=spec.path,
        status=response.status,
        confidence=validation.confidence,
        reason=validation.reason,
        evidence=validation.evidence,
        content_type=response.content_type.split(";")[0].strip(),
        length=len(response.raw),
    )


#: Paths that all describe the same exposure: a readable Git directory.
_GIT_PATHS = frozenset({".git", ".git/", ".git/head"})
_CONFIDENCE_ORDER = {validators.CONFIRMED: 3, validators.LIKELY: 2, validators.POSSIBLE: 1}


def collapse_git_findings(results: list[CheckResult]) -> list[CheckResult]:
    """Merge ``.git/HEAD`` and ``.git/`` into one repository finding.

    Reporting both says the same thing twice and makes the table look noisier
    than the site is. The merged result keeps the strongest confidence, uses
    the directory listing when it was readable, and mentions the HEAD file as
    supporting evidence.
    """
    merged: list[CheckResult] = []
    git_results: list[CheckResult] = []
    for result in results:
        if result.path.lower() in _GIT_PATHS:
            git_results.append(result)
        else:
            merged.append(result)

    if not git_results:
        return results

    best = max(git_results, key=lambda item: _CONFIDENCE_ORDER.get(item.confidence, 0))
    paths = sorted({item.path for item in git_results})
    evidence = next((item.evidence for item in git_results if item.evidence), "")
    url = best.url
    if url.lower().endswith("/head"):
        url = url[: -len("/head")]
    url = url.rstrip("/") + "/"
    merged.append(
        CheckResult(
            url=url,
            path=".git/",
            status=best.status,
            confidence=best.confidence,
            reason="Git repository exposed (" + ", ".join(f"/{path}" for path in paths) + ")",
            evidence=evidence,
            content_type=best.content_type,
            length=best.length,
        )
    )
    return merged


def check_paths(
    target: str,
    *,
    catalogue: list[PathSpec] | None = None,
    paths_file: Path | str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    concurrency: int = DEFAULT_CONCURRENCY,
    delay: float = DEFAULT_DELAY,
    max_bytes: int = DEFAULT_MAX_BYTES,
    verify_tls: bool = True,
    extra_paths: Sequence[str] = (),
    wordlist_file: Path | str | None = None,
    retries: int = DEFAULT_RETRIES,
) -> ExposedReport:
    """Check every catalogue path on ``target``.

    Args:
        target: Base URL, with or without a scheme.
        catalogue: Paths to check instead of the bundled set.
        paths_file: Custom catalogue to load, used when ``catalogue`` is None.
        extra_paths: Ad-hoc paths added on top of the catalogue; each one gets
            the ``auto`` validator.
        wordlist_file: File of extra paths, ``path`` or ``path kind`` per line.
        retries: Extra attempts for a failed connection or a ``429``/``5xx``.

    Raises:
        ValueError: the target or catalogue is invalid.
        OSError: the control request failed outright, so no conclusions can be
            drawn. Individual path failures are recorded in ``errors``.
    """
    started = time.time()
    base = normalise_target(target)
    specs = catalogue if catalogue is not None else load_catalogue(paths_file)
    extras = [
        PathSpec(path=value.strip().lstrip("/"), kind=EXTRA_KIND)
        for value in extra_paths
        if value.strip()
    ]
    if wordlist_file is not None:
        extras.extend(load_wordlist(wordlist_file))
    specs = merge_specs(specs, extras)
    if not specs:
        raise ValueError("path catalogue is empty")

    context = ssl.create_default_context()
    if not verify_tls:
        context = ssl._create_unverified_context()

    limiter = RateLimiter(delay)
    token = soft404.random_token()
    control_path = soft404.random_path().lstrip("/")
    control_url = f"{base}/{control_path}"
    try:
        probe = _fetch(
            control_url,
            timeout=timeout,
            max_bytes=max_bytes,
            limiter=limiter,
            context=context,
            retries=retries,
        )
    except (OSError, urllib.error.URLError) as exc:
        raise OSError(f"cannot reach {base}: {exc}") from exc

    if probe.status == 200:
        control = soft404.SoftNotFound.from_response(
            probe.status, probe.content_type, probe.body, token, control_path
        )
    else:
        # No soft-404 in play: use a signature that can never match, so every
        # candidate falls through to its validator.
        control = soft404.SoftNotFound(status=-1, content_type="", length=-1, fingerprint="")

    report = ExposedReport(target=base)
    report.checked = len(specs)
    workers = max(1, min(concurrency, len(specs)))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                _check_one,
                base,
                spec,
                timeout=timeout,
                max_bytes=max_bytes,
                limiter=limiter,
                context=context,
                control=control,
                control_token=token,
                retries=retries,
            ): spec
            for spec in specs
        }
        for future, spec in futures.items():
            try:
                result = future.result()
            except (OSError, urllib.error.URLError) as exc:
                report.errors.append(f"{spec.path}: {exc}")
                continue
            except Exception as exc:  # noqa: BLE001 - one bad path must not sink the run
                report.errors.append(f"{spec.path}: {exc}")
                continue
            if result is not None:
                report.results.append(result)

    report.results = collapse_git_findings(report.results)
    order = {spec.path: index for index, spec in enumerate(specs)}
    order[".git/"] = min(
        (index for index, spec in enumerate(specs) if spec.path.lower() in _GIT_PATHS),
        default=0,
    )
    report.results.sort(key=lambda result: (order.get(result.path, 0), result.path))
    report.duration = time.time() - started
    return report


__all__ = [
    "CheckResult",
    "EXTRA_KIND",
    "ExposedReport",
    "PathSpec",
    "RateLimiter",
    "USER_AGENT",
    "check_paths",
    "collapse_git_findings",
    "load_catalogue",
    "load_wordlist",
    "merge_specs",
    "normalise_target",
]
