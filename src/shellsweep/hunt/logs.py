"""Access-log correlation.

A suspicious file is much more convincing when the access log shows someone
requesting it. This module parses the common and combined log formats emitted
by nginx and Apache and counts hits against the paths the scanner already
flagged.

Parsing is intentionally forgiving: a malformed line is skipped, never fatal,
because logs rotate, truncate, and occasionally contain bytes that are not
UTF-8.
"""

from __future__ import annotations

import re
import urllib.parse
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


class HasPath(Protocol):
    """Anything exposing a filesystem-relative path.

    Only ``Finding`` is passed in practice; the protocol keeps this module
    independent of the scanner so it can be tested with a stub.
    """

    @property
    def path(self) -> str: ...


#: nginx ``combined`` and Apache ``combined`` share this shape. Apache
#: ``common`` is the same minus the last two quoted fields, so the pattern
#: treats those as optional.
_LOG_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<request>[^"]*)" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "[^"]*" "[^"]*")?'
)

#: Query parameter names that a shell panel commonly reads. A request that
#: sends one of these to a flagged file is not ordinary browsing.
SUSPICIOUS_PARAMS = frozenset(
    {
        "c",
        "cmd",
        "command",
        "exec",
        "eval",
        "file",
        "pass",
        "password",
        "shell",
        "system",
        "upload",
        "x",
        "z",
    }
)
_RE_PARAM = re.compile(r"(?:^|&)([A-Za-z0-9_]+)=", re.IGNORECASE)

#: Extra score for a flagged file that the log shows being used, not just
#: requested. The file is already suspicious; this moves it up the list.
ACCESS_ACTIVE_BOOST = 10


@dataclass(frozen=True)
class LogEntry:
    """One parsed request line."""

    ip: str
    time: str
    method: str
    path: str
    status: int
    query: str = ""
    suspicious: bool = False


@dataclass
class AccessRecord:
    """Aggregated requests for a flagged file."""

    path: str
    count: int = 0
    ips: Counter[str] = field(default_factory=Counter)
    methods: Counter[str] = field(default_factory=Counter)
    statuses: Counter[int] = field(default_factory=Counter)
    verbs: Counter[tuple[str, int]] = field(default_factory=Counter)
    first: str = ""
    last: str = ""
    active_requests: int = 0

    def add(self, entry: LogEntry) -> None:
        self.count += 1
        self.ips[entry.ip] += 1
        self.methods[entry.method] += 1
        self.statuses[entry.status] += 1
        self.verbs[(entry.method, entry.status)] += 1
        if is_active_request(entry):
            self.active_requests += 1
        if not self.first:
            self.first = entry.time
        self.last = entry.time

    @property
    def top_ips(self) -> list[tuple[str, int]]:
        return self.ips.most_common(3)

    @property
    def active(self) -> bool:
        """True when the log shows the file being used, not just requested."""
        return self.active_requests > 0

    @property
    def summary(self) -> str:
        ips = ", ".join(f"{ip} ({hits})" for ip, hits in self.top_ips)
        window = self.first
        if self.last and self.last != self.first:
            window = f"{self.first} .. {self.last}"
        verbs = ", ".join(
            f"{method} {status} ({hits})" for (method, status), hits in self.verbs.most_common(3)
        )
        note = "active: " if self.active else ""
        return f"{note}{self.count} request(s) from {ips} at {window}; {verbs}"

    def as_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "count": self.count,
            "ips": dict(self.ips.most_common(10)),
            "methods": dict(self.methods.most_common()),
            "statuses": {str(status): hits for status, hits in self.statuses.most_common()},
            "requests": [
                {"method": method, "status": status, "count": hits}
                for (method, status), hits in self.verbs.most_common()
            ],
            "active": self.active,
            "active_requests": self.active_requests,
            "first": self.first,
            "last": self.last,
        }


def is_active_request(entry: LogEntry) -> bool:
    """Return True for a successful write or a request with a shell parameter.

    A GET that ends in 404 is a probe that found nothing, and a 403 means the
    server refused it. Neither raises a file's score. A 2xx POST, or a 2xx GET
    carrying a parameter a shell panel reads, is evidence that the file ran.
    """
    if not 200 <= entry.status < 300:
        return False
    return entry.method in {"POST", "PUT", "PATCH"} or entry.suspicious


def parse_line(line: str) -> LogEntry | None:
    """Parse one access-log line, returning None if it is not a request."""
    match = _LOG_LINE.match(line)
    if not match:
        return None
    parts = match.group("request").split()
    if len(parts) < 2:
        return None
    method, target = parts[0], parts[1]
    split = urllib.parse.urlsplit(target)
    path = urllib.parse.unquote(split.path)
    if ".." in path.split("/"):
        return None
    path = path.lstrip("/")
    if not path:
        return None
    try:
        status = int(match.group("status"))
    except ValueError:
        return None
    query = urllib.parse.unquote(split.query)
    suspicious = any(name.lower() in SUSPICIOUS_PARAMS for name in _RE_PARAM.findall(query + "&"))
    return LogEntry(
        ip=match.group("ip"),
        time=match.group("time"),
        method=method.upper(),
        path=path,
        status=status,
        query=query,
        suspicious=suspicious,
    )


def iter_entries(path: Path | str) -> Iterable[LogEntry]:
    """Yield parsed entries from an access log, skipping unreadable lines."""
    with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            entry = parse_line(line)
            if entry is not None:
                yield entry


def _index(findings: Iterable[HasPath]) -> dict[str, list[str]]:
    """Index finding paths by basename so each log line stays cheap."""
    index: dict[str, list[str]] = {}
    for finding in findings:
        relative = finding.path.replace("\\", "/").lstrip("/")
        index.setdefault(relative.rsplit("/", 1)[-1].lower(), []).append(relative)
    return index


def correlate(findings: Iterable[HasPath], log_path: Path | str) -> dict[str, AccessRecord]:
    """Count access-log requests for each flagged file.

    A request matches when its path equals a finding path or ends with it on a
    path boundary, which handles a log that records paths relative to a
    different document root.
    """
    items = list(findings)
    by_name = _index(items)
    records: dict[str, AccessRecord] = {}

    for entry in iter_entries(log_path):
        name = entry.path.rsplit("/", 1)[-1].lower()
        for relative in by_name.get(name, []):
            if entry.path == relative or entry.path.endswith("/" + relative):
                records.setdefault(relative, AccessRecord(path=relative)).add(entry)
                break

    return records


def apply_access(findings: list[Any], records: dict[str, AccessRecord]) -> None:
    """Attach access evidence to findings and move active files to the top.

    Only a record with at least one successful use changes the score. Files
    that the log shows only 404 or 403 probes stay exactly where the content
    score put them.
    """
    from .scanner import SCORE_MAX, level_for_score

    for finding in findings:
        record = records.get(finding.path)
        if record is None:
            continue
        finding.access = record.as_dict()
        if record.active:
            finding.active = True
            finding.score = min(SCORE_MAX, finding.score + ACCESS_ACTIVE_BOOST)
            finding.level = level_for_score(finding.score)

    findings.sort(key=lambda finding: (not finding.active, -finding.score, finding.path))


__all__ = [
    "ACCESS_ACTIVE_BOOST",
    "SUSPICIOUS_PARAMS",
    "AccessRecord",
    "LogEntry",
    "apply_access",
    "correlate",
    "is_active_request",
    "iter_entries",
    "parse_line",
]
