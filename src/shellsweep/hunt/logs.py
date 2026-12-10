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
from typing import Protocol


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


@dataclass(frozen=True)
class LogEntry:
    """One parsed request line."""

    ip: str
    time: str
    method: str
    path: str
    status: int


@dataclass
class AccessRecord:
    """Aggregated requests for a flagged file."""

    path: str
    count: int = 0
    ips: Counter[str] = field(default_factory=Counter)
    first: str = ""
    last: str = ""

    def add(self, entry: LogEntry) -> None:
        self.count += 1
        self.ips[entry.ip] += 1
        if not self.first:
            self.first = entry.time
        self.last = entry.time

    @property
    def top_ips(self) -> list[tuple[str, int]]:
        return self.ips.most_common(3)

    @property
    def summary(self) -> str:
        ips = ", ".join(f"{ip} ({hits})" for ip, hits in self.top_ips)
        window = self.first
        if self.last and self.last != self.first:
            window = f"{self.first} .. {self.last}"
        return f"{self.count} request(s) from {ips} at {window}"

    def as_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "count": self.count,
            "ips": dict(self.ips.most_common(10)),
            "first": self.first,
            "last": self.last,
        }


def parse_line(line: str) -> LogEntry | None:
    """Parse one access-log line, returning None if it is not a request."""
    match = _LOG_LINE.match(line)
    if not match:
        return None
    parts = match.group("request").split()
    if len(parts) < 2:
        return None
    method, target = parts[0], parts[1]
    raw_path = urllib.parse.urlsplit(target).path
    path = urllib.parse.unquote(raw_path)
    if ".." in path.split("/"):
        return None
    path = path.lstrip("/")
    if not path:
        return None
    try:
        status = int(match.group("status"))
    except ValueError:
        return None
    return LogEntry(
        ip=match.group("ip"),
        time=match.group("time"),
        method=method.upper(),
        path=path,
        status=status,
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


__all__ = ["AccessRecord", "LogEntry", "correlate", "iter_entries", "parse_line"]
