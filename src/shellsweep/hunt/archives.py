"""Static inspection of archives, without ever extracting to disk.

A web shell is often shipped inside a zip or a tarball and dropped into a web
root, where a deployment step unpacks it. The hunt walker already emits archive
files as binary entries; this module opens those bytes in memory, walks the
members, and scores the source each member carries. Results are reported as
``archive.zip!member.php`` so an operator can tell a payload inside a container
from a file that sits next to it.

Everything here is bounded: a hostile archive can claim a petabyte member, nest
archives until the stack breaks, or name a member ``../../etc/passwd``. Limits
keep the scan finite and a name check keeps reports inside the archive. A bad
member is skipped with a reason; it never aborts the surrounding scan.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile
import zipfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import IO

from .walker import Walker

#: Suffixes this module knows how to open. A plain ``.gz`` holds one stream; a
#: ``.tar.gz`` is opened by tarfile's transparent read mode.
ARCHIVE_SUFFIXES = frozenset({"zip", "tar", "tgz", "gz", "bz2", "xz", "tbz2", "txz"})

#: A member is read at most this many bytes. A payload large enough to matter
#: carries its code near the start, and a bigger blob would only burn memory.
MAX_MEMBER_BYTES = 512 * 1024
#: Total decompressed bytes across every member of one archive tree.
MAX_TOTAL_BYTES = 2 * 1024 * 1024
#: Members inspected in one archive tree, nested ones included.
MAX_MEMBERS = 200
#: How many archives may be nested inside one another.
MAX_DEPTH = 3
#: A declared expansion beyond this multiple of the stored size is treated as a
#: bomb candidate and skipped before the member is read.
MAX_RATIO = 200


@dataclass(frozen=True)
class ArchiveMember:
    """One source-bearing member found inside an archive."""

    name: str
    size: int
    head: bytes
    text: str
    suffix: str


@dataclass
class ArchiveResult:
    """Members worth scoring and the reasons skipped members were dropped."""

    members: list[ArchiveMember] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    truncated: bool = False


class _Budget:
    """Shared counters for one archive tree."""

    def __init__(self, max_bytes: int, max_members: int, max_depth: int) -> None:
        self.max_bytes = max_bytes
        self.max_members = max_members
        self.max_depth = max_depth
        self.total = 0
        self.count = 0
        self.truncated = False

    def take(self, size: int) -> bool:
        """Reserve ``size`` bytes, or return False when the budget is spent."""
        if self.count >= self.max_members or self.total + size > self.max_bytes:
            self.truncated = True
            return False
        self.total += size
        self.count += 1
        return True


def safe_member_name(name: str) -> str | None:
    """Return a normalised member name, or None when it tries to escape.

    Archives created on Windows use backslashes; those are separators too, and
    an attacker can mix both forms to hide ``..``. Empty components and ``.`` are
    harmless and dropped. A name is never allowed to be absolute, to contain a
    control character, or to walk above the archive root.
    """
    if not name or "\x00" in name or any(ord(char) < 32 for char in name):
        return None
    normalised = name.replace("\\", "/")
    if normalised.startswith("/") or ":" in normalised.split("/")[0]:
        return None
    parts: list[str] = []
    for part in normalised.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    return "/".join(parts) or None


def _sniff_bytes(head: bytes) -> str | None:
    """Return the scan suffix for an unnamed member's leading bytes."""
    if head.startswith(b"#!"):
        return "sh"
    lowered = head[:512].lower()
    if b"<?php" in lowered or b"<?=" in lowered:
        return "php"
    return None


def _member(
    name: str,
    payload: bytes,
    budget: _Budget,
    errors: list[str],
    depth: int,
) -> list[ArchiveMember]:
    """Turn one member's bytes into members to score, nesting archives."""
    size = len(payload)
    if size == 0:
        return []
    if not budget.take(size):
        errors.append(f"archive budget exhausted before {name!r}")
        return []

    suffix = Walker._suffix(name.lower())
    # A declared archive suffix wins: the compressed bytes of an inner zip can
    # contain a literal ``<?php`` and must not be mistaken for PHP source.
    if suffix not in ARCHIVE_SUFFIXES and (not suffix or suffix not in Walker.extensions):
        suffix = _sniff_bytes(payload[:512]) or suffix
    head = payload[:512]

    if suffix in ARCHIVE_SUFFIXES and depth < budget.max_depth:
        found = _read_archive(payload, name, budget, errors, depth + 1)
        if found is not None:
            # Keep the container in the name so the report shows the whole
            # path: outer.zip!inner.zip!shell.php.
            return [replace(item, name=f"{name}!{item.name}") for item in found]

    # A member with no source extension is only interesting when its bytes look
    # like code. A nested archive that could not be opened still gets this check.
    if suffix and suffix not in Walker.extensions and _sniff_bytes(head) is None:
        return []
    text = payload.decode("utf-8", errors="replace")
    return [ArchiveMember(name=name, size=size, head=head, text=text, suffix=suffix)]


def _read_stream(stream: IO[bytes], budget: _Budget) -> bytes:
    """Read at most one byte past the member budget from an open member."""
    limit = min(MAX_MEMBER_BYTES, budget.max_bytes - budget.total) + 1
    return stream.read(limit)


def _read_zip(
    payload: bytes, budget: _Budget, errors: list[str], depth: int
) -> list[ArchiveMember]:
    members: list[ArchiveMember] = []
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            for info in archive.infolist():
                if budget.count >= budget.max_members:
                    errors.append("member limit reached; remaining members skipped")
                    budget.truncated = True
                    break
                if info.is_dir():
                    continue
                name = safe_member_name(info.filename)
                if name is None:
                    errors.append(f"unsafe member name skipped: {info.filename!r}")
                    continue
                if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                    errors.append(f"suspicious compression ratio skipped: {name!r}")
                    budget.truncated = True
                    continue
                if info.file_size > MAX_MEMBER_BYTES:
                    errors.append(f"oversized member skipped: {name!r}")
                    budget.truncated = True
                    continue
                try:
                    with archive.open(info) as handle:
                        data = _read_stream(handle, budget)
                except (OSError, zipfile.BadZipFile, RuntimeError, EOFError, ValueError) as exc:
                    errors.append(f"unreadable member {name!r}: {type(exc).__name__}")
                    continue
                if len(data) > MAX_MEMBER_BYTES:
                    errors.append(f"oversized member skipped: {name!r}")
                    budget.truncated = True
                    continue
                members.extend(_member(name, data, budget, errors, depth))
    except (OSError, zipfile.BadZipFile, ValueError, EOFError) as exc:
        errors.append(f"not a readable zip archive: {type(exc).__name__}")
    return members


def _read_tar(
    payload: bytes, budget: _Budget, errors: list[str], depth: int
) -> list[ArchiveMember]:
    members: list[ArchiveMember] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as archive:
            for info in archive:
                if not info.isfile():
                    continue
                name = safe_member_name(info.name)
                if name is None:
                    errors.append(f"unsafe member name skipped: {info.name!r}")
                    continue
                if info.size > MAX_MEMBER_BYTES or info.size > budget.max_bytes:
                    errors.append(f"oversized member skipped: {name!r}")
                    budget.truncated = True
                    continue
                try:
                    handle = archive.extractfile(info)
                    if handle is None:
                        continue
                    with handle:
                        data = handle.read(MAX_MEMBER_BYTES + 1)
                except (OSError, tarfile.TarError, EOFError, ValueError) as exc:
                    errors.append(f"unreadable member {name!r}: {type(exc).__name__}")
                    continue
                if len(data) > MAX_MEMBER_BYTES:
                    errors.append(f"oversized member skipped: {name!r}")
                    budget.truncated = True
                    continue
                members.extend(_member(name, data, budget, errors, depth))
    except (OSError, tarfile.TarError, EOFError, ValueError) as exc:
        errors.append(f"not a readable tar archive: {type(exc).__name__}")
    return members


def _read_single(
    payload: bytes,
    suffix: str,
    budget: _Budget,
    errors: list[str],
    depth: int,
) -> list[ArchiveMember]:
    """Decompress a single-stream gzip, bzip2, or xz member."""
    try:
        if suffix == "gz":
            data = gzip.GzipFile(fileobj=io.BytesIO(payload)).read(MAX_MEMBER_BYTES + 1)
        elif suffix == "bz2":
            data = bz2.BZ2File(io.BytesIO(payload)).read(MAX_MEMBER_BYTES + 1)
        else:
            data = lzma.LZMAFile(io.BytesIO(payload)).read(MAX_MEMBER_BYTES + 1)
    except (OSError, EOFError, ValueError, lzma.LZMAError) as exc:
        errors.append(f"not a readable {suffix} stream: {type(exc).__name__}")
        return []
    if len(data) > MAX_MEMBER_BYTES:
        errors.append("oversized decompressed stream skipped")
        budget.truncated = True
        return []
    # A plain .gz often wraps a tarball. Look through the stream so the members
    # are scored individually instead of as one opaque blob.
    if b"ustar" in data[:512] and depth < budget.max_depth:
        found = _read_archive(data, "inner.tar", budget, errors, depth + 1)
        if found is not None:
            return [replace(item, name=f"inner.tar!{item.name}") for item in found]
    name = "stream.php" if _sniff_bytes(data[:512]) == "php" else "stream.txt"
    return _member(name, data, budget, errors, depth)


def _read_archive(
    payload: bytes,
    label: str,
    budget: _Budget,
    errors: list[str],
    depth: int,
) -> list[ArchiveMember] | None:
    """Open one archive payload and return its source members."""
    suffix = Walker._suffix(label.lower())
    if suffix == "zip" or payload.startswith(b"PK\x03\x04") or payload.startswith(b"PK\x05\x06"):
        return _read_zip(payload, budget, errors, depth)
    if payload.startswith(b"\x1f\x8b") and suffix not in ("gz",):
        # A gzip stream that wraps a tarball: let tarfile see through it.
        return _read_tar(payload, budget, errors, depth)
    if b"ustar" in payload[:512] or suffix in ("tar", "tgz", "tbz2", "txz"):
        return _read_tar(payload, budget, errors, depth)
    if suffix in ("gz", "bz2", "xz"):
        return _read_single(payload, suffix, budget, errors, depth)
    return None


def inspect_archive(
    path: Path,
    *,
    max_bytes: int = MAX_TOTAL_BYTES,
    max_members: int = MAX_MEMBERS,
    max_depth: int = MAX_DEPTH,
) -> ArchiveResult:
    """Inspect ``path`` as an archive, returning source members and errors.

    The file is opened for reading only. Nothing is written, and no member is
    ever materialised on disk. ``max_bytes`` is the size of the file itself, so
    a caller can refuse an archive larger than its regular read limit before
    this function opens it.
    """
    result = ArchiveResult()
    suffix = Walker._suffix(path.name.lower())
    if suffix not in ARCHIVE_SUFFIXES:
        return result
    try:
        # A bounded read, not read_bytes() followed by a slice: the latter would
        # still allocate the whole file if it grew after the walker's stat.
        with path.open("rb") as handle:
            payload = handle.read(max_bytes + 1)
    except OSError as exc:
        result.errors.append(f"cannot read archive: {type(exc).__name__}")
        return result
    if len(payload) > max_bytes:
        result.errors.append("archive file exceeds the read limit")
        result.truncated = True
        return result

    budget = _Budget(max_bytes=max_bytes, max_members=max_members, max_depth=max_depth)
    found = _read_archive(payload, path.name, budget, result.errors, depth=1)
    if found is None:
        result.errors.append("unrecognised archive format")
        return result
    result.members = found
    result.truncated = budget.truncated
    return result


__all__ = [
    "ARCHIVE_SUFFIXES",
    "MAX_DEPTH",
    "MAX_MEMBERS",
    "MAX_MEMBER_BYTES",
    "MAX_TOTAL_BYTES",
    "ArchiveMember",
    "ArchiveResult",
    "inspect_archive",
    "safe_member_name",
]
