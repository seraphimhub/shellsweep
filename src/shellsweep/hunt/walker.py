"""Filesystem traversal for the hunt scanner.

The walker is responsible for deciding *which* files are worth reading. On a
real web root most bytes belong to images, archives, and vendored libraries, so
getting this filter right is what keeps a scan fast enough to run on a cron job.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

#: Text formats we are willing to decode and scan.
DEFAULT_EXTENSIONS = frozenset(
    {
        "php",
        "php3",
        "php4",
        "php5",
        "php7",
        "php8",
        "phtml",
        "phar",
        "pht",
        "inc",
        "module",
        "theme",
        "js",
        "mjs",
        "cjs",
        "ts",
        "html",
        "htm",
        "xhtml",
        "shtml",
        "py",
        "rb",
        "pl",
        "cgi",
        "sh",
        "bash",
        "jsp",
        "jspx",
        "asp",
        "aspx",
        "htaccess",
        # ``.user.ini`` has no ``Path.suffix``, so the walker reports it by its
        # whole name; without the entry here the file PHP actually reads for
        # ``auto_prepend_file`` is walked and then skipped as an unknown type.
        # ``css`` and ``svg`` are served as text and are a cheap place to hide a
        # payload, which is why the rule set already names them.
        "user.ini",
        "conf",
        "cfg",
        "ini",
        "css",
        "svg",
        "yml",
        "yaml",
        "json",
        "xml",
        "txt",
        "md",
        "log",
        "suspected",
        "bak",
        "old",
        "orig",
        "save",
        "swp",
    }
)

#: Directories that never contain first-party code worth scanning.
#: ``cache``, ``uploads`` and ``tmp`` are included deliberately: a PHP file
#: living there is a finding, not something to skip. The scanner applies the
#: "unexpected location" penalty rather than ignoring the directory.
DEFAULT_EXCLUDES = frozenset(
    {
        ".git",
        ".svn",
        ".hg",
        ".bzr",
        "node_modules",
        "vendor",
        "bower_components",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".idea",
        ".vscode",
    }
)

#: Filenames that are noise regardless of directory.
NOISE_NAMES = frozenset(
    {
        ".ds_store",
        "thumbs.db",
        "desktop.ini",
        "package-lock.json",
        "composer.lock",
        "yarn.lock",
        "poetry.lock",
    }
)

#: Media and archive formats that are not scannable as text.
#:
#: These are still walked on purpose. A polyglot shell is a valid image header
#: followed by PHP, so the file's extension tells us nothing - only its bytes
#: do. The walker emits these with ``binary=True`` and the scanner content-
#: sniffs the header rather than reading them as source.
BINARY_EXTENSIONS = frozenset(
    {
        "jpg",
        "jpeg",
        "png",
        "gif",
        "bmp",
        "webp",
        "ico",
        "tif",
        "tiff",
        "svgz",
        "mp3",
        "mp4",
        "avi",
        "mov",
        "wav",
        "flac",
        "ogg",
        "mkv",
        "zip",
        "gz",
        "tgz",
        "bz2",
        "xz",
        "7z",
        "rar",
        "tar",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "ttf",
        "otf",
        "woff",
        "woff2",
        "eot",
        "so",
        "dll",
        "exe",
        "bin",
        "dat",
        "class",
        "jar",
        "war",
    }
)

#: Refuse to open anything larger than this; a scanner should not read a
#: 200 MB error log into memory.
DEFAULT_MAX_BYTES = 2 * 1024 * 1024

#: Bytes read from a file whose extension tells us nothing. A PHP open tag or a
#: ``#!`` line sits at the top of the file, so one small read decides whether
#: the file is code. Nothing more is read here; a large asset that turns out to
#: be code is then handled by the normal size limit.
SNIFF_BYTES = 512


@dataclass
class WalkStats:
    """Counters describing what the walker did, shown in verbose output."""

    seen: int = 0
    scanned: int = 0
    skipped_size: int = 0
    skipped_type: int = 0
    skipped_excluded: int = 0
    skipped_unreadable: int = 0
    skipped_symlink: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "seen": self.seen,
            "scanned": self.scanned,
            "skipped_size": self.skipped_size,
            "skipped_type": self.skipped_type,
            "skipped_excluded": self.skipped_excluded,
            "skipped_unreadable": self.skipped_unreadable,
            "skipped_symlink": self.skipped_symlink,
        }


@dataclass
class FileEntry:
    """A file selected for scanning, with the metadata heuristics need."""

    path: Path
    relative: str
    size: int
    mtime: float
    mode: int
    suffix: str
    is_symlink: bool = False
    binary: bool = False

    @property
    def mode_octal(self) -> str:
        return oct(self.mode & 0o7777)


@dataclass
class Walker:
    """Depth-first file walker with size, type, and symlink guards.

    Args:
        root: Directory to scan.
        extensions: Allowed lowercase extensions (no dot). Empty means all.
        excludes: Directory names to prune.
        max_bytes: Skip files larger than this.
        follow_symlinks: Follow symlinked files and directories (off by
            default). When enabled, a directory already visited is skipped, so
            a loop cannot make the walk run forever.
        sniff_binaries: Also emit media and archive files so the scanner can
            inspect their headers for embedded PHP.
        sniff_unknown: Read the first block of a file whose extension is not
            in ``extensions`` and scan it when it holds PHP or starts with a
            shebang. A shell uploaded as ``shell`` has no extension at all.
        stats: Populated as the walk proceeds.
    """

    root: Path
    extensions: frozenset[str] = DEFAULT_EXTENSIONS
    excludes: frozenset[str] = DEFAULT_EXCLUDES
    max_bytes: int = DEFAULT_MAX_BYTES
    follow_symlinks: bool = False
    sniff_binaries: bool = True
    sniff_unknown: bool = True
    stats: WalkStats = field(default_factory=WalkStats)
    #: Real paths of the directories already entered, so following a symlink
    #: back to a parent cannot loop. It also keeps a symlink to a sibling from
    #: scanning that tree twice.
    _visited: set[str] = field(default_factory=set, init=False, repr=False)

    def walk(self) -> Iterator[FileEntry]:
        """Yield each scannable :class:`FileEntry` under the root.

        The traversal keeps an explicit stack instead of recursing. A directory
        tree even a hostile uploader can build with a loop of ``mkdir`` calls is
        deeper than Python's recursion limit, and a ``RecursionError`` in the
        middle of a scan is a crash, not a finding. The stack also keeps the
        same depth-first order the recursive walk had.
        """
        root = self.root.resolve()
        self._visited.clear()
        # ``os.scandir`` is markedly faster than ``Path.rglob`` on large trees
        # because it caches stat information from the directory read.
        pending = [root]
        while pending:
            directory = pending.pop()
            children: list[Path] = []
            yield from self._walk_dir(directory, children)
            # Reverse so the sorted children are entered in name order.
            pending.extend(reversed(children))

    def _walk_dir(self, directory: Path, children: list[Path]) -> Iterator[FileEntry]:
        """Yield the files in one directory and append its subdirectories."""
        real = os.path.realpath(directory)
        if real in self._visited:
            self.stats.skipped_symlink += 1
            return
        self._visited.add(real)
        try:
            entries = list(os.scandir(directory))
        except OSError:
            # A directory that disappeared between the parent read and this
            # open, or one the scanner may not read, is skipped, not fatal.
            self.stats.skipped_unreadable += 1
            return

        for entry in sorted(entries, key=lambda e: e.name):
            self.stats.seen += 1
            name = entry.name
            lower_name = name.lower()

            try:
                is_symlink = entry.is_symlink()
            except OSError:
                is_symlink = False

            if entry.is_dir(follow_symlinks=self.follow_symlinks):
                if name.startswith(".") and name in self.excludes:
                    self.stats.skipped_excluded += 1
                    continue
                if name in self.excludes or lower_name in self.excludes:
                    self.stats.skipped_excluded += 1
                    continue
                children.append(Path(entry.path))
                continue

            if is_symlink and not self.follow_symlinks:
                # Off by default, so a link can neither escape the tree nor
                # create a loop.
                self.stats.skipped_symlink += 1
                continue

            if not entry.is_file(follow_symlinks=self.follow_symlinks):
                continue

            if lower_name in NOISE_NAMES:
                self.stats.skipped_type += 1
                continue

            suffix = self._suffix(lower_name)
            is_binary = suffix in BINARY_EXTENSIONS
            needs_sniff = False
            if (
                self.extensions
                and suffix not in self.extensions
                and not (self.sniff_binaries and is_binary)
            ):
                # The size check comes first, so an oversized file is never
                # opened just to look at its first block.
                if not (self.sniff_unknown and not is_binary):
                    self.stats.skipped_type += 1
                    continue
                needs_sniff = True

            try:
                stat = entry.stat(follow_symlinks=self.follow_symlinks)
            except OSError:
                self.stats.skipped_unreadable += 1
                continue

            if stat.st_size > self.max_bytes:
                self.stats.skipped_size += 1
                continue
            if stat.st_size == 0:
                self.stats.skipped_type += 1
                continue

            if needs_sniff:
                sniffed = self._sniff(entry.path)
                if sniffed is None:
                    self.stats.skipped_type += 1
                    continue
                suffix = sniffed

            self.stats.scanned += 1
            yield FileEntry(
                path=Path(entry.path),
                # Forward slashes keep reports, baselines, and SARIF identical
                # on every platform, so a baseline written on Linux still
                # applies to a run on Windows.
                relative=os.path.relpath(entry.path, self.root).replace(os.sep, "/"),
                size=stat.st_size,
                mtime=stat.st_mtime,
                mode=stat.st_mode,
                suffix=suffix,
                is_symlink=is_symlink,
                binary=is_binary,
            )

    @staticmethod
    def _sniff(path: str) -> str | None:
        """Return the scan suffix for an unknown file, or None when it is not code.

        Only the first :data:`SNIFF_BYTES` are read. ``#!`` must start the file,
        because that is the only place an interpreter looks for it; ``<?php``
        and ``<?=`` count anywhere in that window.
        """
        try:
            with Path(path).open("rb") as handle:
                head = handle.read(SNIFF_BYTES)
        except OSError:
            return None
        if head.startswith(b"#!"):
            return "sh"
        lowered = head.lower()
        if b"<?php" in lowered or b"<?=" in lowered:
            return "php"
        return None

    @staticmethod
    def _suffix(lower_name: str) -> str:
        """Return the scan extension for a filename.

        ``.htaccess`` has no suffix through ``Path.suffix``, and
        ``foo.php.bak`` hides the interesting part behind ``.bak``, so both
        cases are handled explicitly.
        """
        if lower_name in (".htaccess", ".htpasswd", ".user.ini"):
            return lower_name.lstrip(".")
        parts = lower_name.split(".")
        if len(parts) >= 3 and parts[-1] in ("bak", "old", "orig", "save", "swp", "tmp"):
            return parts[-2]
        if len(parts) >= 2:
            return parts[-1]
        return ""


__all__ = [
    "DEFAULT_EXCLUDES",
    "DEFAULT_EXTENSIONS",
    "DEFAULT_MAX_BYTES",
    "FileEntry",
    "NOISE_NAMES",
    "SNIFF_BYTES",
    "WalkStats",
    "Walker",
]
