"""File-context heuristics: where a file lives, what it is named, and what it
actually contains.

Content patterns alone miss a shell that ships as an innocent-looking
``wp-content/uploads/2024/logo.php`` or an image whose header is a real GIF but
whose body is ``<?php ...``. These checks supply that missing half of the
score.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

from .heuristics import Signal, excerpt_at
from .walker import FileEntry

#: Directories where executable code has no business being. A PHP file here is
#: far more likely to be a dropped shell than a template.
UNTRUSTED_DIRS = (
    "uploads",
    "upload",
    "cache",
    "tmp",
    "temp",
    "images",
    "img",
    "media",
    "files",
    "avatars",
    "attachments",
    "download",
    "downloads",
    "backup",
    "backups",
    "logs",
    "sessions",
    "upgrade",
    "node_modules",
)

#: Extensions that are expected to be code, so their presence alone is neutral.
#: JSP and ASP/ASPX are here too: they execute on their server the way PHP does,
#: so one dropped in an upload directory is the same finding.
CODE_EXTENSIONS = frozenset(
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
        "jsp",
        "jspx",
        "asp",
        "aspx",
    }
)

#: Suffixes appended to a code file to hide it from casual browsing, or to keep
#: a copy the attacker can restore after cleanup.
DISGUISE_SUFFIXES = ("bak", "old", "orig", "save", "swp", "tmp", "1", "2", "copy")

#: Double extensions that make an executable file look like media.
DOUBLE_EXTENSIONS = (
    ("jpg", "php"),
    ("jpeg", "php"),
    ("png", "php"),
    ("gif", "php"),
    ("bmp", "php"),
    ("svg", "php"),
    ("ico", "php"),
    ("txt", "php"),
    ("pdf", "php"),
    ("zip", "php"),
    ("mp3", "php"),
    ("mp4", "php"),
    ("jpg", "phtml"),
    ("png", "phtml"),
    ("txt", "phtml"),
)

#: Leading magic bytes mapped to the format they imply.
MAGIC_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"BM", "bmp"),
    # ``RIFF`` alone is a container: WAV, AVI, and WebP all start with it, so
    # the subtype at offset 8 decides. Reporting every RIFF file as WebP made a
    # sound file disagree with its own extension.
    (b"II*\x00", "tiff"),
    (b"MM\x00*", "tiff"),
    (b"\x00\x00\x01\x00", "ico"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"%PDF-", "pdf"),
    (b"\x7fELF", "elf"),
    (b"\xd0\xcf\x11\xe0", "ole"),
    (b"ID3", "mp3"),
    (b"\xff\xfb", "mp3"),
    (b"OggS", "ogg"),
    (b"fLaC", "flac"),
    (b"\x25\x21PS", "postscript"),
)

#: Formats that are never a web-shell container but often wrap one.
IMAGE_FORMATS = frozenset({"jpeg", "png", "gif", "bmp", "webp", "ico", "tiff"})
ARCHIVE_FORMATS = frozenset({"zip", "gzip", "bzip2", "xz", "7z", "rar"})

#: A recently written file inside an upload directory is the classic signature
#: of an upload-to-shell chain. Set generously to avoid flagging routine
#: content uploads.
RECENT_MTIME_WINDOW = 30 * 24 * 3600


@dataclass(frozen=True)
class MagicResult:
    """Outcome of comparing a file's header against its extension."""

    detected: str
    mismatch: bool
    php_after_signature: bool
    signature_length: int


def sniff_magic(head: bytes) -> tuple[str, int]:
    """Return ``(format_name, signature_length)`` for ``head``.

    Returns ``("unknown", 0)`` when nothing matches.
    """
    if head.startswith(b"RIFF") and len(head) >= 12:
        subtype = head[8:12]
        if subtype == b"WEBP":
            return "webp", 12
        if subtype == b"WAVE":
            return "wav", 12
        if subtype == b"AVI ":
            return "avi", 12
        return "riff", 12

    for signature, name in MAGIC_SIGNATURES:
        if head.startswith(signature):
            return name, len(signature)
    return "unknown", 0


def check_magic(head: bytes, suffix: str) -> MagicResult:
    """Compare a file's leading bytes with the format its extension claims.

    ``php_after_signature`` is the important one: a valid image header followed
    by ``<?php`` is the standard polyglot shell, and it bypasses every
    extension-based check.
    """
    detected, length = sniff_magic(head)
    extended_names = {
        "jpg": "jpeg",
        "jpeg": "jpeg",
        "png": "png",
        "gif": "gif",
        "bmp": "bmp",
        "webp": "webp",
        "ico": "ico",
        "tif": "tiff",
        "tiff": "tiff",
        "wav": "wav",
        "avi": "avi",
        "svg": "svg",
        "zip": "zip",
        "gz": "gzip",
        "tgz": "gzip",
        "bz2": "bzip2",
        "xz": "xz",
        "tar": "tar",
        "pdf": "pdf",
        "mp3": "mp3",
        "mp4": "mp4",
    }
    expected = extended_names.get(suffix, "")
    mismatch = bool(expected) and detected != "unknown" and detected != expected

    php_after_signature = False
    if length and detected in (IMAGE_FORMATS | ARCHIVE_FORMATS):
        window = head[length : length + 4096]
        lowered = window.lower()
        php_after_signature = b"<?php" in lowered or b"<?=" in lowered

    return MagicResult(
        detected=detected,
        mismatch=mismatch,
        php_after_signature=php_after_signature,
        signature_length=length,
    )


def posix_permissions_available() -> bool:
    """Return False where ``st_mode`` carries no POSIX permission bits.

    Windows reports a synthetic mode for every file, so a "world-writable" or
    "executable bit" finding there would describe the platform instead of the
    file. Those two checks run only on POSIX hosts.
    """
    return os.name != "nt"


def _in_untrusted_dir(relative: str) -> str | None:
    """Return the untrusted directory component of ``relative``, if any.

    Only the first two directory components are considered. A ``cache/`` or
    ``files/`` folder deep inside a vendored library is where that library
    keeps its own source; the same name just below the web root is where a
    dropped shell tends to land. Without this limit, directories such as
    WordPress's ``wp-includes/SimplePie/src/Cache/`` score every file they
    contain as suspicious.
    """
    parts = relative.replace("\\", "/").lower().split("/")
    for part in parts[:-1][:2]:
        if part in UNTRUSTED_DIRS:
            return part
    return None


def _disguise(relative: str) -> str | None:
    """Return a description of the disguise if the filename uses one."""
    name = relative.replace("\\", "/").lower().split("/")[-1]
    if not name:
        return None

    for first, second in DOUBLE_EXTENSIONS:
        if f".{first}.{second}" in name:
            return f"double extension .{first}.{second}"

    # ``shell.php.bak`` - still executable on some misconfigured handlers, and
    # a favourite way to keep a backup copy of a shell.
    parts = name.split(".")
    if len(parts) >= 2 and parts[-1] in DISGUISE_SUFFIXES and parts[-2] in CODE_EXTENSIONS:
        return f"code file with .{parts[-1]} suffix"

    # Leading dot hides it from directory listings.
    if name.startswith(".") and "." in name[1:]:
        ext = name.rsplit(".", 1)[-1]
        if ext in CODE_EXTENSIONS:
            return "hidden dotfile with code extension"

    return None


def context_signals(
    entry: FileEntry,
    head: bytes,
    text: str,
    now: float | None = None,
) -> list[Signal]:
    """Return context-based signals for a single file.

    Args:
        entry: File metadata from the walker.
        head: First bytes of the file, used for magic-byte comparison.
        text: Decoded file content, used to confirm whether PHP is present.
        now: Current timestamp, injectable so tests do not depend on the clock.
    """
    signals: list[Signal] = []
    current = time.time() if now is None else now

    untrusted = _in_untrusted_dir(entry.relative)
    if untrusted and entry.suffix in CODE_EXTENSIONS:
        signals.append(
            Signal(
                rule_id="context.code_in_untrusted_dir",
                description=f"executable code inside '{untrusted}/' directory",
                weight=30,
                line=0,
                excerpt=entry.relative,
            )
        )

    disguise = _disguise(entry.relative)
    if disguise:
        signals.append(
            Signal(
                rule_id="context.disguised_filename",
                description=f"disguised filename: {disguise}",
                weight=22,
                line=0,
                excerpt=entry.relative,
            )
        )

    mode = entry.mode & 0o777
    posix_modes = posix_permissions_available()
    # World-writable code is how one compromised site becomes two.
    if posix_modes and mode & 0o002 and entry.suffix in CODE_EXTENSIONS:
        signals.append(
            Signal(
                rule_id="context.world_writable",
                description=f"world-writable file ({oct(mode)})",
                weight=18,
                line=0,
                excerpt=entry.relative,
            )
        )
    # An executable bit on something that is not a script is how attackers keep
    # a dropped binary runnable.
    if (
        posix_modes
        and mode & 0o111
        and entry.suffix not in CODE_EXTENSIONS
        and entry.suffix in ("txt", "log", "jpg", "png", "gif")
    ):
        signals.append(
            Signal(
                rule_id="context.unexpected_exec_bit",
                description=f"executable bit on non-script ({oct(mode)})",
                weight=15,
                line=0,
                excerpt=entry.relative,
            )
        )

    # Only executable code counts here. A JPEG written into uploads/ an hour ago
    # is the single most ordinary event on any site with user content, so
    # freshness means nothing for media; for a .php file it means a great deal.
    if (
        untrusted
        and entry.suffix in CODE_EXTENSIONS
        and (current - entry.mtime) < RECENT_MTIME_WINDOW
    ):
        age_days = int((current - entry.mtime) / 86400)
        signals.append(
            Signal(
                rule_id="context.recent_in_untrusted_dir",
                description=f"code modified {age_days} day(s) ago inside '{untrusted}/'",
                weight=12,
                line=0,
                excerpt=entry.relative,
            )
        )

    magic = check_magic(head, entry.suffix)
    if magic.php_after_signature:
        line_no = _php_line(text)
        signals.append(
            Signal(
                rule_id="context.polyglot",
                description=(
                    f"PHP code embedded after a valid {magic.detected} header (polyglot file)"
                ),
                weight=50,
                line=line_no,
                excerpt=excerpt_at(text, line_no) if line_no else "",
            )
        )
    if magic.mismatch:
        signals.append(
            Signal(
                rule_id="context.magic_mismatch",
                description=(
                    f"content looks like {magic.detected} but extension says .{entry.suffix}"
                ),
                weight=20,
                line=0,
                excerpt=entry.relative,
            )
        )

    return signals


def _php_line(text: str) -> int:
    """Return the line number of the first PHP open tag, or 0."""
    lowered = text.lower()
    index = lowered.find("<?php")
    if index < 0:
        index = lowered.find("<?=")
    if index < 0:
        return 0
    return text.count("\n", 0, index) + 1


__all__ = [
    "ARCHIVE_FORMATS",
    "CODE_EXTENSIONS",
    "DISGUISE_SUFFIXES",
    "DOUBLE_EXTENSIONS",
    "IMAGE_FORMATS",
    "MAGIC_SIGNATURES",
    "RECENT_MTIME_WINDOW",
    "UNTRUSTED_DIRS",
    "MagicResult",
    "check_magic",
    "context_signals",
    "posix_permissions_available",
    "sniff_magic",
]
