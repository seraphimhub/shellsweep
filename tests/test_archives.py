"""Tests for static archive inspection."""

from __future__ import annotations

import io
import tarfile
import time
import zipfile
from pathlib import Path

from shellsweep.hunt.archives import (
    MAX_MEMBERS,
    inspect_archive,
    safe_member_name,
)
from shellsweep.hunt.scanner import scan

# Inert synthetic fixtures: the text only names a call, it never runs.
SHELL = "<?php system($_GET['c']); ?>\n"
CLEAN = "<?php echo 1;\n"


def _zip(path: Path, members: dict[str, bytes], compression: int = zipfile.ZIP_STORED) -> None:
    with zipfile.ZipFile(path, "w", compression=compression) as archive:
        for name, body in members.items():
            archive.writestr(name, body)


def test_zip_member_is_reported_inside_the_archive(tmp_path: Path, ruleset) -> None:
    _zip(tmp_path / "payload.zip", {"shell.php": SHELL.encode(), "index.php": CLEAN.encode()})
    result = scan(tmp_path, ruleset=ruleset, min_score=25)

    paths = [finding.path for finding in result.findings]
    assert "payload.zip!shell.php" in paths
    assert "payload.zip!index.php" not in paths


def test_nothing_is_extracted_to_disk(tmp_path: Path, ruleset) -> None:
    _zip(tmp_path / "payload.zip", {"shell.php": SHELL.encode()})
    before = sorted(item.name for item in tmp_path.iterdir())
    scan(tmp_path, ruleset=ruleset, min_score=1)
    assert sorted(item.name for item in tmp_path.iterdir()) == before


def test_path_traversal_member_is_skipped(tmp_path: Path, ruleset) -> None:
    assert safe_member_name("../../etc/passwd") is None
    assert safe_member_name("/etc/passwd") is None
    assert safe_member_name("a/../b.php") is None
    assert safe_member_name("a\\..\\b.php") is None
    assert safe_member_name("./ok/shell.php") == "ok/shell.php"

    archive = tmp_path / "evil.zip"
    _zip(archive, {"../../evil.php": SHELL.encode(), "good.php": CLEAN.encode()})
    inspected = inspect_archive(archive)
    assert any("unsafe member name" in error for error in inspected.errors)
    assert all(".." not in member.name for member in inspected.members)


def test_nested_archive_is_scanned_to_a_bounded_depth(tmp_path: Path, ruleset) -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("shell.php", SHELL.encode())
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as archive:
        archive.writestr("inner.zip", inner.getvalue())

    inspected = inspect_archive(outer)
    assert any("inner.zip!shell.php" in member.name for member in inspected.members)
    result = scan(tmp_path, ruleset=ruleset, min_score=25)
    assert any("outer.zip!inner.zip!shell.php" in finding.path for finding in result.findings)


def test_zip_bomb_is_bounded_by_ratio_and_budget(tmp_path: Path) -> None:
    archive = tmp_path / "bomb.zip"
    payload = b"A" * (5 * 1024 * 1024)
    started = time.monotonic()
    _zip(archive, {"huge.php": payload}, compression=zipfile.ZIP_DEFLATED)

    inspected = inspect_archive(archive)
    assert time.monotonic() - started < 5.0
    assert inspected.members == []
    assert any("ratio" in error for error in inspected.errors)


def test_padding_an_archive_does_not_hide_an_early_shell(tmp_path: Path) -> None:
    """Padding past the member cap truncates; it must not discard the archive."""
    members = {"shell.php": SHELL.encode()}
    members.update({f"pad{index}.php": CLEAN.encode() for index in range(801)})
    archive = tmp_path / "padded.zip"
    _zip(archive, members)

    inspected = inspect_archive(archive)
    assert inspected.truncated is True
    assert any(member.name == "shell.php" for member in inspected.members)


def test_gzip_wrapped_tar_keeps_the_container_in_the_name(tmp_path: Path) -> None:
    import gzip

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        data = SHELL.encode()
        info = tarfile.TarInfo("shell.php")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    archive = tmp_path / "payload.tar.gz"
    archive.write_bytes(gzip.compress(buffer.getvalue()))

    inspected = inspect_archive(archive)
    assert any("inner.tar!shell.php" in member.name for member in inspected.members)


def test_member_count_is_capped(tmp_path: Path) -> None:
    archive = tmp_path / "many.zip"
    _zip(archive, {f"f{index}.php": CLEAN.encode() for index in range(MAX_MEMBERS + 20)})
    inspected = inspect_archive(archive)
    assert len(inspected.members) <= MAX_MEMBERS
    assert inspected.truncated is True


def test_corrupt_archive_is_reported_without_crashing(tmp_path: Path) -> None:
    (tmp_path / "bad.zip").write_bytes(b"PK\x03\x04not-a-zip")
    inspected = inspect_archive(tmp_path / "bad.zip")
    assert inspected.members == []
    assert inspected.errors
    result = scan(tmp_path, ruleset=None, min_score=1)
    assert result.findings == []


def test_tar_member_is_scanned(tmp_path: Path, ruleset) -> None:
    archive = tmp_path / "payload.tar"
    with tarfile.open(archive, "w") as tar:
        data = SHELL.encode()
        info = tarfile.TarInfo("shell.php")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    result = scan(tmp_path, ruleset=ruleset, min_score=25)
    assert any("payload.tar!shell.php" in finding.path for finding in result.findings)
