"""Tests for the WordPress core checksum comparison."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from shellsweep.hunt.cms import check_wordpress, find_wordpress_root, read_version


def _write(root: Path, relative: str, content: str) -> Path:
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def _md5(path: Path) -> str:
    return hashlib.md5(path.read_bytes()).hexdigest()


@pytest.fixture
def wp_root(tmp_path: Path) -> Path:
    root = tmp_path / "site"
    _write(
        root,
        "wp-includes/version.php",
        "<?php\n$wp_version = '6.8.2';\n$wp_db_version = 58975;\n",
    )
    _write(root, "wp-admin/admin.php", "<?php // official\n")
    _write(root, "wp-includes/class-wp.php", "<?php // official\n")
    return root


def test_find_wordpress_root(wp_root: Path) -> None:
    assert find_wordpress_root(wp_root) == wp_root
    assert find_wordpress_root(wp_root.parent) is None


def test_read_version(wp_root: Path) -> None:
    assert read_version(wp_root) == "6.8.2"


def test_checksum_mismatch_is_reported(wp_root: Path) -> None:
    (wp_root / "wp-admin/admin.php").write_text("<?php eval($_GET['x']);\n", encoding="utf-8")
    checksums = {"wp-admin/admin.php": "0" * 32, "wp-includes/class-wp.php": "0" * 32}
    report = check_wordpress(wp_root, checksums=checksums)
    ids = {finding.path: finding.rule_ids for finding in report.findings}
    assert "cms.wordpress_modified_file" in ids["wp-admin/admin.php"]
    assert "cms.wordpress_modified_file" in ids["wp-includes/class-wp.php"]
    assert report.version == "6.8.2"
    assert report.checksums_checked == 2


def test_matching_checksums_are_clean(wp_root: Path) -> None:
    checksums = {
        "wp-admin/admin.php": _md5(wp_root / "wp-admin/admin.php"),
        "wp-includes/class-wp.php": _md5(wp_root / "wp-includes/class-wp.php"),
        "wp-includes/version.php": _md5(wp_root / "wp-includes/version.php"),
    }
    report = check_wordpress(wp_root, checksums=checksums)
    assert report.findings == []
    assert report.checksums_checked == 3


def test_missing_core_file_is_reported(wp_root: Path) -> None:
    checksums = {"wp-admin/options.php": "a" * 32}
    report = check_wordpress(wp_root, checksums=checksums)
    assert any("cms.wordpress_missing_file" in finding.rule_ids for finding in report.findings)


def test_unknown_executable_in_core_dir_is_reported(wp_root: Path) -> None:
    _write(wp_root, "wp-includes/shell.php", "<?php echo 1;\n")
    _write(wp_root, "wp-includes/readme.txt", "not executable\n")
    _write(wp_root, "wp-content/uploads/note.php", "<?php echo 1;\n")
    report = check_wordpress(wp_root, checksums={})
    paths = {finding.path for finding in report.findings}
    assert "wp-includes/shell.php" in paths
    assert "wp-includes/readme.txt" not in paths
    assert "wp-content/uploads/note.php" not in paths


def test_missing_installation_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        check_wordpress(tmp_path)


def test_unknown_version_raises(tmp_path: Path) -> None:
    root = tmp_path / "wp"
    _write(root, "wp-includes/version.php", "<?php\n")
    with pytest.raises(ValueError):
        check_wordpress(root, checksums={})
