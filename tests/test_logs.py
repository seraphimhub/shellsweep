"""Tests for access-log parsing and correlation."""

from __future__ import annotations

from pathlib import Path

from shellsweep.hunt.logs import correlate, parse_line
from shellsweep.hunt.scanner import Finding

COMBINED = (
    '203.0.113.7 - - [10/Dec/2026:09:12:44 +0000] "GET /uploads/x.php?cmd=id HTTP/1.1" '
    '200 512 "-" "curl/8.4.0"'
)
COMMON = (
    '198.51.100.2 - - [10/Dec/2026:09:13:00 +0000] "POST /wp-admin/admin-ajax.php HTTP/1.1" 200 42'
)


def test_parse_combined_line() -> None:
    entry = parse_line(COMBINED)
    assert entry is not None
    assert entry.ip == "203.0.113.7"
    assert entry.path == "uploads/x.php"
    assert entry.method == "GET"
    assert entry.status == 200
    assert entry.time.startswith("10/Dec/2026")


def test_parse_common_line() -> None:
    entry = parse_line(COMMON)
    assert entry is not None
    assert entry.path == "wp-admin/admin-ajax.php"
    assert entry.method == "POST"


def test_percent_encoded_path_is_decoded() -> None:
    line = COMBINED.replace("/uploads/x.php", "/uploads/%78.php")
    entry = parse_line(line)
    assert entry is not None
    assert entry.path == "uploads/x.php"


def test_malformed_line_is_skipped() -> None:
    assert parse_line("not a log line") is None
    assert parse_line('1.2.3.4 - - [x] "-" 200 1') is None


def test_traversal_path_is_skipped() -> None:
    line = COMBINED.replace("/uploads/x.php", "/uploads/../../etc/passwd")
    assert parse_line(line) is None or ".." not in parse_line(line).path


def test_correlate_counts_matching_requests(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    log.write_text(
        "\n".join(
            [
                COMBINED,
                COMBINED.replace("203.0.113.7", "203.0.113.9"),
                COMMON,
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    findings = [
        Finding("uploads/x.php", 80, "high"),
        Finding("wp-admin/admin-ajax.php", 30, "medium"),
    ]
    records = correlate(findings, log)
    assert records["uploads/x.php"].count == 2
    assert records["uploads/x.php"].ips["203.0.113.7"] == 1
    assert records["wp-admin/admin-ajax.php"].count == 1
    assert "2 request(s)" in records["uploads/x.php"].summary


def test_correlate_ignores_unflagged_files(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    log.write_text(COMBINED + "\n", encoding="utf-8")
    assert correlate([Finding("index.php", 10, "low")], log) == {}


def test_correlate_matches_document_root_prefix(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    line = COMBINED.replace("/uploads/x.php", "/var/www/html/uploads/x.php")
    log.write_text(line + "\n", encoding="utf-8")
    records = correlate([Finding("uploads/x.php", 80, "high")], log)
    assert records["uploads/x.php"].count == 1
