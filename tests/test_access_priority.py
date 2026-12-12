"""Tests for turning access-log activity into priority and evidence."""

from __future__ import annotations

from pathlib import Path

from shellsweep.hunt.logs import (
    ACCESS_ACTIVE_BOOST,
    apply_access,
    correlate,
    parse_line,
)
from shellsweep.hunt.scanner import Finding


def log_line(method: str, target: str, status: int, ip: str = "203.0.113.7") -> str:
    return (
        f'{ip} - - [10/Dec/2026:09:12:44 +0000] "{method} {target} HTTP/1.1" '
        f'{status} 512 "-" "curl/8.4.0"'
    )


def test_parse_keeps_method_status_and_query() -> None:
    entry = parse_line(log_line("POST", "/uploads/x.php?cmd=id", 200))
    assert entry is not None
    assert (entry.method, entry.status) == ("POST", 200)
    assert entry.query == "cmd=id"
    assert entry.suspicious is True


def test_post_200_is_active_and_get_404_is_not(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    log.write_text(
        "\n".join(
            [
                log_line("POST", "/uploads/x.php", 200),
                log_line("GET", "/uploads/x.php?cmd=id", 404),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    records = correlate([Finding("uploads/x.php", 80, "high")], log)
    record = records["uploads/x.php"]
    assert record.active is True
    assert record.active_requests == 1
    assert "POST 200" in record.summary
    assert "GET 404" in record.summary
    payload = record.as_dict()
    assert payload["active"] is True
    assert payload["methods"] == {"POST": 1, "GET": 1}
    assert payload["statuses"] == {"200": 1, "404": 1}


def test_all_failed_probes_never_activate(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    log.write_text(
        "\n".join(
            [
                log_line("POST", "/uploads/x.php", 404),
                log_line("GET", "/uploads/x.php?cmd=id", 403),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    record = correlate([Finding("uploads/x.php", 80, "high")], log)["uploads/x.php"]
    assert record.active is False
    assert record.active_requests == 0


def test_apply_access_raises_score_and_sorts_active_first(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    log.write_text(log_line("POST", "/uploads/x.php?c=id", 200) + "\n", encoding="utf-8")
    findings = [
        Finding("uploads/x.php", 35, "medium"),
        Finding("uploads/other.php", 55, "medium"),
    ]
    records = correlate(findings, log)
    apply_access(findings, records)

    active = next(finding for finding in findings if finding.path == "uploads/x.php")
    assert active.active is True
    assert active.score == 35 + ACCESS_ACTIVE_BOOST
    assert active.access is not None
    assert findings[0].path == "uploads/x.php"
    active.as_dict()["access"]
