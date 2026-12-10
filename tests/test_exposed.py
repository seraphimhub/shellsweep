"""Tests for exposed-path checking, validators, and soft-404 handling."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from shellsweep.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main
from shellsweep.exposed import check_paths, load_catalogue
from shellsweep.exposed.checker import normalise_target
from shellsweep.exposed.soft404 import SoftNotFound
from shellsweep.exposed.validators import Response, validate_env

ENV_BODY = "APP_ENV=production\nAPP_KEY=base64:AAAA\nDB_PASSWORD=hunter2\n"
GIT_HEAD = "ref: refs/heads/main\n"
GIT_CONFIG = (
    '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = git@example.com:x.git\n'
)
HTPASSWD = "admin:$apr1$abcdefgh$0123456789abcdefghij\n"

ROUTES: dict[str, tuple[int, str, bytes]] = {
    "/.env": (200, "text/plain", ENV_BODY.encode()),
    "/.git/HEAD": (200, "text/plain", GIT_HEAD.encode()),
    "/.git/config": (200, "text/plain", GIT_CONFIG.encode()),
    "/.htpasswd": (200, "text/plain", HTPASSWD.encode()),
    "/backup.zip": (200, "application/zip", b"PK\x03\x04rest-of-archive"),
    "/error_log": (
        200,
        "text/plain",
        b"[10-Dec-2026 09:00:00 UTC] PHP Fatal error: something broke\n",
    ),
    "/dump.sql": (404, "text/html", b"<h1>Not found</h1>"),
    "/server-status": (403, "text/html", b"<h1>Forbidden</h1>"),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - http.server API
        route = ROUTES.get(self.path)
        if route is None:
            # Everything unknown gets a 200 page that reflects the path, the
            # classic soft-404 that a naive checker would treat as a hit.
            body = f"<html><body><h1>Not found</h1><p>{self.path}</p></body></html>".encode()
            route = (200, "text/html", body)
        status, content_type, body = route
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:  # silence test output
        return


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    host, port = httpd.server_address[:2]
    try:
        yield f"http://{host}:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_bundled_catalogue_loads() -> None:
    catalogue = load_catalogue()
    assert len(catalogue) >= 20
    paths = {spec.path for spec in catalogue}
    assert ".env" in paths
    assert ".git/HEAD" in paths
    assert "phpinfo.php" in paths


def test_normalise_target_adds_scheme_and_strips_slash() -> None:
    assert normalise_target("example.com/") == "https://example.com"
    assert normalise_target("http://example.com/app/") == "http://example.com/app"


def test_normalise_target_rejects_other_schemes() -> None:
    with pytest.raises(ValueError):
        normalise_target("ftp://example.com")


def test_env_validator_needs_key_value_pairs() -> None:
    response = Response(200, "text/plain", ENV_BODY, ENV_BODY.encode())
    validation = validate_env(response)
    assert validation is not None
    assert validation.confidence == "confirmed"
    assert "hunter2" not in validation.evidence  # secrets are not reprinted


def test_env_validator_rejects_html() -> None:
    body = "APP_ENV=production\nDB_HOST=localhost\nDB_NAME=app\n"
    response = Response(200, "text/html", body, body.encode())
    assert validate_env(response) is None


def test_exposed_paths_are_detected(server: str) -> None:
    report = check_paths(server, concurrency=2, delay=0)
    found = {result.path for result in report.results}
    assert {".env", ".git/HEAD", ".git/config", ".htpasswd", "backup.zip", "error_log"} <= found
    assert report.checked == len(load_catalogue())


def test_soft_404_pages_are_not_reported(server: str) -> None:
    report = check_paths(server, concurrency=2, delay=0)
    found = {result.path for result in report.results}
    # These paths only exist as the site's catch-all 200 page.
    assert ".env.local" not in found
    assert "phpinfo.php" not in found
    assert "uploads/" not in found


def test_protected_path_is_not_reported(server: str) -> None:
    report = check_paths(server, concurrency=2, delay=0)
    assert "server-status" not in {result.path for result in report.results}


def test_missing_path_is_not_reported(server: str) -> None:
    report = check_paths(server, concurrency=2, delay=0)
    assert "dump.sql" not in {result.path for result in report.results}


def test_soft_not_found_matches_reflected_path() -> None:
    control = SoftNotFound.from_response(
        200,
        "text/html",
        "<h1>Not found</h1><p>/shellsweep-abc.txt</p>",
        "abc",
        "shellsweep-abc.txt",
    )
    assert control.matches(200, "text/html", "<h1>Not found</h1><p>/.env</p>", "abc", ".env")
    assert not control.matches(
        200,
        "text/html",
        "<h1>Not found</h1><p>/.env</p><table>APP_ENV=production</table>",
        "abc",
        ".env",
    )


def test_unreachable_target_raises_oserror() -> None:
    with pytest.raises(OSError):
        check_paths("http://127.0.0.1:1", delay=0, timeout=0.5)


def test_custom_catalogue_is_honoured(server: str, tmp_path) -> None:
    catalogue = tmp_path / "paths.yaml"
    catalogue.write_text("version: 1\npaths:\n  - path: .env\n    kind: env\n", encoding="utf-8")
    report = check_paths(server, paths_file=catalogue, delay=0)
    assert [result.path for result in report.results] == [".env"]
    payload = report.as_dict()
    assert payload["counts"]["confirmed"] == 1


def test_cli_reports_exposed_paths(server: str, capsys) -> None:
    code = main(["exposed", server, "--delay", "0"])
    captured = capsys.readouterr()
    assert code == EXIT_FINDINGS
    assert "confirmed" in captured.out
    assert ".env" in captured.out
    assert "only scan domains you own" in captured.err


def test_cli_json_output(server: str, capsys) -> None:
    import json

    code = main(["exposed", server, "--delay", "0", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_FINDINGS
    assert payload["command"] == "exposed"
    assert payload["checked"] == len(load_catalogue())
    assert any(item["path"] == ".env" for item in payload["exposed"])


def test_cli_clean_result_exits_zero(server: str, tmp_path, capsys) -> None:
    catalogue = tmp_path / "paths.yaml"
    catalogue.write_text(
        "version: 1\npaths:\n  - path: does-not-exist.php\n    kind: phpinfo\n", encoding="utf-8"
    )
    assert main(["exposed", server, "--paths", str(catalogue), "--delay", "0"]) == EXIT_CLEAN


def test_cli_unreachable_target_exits_two(capsys) -> None:
    code = main(["exposed", "http://127.0.0.1:1", "--timeout", "0.5", "--delay", "0"])
    assert code == EXIT_ERROR
    assert "cannot reach" in capsys.readouterr().err


def test_bad_catalogue_kind_is_rejected(tmp_path) -> None:
    catalogue = tmp_path / "paths.yaml"
    catalogue.write_text("version: 1\npaths:\n  - path: x\n    kind: nope\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_catalogue(catalogue)
