"""Tests for exposed-path checking, validators, and soft-404 handling."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from shellsweep.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main
from shellsweep.exposed import check_paths, load_catalogue, load_wordlist, merge_specs
from shellsweep.exposed.checker import (
    EXTRA_KIND,
    CheckResult,
    PathSpec,
    _host_port,
    _same_host,
    collapse_git_findings,
    normalise_target,
)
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


#: A real exposure that is not in the bundled catalogue, for baseline diffs.
NEW_EXPOSURE_PATH = "/notes.env"
FLAKY_PATH = "/flaky.php"
FLAKY_LOCK = threading.Lock()
#: One entry per request to FLAKY_PATH, so a test can count the retries.
FLAKY_ATTEMPTS: list[int] = []

SLOW_PATH = "/slow.php"
SLOW_SECONDS = 1.5
BIG_PATH = "/big.php"
BIG_ENV_BODY = "".join(f"APP_SETTING_{index}=value-{index}\n" for index in range(300)).encode()
# A real route, so an oversized body exercises the client's read cap.
ROUTES[BIG_PATH] = (200, "text/plain", BIG_ENV_BODY)
# The answer once the flaky route stops returning 503.
ROUTES[FLAKY_PATH] = (200, "text/plain", ENV_BODY.encode())
ROUTES[NEW_EXPOSURE_PATH] = (200, "text/plain", ENV_BODY.encode())
SAME_HOST_REDIRECT = "/redirect-same.php"
OFFSITE_REDIRECT = "/redirect-offsite.php"
#: The body behind a cross-host redirect. Counting hits proves the client never
#: followed it, which a check on the final URL alone cannot show.
OFFSITE_TARGET = "/offsite-target.php"
OFFSITE_HITS: list[str] = []


class Handler(BaseHTTPRequestHandler):
    # Filled in by the offsite_server fixture: the base URL of a second server
    # on a different port, standing in for a cross-host redirect target.
    offsite_base = ""

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        if self.path == OFFSITE_TARGET:
            OFFSITE_HITS.append(self.path)
        if self.path == FLAKY_PATH:
            with FLAKY_LOCK:
                FLAKY_ATTEMPTS.append(1)
                attempt = len(FLAKY_ATTEMPTS)
            if attempt <= 2:
                body = b"<html><body>Service unavailable</body></html>"
                self.send_response(503)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self._write(body)
                return
        if self.path == SAME_HOST_REDIRECT:
            self._redirect("/.env")
            return
        if self.path == OFFSITE_REDIRECT:
            self._redirect(f"{Handler.offsite_base}{OFFSITE_TARGET}")
            return
        if self.path == SLOW_PATH:
            # Outlive the client timeout without answering a byte.
            time.sleep(SLOW_SECONDS)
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
        self._write(body)

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _write(self, body: bytes) -> None:
        try:
            self.wfile.write(body)
        except OSError:  # the client timed out and closed before we answered
            pass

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


@pytest.fixture
def offsite_server():
    """A second local server, so a cross-host redirect can be followed safely."""
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    host, port = httpd.server_address[:2]
    previous = Handler.offsite_base
    Handler.offsite_base = f"http://{host}:{port}"
    OFFSITE_HITS.clear()
    try:
        yield Handler.offsite_base
    finally:
        Handler.offsite_base = previous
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
    assert {".env", ".git/", ".git/config", ".htpasswd", "backup.zip", "error_log"} <= found
    git_results = [result for result in report.results if result.path == ".git/"]
    assert len(git_results) == 1
    assert "Git repository exposed" in git_results[0].reason
    assert ".git/HEAD" in git_results[0].reason
    assert report.checked == len(load_catalogue())


def test_git_findings_collapse_into_one_repository_result() -> None:
    results = [
        CheckResult("http://x/.git/HEAD", ".git/HEAD", 200, "confirmed", "Git HEAD reference"),
        CheckResult("http://x/.git/", ".git/", 200, "likely", "Directory listing"),
        CheckResult("http://x/.env", ".env", 200, "confirmed", ".env file"),
    ]
    merged = collapse_git_findings(results)
    assert [result.path for result in merged] == [".env", ".git/"]
    git = merged[1]
    assert git.status == 200
    assert git.confidence == "confirmed"
    assert "Git repository exposed" in git.reason
    assert git.url == "http://x/.git/"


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


def test_wordlist_without_a_kind_uses_auto(server: str, tmp_path) -> None:
    wordlist = tmp_path / "paths.txt"
    wordlist.write_text("# my own list\n\n.env\n.htpasswd htpasswd\n", encoding="utf-8")
    report = check_paths(
        server,
        catalogue=[PathSpec("does-not-exist.php", "auto")],
        wordlist_file=wordlist,
        delay=0,
    )
    found = {result.path for result in report.results}
    assert {".env", ".htpasswd"} <= found
    assert report.checked == 3


def test_wordlist_lines_parse_into_specs(tmp_path) -> None:
    wordlist = tmp_path / "paths.txt"
    wordlist.write_text("/admin/\n.env env\n", encoding="utf-8")
    specs = load_wordlist(wordlist)
    assert [(spec.path, spec.kind) for spec in specs] == [("admin/", EXTRA_KIND), (".env", "env")]


def test_wordlist_with_an_unknown_kind_is_rejected(tmp_path) -> None:
    wordlist = tmp_path / "paths.txt"
    wordlist.write_text(".env\nsecret.txt nope\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 2"):
        load_wordlist(wordlist)


def test_missing_wordlist_raises_file_not_found(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        load_wordlist(tmp_path / "nope.txt")


def test_extra_path_is_checked_on_top_of_the_catalogue(server: str) -> None:
    report = check_paths(server, extra_paths=["/.env"], delay=0)
    # .env is already in the bundled catalogue, so it is reported once.
    assert [result.path for result in report.results if result.path == ".env"] == [".env"]
    assert report.checked == len(load_catalogue())


def test_merge_specs_keeps_the_first_of_each_path() -> None:
    merged = merge_specs(
        [PathSpec(".env", "env")],
        [PathSpec(".ENV", "auto"), PathSpec("admin/", "auto")],
    )
    assert [(spec.path, spec.kind) for spec in merged] == [(".env", "env"), ("admin/", "auto")]


def test_cli_accepts_an_ad_hoc_path(server: str, tmp_path, capsys) -> None:
    catalogue = tmp_path / "paths.yaml"
    catalogue.write_text("version: 1\npaths:\n  - path: nothing-here.txt\n    kind: env\n")
    code = main(
        [
            "exposed",
            server,
            "--paths",
            str(catalogue),
            "--path",
            ".htpasswd",
            "--delay",
            "0",
        ]
    )
    assert code == EXIT_FINDINGS
    assert ".htpasswd" in capsys.readouterr().out


def test_cli_rejects_a_bad_wordlist(server: str, tmp_path, capsys) -> None:
    wordlist = tmp_path / "paths.txt"
    wordlist.write_text(".env nope\n", encoding="utf-8")
    code = main(["exposed", server, "--wordlist", str(wordlist), "--delay", "0"])
    assert code == EXIT_ERROR
    assert "unknown validator kind" in capsys.readouterr().err


def test_cli_reports_a_missing_wordlist(server: str, tmp_path, capsys) -> None:
    code = main(["exposed", server, "--wordlist", str(tmp_path / "nope.txt"), "--delay", "0"])
    assert code == EXIT_ERROR
    assert "wordlist not found" in capsys.readouterr().err


def test_transient_failure_is_retried(server: str, tmp_path) -> None:
    FLAKY_ATTEMPTS.clear()
    catalogue = write_catalogue(tmp_path, FLAKY_PATH.lstrip("/"), "env")
    report = check_paths(server, paths_file=catalogue, delay=0, retries=2)
    assert [result.path for result in report.results] == [FLAKY_PATH.lstrip("/")]
    assert len(FLAKY_ATTEMPTS) == 3


def test_retries_can_be_disabled(server: str, tmp_path) -> None:
    FLAKY_ATTEMPTS.clear()
    catalogue = write_catalogue(tmp_path, FLAKY_PATH.lstrip("/"), "env")
    report = check_paths(server, paths_file=catalogue, delay=0, retries=0)
    assert report.results == []
    assert len(FLAKY_ATTEMPTS) == 1


def test_cli_retries_flag_reaches_the_checker(server: str, tmp_path, capsys) -> None:
    FLAKY_ATTEMPTS.clear()
    catalogue = write_catalogue(tmp_path, FLAKY_PATH.lstrip("/"), "env")
    code = main(["exposed", server, "--paths", str(catalogue), "--retries", "2", "--delay", "0"])
    assert code == EXIT_FINDINGS
    assert "flaky.php" in capsys.readouterr().out


def test_retry_delay_grows_and_honours_retry_after() -> None:
    from shellsweep.exposed.checker import MAX_RETRY_AFTER, _RawResponse, retry_delay

    assert retry_delay(None, 1, 0.0) == 0.0
    assert retry_delay(None, 2, 0.5) == 1.0
    honoured = _RawResponse(429, "", {"Retry-After": "2"}, b"", "", "http://x/")
    assert retry_delay(honoured, 1, 0.0) == 2.0
    hostile = _RawResponse(503, "", {"retry-after": "9999"}, b"", "", "http://x/")
    assert retry_delay(hostile, 1, 0.0) == MAX_RETRY_AFTER
    nonsense = _RawResponse(503, "", {"Retry-After": "soon"}, b"", "", "http://x/")
    assert retry_delay(nonsense, 1, 0.0) == 0.0


def test_cli_reports_exposed_paths(server: str, capsys) -> None:
    code = main(["exposed", server, "--delay", "0"])
    captured = capsys.readouterr()
    assert code == EXIT_FINDINGS
    assert "confirmed" in captured.out
    assert ".env" in captured.out
    assert "only scan domains you own" in captured.err


def test_cli_fail_on_high_counts_a_confirmed_finding(server: str, capsys) -> None:
    assert main(["exposed", server, "--delay", "0", "--fail-on", "high"]) == EXIT_FINDINGS


def test_cli_json_output(server: str, capsys) -> None:
    import json

    code = main(["exposed", server, "--delay", "0", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_FINDINGS
    assert payload["command"] == "exposed"
    assert payload["checked"] == len(load_catalogue())
    assert any(item["path"] == ".env" for item in payload["exposed"])


def test_cli_sarif_output(server: str, capsys) -> None:
    import json

    code = main(["exposed", server, "--delay", "0", "--sarif"])
    document = json.loads(capsys.readouterr().out)
    assert code == EXIT_FINDINGS
    assert document["version"] == "2.1.0"
    results = document["runs"][0]["results"]
    assert any(result["ruleId"] == "exposed.env" for result in results)
    assert any(result["level"] == "error" for result in results)


def test_baseline_diff_suppresses_known_exposures(server: str, tmp_path, capsys) -> None:
    baseline = tmp_path / "baseline.json"
    assert main(["exposed", server, "--delay", "0", "--baseline", str(baseline)]) == EXIT_FINDINGS
    capsys.readouterr()

    code = main(["exposed", server, "--delay", "0", "--diff", str(baseline)])
    out = capsys.readouterr().out
    assert code == EXIT_CLEAN
    assert "No exposed paths detected" in out
    assert "known finding(s) suppressed" in out


def test_baseline_diff_reports_a_new_path(server: str, tmp_path, capsys) -> None:
    import json

    baseline = tmp_path / "baseline.json"
    main(["exposed", server, "--delay", "0", "--baseline", str(baseline)])
    capsys.readouterr()

    wordlist = tmp_path / "extra.txt"
    wordlist.write_text("notes.env env\n", encoding="utf-8")
    code = main(
        [
            "exposed",
            server,
            "--delay",
            "0",
            "--wordlist",
            str(wordlist),
            "--diff",
            str(baseline),
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_FINDINGS
    assert payload["diff_applied"] is True
    assert payload["suppressed"] >= 1
    assert [item["path"] for item in payload["exposed"]] == ["notes.env"]


def test_baseline_document_records_the_target(server: str, tmp_path) -> None:
    import json

    from shellsweep.exposed.baseline import load_baseline, write_baseline

    baseline = tmp_path / "baseline.json"
    report = check_paths(server, paths_file=write_catalogue(tmp_path, ".env", "env"), delay=0)
    write_baseline(report, baseline)
    document = json.loads(baseline.read_text(encoding="utf-8"))
    assert document["target"] == report.target
    loaded = load_baseline(baseline)
    assert loaded.target == report.target
    assert loaded.paths == {".env"}


def test_a_worse_confidence_still_counts_as_new() -> None:
    from shellsweep.exposed.baseline import Baseline, filter_new

    results = [
        CheckResult("http://x/.env", ".env", 200, "confirmed", "env"),
        CheckResult("http://x/.git/", ".git/", 200, "likely", "listing"),
        CheckResult("http://x/new.txt", "new.txt", 200, "possible", "maybe"),
    ]
    baseline = Baseline(target="http://x", entries={".env": "confirmed", ".git/": "possible"})
    assert [result.path for result in filter_new(results, baseline)] == [".git/", "new.txt"]


def test_malformed_baseline_exits_two(server: str, tmp_path, capsys) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"exposed": [{"confidence": "confirmed"}]}', encoding="utf-8")
    code = main(["exposed", server, "--delay", "0", "--diff", str(baseline)])
    assert code == EXIT_ERROR
    assert "cannot read baseline" in capsys.readouterr().err


def test_unreadable_baseline_exits_two(server: str, tmp_path, capsys) -> None:
    code = main(["exposed", server, "--delay", "0", "--diff", str(tmp_path / "nope.json")])
    assert code == EXIT_ERROR
    assert "cannot read baseline" in capsys.readouterr().err


def test_diff_warns_when_the_baseline_covers_another_target(server: str, tmp_path, capsys) -> None:
    baseline = tmp_path / "baseline.json"
    baseline.write_text(
        '{"version": 1, "target": "https://other.example", "exposed": []}', encoding="utf-8"
    )
    code = main(["exposed", server, "--delay", "0", "--diff", str(baseline)])
    assert code == EXIT_FINDINGS
    assert "baseline covers https://other.example" in capsys.readouterr().err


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


def test_malformed_catalogue_is_a_value_error(tmp_path) -> None:
    """A broken --paths file is a usage error, so the CLI must exit 2."""
    catalogue = tmp_path / "paths.yaml"
    catalogue.write_text("version: 1\npaths: [unclosed\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a valid path catalogue"):
        load_catalogue(catalogue)


def write_catalogue(tmp_path, path: str, kind: str):
    catalogue = tmp_path / "paths.yaml"
    catalogue.write_text(
        f"version: 1\npaths:\n  - path: {path}\n    kind: {kind}\n", encoding="utf-8"
    )
    return catalogue


def test_same_host_ignores_userinfo_and_default_ports() -> None:
    # Credentials in a redirect URL must never reach an error message, and an
    # explicit default port is still the same destination.
    assert _host_port("http://user:s3cr3t@example.com/x") == ("example.com", 80)
    assert _same_host("http://user:s3cr3t@example.com:80/x", "http://example.com")
    assert _same_host("https://example.com/x", "https://example.com:443/")
    assert not _same_host("https://example.com:8443/x", "https://example.com")
    assert not _same_host("https://other.example/x", "https://example.com")


def test_same_host_redirect_is_followed(server: str, tmp_path) -> None:
    catalogue = write_catalogue(tmp_path, SAME_HOST_REDIRECT.lstrip("/"), "env")
    report = check_paths(server, paths_file=catalogue, delay=0)
    # The 302 lands back on the same host, so the final body is scored.
    assert [result.path for result in report.results] == [SAME_HOST_REDIRECT.lstrip("/")]


def test_cross_host_redirect_is_not_reported(server: str, offsite_server: str, tmp_path) -> None:
    catalogue = write_catalogue(tmp_path, OFFSITE_REDIRECT.lstrip("/"), "env")
    report = check_paths(server, paths_file=catalogue, delay=0)
    # The redirect leaves the target host, so nothing on it can be judged.
    assert report.results == []
    # More importantly, the redirect was refused before a request was sent to
    # the other host. Checking the final URL after urlopen followed it would
    # have contacted the offsite server and still passed this assertion.
    assert OFFSITE_HITS == []


def test_slow_response_is_recorded_as_error(server: str, tmp_path) -> None:
    catalogue = write_catalogue(tmp_path, SLOW_PATH.lstrip("/"), "env")
    report = check_paths(server, paths_file=catalogue, delay=0, timeout=0.3)
    assert report.results == []
    assert any(SLOW_PATH.lstrip("/") in error for error in report.errors)


def test_oversized_response_is_truncated(server: str, tmp_path) -> None:
    catalogue = write_catalogue(tmp_path, BIG_PATH.lstrip("/"), "env")
    limit = 1024
    report = check_paths(server, paths_file=catalogue, delay=0, max_bytes=limit)
    assert [result.path for result in report.results] == [BIG_PATH.lstrip("/")]
    assert 0 < report.results[0].length <= limit < len(BIG_ENV_BODY)
