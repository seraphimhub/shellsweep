"""Tests for every content validator.

Each validator gets a positive case built from a real artefact shape and at
least one negative case that must stay silent: a styled HTML error page, the
wrong status code, or a body that merely mentions the string the validator
looks for.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from shellsweep.exposed.validators import (
    AUTO_ORDER,
    CONFIRMED,
    LIKELY,
    MAX_EVIDENCE,
    VALIDATORS,
    Response,
    Validation,
    _trim,
    validate_actuator,
    validate_adminer,
    validate_auto,
    validate_aws_credentials,
    validate_docker_config,
    validate_ds_store,
    validate_env,
    validate_git_config,
    validate_git_head,
    validate_git_log,
    validate_htpasswd,
    validate_listing,
    validate_metrics,
    validate_package_auth,
    validate_php_config,
    validate_php_log,
    validate_phpinfo,
    validate_phpmyadmin,
    validate_private_key,
    validate_server_status,
    validate_shell_history,
    validate_sql_dump,
    validate_svn_entries,
    validate_tar_gz,
    validate_wp_config,
    validate_zip,
)

HTML = "<html><body><h1>Not found</h1></body></html>"


def text(body: str, status: int = 200) -> Response:
    """A plain-text response, the shape most of these validators expect."""
    return Response(status, "text/plain; charset=utf-8", body, body.encode())


def html(body: str, status: int = 200) -> Response:
    return Response(status, "text/html", body, body.encode())


ENV_BODY = "APP_ENV=production\nAPP_KEY=base64:AAAA\nDB_HOST=localhost\nDB_PASSWORD=hunter2\n"
GIT_CONFIG = (
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
    '[remote "origin"]\n\turl = git@example.com:x.git\n'
)
HTPASSWD = "admin:$apr1$abcdefgh$0123456789abcdefghij\nroot:$6$Yb5D/abc$hashhashhashhash\n"
WP_CONFIG = (
    "<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'wp');\n"
    "define('DB_PASSWORD', 'hunter2');\ndefine('DB_HOST', 'localhost');\n"
    "$table_prefix = 'wp_';\ndefine('AUTH_KEY', 'put your unique phrase here');\n"
)
PHP_CONFIG = "<?php\n$db = new mysqli(DB_HOST, DB_USER, DB_PASSWORD, DB_NAME);\n"


def test_auto_kind_finds_the_strongest_match() -> None:
    validation = validate_auto(text(ENV_BODY))
    assert validation is not None
    assert validation.confidence == CONFIRMED
    assert "environment file" in validation.reason
    key = validate_auto(text(PRIVATE_KEY))
    assert key is not None
    assert "private key" in key.reason


def test_auto_kind_stays_silent_on_an_ordinary_page() -> None:
    assert validate_auto(html(HTML)) is None
    assert validate_auto(text("hello")) is None


def test_auto_order_never_contains_itself() -> None:
    """A recursion here would be an infinite loop on the first auto path."""
    assert "auto" not in AUTO_ORDER
    assert set(AUTO_ORDER) <= set(VALIDATORS)


def test_validator_registry_covers_every_catalogue_kind() -> None:
    """The bundled catalogue must never name a validator that does not exist."""
    from shellsweep.exposed import load_catalogue

    kinds = {spec.kind for spec in load_catalogue()}
    assert kinds <= set(VALIDATORS)


# --- credentials -----------------------------------------------------------


def test_env_positive() -> None:
    validation = validate_env(text(ENV_BODY))
    assert validation is not None
    assert validation.confidence == CONFIRMED
    assert "hunter2" not in validation.evidence


def test_env_negative_on_html_and_short_bodies() -> None:
    assert validate_env(html(ENV_BODY)) is None
    assert validate_env(text("APP_ENV=production\n")) is None
    assert validate_env(text("OK", status=404)) is None


def test_env_evidence_counts_past_four_keys() -> None:
    body = "\n".join(f"KEY_{index}=value" for index in range(9))
    validation = validate_env(text(body))
    assert validation is not None
    assert "+5 more" in validation.evidence


def test_htpasswd_positive_and_negative() -> None:
    validation = validate_htpasswd(text(HTPASSWD))
    assert validation is not None
    assert validation.confidence == CONFIRMED
    assert "admin" in validation.evidence
    assert validate_htpasswd(text("admin:not-a-hash\n")) is None
    assert validate_htpasswd(html(HTPASSWD)) is None


def test_wp_config_positive_and_negative() -> None:
    validation = validate_wp_config(text(WP_CONFIG))
    assert validation is not None
    assert "DB_NAME" in validation.evidence
    assert validate_wp_config(text("DB_NAME=wordpress\n")) is None
    assert validate_wp_config(html(WP_CONFIG)) is None


def test_php_config_positive_and_negative() -> None:
    validation = validate_php_config(text(PHP_CONFIG))
    assert validation is not None
    assert validation.confidence == CONFIRMED
    assert validate_php_config(text("<?php echo 1;\n")) is None
    assert validate_php_config(text("new mysqli(DB_HOST, DB_NAME);\n")) is None
    assert validate_php_config(html(PHP_CONFIG)) is None


# --- secrets ---------------------------------------------------------------

PRIVATE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA1234567890abcdefghij\n"
    "-----END RSA PRIVATE KEY-----\n"
)
AWS_CREDENTIALS = (
    "[default]\n"
    "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
)


def test_private_key_positive_never_reprints_key_material() -> None:
    validation = validate_private_key(text(PRIVATE_KEY))
    assert validation is not None
    assert validation.confidence == CONFIRMED
    assert validation.evidence == "-----BEGIN RSA PRIVATE KEY-----"
    assert "MIIEow" not in validation.evidence


def test_private_key_negative() -> None:
    assert validate_private_key(text("PUBLIC KEY-----\n")) is None
    assert validate_private_key(text("here is my key: hunter2")) is None
    assert validate_private_key(text(PRIVATE_KEY, status=404)) is None


def test_aws_credentials_mask_the_key_id() -> None:
    validation = validate_aws_credentials(text(AWS_CREDENTIALS))
    assert validation is not None
    assert validation.confidence == CONFIRMED
    assert "AKIA****" in validation.evidence
    assert "IOSFODNN7EXAMPLE" not in validation.evidence
    assert "wJalrXUtnFEMI" not in validation.evidence


def test_aws_credentials_need_a_secret_key() -> None:
    key_only = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
    assert validate_aws_credentials(text(key_only)) is None
    assert validate_aws_credentials(html(AWS_CREDENTIALS)) is None


def test_package_auth_positive_variants() -> None:
    npm = text("//registry.npmjs.org/:_authToken=npm_abc123def456\n")
    validation = validate_package_auth(npm)
    assert validation is not None
    assert "token" in validation.reason
    assert "npm_abc123" not in validation.evidence
    composer = text('{"http-basic": {"repo.example.com": {"username": "u"}}}')
    assert validate_package_auth(composer) is not None


def test_package_auth_negative() -> None:
    assert validate_package_auth(text("nothing here")) is None
    assert validate_package_auth(text('{"name": "app"}')) is None
    assert validate_package_auth(text("//registry.npmjs.org/:_authToken=x", status=404)) is None


def test_docker_config_positive_and_negative() -> None:
    body = '{"auths": {"https://index.docker.io/v1/": {"auth": "dXNlcjpwYXNz"}}}'
    validation = validate_docker_config(text(body))
    assert validation is not None
    assert "index.docker.io" in validation.evidence
    assert validate_docker_config(text('{"auths": {}}')) is None
    assert validate_docker_config(text('{"auth": "x"}')) is None
    assert validate_docker_config(text(body, status=404)) is None


def test_shell_history_needs_several_commands() -> None:
    body = (
        "cd /var/www\nsudo systemctl restart nginx\nmysql -u root -p app\nssh deploy@example.com\n"
    )
    validation = validate_shell_history(text(body))
    assert validation is not None
    assert validation.confidence == LIKELY
    assert "3 command line(s)" in validation.evidence


def test_shell_history_negative() -> None:
    assert validate_shell_history(text("sudo systemctl restart nginx\n")) is None
    assert validate_shell_history(text("a plain note about servers\n")) is None
    assert validate_shell_history(html("sudo a\nsudo b\nsudo c")) is None


# --- version control ------------------------------------------------------


def test_git_log_positive_and_negative() -> None:
    body = (
        "0" * 40 + " " + "a" * 40 + " Alice <alice@example.com> 1700000000 +0700\t"
        "commit (initial): first\n"
    )
    validation = validate_git_log(text(body))
    assert validation is not None
    assert validation.confidence == CONFIRMED
    assert "alice@example.com" not in validation.evidence
    assert validate_git_log(text("ref: refs/heads/main\n")) is None
    assert validate_git_log(html(body)) is None


def test_git_head_positive() -> None:
    ref = validate_git_head(text("ref: refs/heads/main\n"))
    assert ref is not None
    assert ref.evidence == "ref: refs/heads/main"
    detached = validate_git_head(text("a" * 40 + "\n"))
    assert detached is not None
    assert "detached" in detached.reason


def test_git_head_negative() -> None:
    assert validate_git_head(text("not a ref\n")) is None
    assert validate_git_head(html("ref: refs/heads/main")) is None


def test_git_config_positive_and_negative() -> None:
    validation = validate_git_config(text(GIT_CONFIG))
    assert validation is not None
    assert "example.com" in validation.evidence
    assert validate_git_config(text("[core]\n")) is None
    assert validate_git_config(html(GIT_CONFIG)) is None


def test_svn_entries_positive_and_negative() -> None:
    xml = validate_svn_entries(text('<?xml version="1.0"?>\n<entry svn:x="1"/>'))
    assert xml is not None
    assert xml.confidence == CONFIRMED
    legacy = validate_svn_entries(text("12\nsvn://example.com/repo\n"))
    assert legacy is not None
    assert legacy.confidence == LIKELY
    assert validate_svn_entries(text("nothing to see")) is None
    assert validate_svn_entries(html(GIT_CONFIG)) is None


def test_ds_store_positive_and_negative() -> None:
    raw = b"\x00\x00\x00\x01Bud1rest-of-file"
    validation = validate_ds_store(Response(200, "application/octet-stream", "", raw))
    assert validation is not None
    assert "Bud1" in validation.evidence
    assert validate_ds_store(Response(200, "application/octet-stream", "", b"plain")) is None
    assert validate_ds_store(Response(404, "text/html", "", raw)) is None


# --- backups and dumps ----------------------------------------------------


def test_zip_positive_and_negative() -> None:
    assert validate_zip(Response(200, "application/zip", "", b"PK\x03\x04rest")) is not None
    assert validate_zip(Response(200, "application/zip", "", b"PK\x05\x06empty")) is not None
    assert validate_zip(Response(200, "text/plain", "", b"not a zip")) is None
    assert validate_zip(Response(404, "text/html", "", b"PK\x03\x04rest")) is None


def test_tar_gz_positive_variants() -> None:
    gzip_body = Response(200, "application/gzip", "", b"\x1f\x8b\x08\x00rest")
    assert validate_tar_gz(gzip_body) is not None
    assert validate_tar_gz(Response(200, "application/x-bzip2", "", b"BZh91AY")) is not None
    assert validate_tar_gz(Response(200, "application/x-xz", "", b"\xfd7zXZ\x00rest")) is not None
    tar = b"\x00" * 257 + b"ustar" + b"\x00" * 20
    assert validate_tar_gz(Response(200, "application/x-tar", "", tar)) is not None
    assert validate_tar_gz(Response(200, "text/plain", "", b"short")) is None
    assert validate_tar_gz(Response(500, "text/html", "", b"\x1f\x8b")) is None


def test_sql_dump_positive_and_negative() -> None:
    validation = validate_sql_dump(text("-- MySQL dump\nCREATE TABLE wp_posts (id INT);\n"))
    assert validation is not None
    assert "CREATE TABLE" in validation.evidence
    assert validate_sql_dump(text("nothing here")) is None
    assert validate_sql_dump(html("CREATE TABLE wp_posts (id INT);")) is None


# --- debug and admin tools ------------------------------------------------


def test_phpinfo_positive_variants() -> None:
    page = "<html><title>phpinfo()</title><body><h1>PHP Version 8.2.1</h1></body></html>"
    validation = validate_phpinfo(html(page))
    assert validation is not None
    assert "phpinfo()" in validation.reason
    titled = "<html><title>phpinfo()</title></html>"
    assert validate_phpinfo(html(titled)) is not None
    assert validate_phpinfo(text(page)) is None
    assert validate_phpinfo(html("<html><title>Home</title></html>")) is None


def test_server_status_positive_variants() -> None:
    apache = "<html><h1>Apache Server Status</h1><p>Total accesses: 42</p></html>"
    validation = validate_server_status(html(apache))
    assert validation is not None
    assert "mod_status" in validation.evidence
    nginx = "Active connections: 1\nserver accepts handled requests\n 1 1 1"
    assert validate_server_status(text(nginx)) is not None
    assert validate_server_status(text("just a page")) is None
    assert validate_server_status(Response(403, "text/html", apache, apache.encode())) is None


def test_adminer_positive_and_negative() -> None:
    page = "<html><title>Adminer</title><form>Login</form></html>"
    validation = validate_adminer(html(page))
    assert validation is not None
    assert validation.confidence == LIKELY
    assert validate_adminer(text(page)) is None
    assert validate_adminer(html("<html><title>Home</title></html>")) is None


def test_phpmyadmin_positive_and_negative() -> None:
    page = '<html><title>phpMyAdmin</title><input name="pma_username"></html>'
    validation = validate_phpmyadmin(html(page))
    assert validation is not None
    assert validation.confidence == LIKELY
    assert validate_phpmyadmin(text(page)) is None
    assert validate_phpmyadmin(html("<html><title>Home</title></html>")) is None


# --- logs -----------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "[10-Dec-2026 09:00:00 UTC] PHP Fatal error: something broke\n",
        "[2026-12-10 09:00:00] production.ERROR: something broke\n",
        "#0 /var/www/html/index.php(12): boom()\n",
        "PHP Warning: undefined variable\nStack trace:\n#0 {main}\n",
    ],
)
def test_php_log_positive_variants(body: str) -> None:
    validation = validate_php_log(text(body))
    assert validation is not None
    assert validation.confidence == CONFIRMED


def test_php_log_negative() -> None:
    assert validate_php_log(text("just an ordinary text file")) is None
    assert validate_php_log(html("PHP Fatal error: broke")) is None


def test_actuator_positive_and_negative() -> None:
    body = '{"activeProfiles": ["prod"], "propertySources": []}'
    validation = validate_actuator(Response(200, "application/json", body, body.encode()))
    assert validation is not None
    assert "activeProfiles" in validation.evidence
    assert validate_actuator(text(body)) is None  # served as text, not JSON
    assert validate_actuator(Response(200, "application/json", '{"status":"UP"}', b"")) is None


def test_metrics_positive_and_negative() -> None:
    body = "".join(
        f"# HELP m{index} help\n# TYPE m{index} gauge\nm{index} 1\n" for index in range(3)
    )
    validation = validate_metrics(text(body))
    assert validation is not None
    assert "3 metric(s)" in validation.evidence
    assert validate_metrics(text("# HELP m1 help\n# TYPE m1 gauge\n")) is None
    assert validate_metrics(html(body)) is None


# --- directory listings ---------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "<html><title>Index of /uploads</title></html>",
        "<html><h1>Directory listing for /</h1></html>",
        '<html><a href="../">Parent Directory</a></html>',
    ],
)
def test_listing_positive_variants(body: str) -> None:
    validation = validate_listing(html(body))
    assert validation is not None
    assert "listing" in validation.reason


def test_listing_negative() -> None:
    assert validate_listing(html("<html><title>Home</title></html>")) is None
    assert validate_listing(text("Index of /uploads")) is None
    assert validate_listing(Response(403, "text/html", "Index of /", b"")) is None


# --- helpers --------------------------------------------------------------


def test_trim_truncates_and_cleans_control_characters() -> None:
    short = _trim("  spaced\n\t  out  ")
    assert short == "spaced out"
    long_text = "x" * (MAX_EVIDENCE + 50)
    trimmed = _trim(long_text)
    assert trimmed.endswith("...")
    assert len(trimmed) == MAX_EVIDENCE
    assert _trim("before\x07after") == "beforeafter"


def test_validation_is_a_frozen_dataclass() -> None:
    validation = Validation(CONFIRMED, "reason", "evidence")
    with pytest.raises(FrozenInstanceError):
        validation.reason = "other"  # type: ignore[misc]
