"""Content validators for the exposed-path checker.

A status code says almost nothing. Plenty of servers answer ``200`` for a path
that does not exist, and a hardened server answers ``403`` for a file that does.
Each validator therefore looks at the body and the headers and only reports a
hit when the response actually contains the artefact that was requested.

Every validator returns :class:`Validation` or ``None``. Evidence is trimmed
and secrets are masked: the report should prove the file is exposed without
reprinting credentials into a terminal or a ticket.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

#: Confidence labels, strongest first. ``confirmed`` means the body contains
#: the artefact; ``likely`` means it contains a strong shape of it;
#: ``possible`` means the response is suspicious but not conclusive.
CONFIRMED = "confirmed"
LIKELY = "likely"
POSSIBLE = "possible"

MAX_EVIDENCE = 200


@dataclass(frozen=True)
class Response:
    """The parts of an HTTP response the validators are allowed to see."""

    status: int
    content_type: str
    body: str
    raw: bytes
    final_url: str = ""
    headers: dict[str, str] | None = None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


@dataclass(frozen=True)
class Validation:
    """A confirmed exposure."""

    confidence: str
    reason: str
    evidence: str = ""


def _line(text: str, pattern: str, flags: int = 0) -> str:
    match = re.search(pattern, text, flags)
    if not match:
        return ""
    return match.group(0)


def _trim(text: str, limit: int = MAX_EVIDENCE) -> str:
    """Collapse whitespace and cut to a sane length."""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3] + "..."


def _looks_like_html(response: Response) -> bool:
    return "html" in response.content_type.lower()


# --- credentials ----------------------------------------------------------


_ENV_LINE = re.compile(r"^\s*([A-Z][A-Z0-9_]{1,64})\s*=\s*\S", re.MULTILINE)


def validate_env(response: Response) -> Validation | None:
    """An env file is a run of ``KEY=value`` lines, not a web page."""
    if not response.ok or _looks_like_html(response):
        return None
    keys = _ENV_LINE.findall(response.body)
    # One uppercase assignment can appear in a JavaScript bundle; three in a
    # plain-text response is an env file.
    if len(keys) < 3:
        return None
    shown = ", ".join(keys[:4])
    if len(keys) > 4:
        shown += f", +{len(keys) - 4} more"
    return Validation(CONFIRMED, "environment file with KEY=value entries", f"keys: {shown}")


_HTPASSWD_LINE = re.compile(
    r"^[^\s:#]{1,64}:\$(?:apr1|2[aby]|1|5|6)\$[./A-Za-z0-9$]{10,}", re.MULTILINE
)


def validate_htpasswd(response: Response) -> Validation | None:
    """A password file starts with ``user:$apr1$...`` style hashes."""
    if not response.ok or _looks_like_html(response):
        return None
    match = _HTPASSWD_LINE.search(response.body)
    if not match:
        return None
    user = match.group(0).split(":", 1)[0]
    return Validation(CONFIRMED, "HTTP basic auth file", f"hash entry for user '{user}'")


_WP_CONFIG_MARKERS = (
    "DB_NAME",
    "DB_USER",
    "DB_PASSWORD",
    "DB_HOST",
    "table_prefix",
    "AUTH_KEY",
)


def validate_wp_config(response: Response) -> Validation | None:
    """WordPress config backups contain DB_* constants and salts."""
    if not response.ok or _looks_like_html(response):
        return None
    found = [marker for marker in _WP_CONFIG_MARKERS if marker in response.body]
    if len(found) < 3:
        return None
    return Validation(
        CONFIRMED,
        "WordPress configuration backup",
        "constants: " + ", ".join(found[:5]),
    )


_PHP_CONFIG_MARKERS = ("DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD", "mysqli", "PDO")


def validate_php_config(response: Response) -> Validation | None:
    """A PHP config backup references a database and is served as source."""
    if not response.ok or _looks_like_html(response):
        return None
    if "<?php" not in response.body:
        return None
    found = [marker for marker in _PHP_CONFIG_MARKERS if marker in response.body]
    if len(found) < 2:
        return None
    return Validation(CONFIRMED, "PHP configuration backup", "markers: " + ", ".join(found[:4]))


# --- secrets --------------------------------------------------------------

_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
)


def validate_private_key(response: Response) -> Validation | None:
    """A private key is a PEM header plus base64 lines.

    Only the header is reprinted: the key material is the secret, and an
    operator does not need it echoed back to believe the report.
    """
    if not response.ok:
        return None
    match = _PRIVATE_KEY.search(response.body[:8192])
    if not match:
        return None
    return Validation(CONFIRMED, "private key exposed", match.group(0))


_AWS_KEY_ID = re.compile(r"aws_access_key_id\s*=\s*([A-Za-z0-9]{16,32})", re.IGNORECASE)
_AWS_SECRET_KEY = re.compile(r"aws_secret_access_key\s*=\s*\S", re.IGNORECASE)


def _mask(value: str, keep: int = 4) -> str:
    """Keep a short prefix so a key can be identified without being reused."""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * (len(value) - keep)


def validate_aws_credentials(response: Response) -> Validation | None:
    """A shared-credentials file pairs a key id with a secret key."""
    if not response.ok or _looks_like_html(response):
        return None
    key = _AWS_KEY_ID.search(response.body)
    if not key or not _AWS_SECRET_KEY.search(response.body):
        return None
    return Validation(
        CONFIRMED,
        "AWS credentials file",
        f"aws_access_key_id {_mask(key.group(1))}",
    )


_NPM_TOKEN = re.compile(r"^\s*//\S+/:_authToken\s*=\s*\S+", re.MULTILINE)
_COMPOSER_AUTH = re.compile(r'"http-basic"\s*:', re.IGNORECASE)


def validate_package_auth(response: Response) -> Validation | None:
    """npm and Composer both keep registry credentials in a dotfile.

    The token itself is never reprinted; the entry shape is enough proof.
    """
    if not response.ok:
        return None
    if _NPM_TOKEN.search(response.body):
        return Validation(CONFIRMED, "package registry token", "npm _authToken entry")
    if _COMPOSER_AUTH.search(response.body):
        return Validation(
            CONFIRMED,
            "package registry credentials",
            'composer "http-basic" entry',
        )
    return None


_DOCKER_AUTHS = re.compile(r'"auths"\s*:\s*\{', re.IGNORECASE)
_DOCKER_AUTH_FIELD = re.compile(r'"auth"\s*:\s*"')
_DOCKER_REGISTRY = re.compile(r'"(https?://[^"]+)"\s*:\s*\{', re.IGNORECASE)


def validate_docker_config(response: Response) -> Validation | None:
    """A Docker config stores base64 registry credentials under ``auths``."""
    if not response.ok:
        return None
    if not _DOCKER_AUTHS.search(response.body) or not _DOCKER_AUTH_FIELD.search(response.body):
        return None
    registries = _DOCKER_REGISTRY.findall(response.body)
    shown = ", ".join(registries[:3]) or "registry credentials present"
    return Validation(CONFIRMED, "Docker registry credentials", shown)


_HISTORY_COMMANDS = (
    "sudo ",
    "ssh ",
    "scp ",
    "mysqldump ",
    "mysql -u",
    "psql ",
    "git clone ",
    "git push ",
    "docker run ",
    "systemctl ",
    "chmod ",
    "curl -",
    "wget ",
)


def validate_shell_history(response: Response) -> Validation | None:
    """A history file is a run of command lines, one per line.

    Three recognised commands are required: a single line is a log entry, a
    note, or a test fixture, not a history file.
    """
    if not response.ok or _looks_like_html(response):
        return None
    hits = [
        line.strip()
        for line in response.body.splitlines()
        if line.strip().startswith(_HISTORY_COMMANDS)
    ]
    if len(hits) < 3:
        return None
    return Validation(
        LIKELY,
        "shell history exposed",
        f"{len(hits)} command line(s), e.g. {_trim(hits[0], 80)}",
    )


# --- version control ------------------------------------------------------


def validate_git_head(response: Response) -> Validation | None:
    """``.git/HEAD`` is one line: a ref or a detached commit id."""
    if not response.ok or _looks_like_html(response):
        return None
    text = response.body.strip()
    if re.fullmatch(r"ref:\s+refs/[A-Za-z0-9_./-]+", text):
        return Validation(CONFIRMED, "Git HEAD reference", _trim(text))
    if re.fullmatch(r"[0-9a-f]{40}", text):
        return Validation(CONFIRMED, "Git detached HEAD commit", _trim(text))
    return None


def validate_git_config(response: Response) -> Validation | None:
    """``.git/config`` contains ``[core]`` and usually a remote URL."""
    if not response.ok or _looks_like_html(response):
        return None
    text = response.body
    if "[core]" not in text or "repositoryformatversion" not in text:
        return None
    remote = _line(text, r"url\s*=\s*\S+")
    return Validation(CONFIRMED, "Git repository config", _trim(remote or "[core]"))


_RELOG_LINE = re.compile(
    r"^[0-9a-f]{40} [0-9a-f]{40} .+ <[^>]+> \d{9,} [+-]\d{4}\t",
    re.MULTILINE,
)


def validate_git_log(response: Response) -> Validation | None:
    """``.git/logs/HEAD`` is a reflog: moves, identities, times, messages."""
    if not response.ok or _looks_like_html(response):
        return None
    match = _RELOG_LINE.search(response.body)
    if not match:
        return None
    # Drop the author address; the fact that a reflog is readable is the finding.
    line = re.sub(r"<[^>]+>", "<author>", match.group(0))
    return Validation(CONFIRMED, "Git reflog exposed", _trim(line))


def validate_svn_entries(response: Response) -> Validation | None:
    """Subversion ``entries`` is XML (newer) or an ``svn:`` text record."""
    if not response.ok or _looks_like_html(response):
        return None
    text = response.body.lstrip()
    if text.startswith("<?xml") and ("svn" in text or "<entry" in text):
        return Validation(CONFIRMED, "Subversion metadata", _trim(text[:120]))
    if re.search(r"^\d+\s*$", text[:20], re.MULTILINE) and "svn:" in text:
        return Validation(LIKELY, "Subversion metadata", _trim(text[:120]))
    return None


def validate_ds_store(response: Response) -> Validation | None:
    """``.DS_Store`` is a binary file starting with the Bud1 magic."""
    if not response.ok:
        return None
    if response.raw.startswith(b"\x00\x00\x00\x01Bud1") or b"Bud1" in response.raw[:32]:
        return Validation(CONFIRMED, "macOS .DS_Store metadata", "Bud1 magic bytes")
    return None


# --- backups and dumps ----------------------------------------------------


def validate_zip(response: Response) -> Validation | None:
    """A zip archive is recognised by its local-file magic."""
    if not response.ok:
        return None
    if response.raw.startswith(b"PK\x03\x04") or response.raw.startswith(b"PK\x05\x06"):
        return Validation(CONFIRMED, "zip archive downloadable", "PK\\x03\\x04 magic bytes")
    return None


def validate_tar_gz(response: Response) -> Validation | None:
    """A gzip stream (optionally wrapping a tar) starts with ``1f 8b``."""
    if not response.ok:
        return None
    if response.raw.startswith(b"\x1f\x8b"):
        return Validation(CONFIRMED, "gzip archive downloadable", "gzip magic bytes")
    if response.raw.startswith(b"BZh") or response.raw.startswith(b"\xfd7zXZ\x00"):
        return Validation(CONFIRMED, "compressed archive downloadable", "archive magic bytes")
    if len(response.raw) > 262 and response.raw[257:262] == b"ustar":
        return Validation(CONFIRMED, "tar archive downloadable", "ustar header")
    return None


_SQL_MARKERS = (
    "CREATE TABLE",
    "INSERT INTO",
    "DROP TABLE",
    "MySQL dump",
    "PostgreSQL database dump",
    "SQLite format",
)


def validate_sql_dump(response: Response) -> Validation | None:
    """A SQL dump contains DDL/DML statements, not an HTML page."""
    if not response.ok or _looks_like_html(response):
        return None
    for marker in _SQL_MARKERS:
        if marker.lower() in response.body.lower():
            return Validation(CONFIRMED, "database dump downloadable", f"contains '{marker}'")
    return None


# --- debug and admin tools ------------------------------------------------


def validate_phpinfo(response: Response) -> Validation | None:
    """``phpinfo()`` output has a distinctive title and configuration table."""
    if not response.ok or not _looks_like_html(response):
        return None
    lowered = response.body.lower()
    if "phpinfo()" in lowered and ("php version" in lowered or "php credits" in lowered):
        version = _line(response.body, r"PHP Version\s*</td><td[^>]*>[^<]+")
        return Validation(CONFIRMED, "phpinfo() output exposed", _trim(version or "phpinfo() page"))
    if "<title>phpinfo()" in lowered:
        return Validation(CONFIRMED, "phpinfo() output exposed", "phpinfo() page")
    return None


def validate_server_status(response: Response) -> Validation | None:
    """Apache ``mod_status`` and nginx stub_status pages."""
    if not response.ok:
        return None
    lowered = response.body.lower()
    if "apache server status" in lowered or "total accesses" in lowered:
        return Validation(CONFIRMED, "web server status page", "Apache mod_status output")
    if "active connections" in lowered and "server accepts handled requests" in lowered:
        return Validation(CONFIRMED, "web server status page", "nginx stub_status output")
    return None


def validate_adminer(response: Response) -> Validation | None:
    """Adminer is a single-file database client."""
    if not response.ok or not _looks_like_html(response):
        return None
    lowered = response.body.lower()
    if "adminer" in lowered and ("login" in lowered or "db" in lowered):
        return Validation(LIKELY, "Adminer database client reachable", "Adminer login page")
    return None


def validate_phpmyadmin(response: Response) -> Validation | None:
    """phpMyAdmin login pages carry a stable set of markers."""
    if not response.ok or not _looks_like_html(response):
        return None
    lowered = response.body.lower()
    if "phpmyadmin" in lowered and ("pma_" in lowered or "login" in lowered):
        return Validation(LIKELY, "phpMyAdmin reachable", "phpMyAdmin login page")
    return None


# --- logs ----------------------------------------------------------------


_LOG_PATTERNS = (
    re.compile(r"PHP (Fatal error|Parse error|Warning|Notice)"),
    re.compile(r"\[\d{1,2}-\w{3}-\d{4} [\d:]+\s+\w+\]"),
    re.compile(r"^\[\d{4}-\d{2}-\d{2}[ T][\d:]+", re.MULTILINE),
    re.compile(r"#\d+\s+/\S+\(\d+\): "),
    re.compile(r"Stack trace:", re.IGNORECASE),
)


def validate_actuator(response: Response) -> Validation | None:
    """Spring Boot Actuator answers configuration endpoints with JSON."""
    if not response.ok:
        return None
    if "json" not in response.content_type.lower():
        return None
    markers = ("activeProfiles", "propertySources", "applicationConfig", "beanFactory")
    found = [marker for marker in markers if marker in response.body]
    if not found:
        return None
    return Validation(
        CONFIRMED,
        "Spring Actuator endpoint exposed",
        ", ".join(found[:3]),
    )


def validate_metrics(response: Response) -> Validation | None:
    """A Prometheus exposition describes several metrics with HELP and TYPE."""
    if not response.ok or _looks_like_html(response):
        return None
    helps = response.body.count("# HELP ")
    types = response.body.count("# TYPE ")
    if helps < 3 or types < 3:
        return None
    return Validation(CONFIRMED, "metrics endpoint exposed", f"{helps} metric(s) described")


def validate_php_log(response: Response) -> Validation | None:
    """A PHP or framework log contains dated error entries."""
    if not response.ok or _looks_like_html(response):
        return None
    for pattern in _LOG_PATTERNS:
        match = pattern.search(response.body)
        if match:
            return Validation(CONFIRMED, "application log exposed", _trim(match.group(0)))
    return None


# --- directory listing ---------------------------------------------------


def validate_listing(response: Response) -> Validation | None:
    """Apache/nginx autoindex, IIS and Python http.server listings."""
    if not response.ok or not _looks_like_html(response):
        return None
    lowered = response.body.lower()
    markers = (
        "<title>index of /",
        "directory listing for",
        "<title>directory listing",
        "parent directory</a>",
    )
    for marker in markers:
        if marker in lowered:
            return Validation(CONFIRMED, "directory listing enabled", "autoindex page")
    return None


#: Order the ``auto`` kind tries validators in. Strong artefacts come first,
#: and ``auto`` itself is absent so the lookup cannot recurse.
AUTO_ORDER: tuple[str, ...] = (
    "private_key",
    "aws_credentials",
    "env",
    "htpasswd",
    "wp_config",
    "php_config",
    "package_auth",
    "docker_config",
    "git_head",
    "git_config",
    "git_log",
    "svn_entries",
    "ds_store",
    "zip",
    "tar_gz",
    "sql_dump",
    "phpinfo",
    "server_status",
    "actuator",
    "metrics",
    "php_log",
    "shell_history",
    "adminer",
    "phpmyadmin",
    "listing",
)

_CONFIDENCE_RANK = {CONFIRMED: 3, LIKELY: 2, POSSIBLE: 1}


VALIDATORS: dict[str, Callable[[Response], Validation | None]] = {
    "actuator": validate_actuator,
    "aws_credentials": validate_aws_credentials,
    "env": validate_env,
    "htpasswd": validate_htpasswd,
    "wp_config": validate_wp_config,
    "php_config": validate_php_config,
    "git_head": validate_git_head,
    "git_config": validate_git_config,
    "git_log": validate_git_log,
    "svn_entries": validate_svn_entries,
    "ds_store": validate_ds_store,
    "zip": validate_zip,
    "tar_gz": validate_tar_gz,
    "sql_dump": validate_sql_dump,
    "phpinfo": validate_phpinfo,
    "server_status": validate_server_status,
    "adminer": validate_adminer,
    "phpmyadmin": validate_phpmyadmin,
    "metrics": validate_metrics,
    "docker_config": validate_docker_config,
    "package_auth": validate_package_auth,
    "private_key": validate_private_key,
    "shell_history": validate_shell_history,
    "php_log": validate_php_log,
    "listing": validate_listing,
}


def validate_auto(response: Response) -> Validation | None:
    """Try every validator and keep the strongest result.

    This is what the ``auto`` catalogue kind uses, so a wordlist written
    without a validator column still works. A ``confirmed`` hit returns at
    once; a weaker hit is remembered in case nothing stronger appears.
    """
    best: Validation | None = None
    for kind in AUTO_ORDER:
        validation = VALIDATORS[kind](response)
        if validation is None:
            continue
        if validation.confidence == CONFIRMED:
            return validation
        if (
            best is None
            or _CONFIDENCE_RANK[validation.confidence] > _CONFIDENCE_RANK[best.confidence]
        ):
            best = validation
    return best


VALIDATORS["auto"] = validate_auto


__all__ = [
    "AUTO_ORDER",
    "CONFIRMED",
    "LIKELY",
    "MAX_EVIDENCE",
    "POSSIBLE",
    "VALIDATORS",
    "Response",
    "Validation",
    "validate_auto",
]
