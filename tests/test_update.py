"""Tests for the cached PyPI release check.

The check must stay quiet unless it has something useful to say, and it must
never turn a scan into a network failure. Every test injects the fetcher and
the cache path, so nothing here touches the network or the real home directory.
"""

from __future__ import annotations

import io
import json
import time
from pathlib import Path

import pytest

from shellsweep.cli import EXIT_CLEAN, main
from shellsweep.update import (
    CACHE_TTL_SECONDS,
    ENV_DISABLE,
    FAILED_TTL_SECONDS,
    UP_TO_DATE_TTL_SECONDS,
    format_notice,
    is_newer,
    latest_version,
    maybe_notify_update,
    parse_version,
)


class TtyBuffer(io.StringIO):
    """A stream that claims to be an interactive terminal."""

    def isatty(self) -> bool:
        return True


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0.2.3", (0, 2, 3)),
        ("v1.0", (1, 0)),
        ("2.0.0rc1", (2, 0, 0)),
        (" 0.2.3 ", (0, 2, 3)),
        ("not-a-version", None),
    ],
)
def test_parse_version(value: str, expected: tuple[int, ...] | None) -> None:
    assert parse_version(value) == expected


@pytest.mark.parametrize(
    ("latest", "current", "expected"),
    [
        ("0.2.4", "0.2.3", True),
        ("0.3.0", "0.2.9", True),
        ("1.0", "0.9.9", True),
        ("0.2.3", "0.2.3", False),
        ("0.2.2", "0.2.3", False),
        ("0.2.3.1", "0.2.3", True),
        ("garbage", "0.2.3", False),
    ],
)
def test_is_newer(latest: str, current: str, expected: bool) -> None:
    assert is_newer(latest, current) is expected


def test_latest_version_uses_a_fresh_cache(tmp_path: Path) -> None:
    cache = tmp_path / "update.json"
    now = 1_700_000_000.0
    cache.write_text(json.dumps({"checked_at": now, "latest": "9.9.9"}), encoding="utf-8")
    calls: list[bool] = []

    def fetch() -> str | None:
        calls.append(True)
        return "0.2.4"

    assert latest_version(now=now + 60, fetch=fetch, cache_path=cache) == "9.9.9"
    assert calls == []


def test_latest_version_refreshes_a_stale_cache(tmp_path: Path) -> None:
    cache = tmp_path / "update.json"
    now = time.time()
    cache.write_text(json.dumps({"checked_at": now, "latest": "0.2.3"}), encoding="utf-8")

    assert (
        latest_version(now=now + CACHE_TTL_SECONDS + 1, fetch=lambda: "0.2.4", cache_path=cache)
        == "0.2.4"
    )
    assert json.loads(cache.read_text(encoding="utf-8"))["latest"] == "0.2.4"


def test_up_to_date_cache_is_rechecked_soon(tmp_path: Path) -> None:
    cache = tmp_path / "update.json"
    now = time.time()
    cache.write_text(json.dumps({"checked_at": now, "latest": "0.0.1"}), encoding="utf-8")

    def fetch() -> str | None:
        return "0.2.4"

    assert (
        latest_version(now=now + UP_TO_DATE_TTL_SECONDS - 1, fetch=fetch, cache_path=cache)
        == "0.0.1"
    )
    assert (
        latest_version(now=now + UP_TO_DATE_TTL_SECONDS + 1, fetch=fetch, cache_path=cache)
        == "0.2.4"
    )


def test_known_update_is_kept_for_a_day(tmp_path: Path) -> None:
    cache = tmp_path / "update.json"
    now = time.time()
    cache.write_text(json.dumps({"checked_at": now, "latest": "99.0.0"}), encoding="utf-8")

    calls: list[bool] = []

    def fetch() -> str | None:
        calls.append(True)
        return "0.2.4"

    assert (
        latest_version(now=now + CACHE_TTL_SECONDS - 1, fetch=fetch, cache_path=cache) == "99.0.0"
    )
    assert calls == []


def test_a_failed_check_is_retried_after_a_short_delay(tmp_path: Path) -> None:
    cache = tmp_path / "update.json"
    now = time.time()
    assert latest_version(now=now, fetch=lambda: None, cache_path=cache) is None
    assert (
        latest_version(now=now + FAILED_TTL_SECONDS + 1, fetch=lambda: "0.2.4", cache_path=cache)
        == "0.2.4"
    )


def test_latest_version_remembers_a_failed_check(tmp_path: Path) -> None:
    cache = tmp_path / "update.json"
    now = time.time()
    assert latest_version(now=now, fetch=lambda: None, cache_path=cache) is None

    calls: list[bool] = []

    def fetch() -> str | None:
        calls.append(True)
        return "0.2.4"

    assert latest_version(now=now + 60, fetch=fetch, cache_path=cache) is None
    assert calls == []


def test_notice_is_printed_on_stderr_with_both_upgrade_commands(tmp_path: Path) -> None:
    stream = TtyBuffer()
    notice = maybe_notify_update(
        force=True,
        current="0.2.3",
        stream=stream,
        fetch=lambda: "0.2.4",
        cache_path=tmp_path / "update.json",
    )
    assert notice == format_notice("0.2.4", "0.2.3")
    output = stream.getvalue()
    assert "Update available: shellsweep 0.2.4 (installed 0.2.3)" in output
    assert "pipx upgrade shellsweep" in output
    assert "pip install --upgrade shellsweep" in output


def test_no_notice_when_the_local_version_is_current(tmp_path: Path) -> None:
    stream = TtyBuffer()
    notice = maybe_notify_update(
        force=True,
        current="0.2.3",
        stream=stream,
        fetch=lambda: "0.2.3",
        cache_path=tmp_path / "update.json",
    )
    assert notice is None
    assert "is up to date" in stream.getvalue()


def test_failed_forced_check_says_so(tmp_path: Path) -> None:
    stream = TtyBuffer()
    maybe_notify_update(
        force=True,
        current="0.2.3",
        stream=stream,
        fetch=lambda: None,
        cache_path=tmp_path / "update.json",
    )
    assert "could not check PyPI" in stream.getvalue()


def test_non_interactive_run_does_not_fetch(tmp_path: Path) -> None:
    calls: list[bool] = []

    def fetch() -> str | None:
        calls.append(True)
        return "0.2.4"

    notice = maybe_notify_update(
        current="0.2.3",
        stream=io.StringIO(),
        fetch=fetch,
        cache_path=tmp_path / "update.json",
    )
    assert notice is None
    assert calls == []


def test_ci_run_does_not_fetch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "true")
    calls: list[bool] = []

    def fetch() -> str | None:
        calls.append(True)
        return "0.2.4"

    notice = maybe_notify_update(
        current="0.2.3",
        stream=TtyBuffer(),
        fetch=fetch,
        cache_path=tmp_path / "update.json",
    )
    assert notice is None
    assert calls == []


def test_disabled_run_does_not_fetch(tmp_path: Path) -> None:
    calls: list[bool] = []

    def fetch() -> str | None:
        calls.append(True)
        return "0.2.4"

    notice = maybe_notify_update(
        force=True,
        enabled=False,
        current="0.2.3",
        stream=TtyBuffer(),
        fetch=fetch,
        cache_path=tmp_path / "update.json",
    )
    assert notice is None
    assert calls == []


def test_environment_variable_disables_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV_DISABLE, "1")
    calls: list[bool] = []

    def fetch() -> str | None:
        calls.append(True)
        return "0.2.4"

    notice = maybe_notify_update(
        force=True,
        current="0.2.3",
        stream=TtyBuffer(),
        fetch=fetch,
        cache_path=tmp_path / "update.json",
    )
    assert notice is None
    assert calls == []


def test_cli_check_update_passes_force(make_tree, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    calls: dict[str, bool] = {}

    def fake_maybe_notify_update(**kwargs: bool) -> None:
        calls.update(kwargs)

    monkeypatch.setattr("shellsweep.cli.update.maybe_notify_update", fake_maybe_notify_update)
    root = make_tree({"index.php": "<?php echo 1;\n"})

    assert main(["hunt", str(root), "--check-update"]) == EXIT_CLEAN
    assert calls == {"force": True, "enabled": True}
    capsys.readouterr()


def test_cli_no_update_check_disables_it(
    make_tree, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    calls: dict[str, bool] = {}

    def fake_maybe_notify_update(**kwargs: bool) -> None:
        calls.update(kwargs)

    monkeypatch.setattr("shellsweep.cli.update.maybe_notify_update", fake_maybe_notify_update)
    root = make_tree({"index.php": "<?php echo 1;\n"})

    assert main(["hunt", str(root), "--no-update-check"]) == EXIT_CLEAN
    assert calls == {"force": False, "enabled": False}
    capsys.readouterr()
