"""Adversarial-input, read-only, and output-sanitisation tests.

Three properties are checked here:

* scanning hostile input stays fast and always terminates (ReDoS);
* a scan never writes to, moves, or changes a permission on the target tree;
* nothing a scanned file controls can inject a terminal escape sequence into
  the report.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import stat
import sys
import time
from pathlib import Path

import pytest

from shellsweep.cli import main
from shellsweep.hunt.scanner import RuleSet, scan
from shellsweep.report import table
from shellsweep.report.theme import Painter, neutralize

#: Inputs built to trip a backtracking regex: long runs of the characters that
#: appear in the rule set, nested calls, and huge high-entropy blobs.
ADVERSARIAL = {
    "parens.php": "<?php " + "(" * 40_000,
    "dollars.php": "<?php " + "$" * 40_000,
    "slashes.php": "<?php " + "\\" * 40_000 + "eval",
    "nested.php": "<?php " + "gzinflate(base64_decode(" * 2_000,
    "angles.php": "<?php " + "<" * 40_000,
    "base64.php": "<?php $x = '" + "A" * 100_000 + "';",
    "nulls.php": "<?php " + "\x00" * 20_000 + " system($_GET['c']);",
    "spaces.php": "<?php " + " " * 60_000 + "eval($_POST['x']);",
    "tags.txt": "<?php " + "<?php " * 10_000,
    "entropy.php": "<?php $p = '" + "".join(chr(33 + i % 90) for i in range(80_000)) + "';",
}

#: Wall-clock ceiling for one full scan of the adversarial corpus. The corpus is
#: deliberately huge; a catastrophic pattern would take minutes, not seconds.
SCAN_BUDGET_SECONDS = 20.0


def _tree_signature(root: Path) -> dict[str, tuple[str, int, float]]:
    """Hash every file plus its permission bits and mtime."""
    signature: dict[str, tuple[str, int, float]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            signature[f"link:{path.relative_to(root).as_posix()}"] = (os.readlink(path), 0, 0.0)
            continue
        if not path.is_file():
            continue
        info = path.stat()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        signature[path.relative_to(root).as_posix()] = (
            digest,
            stat.S_IMODE(info.st_mode),
            info.st_mtime,
        )
    return signature


@pytest.fixture
def adversarial_tree(tmp_path: Path) -> Path:
    for name, body in ADVERSARIAL.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body.encode("utf-8", "replace"))
    return tmp_path


def test_adversarial_scan_terminates_within_budget(
    adversarial_tree: Path, ruleset: RuleSet
) -> None:
    started = time.monotonic()
    result = scan(adversarial_tree, ruleset=ruleset, min_score=1)
    elapsed = time.monotonic() - started
    assert elapsed < SCAN_BUDGET_SECONDS, f"scan took {elapsed:.1f}s on adversarial input"
    # The payloads are real shells behind garbage, so at least one must be found.
    assert result.findings


def test_every_bundled_regex_rule_survives_adversarial_input(ruleset: RuleSet) -> None:
    """A single slow pattern is a denial of service on a cron-driven scanner."""
    payloads = [body for body in ADVERSARIAL.values()]
    started = time.monotonic()
    for rule in ruleset.rules:
        if rule.type not in ("regex", "path"):
            continue
        for payload in payloads:
            ruleset.match_regex(rule, payload, "sample.php")
            ruleset.match_path(rule, payload)
    elapsed = time.monotonic() - started
    assert elapsed < SCAN_BUDGET_SECONDS, f"rule matching took {elapsed:.1f}s"


def test_scan_never_writes_to_the_target(adversarial_tree: Path, ruleset: RuleSet) -> None:
    before = _tree_signature(adversarial_tree)
    scan(adversarial_tree, ruleset=ruleset, min_score=1, enable_context=True)
    after = _tree_signature(adversarial_tree)
    assert before == after, "scanning modified the target tree"


def test_hunt_cli_never_writes_to_the_target(tmp_path: Path, capsys) -> None:
    root = tmp_path / "site"
    root.mkdir()
    (root / "shell.php").write_text("<?php system($_GET['c']);\n", encoding="utf-8")
    (root / "index.php").write_text("<?php echo 1;\n", encoding="utf-8")
    before = _tree_signature(root)

    for extra in ([], ["--json"], ["--sarif"], ["-v"]):
        main(["hunt", str(root), *extra, "--min-score", "1"])
        capsys.readouterr()

    after = _tree_signature(root)
    assert before == after, "the hunt command modified the tree it scanned"


@pytest.mark.skipif(
    sys.platform == "darwin",
    reason="PATH_MAX (1024) cannot hold a 1100-deep tree under the pytest tmp dir",
)
def test_a_very_deep_tree_is_scanned_without_recursion_error(
    tmp_path: Path, ruleset: RuleSet
) -> None:
    """A recursive walker dies around 1000 levels; an iterative one does not."""
    deep = tmp_path
    for _ in range(1100):
        deep = deep / "d"
        deep.mkdir()
    (deep / "shell.php").write_text("<?php system($_GET['c']);\n", encoding="utf-8")

    result = scan(tmp_path, ruleset=ruleset, min_score=1)
    assert any(finding.path.endswith("shell.php") for finding in result.findings)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO only")
def test_a_fifo_is_skipped_and_does_not_hang(tmp_path: Path, ruleset: RuleSet) -> None:
    fifo = tmp_path / "pipe.php"
    os.mkfifo(fifo)
    (tmp_path / "index.php").write_text("<?php echo 1;\n", encoding="utf-8")

    started = time.monotonic()
    result = scan(tmp_path, ruleset=ruleset, min_score=1)
    assert time.monotonic() - started < 5.0
    assert all(finding.path != "pipe.php" for finding in result.findings)


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a non-root user")
def test_an_unreadable_file_is_counted_and_the_scan_continues(
    tmp_path: Path, ruleset: RuleSet
) -> None:
    locked = tmp_path / "locked.php"
    locked.write_text("<?php echo 1;\n", encoding="utf-8")
    locked.chmod(0)
    (tmp_path / "shell.php").write_text("<?php system($_GET['c']);\n", encoding="utf-8")
    try:
        result = scan(tmp_path, ruleset=ruleset, min_score=1)
    finally:
        locked.chmod(0o644)
    assert result.stats.skipped_unreadable == 1
    assert any(finding.path == "shell.php" for finding in result.findings)


def test_a_file_that_vanishes_between_walk_and_read_is_skipped(tmp_path: Path) -> None:
    from shellsweep.hunt.scanner import _read_bytes

    missing = tmp_path / "gone.php"
    assert _read_bytes(missing, 1024) is None


def test_fuzzed_files_never_crash_the_scan(tmp_path: Path, ruleset: RuleSet) -> None:
    """Random bytes and mutations of a fixture are data, never instructions."""
    rng = random.Random(20261214)
    seed = b"<?php system($_GET['c']);\n" + b"A" * 64
    targets = [
        # An empty file is skipped by the walker, so it is not part of the count.
        b"\x00" * 128,
        b"\xff" * 128,
        b"x" * 100_000,
        b"<?php " + b"eval($" * 500,
        seed,
    ]
    for _ in range(40):
        mutated = bytearray(seed)
        for _ in range(rng.randint(1, 8)):
            position = rng.randrange(len(mutated))
            mutated[position] = rng.randrange(256)
        targets.append(bytes(mutated))

    for index, payload in enumerate(targets):
        (tmp_path / f"f{index}.php").write_bytes(payload)
    result = scan(tmp_path, ruleset=ruleset, min_score=1)
    assert result.stats.scanned == len(targets)


def test_neutralize_makes_ansi_and_control_characters_visible() -> None:
    hostile = "\x1b[2K\x1b[31mred\x1b[0m\x07bell\x00nul\x9bdesconly"
    assert neutralize(hostile) == ("\\x1b[2K\\x1b[31mred\\x1b[0m\\x07bell\\x00nul\\x9bdesconly")
    # Tab and newline would break the table layout, and a carriage return can
    # overwrite a line already printed, so all three become a space or a
    # visible escape.
    assert neutralize("a\tb\nc\rd") == "a b c\\x0dd"
    assert neutralize("\x1b]0;title\x07after") == "\\x1b]0;title\\x07after"


def test_table_output_cannot_carry_terminal_escapes() -> None:
    from shellsweep.hunt.heuristics import Signal
    from shellsweep.hunt.scanner import LEVEL_HIGH, Finding

    finding = Finding(
        path="\x1b[2Kuploads/\x1b[31mevil\x1b[0m.php",
        score=90,
        level=LEVEL_HIGH,
        reasons=[
            Signal(
                "heuristic.taint_flow",
                "system() reached\x1b[8m",
                50,
                line=1,
                excerpt="\x1b[2Ksystem($_GET['c']);\x07\n\x00next",
            )
        ],
        size=64,
        mtime=1700000000.0,
    )
    rendered = table.render_findings([finding], Painter(False), verbose=True)
    assert "\x1b" not in rendered
    assert "\x07" not in rendered
    assert "\x00" not in rendered
    # The escape is visible as literal text, not obeyed.
    assert "\\x1b[2Kuploads/" in rendered
    assert "evil" in rendered
    # Coloured output paints paths that came from disk, but still betrays no
    # escape sequence the file supplied.
    coloured = table.render_findings([finding], Painter(True), verbose=True)
    assert "\x1b[2K" not in coloured
    assert "\x1b[8m" not in coloured


def test_truncate_shrinks_long_paths_and_keeps_the_tail() -> None:
    long_path = "uploads/" + "a" * 200 + "/shell.php"
    shortened = table._truncate(long_path, 30)
    assert len(shortened) == 30
    assert shortened.startswith("...")
    assert shortened.endswith("shell.php")


def test_truncate_handles_a_very_narrow_column() -> None:
    assert table._truncate("abcdef", 3) == "abc"
    assert table._truncate("abcdef", 1) == "a"


def test_sarif_output_from_the_cli_is_json(tmp_path: Path, capsys) -> None:
    root = tmp_path / "site"
    root.mkdir()
    (root / "shell.php").write_text("<?php system($_GET['c']);\n", encoding="utf-8")
    main(["hunt", str(root), "--sarif", "--min-score", "1"])
    document = json.loads(capsys.readouterr().out)
    assert document["version"] == "2.1.0"
