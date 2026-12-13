"""Tests for the corpus harness in ``tools/benchmark.py``.

The harness is not shipped, but the split and deduplication decide what the
reported recall means, so they are checked here like production code. The
corpus itself stays outside the repository; these tests build tiny trees.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import benchmark  # noqa: E402 - tools/ is not a package

SHELL = "<?php system($_GET['c']); ?>"


def test_subgroup_uses_the_first_folder() -> None:
    assert benchmark._subgroup("c99/upload/shell.php") == "c99"
    assert benchmark._subgroup("shell.php") == "_root"


def test_detect_language_uses_extension_folder_header_and_polyglot() -> None:
    assert benchmark.detect_language("wp/theme/index.php", "", "wp") == "php"
    assert benchmark.detect_language("jsp/cmd.txt", "<% out.print(1); %>", "jsp") == "jsp"
    assert benchmark.detect_language("misc/readme.html", "<?php echo 1; ?>", "misc") == "php"
    assert benchmark.detect_language("misc/logo.gif", "GIF89a<?php echo 1; ?>", "misc") == "php"
    assert benchmark.detect_language("misc/notes.txt", "just prose", "misc") == "unknown"


def test_detect_family_reports_where_the_label_came_from() -> None:
    assert benchmark.detect_family("misc/a.php", "// b374k shell") == ("b374k", "banner")
    assert benchmark.detect_family("c99/shell.php", "plain") == ("c99", "path")
    assert benchmark.detect_family("misc/a.php", "plain") is None


def test_split_groups_is_deterministic_and_partitions_every_group() -> None:
    sizes = {"a": 80, "b": 10, "c": 7, "d": 3}
    first = benchmark.split_groups(sizes, 0.7, seed=1)
    second = benchmark.split_groups(sizes, 0.7, seed=1)
    assert first == second
    dev, holdout = first
    assert dev | holdout == set(sizes)
    assert not dev & holdout


def test_split_groups_fills_the_holdout_instead_of_leaving_it_tiny() -> None:
    dev, holdout = benchmark.split_groups({"a": 80, "b": 10, "c": 10}, 0.7, seed=3)
    assert "a" in dev
    assert holdout == {"b", "c"}


@pytest.mark.parametrize("fraction", [0.7, 0.9, 0.1])
def test_split_groups_keeps_both_sides_when_there_are_several_groups(
    fraction: float,
) -> None:
    sizes = {"a": 5, "b": 4, "c": 3}
    dev, holdout = benchmark.split_groups(sizes, fraction, seed=7)
    assert dev
    assert holdout


def test_split_groups_returns_nothing_for_an_empty_corpus() -> None:
    assert benchmark.split_groups({}, 0.7, seed=1) == (set(), set())


def test_collect_shells_deduplicates_identical_files_across_repositories(tmp_path: Path) -> None:
    first = tmp_path / "repo-a"
    second = tmp_path / "repo-b"
    for root in (first, second):
        root.mkdir()
        (root / "shell.php").write_text(SHELL, encoding="utf-8")

    samples, dropped, stats = benchmark.collect_shells([first, second])

    assert len(samples) == 1
    assert dropped["duplicate"] == 1
    assert samples[0].repo == "repo-a"
    assert samples[0].group == "repo-a/_root"
    assert stats.repo_counts["repo-b"]["duplicate"] == 1


def test_collect_shells_keeps_evasion_copies_out_of_the_shared_dedup(tmp_path: Path) -> None:
    normal = tmp_path / "tennc-webshell"
    evasion = tmp_path / "landgrey-bypass"
    for root in (normal, evasion):
        root.mkdir()
        (root / "shell.php").write_text(SHELL, encoding="utf-8")

    samples, dropped, _ = benchmark.collect_shells([normal, evasion])

    assert len(samples) == 2
    assert not dropped["duplicate"]
    assert {sample.evasion for sample in samples} == {False, True}


def test_collect_shells_marks_only_named_families_as_independent(tmp_path: Path) -> None:
    named = tmp_path / "repo-a"
    unnamed = tmp_path / "repo-b"
    named.mkdir()
    unnamed.mkdir()
    (named / "b374k.php").write_text("// b374k\n" + SHELL, encoding="utf-8")
    (unnamed / "shell.php").write_text(SHELL, encoding="utf-8")

    samples, _, _ = benchmark.collect_shells([named, unnamed])
    by_repo = {sample.repo: sample for sample in samples}

    assert by_repo["repo-a"].independent
    assert by_repo["repo-a"].label_source == "banner"
    assert not by_repo["repo-b"].independent
    assert by_repo["repo-b"].label_source == "collection"


def test_collect_clean_groups_by_project_and_drops_duplicates(tmp_path: Path) -> None:
    first = tmp_path / "wordpress-6.8.2"
    second = tmp_path / "other-project"
    first.mkdir()
    second.mkdir()
    (first / "index.php").write_text("<?php echo 1; ?>", encoding="utf-8")
    (second / "index.php").write_text("<?php echo 2; ?>", encoding="utf-8")

    samples, _, stats = benchmark.collect_clean([first, second])

    assert {sample.group for sample in samples} == {"wordpress-6.8.2", "other-project"}
    assert stats.repo_counts["wordpress-6.8.2"]["kept"] == 1

    duplicate = tmp_path / "third"
    duplicate.mkdir()
    (duplicate / "copy.php").write_text("<?php echo 1; ?>", encoding="utf-8")
    samples, dropped, _ = benchmark.collect_clean([first, duplicate])
    assert len(samples) == 1
    assert dropped["duplicate"] == 1
