"""Tests for rule loading, validation, and glob translation."""

from __future__ import annotations

import pytest

from shellsweep.hunt.rules import Rule, RuleError, load_rules
from shellsweep.hunt.scanner import RuleSet


def test_bundled_rules_load(ruleset: RuleSet) -> None:
    assert len(ruleset.rules) > 15


def test_bundled_rule_ids_are_unique(ruleset: RuleSet) -> None:
    ids = [rule.id for rule in ruleset.rules]
    assert len(ids) == len(set(ids))


def test_every_bundled_rule_has_description_and_weight(ruleset: RuleSet) -> None:
    for rule in ruleset.rules:
        assert rule.description, f"{rule.id} has no description"
        assert rule.description != rule.id, f"{rule.id} description is just the id"
        assert rule.weight > 0, f"{rule.id} has a non-positive weight"


def test_rule_missing_id_is_rejected(tmp_path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("version: 1\nrules:\n  - description: no id here\n", encoding="utf-8")
    with pytest.raises(RuleError, match="missing the required 'id'"):
        load_rules(tmp_path)


def test_unknown_rule_type_is_rejected(tmp_path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text(
        "version: 1\nrules:\n  - id: x\n    type: telepathy\n    weight: 5\n",
        encoding="utf-8",
    )
    with pytest.raises(RuleError, match="unknown type"):
        load_rules(tmp_path)


def test_regex_rule_without_patterns_is_rejected(tmp_path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("version: 1\nrules:\n  - id: x\n    weight: 5\n", encoding="utf-8")
    with pytest.raises(RuleError, match="requires at least one pattern"):
        load_rules(tmp_path)


def test_duplicate_ids_across_files_are_rejected(tmp_path) -> None:
    body = "version: 1\nrules:\n  - id: dup\n    weight: 5\n    patterns: ['x']\n"
    (tmp_path / "a.yaml").write_text(body, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(RuleError, match="duplicate rule id"):
        load_rules(tmp_path)


def test_invalid_regex_is_reported(tmp_path) -> None:
    (tmp_path / "bad.yaml").write_text(
        "version: 1\nrules:\n  - id: broken\n    weight: 5\n    patterns: ['(unclosed']\n",
        encoding="utf-8",
    )
    with pytest.raises(RuleError, match="invalid regex"):
        RuleSet.from_directory(tmp_path)


def test_json_rule_file_is_supported(tmp_path) -> None:
    (tmp_path / "rules.json").write_text(
        '{"version": 1, "rules": [{"id": "j1", "weight": 9, "patterns": ["abc"]}]}',
        encoding="utf-8",
    )
    rules = load_rules(tmp_path)
    assert [rule.id for rule in rules] == ["j1"]
    assert rules[0].weight == 9


def test_file_type_filter() -> None:
    php_only = Rule(id="r", description="d", weight=1, file_types=("php",))
    assert php_only.applies_to("php")
    assert not php_only.applies_to("js")

    universal = Rule(id="r", description="d", weight=1)
    assert universal.applies_to("anything")


def test_double_star_glob_matches_any_depth(ruleset: RuleSet) -> None:
    rule = Rule(
        id="glob",
        description="d",
        weight=5,
        type="path",
        patterns=("**/uploads/**/*.php",),
    )
    set_ = RuleSet([rule])
    assert set_.match_path(rule, "a/b/uploads/2024/x.php")
    assert set_.match_path(rule, "uploads/x.php")
    assert not set_.match_path(rule, "templates/x.php")


def test_path_rule_negate_inverts_match() -> None:
    rule = Rule(
        id="neg",
        description="d",
        weight=5,
        type="path",
        patterns=("wp-content/**",),
        negate=True,
    )
    set_ = RuleSet([rule])
    assert set_.match_path(rule, "index.php")
    assert not set_.match_path(rule, "wp-content/themes/x.php")


def test_missing_rules_directory_raises(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        load_rules(tmp_path / "does-not-exist")
