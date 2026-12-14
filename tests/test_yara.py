"""Tests for the optional YARA signal source."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("yara")

from shellsweep.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main  # noqa: E402
from shellsweep.hunt.yara_scan import YaraRuleError, YaraRuleSet  # noqa: E402

EXAMPLES = Path(__file__).resolve().parent.parent / "docs" / "examples" / "yara"


def test_example_rules_load_and_read_meta() -> None:
    rules = YaraRuleSet.from_directory(EXAMPLES)
    assert rules.rule_count == 2

    signals = rules.signals(b"<?php system($_GET['c']);\n")
    assert len(signals) == 1
    signal = signals[0]
    assert signal.rule_id.startswith("yara.example_rules_")
    assert signal.rule_id.endswith(".php_request_exec")
    assert signal.weight == 45  # severity: high
    assert signal.author == "shellsweep examples"
    assert signal.reference.endswith("php-request-exec")
    assert signal.line == 1
    assert signal.as_dict()["author"] == "shellsweep examples"


def test_weight_meta_overrides_severity() -> None:
    rules = YaraRuleSet.from_directory(EXAMPLES)
    signals = rules.signals(b"FilesMan")
    assert len(signals) == 1
    assert signals[0].rule_id.endswith(".example_panel_marker")
    assert signals[0].weight == 30


def test_a_broken_rule_names_the_file(tmp_path: Path) -> None:
    (tmp_path / "broken.yar").write_text("rule broken { condition: }\n", encoding="utf-8")
    with pytest.raises(YaraRuleError, match="broken.yar"):
        YaraRuleSet.from_directory(tmp_path)


def test_missing_extra_reports_a_clear_error(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("shellsweep.hunt.yara_scan.yara", None)
    with pytest.raises(YaraRuleError, match="shellsweep\\[yara\\]"):
        YaraRuleSet.from_directory(tmp_path)


def test_cli_adds_yara_signals(tmp_path: Path, capsys) -> None:
    (tmp_path / "index.php").write_text("<?php echo 1;\n", encoding="utf-8")
    (tmp_path / "panel.php").write_text("<?php echo 'FilesMan';\n", encoding="utf-8")

    code = main(["hunt", str(tmp_path), "--yara-rules", str(EXAMPLES), "--json"])
    assert code == EXIT_FINDINGS
    document = json.loads(capsys.readouterr().out)
    payload = document["payload"] if "payload" in document else document
    ids = {reason["rule_id"] for finding in payload["findings"] for reason in finding["reasons"]}
    assert any(rule_id.endswith(".example_panel_marker") for rule_id in ids)


def test_cli_rejects_a_missing_rules_directory(tmp_path: Path, capsys) -> None:
    code = main(["hunt", str(tmp_path), "--yara-rules", str(tmp_path / "absent")])
    assert code == EXIT_ERROR
    assert "YARA rules directory not found" in capsys.readouterr().err


def test_match_timeout_skips_one_rule_file_without_crashing() -> None:
    from types import SimpleNamespace

    import yara

    seen: dict[str, object] = {}

    class FakeRules:
        def match(self, *, data: bytes, timeout: int):
            seen["timeout"] = timeout
            raise yara.TimeoutError("too slow")

    rules = YaraRuleSet(
        groups=[
            SimpleNamespace(prefix="fake", rules=FakeRules(), meta={})  # type: ignore[list-item]
        ]
    )
    # The rule file times out, so this file gets no YARA signal instead of
    # hanging the scan; the call itself returns normally.
    assert rules.signals(b"FilesMan") == []
    assert seen["timeout"] == 10


def test_cli_needs_no_yara_rules_by_default(tmp_path: Path, capsys) -> None:
    (tmp_path / "index.php").write_text("<?php echo 1;\n", encoding="utf-8")
    assert main(["hunt", str(tmp_path)]) == EXIT_CLEAN
    capsys.readouterr()
