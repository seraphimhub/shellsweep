"""Tests for the command line interface.

These go through ``main()`` rather than the subcommand handlers so the exit
codes - the interface cron jobs depend on - are covered.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from shellsweep.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main

SHELL = "<?php $c = $_GET['c'];\nsystem($c);\n"
CLEAN = "<?php\necho htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');\n"


@pytest.fixture
def web_root(make_tree) -> Path:
    return make_tree({"index.php": CLEAN, "uploads/bad.php": SHELL})


def test_version_exits_zero(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "shellsweep " in capsys.readouterr().out


def test_version_also_runs_the_update_check(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[bool] = []

    def fake_maybe_notify_update(**kwargs: bool) -> None:
        calls.append(True)

    monkeypatch.setattr("shellsweep.cli.update.maybe_notify_update", fake_maybe_notify_update)
    with pytest.raises(SystemExit):
        main(["--version"])
    assert calls == [True]


def test_no_command_is_a_usage_error() -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_list_rules_also_runs_the_update_check(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    calls: list[bool] = []

    def fake_maybe_notify_update(**kwargs: bool) -> None:
        calls.append(True)

    monkeypatch.setattr("shellsweep.cli.update.maybe_notify_update", fake_maybe_notify_update)
    assert main(["hunt", "--list-rules"]) == EXIT_CLEAN
    assert calls == [True]
    capsys.readouterr()


def test_clean_scan_exits_zero(make_tree, capsys) -> None:
    root = make_tree({"index.php": CLEAN})
    assert main(["hunt", str(root)]) == EXIT_CLEAN
    assert "No suspicious files" in capsys.readouterr().out


def test_scan_with_findings_exits_one(web_root: Path, capsys) -> None:
    assert main(["hunt", str(web_root)]) == EXIT_FINDINGS
    assert "HIGH" in capsys.readouterr().out


def test_fail_on_medium_ignores_a_low_only_run(make_tree, capsys) -> None:
    # A bare command call with no request data is a low signal.
    root = make_tree({"pages/probe.php": "<?php system($cmd);\n"})
    assert main(["hunt", str(root), "--min-score", "1", "--fail-on", "medium"]) == EXIT_CLEAN
    capsys.readouterr()
    assert main(["hunt", str(root), "--min-score", "1", "--fail-on", "low"]) == EXIT_FINDINGS


def test_fail_on_high_still_catches_a_high_finding(web_root: Path, capsys) -> None:
    assert main(["hunt", str(web_root), "--fail-on", "high"]) == EXIT_FINDINGS


def test_missing_path_exits_two(tmp_path, capsys) -> None:
    assert main(["hunt", str(tmp_path / "nope")]) == EXIT_ERROR
    assert "does not exist" in capsys.readouterr().err


def test_file_instead_of_directory_exits_two(make_tree, capsys) -> None:
    root = make_tree({"index.php": CLEAN})
    assert main(["hunt", str(root / "index.php")]) == EXIT_ERROR
    assert "not a directory" in capsys.readouterr().err


def test_json_output_is_valid_and_structured(web_root: Path, capsys) -> None:
    exit_code = main(["hunt", str(web_root), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == EXIT_FINDINGS
    assert payload["command"] == "hunt"
    assert payload["counts"]["high"] >= 1
    assert payload["scanned"] == 2
    assert payload["findings"][0]["path"] == "uploads/bad.php"


def test_sarif_output_is_valid(web_root: Path, capsys) -> None:
    main(["hunt", str(web_root), "--sarif"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"]


def test_verbose_lists_reasons(web_root: Path, capsys) -> None:
    main(["hunt", str(web_root), "-v"])
    out = capsys.readouterr().out
    assert "heuristic.taint_flow" in out


def test_min_score_filters_findings(make_tree, capsys) -> None:
    root = make_tree({"a.php": "<?php $x = base64_decode($y);\n"})
    assert main(["hunt", str(root)]) == EXIT_CLEAN
    assert main(["hunt", str(root), "--min-score", "1"]) == EXIT_FINDINGS


def test_ext_flag_narrows_the_scan(make_tree, capsys) -> None:
    root = make_tree({"notes.txt": SHELL})
    assert main(["hunt", str(root), "--ext", "php", "--min-score", "1"]) == EXIT_CLEAN
    assert main(["hunt", str(root), "--ext", "txt", "--min-score", "1"]) == EXIT_FINDINGS


def test_exclude_flag_prunes_a_directory(web_root: Path, capsys) -> None:
    assert main(["hunt", str(web_root), "--exclude", "uploads"]) == EXIT_CLEAN


def test_no_context_disables_location_scoring(web_root: Path, capsys) -> None:
    main(["hunt", str(web_root), "--no-context", "--json"])
    payload = json.loads(capsys.readouterr().out)
    rule_ids = {
        reason["rule_id"] for finding in payload["findings"] for reason in finding["reasons"]
    }
    assert not any(rule_id.startswith("context.") for rule_id in rule_ids)


def test_invalid_rules_directory_exits_two(web_root: Path, capsys) -> None:
    assert main(["hunt", str(web_root), "--rules", "/nonexistent/rules"]) == EXIT_ERROR
    assert "rules directory not found" in capsys.readouterr().err


def test_list_rules_prints_the_bundled_set(capsys) -> None:
    """Rule authors need the ids before they can diff a custom set."""
    assert main(["hunt", "--list-rules"]) == EXIT_CLEAN
    out = capsys.readouterr().out
    assert "php.preg_replace_e" in out
    assert "rule(s) loaded" in out


def test_list_rules_reads_a_custom_directory(tmp_path, capsys) -> None:
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "custom.yaml").write_text(
        "version: 1\nrules:\n"
        "  - id: custom.example\n"
        "    description: example rule\n"
        "    weight: 12\n"
        "    patterns: ['x']\n",
        encoding="utf-8",
    )
    assert main(["hunt", "--list-rules", "--rules", str(rules_dir)]) == EXIT_CLEAN
    out = capsys.readouterr().out
    assert "custom.example" in out
    assert "php.preg_replace_e" not in out


def test_hunt_without_a_path_exits_two(capsys) -> None:
    assert main(["hunt"]) == EXIT_ERROR
    assert "needs a path" in capsys.readouterr().err


def test_malformed_rule_file_exits_two(web_root: Path, tmp_path, capsys) -> None:
    """A rule file that is not valid YAML is a usage error, not a traceback."""
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "bad.yaml").write_text(
        "version: 1\nrules:\n  - id: x\n    patterns: [unclosed\n", encoding="utf-8"
    )
    assert main(["hunt", str(web_root), "--rules", str(rules_dir)]) == EXIT_ERROR
    assert "not a valid rule document" in capsys.readouterr().err


def test_baseline_diff_suppresses_known_findings(web_root: Path, tmp_path, capsys) -> None:
    baseline = tmp_path / "baseline.json"
    assert main(["hunt", str(web_root), "--baseline", str(baseline)]) == EXIT_FINDINGS
    capsys.readouterr()

    # Nothing changed since the baseline, so a diff reports clean.
    assert main(["hunt", str(web_root), "--diff", str(baseline)]) == EXIT_CLEAN
    out = capsys.readouterr().out
    assert "No suspicious files" in out


def test_baseline_diff_reports_a_new_file(web_root: Path, tmp_path, capsys) -> None:
    baseline = tmp_path / "baseline.json"
    main(["hunt", str(web_root), "--baseline", str(baseline)])
    capsys.readouterr()

    (web_root / "shell2.php").write_text(SHELL, encoding="utf-8")
    assert main(["hunt", str(web_root), "--diff", str(baseline), "--json"]) == EXIT_FINDINGS
    payload = json.loads(capsys.readouterr().out)
    assert payload["diff_applied"] is True
    assert [finding["path"] for finding in payload["findings"]] == ["shell2.php"]


def test_unreadable_baseline_exits_two(web_root: Path, tmp_path, capsys) -> None:
    missing = tmp_path / "nope.json"
    assert main(["hunt", str(web_root), "--diff", str(missing)]) == EXIT_ERROR
    assert "cannot read baseline" in capsys.readouterr().err


def test_malformed_baseline_exits_two_not_a_traceback(web_root: Path, tmp_path, capsys) -> None:
    """The exit code is part of the interface, so it must hold for bad input."""
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"findings": [{"score": 5}]}', encoding="utf-8")
    assert main(["hunt", str(web_root), "--diff", str(baseline)]) == EXIT_ERROR
    assert "cannot read baseline" in capsys.readouterr().err


def test_access_log_adds_request_counts(web_root: Path, tmp_path, capsys) -> None:
    log = tmp_path / "access.log"
    log.write_text(
        '203.0.113.7 - - [10/Dec/2026:09:12:44 +0000] "GET /uploads/bad.php HTTP/1.1" '
        '200 512 "-" "curl/8.4.0"\n',
        encoding="utf-8",
    )
    code = main(["hunt", str(web_root), "--access-log", str(log), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_FINDINGS
    finding = payload["findings"][0]
    assert finding["access"]["count"] == 1
    assert payload["access_log"]["uploads/bad.php"]["ips"] == {"203.0.113.7": 1}


def test_unreadable_access_log_exits_two(web_root: Path, tmp_path, capsys) -> None:
    code = main(["hunt", str(web_root), "--access-log", str(tmp_path / "nope.log")])
    assert code == EXIT_ERROR
    assert "cannot read access log" in capsys.readouterr().err


def test_baseline_file_is_written(web_root: Path, tmp_path, capsys) -> None:
    baseline = tmp_path / "baseline.json"
    main(["hunt", str(web_root), "--baseline", str(baseline)])
    document = json.loads(baseline.read_text(encoding="utf-8"))
    assert document["version"] == 1
    assert any(item["path"] == "uploads/bad.php" for item in document["findings"])
