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


def test_every_rule_targets_an_extension_the_walker_walks(ruleset: RuleSet) -> None:
    """A rule whose ``file_types`` are never walked can never fire.

    ``shell.user_ini`` named ``user.ini`` for months while the walker skipped
    that exact filename, so the rule was dead code that looked like coverage.
    Any drift between the walker's allowlist and the rules that depend on it
    fails here instead of silently doing nothing.
    """
    from shellsweep.hunt.walker import DEFAULT_EXTENSIONS

    unreachable = sorted(
        {
            suffix
            for rule in ruleset.rules
            for suffix in rule.file_types
            if suffix not in DEFAULT_EXTENSIONS
        }
    )
    assert unreachable == [], f"rules target extensions the walker skips: {unreachable}"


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


def test_unimplemented_rule_type_is_rejected(tmp_path) -> None:
    """``magic`` was accepted by the loader and evaluated by nothing.

    A rule that loads, counts toward rules_loaded and never runs is worse than
    a rejected one, because both the contributor and the operator see a success
    where there is no check. It is out of RULE_TYPES until it has an evaluator.
    """
    path = tmp_path / "bad.yaml"
    path.write_text(
        "version: 1\nrules:\n  - id: m\n    type: magic\n    weight: 5\n    patterns: ['x']\n",
        encoding="utf-8",
    )
    with pytest.raises(RuleError, match="unknown type 'magic'"):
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


def _write_rule(tmp_path, body: str) -> None:
    (tmp_path / "custom.yaml").write_text("version: 1\nrules:\n" + body, encoding="utf-8")


def test_unknown_regex_flag_is_rejected(tmp_path) -> None:
    """A flag the compiler ignores would mean something the author did not write."""
    _write_rule(
        tmp_path,
        "  - id: x\n    weight: 5\n    flags: iz\n    patterns: ['x']\n",
    )
    with pytest.raises(RuleError, match="unknown regex flag"):
        load_rules(tmp_path)


def test_weight_outside_0_to_100_is_rejected(tmp_path) -> None:
    """The score is capped at 100, so a larger weight cannot mean what it says."""
    _write_rule(tmp_path, "  - id: x\n    weight: 140\n    patterns: ['x']\n")
    with pytest.raises(RuleError, match="weight must be between 0 and 100"):
        load_rules(tmp_path)


def test_negate_on_a_regex_rule_is_rejected(tmp_path) -> None:
    """negate has an evaluator only for path rules; elsewhere it was a no-op."""
    _write_rule(
        tmp_path,
        "  - id: x\n    weight: 5\n    negate: true\n    patterns: ['x']\n",
    )
    with pytest.raises(RuleError, match="only applies to type 'path'"):
        load_rules(tmp_path)


def test_non_numeric_entropy_fields_are_rejected(tmp_path) -> None:
    _write_rule(
        tmp_path,
        "  - id: x\n    type: entropy\n    weight: 5\n    min_length: wide\n",
    )
    with pytest.raises(RuleError, match="min_length an integer"):
        load_rules(tmp_path)


def test_missing_rules_directory_raises(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        load_rules(tmp_path / "does-not-exist")


def test_malformed_yaml_is_a_rule_error(tmp_path) -> None:
    """A syntax error is the operator's mistake, not a crash.

    The document below is a missing quote away from valid, which is exactly how
    a hand-edited rule file breaks. The CLI catches ValueError and exits 2;
    ``yaml.YAMLError`` is not a ValueError, so before this it escaped as a
    traceback and the documented exit code did not hold.
    """
    (tmp_path / "bad.yaml").write_text(
        "version: 1\nrules:\n  - id: x\n    patterns: [unclosed\n", encoding="utf-8"
    )
    with pytest.raises(RuleError, match="not a valid rule document"):
        load_rules(tmp_path)


def test_malformed_json_is_a_rule_error(tmp_path) -> None:
    (tmp_path / "bad.json").write_text('{"rules": [', encoding="utf-8")
    with pytest.raises(RuleError, match="not a valid rule document"):
        load_rules(tmp_path)


# An entropy rule is documented as supported, so it has to be evaluated. A rule
# that loads, increments ``rules_loaded`` and then never runs is worse than one
# that is rejected on load: the contributor sees no error and no effect.


def test_entropy_rule_matches_a_high_entropy_token() -> None:
    rule = Rule(
        id="custom.blob",
        description="packed payload",
        weight=30,
        type="entropy",
        threshold=4.5,
        min_length=40,
    )
    text = "<?php $p = 'QWxscnVubmluZ3RoaXNpcybub3RhcmVhbHBheWxvYWRidXRsb29rc2xpa2VvbmU=';"
    signals = RuleSet([rule]).match_entropy(rule, text)
    assert [signal.rule_id for signal in signals] == ["custom.blob"]
    assert signals[0].line == 1


def test_entropy_rule_ignores_ordinary_source() -> None:
    rule = Rule(id="custom.blob", description="packed payload", weight=30, type="entropy")
    prose = "<?php\n// The quick brown fox jumps over the lazy dog and keeps running.\n"
    assert RuleSet([rule]).match_entropy(rule, prose) == []


def test_entropy_rule_is_evaluated_during_a_scan(make_tree) -> None:
    """End to end: an entropy rule contributes to a real score."""
    rules_dir = make_tree(
        {
            "custom.yaml": (
                "version: 1\n"
                "rules:\n"
                "  - id: custom.blob\n"
                "    description: packed payload\n"
                "    type: entropy\n"
                "    weight: 30\n"
                "    threshold: 4.5\n"
                "    min_length: 40\n"
            )
        }
    )
    from shellsweep.hunt.scanner import scan

    blob = "QWxscnVubmluZ3RoaXNpcybub3RhcmVhbHBheWxvYWRidXRsb29rc2xpa2VvbmU="
    root = make_tree({"x.php": f"<?php $p = '{blob}';"})
    result = scan(root, ruleset=RuleSet.from_directory(rules_dir), min_score=1)
    assert [finding.path for finding in result.findings] == ["x.php"]
    assert result.findings[0].score == 30


def _matches(ruleset: RuleSet, rule_id: str, text: str, suffix: str = "php") -> bool:
    """Return True when rule ``rule_id`` matches ``text``."""
    rule = next(rule for rule in ruleset.rules if rule.id == rule_id)
    return bool(ruleset.match_regex(rule, text, f"sample.{suffix}"))


# The four cases below are false positives found by scanning an unmodified
# WordPress tree with the first rule set. Each one is real framework code that
# no longer matches, followed by the shape the rule is meant to catch.


def test_preg_replace_e_ignores_a_comment_mention(ruleset: RuleSet) -> None:
    """wp-includes/kses.php explains ``preg_replace(//e)`` in a comment."""
    comment = "<?php\n/* The quoting from `preg_replace(//e)` requires it. */\n"
    assert not _matches(ruleset, "php.preg_replace_e", comment)
    assert _matches(ruleset, "php.preg_replace_e", "<?php $x = preg_replace('/a(.*)/e', 'b', $c);")


def test_hashing_a_request_value_is_not_an_auth_bypass(ruleset: RuleSet) -> None:
    """wp-includes/user.php hashes a posted address to build a reset token."""
    ordinary = "<?php $hash = md5( $_POST['email'] . time() . wp_rand() );"
    assert not _matches(ruleset, "shell.auth_bypass", ordinary)
    gate = "<?php if ( md5($_GET['p']) == '5f4dcc3b5aa765d61d8327deb882cf99' ) {"
    assert _matches(ruleset, "shell.auth_bypass", gate)


def test_generic_form_fields_are_not_panel_controls(ruleset: RuleSet) -> None:
    """akismet reads $_POST['action'] twice on one line."""
    form = "<?php if ( isset( $_POST['action'] ) && in_array( $_POST['action'], $a ) ) {"
    assert not _matches(ruleset, "shell.file_browser", form)
    panel = "<?php if ( isset($_POST['cmd']) && isset($_POST['dir']) ) {"
    assert _matches(ruleset, "shell.file_browser", panel)


def test_php_tag_in_a_doc_comment_is_not_a_hidden_payload(ruleset: RuleSet) -> None:
    """wp-includes/js/customize-loader.js quotes a PHP snippet in a comment."""
    doc = ' * e.g. <a href="<?php echo wp_customize_url(); ?>">Open</a>\n'
    assert not _matches(ruleset, "shell.php_in_static_file", doc, suffix="js")

    # A shell renamed to .txt keeps its tag opening a line and reads the request.
    renamed = "<?php\nif($_POST['dir'] == \"\") { $curdir = `pwd`; }\n"
    assert _matches(ruleset, "shell.php_in_static_file", renamed, suffix="txt")

    payload = 'GIF89a<?php eval(base64_decode($_POST["x"])); ?>'
    assert _matches(ruleset, "shell.php_in_static_file", payload, suffix="txt")


def test_jsp_shell_primitives_are_detected(ruleset: RuleSet) -> None:
    runtime = 'Runtime.getRuntime().exec(request.getParameter("cmd"));'
    assert _matches(ruleset, "jsp.runtime_exec", runtime, suffix="jsp")
    assert _matches(ruleset, "jsp.request_to_exec", runtime, suffix="jsp")

    engine = 'new ScriptEngineManager().getEngineByName("js").eval(cmd);'
    assert _matches(ruleset, "jsp.script_engine", engine, suffix="jsp")

    reflect = "Class.forName(name).newInstance();"
    assert _matches(ruleset, "jsp.reflection", reflect, suffix="jsp")


def test_jsp_request_read_is_only_a_hint(ruleset: RuleSet) -> None:
    """Reading a parameter is ordinary; the process call has to join it."""
    rule = next(rule for rule in ruleset.rules if rule.id == "jsp.request_input")
    assert rule.weight < 25


def test_aspx_shell_primitives_are_detected(ruleset: RuleSet) -> None:
    process = 'System.Diagnostics.Process.Start("cmd.exe", "/c " + Request["cmd"]);'
    assert _matches(ruleset, "asp.process_start", process, suffix="aspx")
    assert _matches(ruleset, "asp.request_to_process", process, suffix="aspx")

    wscript = 'Set s = Server.CreateObject("WScript.Shell")'
    assert _matches(ruleset, "asp.wscript_shell", wscript, suffix="asp")

    chopper = '<%@ Page Language="JScript"%><%eval(Request.Item["z"],"unsafe");%>'
    assert _matches(ruleset, "asp.dynamic_eval", chopper, suffix="aspx")


def test_php_rules_ignore_methods_with_the_same_name(ruleset: RuleSet) -> None:
    """``$redis->eval()`` and ``$process->exec()`` are API calls, not eval."""
    redis = '$cleared = $host->eval("return redis.call("KEYS", ARGV[1])");'
    assert not _matches(ruleset, "php.eval", redis)
    assert not _matches(ruleset, "php.command_exec", "$connection->exec();")
    assert not _matches(ruleset, "php.command_exec", "$host::exec($command);")

    assert not _matches(ruleset, "php.eval", "public function eval($script): mixed")
    assert not _matches(ruleset, "php.command_exec", "public function exec(): array|false")
    assert not _matches(ruleset, "php.eval", "$file = str_ends_with($f, ') : eval()'d code');")
    assert not _matches(ruleset, "shell.suspicious_eval_call", "$id = 'eval' === $command;")

    assert _matches(ruleset, "php.eval", "eval($payload);")
    assert _matches(ruleset, "php.command_exec", "proc_open($command, $pipes);")
    assert _matches(ruleset, "shell.suspicious_eval_call", "$fn = 'system';")


def test_symlink_function_is_not_a_panel_marker(ruleset: RuleSet) -> None:
    """``Symlink`` is a PHP function and an ordinary word in comments."""
    assert not _matches(ruleset, "shell.panel_markers", "symlink($dir.'/target', $dir.'/link');")
    assert not _matches(ruleset, "shell.panel_markers", "// Symlink support for Windows")
    assert _matches(ruleset, "shell.panel_markers", "Safe Mode Bypass")


def test_eval_of_a_literal_is_not_a_shell(ruleset: RuleSet) -> None:
    """Test fixtures call ``eval('class Foo {}')`` on purpose."""
    assert not _matches(ruleset, "php.eval", "eval('class Foo {}');")
    assert not _matches(ruleset, "php.eval", "eval(<<<'EOPHP'\necho 1;\nEOPHP\n);")
    assert _matches(ruleset, "php.eval", "eval($payload);")


def test_bash_shebang_is_not_cgi_request_data(ruleset: RuleSet) -> None:
    """``#!/usr/bin/env bash`` used to match the generic ``ENV`` alternative."""
    assert not _matches(ruleset, "cgi.request_to_command", "#!/usr/bin/env bash\nset -e\n", "sh")
    assert not _matches(
        ruleset, "cgi.request_to_command", '#!/bin/bash\necho "$BASH_VERSION"\n', "sh"
    )
    assert _matches(
        ruleset, "cgi.request_to_command", "my $cmd = $ENV{QUERY_STRING}; system($cmd);", "pl"
    )


def test_cgi_shell_primitives_are_detected(ruleset: RuleSet) -> None:
    param = 'system($q->param("cmd"));'
    assert _matches(ruleset, "cgi.request_to_command", param, suffix="cgi")

    assigned = "my $cmd = $q->param('cmd'); system($cmd);"
    assert _matches(ruleset, "cgi.request_to_command", assigned, suffix="pl")

    piped = 'open(my $fh, "|/bin/sh");'
    assert _matches(ruleset, "cgi.piped_open", piped, suffix="cgi")

    backtick = "my $out = `$ENV{HTTP_CMD}`;"
    assert _matches(ruleset, "cgi.backtick_from_input", backtick, suffix="pl")


def test_renamed_server_page_is_detected(ruleset: RuleSet) -> None:
    renamed = (
        '<% if (request.getParameter("cmd") != null) {'
        ' Runtime.getRuntime().exec(request.getParameter("cmd")); } %>'
    )
    assert _matches(ruleset, "shell.server_code_in_static_file", renamed, suffix="txt")


def test_php_rules_stay_on_php_files(ruleset: RuleSet) -> None:
    """A JSP page holding PHP-looking text is not a PHP finding.

    ``match_regex`` evaluates one rule against a string; the file type filter is
    applied by ``applicable`` before a rule is ever reached.
    """
    applicable = {rule.id for rule in ruleset.applicable("jsp")}
    assert "php.eval" not in applicable
    assert "jsp.runtime_exec" in applicable
