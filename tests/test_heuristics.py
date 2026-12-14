"""Tests for the heuristic primitives."""

from __future__ import annotations

from shellsweep.hunt import heuristics as h


def test_entropy_of_repetitive_text_is_low() -> None:
    assert h.shannon_entropy("aaaaaaaaaaaaaaaa") < 0.1


def test_entropy_of_random_base64_is_high() -> None:
    blob = "q1w2e3r4t5y6u7i8o9p0aSdFgHjKlZxCvBnMqWeRtYuIoP"
    assert h.shannon_entropy(blob) > 4.5


def test_max_token_entropy_ignores_prose() -> None:
    prose = "The quick brown fox jumps over the lazy dog and keeps on running"
    score, token = h.max_token_entropy(prose, min_length=20)
    # No whitespace-free run reaches 20 chars, so nothing is selected.
    assert token == ""
    assert score == 0.0


def test_max_token_entropy_finds_long_blob() -> None:
    blob = "QWxscnVubmluZ3RoaXNpcybub3RhcmVhbHBheWxvYWRidXRsb29rc2xpa2VvbmU="
    score, token = h.max_token_entropy(f"$x = '{blob}';", min_length=40)
    assert token == blob
    assert score > 4.0


def test_direct_taint_flow_is_detected() -> None:
    signals = h.detect_taint_flow("<?php system($_GET['cmd']);")
    assert any(signal.rule_id == "php.input_to_sink" for signal in signals)
    # The weight is the HIGH threshold on purpose: request data reaching an
    # execution sink is a shell on its own, with no context needed.
    assert signals[0].weight == 60
    assert signals[0].rule_id == "php.input_to_sink"


def test_eval_of_a_literal_is_not_an_obfuscation_signal() -> None:
    """The heuristic twin of php.eval must agree with the YAML rule."""
    assert h.detect_obfuscation("eval('class Foo {}');") == []
    assert any(signal.rule_id == "php.eval" for signal in h.detect_obfuscation("eval($payload);"))


def test_bare_getenv_is_not_request_input() -> None:
    """A CLI wrapper passes its own environment to proc_open, not a request."""
    cli = "<?php\n$process = proc_open($command, $pipes, $cwd, $env + getenv());\n"
    assert h.detect_taint_flow(cli) == []

    header = "<?php system(getenv('HTTP_X_CMD'));"
    assert any(signal.rule_id == "php.input_to_sink" for signal in h.detect_taint_flow(header))


def test_file_sink_scores_lower_than_execution_sink() -> None:
    include = h.detect_taint_flow("<?php include($_GET['page']);")
    assert include[0].rule_id == "heuristic.input_to_file"
    assert include[0].weight < 20


def test_assigned_taint_flow_is_detected() -> None:
    source = "<?php\n$c = $_POST['cmd'];\necho 'x';\nsystem($c);\n"
    signals = h.detect_taint_flow(source)
    assert any(signal.rule_id == "heuristic.taint_flow" for signal in signals)


def test_taint_flow_not_reported_when_variable_never_reaches_sink() -> None:
    source = "<?php\n$c = $_GET['q'];\necho htmlspecialchars($c);\n"
    assert not h.detect_taint_flow(source)


def test_taint_flow_returns_early_without_an_input_source() -> None:
    """A file that never reads the request has no flow to trace."""
    assert h.detect_taint_flow("<?php\nsystem('uptime');\n") == []


def test_taint_flow_returns_early_without_a_sink() -> None:
    """Reading input is ordinary; without a sink it is not a flow."""
    source = "<?php\n$q = $_GET['q'];\necho htmlspecialchars($q);\n"
    assert h.detect_taint_flow(source) == []


def test_taint_flow_ignores_sanitized_input() -> None:
    """A value reduced to an integer cannot carry a second command."""
    assert h.detect_taint_flow("<?php system(intval($_GET['id']));") == []
    assert h.detect_taint_flow("<?php system(escapeshellarg($_GET['d']));") == []
    assert h.detect_taint_flow("<?php\n$id = (int) $_GET['id'];\nsystem('kill ' . $id);\n") == []


def test_taint_flow_still_fires_without_a_sanitizer() -> None:
    assert h.detect_taint_flow("<?php system('ls ' . $_GET['d']);")


def test_taint_flow_ignores_server_environment_lookups() -> None:
    """getenv('EDITOR') reads the host, not the visitor."""
    assert h.detect_taint_flow("<?php system(getenv('EDITOR'));") == []
    assert h.detect_taint_flow("<?php system(getenv('HTTP_X_CMD'));")


def test_taint_flow_matches_a_variable_name_as_a_whole_word() -> None:
    """``$c`` is not a prefix of ``$config``."""
    source = "<?php\n$c = $_GET['x'];\n$config = 1;\nsystem($config);\n"
    assert h.detect_taint_flow(source) == []


def test_assert_is_treated_as_an_execution_sink() -> None:
    signals = h.detect_taint_flow("<?php\n$a = $_GET['x'];\nassert($a);\n")
    assert any(signal.rule_id == "heuristic.taint_flow" for signal in signals)


def test_raw_query_string_is_a_source() -> None:
    source = "<?php\n$q = $_SERVER['QUERY_STRING'];\nsystem($q);\n"
    assert any(signal.weight >= 35 for signal in h.detect_taint_flow(source))


def test_mask_php_comments_keeps_offsets_and_line_count() -> None:
    text = "<?php\n// system($_GET['c']);\n/*\n block\n*/\necho 'http://x';\n"
    masked = h.mask_php_comments(text)
    assert len(masked) == len(text)
    assert masked.count("\n") == text.count("\n")
    assert "system($_GET" not in masked
    assert "http://x" in masked


def test_taint_flow_window_is_bounded() -> None:
    filler = "\n".join("echo 'noise';" for _ in range(30))
    source = f"<?php\n$c = $_GET['a'];\n{filler}\nsystem($c);\n"
    assert not h.detect_taint_flow(source, window=6)


def test_eval_on_string_literal_is_not_detected() -> None:
    # A fixed string is not a runtime payload. Symfony's test fixtures evaluate
    # 'class Foo {}' on purpose; flagging them cost 23 clean findings at >=25.
    assert h.detect_obfuscation("<?php eval('echo 1;');") == []


def test_chr_chain_is_detected() -> None:
    chain = "chr(104).chr(101).chr(108).chr(108).chr(111)"
    signals = h.detect_obfuscation(f"<?php $x = {chain};")
    assert any(signal.rule_id == "php.obfuscation.hex_blob" for signal in signals)


def test_hex_escape_run_is_detected() -> None:
    payload = "\\x68\\x65\\x6c\\x6c\\x6f\\x77\\x6f\\x72\\x6c\\x64"
    signals = h.detect_obfuscation(f'<?php $x = "{payload}";')
    assert any(signal.rule_id == "php.obfuscation.hex_blob" for signal in signals)


def test_variable_variable_is_detected() -> None:
    signals = h.detect_obfuscation("<?php $$name = 1;")
    assert any(signal.rule_id == "php.obfuscation.variable_variable" for signal in signals)


def test_dynamic_include_is_detected() -> None:
    signals = h.detect_obfuscation("<?php include($_GET['page']);")
    assert any(signal.rule_id == "heuristic.dynamic_include" for signal in signals)


def test_decoder_stack_requires_two_distinct_decoders() -> None:
    one = h.detect_obfuscation("<?php $x = base64_decode($y);")
    assert not any(signal.rule_id == "heuristic.decoder_stack" for signal in one)

    two = h.detect_obfuscation("<?php $x = gzinflate(base64_decode($y));")
    assert any(signal.rule_id == "heuristic.decoder_stack" for signal in two)


def test_high_entropy_requires_a_long_token() -> None:
    short = "$x = 'YWJjZGVmZ2hpams=';"
    assert not h.detect_high_entropy(short, threshold=5.0, min_length=120)


def test_high_entropy_blob_is_detected() -> None:
    import base64
    import os

    blob = base64.b64encode(os.urandom(300)).decode()
    signals = h.detect_high_entropy(f"$x = '{blob}';", threshold=4.5, min_length=120)
    assert any(signal.rule_id == "heuristic.high_entropy_blob" for signal in signals)


def test_looks_like_php_requires_an_open_tag() -> None:
    assert h.looks_like_php("<?php system($_GET['c']);")
    assert h.looks_like_php("<?= $title ?>")
    assert not h.looks_like_php("var $$t = {a: 1};")


def test_has_user_input_recognises_superglobals() -> None:
    assert h.has_user_input("$x = $_REQUEST['a'];")
    assert not h.has_user_input("$x = $config['a'];")


def test_excerpt_at_returns_the_requested_line() -> None:
    text = "line one\nline two\nline three"
    assert h.excerpt_at(text, 2) == "line two"
    assert h.excerpt_at(text, 99) == ""


def test_excerpt_is_truncated() -> None:
    long_line = "x" * 400
    result = h.excerpt_at(long_line, 1, limit=100)
    assert len(result) == 100
    assert result.endswith("...")
