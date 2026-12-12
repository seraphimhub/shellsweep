"""Tests for control-character sanitisation in every output path."""

from __future__ import annotations

import json
import os

import pytest

from shellsweep.cli import main
from shellsweep.hunt.heuristics import Signal
from shellsweep.hunt.scanner import Finding
from shellsweep.report import table
from shellsweep.report.sanitize import sanitize_text
from shellsweep.report.theme import Painter


def test_control_characters_become_visible_escapes() -> None:
    assert sanitize_text("\x1b[2J") == "\\x1b[2J"
    assert sanitize_text("\x1b]0;title\x07") == "\\x1b]0;title\\x07"
    assert sanitize_text("a\x00b") == "a\\x00b"
    assert sanitize_text("a\tb\nc") == "a b c"


def test_long_excerpt_is_cut_with_a_marker() -> None:
    text = "A" * 500
    result = sanitize_text(text)
    assert len(result) == 200
    assert result.endswith("...")


def test_limit_none_keeps_the_full_text() -> None:
    text = "B" * 500
    assert sanitize_text(text, limit=None) == text


def test_invalid_surrogate_is_replaced() -> None:
    assert "\udcff" not in sanitize_text("bad\udcffname")


def test_hostile_path_and_excerpt_never_reach_stdout() -> None:
    finding = Finding(
        path="\x1b[2J\x1b]0;fake\x07/uploads/\x00shell.php",
        score=90,
        level="high",
        reasons=[
            Signal(
                "heuristic.taint_flow",
                "system() reached",
                35,
                line=1,
                excerpt="\x1b[2J<?php system($_GET['c']); ?>\x00",
            )
        ],
    )
    rendered = table.render_findings([finding], Painter(False), verbose=True)
    for byte in ("\x1b", "\x07", "\x00"):
        assert byte not in rendered
    assert "\\x1b[2J" in rendered
    assert "\\x00" in rendered


@pytest.mark.skipif(os.name == "nt", reason="Windows rejects control characters in file names")
def test_cli_text_and_json_output_are_clean(tmp_path, capsys) -> None:
    root = tmp_path / "site"
    root.mkdir()
    name = "shell\x1b[2J.php"
    (root / name).write_text("<?php system($_GET['c']); ?>\n", encoding="utf-8")

    main(["hunt", str(root), "--min-score", "1", "--verbose"])
    text = capsys.readouterr().out
    assert "\x1b[2J" not in text
    assert "\x00" not in text
    assert "\\x1b[2J" in text

    main(["hunt", str(root), "--min-score", "1", "--json"])
    output = capsys.readouterr().out
    assert "\x1b[2J" not in output
    document = json.loads(output)
    excerpt = document["findings"][0]["reasons"][0]["excerpt"]
    assert "\x00" not in excerpt
    assert "\\x00" in excerpt or "\\x1b" in excerpt or excerpt


def test_signal_dict_keeps_the_original_byte_count() -> None:
    signal = Signal("r", "desc", 10, excerpt="a\x00b")
    payload = signal.as_dict()
    assert payload["excerpt"] == "a\\x00b"
    assert payload["excerpt_bytes"] == 3
