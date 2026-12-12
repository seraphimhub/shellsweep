"""Tests for the JSON, SARIF, and table reporters."""

from __future__ import annotations

import json

from shellsweep.hunt.heuristics import Signal
from shellsweep.hunt.scanner import LEVEL_HIGH, LEVEL_LOW, Finding
from shellsweep.report import json_report, sarif, table
from shellsweep.report.theme import Painter


def make_finding(path: str = "uploads/x.php", score: int = 80) -> Finding:
    return Finding(
        path=path,
        score=score,
        level=LEVEL_HIGH if score >= 60 else LEVEL_LOW,
        reasons=[
            Signal(
                "heuristic.taint_flow",
                "user input reaches system()",
                40,
                line=3,
                excerpt="system($c);",
            ),
            Signal("context.code_in_untrusted_dir", "code inside uploads/", 30),
        ],
        size=128,
        mtime=1700000000.0,
    )


PLAIN = Painter(False)


def test_finding_dict_has_stable_keys() -> None:
    payload = make_finding().as_dict()
    assert set(payload) == {
        "path",
        "score",
        "level",
        "size",
        "mtime",
        "context_only",
        "active",
        "reasons",
    }
    assert {"rule_id", "description", "weight", "line", "excerpt"} <= set(payload["reasons"][0])


def test_finding_summary_mentions_the_heaviest_reason() -> None:
    assert make_finding().summary.startswith("user input reaches system()")


def test_finding_summary_has_no_suffix_for_a_single_reason() -> None:
    finding = Finding("x.php", 40, "medium", reasons=[Signal("a", "only reason", 40)])
    assert finding.summary == "only reason"


def test_table_renders_a_row_per_finding() -> None:
    text = table.render_findings([make_finding()], PLAIN)
    assert "HIGH" in text
    assert "80" in text
    assert "uploads/x.php" in text


def test_table_verbose_lists_every_reason() -> None:
    text = table.render_findings([make_finding()], PLAIN, verbose=True)
    assert "heuristic.taint_flow" in text
    assert "context.code_in_untrusted_dir" in text
    assert "line 3" in text


def test_table_verbose_shows_the_source_of_a_flow() -> None:
    finding = Finding(
        "uploads/x.php",
        75,
        "high",
        reasons=[
            Signal(
                "heuristic.taint_flow",
                "user input stored in $cmd reaches system() 2 line(s) later",
                35,
                line=5,
                excerpt="system($cmd);",
                source_line=3,
                source_excerpt="$cmd = $_GET['c'];",
            )
        ],
    )
    text = table.render_findings([finding], PLAIN, verbose=True)
    assert "source line 3" in text
    assert "$cmd = $_GET['c'];" in text
    assert "system($cmd);" in text


def test_table_marks_a_context_only_finding() -> None:
    finding = Finding(
        "backup/wp-config.php.bak",
        39,
        "medium",
        reasons=[Signal("context.disguised_filename", "backup copy", 22)],
        context_only=True,
    )
    text = table.render_findings([finding], PLAIN)
    assert "context-only" in text


def test_table_reports_a_clean_scan() -> None:
    assert "No suspicious files" in table.render_findings([], PLAIN)


def test_painter_without_colour_adds_no_escapes() -> None:
    assert PLAIN("hello", "\033[31m") == "hello"


def test_painter_with_colour_wraps_and_resets() -> None:
    painted = Painter(True)("hello", "\033[31m")
    assert painted.startswith("\033[31m")
    assert painted.endswith("\033[0m")


def test_json_hunt_document_is_serialisable() -> None:
    finding = make_finding()
    document = json_report.envelope(
        "hunt",
        {
            "root": "/srv/www",
            "counts": {"high": 1, "medium": 0, "low": 0},
            "findings": [finding.as_dict()],
        },
    )
    text = json_report.dumps(document)
    restored = json.loads(text)
    assert restored["tool"] == "shellsweep"
    assert restored["command"] == "hunt"
    assert restored["findings"][0]["path"] == "uploads/x.php"
    assert "version" in restored


def test_sarif_document_matches_the_schema_shape() -> None:
    document = sarif.build([make_finding()], root="/srv/www")
    assert document["version"] == "2.1.0"
    assert document["$schema"] == sarif.SARIF_SCHEMA
    run = document["runs"][0]
    assert run["tool"]["driver"]["name"] == "shellsweep"
    # The root becomes a drive letter on Windows, so assert the shape of the
    # URI rather than one exact string.
    base = run["originalUriBaseIds"]["ROOT"]["uri"]
    assert base.startswith("file:///")
    assert base.endswith("/srv/www")


def test_sarif_encodes_a_path_with_a_space() -> None:
    """``artifactLocation.uri`` is a uri-reference, so a space has to encode.

    "my shell.php" is an ordinary name on a real web root. Left raw it is not a
    valid URI reference and GitHub drops or mis-resolves the location.
    """
    finding = make_finding("up loads/my shell.php")
    document = sarif.build([finding], root="/srv/www")
    uri = document["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert uri == "up%20loads/my%20shell.php"


def test_sarif_leaves_an_ordinary_path_alone() -> None:
    document = sarif.build([make_finding("uploads/2024/x.php")], root="/srv/www")
    uri = document["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
        "uri"
    ]
    assert uri == "uploads/2024/x.php"


def test_sarif_base_uri_is_absolute_for_a_relative_root() -> None:
    """``hunt .`` and ``hunt wp-content`` are the common invocations.

    ``originalUriBaseIds`` holds URIs, so a relative root has to be resolved
    and encoded. ``file://.`` is not a URI, and GitHub rejects the whole
    document rather than the one field, which makes it a silent failure.
    """
    import pathlib

    document = sarif.build([make_finding()], root=".")
    uri = document["runs"][0]["originalUriBaseIds"]["ROOT"]["uri"]
    assert uri == pathlib.Path.cwd().resolve().as_uri()
    assert uri.startswith("file:///")

    relative = sarif.build([make_finding()], root="wp-content")
    nested = relative["runs"][0]["originalUriBaseIds"]["ROOT"]["uri"]
    assert nested == (pathlib.Path.cwd() / "wp-content").as_uri()


def test_sarif_base_uri_is_absolute_for_a_missing_relative_root() -> None:
    """``Path.resolve`` can return a relative path on Windows 3.9.

    It happens when neither the path nor its parent exists, and ``as_uri``
    raises on the result. ``abspath`` runs first now, so the URI is always
    absolute whatever the interpreter does with a path it cannot find.
    """
    uri = sarif._file_uri("does-not-exist/wp-content")
    assert uri.startswith("file:///")
    assert "wp-content" in uri


def test_sarif_maps_severity_to_level() -> None:
    document = sarif.build([make_finding()])
    assert document["runs"][0]["results"][0]["level"] == "error"


def test_sarif_registers_each_rule_once() -> None:
    document = sarif.build([make_finding(), make_finding("a.php"), make_finding("b.php")])
    rules = document["runs"][0]["tool"]["driver"]["rules"]
    ids = [rule["id"] for rule in rules]
    assert sorted(ids) == ["context.code_in_untrusted_dir", "heuristic.taint_flow"]


def test_sarif_includes_a_region_when_a_line_is_known() -> None:
    document = sarif.build([make_finding()])
    location = document["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["region"]["startLine"] == 3


def test_sarif_omits_region_for_file_level_findings() -> None:
    finding = Finding("x.php", 70, LEVEL_HIGH, reasons=[Signal("r", "d", 70, line=0)])
    document = sarif.build([finding])
    location = document["runs"][0]["results"][0]["locations"][0]
    assert "region" not in location["physicalLocation"]


def test_sarif_is_valid_json() -> None:
    text = sarif.dumps(sarif.build([make_finding()]))
    assert json.loads(text)["version"] == "2.1.0"
