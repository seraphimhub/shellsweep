"""SARIF 2.1.0 schema validation.

The structural tests live in ``test_report.py``; this module checks the
documents against the official OASIS schema, vendored under ``tests/data`` so
the suite stays offline and deterministic.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from shellsweep.cli import main
from shellsweep.hunt.heuristics import Signal
from shellsweep.hunt.scanner import LEVEL_HIGH, LEVEL_LOW, LEVEL_MEDIUM, Finding
from shellsweep.report import sarif

SCHEMA_PATH = Path(__file__).resolve().parent / "data" / "sarif-schema-2.1.0.json"


@pytest.fixture(scope="module")
def sarif_validator():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator_class = jsonschema.validators.validator_for(schema)
    validator_class.check_schema(schema)
    return validator_class(schema)


def sample_findings() -> list[Finding]:
    return [
        Finding(
            path="uploads/2024/image.php",
            score=95,
            level=LEVEL_HIGH,
            reasons=[
                Signal("heuristic.taint_flow", "user input reaches system()", 40, line=2),
                Signal("context.code_in_untrusted_dir", "code inside uploads/", 30),
            ],
            size=120,
            mtime=1700000000.0,
        ),
        Finding(
            path="cache/block.php",
            score=45,
            level=LEVEL_MEDIUM,
            reasons=[
                Signal(
                    "heuristic.obfuscation",
                    "obfuscated payload",
                    25,
                    line=7,
                    excerpt="eval(gzinflate(base64_decode($p)));",
                )
            ],
        ),
        Finding(
            path="wp-config.php.bak",
            score=22,
            level=LEVEL_LOW,
            reasons=[Signal("context.disguised_filename", "disguised filename", 22)],
        ),
        # A finding with no reasons at all: the SARIF writer still has to emit a
        # result that satisfies the schema.
        Finding(path="mystery.php", score=10, level=LEVEL_LOW),
    ]


def test_generated_document_validates_against_the_official_schema(sarif_validator) -> None:
    document = sarif.build(sample_findings(), root="/srv/www")
    sarif_validator.validate(document)


def test_empty_document_is_also_valid(sarif_validator) -> None:
    sarif_validator.validate(sarif.build([], root="/srv/www"))


def test_cli_sarif_output_validates(sarif_validator, tmp_path, capsys) -> None:
    root = tmp_path / "site"
    root.mkdir()
    (root / "shell.php").write_text("<?php system($_GET['c']);\n", encoding="utf-8")
    (root / "safe.php").write_text("<?php echo 1;\n", encoding="utf-8")
    main(["hunt", str(root), "--sarif", "--min-score", "1"])
    document = json.loads(capsys.readouterr().out)
    sarif_validator.validate(document)
    assert document["runs"][0]["results"]


def test_unreadable_findings_still_produce_a_valid_document(sarif_validator) -> None:
    """A finding with no reasons falls back to the unknown rule."""
    document = sarif.build([Finding("x.php", 10, LEVEL_LOW)])
    sarif_validator.validate(document)
    assert document["runs"][0]["results"][0]["ruleId"] == "shellsweep.unknown"


def exposed_results():
    from shellsweep.exposed.checker import CheckResult

    return [
        CheckResult(
            "https://example.com/.env",
            ".env",
            200,
            "confirmed",
            "environment file with KEY=value entries",
            "keys: APP_ENV",
            content_type="text/plain",
            length=64,
        ),
        CheckResult(
            "https://example.com/.git/", ".git/", 200, "likely", "directory listing enabled"
        ),
    ]


def test_exposed_document_validates_against_the_official_schema(sarif_validator) -> None:
    document = sarif.build_exposed(exposed_results(), "https://example.com")
    sarif_validator.validate(document)
    levels = [result["level"] for result in document["runs"][0]["results"]]
    assert levels == ["error", "warning"]
    assert document["runs"][0]["results"][0]["ruleId"] == "exposed.env"


def test_empty_exposed_document_is_also_valid(sarif_validator) -> None:
    sarif_validator.validate(sarif.build_exposed([], "https://example.com"))


def test_exposed_rule_id_is_stable_for_awkward_paths() -> None:
    assert sarif.exposed_rule_id(".git/HEAD") == "exposed.git_head"
    assert sarif.exposed_rule_id("pma/index.php") == "exposed.pma_index_php"
    assert sarif.exposed_rule_id("/") == "exposed.root"


def test_severity_map_covers_every_level() -> None:
    assert sarif.SEVERITY_MAP["high"] == "error"
    assert sarif.SEVERITY_MAP["medium"] == "warning"
    assert sarif.SEVERITY_MAP["low"] == "note"
    document = sarif.build(sample_findings())
    levels = [result["level"] for result in document["runs"][0]["results"]]
    assert levels == ["error", "warning", "note", "note"]
