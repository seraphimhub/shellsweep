"""Shared pytest fixtures."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    """Root of the synthetic fixture corpus."""
    return FIXTURES


@pytest.fixture
def clean_dir() -> Path:
    """Corpus of legitimate code, used to measure false positives."""
    return FIXTURES / "clean"


@pytest.fixture
def suspicious_dir() -> Path:
    """Corpus of inert files shaped like web shells."""
    return FIXTURES / "suspicious"


@pytest.fixture
def ruleset():
    """The bundled rule set, compiled."""
    from shellsweep.hunt.scanner import RuleSet

    return RuleSet.from_directory()


@pytest.fixture
def make_tree(tmp_path):
    """Return a helper that writes a mapping of path -> content under tmp_path."""

    def _make(files: dict[str, str]) -> Path:
        for name, content in files.items():
            target = tmp_path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return tmp_path

    return _make
