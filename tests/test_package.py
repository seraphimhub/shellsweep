"""Tests for the package metadata that users depend on."""

from __future__ import annotations

import pathlib

import pytest
import yaml

import shellsweep
from shellsweep._yaml import safe_load


def test_py_typed_marker_ships_with_the_package() -> None:
    """PEP 561: without the marker, a type checker ignores the annotations.

    The code is annotated for humans and for ``mypy --strict`` in CI either
    way, but an installed user only benefits when the marker travels in the
    wheel next to the modules it describes.
    """
    package_dir = pathlib.Path(shellsweep.__file__).parent
    assert (package_dir / "py.typed").is_file()


def test_yaml_helper_parses_what_safe_load_parses() -> None:
    document = "version: 1\nrules:\n  - id: a\n    weight: 5\n"
    assert safe_load(document) == yaml.safe_load(document)


def test_yaml_helper_rejects_python_object_tags() -> None:
    """The marker makes this loader fast; it must not make it unsafe."""
    with pytest.raises(yaml.YAMLError):
        safe_load("!!python/object/apply:os.system ['echo pwned']")
