"""Tests for the package metadata that users depend on."""

from __future__ import annotations

import pathlib

import shellsweep


def test_py_typed_marker_ships_with_the_package() -> None:
    """PEP 561: without the marker, a type checker ignores the annotations.

    The code is annotated for humans and for ``mypy --strict`` in CI either
    way, but an installed user only benefits when the marker travels in the
    wheel next to the modules it describes.
    """
    package_dir = pathlib.Path(shellsweep.__file__).parent
    assert (package_dir / "py.typed").is_file()
