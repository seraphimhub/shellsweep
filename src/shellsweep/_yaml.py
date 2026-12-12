"""YAML loading with the C parser when the installed wheel provides it.

``yaml.safe_load`` always uses the pure-Python loader. The official PyYAML
wheels also ship libyaml, exposed as ``CSafeLoader``, which parses the same
documents several times faster. Rule sets are parsed on every start, so the
difference is visible on a scan of a single file.

Both loaders accept the same safe tags and reject the same Python-object tags,
so the choice is a speed decision and not a safety one.
"""

from __future__ import annotations

from typing import Any

import yaml

#: Re-exported so a caller can catch a parse failure without importing
#: PyYAML itself, which keeps the dependency in one place.
YAMLError = yaml.YAMLError

_Loader: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def safe_load(text: str) -> Any:
    """Parse ``text`` as YAML, using libyaml when it is available."""
    return yaml.load(text, Loader=_Loader)


__all__ = ["YAMLError", "safe_load"]
