"""SARIF 2.1.0 output.

SARIF is what GitHub code scanning and most CI security dashboards ingest, so
emitting it means a shellsweep run can annotate a pull request or a nightly
pipeline without a bespoke adapter.

Severity mapping to SARIF levels:

* ``high``   -> ``error``
* ``medium`` -> ``warning``
* ``low``    -> ``note``
"""

from __future__ import annotations

import json
import os
import pathlib
import urllib.parse
from collections.abc import Sequence
from typing import Any

from .. import __version__
from .sanitize import sanitize_text

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_URI = "https://github.com/seraphimhub/shellsweep"

SEVERITY_MAP = {"high": "error", "medium": "warning", "low": "note"}


def _descriptor(rule_id: str, description: str) -> dict[str, Any]:
    return {
        "id": rule_id,
        "name": rule_id.replace(".", "_").replace("-", "_"),
        "shortDescription": {"text": description},
        "helpUri": TOOL_URI,
    }


def build(findings: Sequence[Any], root: str = ".") -> dict[str, Any]:
    """Build a SARIF log document from hunt findings."""
    descriptors: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        for reason in finding.reasons:
            descriptors.setdefault(reason.rule_id, _descriptor(reason.rule_id, reason.description))

        primary = finding.reasons[0] if finding.reasons else None
        locations = [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _relative_uri(finding.path),
                        "uriBaseId": "ROOT",
                    },
                    **(
                        {"region": {"startLine": max(primary.line, 1)}}
                        if primary is not None and primary.line
                        else {}
                    ),
                }
            }
        ]

        message_parts = [f"score {finding.score}/100 ({finding.level})"]
        if getattr(finding, "context_only", False):
            message_parts.append("context-only: no evidence from file content")
        if getattr(finding, "active", False):
            message_parts.append("active: access log shows the file being used")
        message_parts.extend(
            f"{reason.rule_id}: {sanitize_text(reason.description)}" for reason in finding.reasons
        )

        results.append(
            {
                "ruleId": primary.rule_id if primary else "shellsweep.unknown",
                "level": SEVERITY_MAP.get(finding.level, "note"),
                "message": {"text": "; ".join(message_parts)},
                "locations": locations,
                "properties": {
                    "score": finding.score,
                    "level": finding.level,
                    "ruleIds": finding.rule_ids,
                    "contextOnly": bool(getattr(finding, "context_only", False)),
                    "active": bool(getattr(finding, "active", False)),
                    **({"access": finding.access} if getattr(finding, "access", None) else {}),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "shellsweep",
                        "version": __version__,
                        "informationUri": TOOL_URI,
                        "rules": list(descriptors.values()),
                    }
                },
                "originalUriBaseIds": {"ROOT": {"uri": _file_uri(root)}},
                "results": results,
            }
        ],
    }


def _relative_uri(path: str) -> str:
    """Encode a scan-relative path as a URI reference.

    ``artifactLocation.uri`` is declared ``format: uri-reference`` in the SARIF
    schema, so a space or a ``#`` in a filename has to be percent-encoded or
    the document is not valid. Path separators are left alone: they are legal
    in a relative reference and readers expect to see them.
    """
    return urllib.parse.quote(path.replace("\\", "/"), safe="/")


def _file_uri(path: str) -> str:
    """Return an absolute file URI for the scan root, as SARIF expects.

    ``originalUriBaseIds`` is a map of *URIs*, so a relative scan root - ``.``
    or ``wp-content``, which is how the CLI is often invoked - has to be
    resolved against the working directory and percent-encoded before it can be
    put there. Emitting ``file://.`` instead produces a document that GitHub
    code scanning rejects without saying why.

    ``abspath`` runs first because ``Path.resolve`` on Windows with Python 3.9
    returns a relative path unchanged when neither it nor its parent exists,
    and ``as_uri`` then raises. The root exists in a CLI run, but this function
    is also called with roots a caller is about to create.
    """
    absolute = pathlib.Path(os.path.abspath(path))
    return absolute.resolve().as_uri()


def dumps(document: dict[str, Any]) -> str:
    """Serialise a SARIF document."""
    return json.dumps(document, indent=2, sort_keys=False)


__all__ = ["SARIF_SCHEMA", "SARIF_VERSION", "build", "dumps"]
