"""Human-readable terminal output.

The scanner writes this directly to stdout. No table library is used: the layout
is simple enough that a dependency would cost more than it saves, and hand
formatting keeps the reasons column readable at any width.
"""

from __future__ import annotations

import textwrap
from collections.abc import Iterable, Sequence

from .theme import BOLD, CYAN, DIM, GREEN, GREY, Painter


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return "..." + text[-(width - 3) :]


def render_findings(
    findings: Sequence,
    paintable: Painter,
    *,
    verbose: bool = False,
    access: dict[str, object] | None = None,
) -> str:
    """Render a list of findings as a table plus a reason breakdown.

    Args:
        findings: Objects exposing ``level``, ``score``, ``path`` and ``summary``.
        paintable: Colour helper; pass a disabled painter for plain output.
        verbose: When True, print every reason under each finding.
        access: Optional mapping of finding path to an access-record object
            with a ``summary`` attribute, shown under the finding.
    """
    if not findings:
        return paintable("No suspicious files found.", GREEN, BOLD)

    lines: list[str] = []
    header = f"{'LEVEL':<7} {'SCORE':>5}  {'PATH'}"
    lines.append(paintable(header, BOLD))
    lines.append(paintable("-" * len(header), GREY))

    for finding in findings:
        level = paintable(f"{finding.level.upper():<7}", BOLD)
        score = f"{finding.score:>5}"
        path = _truncate(finding.path, 70)
        lines.append(f"{level} {score}  {path}")
        lines.append(f"{'':<7} {'':>5}  {paintable(finding.summary, DIM)}")

        record = access.get(finding.path) if access else None
        if record is not None:
            lines.append(f"{'':<7} {'':>5}  {paintable('access: ' + record.summary, CYAN)}")

        if verbose:
            for reason in finding.reasons:
                marker = paintable(f"[{reason.weight:>3}]", CYAN)
                location = f"line {reason.line}" if reason.line else "file"
                lines.append(f"{'':<7} {'':>5}  {marker} {reason.rule_id} ({location})")
                if reason.excerpt:
                    for chunk in textwrap.wrap(reason.excerpt, 90) or [""]:
                        lines.append(f"{'':<7} {'':>5}      {paintable(chunk, GREY)}")

    return "\n".join(lines)


def render_scan_summary(result, paintable: Painter) -> str:
    """Render the closing summary for a hunt run."""
    counts = result.counts
    stats = result.stats
    parts = [
        paintable("Scan complete", BOLD),
        f"  root:     {result.root}",
        f"  scanned:  {stats.scanned} file(s) in {result.duration:.2f}s",
        f"  rules:    {result.rules_loaded} loaded",
        "  skipped:  "
        f"{stats.skipped_type} by type, "
        f"{stats.skipped_size} by size, "
        f"{stats.skipped_excluded} excluded dir(s), "
        f"{stats.skipped_symlink} symlink(s), "
        f"{stats.skipped_unreadable} unreadable",
        "  findings: "
        f"{paintable(str(counts.get('high', 0)) + ' high', BOLD)}  "
        f"{counts.get('medium', 0)} medium  "
        f"{counts.get('low', 0)} low",
    ]
    if result.errors:
        parts.append(f"  warnings: {len(result.errors)} unreadable path(s) (use --json for detail)")
    return "\n".join(parts)


def render_exposed(results: Iterable, paintable: Painter, *, verbose: bool = False) -> str:
    """Render exposed-file check results as a table."""
    items = list(results)
    if not items:
        return paintable("No exposed paths detected.", GREEN, BOLD)

    lines: list[str] = []
    header = f"{'CONF':<13} {'STATUS':>6}  {'PATH'}"
    lines.append(paintable(header, BOLD))
    lines.append(paintable("-" * len(header), GREY))

    for item in items:
        confidence = paintable(f"{item.confidence:<13}", BOLD)
        status = f"{item.status:>6}"
        lines.append(f"{confidence} {status}  {_truncate(item.url, 70)}")
        lines.append(f"{'':<13} {'':>6}  {paintable(item.reason, DIM)}")
        if verbose and item.evidence:
            for chunk in textwrap.wrap(item.evidence, 90):
                lines.append(f"{'':<13} {'':>6}      {paintable(chunk, GREY)}")

    return "\n".join(lines)


def render_exposed_summary(report, paintable: Painter) -> str:
    """Render the closing summary for an exposed-path run."""
    counts = report.counts
    parts = [
        paintable("Exposure check complete", BOLD),
        f"  target:   {report.target}",
        f"  checked:  {report.checked} path(s) in {report.duration:.2f}s",
        "  exposed:  "
        f"{paintable(str(counts.get('confirmed', 0)) + ' confirmed', BOLD)}  "
        f"{counts.get('likely', 0)} likely  "
        f"{counts.get('possible', 0)} possible",
    ]
    if report.errors:
        parts.append(f"  warnings: {len(report.errors)} request(s) failed (use --json for detail)")
    return "\n".join(parts)


__all__ = ["render_exposed", "render_exposed_summary", "render_findings", "render_scan_summary"]
