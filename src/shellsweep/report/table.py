"""Human-readable terminal output.

The scanner writes this directly to stdout. No table library is used: the layout
is simple enough that a dependency would cost more than it saves, and hand
formatting keeps the reasons column readable at any width.
"""

from __future__ import annotations

import textwrap
from collections.abc import Iterable, Mapping, Sequence
from typing import Protocol

from .sanitize import sanitize_text
from .theme import BOLD, CYAN, DIM, GREEN, GREY, Painter, neutralize


class ReasonLike(Protocol):
    """The part of a heuristic signal the table prints."""

    @property
    def rule_id(self) -> str: ...

    @property
    def weight(self) -> int: ...

    @property
    def line(self) -> int: ...

    @property
    def excerpt(self) -> str: ...


class FindingLike(Protocol):
    """A scored file, as the table sees it."""

    @property
    def level(self) -> str: ...

    @property
    def score(self) -> int: ...

    @property
    def path(self) -> str: ...

    @property
    def reasons(self) -> Sequence[ReasonLike]: ...

    @property
    def summary(self) -> str: ...

    @property
    def context_only(self) -> bool: ...


class AccessLike(Protocol):
    """An aggregated access-log record for one flagged file."""

    @property
    def summary(self) -> str: ...


# Every member below is a read-only property on purpose. A plain attribute in a
# protocol is invariant, so a ``list[str]`` implementation would not satisfy a
# ``Sequence[str]`` declaration; properties are covariant and match both a
# dataclass field and a computed value.
class StatsLike(Protocol):
    """Walker counters shown in the closing summary."""

    @property
    def scanned(self) -> int: ...

    @property
    def skipped_type(self) -> int: ...

    @property
    def skipped_size(self) -> int: ...

    @property
    def skipped_excluded(self) -> int: ...

    @property
    def skipped_symlink(self) -> int: ...

    @property
    def skipped_unreadable(self) -> int: ...


class ScanResultLike(Protocol):
    """The result of a hunt run."""

    @property
    def root(self) -> str: ...

    @property
    def rules_loaded(self) -> int: ...

    @property
    def duration(self) -> float: ...

    @property
    def errors(self) -> Sequence[str]: ...

    @property
    def stats(self) -> StatsLike: ...

    @property
    def counts(self) -> dict[str, int]: ...


class ExposedItemLike(Protocol):
    """One exposed path."""

    @property
    def confidence(self) -> str: ...

    @property
    def status(self) -> int: ...

    @property
    def url(self) -> str: ...

    @property
    def reason(self) -> str: ...

    @property
    def evidence(self) -> str: ...


class ExposedReportLike(Protocol):
    """The result of an exposed-path run."""

    @property
    def target(self) -> str: ...

    @property
    def checked(self) -> int: ...

    @property
    def duration(self) -> float: ...

    @property
    def errors(self) -> Sequence[str]: ...

    @property
    def counts(self) -> dict[str, int]: ...


def _truncate(text: str, width: int) -> str:
    text = neutralize(text)
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return "..." + text[-(width - 3) :]


def render_findings(
    findings: Sequence[FindingLike],
    paintable: Painter,
    *,
    verbose: bool = False,
    access: Mapping[str, AccessLike] | None = None,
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
        tag = "  [context-only]" if getattr(finding, "context_only", False) else ""
        lines.append(f"{level} {score}  {path}{paintable(tag, DIM)}")
        lines.append(f"{'':<7} {'':>5}  {paintable(neutralize(finding.summary), DIM)}")

        record = access.get(finding.path) if access else None
        if record is not None:
            note = "access: " + neutralize(record.summary)
            lines.append(f"{'':<7} {'':>5}  {paintable(note, CYAN)}")

        if verbose:
            for reason in finding.reasons:
                marker = paintable(f"[{reason.weight:>3}]", CYAN)
                location = f"line {reason.line}" if reason.line else "file"
                lines.append(f"{'':<7} {'':>5}  {marker} {reason.rule_id} ({location})")
                source_line = getattr(reason, "source_line", 0)
                if source_line:
                    lines.append(f"{'':<7} {'':>5}      source line {source_line}:")
                    source_text = getattr(reason, "source_excerpt", "")
                    for chunk in textwrap.wrap(sanitize_text(source_text), 90) or [""]:
                        lines.append(f"{'':<7} {'':>5}      {paintable(chunk, GREY)}")
                if reason.excerpt:
                    for chunk in textwrap.wrap(sanitize_text(reason.excerpt), 90) or [""]:
                        lines.append(f"{'':<7} {'':>5}      {paintable(chunk, GREY)}")

    return "\n".join(lines)


def render_scan_summary(result: ScanResultLike, paintable: Painter) -> str:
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


def render_exposed(
    results: Iterable[ExposedItemLike], paintable: Painter, *, verbose: bool = False
) -> str:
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
        lines.append(f"{'':<13} {'':>6}  {paintable(neutralize(item.reason), DIM)}")
        if verbose and item.evidence:
            for chunk in textwrap.wrap(sanitize_text(item.evidence), 90):
                lines.append(f"{'':<13} {'':>6}      {paintable(chunk, GREY)}")

    return "\n".join(lines)


def render_exposed_summary(report: ExposedReportLike, paintable: Painter) -> str:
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
