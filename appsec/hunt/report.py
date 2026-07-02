"""Structured report builder + markdown export for a hunt (t8).

A hunt's :class:`~appsec.hunt.state.HuntState` is the durable record of one
security review: the scope it was run against, every checklist item derived
from that scope, every recorded :mod:`~appsec.hunt.findings` finding, and the
free-form decisions made along the way. This module turns that state into
something a human (or another tool) can consume:

``build_report``
    A structured, JSON-serializable dict combining the scope, every
    recorded finding in full, and a :func:`~appsec.hunt.coverage.coverage_report`
    summary. Pure: never mutates ``state``.
``render_markdown``
    Renders a :func:`build_report` dict as readable markdown: a title, a
    scope section, a coverage summary, and a findings table.
``export_report``
    Writes the rendered markdown to disk (creating parent directories as
    needed) and returns the path written. Also writes a sibling ``.json``
    file holding :func:`build_report`'s raw output, so downstream tooling
    can consume the structured form without re-parsing markdown.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from appsec.hunt.coverage import coverage_report
from appsec.hunt.state import ITEM_STATES, HuntState

__all__ = ["build_report", "render_markdown", "export_report"]

#: Column order for the rendered findings table.
_FINDING_COLUMNS = ("id", "location", "vuln_class", "cwe", "severity", "status", "evidence")
_FINDING_HEADERS = ("ID", "Location", "Class", "CWE", "Severity", "Status", "Evidence")


def build_report(state: HuntState) -> dict[str, Any]:
    """Build a structured, JSON-serializable report from ``state``.

    Never mutates ``state`` — it only reads ``state.scope``, ``state.findings``
    and (via :func:`~appsec.hunt.coverage.coverage_report`) ``state.items``.

    Returns a dict with stable key order:

    ``scope``
        A copy of ``state.scope`` (``None`` when scope was never set).
    ``findings``
        A fresh list of copies of every recorded finding, in the order they
        were recorded — full structure (``id``, ``location``, ``vuln_class``,
        ``cwe``, ``severity``, ``evidence``, ``status``, ``item_id``)
        preserved verbatim.
    ``coverage``
        The :func:`~appsec.hunt.coverage.coverage_report` summary for
        ``state``.
    """
    return {
        "scope": dict(state.scope) if state.scope is not None else None,
        "findings": [dict(finding) for finding in state.findings],
        "coverage": coverage_report(state),
    }


def _escape_cell(value: Any) -> str:
    """Escape a value for safe embedding in a markdown table cell."""
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _render_scope_section(scope: dict[str, Any] | None) -> list[str]:
    lines = ["## Scope", ""]
    if not scope:
        lines.append("No scope recorded.")
        return lines
    for key in sorted(scope):
        lines.append(f"- **{key}**: {scope[key]}")
    return lines


def _render_coverage_section(coverage: dict[str, Any]) -> list[str]:
    lines = ["## Coverage Summary", ""]
    total = coverage.get("total_items", 0)
    ratio = coverage.get("examined_ratio", 0.0)
    lines.append(f"- Total items: {total}")
    lines.append(f"- Examined ratio: {ratio:.0%} ({ratio:.2f})")

    by_state = coverage.get("by_state", {})
    lines.append("- By state:")
    for state_name in ITEM_STATES:
        lines.append(f"  - {state_name}: {by_state.get(state_name, 0)}")

    classes_examined = coverage.get("classes_examined") or []
    classes_open = coverage.get("classes_open") or []
    lines.append(
        f"- Classes examined: {', '.join(classes_examined) if classes_examined else 'none'}"
    )
    lines.append(f"- Classes open: {', '.join(classes_open) if classes_open else 'none'}")
    return lines


def _render_findings_section(findings: list[dict[str, Any]]) -> list[str]:
    lines = ["## Findings", ""]
    if not findings:
        lines.append("No findings recorded.")
        return lines

    lines.append("| " + " | ".join(_FINDING_HEADERS) + " |")
    lines.append("|" + "|".join("---" for _ in _FINDING_HEADERS) + "|")
    for finding in findings:
        row = [_escape_cell(finding.get(column)) for column in _FINDING_COLUMNS]
        lines.append("| " + " | ".join(row) + " |")
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    """Render a :func:`build_report` dict as a readable markdown report.

    Sections, in order: a title, the scope, the coverage summary (counts by
    state plus the examined ratio), and a findings table (one row per
    finding: location, class, CWE, severity, status, evidence). Handles a
    report with no scope and/or no findings gracefully — never raises.
    """
    lines: list[str] = ["# Vulnerability Hunt Report", ""]
    lines.extend(_render_scope_section(report.get("scope")))
    lines.append("")
    lines.extend(_render_coverage_section(report.get("coverage") or {}))
    lines.append("")
    lines.extend(_render_findings_section(report.get("findings") or []))
    lines.append("")
    return "\n".join(lines)


def export_report(state: HuntState, out_path: str | os.PathLike[str]) -> Path:
    """Render ``state`` to markdown and write it to ``out_path``.

    Creates ``out_path``'s parent directories if missing. Also writes a
    sibling ``.json`` file (same stem, ``.json`` suffix) holding
    :func:`build_report`'s raw structured output, for tooling that wants the
    data without re-parsing markdown.

    Returns the :class:`~pathlib.Path` written (i.e. ``Path(out_path)``).
    """
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    report = build_report(state)
    path.write_text(render_markdown(report), encoding="utf-8")

    json_path = path.with_suffix(".json")
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return path
