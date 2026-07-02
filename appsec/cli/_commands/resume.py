"""``appsec resume`` — restore hunt state for an operator returning to it.

Re-reads the hunt from disk via :func:`~appsec.hunt.state.materialize` and
never appends events — a pure read, like :mod:`appsec.cli._commands.status`.

Prints the EXACT current hunt state an operator needs to pick a hunt back
up after walking away: which items are still open or in progress, which
have been checked off (cleared or turned into a finding), which are
currently in the ``finding`` state, which were explicitly skipped (with
the recorded reason), and every finding recorded so far.

Raises :class:`~appsec.cli._errors.AppsecError` when no hunt exists yet
(``materialize(store).scope is None``) — there is nothing to resume.
"""

from __future__ import annotations

import argparse
from typing import Any

from appsec.cli._errors import EXIT_USER_ERROR, AppsecError
from appsec.cli._render import render
from appsec.hunt import HuntStore
from appsec.hunt.coverage import coverage_report
from appsec.hunt.state import HuntState, materialize


def _no_hunt_error() -> AppsecError:
    return AppsecError(
        code=EXIT_USER_ERROR,
        message="no active hunt",
        remediation="run 'appsec scope' first",
    )


def _load_state() -> HuntState:
    """Materialize the current hunt, raising if none has been started."""
    state = materialize(HuntStore())
    if state.scope is None:
        raise _no_hunt_error()
    return state


def _item_line(item: dict[str, Any]) -> str:
    item_id = item.get("id", "?")
    title = item.get("title", "")
    state_name = item.get("state", "?")
    suffix = f" — reason: {item['reason']}" if "reason" in item else ""
    return f"  [{state_name}] {item_id} - {title}{suffix}"


def _finding_line(finding: dict[str, Any]) -> str:
    return (
        f"  {finding.get('id')}: {finding.get('location')} — "
        f"{finding.get('vuln_class')} ({finding.get('severity')}, {finding.get('status')})"
    )


def _resume_section(label: str, items: list[dict[str, Any]]) -> list[str]:
    lines = [f"{label} ({len(items)}):"]
    if items:
        lines.extend(_item_line(item) for item in items)
    else:
        lines.append("  (none)")
    return lines


def _resume_human(payload: dict[str, Any]) -> str:
    lines = ["Resuming hunt:"]
    lines.extend(_resume_section("Open", payload["open"]))
    lines.extend(_resume_section("In progress", payload["in_progress"]))
    lines.extend(_resume_section("Checked (cleared or finding)", payload["checked"]))
    lines.extend(_resume_section("Finding", payload["finding"]))
    lines.extend(_resume_section("Skipped", payload["skipped"]))

    findings = payload["findings"]
    lines.append(f"Recorded findings ({len(findings)}):")
    if findings:
        lines.extend(_finding_line(f) for f in findings)
    else:
        lines.append("  (none)")

    return "\n".join(lines)


def _resume_payload(state: HuntState) -> dict[str, Any]:
    grouped = state.items_by_state()
    return {
        "verb": "resume",
        "scope": state.scope,
        "open": grouped["open"],
        "in_progress": grouped["in_progress"],
        "checked": state.checked(),
        "finding": state.found(),
        "skipped": state.skipped(),
        "findings": state.findings,
        "coverage": coverage_report(state),
    }


def cmd_resume(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    state = _load_state()

    payload = _resume_payload(state)
    render(payload, json_mode=json_mode, human=_resume_human)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "resume",
        help="Show the exact current hunt state: open/checked/finding/skipped items + findings.",
    )
    p.add_argument("--json", action="store_true", help="Emit structured JSON.")
    p.set_defaults(func=cmd_resume)
