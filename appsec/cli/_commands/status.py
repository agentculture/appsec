"""``appsec status`` — read-only coverage report + recommended next move.

``status`` re-reads the hunt from disk and reports where it stands: a
coverage summary (:func:`~appsec.hunt.coverage.coverage_report`) and the
single highest-value item to work on next
(:func:`~appsec.hunt.coverage.next_item`). It mirrors devague's own
``status`` verb: this is a pure read — it never appends an event to the
hunt log, so running it repeatedly, or interleaved with any other verb,
never changes what the hunt looks like.

If no hunt is active yet (the log has never seen a ``scope_set`` event),
:func:`cmd_status` raises :class:`~appsec.cli._errors.AppsecError` rather
than reporting an empty/misleading coverage block.
"""

from __future__ import annotations

import argparse
from typing import Any

from appsec.cli._errors import EXIT_USER_ERROR, AppsecError
from appsec.cli._render import render
from appsec.hunt import HuntStore
from appsec.hunt.coverage import coverage_report, next_item
from appsec.hunt.state import HuntState, materialize


def _recommended_line(next_item_: dict[str, Any] | None) -> str:
    """A short prose line naming the recommended next item, or none."""
    if next_item_ is None:
        return "no open or in-progress items — nothing recommended next."
    item_id = next_item_.get("id", "?")
    title = next_item_.get("title", "")
    priority = next_item_.get("priority")
    state = next_item_.get("state")
    return f"next: {item_id} — {title} (priority {priority}, state {state})"


def _human(payload: dict[str, Any]) -> str:
    coverage = payload["coverage"]
    lines = [
        f"items: {coverage['total_items']} total, " f"{coverage['examined_ratio']:.0%} examined",
        f"by state: {coverage['by_state']}",
        f"classes open: {coverage['classes_open']}",
        f"classes examined: {coverage['classes_examined']}",
        payload["recommended"],
    ]
    return "\n".join(lines)


def _status_payload(state: HuntState) -> dict[str, Any]:
    coverage = coverage_report(state)
    next_ = next_item(state)
    return {
        "verb": "status",
        "coverage": coverage,
        "next": next_,
        "recommended": _recommended_line(next_),
    }


def cmd_status(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))

    store = HuntStore()
    state = materialize(store)

    if state.scope is None:
        raise AppsecError(
            EXIT_USER_ERROR,
            "no active hunt",
            remediation="run 'appsec scope' first",
        )

    payload = _status_payload(state)
    render(payload, json_mode=json_mode, human=_human)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "status",
        aliases=["next"],
        help="Read-only coverage report + recommended next item.",
    )
    p.add_argument("--json", action="store_true", help="Emit structured JSON.")
    p.set_defaults(func=cmd_status)
