"""Read-only coverage report + next-move computation over a HuntState (t6).

Both public functions here are **pure**: they only read from ``state`` —
via :attr:`HuntState.items <appsec.hunt.state.HuntState.items>` — and never
append events or otherwise mutate anything. They exist to answer the two
questions a hunt-in-progress needs answered repeatedly: "how much of the
checklist is actually covered" (:func:`coverage_report`) and "what should I
work on next" (:func:`next_item`).
"""

from __future__ import annotations

from typing import Any

from appsec.hunt.state import ITEM_STATES, HuntState

__all__ = ["coverage_report", "next_item"]

# States that count as "checked": the item was looked at and resolved,
# either cleanly (cleared) or into a finding. Mirrors HuntState's own
# notion of "checked" (see HuntState.checked()).
_CHECKED_STATES = frozenset({"cleared", "finding"})

# States that mean "there is still work to do on this item".
_OPEN_STATES = frozenset({"open", "in_progress"})


def _class_key(item: dict[str, Any]) -> str:
    """The vulnerability-class grouping key for one item.

    Prefers ``vuln_class`` — the field the hunt's own ``item_added`` events
    carry (see :mod:`appsec.hunt.events`) — and falls back to ``owasp``,
    the OWASP Top 10 category field used by knowledge-base-shaped items
    (:mod:`appsec.knowledge`). Items with neither are grouped under the
    literal string ``"unknown"`` rather than dropped.
    """
    return item.get("vuln_class") or item.get("owasp") or "unknown"


def coverage_report(state: HuntState) -> dict[str, Any]:
    """A read-only coverage summary over ``state``.

    Never mutates ``state`` — it only reads ``state.items``.

    Returns a JSON-serializable dict with stable keys:

    ``total_items``
        Count of all items currently in scope.
    ``by_state``
        Mapping of every canonical :data:`~appsec.hunt.state.ITEM_STATES`
        value to its item count (``0`` when unused).
    ``by_class``
        Mapping of vuln-class key -> ``{"total": int, "by_state": {...}}``,
        the same per-state breakdown as above, scoped to that class.
    ``classes_examined``
        Sorted list of vuln-class keys whose items are **all** ``cleared``
        or ``finding`` — every item in that class has actually been looked
        at (a class with a ``skipped`` item is not "examined": it was
        passed over, not checked).
    ``classes_open``
        Sorted list of vuln-class keys with at least one item still
        ``open`` or ``in_progress`` — work remains in that class.
    ``examined_ratio``
        ``checked items / total items`` as a float in ``[0.0, 1.0]``
        (``0.0`` when there are no items at all, to avoid a divide-by-zero).
    """
    items = list(state.items.values())
    total = len(items)

    by_state: dict[str, int] = {canonical: 0 for canonical in ITEM_STATES}
    by_class: dict[str, dict[str, Any]] = {}

    for item in items:
        item_state = item.get("state")
        by_state[item_state] = by_state.get(item_state, 0) + 1

        cls = _class_key(item)
        bucket = by_class.setdefault(
            cls, {"total": 0, "by_state": {canonical: 0 for canonical in ITEM_STATES}}
        )
        bucket["total"] += 1
        bucket["by_state"][item_state] = bucket["by_state"].get(item_state, 0) + 1

    classes_examined: list[str] = []
    classes_open: list[str] = []
    for cls, bucket in by_class.items():
        counts = bucket["by_state"]
        has_open_work = any(counts.get(s, 0) > 0 for s in _OPEN_STATES)
        all_checked = (
            bucket["total"] > 0
            and sum(counts.get(s, 0) for s in _CHECKED_STATES) == bucket["total"]
        )
        if has_open_work:
            classes_open.append(cls)
        elif all_checked:
            classes_examined.append(cls)

    checked_count = sum(by_state.get(s, 0) for s in _CHECKED_STATES)
    examined_ratio = (checked_count / total) if total else 0.0

    return {
        "total_items": total,
        "by_state": by_state,
        "by_class": by_class,
        "classes_examined": sorted(classes_examined),
        "classes_open": sorted(classes_open),
        "examined_ratio": examined_ratio,
    }


def next_item(state: HuntState) -> dict[str, Any] | None:
    """The next highest-value item to work on, or ``None`` if none is open.

    Never mutates ``state``. Prefers items in state ``"open"``; when there
    are none, falls back to items in state ``"in_progress"``. Among the
    candidates, picks the one with the lowest ``priority`` number (lower
    means check earlier / higher value); ties are broken by ``id``
    (ascending) so the result is fully deterministic.
    """
    candidates = [item for item in state.items.values() if item.get("state") == "open"]
    if not candidates:
        candidates = [item for item in state.items.values() if item.get("state") == "in_progress"]
    if not candidates:
        return None
    return min(candidates, key=lambda item: (item.get("priority"), item.get("id", "")))
