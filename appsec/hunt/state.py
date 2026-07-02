"""Event-replay reducer: fold a hunt's event log into current state.

The hunt persists as an append-only JSONL event log
(:mod:`appsec.hunt.store`). This module folds an ordered sequence of
:class:`~appsec.hunt.events.Event` back into a single materialized
snapshot — :class:`HuntState` — so resuming a hunt is just "replay every
event we have written so far".

The reducer is deliberately strict: it applies only the five known event
types and treats anything it cannot fold (a state change for an item that
was never added, a ``skipped`` transition with no reason, an unknown event
type) as corruption and raises, rather than silently dropping it. The one
tolerated inconsistency is a truncated trailing line, and that is handled
one layer down by :meth:`HuntStore.read <appsec.hunt.store.HuntStore.read>`
before events ever reach the reducer.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from appsec.hunt.events import (
    TYPE_DECISION,
    TYPE_FINDING_RECORDED,
    TYPE_ITEM_ADDED,
    TYPE_ITEM_STATE_CHANGED,
    TYPE_SCOPE_SET,
    Event,
)
from appsec.hunt.store import HuntStore

# The canonical checklist-item state vocabulary. Other tasks import this.
# ``"skipped"`` is the only state that requires a companion ``reason``.
ITEM_STATES = ("open", "in_progress", "finding", "cleared", "skipped")

# States that count as "checked": the item was looked at and resolved,
# either cleanly (``cleared``) or into a finding (``finding``).
_CHECKED_STATES = frozenset({"cleared", "finding"})

__all__ = [
    "ITEM_STATES",
    "HuntState",
    "reduce",
    "materialize",
]


@dataclass
class HuntState:
    """A materialized snapshot of a hunt, folded from its event log.

    ``scope``
        The payload of the last ``scope_set`` event (later scope replaces
        earlier), or ``None`` if scope was never set.
    ``items``
        Checklist items keyed by id. Each value is the ``item_added``
        payload (``id``, ``vuln_class``, ``cwe``, ``title``,
        ``where_to_look``, ``priority``, ``severity``) plus the item's
        *current* ``state`` and, when skipped, its ``reason``.
    ``findings``
        Recorded finding payloads, in the order they were recorded.
    ``decisions``
        Free-form decision texts, in the order they were recorded.
    """

    scope: dict[str, Any] | None = None
    items: dict[str, dict[str, Any]] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    decisions: list[str] = field(default_factory=list)

    # --- construction ---------------------------------------------------
    @classmethod
    def from_events(cls, events: Iterable[Event]) -> HuntState:
        """Fold an ordered iterable of events into a fresh state."""
        state = cls()
        for event in events:
            state.apply(event)
        return state

    @classmethod
    def from_store(cls, store: HuntStore) -> HuntState:
        """Reconstruct straight from a store's on-disk event log."""
        return cls.from_events(store.read())

    def apply(self, event: Event) -> None:
        """Fold one event into this state, mutating it in place.

        Raises :class:`ValueError` on anything it cannot consistently
        apply: an unknown event type, a state change for an unknown item,
        or a ``skipped`` transition without a reason.
        """
        etype = event.type
        payload = event.payload
        if etype == TYPE_SCOPE_SET:
            self.scope = dict(payload)
        elif etype == TYPE_ITEM_ADDED:
            self.items[payload["id"]] = dict(payload)
        elif etype == TYPE_ITEM_STATE_CHANGED:
            self._apply_state_change(payload)
        elif etype == TYPE_FINDING_RECORDED:
            self.findings.append(dict(payload))
        elif etype == TYPE_DECISION:
            self.decisions.append(payload["text"])
        else:
            raise ValueError(f"cannot reduce unknown event type: {etype!r}")

    def _apply_state_change(self, payload: dict[str, Any]) -> None:
        item_id = payload["id"]
        if item_id not in self.items:
            raise ValueError(f"item_state_changed for unknown item id: {item_id!r}")
        new_state = payload["state"]
        reason = payload.get("reason")
        if new_state == "skipped" and reason is None:
            raise ValueError(f"item {item_id!r} moved to 'skipped' without a reason")
        item = self.items[item_id]
        item["state"] = new_state
        if new_state == "skipped":
            item["reason"] = reason
        else:
            # Only a "skipped" item carries a reason; a transition away from
            # "skipped" (reopen, clear, etc.) must drop the stale one rather
            # than let it linger and resurface in `appsec resume`/reports.
            item.pop("reason", None)

    # --- queries --------------------------------------------------------
    def items_by_state(self) -> dict[str, list[dict[str, Any]]]:
        """Group items by current state.

        Every canonical :data:`ITEM_STATES` value is present as a key (with
        an empty list when unused); any non-canonical state encountered in
        the log is appended as an extra key.
        """
        grouped: dict[str, list[dict[str, Any]]] = {state: [] for state in ITEM_STATES}
        for item in self.items.values():
            grouped.setdefault(item.get("state"), []).append(item)
        return grouped

    def scoped(self) -> list[dict[str, Any]]:
        """Every item that was put in scope, in add order."""
        return list(self.items.values())

    def checked(self) -> list[dict[str, Any]]:
        """Items that were looked at and resolved (``cleared`` or ``finding``)."""
        return [i for i in self.items.values() if i.get("state") in _CHECKED_STATES]

    def found(self) -> list[dict[str, Any]]:
        """Items currently in the ``finding`` state (see also :attr:`findings`)."""
        return [i for i in self.items.values() if i.get("state") == "finding"]

    def skipped(self) -> list[dict[str, Any]]:
        """Items that were skipped; each carries its ``reason``."""
        return [i for i in self.items.values() if i.get("state") == "skipped"]


def reduce(events: Iterable[Event]) -> HuntState:
    """Fold an ordered iterable of events into a :class:`HuntState`."""
    return HuntState.from_events(events)


def materialize(store: HuntStore) -> HuntState:
    """Reconstruct a :class:`HuntState` from a store's on-disk event log.

    Uses :meth:`HuntStore.read <appsec.hunt.store.HuntStore.read>`, which
    tolerates a truncated trailing line, so a crash mid-append yields the
    last consistent state rather than an error.
    """
    return HuntState.from_store(store)
