"""Persistence layer for the resumable vulnerability hunt.

Re-exports the event model (:mod:`appsec.hunt.events`) and the append-only
JSONL store (:mod:`appsec.hunt.store`).
"""

from __future__ import annotations

from appsec.hunt.events import (
    EVENT_TYPES,
    TYPE_DECISION,
    TYPE_FINDING_RECORDED,
    TYPE_ITEM_ADDED,
    TYPE_ITEM_STATE_CHANGED,
    TYPE_SCOPE_SET,
    Event,
    decision,
    event_from_line,
    event_to_line,
    finding_recorded,
    item_added,
    item_state_changed,
    scope_set,
)
from appsec.hunt.store import DEFAULT_STORE_PATH, HuntStore

__all__ = [
    "Event",
    "EVENT_TYPES",
    "TYPE_SCOPE_SET",
    "TYPE_ITEM_ADDED",
    "TYPE_ITEM_STATE_CHANGED",
    "TYPE_FINDING_RECORDED",
    "TYPE_DECISION",
    "scope_set",
    "item_added",
    "item_state_changed",
    "finding_recorded",
    "decision",
    "event_to_line",
    "event_from_line",
    "HuntStore",
    "DEFAULT_STORE_PATH",
]
