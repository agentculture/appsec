"""Typed event model for the resumable vulnerability hunt.

The hunt persists its history as an append-only JSONL log
(:mod:`appsec.hunt.store`). Every line is exactly one :class:`Event`
serialized to a single JSON object. An event is a ``type`` discriminant
plus a ``payload`` dict, with an optional ISO-8601 ``ts`` stamped at
append time.

Five event types make up the schema:

``scope_set``
    The operator's scope answers (project type, languages, surface, use
    case, targeted system) as an opaque payload dict.
``item_added``
    A checklist item was added; payload keys: ``id``, ``vuln_class``,
    ``cwe``, ``title``, ``where_to_look``, ``priority``, ``severity``,
    ``state`` (the initial state).
``item_state_changed``
    A checklist item changed state; payload keys: ``id`` (the item id),
    ``state`` (the new state) and optional ``reason``.
``finding_recorded``
    A finding, kept opaque here (its model is built by another task).
``decision``
    A free-form recorded decision; payload key: ``text``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

# --- type discriminants -------------------------------------------------
TYPE_SCOPE_SET = "scope_set"
TYPE_ITEM_ADDED = "item_added"
TYPE_ITEM_STATE_CHANGED = "item_state_changed"
TYPE_FINDING_RECORDED = "finding_recorded"
TYPE_DECISION = "decision"

EVENT_TYPES = frozenset(
    {
        TYPE_SCOPE_SET,
        TYPE_ITEM_ADDED,
        TYPE_ITEM_STATE_CHANGED,
        TYPE_FINDING_RECORDED,
        TYPE_DECISION,
    }
)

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
]


@dataclass
class Event:
    """One hunt event: a ``type`` discriminant plus a ``payload`` dict.

    ``ts`` is an optional ISO-8601 timestamp; the store stamps it at
    append time when it is left ``None``.
    """

    type: str
    payload: dict[str, Any] = field(default_factory=dict)
    ts: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping (``ts`` omitted when unset)."""
        out: dict[str, Any] = {"type": self.type}
        if self.ts is not None:
            out["ts"] = self.ts
        out["payload"] = self.payload
        return out

    def to_json_line(self) -> str:
        """Serialize to a single-line JSON string (no trailing newline)."""
        return event_to_line(self)

    @classmethod
    def from_dict(cls, obj: Any) -> Event:
        """Build an :class:`Event` from a decoded mapping.

        Raises :class:`ValueError` when the mapping is not a structurally
        valid event, so callers can distinguish corruption.
        """
        if not isinstance(obj, dict):
            raise ValueError("event is not a JSON object")
        if "type" not in obj:
            raise ValueError("event is missing the 'type' field")
        etype = obj["type"]
        if not isinstance(etype, str):
            raise ValueError("event 'type' must be a string")
        payload = obj.get("payload", {})
        if not isinstance(payload, dict):
            raise ValueError("event 'payload' must be an object")
        ts = obj.get("ts")
        return cls(type=etype, payload=payload, ts=ts)

    @classmethod
    def from_json_line(cls, line: str) -> Event:
        """Parse a single JSONL line into an :class:`Event`."""
        return event_from_line(line)


def event_to_line(event: Event) -> str:
    """Serialize an :class:`Event` to one line of JSON (no trailing newline)."""
    return json.dumps(event.to_dict(), ensure_ascii=False)


def event_from_line(line: str) -> Event:
    """Parse one JSONL line into an :class:`Event`.

    Raises :class:`ValueError` (``json.JSONDecodeError`` is a subclass) on
    malformed input, letting the store tell truncation from real corruption.
    """
    return Event.from_dict(json.loads(line))


# --- typed constructors -------------------------------------------------
def scope_set(answers: dict[str, Any]) -> Event:
    """Build a ``scope_set`` event from the operator's scope answers."""
    return Event(TYPE_SCOPE_SET, dict(answers))


def item_added(
    *,
    item_id: str,
    vuln_class: str,
    cwe: str,
    title: str,
    where_to_look: str,
    priority: str,
    severity: str,
    state: str,
) -> Event:
    """Build an ``item_added`` event (payload key ``id`` holds ``item_id``)."""
    return Event(
        TYPE_ITEM_ADDED,
        {
            "id": item_id,
            "vuln_class": vuln_class,
            "cwe": cwe,
            "title": title,
            "where_to_look": where_to_look,
            "priority": priority,
            "severity": severity,
            "state": state,
        },
    )


def item_state_changed(*, item_id: str, state: str, reason: str | None = None) -> Event:
    """Build an ``item_state_changed`` event (``reason`` omitted when ``None``)."""
    payload: dict[str, Any] = {"id": item_id, "state": state}
    if reason is not None:
        payload["reason"] = reason
    return Event(TYPE_ITEM_STATE_CHANGED, payload)


def finding_recorded(finding: dict[str, Any]) -> Event:
    """Build a ``finding_recorded`` event; the finding is treated as opaque."""
    return Event(TYPE_FINDING_RECORDED, dict(finding))


def decision(text: str) -> Event:
    """Build a ``decision`` event carrying free-form ``text``."""
    return Event(TYPE_DECISION, {"text": text})
