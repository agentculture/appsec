"""Tests for the event-replay HuntState reducer (t4)."""

from __future__ import annotations

import pytest

from appsec.hunt import events as ev
from appsec.hunt.state import ITEM_STATES, HuntState, materialize, reduce
from appsec.hunt.store import HuntStore


def _item(item_id: str, state: str = "open") -> ev.Event:
    """An ``item_added`` event with sensible defaults (only id/state vary)."""
    return ev.item_added(
        item_id=item_id,
        vuln_class="injection",
        cwe="CWE-89",
        title=f"item {item_id}",
        where_to_look="somewhere",
        priority="high",
        severity="high",
        state=state,
    )


def _sample_events() -> list[ev.Event]:
    """A plausible hunt: four items reaching four different final states."""
    return [
        ev.scope_set({"project_type": "web", "languages": ["python"]}),
        _item("i1", "open"),
        ev.item_state_changed(item_id="i1", state="in_progress"),
        ev.item_state_changed(item_id="i1", state="cleared"),
        _item("i2", "open"),
        ev.item_state_changed(item_id="i2", state="finding"),
        ev.finding_recorded({"id": "f1", "item_id": "i2", "detail": "opaque"}),
        _item("i3", "open"),
        ev.item_state_changed(item_id="i3", state="skipped", reason="out of scope"),
        _item("i4", "open"),
        ev.decision("focus on auth next"),
    ]


# --- vocabulary ---------------------------------------------------------
def test_item_states_vocabulary():
    assert ITEM_STATES == ("open", "in_progress", "finding", "cleared", "skipped")


def test_empty_events_gives_empty_state():
    state = HuntState.from_events([])
    assert state.scope is None
    assert state.items == {}
    assert state.findings == []
    assert state.decisions == []


# --- acceptance 1: round-trip identity ----------------------------------
def test_round_trip_identity(tmp_path):
    events = _sample_events()
    state_before = HuntState.from_events(events)

    store = HuntStore(tmp_path / "hunt.jsonl")
    for event in events:
        store.append(event)  # stamps ts, which the reducer ignores

    state_after = materialize(store)
    assert state_after == state_before


def test_reduce_alias_matches_from_events():
    events = _sample_events()
    assert reduce(events) == HuntState.from_events(events)


def test_from_store_matches_materialize(tmp_path):
    events = _sample_events()
    store = HuntStore(tmp_path / "hunt.jsonl")
    for event in events:
        store.append(event)
    assert HuntState.from_store(store) == materialize(store)


# --- acceptance 2: kill -9 tolerance ------------------------------------
def test_materialize_tolerates_truncated_tail(tmp_path):
    path = tmp_path / "hunt.jsonl"
    store = HuntStore(path)
    events = _sample_events()
    for event in events:
        store.append(event)

    # Simulate a crash mid-write: a partial JSON fragment with no newline.
    with open(path, "a", encoding="utf-8") as fh:
        fh.write('{"type": "decision", "payload": {"text": "trunc')

    state = materialize(store)  # no raise; partial event not applied
    assert state == HuntState.from_events(events)


# --- acceptance 3: listing scoped / checked / found / skipped -----------
def test_listing_scoped_checked_found_skipped():
    state = HuntState.from_events(_sample_events())

    def ids(items):
        return sorted(item["id"] for item in items)

    # scoped == all items
    assert ids(state.scoped()) == ["i1", "i2", "i3", "i4"]

    # checked == cleared or finding
    assert ids(state.checked()) == ["i1", "i2"]

    # found == items in the "finding" state
    assert ids(state.found()) == ["i2"]

    # findings list carries the recorded finding payload
    assert state.findings == [{"id": "f1", "item_id": "i2", "detail": "opaque"}]

    # skipped items expose their reason
    skipped = state.skipped()
    assert ids(skipped) == ["i3"]
    assert skipped[0]["reason"] == "out of scope"


def test_items_by_state_groups_all_states():
    state = HuntState.from_events(_sample_events())
    grouped = state.items_by_state()

    # every canonical state is a key, even when empty
    for canonical in ITEM_STATES:
        assert canonical in grouped

    assert [i["id"] for i in grouped["cleared"]] == ["i1"]
    assert [i["id"] for i in grouped["finding"]] == ["i2"]
    assert [i["id"] for i in grouped["skipped"]] == ["i3"]
    assert [i["id"] for i in grouped["open"]] == ["i4"]
    assert grouped["in_progress"] == []


# --- item materialization -----------------------------------------------
def test_item_holds_added_fields_plus_current_state():
    state = HuntState.from_events(_sample_events())
    i1 = state.items["i1"]
    # added fields survive
    assert i1["cwe"] == "CWE-89"
    assert i1["vuln_class"] == "injection"
    assert i1["title"] == "item i1"
    # current state reflects the LAST transition, not the initial one
    assert i1["state"] == "cleared"
    # non-skipped items carry no reason
    assert "reason" not in i1


def test_later_scope_replaces_earlier():
    events = [ev.scope_set({"a": 1}), ev.scope_set({"b": 2})]
    assert HuntState.from_events(events).scope == {"b": 2}


def test_decisions_and_findings_accumulate():
    events = [
        ev.decision("one"),
        ev.finding_recorded({"id": "f1"}),
        ev.decision("two"),
        ev.finding_recorded({"id": "f2"}),
    ]
    state = HuntState.from_events(events)
    assert state.decisions == ["one", "two"]
    assert state.findings == [{"id": "f1"}, {"id": "f2"}]


# --- corruption is loud, not silent -------------------------------------
def test_state_change_for_unknown_item_raises():
    events = [ev.item_state_changed(item_id="ghost", state="cleared")]
    with pytest.raises((ValueError, KeyError)):
        HuntState.from_events(events)


def test_skip_without_reason_raises():
    events = [_item("i1", "open"), ev.item_state_changed(item_id="i1", state="skipped")]
    with pytest.raises(ValueError):
        HuntState.from_events(events)


# --- stale skip reason is cleared on transition away (Qodo #5) ----------
def test_reason_is_dropped_when_item_transitions_away_from_skipped():
    events = [
        _item("i1", "open"),
        ev.item_state_changed(item_id="i1", state="skipped", reason="out of scope"),
        ev.item_state_changed(item_id="i1", state="cleared"),
    ]
    state = HuntState.from_events(events)
    item = state.items["i1"]
    assert item["state"] == "cleared"
    assert "reason" not in item


def test_currently_skipped_item_retains_its_reason():
    events = [
        _item("i1", "open"),
        ev.item_state_changed(item_id="i1", state="skipped", reason="out of scope"),
    ]
    state = HuntState.from_events(events)
    item = state.items["i1"]
    assert item["state"] == "skipped"
    assert item["reason"] == "out of scope"


def test_unknown_event_type_raises():
    events = [ev.Event("not_a_real_type", {"x": 1})]
    with pytest.raises(ValueError):
        HuntState.from_events(events)


def test_reducer_does_not_mutate_source_events():
    events = _sample_events()
    state = HuntState.from_events(events)
    # Mutating the reconstructed item must not reach back into the event.
    state.items["i2"]["state"] = "tampered"
    added = next(e for e in events if e.type == ev.TYPE_ITEM_ADDED and e.payload["id"] == "i2")
    assert added.payload["state"] == "open"
