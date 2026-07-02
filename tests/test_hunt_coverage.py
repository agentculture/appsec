"""Tests for the read-only coverage report + next-move computation (t6)."""

from __future__ import annotations

import copy
import json

from appsec.hunt import events as ev
from appsec.hunt.coverage import coverage_report, next_item
from appsec.hunt.state import ITEM_STATES, HuntState, reduce


def _item_added(item_id: str, vuln_class: str, cwe: str, priority: int, state: str) -> ev.Event:
    """An ``item_added`` event with sensible defaults (only the fields the
    coverage tests care about vary: id, vuln_class, cwe, priority, state).
    """
    return ev.item_added(
        item_id=item_id,
        vuln_class=vuln_class,
        cwe=cwe,
        title=f"item {item_id}",
        where_to_look="somewhere",
        priority=priority,
        severity="Medium",
        state=state,
    )


def _direct_item(
    item_id: str,
    *,
    priority: int,
    state: str,
    vuln_class: str | None = None,
    owasp: str | None = None,
) -> dict:
    """A hand-built item dict, for tests that skip the event layer entirely."""
    item = {
        "id": item_id,
        "cwe": "CWE-000",
        "title": f"item {item_id}",
        "where_to_look": "somewhere",
        "priority": priority,
        "severity": "Medium",
        "state": state,
    }
    if vuln_class is not None:
        item["vuln_class"] = vuln_class
    if owasp is not None:
        item["owasp"] = owasp
    return item


# --- coverage_report: counts by state and by class, via real events -----
def test_coverage_report_counts_by_state_and_class_via_events():
    events = [
        ev.scope_set({"project_type": "web"}),
        _item_added("i1", "injection", "CWE-89", 1, "open"),
        ev.item_state_changed(item_id="i1", state="cleared"),
        _item_added("i2", "injection", "CWE-89", 2, "open"),
        ev.item_state_changed(item_id="i2", state="finding"),
        ev.finding_recorded({"id": "f1", "item_id": "i2"}),
        _item_added("i3", "xss", "CWE-79", 3, "open"),
        _item_added("i4", "xss", "CWE-79", 4, "open"),
        ev.item_state_changed(item_id="i4", state="cleared"),
    ]
    state = reduce(events)

    report = coverage_report(state)

    assert report["total_items"] == 4
    assert report["by_state"] == {
        "open": 1,
        "in_progress": 0,
        "finding": 1,
        "cleared": 2,
        "skipped": 0,
    }

    assert report["by_class"]["injection"]["total"] == 2
    assert report["by_class"]["injection"]["by_state"]["cleared"] == 1
    assert report["by_class"]["injection"]["by_state"]["finding"] == 1

    assert report["by_class"]["xss"]["total"] == 2
    assert report["by_class"]["xss"]["by_state"]["open"] == 1
    assert report["by_class"]["xss"]["by_state"]["cleared"] == 1

    # injection: both items resolved (cleared/finding) -> examined.
    # xss: i3 is still open -> still open, not examined.
    assert report["classes_examined"] == ["injection"]
    assert report["classes_open"] == ["xss"]

    # checked = i1 (cleared) + i2 (finding) + i4 (cleared) = 3 of 4 items.
    assert report["examined_ratio"] == 0.75

    # the whole report must be JSON-serializable with stable keys.
    json.dumps(report)


# --- coverage_report: direct construction, owasp fallback, skipped-only -
def test_coverage_report_owasp_fallback_and_skipped_only_class():
    items = {
        "a1": _direct_item("a1", priority=5, state="skipped", vuln_class="csrf"),
        "a2": _direct_item("a2", priority=2, state="open", owasp="A01:2021-Broken Access Control"),
    }
    state = HuntState(items=items)

    report = coverage_report(state)

    assert report["total_items"] == 2
    assert report["by_state"]["skipped"] == 1
    assert report["by_state"]["open"] == 1

    # csrf: its only item is skipped -> neither examined (not cleared/finding)
    # nor "still open" (no open/in_progress item).
    assert report["by_class"]["csrf"]["total"] == 1
    assert "csrf" not in report["classes_examined"]
    assert "csrf" not in report["classes_open"]

    # the item with no vuln_class falls back to grouping by its owasp field.
    owasp_key = "A01:2021-Broken Access Control"
    assert report["by_class"][owasp_key]["total"] == 1
    assert owasp_key in report["classes_open"]

    # no items are cleared/finding at all.
    assert report["examined_ratio"] == 0.0

    json.dumps(report)


def test_coverage_report_empty_state():
    state = HuntState()

    report = coverage_report(state)

    assert report["total_items"] == 0
    assert report["by_state"] == {s: 0 for s in ITEM_STATES}
    assert report["by_class"] == {}
    assert report["classes_examined"] == []
    assert report["classes_open"] == []
    assert report["examined_ratio"] == 0.0

    assert next_item(state) is None


# --- next_item: lowest-priority open item, deterministic tie-break ------
def test_next_item_picks_lowest_priority_open_item():
    items = {
        "b3": _direct_item("b3", priority=2, state="open", vuln_class="x"),
        "b1": _direct_item("b1", priority=1, state="open", vuln_class="x"),
        "b4": _direct_item("b4", priority=9, state="cleared", vuln_class="x"),
    }
    state = HuntState(items=items)

    picked = next_item(state)

    assert picked is not None
    assert picked["id"] == "b1"


def test_next_item_breaks_priority_ties_by_id():
    items = {
        "c2": _direct_item("c2", priority=1, state="open", vuln_class="x"),
        "c1": _direct_item("c1", priority=1, state="open", vuln_class="x"),
    }
    state = HuntState(items=items)

    picked = next_item(state)

    assert picked["id"] == "c1"


def test_next_item_falls_back_to_in_progress_when_nothing_open():
    items = {
        "d1": _direct_item("d1", priority=1, state="cleared", vuln_class="x"),
        "d2": _direct_item("d2", priority=3, state="in_progress", vuln_class="x"),
        "d3": _direct_item("d3", priority=1, state="in_progress", vuln_class="x"),
    }
    state = HuntState(items=items)

    picked = next_item(state)

    assert picked["id"] == "d3"


def test_next_item_returns_none_when_nothing_open_or_in_progress():
    items = {
        "e1": _direct_item("e1", priority=1, state="cleared", vuln_class="x"),
        "e2": _direct_item("e2", priority=2, state="skipped", vuln_class="x"),
    }
    state = HuntState(items=items)

    assert next_item(state) is None


# --- purity: neither function mutates or appends to the state -----------
def test_coverage_report_and_next_item_do_not_mutate_state():
    events = [
        ev.scope_set({"project_type": "web"}),
        _item_added("i1", "injection", "CWE-89", 1, "open"),
        _item_added("i2", "injection", "CWE-89", 2, "in_progress"),
        ev.item_state_changed(item_id="i2", state="cleared"),
        _item_added("i3", "xss", "CWE-79", 3, "open"),
        ev.item_state_changed(item_id="i3", state="skipped", reason="out of scope"),
    ]
    state = reduce(events)
    snapshot = copy.deepcopy(state)

    report = coverage_report(state)
    picked = next_item(state)

    # a fresh reduce of the same events must still equal the state used —
    # neither function appended events or otherwise mutated it in place.
    assert state == snapshot
    assert state == reduce(events)

    # sanity on the actual return values, not just "nothing changed".
    assert report["total_items"] == 3
    assert picked["id"] == "i1"  # the only "open" item, i.e. the lowest priority open one
