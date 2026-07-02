"""Tests for the append-only JSONL hunt event store (t1)."""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from appsec.hunt import events as ev
from appsec.hunt.events import Event, event_from_line, event_to_line
from appsec.hunt.store import DEFAULT_STORE_PATH, HuntStore


def _sample_events() -> list[Event]:
    """One instance of each of the five event types, in a plausible order."""
    return [
        ev.scope_set({"project_type": "web", "languages": ["python"], "surface": "api"}),
        ev.item_added(
            item_id="i1",
            vuln_class="injection",
            cwe="CWE-89",
            title="SQL injection in search",
            where_to_look="search handler",
            priority="high",
            severity="high",
            state="todo",
        ),
        ev.item_state_changed(item_id="i1", state="in_progress"),
        ev.item_state_changed(item_id="i1", state="confirmed", reason="found sink"),
        ev.finding_recorded({"id": "f1", "item_id": "i1", "detail": "opaque"}),
        ev.decision("focus on auth next"),
    ]


def test_append_writes_one_line_each_and_reads_back_in_order(tmp_path):
    path = tmp_path / "hunt.jsonl"
    store = HuntStore(path)
    sample = _sample_events()
    for event in sample:
        store.append(event)

    # Exactly one JSON object per line, one line per event.
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    assert len(lines) == len(sample)
    assert text.count("\n") == len(sample)
    for line in lines:
        assert isinstance(json.loads(line), dict)

    # Read back in write order and equal.
    read_back = store.read()
    assert read_back == sample
    assert [e.type for e in read_back] == [
        "scope_set",
        "item_added",
        "item_state_changed",
        "item_state_changed",
        "finding_recorded",
        "decision",
    ]


def test_truncated_trailing_line_is_tolerated(tmp_path):
    path = tmp_path / "hunt.jsonl"
    store = HuntStore(path)
    sample = _sample_events()
    for event in sample:
        store.append(event)

    # Simulate a kill -9 mid-write: a partial JSON fragment with no newline.
    with open(path, "a", encoding="utf-8") as fh:
        fh.write('{"type": "decision", "payload": {"text": "trunc')

    read_back = store.read()
    assert read_back == sample  # the N valid events survive, no raise


def test_read_missing_file_returns_empty(tmp_path):
    store = HuntStore(tmp_path / "does-not-exist.jsonl")
    assert store.read() == []
    assert list(store) == []


def test_append_creates_parent_dir(tmp_path):
    path = tmp_path / "nested" / "deeper" / "hunt.jsonl"
    store = HuntStore(path)
    event = ev.decision("hi")
    store.append(event)
    assert path.exists()
    assert store.read() == [event]


def test_append_stamps_ts_when_missing(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    event = ev.decision("x")
    assert event.ts is None
    store.append(event)
    assert event.ts is not None
    datetime.fromisoformat(event.ts)  # a valid ISO-8601 stamp


def test_append_preserves_explicit_ts(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    event = Event(type="decision", payload={"text": "x"}, ts="2026-01-01T00:00:00+00:00")
    store.append(event)
    assert store.read()[0].ts == "2026-01-01T00:00:00+00:00"


def test_event_line_round_trip_for_all_types():
    for event in _sample_events():
        line = event_to_line(event)
        assert "\n" not in line
        assert event_from_line(line) == event


def test_malformed_middle_line_raises(tmp_path):
    path = tmp_path / "hunt.jsonl"
    good1 = event_to_line(ev.decision("one"))
    good2 = event_to_line(ev.decision("two"))
    # Garbage in the middle (newline-terminated) is genuine corruption.
    path.write_text(good1 + "\n{not json\n" + good2 + "\n", encoding="utf-8")
    store = HuntStore(path)
    with pytest.raises(ValueError):
        store.read()


def test_iter_matches_read(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    sample = _sample_events()
    for event in sample:
        store.append(event)
    assert list(store) == store.read() == sample


def test_default_store_path():
    assert HuntStore().path == DEFAULT_STORE_PATH
    assert str(DEFAULT_STORE_PATH) == ".appsec/hunt.jsonl"
