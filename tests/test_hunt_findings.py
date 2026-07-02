"""Tests for the structured Finding model + recorder (t7)."""

from __future__ import annotations

import pytest

from appsec.cli._errors import AppsecError
from appsec.hunt import TYPE_FINDING_RECORDED, HuntStore
from appsec.hunt.findings import FINDING_STATUSES, Finding, record_finding
from appsec.hunt.state import materialize


def _finding(**overrides) -> Finding:
    """A plausible finding; individual fields overridable per-test."""
    fields = dict(
        location="app/handlers/search.py:42",
        vuln_class="A03:2021-Injection / CWE-89",
        cwe="CWE-89",
        severity="High",
        evidence="user input concatenated directly into SQL query string",
        status="confirmed",
        item_id="i1",
    )
    fields.update(overrides)
    return Finding(**fields)


# --- acceptance 1: recording appends exactly one event -------------------
def test_record_finding_appends_exactly_one_event(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    finding = _finding()

    record_finding(store, finding)

    events = store.read()
    assert len(events) == 1
    assert events[0].type == TYPE_FINDING_RECORDED
    assert events[0].payload == finding.to_dict()


def test_to_dict_carries_all_fields():
    finding = _finding()
    payload = finding.to_dict()
    assert payload == {
        "id": finding.id,
        "location": "app/handlers/search.py:42",
        "vuln_class": "A03:2021-Injection / CWE-89",
        "cwe": "CWE-89",
        "severity": "High",
        "evidence": "user input concatenated directly into SQL query string",
        "status": "confirmed",
        "item_id": "i1",
    }


# --- acceptance 2: round-trips through the reducer with no field loss ----
def test_recorded_finding_round_trips_through_materialize(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    finding = _finding()

    record_finding(store, finding)
    state = materialize(store)

    assert len(state.findings) == 1
    assert state.findings[0] == finding.to_dict()


def test_invalid_severity_raises_appsec_error():
    with pytest.raises(AppsecError):
        _finding(severity="Extreme")


def test_invalid_status_raises_appsec_error():
    with pytest.raises(AppsecError):
        _finding(status="wontfix")


# --- deterministic id generation ------------------------------------------
def test_id_is_deterministic_when_not_supplied():
    f1 = _finding()
    f2 = _finding()
    assert f1.id == f2.id
    assert f1.id  # non-empty


def test_id_differs_for_different_location_or_vuln_class():
    base = _finding()
    other_location = _finding(location="app/handlers/other.py:1")
    other_class = _finding(vuln_class="A01:2021-Broken Access Control / CWE-284")
    assert base.id != other_location.id
    assert base.id != other_class.id


def test_explicit_id_is_preserved():
    finding = _finding(id="explicit-id-1")
    assert finding.id == "explicit-id-1"


# --- defaults --------------------------------------------------------------
def test_status_defaults_to_open():
    finding = Finding(
        location="x:1",
        vuln_class="A03:2021-Injection / CWE-89",
        severity="Low",
        evidence="e",
    )
    assert finding.status == "open"
    assert finding.cwe is None
    assert finding.item_id is None


def test_finding_statuses_vocabulary():
    assert FINDING_STATUSES == ("open", "confirmed", "false_positive", "fixed")


# --- from_dict round trip ---------------------------------------------------
def test_from_dict_round_trip():
    finding = _finding()
    rebuilt = Finding.from_dict(finding.to_dict())
    assert rebuilt == finding
    assert rebuilt.to_dict() == finding.to_dict()
