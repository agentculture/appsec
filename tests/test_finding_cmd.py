"""Tests for the ``appsec finding`` verb (t12).

``finding`` records and lists structured findings (see
:mod:`appsec.hunt.findings`) against the current hunt. It supports two
subactions via a positional ``action`` flag (default ``"list"``):

- ``add`` builds a :class:`~appsec.hunt.findings.Finding` from CLI flags and
  records it via :func:`~appsec.hunt.findings.record_finding`, rejecting an
  ``--item`` that doesn't name a known checklist item.
- ``list`` renders every finding materialized from the hunt's event log.

Both fail with a structured :class:`AppsecError` when no hunt exists yet
(``materialize(store).scope is None``).
"""

from __future__ import annotations

import argparse
import json

import pytest

from appsec.cli._commands.finding import cmd_finding
from appsec.cli._errors import AppsecError
from appsec.hunt import HuntStore, item_added, scope_set
from appsec.hunt.state import materialize


def _seed_hunt(store: HuntStore) -> None:
    """Seed a minimal hunt: a scope plus one checklist item."""
    store.append(
        scope_set({"project_type": "api", "languages": ["python"], "surface": "internet-facing"})
    )
    store.append(
        item_added(
            item_id="web-sql-injection",
            vuln_class="A03:2021-Injection",
            cwe="CWE-89",
            title="SQL injection in query builders",
            where_to_look="DB query builders, string-formatted SQL",
            priority=1,
            severity="High",
            state="open",
        )
    )


def _add_namespace(**overrides: object) -> argparse.Namespace:
    base = dict(
        action="add",
        location="app/db.py:42",
        vuln_class="A03:2021-Injection / CWE-89",
        severity="High",
        evidence="string-formatted SQL",
        cwe="CWE-89",
        status="open",
        item="web-sql-injection",
        json=True,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Acceptance criterion 1: add records a finding_recorded event with all
# fields and rejects an unknown checklist item.
# ---------------------------------------------------------------------------


def test_add_records_finding_with_all_fields(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_finding(_add_namespace())
    assert rc == 0

    state = materialize(HuntStore())
    assert len(state.findings) == 1
    recorded = state.findings[0]
    assert recorded["location"] == "app/db.py:42"
    assert recorded["vuln_class"] == "A03:2021-Injection / CWE-89"
    assert recorded["severity"] == "High"
    assert recorded["evidence"] == "string-formatted SQL"
    assert recorded["cwe"] == "CWE-89"
    assert recorded["status"] == "open"
    assert recorded["item_id"] == "web-sql-injection"
    assert recorded["id"]


def test_add_emits_json_payload_with_recorded_finding(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_finding(_add_namespace())
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["verb"] == "finding"
    assert payload["action"] == "add"
    assert payload["finding"]["location"] == "app/db.py:42"
    assert payload["finding"]["item_id"] == "web-sql-injection"


def test_add_human_output_is_readable(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_finding(_add_namespace(json=False))
    assert rc == 0

    out = capsys.readouterr().out
    assert "app/db.py:42" in out
    assert "A03:2021-Injection / CWE-89" in out


def test_add_rejects_unknown_checklist_item(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    with pytest.raises(AppsecError):
        cmd_finding(_add_namespace(item="does-not-exist"))

    # And the rejected add must not have appended anything.
    assert materialize(HuntStore()).findings == []


def test_add_propagates_invalid_severity_as_appsec_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    with pytest.raises(AppsecError):
        cmd_finding(_add_namespace(severity="Extreme"))


def test_add_propagates_invalid_status_as_appsec_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    with pytest.raises(AppsecError):
        cmd_finding(_add_namespace(status="wontfix"))


def test_add_without_item_is_allowed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_finding(_add_namespace(item=None))
    assert rc == 0

    state = materialize(HuntStore())
    assert state.findings[0]["item_id"] is None


# ---------------------------------------------------------------------------
# Acceptance criterion 2: recorded findings are listable, both --json and
# human-readable.
# ---------------------------------------------------------------------------


def test_list_renders_recorded_findings_as_json(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())
    cmd_finding(_add_namespace())
    capsys.readouterr()  # discard the "add" output

    rc = cmd_finding(argparse.Namespace(action="list", json=True))
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["verb"] == "finding"
    assert payload["action"] == "list"
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["location"] == "app/db.py:42"


def test_list_renders_recorded_findings_as_human_text(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())
    cmd_finding(_add_namespace())
    capsys.readouterr()  # discard the "add" output

    rc = cmd_finding(argparse.Namespace(action="list", json=False))
    assert rc == 0

    out = capsys.readouterr().out
    assert "app/db.py:42" in out
    assert "A03:2021-Injection / CWE-89" in out


def test_list_with_no_findings_is_not_an_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_finding(argparse.Namespace(action="list", json=True))
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"] == []


def test_default_action_is_list(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_finding(argparse.Namespace(json=True))
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "list"


# ---------------------------------------------------------------------------
# No hunt yet: both actions must raise a structured error.
# ---------------------------------------------------------------------------


def test_list_without_a_hunt_raises_appsec_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    with pytest.raises(AppsecError):
        cmd_finding(argparse.Namespace(action="list", json=True))


def test_add_without_a_hunt_raises_appsec_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    with pytest.raises(AppsecError):
        cmd_finding(_add_namespace())


# ---------------------------------------------------------------------------
# Parser wiring: --class -> dest="vuln_class".
# ---------------------------------------------------------------------------


def test_register_wires_class_flag_to_vuln_class_dest():
    from appsec.cli._commands.finding import register

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    register(sub)

    args = parser.parse_args(
        [
            "finding",
            "add",
            "--location",
            "app/db.py:42",
            "--class",
            "A03:2021-Injection / CWE-89",
            "--severity",
            "High",
            "--evidence",
            "string-formatted SQL",
        ]
    )
    assert args.vuln_class == "A03:2021-Injection / CWE-89"
    assert args.action == "add"
    assert args.func is cmd_finding


def test_add_against_item_advances_item_state_to_finding(tmp_path, monkeypatch):
    """Recording a finding against a checklist item marks that item 'finding'."""
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    # Before: the seeded item is open.
    assert materialize(HuntStore()).items["web-sql-injection"]["state"] == "open"

    rc = cmd_finding(_add_namespace(item="web-sql-injection"))
    assert rc == 0

    # After: the item has advanced to 'finding' via an item_state_changed event.
    state = materialize(HuntStore())
    assert state.items["web-sql-injection"]["state"] == "finding"
    assert len(state.findings) == 1


def test_add_without_item_does_not_change_any_item_state(tmp_path, monkeypatch):
    """A finding with no --item records the finding but transitions no item."""
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_finding(_add_namespace(item=None))
    assert rc == 0

    state = materialize(HuntStore())
    assert state.items["web-sql-injection"]["state"] == "open"
    assert len(state.findings) == 1


# ---------------------------------------------------------------------------
# Required core fields (Qodo #6): add must not persist a finding with a
# missing location/class/severity/evidence.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "field, flag",
    [
        ("location", "--location"),
        ("vuln_class", "--class"),
        ("severity", "--severity"),
        ("evidence", "--evidence"),
    ],
)
def test_add_requires_core_fields(tmp_path, monkeypatch, field, flag):
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    with pytest.raises(AppsecError) as excinfo:
        cmd_finding(_add_namespace(**{field: None}))

    assert flag in excinfo.value.remediation
    # And the rejected add must not have appended anything.
    assert materialize(HuntStore()).findings == []


def test_add_with_all_core_fields_still_succeeds(tmp_path, monkeypatch):
    """The happy path (all four core fields present) is unaffected."""
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_finding(_add_namespace())
    assert rc == 0

    state = materialize(HuntStore())
    assert len(state.findings) == 1
