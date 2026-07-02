"""Tests for the ``appsec report`` + ``appsec resume`` verbs (t13).

``report`` exports the current hunt (scope, findings, coverage) to a
markdown artifact (plus a sibling ``.json``) via
:func:`~appsec.hunt.report.export_report`, and prints a short summary.
``resume`` re-reads the hunt from disk and prints the EXACT current
checklist state — open, in-progress, checked, finding, and skipped items,
plus every recorded finding — so an operator returning to a hunt sees
precisely what was checked, what's open, and what to do next.

Both are pure reads: neither appends to the hunt log, and both raise
:class:`AppsecError` when no hunt has been started yet.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from appsec.cli._commands.report import cmd_report, cmd_resume, register
from appsec.cli._errors import AppsecError
from appsec.hunt import events as ev
from appsec.hunt.state import materialize
from appsec.hunt.store import DEFAULT_STORE_PATH, HuntStore


def _namespace(**overrides: object) -> argparse.Namespace:
    base: dict[str, object] = {"json": False}
    base.update(overrides)
    return argparse.Namespace(**base)


def _seed_hunt(store: HuntStore) -> dict[str, object]:
    """Seed a realistic mid-hunt: 5 items spread across every state.

    ``i1`` -> finding (with a recorded Finding), ``i2`` -> cleared,
    ``i3`` -> in_progress, ``i4`` -> skipped (with a reason), ``i5`` ->
    left open. Returns the recorded finding dict for convenience.
    """
    store.append(
        ev.scope_set({"project_type": "api", "languages": ["python"], "surface": "internet-facing"})
    )
    store.append(
        ev.item_added(
            item_id="i1",
            vuln_class="A03:2021-Injection",
            cwe="CWE-89",
            title="SQL injection in query builder",
            where_to_look="db layer",
            priority=1,
            severity="Critical",
            state="open",
        )
    )
    store.append(
        ev.item_added(
            item_id="i2",
            vuln_class="A01:2021-Broken Access Control",
            cwe="CWE-284",
            title="Missing authz check",
            where_to_look="middleware",
            priority=2,
            severity="High",
            state="open",
        )
    )
    store.append(
        ev.item_added(
            item_id="i3",
            vuln_class="A03:2021-Injection",
            cwe="CWE-79",
            title="Reflected XSS in search",
            where_to_look="templates",
            priority=3,
            severity="High",
            state="open",
        )
    )
    store.append(
        ev.item_added(
            item_id="i4",
            vuln_class="A05:2021-Security Misconfiguration",
            cwe="CWE-16",
            title="Verbose error pages",
            where_to_look="config",
            priority=4,
            severity="Low",
            state="open",
        )
    )
    store.append(
        ev.item_added(
            item_id="i5",
            vuln_class="A08:2021-Software and Data Integrity Failures",
            cwe="CWE-502",
            title="Unsafe deserialization",
            where_to_look="cache layer",
            priority=5,
            severity="High",
            state="open",
        )
    )

    finding = {
        "id": "f1",
        "location": "app/db.py:42",
        "vuln_class": "A03:2021-Injection",
        "cwe": "CWE-89",
        "severity": "Critical",
        "evidence": "string-formatted SQL",
        "status": "confirmed",
        "item_id": "i1",
    }
    store.append(ev.item_state_changed(item_id="i1", state="finding"))
    store.append(ev.finding_recorded(finding))
    store.append(ev.item_state_changed(item_id="i2", state="cleared"))
    store.append(ev.item_state_changed(item_id="i3", state="in_progress"))
    store.append(
        ev.item_state_changed(item_id="i4", state="skipped", reason="out of scope for this pass")
    )
    # i5 is left "open" — untouched.
    return finding


# ---------------------------------------------------------------------------
# Acceptance criterion 1: report writes the artifact; resume shows exact
# seeded open/checked/finding/skipped state.
# ---------------------------------------------------------------------------


def test_report_writes_artifact_containing_findings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    store = HuntStore()
    finding = _seed_hunt(store)

    rc = cmd_report(_namespace(out="r.md", json=True))
    assert rc == 0

    report_path = tmp_path / "r.md"
    assert report_path.is_file()
    content = report_path.read_text(encoding="utf-8")
    assert finding["location"] in content
    assert finding["vuln_class"] in content

    payload = json.loads(capsys.readouterr().out)
    assert payload["path"] == "r.md"
    assert payload["finding_count"] == 1
    assert payload["examined_ratio"] == pytest.approx(2 / 5)

    # a sibling .json is also written (t8 export_report behavior).
    assert (tmp_path / "r.json").is_file()


def test_resume_shows_exact_seeded_open_checked_finding_skipped_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    store = HuntStore()
    finding = _seed_hunt(store)

    rc = cmd_resume(_namespace(json=True))
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)

    assert {item["id"] for item in payload["open"]} == {"i5"}
    assert {item["id"] for item in payload["in_progress"]} == {"i3"}
    # checked() == cleared|finding, per the t4 HuntState contract.
    assert {item["id"] for item in payload["checked"]} == {"i1", "i2"}
    assert {item["id"] for item in payload["finding"]} == {"i1"}
    assert {item["id"] for item in payload["skipped"]} == {"i4"}

    skipped_i4 = next(item for item in payload["skipped"] if item["id"] == "i4")
    assert skipped_i4["reason"] == "out of scope for this pass"

    assert payload["findings"] == [finding]


def test_report_and_resume_no_hunt_raises_appsec_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)

    with pytest.raises(AppsecError) as excinfo:
        cmd_report(_namespace(out="r.md", json=True))
    assert excinfo.value.code == 1
    assert "no active hunt" in excinfo.value.message

    with pytest.raises(AppsecError) as excinfo:
        cmd_resume(_namespace(json=True))
    assert excinfo.value.code == 1
    assert "no active hunt" in excinfo.value.message


# ---------------------------------------------------------------------------
# Acceptance criterion 2: resume after quitting mid-hunt restores IDENTICAL
# item states + findings, and never mutates the on-disk log.
# ---------------------------------------------------------------------------


def test_resume_does_not_mutate_store_and_matches_seeded_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    store = HuntStore()
    _seed_hunt(store)

    expected_state = materialize(HuntStore())

    hunt_file = tmp_path / DEFAULT_STORE_PATH
    before_stat = hunt_file.stat()
    before_lines = hunt_file.read_text(encoding="utf-8").splitlines()

    rc = cmd_resume(_namespace(json=True))
    assert rc == 0

    after_stat = hunt_file.stat()
    after_lines = hunt_file.read_text(encoding="utf-8").splitlines()
    assert after_stat.st_size == before_stat.st_size
    assert after_lines == before_lines

    payload = json.loads(capsys.readouterr().out)

    all_returned_items = (
        payload["open"] + payload["in_progress"] + payload["checked"] + payload["skipped"]
    )
    by_id = {item["id"]: item for item in all_returned_items}
    assert set(by_id) == set(expected_state.items)
    for item_id, expected_item in expected_state.items.items():
        assert by_id[item_id]["state"] == expected_item["state"]
        if "reason" in expected_item:
            assert by_id[item_id]["reason"] == expected_item["reason"]

    assert payload["findings"] == expected_state.findings


def test_calling_resume_twice_yields_identical_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    cmd_resume(_namespace(json=True))
    first = capsys.readouterr().out
    cmd_resume(_namespace(json=True))
    second = capsys.readouterr().out

    assert first == second


# ---------------------------------------------------------------------------
# Human-readable rendering + defaults.
# ---------------------------------------------------------------------------


def test_report_default_out_path_is_appsec_report_md(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_report(_namespace(json=True))
    assert rc == 0
    assert (tmp_path / "appsec-report.md").is_file()


def test_report_human_output_mentions_path_and_counts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_report(_namespace(out="r.md", json=False))
    assert rc == 0

    out = capsys.readouterr().out
    assert "r.md" in out
    assert "1 finding" in out


def test_resume_human_output_lists_open_and_skipped_with_reason(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    _seed_hunt(HuntStore())

    rc = cmd_resume(_namespace(json=False))
    assert rc == 0

    out = capsys.readouterr().out
    assert "i5" in out
    assert "i4" in out
    assert "out of scope for this pass" in out


# ---------------------------------------------------------------------------
# Registration: one module wires up TWO subparsers.
# ---------------------------------------------------------------------------


def test_register_adds_report_parser_with_out_and_json() -> None:
    parser = argparse.ArgumentParser(prog="appsec")
    sub = parser.add_subparsers(dest="command")

    register(sub)

    args = parser.parse_args(["report", "--out", "r.md", "--json"])
    assert args.command == "report"
    assert args.out == "r.md"
    assert args.json is True
    assert args.func is cmd_report


def test_register_report_defaults_out_to_none_and_json_to_false() -> None:
    parser = argparse.ArgumentParser(prog="appsec")
    sub = parser.add_subparsers(dest="command")

    register(sub)

    args = parser.parse_args(["report"])
    assert args.out is None
    assert args.json is False
    assert args.func is cmd_report


def test_register_adds_resume_parser_with_json() -> None:
    parser = argparse.ArgumentParser(prog="appsec")
    sub = parser.add_subparsers(dest="command")

    register(sub)

    args = parser.parse_args(["resume", "--json"])
    assert args.command == "resume"
    assert args.json is True
    assert args.func is cmd_resume


def test_register_resume_works_without_json_flag() -> None:
    parser = argparse.ArgumentParser(prog="appsec")
    sub = parser.add_subparsers(dest="command")

    register(sub)

    args = parser.parse_args(["resume"])
    assert args.json is False
    assert args.func is cmd_resume
