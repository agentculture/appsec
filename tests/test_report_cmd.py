"""Tests for the ``appsec report`` verb (t13; resume split out — Qodo #1).

``report`` exports the current hunt (scope, findings, coverage) to a
markdown artifact (plus a sibling ``.json``) via
:func:`~appsec.hunt.report.export_report`, and prints a short summary.

It is a pure read: it never appends to the hunt log, and it raises
:class:`AppsecError` when no hunt has been started yet.

The sibling read-only verb, ``resume``, now lives in its own module —
see ``tests/test_resume_cmd.py``.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from appsec.cli._commands.report import cmd_report, register
from appsec.cli._errors import AppsecError
from appsec.hunt import events as ev
from appsec.hunt.store import HuntStore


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
# Acceptance criterion: report writes the artifact reflecting seeded state.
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


def test_report_no_hunt_raises_appsec_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)

    with pytest.raises(AppsecError) as excinfo:
        cmd_report(_namespace(out="r.md", json=True))
    assert excinfo.value.code == 1
    assert "no active hunt" in excinfo.value.message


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


# ---------------------------------------------------------------------------
# Registration: this module now wires up ONLY the "report" subparser
# (resume was extracted into appsec/cli/_commands/resume.py — Qodo #1).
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


def test_register_does_not_add_a_resume_subparser() -> None:
    """resume now lives in appsec.cli._commands.resume, not here."""
    parser = argparse.ArgumentParser(prog="appsec")
    sub = parser.add_subparsers(dest="command")

    register(sub)

    with pytest.raises(SystemExit):
        parser.parse_args(["resume"])
