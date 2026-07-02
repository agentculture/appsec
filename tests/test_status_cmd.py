"""Tests for the ``appsec status`` verb (t11) — read-only next-move.

``status`` re-reads the hunt from disk and reports coverage + the
recommended next item, WITHOUT appending any event — it mirrors devague's
own read-only ``status`` verb. These tests pin three things:

1. It reports coverage and names the recommended next item, and never
   writes to the hunt log (the on-disk event file is byte-for-byte
   unchanged after the call).
2. Its exit code and ``--json`` payload are stable: calling it twice with
   no intervening state change yields byte-identical stdout, and calling
   it with no hunt present raises :class:`AppsecError`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from appsec.cli._commands.status import cmd_status, register
from appsec.cli._errors import AppsecError
from appsec.hunt import events as ev
from appsec.hunt.store import DEFAULT_STORE_PATH, HuntStore


def _namespace(**overrides: object) -> argparse.Namespace:
    base = {"json": False}
    base.update(overrides)
    return argparse.Namespace(**base)


def _seed_hunt(store: HuntStore) -> None:
    """Seed a small hunt: one scope + three items across a couple of states."""
    store.append(ev.scope_set({"project_type": "backend", "languages": ["python"]}))
    store.append(
        ev.item_added(
            item_id="i1",
            vuln_class="injection",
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
            vuln_class="xss",
            cwe="CWE-79",
            title="Reflected XSS in search",
            where_to_look="templates",
            priority=2,
            severity="High",
            state="open",
        )
    )
    store.append(
        ev.item_added(
            item_id="i3",
            vuln_class="xss",
            cwe="CWE-79",
            title="Stored XSS in comments",
            where_to_look="templates",
            priority=3,
            severity="High",
            state="open",
        )
    )
    store.append(ev.item_state_changed(item_id="i3", state="cleared"))


# ---------------------------------------------------------------------------
# Acceptance criterion 1: reports coverage + next, appends nothing.
# ---------------------------------------------------------------------------


def test_status_reports_coverage_and_next_without_appending(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    store = HuntStore()
    _seed_hunt(store)

    hunt_file = tmp_path / DEFAULT_STORE_PATH
    assert hunt_file.is_file()
    before_stat = hunt_file.stat()
    before_lines = hunt_file.read_text(encoding="utf-8").splitlines()

    rc = cmd_status(_namespace(json=True))
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert "coverage" in payload
    assert payload["coverage"]["total_items"] == 3
    assert payload["coverage"]["by_state"]["open"] == 2
    assert payload["coverage"]["by_state"]["cleared"] == 1

    assert "next" in payload
    # i1 has the lowest priority among the still-open items.
    assert payload["next"]["id"] == "i1"

    after_stat = hunt_file.stat()
    after_lines = hunt_file.read_text(encoding="utf-8").splitlines()

    # No event was appended: byte size and line count are unchanged.
    assert after_stat.st_size == before_stat.st_size
    assert after_lines == before_lines
    assert len(after_lines) == 5  # scope_set + 3 item_added + 1 item_state_changed


def test_status_names_recommended_next_item_in_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    store = HuntStore()
    _seed_hunt(store)

    rc = cmd_status(_namespace(json=False))
    assert rc == 0

    out = capsys.readouterr().out
    assert "i1" in out


# ---------------------------------------------------------------------------
# Acceptance criterion 2: stable rc/payload; no-hunt raises AppsecError.
# ---------------------------------------------------------------------------


def test_status_json_output_is_identical_across_repeated_calls(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    store = HuntStore()
    _seed_hunt(store)

    rc1 = cmd_status(_namespace(json=True))
    first = capsys.readouterr().out
    rc2 = cmd_status(_namespace(json=True))
    second = capsys.readouterr().out

    assert rc1 == rc2 == 0
    assert first == second


def test_status_raises_when_no_hunt_present(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)

    with pytest.raises(AppsecError) as excinfo:
        cmd_status(_namespace(json=True))

    assert excinfo.value.code == 1
    assert "no active hunt" in excinfo.value.message


def test_status_no_hunt_raises_even_in_human_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)

    with pytest.raises(AppsecError):
        cmd_status(_namespace(json=False))


# ---------------------------------------------------------------------------
# Registration: the verb wires up under "status" (and optionally "next").
# ---------------------------------------------------------------------------


def test_register_adds_status_parser_with_json_flag_and_func() -> None:
    parser = argparse.ArgumentParser(prog="appsec")
    sub = parser.add_subparsers(dest="command")

    register(sub)

    args = parser.parse_args(["status", "--json"])
    assert args.command == "status"
    assert args.json is True
    assert args.func is cmd_status


def test_register_status_works_without_json_flag() -> None:
    parser = argparse.ArgumentParser(prog="appsec")
    sub = parser.add_subparsers(dest="command")

    register(sub)

    args = parser.parse_args(["status"])
    assert args.json is False
    assert args.func is cmd_status
