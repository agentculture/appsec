"""Tests for the ``appsec scope`` verb (t10).

``scope`` interrogates the target across the fixed scope dimensions
(project type, languages, surface, use case, targeted system, optional
explicit domains) and invokes :func:`appsec.hunt.scope.apply_scope`,
persisting the derived, prioritized checklist to the hunt store.

Two modes:

- **agent mode**: every dimension arrives as a flag; when ``--project-type``
  is present the verb never prompts (so tests never block on stdin).
- **human mode**: interactive prompting when a dimension is missing and
  stdin is a TTY — not exercised here directly (that would require faking a
  TTY), but the non-interactive fallback (no project-type, stdin not a TTY)
  is covered, since that's exactly what a pytest run looks like.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from appsec.cli._commands.scope import cmd_scope
from appsec.cli._errors import AppsecError
from appsec.hunt.state import materialize
from appsec.hunt.store import HuntStore


def _namespace(**overrides: object) -> argparse.Namespace:
    base = {
        "project_type": None,
        "language": None,
        "surface": None,
        "use_case": None,
        "targeted_system": None,
        "domain": None,
        "json": False,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def _agent_args(**overrides: object) -> argparse.Namespace:
    base = {
        "project_type": "backend",
        "language": ["python"],
        "surface": "internet-facing",
        "use_case": "internal admin dashboard",
        "targeted_system": "billing-service",
        "domain": None,
        "json": True,
    }
    base.update(overrides)
    return _namespace(**base)


# ---------------------------------------------------------------------------
# Acceptance criterion 1: agent mode persists scope + checklist; works from
# a repo with no prior hunt; both --json and human output are readable.
# ---------------------------------------------------------------------------


def test_scope_agent_mode_initializes_hunt_and_persists_checklist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert not (tmp_path / ".appsec").exists()

    args = _agent_args(json=True)
    rc = cmd_scope(args)
    assert rc == 0

    hunt_file = tmp_path / ".appsec" / "hunt.jsonl"
    assert hunt_file.is_file()

    state = materialize(HuntStore())
    assert state.scope is not None
    assert state.scope["project_type"] == "backend"
    assert state.scope["languages"] == ["python"]
    assert state.items  # checklist items were added


def test_scope_agent_mode_json_output_is_parseable_and_ordered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    args = _agent_args(json=True)
    rc = cmd_scope(args)
    assert rc == 0

    out = capsys.readouterr().out
    payload = json.loads(out)

    assert payload["verb"] == "scope"
    assert payload["scope"]["project_type"] == "backend"

    checklist = payload["checklist"]
    assert isinstance(checklist, list) and checklist

    for item in checklist:
        assert set(("id", "title", "priority", "severity")) <= set(item)

    priorities = [item["priority"] for item in checklist]
    assert priorities == sorted(priorities)


def test_scope_human_mode_produces_readable_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    args = _agent_args(json=False)
    rc = cmd_scope(args)
    assert rc == 0

    captured = capsys.readouterr()
    out = captured.out

    # Not JSON: readable prose mentioning the scope and the checklist.
    with pytest.raises(json.JSONDecodeError):
        json.loads(out)

    assert "backend" in out
    assert "billing-service" in out
    assert "checklist" in out.lower()

    # Counts/hints are diagnostics on stderr, not mixed into stdout.
    err = captured.err
    assert "checklist item" in err.lower()


def test_scope_persists_across_separate_stores_pointed_at_same_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    cmd_scope(_agent_args(json=True))

    # A brand-new HuntStore() (default path) sees the same persisted state.
    state = materialize(HuntStore())
    assert state.scope["targeted_system"] == "billing-service"
    assert len(state.items) > 0


def test_scope_explicit_domain_override_is_forwarded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    args = _agent_args(project_type="mobile_app", domain=["cli_library"], json=True)
    rc = cmd_scope(args)
    assert rc == 0

    state = materialize(HuntStore())
    assert state.scope["domains"] == ["cli_library"]
    assert state.items  # cli_library domain resolved despite unknown project_type


# ---------------------------------------------------------------------------
# Acceptance criterion 2: checklist ordered by priority; unknown project_type
# (with no domain override) raises AppsecError, uncaught, for the chassis to
# render.
# ---------------------------------------------------------------------------


def test_scope_checklist_ordered_by_priority_ascending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)

    cmd_scope(_agent_args(project_type="cli", json=True))

    payload = json.loads(capsys.readouterr().out)
    priorities = [item["priority"] for item in payload["checklist"]]
    assert priorities == sorted(priorities)
    assert len(priorities) > 1  # meaningful ordering check


def test_scope_unknown_project_type_raises_appsec_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    args = _agent_args(project_type="mobile_app", domain=None)
    with pytest.raises(AppsecError):
        cmd_scope(args)

    # nothing was persisted: a bad scope must not partially write the hunt.
    assert materialize(HuntStore()).scope is None


def test_scope_missing_project_type_non_interactive_raises_appsec_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # No project_type and (under pytest) stdin is not a TTY: must not
    # block on input() and must surface a structured error instead.
    monkeypatch.chdir(tmp_path)

    args = _namespace(json=True)
    with pytest.raises(AppsecError):
        cmd_scope(args)


def test_scope_never_prompts_when_project_type_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Even if stdin *were* a TTY, supplying --project-type must short-circuit
    # all prompting. Force isatty() to True and confirm input() is never
    # called (it would raise since stdin is not readable under pytest).
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)

    def _boom(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("input() must not be called when --project-type is given")

    monkeypatch.setattr("builtins.input", _boom)

    args = _agent_args(json=True)
    rc = cmd_scope(args)
    assert rc == 0
