"""Tests for the dual-operator render layer over :mod:`appsec.cli._output`."""

from __future__ import annotations

import json

import pytest

from appsec.cli._render import render

# A representative hunt payload: what a later hunt verb (t10-t13) would build.
PAYLOAD = {
    "hunt": "sql-injection",
    "target": "app.py",
    "findings": [
        {"file": "app.py", "line": 42, "rule": "SQLI-001", "severity": "high"},
        {"file": "app.py", "line": 108, "rule": "SQLI-002", "severity": "medium"},
    ],
    "summary": {"total": 2, "high": 1, "medium": 1},
}


def _human(payload: dict) -> str:
    summary = payload["summary"]
    return f"hunt {payload['hunt']}: {summary['total']} finding(s) in {payload['target']}"


def test_json_mode_emits_pure_json_to_stdout_only(
    capsys: pytest.CaptureFixture[str],
) -> None:
    render(PAYLOAD, json_mode=True, human=_human, diagnostics=["2 findings scanned"])
    captured = capsys.readouterr()

    assert json.loads(captured.out) == PAYLOAD
    assert _human(PAYLOAD) not in captured.out
    assert "2 findings scanned" not in captured.out


def test_json_mode_sends_diagnostics_to_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    render(PAYLOAD, json_mode=True, human=_human, diagnostics=["2 findings scanned"])
    captured = capsys.readouterr()

    # stdout stays pure, parseable JSON ...
    assert json.loads(captured.out) == PAYLOAD
    # ... while the diagnostic text lands on stderr, not stdout.
    assert "2 findings scanned" in captured.err
    assert "2 findings scanned" not in captured.out


def test_human_mode_emits_prose_to_stdout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    render(PAYLOAD, json_mode=False, human=_human, diagnostics=["2 findings scanned"])
    captured = capsys.readouterr()

    assert _human(PAYLOAD) in captured.out
    with pytest.raises(json.JSONDecodeError):
        json.loads(captured.out)


def test_human_mode_sends_diagnostics_to_stderr_not_stdout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    render(
        PAYLOAD,
        json_mode=False,
        human=_human,
        diagnostics=["2 findings scanned", "hint: review high severity first"],
    )
    captured = capsys.readouterr()

    assert "2 findings scanned" in captured.err
    assert "hint: review high severity first" in captured.err
    assert "2 findings scanned" not in captured.out
    assert "hint: review high severity first" not in captured.out


def test_render_without_diagnostics_writes_nothing_to_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    render(PAYLOAD, json_mode=True, human=_human)
    captured = capsys.readouterr()

    assert captured.err == ""
    assert json.loads(captured.out) == PAYLOAD


def test_json_mode_stable_keys_byte_identical_across_renders(
    capsys: pytest.CaptureFixture[str],
) -> None:
    render(PAYLOAD, json_mode=True, human=_human)
    first = capsys.readouterr().out

    render(PAYLOAD, json_mode=True, human=_human)
    second = capsys.readouterr().out

    assert first == second
    assert list(json.loads(first).keys()) == list(PAYLOAD.keys())
