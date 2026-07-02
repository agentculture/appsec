"""Tests for the placeholder CLI verbs (explain / whoami).

appsec is greenfield — these verbs are honest stubs. The tests pin the
contract: each verb exits 0, prints a 'not yet implemented' signal, and
honours --json with a structured payload.

``learn`` is no longer a placeholder stub — see ``tests/test_learn.py`` for
its real coverage (threat-model framing + next actions, and the
``--scaffold`` template/SKILL.md scaffolding).
"""

from __future__ import annotations

import json

import pytest

from appsec.cli import main


def test_explain_exits_zero_and_signals_greenfield(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(["explain"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "appsec" in out
    assert "not yet implemented" in out.lower()


def test_explain_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["explain", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verb"] == "explain"
    assert payload["status"] == "greenfield"


def test_whoami_exits_zero_and_signals_greenfield(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(["whoami"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "appsec" in out
    assert "not yet implemented" in out.lower()


def test_whoami_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["whoami", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verb"] == "whoami"
    assert payload["status"] == "greenfield"
