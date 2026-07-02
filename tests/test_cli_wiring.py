"""Integration tests for the CLI chassis wiring (task t15).

These pin the contract that every shipped hunt verb is reachable through the
single ``appsec`` entry point (both the console script's ``main()`` and
``python -m appsec``), inherits the chassis' ``AppsecError`` exit-code policy
and its ``--json`` error-rendering hint, and that the retired ``explain`` /
``whoami`` placeholders are now unknown verbs — without breaking ``--version``
or the no-arg help.

The verbs' own behavioural coverage lives in ``tests/test_scope_cmd.py``,
``tests/test_status_cmd.py``, ``tests/test_finding_cmd.py``,
``tests/test_report_cmd.py`` and ``tests/test_learn.py``; here we only assert
the wiring.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from appsec import __version__
from appsec.cli import main

# A fully-specified agent-mode scope: passing ``--project-type`` short-circuits
# all prompting, so this runs non-interactively under pytest.
_SCOPE_ARGV = [
    "scope",
    "--project-type",
    "backend",
    "--language",
    "python",
    "--surface",
    "internet-facing",
    "--use-case",
    "x",
    "--targeted-system",
    "y",
]


def _run(argv: list[str]) -> int:
    """Run ``main`` and normalise an argparse ``SystemExit`` to its exit code.

    Argparse's structured error path (unknown verb, stray global flag) raises
    ``SystemExit(code)`` from ``parse_args``; the handler error path instead
    *returns* the code. Both are the chassis' exit-code policy, so collapse
    them to a single int for uniform assertions.
    """
    try:
        return main(argv)
    except SystemExit as exc:  # argparse error path
        return int(exc.code or 0)


# --- happy path: every new verb reachable + persists / reads .appsec/ --------


def test_learn_is_reachable() -> None:
    assert main(["learn"]) == 0


def test_scope_then_status_resume_next(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)

    assert main(_SCOPE_ARGV) == 0
    # scope initialises the on-disk hunt under the cwd.
    assert (tmp_path / ".appsec").is_dir()
    capsys.readouterr()  # drain scope output

    # status is a pure read; resume + the `next` alias reach the same store.
    assert main(["status"]) == 0
    assert "items:" in capsys.readouterr().out

    assert main(["next"]) == 0
    capsys.readouterr()

    assert main(["resume"]) == 0
    assert "Resuming hunt" in capsys.readouterr().out


def test_finding_reachable_after_scope(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(_SCOPE_ARGV) == 0
    capsys.readouterr()
    # `finding` defaults to the list subaction; reaching it proves it's wired.
    assert main(["finding"]) == 0


def test_report_reachable_after_scope(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(_SCOPE_ARGV) == 0
    capsys.readouterr()
    assert main(["report", "--out", str(tmp_path / "out.md")]) == 0
    assert (tmp_path / "out.md").exists()


# --- error routing: AppsecError exit codes + the --json hint -----------------


def test_status_without_hunt_is_user_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    rc = _run(["status"])
    assert rc == 1  # EXIT_USER_ERROR
    err = capsys.readouterr().err
    assert err.startswith("error:")


def test_json_hint_reaches_error_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    rc = _run(["--json", "status"])
    assert rc == 1
    err = capsys.readouterr().err.strip()
    payload = json.loads(err)  # proves the --json hint reached the error path
    assert payload["code"] == 1
    assert payload["message"]


# --- python -m appsec (module entry point) -----------------------------------


def test_python_dash_m_learn_exits_zero() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "appsec", "learn"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0


# --- placeholders retired without breaking --version / no-arg help -----------


def test_version_flag_still_works(capsys: pytest.CaptureFixture[str]) -> None:
    rc = _run(["--version"])
    assert rc == 0
    assert __version__ in capsys.readouterr().out


def test_no_args_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: appsec" in capsys.readouterr().out


@pytest.mark.parametrize("verb", ["whoami", "explain"])
def test_retired_verbs_are_unknown(
    verb: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = _run([verb])
    assert rc == 1
    assert "error:" in capsys.readouterr().err
