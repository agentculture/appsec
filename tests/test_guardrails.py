"""Tests for the boundary guardrail: appsec is a guide/state-keeper, never a
scanner or exploit engine (t14).

Two independent acceptance criteria:

1. Nothing under the shipped ``appsec/`` package shells out or executes code
   to discover bugs — enforced by scanning the REAL package source with
   :func:`scan_source_for_execution`.
2. Finding/report renderers never emit a field that would imply appsec ran
   an exploit or a raw scanner — enforced by :func:`assert_clean` against the
   REAL ``Finding.to_dict()`` / ``build_report`` output, and against payloads
   that deliberately smuggle a forbidden field in (top-level and nested).
"""

from __future__ import annotations

import pathlib

import pytest

import appsec
from appsec.cli._errors import AppsecError
from appsec.hunt import events as ev
from appsec.hunt.findings import Finding
from appsec.hunt.guardrails import (
    FORBIDDEN_OUTPUT_FIELDS,
    SCAN_EXEC_PATTERNS,
    assert_clean,
    scan_source_for_execution,
)
from appsec.hunt.report import build_report
from appsec.hunt.state import reduce


def _finding(**overrides) -> Finding:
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


def _state_with_a_finding():
    finding = _finding()
    events = [
        ev.scope_set({"project_type": "backend", "languages": ["python"]}),
        ev.item_added(
            item_id="i1",
            vuln_class="A03:2021-Injection / CWE-89",
            cwe="CWE-89",
            title="item i1",
            where_to_look="somewhere",
            priority=1,
            severity="High",
            state="open",
        ),
        ev.item_state_changed(item_id="i1", state="finding"),
        ev.finding_recorded(finding.to_dict()),
    ]
    return reduce(events), finding


# --- FORBIDDEN_OUTPUT_FIELDS -------------------------------------------------


def test_forbidden_output_fields_is_a_frozenset():
    assert isinstance(FORBIDDEN_OUTPUT_FIELDS, frozenset)


def test_forbidden_output_fields_contains_expected_names():
    expected = {
        "exploit",
        "exploit_output",
        "payload_executed",
        "scanner_verdict",
        "raw_scan_output",
        "shell_output",
        "exit_code_of_scan",
    }
    assert expected <= FORBIDDEN_OUTPUT_FIELDS


# --- acceptance 2: assert_clean ----------------------------------------------


def test_assert_clean_does_not_raise_on_a_real_finding_to_dict():
    finding = _finding()
    assert_clean(finding.to_dict())  # must not raise


def test_assert_clean_does_not_raise_on_a_real_build_report():
    state, _ = _state_with_a_finding()
    report = build_report(state)
    assert_clean(report)  # must not raise


def test_assert_clean_raises_on_top_level_forbidden_field():
    with pytest.raises(AppsecError):
        assert_clean({"exploit": "rm -rf /"})


def test_assert_clean_raises_on_nested_forbidden_field():
    with pytest.raises(AppsecError):
        assert_clean({"result": {"scanner_verdict": 1}})


def test_assert_clean_raises_on_forbidden_field_inside_a_list():
    with pytest.raises(AppsecError):
        assert_clean({"items": [{"ok": True}, {"payload_executed": True}]})


@pytest.mark.parametrize("field_name", sorted(FORBIDDEN_OUTPUT_FIELDS))
def test_assert_clean_raises_on_every_forbidden_field_individually(field_name):
    with pytest.raises(AppsecError):
        assert_clean({field_name: "anything"})


def test_assert_clean_allows_a_clean_nested_payload():
    payload = {
        "scope": {"project_type": "backend"},
        "findings": [{"id": "abc123", "severity": "High", "status": "open"}],
        "coverage": {"total_items": 1, "examined_ratio": 1.0},
    }
    assert_clean(payload)  # must not raise


def test_assert_clean_returns_none_on_success():
    assert assert_clean({"fine": "value"}) is None


# --- SCAN_EXEC_PATTERNS / scan_source_for_execution --------------------------


def _write(tmp_path, relpath: str, content: str) -> pathlib.Path:
    path = tmp_path / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_scan_exec_patterns_is_a_nonempty_collection():
    assert len(SCAN_EXEC_PATTERNS) > 0


def test_scan_source_for_execution_flags_subprocess_usage(tmp_path):
    _write(tmp_path, "bad.py", "import subprocess\nsubprocess.run(['ls'])\n")

    offenses = scan_source_for_execution(tmp_path)

    assert len(offenses) >= 1
    paths = [str(p) for p, _lineno, _snippet in offenses]
    assert any("bad.py" in p for p in paths)


def test_scan_source_for_execution_flags_os_system(tmp_path):
    _write(tmp_path, "bad.py", "import os\nos.system('ls')\n")

    offenses = scan_source_for_execution(tmp_path)

    assert len(offenses) >= 1


def test_scan_source_for_execution_flags_os_popen(tmp_path):
    _write(tmp_path, "bad.py", "import os\nos.popen('ls')\n")

    offenses = scan_source_for_execution(tmp_path)

    assert len(offenses) >= 1


def test_scan_source_for_execution_flags_os_exec_family(tmp_path):
    _write(tmp_path, "bad.py", "import os\nos.execv('/bin/ls', [])\n")

    offenses = scan_source_for_execution(tmp_path)

    assert len(offenses) >= 1


def test_scan_source_for_execution_flags_eval(tmp_path):
    _write(tmp_path, "bad.py", "eval('1 + 1')\n")

    offenses = scan_source_for_execution(tmp_path)

    assert len(offenses) >= 1


def test_scan_source_for_execution_flags_exec(tmp_path):
    _write(tmp_path, "bad.py", "exec('print(1)')\n")

    offenses = scan_source_for_execution(tmp_path)

    assert len(offenses) >= 1


@pytest.mark.parametrize(
    "tool_invocation",
    [
        "subprocess.run(['semgrep', '--config', 'auto', '.'])",
        "subprocess.run(['trivy', 'image', 'app'])",
        "subprocess.run(['codeql', 'database', 'analyze'])",
        "subprocess.run(['bandit', '-r', 'src'])",
        "subprocess.run(['nmap', '-sV', target])",
        "subprocess.run(['sqlmap', '-u', url])",
    ],
)
def test_scan_source_for_execution_flags_known_scanner_invocations(tmp_path, tool_invocation):
    _write(tmp_path, "bad.py", f"import subprocess\n{tool_invocation}\n")

    offenses = scan_source_for_execution(tmp_path)

    assert len(offenses) >= 1


def test_scan_source_for_execution_returns_path_lineno_snippet_tuples(tmp_path):
    _write(tmp_path, "bad.py", "x = 1\nos.system('ls')\n")

    offenses = scan_source_for_execution(tmp_path)

    assert len(offenses) == 1
    path, lineno, snippet = offenses[0]
    assert str(path).endswith("bad.py")
    assert lineno == 2
    assert "os.system" in snippet


def test_scan_source_for_execution_is_clean_on_benign_source(tmp_path):
    _write(
        tmp_path,
        "good.py",
        "def add(a, b):\n    return a + b\n",
    )

    offenses = scan_source_for_execution(tmp_path)

    assert offenses == []


def test_scan_source_for_execution_does_not_false_positive_on_substring_words(tmp_path):
    # "unmapped" contains "nmap" as a raw substring but is not an invocation
    # of the nmap scanner — word-boundary matching must not flag it.
    _write(
        tmp_path,
        "good.py",
        "def resolve(project_type):\n"
        "    # augment a known one, or an unmapped project_type\n"
        "    unmapped = True\n"
        "    return unmapped\n",
    )

    offenses = scan_source_for_execution(tmp_path)

    assert offenses == []


def test_scan_source_for_execution_does_not_false_positive_on_literal_eval(tmp_path):
    # ast.literal_eval is a SAFE parse of a literal, not code execution.
    _write(
        tmp_path,
        "good.py",
        "import ast\n\n\ndef parse(text):\n    return ast.literal_eval(text)\n",
    )

    offenses = scan_source_for_execution(tmp_path)

    assert offenses == []


def test_scan_source_for_execution_skips_tests_directory(tmp_path):
    _write(tmp_path, "tests/bad.py", "os.system('ls')\n")

    offenses = scan_source_for_execution(tmp_path)

    assert offenses == []


def test_scan_source_for_execution_skips_its_own_guardrails_module(tmp_path):
    # The guardrails module's own source necessarily contains the pattern
    # vocabulary (the words "subprocess", "eval(", "nmap", etc.) — it must
    # not flag itself.
    _write(tmp_path, "guardrails.py", "subprocess.run(['nmap'])\neval('1')\n")

    offenses = scan_source_for_execution(tmp_path)

    assert offenses == []


def test_scan_source_for_execution_only_looks_at_python_files(tmp_path):
    _write(tmp_path, "notes.txt", "subprocess.run(['nmap'])\neval('1')\n")

    offenses = scan_source_for_execution(tmp_path)

    assert offenses == []


# --- acceptance 1: the REAL shipped package never shells out ---------------


def test_the_real_appsec_package_never_shells_out_or_executes_code():
    package_dir = pathlib.Path(appsec.__file__).parent

    offenses = scan_source_for_execution(package_dir)

    assert offenses == [], f"appsec package must never shell out / eval / exec: {offenses}"


def test_the_real_guardrails_module_itself_is_part_of_the_scanned_tree():
    # Sanity: guardrails.py really is inside the scanned package dir (i.e.
    # the previous "empty" result isn't just because the file is elsewhere).
    package_dir = pathlib.Path(appsec.__file__).parent
    assert (package_dir / "hunt" / "guardrails.py").exists()
