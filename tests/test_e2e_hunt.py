"""End-to-end hunt acceptance (task t16).

This is the final acceptance test: it drives the *real* ``appsec`` entry point
(``appsec.cli.main``) through a full, scripted vulnerability-hunt session and
proves the announcement's three pillars actually hold, end to end:

1. **Guidance** — ``learn`` orients an operator with threat-model framing and
   concrete next actions.
2. **Scoped, prioritized checklist** — ``scope`` derives a *target-specific*,
   priority-ordered checklist; a different target yields a materially different
   checklist.
3. **Durable JSONL state** — the hunt persists to ``.appsec/hunt.jsonl`` and a
   fresh ``resume`` (simulating "come back tomorrow") reproduces the exact same
   findings and item states. The before/after contrast: without appsec there is
   no record and no coverage; with it, there is.

Nothing here reaches into the hunt internals — every assertion goes through the
shipped CLI surface (``main(argv)`` + ``--json`` payloads on stdout), so a green
run is evidence the assembled product works, not just its parts.
"""

from __future__ import annotations

import json

import pytest

from appsec.cli import main

# --- fixed hunt inputs (kept identical across the session for stable ids) -----

_FINDING_LOCATION = "app/db.py:42"
_FINDING_CLASS = "A03:2021-Injection / CWE-89"

# Every checklist item summary the `scope` payload emits carries these keys.
_ITEM_KEYS = {"id", "title", "priority", "severity", "vuln_class", "cwe", "where_to_look"}


def _scope_argv(
    project_type: str,
    *,
    language: str = "python",
    surface: str = "internet-facing",
    use_case: str = "payments API",
    targeted_system: str = "acme-api",
) -> list[str]:
    """A fully-specified (agent-mode) ``scope`` argv — never prompts."""
    return [
        "scope",
        "--project-type",
        project_type,
        "--language",
        language,
        "--surface",
        surface,
        "--use-case",
        use_case,
        "--targeted-system",
        targeted_system,
        "--json",
    ]


def _finding_add_argv(item_id: str) -> list[str]:
    return [
        "finding",
        "add",
        "--location",
        _FINDING_LOCATION,
        "--class",
        _FINDING_CLASS,
        "--severity",
        "High",
        "--evidence",
        "string-formatted SQL",
        "--cwe",
        "CWE-89",
        "--item",
        item_id,
        "--json",
    ]


def _run(argv: list[str]) -> int:
    """Run ``main`` and normalize an argparse ``SystemExit`` to its exit code.

    Handler failures route through ``AppsecError`` and *return* the code;
    argparse-level errors raise ``SystemExit(code)``. Both are the chassis'
    exit-code policy, so collapse them to a single int for uniform assertions.
    """
    try:
        return main(argv)
    except SystemExit as exc:  # argparse error path
        return int(exc.code or 0)


def _run_ok_json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> dict:
    """Run ``argv`` (which must include ``--json``), assert exit 0, parse stdout.

    In JSON mode only the structured payload reaches stdout (diagnostics go to
    stderr), so stdout is exactly one JSON document.
    """
    rc = _run(argv)
    captured = capsys.readouterr()
    assert rc == 0, f"{argv} exited {rc}; stderr={captured.err!r}"
    return json.loads(captured.out)


# --- the full scripted session (acceptance criterion 1 + all three pillars) ---


def test_e2e_full_hunt_session(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """One real session: learn -> scope -> status -> finding -> status -> report -> resume."""
    monkeypatch.chdir(tmp_path)

    # -- learn: guidance pillar (threat-model framing + concrete next actions) --
    learn_payload = _run_ok_json(["learn", "--json"], capsys)
    framing = learn_payload["framing"]
    assert framing.strip(), "framing must be non-empty"
    assert "threat model" in framing.lower(), "framing must be threat-model oriented"
    next_actions = learn_payload["next_actions"]
    assert isinstance(next_actions, list) and len(next_actions) >= 2
    assert all(isinstance(a, str) and a.strip() for a in next_actions)
    actions_text = " ".join(next_actions).lower()
    assert "scope" in actions_text and "checklist" in actions_text, "actions must be actionable"

    # -- scope: derive + persist a prioritized, target-specific checklist --------
    scope_payload = _run_ok_json(_scope_argv("backend"), capsys)
    assert scope_payload["verb"] == "scope"
    checklist = scope_payload["checklist"]
    assert checklist, "checklist must be non-empty"
    priorities = [item["priority"] for item in checklist]
    assert priorities == sorted(priorities), "checklist must be sorted by ascending priority"
    for item in checklist:
        assert _ITEM_KEYS.issubset(item), f"item missing keys: {item}"
    backend_ids = {item["id"] for item in checklist}
    # scope initialised the durable on-disk hunt under the cwd.
    hunt_log = tmp_path / ".appsec" / "hunt.jsonl"
    assert hunt_log.exists(), "scope must persist the hunt to .appsec/hunt.jsonl"

    # -- status: read-only recommended next item; every item still open ----------
    status0 = _run_ok_json(["status", "--json"], capsys)
    assert status0["verb"] == "status"
    nxt = status0["next"]
    assert nxt is not None, "an open hunt must recommend a next item"
    assert nxt["state"] == "open"
    assert nxt["priority"] == min(priorities), "next must be the lowest-priority open item"
    assert nxt["id"] in backend_ids
    assert nxt["id"] in status0["recommended"]
    coverage0 = status0["coverage"]
    assert coverage0["total_items"] == len(checklist)
    assert coverage0["by_state"]["open"] == len(checklist), "every item must start open"
    assert coverage0["examined_ratio"] == 0.0
    open0 = coverage0["by_state"]["open"]
    finding0 = coverage0["by_state"]["finding"]
    ratio0 = coverage0["examined_ratio"]

    next_id = nxt["id"]

    # -- finding add: records a finding AND advances that item to state "finding" -
    add_payload = _run_ok_json(_finding_add_argv(next_id), capsys)
    recorded_finding = add_payload["finding"]
    assert recorded_finding["location"] == _FINDING_LOCATION
    assert recorded_finding["item_id"] == next_id

    # -- status again: coverage CHANGED — the worked item left the open pool ------
    status1 = _run_ok_json(["status", "--json"], capsys)
    coverage1 = status1["coverage"]
    assert coverage1["by_state"]["open"] == open0 - 1, "the worked item is no longer open"
    assert coverage1["by_state"]["finding"] == finding0 + 1, "finding state count went up"
    assert coverage1["examined_ratio"] > ratio0, "examined ratio increased"
    assert status1["next"] is None or status1["next"]["id"] != next_id

    # -- report: a markdown artifact naming the finding's location + class --------
    report_payload = _run_ok_json(["report", "--out", "report.md", "--json"], capsys)
    assert report_payload["finding_count"] == 1
    report_file = tmp_path / "report.md"
    assert report_file.exists(), "report --out must write the artifact"
    report_text = report_file.read_text(encoding="utf-8")
    assert _FINDING_LOCATION in report_text
    assert _FINDING_CLASS in report_text

    # -- resume: restores the exact state from the JSONL log ---------------------
    resume_payload = _run_ok_json(["resume", "--json"], capsys)
    finding_item_ids = {item["id"] for item in resume_payload["finding"]}
    assert next_id in finding_item_ids, "the worked item shows under `finding`"
    assert any(
        f["location"] == _FINDING_LOCATION and f["item_id"] == next_id
        for f in resume_payload["findings"]
    ), "the recorded finding shows under `findings`"
    assert next_id not in {item["id"] for item in resume_payload["open"]}

    # -- pillar 3 (durable): a FRESH resume reproduces the same findings + states -
    assert hunt_log.exists()
    resume_again = _run_ok_json(["resume", "--json"], capsys)
    assert resume_again["findings"] == resume_payload["findings"]
    assert {item["id"] for item in resume_again["finding"]} == finding_item_ids
    assert resume_again["coverage"]["by_state"] == coverage1["by_state"]

    # -- before/after contrast: a bare dir has no record, and status fails ------
    bare_dir = tmp_path / "bare"
    bare_dir.mkdir()
    monkeypatch.chdir(bare_dir)
    assert not (bare_dir / ".appsec").exists(), "a bare dir has no hunt record"
    rc = _run(["status"])
    captured = capsys.readouterr()
    assert rc != 0, "without a hunt, status must fail (no coverage to report)"
    assert captured.err.startswith("error:")
    assert "hint:" in captured.err
    # status is a pure read: even its failure created no record.
    assert not (bare_dir / ".appsec").exists()


# --- pillar 1 (guidance), isolated ------------------------------------------


def test_pillar_guidance_learn_frames_threat_model(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`learn` orients an operator: threat-model framing + concrete next actions."""
    payload = _run_ok_json(["learn", "--json"], capsys)
    assert "threat model" in payload["framing"].lower()
    assert payload["next_actions"], "there must be at least one concrete next action"

    # Human mode surfaces the same guidance as readable prose on stdout.
    assert main(["learn"]) == 0
    human_out = capsys.readouterr().out
    assert "threat model" in human_out.lower()
    assert "Next actions" in human_out


# --- pillar 2 (scoped, prioritized, target-specific checklist), isolated -----


def test_pillar_scoped_checklist_is_target_specific(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Two targets in two separate cwds yield two materially different checklists."""
    backend_dir = tmp_path / "backend"
    backend_dir.mkdir()
    cli_dir = tmp_path / "cli"
    cli_dir.mkdir()

    monkeypatch.chdir(backend_dir)
    backend_checklist = _run_ok_json(
        _scope_argv("backend", use_case="payments API", targeted_system="acme-api"),
        capsys,
    )["checklist"]
    assert backend_checklist
    backend_priorities = [item["priority"] for item in backend_checklist]
    assert backend_priorities == sorted(backend_priorities)
    backend_ids = {item["id"] for item in backend_checklist}

    monkeypatch.chdir(cli_dir)
    cli_checklist = _run_ok_json(
        _scope_argv("cli", surface="local", use_case="dev tool", targeted_system="acme-cli"),
        capsys,
    )["checklist"]
    assert cli_checklist
    cli_priorities = [item["priority"] for item in cli_checklist]
    assert cli_priorities == sorted(cli_priorities)
    cli_ids = {item["id"] for item in cli_checklist}

    # Materially different: not merely non-equal, but drawn from disjoint domains.
    assert backend_ids != cli_ids, "different targets must yield different checklists"
    assert backend_ids.isdisjoint(cli_ids)


# --- pillar 3 (durable JSONL state) + before/after contrast, isolated --------


def test_pillar_durable_state_survives_restart_and_bare_dir_has_no_record(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A hunt survives a simulated restart; a bare dir keeps no record at all."""
    with_dir = tmp_path / "with_appsec"
    with_dir.mkdir()
    bare_dir = tmp_path / "bare"
    bare_dir.mkdir()

    # WITH appsec: scope, then record a finding against the recommended item.
    monkeypatch.chdir(with_dir)
    _run_ok_json(_scope_argv("backend"), capsys)
    next_id = _run_ok_json(["status", "--json"], capsys)["next"]["id"]
    _run_ok_json(_finding_add_argv(next_id), capsys)

    # Snapshot state, then "come back tomorrow": a fresh resume re-reads the log.
    before = _run_ok_json(["resume", "--json"], capsys)
    assert (with_dir / ".appsec" / "hunt.jsonl").exists()
    after = _run_ok_json(["resume", "--json"], capsys)
    assert after["findings"] == before["findings"], "durable findings must reproduce"
    assert after["coverage"]["by_state"] == before["coverage"]["by_state"]
    assert next_id in {item["id"] for item in after["finding"]}

    # WITHOUT appsec: a bare dir has no record and status fails structurally.
    monkeypatch.chdir(bare_dir)
    assert not (bare_dir / ".appsec").exists()
    rc = _run(["status"])
    err = capsys.readouterr().err
    assert rc != 0, "no hunt -> no coverage -> nonzero exit"
    assert err.startswith("error:")
    assert "hint:" in err
