"""Tests for the ``appsec learn`` verb.

``learn`` has two jobs:

1. With no arguments, it must genuinely move an operator into an
   application-security frame of mind: threat-model framing plus a short
   ordered set of concrete next actions (scope -> derive checklist -> work
   it in priority order) — not a generic "not yet implemented" blurb.
2. With ``--scaffold <domain>``, it writes two reusable, vendorable
   artifacts for that domain: a portable checklist template a later hunt
   can ``yaml.safe_load``, and a Claude Code SKILL.md wrapper for humans.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest
import yaml

from appsec.cli import main
from appsec.cli._commands.learn import cmd_learn
from appsec.cli._errors import AppsecError
from appsec.knowledge import entries_for_domain, load_knowledge
from appsec.scaffold import write_scaffold


def _namespace(**overrides: object) -> argparse.Namespace:
    base = {"json": False, "scaffold": None, "out": None}
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Acceptance criterion 1: threat-model framing + concrete next actions.
# ---------------------------------------------------------------------------


def test_learn_text_gives_threat_model_framing_and_ordered_next_actions(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cmd_learn(_namespace())
    assert rc == 0

    out = capsys.readouterr().out.lower()

    # Threat-model framing, not a generic stub message.
    assert "threat model" in out
    assert "not yet implemented" not in out
    assert "greenfield" not in out

    # Concrete, ordered next actions: scope -> derive checklist -> prioritize.
    scope_idx = out.find("scope the target")
    checklist_idx = out.find("derive the checklist")
    priority_idx = out.find("highest-priority")
    assert scope_idx != -1
    assert checklist_idx != -1
    assert priority_idx != -1
    assert scope_idx < checklist_idx < priority_idx


def test_learn_json_carries_framing_and_next_actions(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cmd_learn(_namespace(json=True))
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["verb"] == "learn"
    assert "threat model" in payload["framing"].lower()

    next_actions = payload["next_actions"]
    assert isinstance(next_actions, list)
    assert len(next_actions) >= 3
    joined = " ".join(next_actions).lower()
    assert "scope" in joined
    assert "checklist" in joined
    assert "priorit" in joined


def test_learn_main_wiring_no_scaffold(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["learn"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "threat model" in out.lower()


# ---------------------------------------------------------------------------
# Acceptance criterion 2: --scaffold writes a loadable template + SKILL.md.
# ---------------------------------------------------------------------------


def test_scaffold_writes_template_and_skill_md(tmp_path: Path) -> None:
    rc = cmd_learn(_namespace(scaffold="web_api", out=str(tmp_path)))
    assert rc == 0

    template_file = tmp_path / "appsec-hunt-web_api.template.yaml"
    skill_file = tmp_path / ".claude" / "skills" / "appsec-hunt-web_api" / "SKILL.md"

    assert template_file.is_file()
    assert skill_file.is_file()


def test_scaffold_template_is_loadable_and_matches_kb_ids(tmp_path: Path) -> None:
    cmd_learn(_namespace(scaffold="web_api", out=str(tmp_path)))

    template_file = tmp_path / "appsec-hunt-web_api.template.yaml"
    document = yaml.safe_load(template_file.read_text(encoding="utf-8"))

    assert document["domain"] == "web_api"
    assert "methodology" in document and document["methodology"]

    checklist = document["checklist"]
    assert isinstance(checklist, list) and checklist

    expected_ids = {entry["id"] for entry in entries_for_domain(load_knowledge(), "web_api")}
    actual_ids = {item["id"] for item in checklist}
    assert actual_ids == expected_ids

    for item in checklist:
        for field in (
            "id",
            "owasp",
            "cwe",
            "title",
            "what_to_look_for",
            "where_to_look",
            "priority",
            "default_severity",
        ):
            assert field in item


def test_scaffold_skill_md_references_template_and_checklist_items(tmp_path: Path) -> None:
    cmd_learn(_namespace(scaffold="web_api", out=str(tmp_path)))

    skill_file = tmp_path / ".claude" / "skills" / "appsec-hunt-web_api" / "SKILL.md"
    text = skill_file.read_text(encoding="utf-8")

    assert "appsec-hunt-web_api" in text
    assert "appsec-hunt-web_api.template.yaml" in text

    one_entry = entries_for_domain(load_knowledge(), "web_api")[0]
    assert one_entry["title"] in text
    assert one_entry["cwe"] in text


def test_scaffold_defaults_out_to_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    rc = cmd_learn(_namespace(scaffold="cli_library"))
    assert rc == 0

    assert (tmp_path / "appsec-hunt-cli_library.template.yaml").is_file()
    assert (tmp_path / ".claude" / "skills" / "appsec-hunt-cli_library" / "SKILL.md").is_file()


def test_scaffold_json_reports_written_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = cmd_learn(_namespace(scaffold="web_api", out=str(tmp_path), json=True))
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["scaffold"] == "web_api"
    assert Path(payload["template"]).is_file()
    assert Path(payload["skill"]).is_file()


def test_scaffold_invalid_domain_raises_appsec_error(tmp_path: Path) -> None:
    with pytest.raises(AppsecError):
        write_scaffold("not-a-real-domain", tmp_path)

    with pytest.raises(AppsecError):
        cmd_learn(_namespace(scaffold="not-a-real-domain", out=str(tmp_path)))


def test_main_scaffold_invalid_domain_routes_through_structured_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(["learn", "--scaffold", "not-a-real-domain"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "error:" in err
    assert "not-a-real-domain" in err


def test_main_scaffold_wiring_writes_artifacts(tmp_path: Path) -> None:
    rc = main(["learn", "--scaffold", "cli_library", "--out", str(tmp_path)])
    assert rc == 0
    assert (tmp_path / "appsec-hunt-cli_library.template.yaml").is_file()
    assert (tmp_path / ".claude" / "skills" / "appsec-hunt-cli_library" / "SKILL.md").is_file()
