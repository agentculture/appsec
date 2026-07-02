"""Tests for the report builder + markdown export (t8)."""

from __future__ import annotations

import json

from appsec.hunt import events as ev
from appsec.hunt.findings import Finding, record_finding
from appsec.hunt.report import build_report, export_report, render_markdown
from appsec.hunt.state import HuntState, materialize, reduce
from appsec.hunt.store import HuntStore


def _finding(**overrides) -> Finding:
    """A plausible finding; individual fields overridable per-test."""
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


def _item_added(item_id: str, vuln_class: str, cwe: str, priority: int, state: str) -> ev.Event:
    """An ``item_added`` event with sensible defaults for report tests."""
    return ev.item_added(
        item_id=item_id,
        vuln_class=vuln_class,
        cwe=cwe,
        title=f"item {item_id}",
        where_to_look="somewhere",
        priority=priority,
        severity="Medium",
        state=state,
    )


def _built_state() -> tuple[HuntState, list[Finding]]:
    """A HuntState with a scope, several checklist items across states, and
    two recorded findings — built via events + reduce (t4/t5 machinery).
    """
    finding1 = _finding()
    finding2 = _finding(
        location="app/templates/render.py:10",
        vuln_class="A03:2021-Injection / CWE-79",
        cwe="CWE-79",
        severity="Medium",
        evidence="unescaped template output reflects user input",
        status="open",
        item_id="i3",
    )
    events = [
        ev.scope_set(
            {"project_type": "backend", "languages": ["python"], "targeted_system": "search API"}
        ),
        _item_added("i1", "A03:2021-Injection / CWE-89", "CWE-89", 1, "open"),
        ev.item_state_changed(item_id="i1", state="finding"),
        ev.finding_recorded(finding1.to_dict()),
        _item_added("i2", "A01:2021-Broken Access Control", "CWE-284", 2, "open"),
        ev.item_state_changed(item_id="i2", state="cleared"),
        _item_added("i3", "A03:2021-Injection / CWE-79", "CWE-79", 3, "open"),
        ev.item_state_changed(item_id="i3", state="finding"),
        ev.finding_recorded(finding2.to_dict()),
        _item_added("i4", "A05:2021-Security Misconfiguration", "CWE-16", 4, "open"),
        ev.item_state_changed(item_id="i4", state="skipped", reason="not applicable"),
    ]
    return reduce(events), [finding1, finding2]


# --- acceptance 1: every finding fully structured + coverage summary -----
def test_build_report_has_stable_keys_scope_findings_coverage():
    state, _ = _built_state()

    report = build_report(state)

    assert list(report.keys()) == ["scope", "findings", "coverage"]


def test_build_report_contains_every_finding_fully_structured():
    state, findings = _built_state()

    report = build_report(state)

    assert report["scope"] == state.scope
    assert report["findings"] == [f.to_dict() for f in findings]
    for finding_dict in report["findings"]:
        # every t7 field present
        for key in ("id", "location", "vuln_class", "cwe", "severity", "evidence", "status"):
            assert key in finding_dict


def test_build_report_coverage_summary_matches_coverage_report():
    state, _ = _built_state()

    report = build_report(state)
    coverage = report["coverage"]

    # i1 (finding), i2 (cleared), i3 (finding), i4 (skipped) => 4 total items,
    # 3 checked (cleared/finding), so examined_ratio == 0.75.
    assert coverage["total_items"] == 4
    assert coverage["examined_ratio"] == 0.75

    # the report is JSON-serializable end to end.
    json.dumps(report)


def test_render_markdown_includes_every_finding_and_coverage_numbers():
    state, findings = _built_state()
    report = build_report(state)

    markdown = render_markdown(report)

    assert isinstance(markdown, str)
    assert "# " in markdown  # has a title

    for finding in findings:
        assert finding.location in markdown
        assert finding.vuln_class in markdown
        assert finding.severity in markdown
        assert finding.status in markdown
        assert finding.evidence in markdown

    # coverage summary numbers show up somewhere in the rendered text.
    assert "4" in markdown  # total_items
    assert "75" in markdown  # examined_ratio rendered as a percentage

    # scope values show up too.
    assert "backend" in markdown


def test_render_markdown_handles_empty_state_gracefully():
    state = HuntState()
    report = build_report(state)

    markdown = render_markdown(report)

    assert isinstance(markdown, str)
    assert markdown.strip()  # non-empty, doesn't crash on no scope/findings


# --- acceptance 2: round-trips through disk export and resume ------------
def test_finding_round_trips_through_export_and_resume(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    finding = _finding()
    record_finding(store, finding)

    state = materialize(store)
    out_path = tmp_path / "reports" / "hunt-report.md"
    result_path = export_report(state, out_path)

    assert result_path == out_path
    assert out_path.exists()

    content = out_path.read_text(encoding="utf-8")
    assert finding.location in content
    assert finding.vuln_class in content
    assert finding.severity in content
    assert finding.status in content
    assert finding.evidence in content

    # simulate resume: materialize the SAME store again from disk.
    resumed_state = materialize(store)
    assert resumed_state.findings == [finding.to_dict()]

    out_path2 = tmp_path / "reports" / "hunt-report-resumed.md"
    export_report(resumed_state, out_path2)
    content2 = out_path2.read_text(encoding="utf-8")

    assert finding.location in content2
    assert finding.vuln_class in content2
    assert finding.severity in content2
    assert finding.status in content2
    assert finding.evidence in content2
    assert content == content2


def test_export_report_creates_parent_dirs(tmp_path):
    state = HuntState()
    out_path = tmp_path / "nested" / "deeper" / "report.md"

    result_path = export_report(state, out_path)

    assert result_path == out_path
    assert out_path.parent.is_dir()
    assert out_path.exists()
