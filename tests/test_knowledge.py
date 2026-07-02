"""Tests for the declarative OWASP/CWE knowledge base loader."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from appsec.knowledge import DOMAINS, SEVERITIES, entries_for_domain, load_knowledge

OWASP_TOP_10_2021_PREFIXES = [f"A{i:02d}:2021" for i in range(1, 11)]

REQUIRED_FIELDS = (
    "id",
    "domain",
    "owasp",
    "cwe",
    "title",
    "what_to_look_for",
    "where_to_look",
    "priority",
    "default_severity",
)

VALID_ENTRY = {
    "id": "temp-valid-entry",
    "domain": "web_api",
    "owasp": "A03:2021-Injection",
    "cwe": "CWE-89",
    "title": "Temp Valid Entry",
    "what_to_look_for": "some probe text",
    "where_to_look": "somewhere in the codebase",
    "priority": 1,
    "default_severity": "High",
}


def _write_yaml(directory: Path, filename: str, data: object) -> Path:
    target = directory / filename
    target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return target


# ---------------------------------------------------------------------------
# Acceptance criterion 1: malformed entries are rejected with a clear error.
# ---------------------------------------------------------------------------


def test_missing_required_field_raises_value_error(tmp_path: Path) -> None:
    bad_entry = {k: v for k, v in VALID_ENTRY.items() if k != "cwe"}
    _write_yaml(tmp_path, "bad.yaml", [bad_entry])

    with pytest.raises(ValueError) as excinfo:
        load_knowledge(tmp_path)

    message = str(excinfo.value)
    assert "bad.yaml" in message
    assert "temp-valid-entry" in message
    assert "cwe" in message


def test_bad_severity_raises_value_error(tmp_path: Path) -> None:
    bad_entry = dict(VALID_ENTRY, default_severity="Extreme")
    _write_yaml(tmp_path, "bad_severity.yaml", [bad_entry])

    with pytest.raises(ValueError) as excinfo:
        load_knowledge(tmp_path)

    message = str(excinfo.value)
    assert "bad_severity.yaml" in message
    assert "Extreme" in message


def test_bad_domain_raises_value_error(tmp_path: Path) -> None:
    bad_entry = dict(VALID_ENTRY, domain="mobile_app")
    _write_yaml(tmp_path, "bad_domain.yaml", [bad_entry])

    with pytest.raises(ValueError) as excinfo:
        load_knowledge(tmp_path)

    message = str(excinfo.value)
    assert "bad_domain.yaml" in message
    assert "mobile_app" in message


def test_non_mapping_entry_raises_value_error(tmp_path: Path) -> None:
    _write_yaml(tmp_path, "bad_shape.yaml", ["just a string, not a mapping"])

    with pytest.raises(ValueError) as excinfo:
        load_knowledge(tmp_path)

    assert "bad_shape.yaml" in str(excinfo.value)


def test_non_list_top_level_raises_value_error(tmp_path: Path) -> None:
    _write_yaml(tmp_path, "bad_top_level.yaml", {"not": "a list"})

    with pytest.raises(ValueError) as excinfo:
        load_knowledge(tmp_path)

    assert "bad_top_level.yaml" in str(excinfo.value)


def test_duplicate_id_across_files_raises_value_error(tmp_path: Path) -> None:
    _write_yaml(tmp_path, "one.yaml", [VALID_ENTRY])
    _write_yaml(tmp_path, "two.yaml", [VALID_ENTRY])

    with pytest.raises(ValueError) as excinfo:
        load_knowledge(tmp_path)

    assert "temp-valid-entry" in str(excinfo.value)


# ---------------------------------------------------------------------------
# Acceptance criterion 2: new data-only entries appear with no code change.
# ---------------------------------------------------------------------------


def test_new_entry_added_via_data_only_is_loaded(tmp_path: Path) -> None:
    new_entry = dict(VALID_ENTRY, id="brand-new-vuln-class", domain="cli_library")
    _write_yaml(tmp_path, "extension.yaml", [new_entry])

    entries = load_knowledge(tmp_path)

    ids = {entry["id"] for entry in entries}
    assert "brand-new-vuln-class" in ids


def test_multiple_yaml_files_are_all_loaded(tmp_path: Path) -> None:
    entry_a = dict(VALID_ENTRY, id="entry-a")
    entry_b = dict(VALID_ENTRY, id="entry-b", domain="cli_library")
    _write_yaml(tmp_path, "a.yaml", [entry_a])
    _write_yaml(tmp_path, "b.yaml", [entry_b])

    entries = load_knowledge(tmp_path)

    ids = {entry["id"] for entry in entries}
    assert {"entry-a", "entry-b"} <= ids


def test_entries_for_domain_filters_correctly(tmp_path: Path) -> None:
    web_entry = dict(VALID_ENTRY, id="entry-web", domain="web_api")
    cli_entry = dict(VALID_ENTRY, id="entry-cli", domain="cli_library")
    _write_yaml(tmp_path, "mixed.yaml", [web_entry, cli_entry])

    entries = load_knowledge(tmp_path)

    web_only = entries_for_domain(entries, "web_api")
    cli_only = entries_for_domain(entries, "cli_library")

    assert {e["id"] for e in web_only} == {"entry-web"}
    assert {e["id"] for e in cli_only} == {"entry-cli"}


# ---------------------------------------------------------------------------
# Acceptance criterion 3: the real v1 KB covers both domains + OWASP Top 10.
# ---------------------------------------------------------------------------


def test_real_kb_loads_without_error() -> None:
    entries = load_knowledge()
    assert len(entries) > 0


def test_real_kb_has_both_domains() -> None:
    entries = load_knowledge()
    domains_present = {entry["domain"] for entry in entries}
    assert domains_present == set(DOMAINS)


def test_real_kb_web_api_covers_all_owasp_top_10_categories() -> None:
    entries = load_knowledge()
    web_entries = entries_for_domain(entries, "web_api")

    owasp_values = {entry["owasp"] for entry in web_entries}
    for prefix in OWASP_TOP_10_2021_PREFIXES:
        assert any(
            owasp.startswith(prefix) for owasp in owasp_values
        ), f"no web_api entry found for OWASP category {prefix}"


def test_real_kb_entries_all_satisfy_schema() -> None:
    entries = load_knowledge()
    assert len(entries) > 0

    for entry in entries:
        for field in REQUIRED_FIELDS:
            assert field in entry, f"entry {entry.get('id')} missing field {field}"
        assert entry["domain"] in DOMAINS
        assert entry["default_severity"] in SEVERITIES
        assert isinstance(entry["priority"], int)


def test_real_kb_ids_are_unique() -> None:
    entries = load_knowledge()
    ids = [entry["id"] for entry in entries]
    assert len(ids) == len(set(ids))


def test_load_knowledge_path_accepts_str_or_path(tmp_path: Path) -> None:
    _write_yaml(tmp_path, "one.yaml", [VALID_ENTRY])

    from_path_obj = load_knowledge(tmp_path)
    from_str = load_knowledge(str(tmp_path))

    assert [e["id"] for e in from_path_obj] == [e["id"] for e in from_str]
