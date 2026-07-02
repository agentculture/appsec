"""Tests for the scope-to-checklist derivation engine (t5)."""

from __future__ import annotations

import copy

import pytest

from appsec.cli._errors import AppsecError
from appsec.hunt.scope import PROJECT_TYPE_DOMAINS, apply_scope, derive_checklist
from appsec.hunt.state import materialize
from appsec.hunt.store import HuntStore
from appsec.knowledge import entries_for_domain, load_knowledge

# A small, hand-built KB used for tests that need controlled priorities,
# independent of however the real v1 KB happens to be ordered.
FAKE_KB = [
    {
        "id": "web-a",
        "domain": "web_api",
        "owasp": "A1:2021-Fake",
        "cwe": "CWE-1",
        "title": "Web A",
        "what_to_look_for": "probe a",
        "where_to_look": "somewhere a",
        "priority": 3,
        "default_severity": "High",
    },
    {
        "id": "web-b",
        "domain": "web_api",
        "owasp": "A2:2021-Fake",
        "cwe": "CWE-2",
        "title": "Web B",
        "what_to_look_for": "probe b",
        "where_to_look": "somewhere b",
        "priority": 1,
        "default_severity": "Critical",
    },
    {
        "id": "cli-a",
        "domain": "cli_library",
        "owasp": "A3:2021-Fake",
        "cwe": "CWE-3",
        "title": "CLI A",
        "what_to_look_for": "probe c",
        "where_to_look": "somewhere c",
        "priority": 2,
        "default_severity": "Medium",
    },
]


def _priorities(items):
    return [item["priority"] for item in items]


def _is_sorted_ascending(values):
    return values == sorted(values)


# --- PROJECT_TYPE_DOMAINS mapping ---------------------------------------


def test_project_type_domains_web_api_group():
    for project_type in ("frontend", "backend", "api", "service"):
        assert PROJECT_TYPE_DOMAINS[project_type] == ("web_api",)


def test_project_type_domains_cli_library_group():
    for project_type in ("cli", "library"):
        assert PROJECT_TYPE_DOMAINS[project_type] == ("cli_library",)


# --- derive_checklist: pure derivation -----------------------------------


def test_derive_checklist_sorted_by_priority_ascending():
    scope = {"project_type": "backend"}
    items = derive_checklist(scope, FAKE_KB)

    assert [item["id"] for item in items] == ["web-b", "web-a"]
    assert _is_sorted_ascending(_priorities(items))


def test_derive_checklist_cli_scope_pulls_cli_library_domain():
    scope = {"project_type": "cli"}
    items = derive_checklist(scope, FAKE_KB)

    assert [item["id"] for item in items] == ["cli-a"]


def test_derive_checklist_does_not_mutate_knowledge():
    before = copy.deepcopy(FAKE_KB)
    derive_checklist({"project_type": "backend"}, FAKE_KB)
    assert FAKE_KB == before


def test_derive_checklist_does_not_mutate_returned_items_KB_backing():
    # Mutating a returned item must not reach back into the KB entries.
    items = derive_checklist({"project_type": "backend"}, FAKE_KB)
    items[0]["title"] = "TAMPERED"
    fresh = derive_checklist({"project_type": "backend"}, FAKE_KB)
    assert fresh[0]["title"] != "TAMPERED"


def test_derive_checklist_explicit_domains_overrides_unknown_project_type():
    scope = {"project_type": "mobile_app", "domains": ["cli_library"]}
    items = derive_checklist(scope, FAKE_KB)
    assert [item["id"] for item in items] == ["cli-a"]


def test_derive_checklist_explicit_domains_augments_known_project_type():
    scope = {"project_type": "cli", "domains": ["web_api"]}
    items = derive_checklist(scope, FAKE_KB)
    ids = {item["id"] for item in items}
    assert ids == {"web-a", "web-b", "cli-a"}


def test_derive_checklist_explicit_domains_dedup_when_overlapping():
    scope = {"project_type": "backend", "domains": ["web_api"]}
    items = derive_checklist(scope, FAKE_KB)
    ids = [item["id"] for item in items]
    assert sorted(ids) == sorted(set(ids))
    assert set(ids) == {"web-a", "web-b"}


def test_derive_checklist_unknown_project_type_no_domains_raises():
    scope = {"project_type": "mobile_app"}
    with pytest.raises(AppsecError):
        derive_checklist(scope, FAKE_KB)


def test_derive_checklist_missing_project_type_no_domains_raises():
    scope = {"languages": ["python"]}
    with pytest.raises(AppsecError):
        derive_checklist(scope, FAKE_KB)


def test_derive_checklist_default_knowledge_loads_real_kb():
    # No injected knowledge -> falls back to the real, packaged KB.
    items = derive_checklist({"project_type": "backend"})
    real_web_ids = {e["id"] for e in entries_for_domain(load_knowledge(), "web_api")}
    assert {item["id"] for item in items} == real_web_ids


# --- acceptance 1: apply_scope emits scope_set + prioritized item_added --


def test_apply_scope_emits_scope_and_prioritized_items(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    scope = {
        "project_type": "backend",
        "languages": ["python"],
        "surface": "internet-facing",
        "use_case": "internal admin dashboard",
        "targeted_system": "billing-service",
    }

    derived = apply_scope(store, scope)

    state = materialize(store)

    # scope was recorded verbatim
    assert state.scope == scope

    # items correspond exactly to the web_api KB entry ids
    real_web_entries = entries_for_domain(load_knowledge(), "web_api")
    expected_ids = {e["id"] for e in real_web_entries}
    assert set(state.items) == expected_ids

    # emitted item order (add order == log order) is sorted by priority asc
    scoped = state.scoped()
    assert _is_sorted_ascending(_priorities(scoped))

    # every item starts "open"
    assert all(item["state"] == "open" for item in scoped)

    # returned derived list matches what was materialized, in the same order
    assert [item["id"] for item in derived] == [item["id"] for item in scoped]


def test_apply_scope_item_fields_map_from_kb_entry(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    scope = {"project_type": "cli"}

    apply_scope(store, scope, FAKE_KB)
    state = materialize(store)

    item = state.items["cli-a"]
    assert item["vuln_class"] == "A3:2021-Fake"  # entry's owasp
    assert item["cwe"] == "CWE-3"
    assert item["title"] == "CLI A"
    assert item["where_to_look"] == "somewhere c"
    assert item["priority"] == 2
    assert item["severity"] == "Medium"  # entry's default_severity
    assert item["state"] == "open"


def test_apply_scope_scope_set_is_first_event(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    apply_scope(store, {"project_type": "cli"}, FAKE_KB)

    events = store.read()
    assert events[0].type == "scope_set"
    assert all(e.type == "item_added" for e in events[1:])


def test_apply_scope_unknown_project_type_raises_before_appending(tmp_path):
    store = HuntStore(tmp_path / "hunt.jsonl")
    with pytest.raises(AppsecError):
        apply_scope(store, {"project_type": "mobile_app"}, FAKE_KB)

    # nothing was appended: a bad scope must not partially write the log
    assert store.read() == []


# --- acceptance 2: web/API scope vs CLI scope differ materially ---------


def test_backend_and_cli_scopes_produce_disjoint_checklists():
    backend_items = derive_checklist({"project_type": "backend"})
    cli_items = derive_checklist({"project_type": "cli"})

    backend_ids = {item["id"] for item in backend_items}
    cli_ids = {item["id"] for item in cli_items}

    assert backend_ids.isdisjoint(cli_ids)
    assert backend_ids  # non-empty
    assert cli_ids  # non-empty

    real_kb = load_knowledge()
    assert backend_ids == {e["id"] for e in entries_for_domain(real_kb, "web_api")}
    assert cli_ids == {e["id"] for e in entries_for_domain(real_kb, "cli_library")}

    assert _is_sorted_ascending(_priorities(backend_items))
    assert _is_sorted_ascending(_priorities(cli_items))
