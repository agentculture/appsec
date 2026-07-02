"""Scope-to-checklist derivation engine.

Given the operator's scope answers and the OWASP/CWE knowledge base (see
:mod:`appsec.knowledge`), this module derives a **prioritized checklist** —
the KB entries relevant to that scope, ordered so the highest-value check
(lowest ``priority``) comes first — and can emit that checklist into a hunt
as events (see :mod:`appsec.hunt.events`, :mod:`appsec.hunt.store`).

Scope dimensions
-----------------
The scope is an operator-supplied dict. At minimum it carries:

``project_type``
    e.g. ``"frontend"``, ``"backend"``, ``"api"``, ``"service"``,
    ``"cli"``, ``"library"``. Drives the KB domain(s) to pull from via
    :data:`PROJECT_TYPE_DOMAINS`.
``languages``
    A list of languages in play (free-form; not yet used to filter).
``surface``
    e.g. ``"internet-facing"``, ``"internal"`` (free-form; not yet used to
    filter).
``use_case``
    Free text describing what the target does.
``targeted_system``
    Free text naming the system under review.
``domains``
    Optional explicit list of KB domains (see :data:`appsec.knowledge.DOMAINS`).
    When given, it is merged with whatever :data:`PROJECT_TYPE_DOMAINS` maps
    ``project_type`` to (de-duplicated) — so it can *override* an unknown/
    unmapped ``project_type`` or *augment* a known one.

The whole scope dict is otherwise treated as opaque and passed straight
through to the emitted ``scope_set`` event.
"""

from __future__ import annotations

from typing import Any

from appsec.cli._errors import EXIT_USER_ERROR, AppsecError
from appsec.hunt.events import item_added, scope_set
from appsec.hunt.store import HuntStore
from appsec.knowledge import entries_for_domain, load_knowledge

__all__ = ["PROJECT_TYPE_DOMAINS", "derive_checklist", "apply_scope"]

#: Maps a scope's ``project_type`` to the KB domain(s) it draws from.
#: Sole source of truth for this mapping — extend it, don't branch around it.
PROJECT_TYPE_DOMAINS: dict[str, tuple[str, ...]] = {
    "frontend": ("web_api",),
    "backend": ("web_api",),
    "api": ("web_api",),
    "service": ("web_api",),
    "cli": ("cli_library",),
    "library": ("cli_library",),
}


def _resolve_domains(scope: dict[str, Any]) -> list[str]:
    """Resolve the ordered, de-duplicated KB domain(s) for ``scope``.

    Combines :data:`PROJECT_TYPE_DOMAINS` (keyed by ``scope["project_type"]``)
    with any explicit ``scope["domains"]``, de-duplicating while preserving
    first-seen order. Raises :class:`AppsecError` when neither source yields
    a domain (an unknown/missing ``project_type`` with no explicit
    ``domains`` override).
    """
    project_type = scope.get("project_type")
    explicit_domains = scope.get("domains") or ()

    domains: list[str] = []
    mapped = PROJECT_TYPE_DOMAINS.get(project_type) if project_type is not None else None
    if mapped is not None:
        domains.extend(mapped)
    for domain in explicit_domains:
        if domain not in domains:
            domains.append(domain)

    if not domains:
        raise AppsecError(
            code=EXIT_USER_ERROR,
            message=(
                f"cannot derive a checklist: unknown project_type {project_type!r} "
                "and no explicit 'domains' given in scope"
            ),
            remediation=(
                "set scope['project_type'] to one of "
                f"{sorted(PROJECT_TYPE_DOMAINS)}, or pass an explicit "
                "scope['domains'] list of KB domains"
            ),
        )

    return domains


def derive_checklist(
    scope: dict[str, Any], knowledge: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Derive a prioritized checklist (KB entry copies) for ``scope``.

    Pure: never mutates ``knowledge`` or ``scope``, and returns fresh copies
    of the matched KB entries so callers can't reach back into the KB by
    mutating the result.

    Resolves the scope's domain(s) (see :data:`PROJECT_TYPE_DOMAINS` and the
    ``domains`` override), pulls
    :func:`~appsec.knowledge.entries_for_domain` for each, and returns the
    combined, de-duplicated (by KB ``id``) list sorted by ``priority``
    ascending — lower priority values are checked first.

    Raises:
        AppsecError: ``scope["project_type"]`` is unrecognized and
            ``scope["domains"]`` was not given either.
    """
    entries = knowledge if knowledge is not None else load_knowledge()
    domains = _resolve_domains(scope)

    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for domain in domains:
        for entry in entries_for_domain(entries, domain):
            entry_id = entry["id"]
            if entry_id in seen_ids:
                continue
            seen_ids.add(entry_id)
            items.append(dict(entry))

    items.sort(key=lambda entry: entry["priority"])
    return items


def apply_scope(
    store: HuntStore,
    scope: dict[str, Any],
    knowledge: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Derive a checklist for ``scope`` and emit it into ``store`` as events.

    Appends one ``scope_set`` event carrying ``scope`` verbatim, then one
    ``item_added`` event per derived checklist item — in priority order,
    each starting in the ``"open"`` state. A checklist item's
    ``vuln_class`` is the KB entry's ``owasp`` category and its ``severity``
    is the entry's ``default_severity``.

    Nothing is appended if the scope cannot be resolved to any domain (see
    :func:`derive_checklist`) — the error propagates before any event is
    written, so a bad scope never partially writes the log.

    Returns the derived checklist (same value :func:`derive_checklist` would
    return for this ``scope``/``knowledge``).
    """
    items = derive_checklist(scope, knowledge)

    store.append(scope_set(scope))
    for item in items:
        store.append(
            item_added(
                item_id=item["id"],
                vuln_class=item["owasp"],
                cwe=item["cwe"],
                title=item["title"],
                where_to_look=item["where_to_look"],
                priority=item["priority"],
                severity=item["default_severity"],
                state="open",
            )
        )

    return items
