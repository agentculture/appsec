"""``appsec scope`` — interrogate the target and derive a prioritized checklist.

``scope`` walks the fixed scope dimensions (project type, languages,
attack surface, use case, targeted system, and an optional explicit KB
``domains`` override) and hands the resulting scope dict to
:func:`appsec.hunt.scope.apply_scope`, which persists a ``scope_set`` event
plus one ``item_added`` event per derived checklist item (sorted by
priority — lower first) into the hunt store.

Two modes:

- **agent mode** — every dimension arrives as a flag. Supplying
  ``--project-type`` is the signal to run fully non-interactively: no
  dimension is ever prompted for, even if some other flag is missing.
- **human mode** — when ``--project-type`` is absent *and* stdin is a real
  TTY, missing dimensions are prompted for with :func:`input`. Anywhere
  else (no TTY, e.g. CI or a test harness) missing dimensions are left
  unset and surface as the same :class:`~appsec.cli._errors.AppsecError`
  :func:`~appsec.hunt.scope.apply_scope` already raises for an
  unresolvable scope — this handler never catches it, so the chassis
  dispatch renders it.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

from appsec.cli._render import render
from appsec.hunt.scope import PROJECT_TYPE_DOMAINS, apply_scope
from appsec.hunt.store import HuntStore
from appsec.knowledge import DOMAINS

_PROMPTS = {
    "project_type": f"Project type ({', '.join(sorted(PROJECT_TYPE_DOMAINS))}): ",
    "languages": "Languages in play (comma-separated): ",
    "surface": "Attack surface (e.g. internet-facing, internal): ",
    "use_case": "Use case (what does the target do?): ",
    "targeted_system": "Targeted system (name of the system under review): ",
}


def _stdin_is_tty() -> bool:
    try:
        return sys.stdin.isatty()
    except Exception:
        return False


def _prompt(key: str) -> str:
    return input(_PROMPTS[key]).strip()


def _resolve_field(current: Any, key: str, interactive: bool) -> Any:
    """Return ``current`` unchanged unless it's missing and we may prompt."""
    if current is not None or not interactive:
        return current
    return _prompt(key) or None


def _resolve_languages(languages: list[str], interactive: bool) -> list[str]:
    """Return ``languages`` unchanged unless empty and we may prompt."""
    if languages or not interactive:
        return languages
    raw = _prompt("languages")
    return [chunk.strip() for chunk in raw.split(",") if chunk.strip()]


def _resolve_scope(args: argparse.Namespace) -> dict[str, Any]:
    """Build the scope dict from ``args``, prompting for gaps in human mode.

    Supplying ``--project-type`` short-circuits *all* prompting (agent
    mode); otherwise, a missing dimension is prompted for only when stdin
    is a genuine TTY, so a non-interactive run (pytest, CI, a pipe) never
    blocks on :func:`input`.
    """
    project_type = getattr(args, "project_type", None)
    interactive = project_type is None and _stdin_is_tty()

    project_type = _resolve_field(project_type, "project_type", interactive)
    languages = _resolve_languages(list(getattr(args, "language", None) or []), interactive)
    surface = _resolve_field(getattr(args, "surface", None), "surface", interactive)
    use_case = _resolve_field(getattr(args, "use_case", None), "use_case", interactive)
    targeted_system = _resolve_field(
        getattr(args, "targeted_system", None), "targeted_system", interactive
    )

    scope: dict[str, Any] = {
        "project_type": project_type,
        "languages": languages,
        "surface": surface,
        "use_case": use_case,
        "targeted_system": targeted_system,
    }

    domains = getattr(args, "domain", None)
    if domains:
        scope["domains"] = list(domains)

    return scope


def _checklist_summary(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize derived KB-entry-shaped items into a stable checklist shape."""
    return [
        {
            "id": item["id"],
            "title": item["title"],
            "priority": item["priority"],
            "severity": item["default_severity"],
            "vuln_class": item["owasp"],
            "cwe": item["cwe"],
            "where_to_look": item["where_to_look"],
        }
        for item in items
    ]


def _scope_payload(scope: dict[str, Any], checklist: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "verb": "scope",
        "scope": scope,
        "checklist": checklist,
    }


def _human(payload: dict) -> str:
    scope = payload["scope"]
    checklist = payload["checklist"]

    lines = [
        "Scope set:",
        f"  project_type:    {scope.get('project_type')}",
        f"  languages:       {', '.join(scope.get('languages') or []) or '(none)'}",
        f"  surface:         {scope.get('surface')}",
        f"  use_case:        {scope.get('use_case')}",
        f"  targeted_system: {scope.get('targeted_system')}",
    ]
    if scope.get("domains"):
        lines.append(f"  domains:         {', '.join(scope['domains'])}")

    lines.append("")
    lines.append(f"Derived checklist ({len(checklist)} item(s), highest priority first):")
    if checklist:
        for item in checklist:
            lines.append(
                f"  [{item['priority']}] {item['id']} - {item['title']} "
                f"({item['severity']}, {item['vuln_class']} / {item['cwe']})"
            )
    else:
        lines.append("  (none)")

    return "\n".join(lines)


def cmd_scope(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))

    scope = _resolve_scope(args)

    store = HuntStore()
    items = apply_scope(store, scope)
    checklist = _checklist_summary(items)

    payload = _scope_payload(scope, checklist)
    diagnostics = [
        f"scope set for project_type={scope.get('project_type')!r}; "
        f"{len(checklist)} checklist item(s) derived"
    ]
    render(payload, json_mode=json_mode, human=_human, diagnostics=diagnostics)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "scope",
        help="Interrogate the target across scope dimensions and derive a prioritized checklist.",
    )
    p.add_argument(
        "--project-type",
        metavar="TYPE",
        help=(
            "Project type driving the KB domain(s) "
            f"(one of {sorted(PROJECT_TYPE_DOMAINS)}); any value is accepted "
            "when paired with --domain."
        ),
    )
    p.add_argument(
        "--language",
        action="append",
        metavar="LANG",
        help="Language/framework in play (repeatable).",
    )
    p.add_argument(
        "--surface",
        metavar="SURFACE",
        help="Attack surface, e.g. internet-facing or internal.",
    )
    p.add_argument(
        "--use-case",
        metavar="TEXT",
        help="Free-text description of what the target does.",
    )
    p.add_argument(
        "--targeted-system",
        metavar="NAME",
        help="Name of the system under review.",
    )
    p.add_argument(
        "--domain",
        action="append",
        metavar="DOMAIN",
        help=f"Explicit KB domain override (repeatable; one of {sorted(DOMAINS)}).",
    )
    p.add_argument("--json", action="store_true", help="Emit structured JSON.")
    p.set_defaults(func=cmd_scope)
