"""``appsec finding`` — record and list structured findings against a hunt.

``finding add`` builds a :class:`~appsec.hunt.findings.Finding` from CLI
flags and records it (one ``finding_recorded`` event) via
:func:`~appsec.hunt.findings.record_finding`. ``finding list`` renders every
finding materialized so far from the hunt's event log. Both subactions
require a hunt to already exist (``appsec scope`` must have run first) and
fail with a structured :class:`~appsec.cli._errors.AppsecError` otherwise.

The subaction is a plain positional ``action`` (``{add, list}``, default
``"list"``) rather than a nested subparser — simple enough to keep the
handler testable via a plain :class:`argparse.Namespace`, no CLI round-trip
required.
"""

from __future__ import annotations

import argparse

from appsec.cli._errors import EXIT_USER_ERROR, AppsecError
from appsec.cli._render import render
from appsec.hunt import HuntStore, item_state_changed
from appsec.hunt.findings import Finding, record_finding
from appsec.hunt.state import HuntState, materialize

_ACTIONS = ("add", "list")


def _no_hunt_error() -> AppsecError:
    return AppsecError(
        code=EXIT_USER_ERROR,
        message="no hunt in progress",
        remediation="run 'appsec scope' first",
    )


def _unknown_item_error(item_id: str) -> AppsecError:
    return AppsecError(
        code=EXIT_USER_ERROR,
        message=f"unknown checklist item: {item_id!r}",
        remediation="record findings against an item id from the current checklist",
    )


def _add_human(payload: dict) -> str:
    finding = payload["finding"]
    item_suffix = f" [item: {finding['item_id']}]" if finding["item_id"] else ""
    return (
        f"recorded finding {finding['id']}: {finding['location']} — "
        f"{finding['vuln_class']} ({finding['severity']}, {finding['status']}){item_suffix}"
    )


def _list_human(payload: dict) -> str:
    findings = payload["findings"]
    if not findings:
        return "no findings recorded."
    lines = [f"{len(findings)} finding(s):"]
    for finding in findings:
        lines.append(
            f"- {finding['id']}: {finding['location']} — "
            f"{finding['vuln_class']} ({finding['severity']}, {finding['status']})"
        )
    return "\n".join(lines)


def _cmd_add(args: argparse.Namespace, store: HuntStore, state: HuntState) -> int:
    item_id = getattr(args, "item", None)
    if item_id is not None and item_id not in state.items:
        raise _unknown_item_error(item_id)

    finding = Finding(
        location=args.location,
        vuln_class=args.vuln_class,
        severity=args.severity,
        evidence=args.evidence,
        cwe=getattr(args, "cwe", None),
        status=getattr(args, "status", None) or "open",
        item_id=item_id,
    )
    record_finding(store, finding)

    # Recording a finding against a checklist item advances that item's state to
    # "finding", so coverage and resume reflect that the item has been worked.
    if item_id is not None:
        store.append(item_state_changed(item_id=item_id, state="finding"))

    json_mode = bool(getattr(args, "json", False))
    render(
        {"verb": "finding", "action": "add", "finding": finding.to_dict()},
        json_mode=json_mode,
        human=_add_human,
    )
    return 0


def _cmd_list(args: argparse.Namespace, state: HuntState) -> int:
    json_mode = bool(getattr(args, "json", False))
    findings = state.findings
    render(
        {"verb": "finding", "action": "list", "findings": findings, "count": len(findings)},
        json_mode=json_mode,
        human=_list_human,
    )
    return 0


def cmd_finding(args: argparse.Namespace) -> int:
    action = getattr(args, "action", None) or "list"

    store = HuntStore()
    state = materialize(store)
    if state.scope is None:
        raise _no_hunt_error()

    if action == "add":
        return _cmd_add(args, store, state)
    return _cmd_list(args, state)


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "finding", help="Record and list structured findings against the current hunt."
    )
    p.add_argument(
        "action",
        nargs="?",
        choices=_ACTIONS,
        default="list",
        help="'add' records a new finding; 'list' (default) shows recorded findings.",
    )
    p.add_argument("--location", metavar="LOC", help="File:line or component of the finding.")
    p.add_argument(
        "--class",
        dest="vuln_class",
        metavar="CLASS",
        help="Vulnerability class, e.g. 'A03:2021-Injection / CWE-89'.",
    )
    p.add_argument("--severity", metavar="SEVERITY", help="Low, Medium, High, or Critical.")
    p.add_argument("--evidence", metavar="EVIDENCE", help="Evidence / notes for the finding.")
    p.add_argument("--cwe", metavar="CWE", default=None, help="Canonical CWE id, e.g. 'CWE-89'.")
    p.add_argument(
        "--status",
        metavar="STATUS",
        default="open",
        help="open, confirmed, false_positive, or fixed (default: open).",
    )
    p.add_argument(
        "--item",
        dest="item",
        metavar="ITEM_ID",
        default=None,
        help="Checklist item id this finding relates to.",
    )
    p.add_argument("--json", action="store_true", help="Emit structured JSON.")
    p.set_defaults(func=cmd_finding)
