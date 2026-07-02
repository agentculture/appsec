"""``appsec report`` — export the current hunt to a markdown artifact.

Re-reads the hunt from disk via :func:`~appsec.hunt.state.materialize` and
never appends events — a pure read, like :mod:`appsec.cli._commands.status`
(see also the sibling read-only verb, :mod:`appsec.cli._commands.resume`).

Renders the full hunt (scope, every recorded finding, and a coverage
summary) to a markdown artifact via
:func:`~appsec.hunt.report.export_report` (which also writes a sibling
``.json``) and prints a short summary: the artifact path, the finding
count, and the examined ratio.

Raises :class:`~appsec.cli._errors.AppsecError` when no hunt exists yet
(``materialize(store).scope is None``) — there is nothing to report.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from appsec.cli._errors import EXIT_USER_ERROR, AppsecError
from appsec.cli._render import render
from appsec.hunt import HuntStore
from appsec.hunt.coverage import coverage_report
from appsec.hunt.report import export_report
from appsec.hunt.state import HuntState, materialize

#: Default ``report`` artifact path when ``--out`` is not given.
_DEFAULT_OUT = "appsec-report.md"


def _no_hunt_error() -> AppsecError:
    return AppsecError(
        code=EXIT_USER_ERROR,
        message="no active hunt",
        remediation="run 'appsec scope' first",
    )


def _load_state() -> HuntState:
    """Materialize the current hunt, raising if none has been started."""
    state = materialize(HuntStore())
    if state.scope is None:
        raise _no_hunt_error()
    return state


# --- report ----------------------------------------------------------------


def _report_human(payload: dict[str, Any]) -> str:
    return (
        f"wrote report to {payload['path']} "
        f"({payload['finding_count']} finding(s), "
        f"{payload['examined_ratio']:.0%} examined)"
    )


def _report_payload(state: HuntState, path: Path) -> dict[str, Any]:
    coverage = coverage_report(state)
    return {
        "verb": "report",
        "path": str(path),
        "finding_count": len(state.findings),
        "examined_ratio": coverage["examined_ratio"],
        "coverage": coverage,
    }


def cmd_report(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    state = _load_state()

    out = getattr(args, "out", None) or _DEFAULT_OUT
    path = export_report(state, out)

    payload = _report_payload(state, path)
    render(payload, json_mode=json_mode, human=_report_human)
    return 0


# --- registration --------------------------------------------------------


def register(sub: argparse._SubParsersAction) -> None:
    report_parser = sub.add_parser(
        "report",
        help="Export the current hunt (scope, findings, coverage) to a markdown report.",
    )
    report_parser.add_argument(
        "--out",
        metavar="FILE",
        default=None,
        help=f"Report output path (default: {_DEFAULT_OUT}).",
    )
    report_parser.add_argument("--json", action="store_true", help="Emit structured JSON.")
    report_parser.set_defaults(func=cmd_report)
