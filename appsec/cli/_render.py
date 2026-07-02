"""Dual-operator render layer over :mod:`appsec.cli._output`.

Every hunt verb produces a payload (a ``dict``) that must be legible to two
different operators:

- an **agent**, which wants stable-key, machine-parseable JSON on stdout and
  nothing else — no prose, no progress chatter mixed in;
- a **human**, which wants readable prose on stdout, with any supplementary
  counts or hints routed to stderr so they don't clutter the result.

:func:`render` is the single chokepoint both operator modes flow through, so
every hunt verb built on top of it gets this split for free instead of
reimplementing it per-verb.
"""

from __future__ import annotations

from typing import Callable

from appsec.cli._output import emit_diagnostic, emit_result


def render(
    payload: dict,
    *,
    json_mode: bool,
    human: Callable[[dict], str],
    diagnostics: list[str] | None = None,
) -> None:
    """Render ``payload`` for the current operator mode.

    - ``json_mode=True``: writes ``payload`` as stable-key JSON to stdout via
      :func:`emit_result` and nothing else touches stdout. "Stable-key" means
      insertion order is preserved (never sorted), so rendering the same
      payload twice yields byte-identical stdout.
    - ``json_mode=False``: writes ``human(payload)`` (prose) to stdout via
      :func:`emit_result`.

    In both modes, each entry in ``diagnostics`` is written to stderr via
    :func:`emit_diagnostic` — diagnostics never reach stdout, so agent-mode
    JSON parsing is never at risk of tripping over them.
    """
    if json_mode:
        emit_result(payload, json_mode=True)
    else:
        emit_result(human(payload), json_mode=False)

    for diagnostic in diagnostics or []:
        emit_diagnostic(diagnostic)
