"""``appsec learn`` — threat-model framing + methodology scaffolding.

With no arguments, ``learn`` orients an operator (human or agent) into an
application-security frame of mind: how to think about the target, and a
short, ordered set of concrete next actions to take before touching code.

With ``--scaffold <domain>``, it additionally writes two reusable,
vendorable artifacts for that domain — a portable checklist template a
later hunt can load, and a Claude Code SKILL.md wrapper for humans/agents.
See :mod:`appsec.scaffold` for the artifact shapes.
"""

from __future__ import annotations

import argparse

from appsec.cli._render import render
from appsec.knowledge import DOMAINS
from appsec.scaffold import write_scaffold

# Threat-model framing: how to *think* about a target, not a generic blurb.
_FRAMING = (
    "Think like an attacker building a threat model, not like a linter: for "
    "every trust boundary the target crosses (untrusted input, a network "
    "peer, the filesystem, a subprocess, deserialization), ask what happens "
    "when that boundary receives adversarial input instead of well-formed "
    "input."
)

# Concrete, ordered next actions — scope, then derive the checklist, then
# work it in priority order.
_NEXT_ACTIONS = (
    "1. Scope the target: identify project type, languages/frameworks, and "
    "attack surface (network-facing API? CLI/library consuming untrusted "
    "input? both?).",
    "2. Derive the checklist: pick the closest domain "
    f"({', '.join(sorted(DOMAINS))}) and pull its OWASP/CWE-grounded "
    "checklist (run `appsec learn --scaffold <domain>`).",
    "3. Work the highest-priority checklist classes first — lower "
    "`priority` means check earlier / higher value — recording a finding "
    "or an explicit clear for every item.",
)


def _framing_message() -> str:
    lines = [_FRAMING, "", "Next actions:"]
    lines.extend(_NEXT_ACTIONS)
    return "\n".join(lines)


def _human(payload: dict) -> str:
    return payload["message"]


def _framing_payload() -> dict[str, object]:
    return {
        "verb": "learn",
        "framing": _FRAMING,
        "next_actions": list(_NEXT_ACTIONS),
        "message": _framing_message(),
    }


def _scaffold_payload(domain: str, out_dir: str) -> dict[str, object]:
    paths = write_scaffold(domain, out_dir)
    template = str(paths["template"])
    skill = str(paths["skill"])
    return {
        "verb": "learn",
        "scaffold": domain,
        "template": template,
        "skill": skill,
        "message": (
            f"wrote appsec hunt scaffold for domain '{domain}': "
            f"{template} (portable template), {skill} (Claude Code skill)"
        ),
    }


def cmd_learn(args: argparse.Namespace) -> int:
    json_mode = bool(getattr(args, "json", False))
    domain = getattr(args, "scaffold", None)

    if domain is not None:
        out_dir = getattr(args, "out", None) or "."
        render(_scaffold_payload(domain, out_dir), json_mode=json_mode, human=_human)
        return 0

    render(_framing_payload(), json_mode=json_mode, human=_human)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "learn", help="Threat-model framing + next actions; --scaffold writes a checklist kit."
    )
    p.add_argument("--json", action="store_true", help="Emit structured JSON.")
    p.add_argument(
        "--scaffold",
        metavar="DOMAIN",
        help=(
            "Write a portable checklist template + SKILL.md for DOMAIN "
            f"(one of {sorted(DOMAINS)})."
        ),
    )
    p.add_argument(
        "--out",
        metavar="DIR",
        help="Directory to write --scaffold artifacts into (default: current directory).",
    )
    p.set_defaults(func=cmd_learn)
