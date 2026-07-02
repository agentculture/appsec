"""Boundary guardrail: appsec is a guide and state-keeper, NOT a scanner or
exploit engine (t14).

appsec never statically analyzes code for bugs itself, never runs
payloads/exploits, and never shells out to run a scanner to discover
vulnerabilities. Its outputs are guidance, checklist state, and recorded
findings ONLY. This module is the executable guardrail that enforces that
boundary so it cannot silently erode:

``FORBIDDEN_OUTPUT_FIELDS`` / ``assert_clean``
    Defend anything appsec emits (a :class:`~appsec.hunt.findings.Finding`,
    a :func:`~appsec.hunt.report.build_report` dict, ...): raise if any key
    would imply appsec ran an exploit or produced a raw scanner verdict.
``SCAN_EXEC_PATTERNS`` / ``scan_source_for_execution``
    Defend the *source*: scan ``.py`` files for signs that appsec shells
    out or executes code to discover bugs (``subprocess``, ``os.system``,
    ``os.popen``, ``os.exec*``, ``eval(``, ``exec(``, or an invocation of a
    known scanner such as ``semgrep``/``trivy``/``codeql``/``bandit``/
    ``nmap``/``sqlmap``). Run over the shipped ``appsec/`` package, this
    must return an empty list.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from appsec.cli._errors import EXIT_ENV_ERROR, AppsecError

__all__ = [
    "FORBIDDEN_OUTPUT_FIELDS",
    "assert_clean",
    "SCAN_EXEC_PATTERNS",
    "scan_source_for_execution",
]

#: Output keys that would imply appsec executed an exploit or produced a raw
#: scanner verdict. None of these may ever appear as a key anywhere in a
#: payload appsec emits.
FORBIDDEN_OUTPUT_FIELDS: frozenset[str] = frozenset(
    {
        "exploit",
        "exploit_output",
        "payload_executed",
        "scanner_verdict",
        "raw_scan_output",
        "shell_output",
        "exit_code_of_scan",
    }
)


def assert_clean(payload: dict[str, Any]) -> None:
    """Raise :class:`AppsecError` if ``payload`` contains a forbidden field.

    Recursively walks ``payload`` (through nested dicts, lists, and tuples)
    and raises the moment any :data:`FORBIDDEN_OUTPUT_FIELDS` name appears
    as a dict key anywhere in it. Returns ``None`` on success.
    """
    _walk(payload)


def _walk(node: Any) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in FORBIDDEN_OUTPUT_FIELDS:
                raise AppsecError(
                    code=EXIT_ENV_ERROR,
                    message=(
                        f"forbidden output field {key!r} would imply appsec "
                        "executed an exploit or a raw scanner"
                    ),
                    remediation=(
                        "appsec emits guidance/checklist/finding data only — remove this field"
                    ),
                )
            _walk(value)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _walk(item)


# Files/directories never scanned: the guardrail module's own source
# necessarily contains this pattern vocabulary as data (not as a live call),
# and tests deliberately construct offending fixtures.
_SKIP_FILE_NAMES = frozenset({"guardrails.py"})
_SKIP_DIR_NAMES = frozenset({"tests", "__pycache__", ".git"})

#: Regex patterns matching signs that source shells out or executes code to
#: discover bugs. Matched against call/usage syntax (``subprocess.``,
#: ``os.system(``, ``eval(``, ...) rather than bare words, and known-scanner
#: tool names are matched with word boundaries so they don't fire on
#: unrelated substrings (e.g. "unmapped" must not match "nmap").
SCAN_EXEC_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsubprocess\.\w+"),
    re.compile(r"\bos\.system\("),
    re.compile(r"\bos\.popen\("),
    re.compile(r"\bos\.exec\w*\("),
    re.compile(r"\beval\("),
    re.compile(r"\bexec\("),
    re.compile(r"\bsemgrep\b"),
    re.compile(r"\btrivy\b"),
    re.compile(r"\bcodeql\b"),
    re.compile(r"\bbandit\b"),
    re.compile(r"\bnmap\b"),
    re.compile(r"\bsqlmap\b"),
)


def _is_skipped(path: Path) -> bool:
    if path.name in _SKIP_FILE_NAMES:
        return True
    return any(part in _SKIP_DIR_NAMES for part in path.parts)


def scan_source_for_execution(root: str | Path) -> list[tuple[Path, int, str]]:
    """Scan every ``.py`` file under ``root`` for signs of shelling out or
    executing code to discover bugs.

    Skips ``guardrails.py`` (its own pattern vocabulary would otherwise
    self-match) and any ``tests``/``__pycache__``/``.git`` directory. Returns
    ``(path, lineno, snippet)`` for every offending line, in file-then-line
    order; an empty list means the tree is clean.
    """
    root = Path(root)
    offenses: list[tuple[Path, int, str]] = []
    for path in sorted(root.rglob("*.py")):
        if _is_skipped(path):
            continue
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for pattern in SCAN_EXEC_PATTERNS:
                if pattern.search(line):
                    offenses.append((path, lineno, line.strip()))
                    break
    return offenses
