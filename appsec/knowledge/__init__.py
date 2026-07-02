"""Declarative OWASP/CWE vulnerability knowledge base loader.

The knowledge base is authored as **data** — YAML files under this package
directory (or an injected ``path`` for testing) — never as Python code.
Adding a vulnerability class, or a new project-type mapping, means adding or
editing a YAML entry; this module never changes as a result.

Taxonomy
--------
Every entry is grounded in an OWASP Top 10 (2021) category (``owasp``, e.g.
``"A03:2021-Injection"``) and carries a canonical CWE identifier (``cwe``,
e.g. ``"CWE-89"``). Severity (``default_severity``) is one of ``"Low"``,
``"Medium"``, ``"High"``, ``"Critical"`` — deliberately not CVSS, which
requires a live scoring context (attack vector, exploit maturity, etc.) this
static knowledge base does not have.

Priority convention
--------------------
``priority`` is an **integer where lower means check earlier / higher
value** (``1`` is the highest-priority check). This mirrors natural sort
order: sorting entries by ``priority`` ascending yields the recommended scan
order. Priority is scoped per source file / domain, not globally unique.

Schema
------
Every entry (a YAML mapping) MUST contain:

``id``
    Stable slug, unique across the whole knowledge base (e.g.
    ``"web-sql-injection"``).
``domain``
    One of ``"web_api"``, ``"cli_library"`` (see :data:`DOMAINS`).
``owasp``
    OWASP Top 10 2021 category string, e.g. ``"A03:2021-Injection"``.
``cwe``
    Canonical CWE id, e.g. ``"CWE-89"``.
``title``
    Short human title.
``what_to_look_for``
    Probe text: what the vulnerability looks like.
``where_to_look``
    Where in a codebase to check, e.g. "DB query builders, string-formatted
    SQL".
``priority``
    Integer; lower = check earlier / higher value (see above).
``default_severity``
    One of ``"Low"``, ``"Medium"``, ``"High"``, ``"Critical"`` (see
    :data:`SEVERITIES`).

Any entry missing a required field, or using a value outside the allowed
sets for ``domain``/``default_severity``, causes :func:`load_knowledge` to
raise ``ValueError`` naming the offending file and entry.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

#: Allowed values for the ``domain`` field.
DOMAINS = frozenset({"web_api", "cli_library"})

#: Allowed values for the ``default_severity`` field. Deliberately not CVSS.
SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})

#: Fields every KB entry must define.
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

_DEFAULT_KB_DIR = Path(__file__).resolve().parent


def _validate_entry(raw_entry: Any, *, source: Path, index: int) -> dict[str, Any]:
    """Validate a single raw YAML entry against the KB schema.

    Raises ``ValueError`` naming ``source`` and the offending entry (by
    ``id`` when available, else its positional index) on any violation.
    """
    if not isinstance(raw_entry, dict):
        raise ValueError(
            f"{source}: entry #{index} is not a mapping (got {type(raw_entry).__name__})"
        )

    missing = [field for field in REQUIRED_FIELDS if field not in raw_entry]
    if missing:
        entry_ref = raw_entry.get("id", f"#{index}")
        missing_str = ", ".join(missing)
        raise ValueError(
            f"{source}: entry {entry_ref!r} is missing required field(s): {missing_str}"
        )

    entry_id = raw_entry["id"]

    if raw_entry["domain"] not in DOMAINS:
        raise ValueError(
            f"{source}: entry {entry_id!r} has invalid domain {raw_entry['domain']!r}; "
            f"must be one of {sorted(DOMAINS)}"
        )

    if raw_entry["default_severity"] not in SEVERITIES:
        raise ValueError(
            f"{source}: entry {entry_id!r} has invalid default_severity "
            f"{raw_entry['default_severity']!r}; must be one of {sorted(SEVERITIES)}"
        )

    return raw_entry


def load_knowledge(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load and validate every KB entry from ``*.yaml`` files under ``path``.

    Args:
        path: Directory to scan for ``*.yaml`` files. Defaults to this
            package's own directory (the v1 knowledge base). Tests inject a
            temp directory here to exercise the loader in isolation.

    Returns:
        A flat list of validated entry mappings, in file-name then
        in-file order.

    Raises:
        ValueError: if any ``*.yaml`` file's top level is not a list, any
            entry is not a mapping, any entry is missing a required field,
            any entry has a ``domain``/``default_severity`` outside the
            allowed set, or the same ``id`` appears more than once. The
            message names the offending file (and entry, where applicable).
    """
    kb_dir = Path(path) if path is not None else _DEFAULT_KB_DIR

    entries: list[dict[str, Any]] = []
    seen_ids: dict[str, Path] = {}

    for yaml_file in sorted(kb_dir.glob("*.yaml")):
        with yaml_file.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)

        if data is None:
            continue

        if not isinstance(data, list):
            raise ValueError(
                f"{yaml_file}: expected a top-level YAML list of entries, "
                f"got {type(data).__name__}"
            )

        for index, raw_entry in enumerate(data):
            entry = _validate_entry(raw_entry, source=yaml_file, index=index)

            entry_id = entry["id"]
            if entry_id in seen_ids:
                raise ValueError(
                    f"{yaml_file}: duplicate entry id {entry_id!r} "
                    f"(already defined in {seen_ids[entry_id]})"
                )
            seen_ids[entry_id] = yaml_file

            entries.append(entry)

    return entries


def entries_for_domain(entries: list[dict[str, Any]], domain: str) -> list[dict[str, Any]]:
    """Filter a previously-loaded entry list down to a single ``domain``."""
    return [entry for entry in entries if entry.get("domain") == domain]
