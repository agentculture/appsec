"""Structured finding model + recorder for the resumable vulnerability hunt.

A :class:`Finding` is the durable record of one confirmed-or-suspected
vulnerability: where it lives, what class of vulnerability it is, how
severe it is, the evidence for it, and its current disposition. Recording
one is a single opaque :func:`~appsec.hunt.events.finding_recorded` event
appended to the hunt's :class:`~appsec.hunt.store.HuntStore` — the event
model treats the finding payload as opaque; this module is what gives that
payload its shape and validation.

``id`` is generated deterministically from ``location`` + ``vuln_class``
when not supplied (a SHA-256 digest, truncated) so recording the "same"
finding twice, or in tests, is reproducible without any randomness.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from appsec.cli._errors import EXIT_USER_ERROR, AppsecError
from appsec.hunt.events import finding_recorded
from appsec.hunt.store import HuntStore
from appsec.knowledge import SEVERITIES

#: Canonical finding-status vocabulary. ``"open"`` is the default on creation.
FINDING_STATUSES = ("open", "confirmed", "false_positive", "fixed")

__all__ = [
    "FINDING_STATUSES",
    "Finding",
    "record_finding",
]


def _generate_id(location: str, vuln_class: str) -> str:
    """A short, deterministic id derived from ``location`` + ``vuln_class``.

    Deliberately not random: the same location/class pair always yields the
    same id, which keeps tests (and re-recording the same finding) stable.
    """
    digest = hashlib.sha256(f"{location}|{vuln_class}".encode("utf-8")).hexdigest()
    return digest[:12]


def _validate_severity(severity: str) -> None:
    if severity not in SEVERITIES:
        raise AppsecError(
            code=EXIT_USER_ERROR,
            message=f"invalid finding severity: {severity!r}",
            remediation=f"use one of {sorted(SEVERITIES)}",
        )


def _validate_status(status: str) -> None:
    if status not in FINDING_STATUSES:
        raise AppsecError(
            code=EXIT_USER_ERROR,
            message=f"invalid finding status: {status!r}",
            remediation=f"use one of {list(FINDING_STATUSES)}",
        )


@dataclass
class Finding:
    """A single recorded vulnerability finding.

    ``id``
        Stable id; auto-generated from ``location`` + ``vuln_class`` (via
        :func:`_generate_id`) when left unset.
    ``location``
        File:line or component where the finding lives.
    ``vuln_class``
        Free-form OWASP category and/or CWE tag, e.g.
        ``"A03:2021-Injection / CWE-89"``.
    ``severity``
        One of :data:`appsec.knowledge.SEVERITIES`.
    ``evidence``
        Notes / evidence supporting the finding.
    ``cwe``
        Optional canonical CWE id, e.g. ``"CWE-89"``.
    ``status``
        One of :data:`FINDING_STATUSES`; defaults to ``"open"``.
    ``item_id``
        Optional id of the checklist item this finding relates to.
    """

    location: str
    vuln_class: str
    severity: str
    evidence: str
    cwe: str | None = None
    status: str = "open"
    item_id: str | None = None
    id: str | None = None

    def __post_init__(self) -> None:
        _validate_severity(self.severity)
        _validate_status(self.status)
        if self.id is None:
            self.id = _generate_id(self.location, self.vuln_class)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping with every field."""
        return {
            "id": self.id,
            "location": self.location,
            "vuln_class": self.vuln_class,
            "cwe": self.cwe,
            "severity": self.severity,
            "evidence": self.evidence,
            "status": self.status,
            "item_id": self.item_id,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        """Reconstruct a :class:`Finding` from a mapping (see :meth:`to_dict`)."""
        return cls(
            location=d["location"],
            vuln_class=d["vuln_class"],
            severity=d["severity"],
            evidence=d["evidence"],
            cwe=d.get("cwe"),
            status=d.get("status", "open"),
            item_id=d.get("item_id"),
            id=d.get("id"),
        )


def record_finding(store: HuntStore, finding: Finding) -> None:
    """Append exactly one ``finding_recorded`` event for ``finding`` to ``store``."""
    store.append(finding_recorded(finding.to_dict()))
