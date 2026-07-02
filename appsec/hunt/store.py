"""Append-only JSONL persistence for the resumable vulnerability hunt.

:class:`HuntStore` is a thin, crash-safe wrapper over a JSON Lines file:
every :meth:`~HuntStore.append` writes exactly one event as one line and
``fsync``s it to disk, and :meth:`~HuntStore.read` tolerates a single
truncated trailing line (the signature of a ``kill -9`` mid-write) while
still surfacing genuine mid-file corruption.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from appsec.hunt.events import Event, event_from_line, event_to_line

# Default on-disk location, relative to the current working directory.
DEFAULT_STORE_PATH = Path(".appsec/hunt.jsonl")


class HuntStore:
    """An append-only JSONL event log for one hunt.

    The backing path is injectable so tests can point it at a tmp file; it
    defaults to :data:`DEFAULT_STORE_PATH`.
    """

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path) if path is not None else DEFAULT_STORE_PATH

    def append(self, event: Event) -> None:
        """Append one event as exactly one line, then flush and ``fsync``.

        Stamps ``event.ts`` with the current UTC time when it is unset and
        creates the parent directory if it is missing.
        """
        if event.ts is None:
            event.ts = datetime.now(timezone.utc).isoformat()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = event_to_line(event)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def read(self) -> list[Event]:
        """Return every well-formed event, in write order.

        A truncated final line (no trailing newline, e.g. a crash mid-write)
        is tolerated and dropped. A malformed line anywhere earlier is real
        corruption and raises :class:`ValueError`.
        """
        if not self.path.exists():
            return []
        with open(self.path, "r", encoding="utf-8") as fh:
            raw_lines = fh.readlines()
        events: list[Event] = []
        last = len(raw_lines) - 1
        for index, raw in enumerate(raw_lines):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                events.append(event_from_line(stripped))
            except ValueError:
                if index == last and not raw.endswith("\n"):
                    # Truncated final write: tolerate and stop.
                    break
                raise
        return events

    def __iter__(self) -> Iterator[Event]:
        return iter(self.read())
