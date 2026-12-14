"""Tamper-evident audit log.

Each entry stores the SHA-256 of the previous entry, so editing, deleting or
reordering any line breaks the chain from that point on. (Anyone who can
rewrite the whole file can rebuild the chain; in production, ship entries to
append-only storage or anchor the latest hash somewhere else.)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

GENESIS = "0" * 64


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self.entries: list[dict] = []
        if self.path and self.path.exists():
            self.entries = [json.loads(l) for l in self.path.read_text(encoding="utf-8").splitlines() if l]

    def record(self, session: str, event: str, **data) -> dict:
        entry = {
            "seq": len(self.entries) + 1,
            "session": session,
            "event": event,
            "data": data,
            "prev": self.entries[-1]["hash"] if self.entries else GENESIS,
        }
        entry["hash"] = _digest(entry)
        self.entries.append(entry)
        if self.path:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def events(self, event: str | None = None) -> list[dict]:
        return [e for e in self.entries if event is None or e["event"] == event]


def verify(path: Path) -> list[str]:
    """Return a list of problems; empty means the chain is intact."""
    problems, prev = [], GENESIS
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            problems.append(f"line {n}: not valid JSON")
            break
        if e.get("prev") != prev:
            problems.append(f"line {n}: chain broken (entry was removed, added or reordered)")
        if _digest(e) != e.get("hash"):
            problems.append(f"line {n}: contents changed after it was written")
        if e.get("seq") != n:
            problems.append(f"line {n}: sequence number {e.get('seq')} out of place")
        prev = e.get("hash")
    return problems
