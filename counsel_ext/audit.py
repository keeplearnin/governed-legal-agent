"""Append-only, hash-chained audit log.

Design choices, and why:
- Every decision (allow AND deny) is logged with the reason, so an admin can
  answer "who accessed what, through which skill and connector, and why was it allowed?"
- Content is never logged — only ids and SHA-256 digests of arguments. Logging a
  privileged document into a log store would itself be a confidentiality problem.
- Each entry hashes the previous entry, so silent edits or deletions are detectable.
  In production: write to WORM storage and anchor the head hash externally.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any


def digest(value: Any) -> str:
    """Stable SHA-256 of any JSON-serialisable value (used to log args without content)."""
    raw = json.dumps(value, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()[:16]


@dataclass
class AuditEvent:
    seq: int
    ts: float
    org_id: str
    actor: str
    action: str
    resource: str
    decision: str               # "allow" | "deny" | "info"
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = ""
    hash: str = ""

    def compute_hash(self) -> str:
        body = asdict(self)
        body.pop("hash")
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


class AuditLog:
    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    def record(self, *, org_id: str, actor: str, action: str, resource: str,
               decision: str, reason: str = "", **details: Any) -> AuditEvent:
        prev = self._events[-1].hash if self._events else "genesis"
        ev = AuditEvent(seq=len(self._events), ts=time.time(), org_id=org_id, actor=actor,
                        action=action, resource=resource, decision=decision, reason=reason,
                        details=details, prev_hash=prev)
        ev.hash = ev.compute_hash()
        self._events.append(ev)
        return ev

    def verify(self) -> tuple[bool, str]:
        prev = "genesis"
        for ev in self._events:
            if ev.prev_hash != prev:
                return False, f"chain broken at seq {ev.seq}"
            if ev.compute_hash() != ev.hash:
                return False, f"entry {ev.seq} was modified"
            prev = ev.hash
        return True, f"{len(self._events)} entries verified"

    def query(self, org_id: str, *, action: str | None = None, actor: str | None = None,
              decision: str | None = None) -> list[AuditEvent]:
        return [e for e in self._events
                if e.org_id == org_id
                and (action is None or e.action.startswith(action))
                and (actor is None or e.actor == actor)
                and (decision is None or e.decision == decision)]

    def __len__(self) -> int:
        return len(self._events)
