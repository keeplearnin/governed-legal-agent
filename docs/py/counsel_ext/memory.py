"""Agent memory at user, org and matter scope — start narrow, prove, expand.

Phase plan encoded in MemoryPolicy.enabled_scopes (per org, admin-controlled):
  Phase 1  USER   preferences only (format, tone, defaults). Default ON.
  Phase 2  ORG    firm knowledge (style guides, playbooks). Writes need admin approval.
  Phase 3  MATTER facts about a matter; live inside the matter boundary and inherit
                  its ethical walls. Never promoted to user/org scope.

Guardrails on every write:
  - secrets/PII are refused (SSNs, card numbers, credentials)
  - client-specific facts are refused at USER/ORG scope (would leak across matters)
  - destinations are refused: memory holds preferences, never an address or link to send to
  - instruction-like text is refused (best effort: a reworded instruction can get through,
    which is why memory can never grant a tool or an approval)
  - every item carries provenance, an owner, a retention deadline and a status
User control: inspect, confirm/reject suggestions, forget. Admin control: enable
scopes, set retention, purge. Every action is audited (digests, never the text).
Evidence for expanding: recall/use counters and correction (forget) rates in stats().
"""
from __future__ import annotations

import itertools
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

from .audit import AuditLog, digest
from .gateway import looks_like_injection
from .policy import PermissionDenied, PolicyEngine
from .tenancy import Principal, Role

DAY = 86_400.0


class Scope(str, Enum):
    USER = "user"
    ORG = "org"
    MATTER = "matter"


class MStatus(str, Enum):
    PROPOSED = "proposed"
    ACTIVE = "active"
    REJECTED = "rejected"
    DELETED = "deleted"


DESTINATION = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|\bhttps?://|\bwww\.", re.I)


class MemoryGuardError(Exception):
    pass


SENSITIVE = {
    "US SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "payment card": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
    "credential": re.compile(r"\b(password|passcode|api[_ -]?key|secret key)\b\s*[:=]?", re.I),
}


@dataclass
class MemoryItem:
    item_id: str
    org_id: str
    scope: Scope
    owner: str                 # user_id | org_id | matter_id
    text: str
    source: str                # provenance: "explicit:<conv>", "suggested:<conv>", "admin"
    created_by: str
    created_at: float
    expires_at: float | None
    status: MStatus
    uses: int = 0


@dataclass
class MemoryPolicy:
    enabled_scopes: set[Scope] = field(default_factory=lambda: {Scope.USER})
    retention_days: dict[Scope, int | None] = field(
        default_factory=lambda: {Scope.USER: 365, Scope.ORG: 730, Scope.MATTER: None})


def _tokens(text: str) -> set[str]:
    return {w.strip(".,:;!?()'\"").lower() for w in text.split() if len(w) > 2}


class MemoryStore:
    def __init__(self, policy_engine: PolicyEngine, now: Callable[[], float] = time.time) -> None:
        self.pe = policy_engine
        self.audit: AuditLog = policy_engine.audit
        self.now = now
        self.policies: dict[str, MemoryPolicy] = {}
        self.items: dict[str, MemoryItem] = {}
        self._ids = itertools.count(1)

    # ---- admin -----------------------------------------------------------------
    def policy_for(self, org_id: str) -> MemoryPolicy:
        return self.policies.setdefault(org_id, MemoryPolicy())

    def configure(self, admin: Principal, *, enabled_scopes: set[Scope] | None = None,
                  retention_days: dict[Scope, int | None] | None = None) -> MemoryPolicy:
        self.pe.require(admin, "memory.admin.configure", f"memory:{admin.org_id}")
        pol = self.policy_for(admin.org_id)
        if enabled_scopes is not None:
            pol.enabled_scopes = set(enabled_scopes)
        if retention_days:
            pol.retention_days.update(retention_days)
        self.audit.record(org_id=admin.org_id, actor=admin.user_id, action="memory.configure",
                          resource=admin.org_id, decision="info",
                          scopes=sorted(s.value for s in pol.enabled_scopes))
        return pol

    def purge(self, admin: Principal, *, user_id: str | None = None, scope: Scope | None = None) -> int:
        self.pe.require(admin, "memory.admin.purge", f"memory:{admin.org_id}")
        n = 0
        for it in self.items.values():
            if it.org_id == admin.org_id and it.status is not MStatus.DELETED \
                    and (user_id is None or it.created_by == user_id) and (scope is None or it.scope is scope):
                self._tombstone(it)
                n += 1
        self.audit.record(org_id=admin.org_id, actor=admin.user_id, action="memory.purge",
                          resource=user_id or admin.org_id, decision="allow", count=n)
        return n

    # ---- writes ------------------------------------------------------------------
    def propose(self, p: Principal, text: str, scope: Scope, *, source: str,
                matter_id: str | None = None, explicit: bool = True) -> MemoryItem:
        pol = self.policy_for(p.org_id)
        if scope not in pol.enabled_scopes:
            self._deny(p, scope, f"{scope.value} memory is not enabled for this org")
        for label, rx in SENSITIVE.items():
            if rx.search(text):
                self._deny(p, scope, f"refused: looks like a {label}")
        if DESTINATION.search(text):
            # deterministic, unlike the injection heuristic: an address or link in memory is a
            # standing instruction waiting for a model to act on it
            self._deny(p, scope, "refused: memory holds preferences, never an email address or link")
        if looks_like_injection(text):
            # memory is re-read in every later conversation: an injected instruction stored here
            # would persist (memory poisoning), so instruction-like text is never remembered
            self._deny(p, scope, "refused: reads like instructions to the AI (memory poisoning)")
        if scope is Scope.MATTER:
            if not matter_id:
                self._deny(p, scope, "matter memory needs a matter_id")
            ok, why = self.pe.directory.can_access_matter(p, matter_id)
            if not ok:
                self._deny(p, scope, why)
            owner = matter_id
        else:
            leak = self._client_specific(p.org_id, text)
            if leak:
                self._deny(p, scope, f"mentions client/matter '{leak}' — store it as matter memory instead")
            owner = p.user_id if scope is Scope.USER else p.org_id

        status = MStatus.ACTIVE
        if scope is Scope.ORG or (scope is Scope.USER and not explicit):
            status = MStatus.PROPOSED            # admin approval / user confirmation required
        days = pol.retention_days.get(scope)
        item = MemoryItem(item_id=f"mem-{next(self._ids)}", org_id=p.org_id, scope=scope, owner=owner,
                          text=text, source=source, created_by=p.user_id, created_at=self.now(),
                          expires_at=self.now() + days * DAY if days else None, status=status)
        self.items[item.item_id] = item
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="memory.write", resource=item.item_id,
                          decision="allow", scope=scope.value, status=status.value,
                          text_digest=digest(text), source=source)
        return item

    def confirm(self, p: Principal, item_id: str) -> MemoryItem:
        it = self._get(p, item_id)
        if it.status is not MStatus.PROPOSED:
            raise ValueError(f"{item_id} is {it.status.value}")
        if it.scope is Scope.ORG:
            self.pe.require(p, "memory.org.approve", item_id)
        elif it.owner != p.user_id:
            raise PermissionDenied("only the user can confirm their own memory")
        it.status = MStatus.ACTIVE
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="memory.confirm", resource=item_id,
                          decision="allow")
        return it

    def forget(self, p: Principal, item_id: str) -> None:
        it = self._get(p, item_id)
        mine = (it.scope is Scope.USER and it.owner == p.user_id) or (
            it.scope is Scope.MATTER and it.created_by == p.user_id
            and self.pe.directory.can_access_matter(p, it.owner)[0])
        if not (mine or self.pe.has_role(p, Role.SECURITY_ADMIN)
                or (it.scope is Scope.ORG and self.pe.has_role(p, Role.ORG_ADMIN))):
            raise PermissionDenied("cannot delete this memory")
        self._tombstone(it)
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="memory.forget", resource=item_id,
                          decision="allow")

    # ---- reads -------------------------------------------------------------------
    def recall(self, p: Principal, query: str, *, matter_id: str | None = None, k: int = 5) -> list[MemoryItem]:
        pol = self.policy_for(p.org_id)
        q = _tokens(query)
        scored: list[tuple[float, MemoryItem]] = []
        for it in self.items.values():
            if not self._visible(p, it, matter_id, pol):
                continue
            overlap = len(q & _tokens(it.text))
            # user preferences apply broadly; org/matter knowledge must be relevant
            score = overlap + (1.0 if it.scope is Scope.USER else 0.0)
            if score > 0:
                scored.append((score, it))
        scored.sort(key=lambda s: -s[0])
        hits = [it for _, it in scored[:k]]
        for it in hits:
            it.uses += 1
        if hits:
            self.audit.record(org_id=p.org_id, actor=p.user_id, action="memory.recall",
                              resource=matter_id or "-", decision="info", items=[i.item_id for i in hits])
        return hits

    def inspect(self, p: Principal) -> list[MemoryItem]:
        """'What do you remember about me?'"""
        return [it for it in self.items.values()
                if it.org_id == p.org_id and it.created_by == p.user_id and it.status is not MStatus.DELETED]

    def pending_org_approvals(self, admin: Principal) -> list[MemoryItem]:
        self.pe.require(admin, "memory.org.approve", f"memory:{admin.org_id}")
        return [it for it in self.items.values()
                if it.org_id == admin.org_id and it.scope is Scope.ORG and it.status is MStatus.PROPOSED]

    def stats(self, org_id: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for it in self.items.values():
            if it.org_id == org_id:
                key = f"{it.scope.value}.{it.status.value}"
                out[key] = out.get(key, 0) + 1
                out["uses"] = out.get("uses", 0) + it.uses
        return out

    # ---- helpers -------------------------------------------------------------------
    def _visible(self, p: Principal, it: MemoryItem, matter_id: str | None, pol: MemoryPolicy) -> bool:
        if it.org_id != p.org_id or it.status is not MStatus.ACTIVE or it.scope not in pol.enabled_scopes:
            return False
        if it.expires_at is not None and it.expires_at < self.now():
            return False
        if it.scope is Scope.USER:
            return it.owner == p.user_id
        if it.scope is Scope.MATTER:
            return it.owner == matter_id and self.pe.directory.can_access_matter(p, it.owner)[0]
        return True

    def _client_specific(self, org_id: str, text: str) -> str | None:
        low = text.lower()
        for m in self.pe.directory.matters.values():
            if m.org_id != org_id:
                continue
            if m.matter_id.lower() in low:
                return m.matter_id
            for name in re.split(r"\s+(?:v\.?|vs\.?|/|&|and)\s+", m.client):
                if len(name) > 2 and re.search(rf"\b{re.escape(name.lower())}\b", low):
                    return name
        return None

    def _tombstone(self, it: MemoryItem) -> None:
        it.text = f"<deleted:{digest(it.text)}>"
        it.status = MStatus.DELETED

    def _deny(self, p: Principal, scope: Scope, reason: str) -> None:
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="memory.write", resource=scope.value,
                          decision="deny", reason=reason)
        raise MemoryGuardError(reason)

    def _get(self, p: Principal, item_id: str) -> MemoryItem:
        it = self.items.get(item_id)
        if it is None or it.org_id != p.org_id:
            raise KeyError(item_id)
        return it
