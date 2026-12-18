"""Firm-wide stop for agent tool use. Every Gateway has one; it is the first check on every call.

One firm's stop never touches another firm: an admin engages or releases it for their own org,
and there is no way to name a different one. Both actions need an admin role and are audited.
In production the state lives in a store every gateway node reads, not in this process.
"""
from __future__ import annotations

from dataclasses import dataclass

from .policy import PolicyEngine
from .tenancy import Principal


@dataclass(frozen=True)
class Stop:
    reason: str
    engaged_by: str


class KillSwitch:
    def __init__(self, policy: PolicyEngine) -> None:
        self.policy = policy
        self._stops: dict[str, Stop] = {}          # org_id -> the stop in force

    def status(self, org_id: str) -> Stop | None:
        return self._stops.get(org_id)

    def engage(self, admin: Principal, reason: str) -> None:
        self.policy.require(admin, "killswitch.engage", f"org:{admin.org_id}")
        if not reason.strip():
            raise ValueError("a firm-wide stop needs a reason")
        self._stops[admin.org_id] = Stop(reason.strip(), admin.user_id)
        self._record(admin, "killswitch.engaged", reason.strip())

    def release(self, admin: Principal) -> None:
        self.policy.require(admin, "killswitch.release", f"org:{admin.org_id}")
        if self._stops.pop(admin.org_id, None) is not None:
            self._record(admin, "killswitch.released", "tool use resumed")

    def _record(self, admin: Principal, action: str, reason: str) -> None:
        self.policy.audit.record(org_id=admin.org_id, actor=admin.user_id, action=action,
                                 resource=f"org:{admin.org_id}", decision="info", reason=reason)
