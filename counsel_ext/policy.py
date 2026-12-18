"""One policy engine for every extension surface.

The point: skills, connectors and memory
must NOT each invent their own permission model. They all ask this engine, and
every answer is audited. Rules are code here; in production they'd be data
(e.g. Cedar / OPA policies) that org admins can tune within platform limits.
"""
from __future__ import annotations

from dataclasses import dataclass

from .audit import AuditLog
from .tenancy import Directory, Principal, Role


class PermissionDenied(Exception):
    pass


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str

    def __bool__(self) -> bool:
        return self.allowed


# action -> roles that may perform it (any one is enough)
RBAC: dict[str, set[Role]] = {
    "skill.create": {Role.SKILL_AUTHOR, Role.ORG_ADMIN},
    "skill.submit": {Role.SKILL_AUTHOR, Role.ORG_ADMIN},
    "skill.approve.org": {Role.ORG_ADMIN},
    "skill.deprecate": {Role.SKILL_AUTHOR, Role.ORG_ADMIN},
    "skill.retire": {Role.ORG_ADMIN},
    "connector.install": {Role.ORG_ADMIN},
    "connector.approve_tool": {Role.ORG_ADMIN},
    "memory.org.approve": {Role.ORG_ADMIN},
    "memory.admin.purge": {Role.SECURITY_ADMIN},
    "memory.admin.configure": {Role.ORG_ADMIN, Role.SECURITY_ADMIN},
    "killswitch.engage": {Role.ORG_ADMIN, Role.SECURITY_ADMIN},
    "killswitch.release": {Role.ORG_ADMIN, Role.SECURITY_ADMIN},
    "audit.read": {Role.SECURITY_ADMIN, Role.ORG_ADMIN},
}


class PolicyEngine:
    def __init__(self, directory: Directory, audit: AuditLog) -> None:
        self.directory = directory
        self.audit = audit

    def check(self, p: Principal, action: str, resource: str, *, org_id: str | None = None) -> Decision:
        # Roles come from the directory now, not from the session: someone who left the firm, or
        # lost a role, loses it on the next check.
        current = self.directory.current(p)
        if org_id is not None and org_id != p.org_id:
            d = Decision(False, "cross-tenant action")
        elif current is None:
            d = Decision(False, f"{p.user_id} is not a current user of {p.org_id}")
        elif action in RBAC:
            ok = bool(RBAC[action] & set(current.roles))
            d = Decision(ok, "role ok" if ok else f"requires one of {sorted(r.value for r in RBAC[action])}")
        else:
            d = Decision(False, f"unknown action {action} (deny by default)")
        self.audit.record(org_id=p.org_id, actor=p.user_id, action=action, resource=resource,
                          decision="allow" if d else "deny", reason=d.reason)
        return d

    def has_role(self, p: Principal, role: Role) -> bool:
        """The role as the firm records it now, not as the session remembers it."""
        current = self.directory.current(p)
        return current is not None and role in current.roles

    def require(self, p: Principal, action: str, resource: str, **kw) -> None:
        d = self.check(p, action, resource, **kw)
        if not d:
            raise PermissionDenied(f"{p.user_id} cannot {action} on {resource}: {d.reason}")

    def check_matter(self, p: Principal, matter_id: str, *, via: str) -> Decision:
        ok, reason = self.directory.can_access_matter(p, matter_id)
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="matter.access",
                          resource=matter_id, decision="allow" if ok else "deny",
                          reason=reason, via=via)
        return Decision(ok, reason)
