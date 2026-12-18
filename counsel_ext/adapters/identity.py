"""Identity + matter-management adapter: sync the firm's systems of record into Directory.

A real deployment pulls users, groups, ethical walls and document filing from the firm's
IdP / matter system (or a nightly sync), then calls Directory APIs. The gateway places
documents by Directory.matter_of — never by the DMS label alone.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from ..tenancy import Directory, Matter, Principal, Role


@dataclass(frozen=True)
class UserRecord:
    user_id: str
    org_id: str
    roles: frozenset[str] = frozenset({"member"})
    groups: frozenset[str] = frozenset()


@dataclass
class MatterRecord:
    matter_id: str
    org_id: str
    client: str
    restricted: bool = False
    members: set[str] = field(default_factory=set)
    screened: set[str] = field(default_factory=set)   # ethical wall
    documents: dict[str, str] = field(default_factory=dict)  # doc_id -> matter_id (usually self)


class IdentityAdapter(Protocol):
    """Fetch firm identity + filing data. Implementations talk to Okta/Azure AD + matter DB."""

    def list_users(self, org_id: str) -> list[UserRecord]: ...
    def list_matters(self, org_id: str) -> list[MatterRecord]: ...


_ROLE = {
    "member": Role.MEMBER,
    "skill_author": Role.SKILL_AUTHOR,
    "org_admin": Role.ORG_ADMIN,
    "security_admin": Role.SECURITY_ADMIN,
}


def apply_identity(directory: Directory, adapter: IdentityAdapter, org_id: str) -> None:
    """Replace org users/matters/filing in `directory` from the adapter (idempotent sync)."""
    for u in adapter.list_users(org_id):
        roles = frozenset(_ROLE[r] for r in u.roles if r in _ROLE) or frozenset({Role.MEMBER})
        directory.add_user(Principal(u.user_id, u.org_id, roles=roles, groups=u.groups))
    for m in adapter.list_matters(org_id):
        directory.add_matter(Matter(
            matter_id=m.matter_id, org_id=m.org_id, client=m.client,
            restricted=m.restricted, members=set(m.members), screened=set(m.screened),
        ))
        for doc_id, matter_id in m.documents.items():
            directory.file_document(doc_id, matter_id)


@dataclass
class StaticIdentityAdapter:
    """Fixture / demo adapter: data already shaped as records."""

    users: list[UserRecord]
    matters: list[MatterRecord]

    def list_users(self, org_id: str) -> list[UserRecord]:
        return [u for u in self.users if u.org_id == org_id]

    def list_matters(self, org_id: str) -> list[MatterRecord]:
        return [m for m in self.matters if m.org_id == org_id]
