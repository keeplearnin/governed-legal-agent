"""Identity, tenancy and matter model, including ethical walls.

Every object in the system belongs to exactly one org (tenant). A Matter is the
unit of confidentiality in a law firm: work for one client on one engagement.
Ethical walls (information barriers) screen specific people from specific matters,
typically because of a conflict of interest.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Role(str, Enum):
    MEMBER = "member"                  # any lawyer / staff user
    SKILL_AUTHOR = "skill_author"      # may create and submit skills
    ORG_ADMIN = "org_admin"            # installs connectors, approves org publishing
    SECURITY_ADMIN = "security_admin"  # reads audit, purges memory, legal hold


@dataclass(frozen=True)
class Principal:
    user_id: str
    org_id: str
    roles: frozenset[Role] = frozenset({Role.MEMBER})
    groups: frozenset[str] = frozenset()

    def has(self, role: Role) -> bool:
        return role in self.roles

    def has_admin(self) -> bool:
        return Role.ORG_ADMIN in self.roles


# What a user or the model is told when matter access is refused. One message for unknown,
# restricted and screened alike: telling them apart would confirm that a matter exists, and in
# a law firm the existence of a matter (an unannounced deal) can itself be confidential. The
# precise reason goes to the audit log and the admin trace.
NO_ACCESS = "you do not have access to this matter"


@dataclass
class Matter:
    matter_id: str
    org_id: str
    client: str
    restricted: bool = False                    # only listed members may access
    members: set[str] = field(default_factory=set)
    screened: set[str] = field(default_factory=set)  # ethical wall: always denied


class Directory:
    """In-memory stand-in for the identity provider + matter management system."""

    def __init__(self) -> None:
        self.users: dict[str, Principal] = {}
        self.matters: dict[str, Matter] = {}
        # The firm's own record of which matter each document is filed under (the matter
        # management system of record). The gateway places documents by THIS, never by the
        # label a third-party document system puts on its results.
        self.documents: dict[str, str] = {}

    def file_document(self, doc_id: str, matter_id: str) -> None:
        if matter_id not in self.matters:
            raise KeyError(f"unknown matter {matter_id}")
        self.documents[doc_id] = matter_id

    def matter_of(self, doc_id: str) -> str | None:
        return self.documents.get(doc_id)

    def add_user(self, p: Principal) -> Principal:
        self.users[p.user_id] = p
        return p

    def add_matter(self, m: Matter) -> Matter:
        self.matters[m.matter_id] = m
        return m

    def can_access_matter(self, p: Principal, matter_id: str) -> tuple[bool, str]:
        m = self.matters.get(matter_id)
        if m is None:
            return False, f"unknown matter {matter_id}"
        if m.org_id != p.org_id:
            return False, "cross-tenant access"
        if p.user_id in m.screened:
            return False, f"ethical wall: {p.user_id} is screened from {matter_id}"
        if m.restricted and p.user_id not in m.members:
            return False, f"{matter_id} is restricted and {p.user_id} is not a member"
        return True, "ok"
