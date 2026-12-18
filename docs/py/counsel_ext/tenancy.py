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

    def current(self, p: Principal) -> Principal | None:
        """This user as the firm records them now, or None if they have left."""
        u = self.users.get(p.user_id)
        return u if u is not None and u.org_id == p.org_id else None

    def replace_org(self, org_id: str, users: list[Principal], matters: list[Matter],
                    documents: dict[str, str]) -> dict[str, list[str]]:
        """Make this firm's users, matters and filing exactly what its systems of record say.
        Whatever they no longer list is removed. Everything is validated first, so a bad sync
        changes nothing. Returns the ids removed."""
        matter_ids = {m.matter_id for m in matters}
        if not users:
            raise ValueError(f"refusing a sync that lists no users for {org_id}")   # an outage, not a fact
        for kind, ids in (("user", [u.user_id for u in users]), ("matter", [m.matter_id for m in matters])):
            if len(ids) != len(set(ids)):
                raise ValueError(f"the sync lists a {kind} twice")
        for x in [*users, *matters]:
            if x.org_id != org_id:
                raise ValueError(f"the sync for {org_id} contains a record of {x.org_id}")
        for doc_id, matter_id in documents.items():
            if matter_id not in matter_ids:
                raise ValueError(f"{doc_id} is filed under {matter_id}, which the sync does not list")

        def ours(matter_id: str) -> bool:
            return matter_id in self.matters and self.matters[matter_id].org_id == org_id

        # ids are global here; one firm's sync must never take over another firm's record
        clash = ([u.user_id for u in users if u.user_id in self.users and self.users[u.user_id].org_id != org_id]
                 + [m for m in matter_ids if m in self.matters and not ours(m)]
                 + [d for d in documents if d in self.documents and not ours(self.documents[d])])
        if clash:
            raise ValueError(f"ids already belong to another firm: {sorted(clash)}")

        old_users = {k for k, u in self.users.items() if u.org_id == org_id}
        old_matters = {k for k in self.matters if ours(k)}
        old_docs = {d for d, m in self.documents.items() if ours(m)}
        removed = {"users": sorted(old_users - {u.user_id for u in users}),
                   "matters": sorted(old_matters - matter_ids), "documents": sorted(old_docs - set(documents))}
        self.users = {k: u for k, u in self.users.items() if k not in old_users} | {u.user_id: u for u in users}
        self.matters = ({k: m for k, m in self.matters.items() if k not in old_matters}
                        | {m.matter_id: m for m in matters})
        self.documents = {d: m for d, m in self.documents.items() if d not in old_docs} | documents
        return removed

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
        if self.current(p) is None:
            return False, f"{p.user_id} is not a current user of {p.org_id}"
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
