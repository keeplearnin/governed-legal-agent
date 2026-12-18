"""Customer-authored skills: create, test, version, share, roll back, retire.

A skill is an immutable, versioned bundle of:
  - instructions the planning agent loads when the skill is active
  - the tools it may use (least privilege by declaration)
  - its visibility (private -> group -> whole org)
  - the eval evidence that let it ship

Rules enforced here:
  1. Versions are immutable once submitted; changes mean a new, higher version.
  2. Nothing is published without a passing release gate (see evals.py).
  3. Group/org publishing needs a second person with approval rights (four-eyes).
  4. A skill cannot be published if it declares tools the org has not enabled.
  5. Rollback is a pointer move to an earlier published version — instant, no rebuild.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Callable

from .audit import digest
from .policy import PermissionDenied, PolicyEngine
from .tenancy import Principal, Role

if TYPE_CHECKING:
    from .evals import GateResult


class Visibility(str, Enum):
    PRIVATE = "private"
    GROUP = "group"
    ORG = "org"


class Status(str, Enum):
    DRAFT = "draft"
    IN_REVIEW = "in_review"
    PUBLISHED = "published"
    DEPRECATED = "deprecated"   # still runs (pinned users), warns, not offered for new use
    RETIRED = "retired"         # never runs


class SkillError(Exception):
    pass


class ReleaseBlocked(SkillError):
    def __init__(self, reasons: list[str]):
        super().__init__("release blocked: " + "; ".join(reasons))
        self.reasons = reasons


def parse_semver(v: str) -> tuple[int, int, int]:
    parts = v.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise SkillError(f"version must be MAJOR.MINOR.PATCH, got {v!r}")
    return tuple(int(p) for p in parts)  # type: ignore[return-value]


@dataclass
class SkillVersion:
    org_id: str
    name: str
    version: str
    author: str
    description: str
    instructions: str
    tools: frozenset[str]                # qualified tool names, e.g. "docvault.search_documents"
    visibility: Visibility = Visibility.PRIVATE
    groups: frozenset[str] = frozenset()
    changelog: str = ""
    status: Status = Status.DRAFT
    gate: "GateResult | None" = None
    approved_by: str | None = None
    created_at: float = field(default_factory=time.time)

    @property
    def key(self) -> str:
        return f"{self.name}@{self.version}"

    @property
    def content_digest(self) -> str:
        """What eval evidence is bound to: change any of these and the evals must run again."""
        return digest({"key": self.key, "instructions": self.instructions,
                       "tools": sorted(self.tools), "visibility": self.visibility.value})


class SkillRegistry:
    def __init__(self, policy: PolicyEngine, enabled_tools: Callable[[str], set[str]]) -> None:
        self.policy = policy
        self.audit = policy.audit
        self._enabled_tools = enabled_tools          # org_id -> qualified tool names enabled by admins
        self._versions: dict[tuple[str, str], dict[str, SkillVersion]] = {}  # (org, name) -> {ver: sv}
        self._current: dict[tuple[str, str], str] = {}                       # (org, name) -> version

    # ---- authoring -------------------------------------------------------
    def create_draft(self, p: Principal, *, name: str, version: str, description: str,
                     instructions: str, tools: set[str], visibility: Visibility = Visibility.PRIVATE,
                     groups: set[str] | None = None, changelog: str = "") -> SkillVersion:
        self.policy.require(p, "skill.create", f"skill:{name}")
        versions = self._versions.setdefault((p.org_id, name), {})
        if versions:
            authors = {sv.author for sv in versions.values()}
            if p.user_id not in authors and not self.policy.has_role(p, Role.ORG_ADMIN):
                raise PermissionDenied(f"{name} is owned by {sorted(authors)}")
            latest = max(versions, key=parse_semver)
            if parse_semver(version) <= parse_semver(latest):
                raise SkillError(f"{name}: new version {version} must be greater than {latest}")
        else:
            parse_semver(version)
        sv = SkillVersion(org_id=p.org_id, name=name, version=version, author=p.user_id,
                          description=description, instructions=instructions,
                          tools=frozenset(tools), visibility=visibility,
                          groups=frozenset(groups or ()), changelog=changelog)
        versions[version] = sv
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="skill.draft", resource=sv.key,
                          decision="info", tools=sorted(tools), visibility=visibility.value)
        return sv

    def update_draft(self, p: Principal, name: str, version: str, *, instructions: str) -> SkillVersion:
        sv = self._get(p.org_id, name, version)
        if sv.status is not Status.DRAFT:
            raise SkillError(f"{sv.key} is {sv.status.value}; versions are immutable after submit")
        if sv.author != p.user_id:
            raise PermissionDenied("only the author edits a draft")
        sv.instructions = instructions
        return sv

    def submit(self, p: Principal, name: str, version: str, gate: "GateResult") -> SkillVersion:
        """Attach eval evidence and move to review. A failing gate keeps it in draft."""
        self.policy.require(p, "skill.submit", f"skill:{name}@{version}")
        sv = self._get(p.org_id, name, version)
        self._author_or_admin(p, sv, "submit")
        if sv.status is not Status.DRAFT:
            raise SkillError(f"{sv.key} is already {sv.status.value}")
        evidence = getattr(gate.report, "content_digest", "")
        if gate.report.skill_key != sv.key or evidence != sv.content_digest:
            reason = (f"eval evidence is for {gate.report.skill_key}, not {sv.key}"
                      if gate.report.skill_key != sv.key else
                      f"{sv.key} changed after its evals ran; run them again")
            self.audit.record(org_id=p.org_id, actor=p.user_id, action="skill.submit", resource=sv.key,
                              decision="deny", reason=reason)
            raise ReleaseBlocked([reason])
        sv.gate = gate
        if not gate.passed:
            self.audit.record(org_id=p.org_id, actor=p.user_id, action="skill.submit", resource=sv.key,
                              decision="deny", reason="; ".join(gate.reasons))
            raise ReleaseBlocked(gate.reasons)
        missing = set(sv.tools) - self._enabled_tools(p.org_id)
        if missing:
            reasons = [f"declares tools not enabled for this org: {sorted(missing)}"]
            self.audit.record(org_id=p.org_id, actor=p.user_id, action="skill.submit", resource=sv.key,
                              decision="deny", reason=reasons[0])
            raise ReleaseBlocked(reasons)
        sv.status = Status.IN_REVIEW
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="skill.submit", resource=sv.key,
                          decision="allow", reason=gate.summary)
        return sv

    def publish(self, approver: Principal, name: str, version: str) -> SkillVersion:
        sv = self._get(approver.org_id, name, version)
        if sv.status is not Status.IN_REVIEW:
            raise SkillError(f"{sv.key} must be in review to publish (is {sv.status.value})")
        if sv.visibility is Visibility.PRIVATE:
            if approver.user_id != sv.author:
                raise PermissionDenied("private skills are published by their author")
        else:
            self.policy.require(approver, "skill.approve.org", sv.key)
            if approver.user_id == sv.author:
                self.audit.record(org_id=approver.org_id, actor=approver.user_id, action="skill.publish",
                                  resource=sv.key, decision="deny", reason="four-eyes: author cannot approve")
                raise PermissionDenied("four-eyes rule: a different person must approve group/org skills")
        sv.status = Status.PUBLISHED
        sv.approved_by = approver.user_id
        self._current[(sv.org_id, name)] = version
        self.audit.record(org_id=approver.org_id, actor=approver.user_id, action="skill.publish",
                          resource=sv.key, decision="allow", visibility=sv.visibility.value)
        return sv

    # ---- lifecycle -------------------------------------------------------
    def rollback(self, p: Principal, name: str, to_version: str) -> SkillVersion:
        self.policy.require(p, "skill.approve.org", f"skill:{name}")
        sv = self._get(p.org_id, name, to_version)
        if sv.status is not Status.PUBLISHED:
            raise SkillError(f"can only roll back to a published version ({sv.key} is {sv.status.value})")
        self._current[(p.org_id, name)] = to_version
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="skill.rollback", resource=sv.key,
                          decision="allow")
        return sv

    def deprecate(self, p: Principal, name: str, version: str) -> SkillVersion:
        self.policy.require(p, "skill.deprecate", f"skill:{name}@{version}")
        sv = self._get(p.org_id, name, version)
        self._author_or_admin(p, sv, "deprecate")
        if sv.status is not Status.PUBLISHED:
            # in particular, never RETIRED -> DEPRECATED: that would make a retired skill runnable
            raise SkillError(f"only a published version can be deprecated ({sv.key} is {sv.status.value})")
        sv.status = Status.DEPRECATED
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="skill.deprecate", resource=sv.key,
                          decision="allow")
        return sv

    def retire(self, p: Principal, name: str, version: str) -> SkillVersion:
        self.policy.require(p, "skill.retire", f"skill:{name}@{version}")
        sv = self._get(p.org_id, name, version)
        sv.status = Status.RETIRED
        if self._current.get((p.org_id, name)) == version:
            del self._current[(p.org_id, name)]
        self.audit.record(org_id=p.org_id, actor=p.user_id, action="skill.retire", resource=sv.key,
                          decision="allow")
        return sv

    # ---- runtime resolution ---------------------------------------------
    def resolve(self, p: Principal, name: str, version: str | None = None) -> SkillVersion:
        """The version this user is allowed to run (current, or a pinned one)."""
        version = version or self._current.get((p.org_id, name))
        if version is None:
            raise SkillError(f"no published version of {name}")
        sv = self._get(p.org_id, name, version)
        if sv.status not in (Status.PUBLISHED, Status.DEPRECATED):
            raise SkillError(f"{sv.key} is {sv.status.value} and cannot run")
        if not self._visible(p, sv):
            raise PermissionDenied(f"{sv.key} is not shared with {p.user_id}")
        return sv

    def resolve_for_test(self, p: Principal, name: str, version: str) -> SkillVersion:
        """Authors may run their own drafts in a test chat / eval run."""
        sv = self._get(p.org_id, name, version)
        if sv.author != p.user_id and not self.policy.has_role(p, Role.ORG_ADMIN):
            raise PermissionDenied("only the author can test a draft")
        return sv

    def current_version(self, org_id: str, name: str) -> SkillVersion | None:
        v = self._current.get((org_id, name))
        return self._versions[(org_id, name)][v] if v else None

    def list_visible(self, p: Principal) -> list[SkillVersion]:
        out = []
        for (org, name), ver in self._current.items():
            if org == p.org_id:
                sv = self._versions[(org, name)][ver]
                if self._visible(p, sv):
                    out.append(sv)
        return out

    # ---- helpers -----------------------------------------------------------
    def _author_or_admin(self, p: Principal, sv: SkillVersion, verb: str) -> None:
        if p.user_id != sv.author and not self.policy.has_role(p, Role.ORG_ADMIN):
            self.audit.record(org_id=p.org_id, actor=p.user_id, action=f"skill.{verb}", resource=sv.key,
                              decision="deny", reason="not the author or an org admin")
            raise PermissionDenied(f"only {sv.author} or an org admin may {verb} {sv.key}")

    def _visible(self, p: Principal, sv: SkillVersion) -> bool:
        p = self.policy.directory.current(p)         # groups as they are now; None if they left
        if p is None or sv.org_id != p.org_id:
            return False
        if sv.visibility is Visibility.ORG:
            return True
        if sv.visibility is Visibility.GROUP:
            return bool(sv.groups & p.groups) or p.user_id == sv.author
        return p.user_id == sv.author

    def _get(self, org_id: str, name: str, version: str) -> SkillVersion:
        try:
            return self._versions[(org_id, name)][version]
        except KeyError:
            raise SkillError(f"unknown skill {name}@{version}") from None
