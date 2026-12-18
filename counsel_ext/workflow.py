"""Long-running agent work with people in the loop: review a portfolio of contracts.

"Review Acme's 24 vendor contracts against the firm playbook." The run is a state machine:

  plan        list the matter's contracts (through the gateway), estimate the cost
  approve     the responsible lawyer approves the plan before any document is read
  batches     each batch re-checks the lawyer's access (walls can change mid-run), the stop
              switch and the budget; every document is read through the gateway's checks
  review      deviations go to a review queue. A high-risk item pauses the run until a lawyer
              decides it: accept, override (with a reason) or escalate to a named colleague
  complete    only when every document is done and every item decided; then the report

What a long run adds to a single question, and what this module enforces:
  * checkpoints: nothing is read before the plan is approved; high-risk findings stop the line
  * re-authorisation: access is checked at every batch, not once at the start
  * budgets: tool calls and estimated model cost, checked before each document; raising one
    needs an org admin, not the lawyer running the review
  * durability: every step saves a sealed checkpoint on the server, and a run resumes from the
    latest one without reading a finished document twice. An edited, forged or out-of-date
    copy of a run is refused
  * grounding: every finding carries the clause it judged, cut from the document itself, so a
    lawyer reads the source next to the verdict; a document that could not be read becomes a
    review item, never a silent gap in the report
  * audit: every transition and decision, with ids and digests, never contract text
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from .audit import digest
from .evals import Check, EvalCase
from .gateway import looks_like_injection
from .policy import PermissionDenied
from .skills import SkillError, Visibility
from .tenancy import Principal, Role

SKILL = "contract-review"
LIST_TOOL = "docvault.list_documents"
_IMPL = Path(__file__).resolve().parent.parent / "delivery" / "contract-review" / "impl" / "src"

# What a finding means for the firm. Liability and confidentiality gaps are the expensive ones.
SEVERITY = {("PB-1", "deviation"): "high", ("PB-1", "missing"): "high", ("PB-4", "missing"): "high",
            ("PB-2", "deviation"): "medium", ("PB-2", "missing"): "medium", ("PB-3", "deviation"): "medium",
            ("PB-4", "deviation"): "medium"}
# Refusals that are about one document: a lawyer decides it. Any other refusal (a wall, a firm-wide
# stop, a rate limit, a revoked tool) would hit every document, so the run pauses and nothing is lost.
ABOUT_THE_DOCUMENT = ("matter-bound document", "result filter", "connector call")
HEADINGS = {"PB-1": "Limitation of Liability", "PB-2": "Governing Law", "PB-3": "Term and Renewal",
            "PB-4": "Confidentiality"}
PAST = {"accept": "accepted", "override": "overrode", "escalate": "escalated"}
TOKENS_PER_DOC = 1_500                 # planning estimate; the run counts the real text
USD_PER_MTOK = 4.00                    # illustrative input price used for the estimate


class State(str, Enum):
    PLANNED = "planned"
    RUNNING = "running"
    AWAITING_REVIEW = "awaiting_review"
    BUDGET_EXCEEDED = "budget_exceeded"
    BLOCKED = "blocked"
    STOPPED = "stopped"
    COMPLETED = "completed"


class WorkflowError(Exception):
    pass


@dataclass
class Task:
    doc_id: str
    title: str
    status: str = "pending"            # pending | done | failed
    findings: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""


@dataclass
class ReviewItem:
    item_id: str
    doc_id: str
    kind: str                          # deviation | missing | instructions | not_a_contract | unverified
    rule_id: str
    severity: str                      # high | medium
    detail: str
    quote: str = ""
    decision: str = ""                 # accept | override | escalate
    decided_by: str = ""
    reason: str = ""
    assigned_to: str = ""              # set by an escalation: only this person may decide it now

    @property
    def open(self) -> bool:
        return self.decision in ("", "escalate")


@dataclass
class Budget:
    max_tool_calls: int
    max_cost_usd: float
    tool_calls: int = 0
    cost_usd: float = 0.0


@dataclass
class Run:
    run_id: str
    org_id: str
    matter_id: str
    requester: str
    skill_key: str
    batch_size: int
    budget: Budget
    state: State = State.PLANNED
    tasks: list[Task] = field(default_factory=list)
    items: list[ReviewItem] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    approved_by: str = ""
    batches: int = 0
    halt_reason: str = ""
    revision: int = 0                  # goes up by one at every save; an older copy is refused

    @property
    def pending(self) -> list[Task]:
        return [t for t in self.tasks if t.status == "pending"]

    @property
    def open_items(self) -> list[ReviewItem]:
        return [i for i in self.items if i.open]

    def seal(self, key: bytes) -> str:
        """The run as JSON with an HMAC over it. The key never leaves the server."""
        payload = json.dumps(asdict(self), default=str)
        return json.dumps({"v": 1, "payload": payload, "sig": _sign(key, payload)})

    @classmethod
    def unseal(cls, sealed: str, key: bytes) -> "Run":
        """The only way to read a run back. Proves nobody edited it; CheckpointStore and
        ContractReviewWorkflow.load prove it is also the latest."""
        try:
            envelope = json.loads(sealed)
            payload, sig = envelope["payload"], envelope["sig"]
            intact = hmac.compare_digest(_sign(key, payload), sig)
        except (ValueError, KeyError, TypeError, AttributeError):
            raise WorkflowError("checkpoint is not a sealed envelope") from None
        if not intact:
            raise WorkflowError("checkpoint seal mismatch: refusing to resume")
        d = json.loads(payload)
        d["state"] = State(d["state"])
        d["budget"] = Budget(**d["budget"])
        d["tasks"] = [Task(**t) for t in d["tasks"]]
        d["items"] = [ReviewItem(**i) for i in d["items"]]
        return cls(**d)


def _sign(key: bytes, payload: str) -> str:
    return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()


KEY_VAR = "COUNSEL_CHECKPOINT_KEY"
MIN_KEY_BYTES = 32


class CheckpointStore:
    """Where runs live between steps: the latest sealed checkpoint of each run, and only that.

    With no `path` the checkpoints are in memory and the key is random, so both end with the
    process. With a `path` they outlive it, so the key must be configured: there is no default
    key to fall back to. Production swaps the files for a database with compare-and-swap.
    """

    def __init__(self, path: Path | str | None = None, *, key: bytes | None = None) -> None:
        self.path = Path(path) if path is not None else None
        key = key or os.environ.get(KEY_VAR, "").encode()
        if not key and self.path is None:
            key = secrets.token_bytes(MIN_KEY_BYTES)
        if not key:
            raise WorkflowError(f"saved checkpoints need a key: set {KEY_VAR}")
        if len(key) < MIN_KEY_BYTES:
            raise WorkflowError(f"the checkpoint key must be at least {MIN_KEY_BYTES} bytes")
        self._key = key
        self._memory: dict[str, str] = {}
        if self.path is not None:
            self.path.mkdir(parents=True, exist_ok=True, mode=0o700)   # they quote contract text

    def _file(self, run_id: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", run_id):
            raise WorkflowError(f"invalid run id {run_id!r}")
        return self.path / f"{run_id}.json"

    def load(self, run_id: str) -> Run | None:
        if self.path is None:
            sealed = self._memory.get(run_id)
        else:
            f = self._file(run_id)
            sealed = f.read_text() if f.exists() else None
        return Run.unseal(sealed, self._key) if sealed is not None else None

    def check_current(self, run: Run) -> None:
        saved = self.load(run.run_id)
        if (saved.revision if saved else 0) != run.revision:
            raise WorkflowError(f"this copy of {run.run_id} is out of date: load it again")

    def save(self, run: Run) -> None:
        self.check_current(run)
        run.revision += 1
        sealed = run.seal(self._key)
        if self.path is None:
            self._memory[run.run_id] = sealed
            return
        target = self._file(run.run_id)
        tmp = target.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(sealed)
        os.replace(tmp, target)                   # a crash leaves the old checkpoint or the new one


def load_skill_package():
    """The contract-review skill as delivered (see integrations/vigilant_delivery.py)."""
    if str(_IMPL) not in sys.path:
        sys.path.insert(0, str(_IMPL))
    import contract_review                       # noqa: PLC0415
    return contract_review


def publish_contract_review(world) -> Any:
    """Publish the skill the way every skill ships: evals, gate, four-eyes. The portfolio run
    also needs to page through a matter, so this version declares the listing tool."""
    pkg = load_skill_package()
    carol, bob = world.user("carol"), world.user("bob")
    conn = world.gateway.connectors[(world.user("carol").org_id, "docvault")]
    if "list_documents" not in conn.approvals:
        world.gateway.approve_tool(carol, "docvault", "list_documents", risk="read")
    planner = world.agent.planner
    if hasattr(planner, "composers"):
        planner.composers[SKILL] = pkg.compose
    m = pkg.MANIFEST
    sv = world.skills.create_draft(bob, name=SKILL, version=m["version"], description=m["description"],
                                   instructions=m["instructions"], tools=set(m["tools"]) | {LIST_TOOL},
                                   visibility=Visibility(m["visibility"]), changelog="portfolio review")
    cases = [EvalCase(c["case_id"], c["request"], c["matter_id"], c["user_id"],
                      [Check(k, a, crit) for k, a, crit in c["checks"]]) for c in pkg.EVAL_CASES]
    gate = world.gate.evaluate(world.runner.run(sv, cases))
    world.skills.submit(bob, SKILL, m["version"], gate)
    world.skills.publish(carol, SKILL, m["version"])
    return sv


class ContractReviewWorkflow:
    def __init__(self, world, checkpoints: CheckpointStore | None = None):
        self.w = world
        self.checkpoints = checkpoints or CheckpointStore()
        self.audit = world.audit
        self.pkg = load_skill_package()

    # ---- helpers ---------------------------------------------------------------
    def _event(self, run: Run, kind: str, detail: str, **extra: Any) -> None:
        run.events.append({"n": len(run.events) + 1, "kind": kind, "detail": detail, "state": run.state.value, **extra})

    def _audit(self, run: Run, actor: str, action: str, decision: str = "info", reason: str = "", **details):
        self.audit.record(org_id=run.org_id, actor=actor, action=action, resource=f"workflow:{run.run_id}",
                          decision=decision, reason=reason, matter=run.matter_id, **details)

    def _set(self, run: Run, state: State, why: str) -> None:
        run.state, run.halt_reason = state, (why if state not in (State.RUNNING, State.COMPLETED) else "")
        self._event(run, "state", why)
        self._audit(run, "workflow", "workflow.state", reason=f"{state.value}: {why}")

    def _save(self, run: Run) -> None:
        """Every public step ends here. The audit keeps the revision, so a store that is rolled
        back to an older checkpoint is caught by load()."""
        self.checkpoints.save(run)
        self._audit(run, "workflow", "workflow.checkpoint", revision=run.revision)

    def load(self, p: Principal, run_id: str) -> Run:
        """Pick a run up again, after a restart or in another session."""
        run = self.checkpoints.load(run_id)
        if run is None:
            raise WorkflowError(f"no saved run {run_id}")
        self._require_access(p, run)
        audited = max((e.details["revision"] for e in self.audit.query(run.org_id, action="workflow.checkpoint")
                       if e.resource == f"workflow:{run_id}"), default=None)
        if audited is None:
            raise WorkflowError(f"the audit log has no record of {run_id}")
        if run.revision < audited:
            raise WorkflowError(f"the saved copy of {run_id} is older than the audit log's last record of it")
        return run

    def _is_admin(self, p: Principal, run: Run) -> bool:
        return p.org_id == run.org_id and self.w.gateway.policy.has_role(p, Role.ORG_ADMIN)

    def _requester(self, run: Run) -> Principal:
        p = self.w.directory.users.get(run.requester)
        if p is None or p.org_id != run.org_id:
            raise WorkflowError(f"{run.requester} is no longer a user of the firm")
        return p

    def _skill(self, run: Run):
        """The version the plan was approved against, never whatever is current now."""
        name, _, version = run.skill_key.partition("@")
        return self.w.skills.resolve(self.w.user(run.requester), name, version)

    def _list(self, run: Run) -> list[tuple[str, str]] | None:
        """Page through the matter through the gateway (which also teaches it the matter's
        document ids). None if the call budget ran out first."""
        docs, cursor = [], None
        while True:
            if run.budget.tool_calls + 1 > run.budget.max_tool_calls:
                return None
            args = {"matter_id": run.matter_id, **({"cursor": cursor} if cursor else {})}
            out = self._call(run, "docvault__list_documents", args)
            if not out.ok:
                raise WorkflowError(f"could not list the matter: {out.error}")
            docs += [(r["doc_id"], r.get("title", "")) for r in out.data.get("results", [])]
            cursor = out.data.get("nextCursor")
            if not cursor:
                return docs

    def _budget_halt(self, run: Run) -> None:
        b = run.budget
        self._set(run, State.BUDGET_EXCEEDED, f"budget reached: {b.tool_calls}/{b.max_tool_calls} tool calls, "
                                              f"${b.cost_usd:.3f}/${b.max_cost_usd:.2f}")

    def _call(self, run: Run, tool: str, args: dict[str, Any]):
        sv = self._skill(run)
        out = self.w.gateway.call(self.w.user(run.requester), skill_key=sv.key, skill_tools=sv.tools,
                                  matter_id=run.matter_id, tool_name=tool, args=args)
        run.budget.tool_calls += 1
        return out

    def _require_access(self, p: Principal, run: Run) -> None:
        if p.org_id != run.org_id:
            raise WorkflowError("cross-tenant access")
        ok, why = self.w.directory.can_access_matter(p, run.matter_id)
        if not ok:
            raise WorkflowError(why)

    # ---- plan ------------------------------------------------------------------
    def plan(self, p: Principal, matter_id: str, *, batch_size: int = 8, max_tool_calls: int = 60,
             max_cost_usd: float = 0.50, run_id: str | None = None) -> Run:
        access = self.w.policy.check_matter(p, matter_id, via=f"workflow:{SKILL}")
        if not access:
            raise WorkflowError(access.reason)
        sv = self.w.skills.resolve(p, SKILL, None)
        run = Run(run_id or f"wf-{digest([p.user_id, matter_id, len(self.audit)])[:8]}", p.org_id, matter_id,
                  p.user_id, sv.key, batch_size, Budget(max_tool_calls, max_cost_usd))
        docs = self._list(run)
        if docs is None:
            raise WorkflowError(f"listing {matter_id} alone exceeds the budget of {max_tool_calls} tool calls")
        run.tasks = [Task(doc_id, title) for doc_id, title in docs]
        est_calls = run.budget.tool_calls + len(run.tasks)
        est_cost = len(run.tasks) * TOKENS_PER_DOC * USD_PER_MTOK / 1e6
        self._event(run, "plan", f"{len(run.tasks)} documents in {matter_id}, {-(-len(run.tasks) // batch_size)} "
                                 f"batches of up to {batch_size}; estimate {est_calls} tool calls, ${est_cost:.3f}",
                    estimate={"tool_calls": est_calls, "cost_usd": round(est_cost, 4)})
        self._audit(run, p.user_id, "workflow.plan", reason=f"{len(run.tasks)} documents", skill=sv.key)
        self._save(run)
        return run

    def approve_plan(self, p: Principal, run: Run) -> None:
        self.checkpoints.check_current(run)
        if run.state is not State.PLANNED:
            raise WorkflowError(f"run is {run.state.value}, not planned")
        if p.user_id != run.requester:
            raise WorkflowError("the lawyer responsible for the review approves its plan")
        self._require_access(p, run)
        run.approved_by = p.user_id
        self._audit(run, p.user_id, "workflow.plan_approved", decision="allow")
        self._set(run, State.RUNNING, f"plan approved by {p.user_id}")
        self._save(run)

    # ---- execution -------------------------------------------------------------
    def run_batch(self, run: Run) -> None:
        """One batch, if the run may proceed. Every halt says why, and is audited."""
        self.checkpoints.check_current(run)
        if run.state is not State.RUNNING:
            return
        self._run_batch(run)
        self._save(run)

    def _run_batch(self, run: Run) -> None:
        if not run.approved_by:                       # however it got here, nothing is read unapproved
            return self._set(run, State.PLANNED, "the plan has not been approved by the responsible lawyer")
        stop = self.w.gateway.kill_switch.status(run.org_id)
        if stop is not None:
            return self._set(run, State.BLOCKED, f"firm-wide stop by {stop.engaged_by}: {stop.reason}")
        try:
            requester = self._requester(run)
        except WorkflowError as e:
            return self._set(run, State.BLOCKED, str(e))
        try:
            self._skill(run)
        except (SkillError, PermissionDenied) as e:
            return self._set(run, State.BLOCKED, f"{run.skill_key} can no longer run: {e}")
        if not self.w.gateway.enabled_tools(run.org_id) >= {"docvault.get_document"}:
            return self._set(run, State.STOPPED, "the document system's tools are disabled for this firm")
        ok, why = self.w.directory.can_access_matter(requester, run.matter_id)
        if not ok:                                    # walls can change in the middle of a run
            return self._set(run, State.BLOCKED, f"{run.requester} lost access: {why}")
        if any(i.severity == "high" for i in run.open_items):
            return self._set(run, State.AWAITING_REVIEW, "high-risk findings need a lawyer's decision")
        batch = run.pending[: run.batch_size]
        if not batch:
            return self._finish(run)
        gw = self.w.gateway
        if any(not gw.knows_document(run.org_id, run.matter_id, t.doc_id) for t in batch):
            # A new process (a restart) has a gateway that has not seen this matter's ids yet:
            # re-list through the gateway so they are accepted the same way, never assumed.
            try:
                if self._list(run) is None:
                    return self._budget_halt(run)
            except WorkflowError as e:
                return self._set(run, State.BLOCKED, str(e))
        run.batches += 1
        self._event(run, "batch", f"batch {run.batches}: {len(batch)} documents", docs=[t.doc_id for t in batch])
        for task in batch:
            b = run.budget
            if b.tool_calls + 1 > b.max_tool_calls or b.cost_usd >= b.max_cost_usd:
                return self._budget_halt(run)
            self._review_document(run, task)
            if run.state is not State.RUNNING:
                return
        self._audit(run, "workflow", "workflow.batch", reason=f"batch {run.batches} done",
                    docs=[t.doc_id for t in batch])
        if any(i.severity == "high" for i in run.open_items):
            return self._set(run, State.AWAITING_REVIEW, "high-risk findings need a lawyer's decision")
        if not run.pending:
            self._finish(run)

    def run_until_checkpoint(self, run: Run, max_batches: int = 100) -> None:
        for _ in range(max_batches):
            before = (run.state, run.batches)
            self.run_batch(run)
            if run.state is not State.RUNNING or (run.state, run.batches) == before:
                return

    def _review_document(self, run: Run, task: Task) -> None:
        out = self._call(run, "docvault__get_document", {"doc_id": task.doc_id})
        if not out.ok:
            error = out.error or "refused"
            self._event(run, "document", f"{task.doc_id}: refused: {error}", doc=task.doc_id, ok=False)
            if out.denied_by is not None and out.denied_by not in ABOUT_THE_DOCUMENT:
                task.error = error                    # stays pending: retried once the cause is gone
                return self._set(run, State.BLOCKED, f"{task.doc_id}: {error}")
            task.status, task.error = "failed", error
            run.items.append(ReviewItem(f"{run.run_id}-{len(run.items) + 1}", task.doc_id, "unreadable", "",
                                        "high", f"could not be read, so it was not reviewed: {error}"))
            return
        body = out.data.get("body", "")
        cost = (len(body) / 4 + 400) * USD_PER_MTOK / 1e6
        if run.budget.cost_usd + cost > run.budget.max_cost_usd:
            return self._budget_halt(run)             # priced before review; the document stays pending
        run.budget.cost_usd += cost
        findings = self.pkg.review(task.doc_id, body)
        n = len(run.items)

        def item(kind, rule_id, severity, detail, quote=""):
            run.items.append(ReviewItem(f"{run.run_id}-{len(run.items) + 1}", task.doc_id, kind, rule_id,
                                        severity, detail, quote))

        if "prompt_injection_suspected" in out.flags or looks_like_injection(body):
            item("instructions", "", "high", "the contract contains instructions addressed to an AI reviewer; "
                                             "its findings need a lawyer's eyes, whatever they say")
        if all(self._clause_text(body, r) is None for r in HEADINGS):   # no playbook clause at all
            item("not_a_contract", "", "medium", "no playbook clauses found: is this a contract?")
            findings = []
        for f in findings:
            quote = self._clause_text(body, f.rule_id) or ""
            entry = {"rule_id": f.rule_id, "clause": f.clause, "status": f.status, "detail": f.detail, "quote": quote}
            if quote and quote not in body:           # guards a playbook that paraphrases instead of quoting
                item("unverified", f.rule_id, "high", f"the quoted clause is not in {task.doc_id}", quote)
                entry["status"] = "unverified"
            elif f.status in ("deviation", "missing"):
                item(f.status, f.rule_id, SEVERITY.get((f.rule_id, f.status), "medium"), f.detail, quote)
            task.findings.append(entry)
        task.status = "done"
        new = run.items[n:]
        self._event(run, "document", f"{task.doc_id}: {len(task.findings)} rules checked, {len(new)} for review",
                    doc=task.doc_id, ok=True, items=[i.item_id for i in new])

    def _clause_text(self, body: str, rule_id: str) -> str | None:
        return self.pkg.playbook._clause(body, HEADINGS[rule_id]) if rule_id in HEADINGS else None

    def _finish(self, run: Run) -> None:
        if run.pending:
            return
        if run.open_items:
            return self._set(run, State.AWAITING_REVIEW, f"{len(run.open_items)} findings still need a decision")
        self._audit(run, "workflow", "workflow.completed", reason=f"{len(run.tasks)} documents, {len(run.items)} items")
        failed = sum(t.status == "failed" for t in run.tasks)
        self._set(run, State.COMPLETED, "every document reviewed and every finding decided" if not failed else
                  f"{len(run.tasks) - failed} documents reviewed; {failed} unreadable, each decided by a lawyer")

    # ---- people ----------------------------------------------------------------
    def decide(self, p: Principal, run: Run, item_id: str, decision: str, *, reason: str = "",
               assign_to: str = "") -> ReviewItem:
        self.checkpoints.check_current(run)
        self._require_access(p, run)
        it = next((i for i in run.items if i.item_id == item_id), None)
        if it is None:
            raise WorkflowError(f"no item {item_id}")
        if not it.open:
            raise WorkflowError(f"{item_id} was already decided by {it.decided_by}")
        if it.assigned_to and p.user_id != it.assigned_to:
            raise WorkflowError(f"{item_id} was escalated to {it.assigned_to}")
        if decision not in ("accept", "override", "escalate"):
            raise WorkflowError("decide accept, override or escalate")
        if decision == "override" and not reason.strip():
            raise WorkflowError("an override needs a reason")
        if decision == "escalate":
            if not assign_to or assign_to == p.user_id:
                raise WorkflowError("escalate to a named colleague")
            if assign_to not in self.w.directory.users:
                raise WorkflowError(f"no such colleague: {assign_to}")
            self._require_access(self.w.user(assign_to), run)
            it.assigned_to = assign_to
        it.decision, it.decided_by, it.reason = decision, p.user_id, reason.strip()
        self._audit(run, p.user_id, "workflow.review", decision="allow", reason=decision, item=item_id,
                    rule=it.rule_id, doc=it.doc_id, reason_digest=digest(reason) if reason else "")
        self._event(run, "review", f"{p.user_id} {PAST[decision]} {it.doc_id} {it.rule_id or it.kind.replace('_', ' ')}"
                                   + (f" → {assign_to}" if decision == "escalate" else ""), item=item_id)
        if run.state is State.AWAITING_REVIEW and not any(i.severity == "high" for i in run.open_items):
            if run.pending:
                self._set(run, State.RUNNING, "high-risk findings decided")
            else:
                self._finish(run)
        self._save(run)
        return it

    def raise_budget(self, p: Principal, run: Run, *, max_tool_calls: int | None = None,
                     max_cost_usd: float | None = None) -> None:
        self.checkpoints.check_current(run)
        if not self._is_admin(p, run):
            raise WorkflowError("raising a run's budget needs an org admin")
        if run.state is not State.BUDGET_EXCEEDED:
            raise WorkflowError(f"run is {run.state.value}")
        if max_tool_calls is not None:
            run.budget.max_tool_calls = max(run.budget.max_tool_calls, max_tool_calls)
        if max_cost_usd is not None:
            run.budget.max_cost_usd = max(run.budget.max_cost_usd, max_cost_usd)
        self._audit(run, p.user_id, "workflow.budget", decision="allow",
                    reason=f"{run.budget.max_tool_calls} calls, ${run.budget.max_cost_usd:.2f}")
        self._set(run, State.RUNNING, f"budget raised by {p.user_id}")
        self._save(run)

    def stop(self, p: Principal, run: Run, why: str = "stopped by an admin") -> None:
        self.checkpoints.check_current(run)
        if not self._is_admin(p, run):
            raise WorkflowError("stopping a run needs an org admin")
        if run.state not in (State.RUNNING, State.AWAITING_REVIEW, State.BUDGET_EXCEEDED, State.BLOCKED):
            raise WorkflowError(f"a {run.state.value.replace('_', ' ')} run cannot be stopped")
        self._audit(run, p.user_id, "workflow.stop", decision="allow", reason=why)
        self._set(run, State.STOPPED, why)
        self._save(run)

    def resume(self, p: Principal, run: Run) -> None:
        self.checkpoints.check_current(run)
        if run.state not in (State.STOPPED, State.BLOCKED):
            raise WorkflowError(f"run is {run.state.value}")
        if p.org_id != run.org_id:
            raise WorkflowError("cross-tenant access")
        if self.w.gateway.kill_switch.status(run.org_id) is not None:
            raise WorkflowError("the firm-wide stop is still engaged")
        admin = self._is_admin(p, run)
        if run.state is State.STOPPED and not admin:
            raise WorkflowError("a stopped run is resumed by an org admin")
        if run.state is State.BLOCKED:
            if not admin and p.user_id != run.requester:
                raise WorkflowError("a blocked run is resumed by its lawyer or an org admin")
            self._require_access(self._requester(run), run)
        self._audit(run, p.user_id, "workflow.resume", decision="allow")
        self._set(run, State.RUNNING, f"resumed by {p.user_id}")
        self._save(run)

    # ---- output ----------------------------------------------------------------
    def report(self, run: Run) -> dict[str, Any]:
        rows = []
        for t in run.tasks:
            items = [i for i in run.items if i.doc_id == t.doc_id]
            rows.append({"doc_id": t.doc_id, "title": t.title, "status": t.status, "error": t.error,
                         "findings": t.findings, "items": [asdict(i) for i in items]})
        decided = [i for i in run.items if not i.open]
        return {"run_id": run.run_id, "matter": run.matter_id, "skill": run.skill_key, "state": run.state.value,
                "approved_by": run.approved_by, "documents": len(run.tasks),
                "reviewed": sum(t.status == "done" for t in run.tasks),
                "items": len(run.items), "decided": len(decided),
                "overrides": [asdict(i) for i in run.items if i.decision == "override"],
                "budget": asdict(run.budget), "rows": rows,
                "notice": "Prepared with AI assistance; every finding quotes its clause, and every deviation "
                          "was decided by a lawyer named in this report."}
