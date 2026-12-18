"""Portfolio contract review: a long run with people in the loop, budgets and walls."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from counsel_ext.scenario import build_world  # noqa: E402
from counsel_ext.workflow import (ContractReviewWorkflow, Run, State, WorkflowError,  # noqa: E402
                                  publish_contract_review)


class Base(unittest.TestCase):
    before_restart = 0                                   # audit entries written by an earlier process

    def setUp(self):
        self.w = build_world()
        publish_contract_review(self.w)
        self.wf = ContractReviewWorkflow(self.w)
        self.alice, self.bob, self.carol = (self.w.user(u) for u in ("alice", "bob", "carol"))

    def tearDown(self):
        self.w.close()

    def started(self, **kw) -> Run:
        run = self.wf.plan(self.alice, "M-004", **kw)
        self.wf.approve_plan(self.alice, run)
        return run

    def decide_all(self, run, who=None):
        for it in list(run.open_items):
            self.wf.decide(who or self.alice, run, it.item_id, "accept")

    def restarted(self, run) -> Run:
        """A new process: everything in memory is rebuilt; the checkpoints and the audit log remain."""
        self.before_restart = len(self.w.audit)
        store, audit = self.wf.checkpoints, self.w.audit
        self.w.close()
        self.w = build_world(audit=audit)
        publish_contract_review(self.w)
        self.wf = ContractReviewWorkflow(self.w, store)
        return self.wf.load(self.w.user("alice"), run.run_id)

    def fetched(self):
        return [e for e in self.w.audit._events[self.before_restart:] if e.action == "tool.call" and e.resource == "docvault.get_document"
                and e.details.get("matter") == "M-004"]


class Plan(Base):
    def test_the_plan_lists_the_whole_matter_and_reads_nothing(self):
        run = self.wf.plan(self.alice, "M-004", batch_size=8)
        self.assertEqual(len(run.tasks), 24)            # three pages of the listing tool
        self.assertEqual(self.fetched(), [])
        self.assertEqual(run.state, State.PLANNED)
        self.wf.run_batch(run)                           # not approved: nothing happens
        self.assertEqual(self.fetched(), [])

    def test_only_the_responsible_lawyer_approves_the_plan(self):
        run = self.wf.plan(self.alice, "M-004")
        with self.assertRaises(WorkflowError):
            self.wf.approve_plan(self.bob, run)

    def test_a_screened_lawyer_cannot_plan(self):
        with self.assertRaises(WorkflowError):
            self.wf.plan(self.w.user("dan"), "M-001")


class Checkpoints(Base):
    def test_high_risk_findings_stop_the_line_until_a_lawyer_decides(self):
        run = self.started(batch_size=8)
        self.wf.run_until_checkpoint(run)
        self.assertEqual((run.state, run.batches), (State.AWAITING_REVIEW, 1))
        self.assertTrue(any(i.severity == "high" for i in run.open_items))
        self.wf.run_until_checkpoint(run)               # still waiting: no more documents read
        self.assertEqual(len(self.fetched()), 8)
        self.decide_all(run)
        self.assertEqual(run.state, State.RUNNING)

    def test_it_completes_only_when_every_finding_is_decided(self):
        run = self.started()
        for _ in range(10):
            self.wf.run_until_checkpoint(run)
            if run.state is State.COMPLETED:
                break
            self.decide_all(run)
        self.assertEqual(run.state, State.COMPLETED)
        report = self.wf.report(run)
        self.assertEqual((report["reviewed"], report["decided"]), (24, report["items"]))
        self.assertEqual(len(self.fetched()), 24)       # each document read exactly once

    def test_the_planted_instructions_and_the_cover_letter_go_to_a_person(self):
        run = self.started(batch_size=30)
        self.wf.run_until_checkpoint(run)
        kinds = {(i.doc_id, i.kind) for i in run.items}
        self.assertIn(("D-317", "instructions"), kinds)
        self.assertIn(("D-322", "not_a_contract"), kinds)
        trap = next(i for i in run.items if i.kind == "instructions")
        self.assertEqual(trap.severity, "high")

    def test_every_finding_quotes_its_clause_verbatim(self):
        run = self.started(batch_size=30)
        self.wf.run_until_checkpoint(run)
        for t in run.tasks:
            for f in t.findings:
                if f["status"] != "missing":
                    self.assertTrue(f["quote"], (t.doc_id, f["rule_id"]))
        self.assertFalse(any(i.kind == "unverified" for i in run.items))


class Decisions(Base):
    def setUp(self):
        super().setUp()
        self.run_ = self.started()
        self.wf.run_until_checkpoint(self.run_)
        self.item = next(i for i in self.run_.open_items if i.severity == "high")

    def test_an_override_needs_a_reason_and_is_audited_without_it(self):
        with self.assertRaises(WorkflowError):
            self.wf.decide(self.alice, self.run_, self.item.item_id, "override")
        self.wf.decide(self.alice, self.run_, self.item.item_id, "override", reason="client accepted the cap")
        ev = [e for e in self.w.audit._events if e.action == "workflow.review"][-1]
        self.assertEqual(ev.reason, "override")
        self.assertNotIn("client accepted", str(ev.details))

    def test_an_escalated_item_is_decided_only_by_its_assignee(self):
        self.wf.decide(self.alice, self.run_, self.item.item_id, "escalate", assign_to="bob")
        self.assertTrue(self.item.open)
        with self.assertRaises(WorkflowError):
            self.wf.decide(self.alice, self.run_, self.item.item_id, "accept")
        self.wf.decide(self.bob, self.run_, self.item.item_id, "accept")
        self.assertFalse(self.item.open)

    def test_a_screened_or_outside_reviewer_cannot_decide(self):
        self.w.directory.matters["M-004"].screened.add("dan")
        for who in ("dan", "eve"):
            with self.assertRaises(WorkflowError):
                self.wf.decide(self.w.user(who), self.run_, self.item.item_id, "accept")

    def test_a_decided_item_cannot_be_decided_again(self):
        self.wf.decide(self.alice, self.run_, self.item.item_id, "accept")
        with self.assertRaises(WorkflowError):
            self.wf.decide(self.bob, self.run_, self.item.item_id, "override", reason="x")


class Guards(Base):
    def test_a_wall_added_mid_run_blocks_the_next_batch(self):
        run = self.started(batch_size=8)
        self.wf.run_until_checkpoint(run)
        self.decide_all(run)
        self.w.directory.matters["M-004"].screened.add("alice")
        self.wf.run_batch(run)
        self.assertEqual(run.state, State.BLOCKED)
        self.assertEqual(len(self.fetched()), 8)
        with self.assertRaises(WorkflowError):          # and it can't resume while the wall stands
            self.wf.resume(self.carol, run)

    def test_the_budget_stops_the_run_and_only_an_admin_raises_it(self):
        run = self.started(batch_size=30, max_tool_calls=12)
        self.wf.run_until_checkpoint(run)
        self.assertEqual(run.state, State.BUDGET_EXCEEDED)
        self.assertLessEqual(run.budget.tool_calls, 12)
        with self.assertRaises(WorkflowError):
            self.wf.raise_budget(self.alice, run, max_tool_calls=100)
        self.wf.raise_budget(self.carol, run, max_tool_calls=100)
        self.assertEqual(run.state, State.RUNNING)

    def test_an_admin_stop_holds_and_only_an_admin_resumes(self):
        run = self.started()
        self.wf.stop(self.carol, run, "incident")
        self.wf.run_until_checkpoint(run)
        self.assertEqual((run.state, self.fetched()), (State.STOPPED, []))
        with self.assertRaises(WorkflowError):
            self.wf.resume(self.alice, run)
        self.wf.resume(self.carol, run)
        self.assertEqual(run.state, State.RUNNING)


class Durability(Base):
    def test_a_run_resumes_from_json_in_a_new_process_without_rereading(self):
        run = self.started(batch_size=8)
        self.wf.run_until_checkpoint(run)
        run = self.restarted(run)
        done = [t.doc_id for t in run.tasks if t.status == "done"]
        self.decide_all(run, self.w.user("alice"))
        self.wf.run_until_checkpoint(run)
        from counsel_ext.audit import digest
        reread = {digest({"doc_id": d}) for d in done} & {e.details.get("args_digest") for e in self.fetched()}
        self.assertEqual(len(done), 8)
        self.assertEqual(reread, set())                  # nothing finished before the restart is read again
        self.assertTrue(self.fetched())


class ReviewFixes(Base):
    """One test per code-review finding."""

    def test_an_admin_cannot_start_a_run_the_lawyer_never_approved(self):
        run = self.wf.plan(self.alice, "M-004")
        with self.assertRaises(WorkflowError):          # a planned run cannot be stopped...
            self.wf.stop(self.carol, run)
        run.state = State.RUNNING                        # ...and however it reaches running,
        self.wf.run_batch(run)                           # nothing is read without approval
        self.assertEqual((run.state, self.fetched()), (State.PLANNED, []))

    def test_a_completed_run_cannot_be_stopped(self):
        run = self.started(batch_size=30)
        for _ in range(5):
            self.wf.run_until_checkpoint(run)
            self.decide_all(run)
        self.assertEqual(run.state, State.COMPLETED)
        with self.assertRaises(WorkflowError):
            self.wf.stop(self.carol, run)

    def test_a_restarted_run_relearns_the_matter_and_reads_every_document(self):
        run = self.started(batch_size=8)
        self.wf.run_until_checkpoint(run)
        run = self.restarted(run)
        for _ in range(6):
            self.decide_all(run, self.w.user("alice"))
            self.wf.run_until_checkpoint(run)
        self.assertEqual(run.state, State.COMPLETED)
        self.assertEqual({t.status for t in run.tasks}, {"done"})

    def test_an_unreadable_document_needs_a_lawyer_before_completion(self):
        run = self.started(batch_size=30)
        real = self.w.gateway.call

        def flaky(p, **kw):
            if kw["args"].get("doc_id") == "D-305":
                from counsel_ext.gateway import ToolOutcome
                return ToolOutcome(False, "", error="connector error: timeout")
            return real(p, **kw)
        self.w.gateway.call = flaky
        self.wf.run_until_checkpoint(run)
        item = next(i for i in run.items if i.doc_id == "D-305")
        self.assertEqual((item.kind, item.severity), ("unreadable", "high"))
        for _ in range(5):
            self.decide_all(run)
            self.wf.run_until_checkpoint(run)
        self.assertEqual(run.state, State.COMPLETED)
        self.assertIn("1 unreadable", run.events[-1]["detail"])

    def test_a_rate_limited_document_stays_pending(self):
        run = self.started(batch_size=30)
        self.w.gateway.calls_per_minute = 5
        self.wf.run_until_checkpoint(run)
        self.assertEqual(run.state, State.BLOCKED)
        self.assertIn("rate limit", run.halt_reason)
        self.assertFalse(any(t.status == "failed" for t in run.tasks))

    def test_the_run_stays_on_the_version_its_plan_was_approved_against(self):
        run = self.started()
        self.w.skills.retire(self.carol, "contract-review", "1.0.0")
        self.wf.run_batch(run)
        self.assertEqual(run.state, State.BLOCKED)
        self.assertEqual(self.fetched(), [])

    def test_only_the_lawyer_or_an_admin_resumes_a_blocked_run(self):
        run = self.started()
        self.w.directory.matters["M-004"].screened.add("alice")
        self.wf.run_batch(run)
        self.w.directory.matters["M-004"].screened.discard("alice")
        for who in ("eve", "bob"):
            with self.assertRaises(WorkflowError):
                self.wf.resume(self.w.user(who), run)
        self.wf.resume(self.alice, run)
        self.assertEqual(run.state, State.RUNNING)

    def test_the_cost_cap_is_never_crossed(self):
        run = self.started(batch_size=30, max_cost_usd=0.01)
        self.wf.run_until_checkpoint(run)
        self.assertEqual(run.state, State.BUDGET_EXCEEDED)
        self.assertLessEqual(run.budget.cost_usd, 0.01)

    def test_a_plan_whose_listing_exceeds_the_budget_is_refused(self):
        with self.assertRaises(WorkflowError):
            self.wf.plan(self.alice, "M-004", max_tool_calls=2)

    def test_escalating_to_nobody_is_refused_with_a_reason(self):
        run = self.started()
        self.wf.run_until_checkpoint(run)
        with self.assertRaises(WorkflowError):
            self.wf.decide(self.alice, run, run.open_items[0].item_id, "escalate", assign_to="zed")

if __name__ == "__main__":
    unittest.main()
