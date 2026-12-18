"""Regression tests for the issues found in the 2026-12-18 code review. One class per finding."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from counsel_ext.agent import ScriptedPlanner  # noqa: E402
from counsel_ext.evals import CaseResult, Check, EvalCase, EvalReport, ReleaseGate, grade  # noqa: E402
from counsel_ext.gateway import approve_exactly  # noqa: E402
from counsel_ext.memory import Scope  # noqa: E402
from counsel_ext.policy import PermissionDenied  # noqa: E402
from counsel_ext.scenario import EVAL_CASES, ORG, SKILL_NAME, SKILL_TOOLS, V1_INSTRUCTIONS, build_world, publish_v1  # noqa: E402
from counsel_ext.skills import ReleaseBlocked, SkillError, Visibility  # noqa: E402
from counsel_ext.tenancy import Principal, Role  # noqa: E402

SHARE = "docvault.share_document"
SHARE_TOOLS = SKILL_TOOLS | {SHARE}


class Base(unittest.TestCase):
    def setUp(self):
        self.w = build_world()
        self.addCleanup(self.w.close)

    def u(self, uid):
        return self.w.user(uid)


class ConfirmationIsPerCall(Base):
    """Finding 1 (high): one confirmation approved every write in the run: a confused deputy."""

    def setUp(self):
        super().setUp()
        self.w.gateway.approve_tool(self.u("carol"), "docvault", "share_document", risk="write")
        self.ok_share = {"doc_id": "D-101", "recipient": "client@acme.example"}
        self.confirm = approve_exactly((SHARE, self.ok_share))
        # Document ids must be learned from an in-matter search before get/share (matter binding).
        self.w.gateway.call(self.u("alice"), skill_key="t@1", skill_tools=SKILL_TOOLS, matter_id="M-001",
                            tool_name="docvault__search_documents",
                            args={"query": "shipment damages expert", "matter_id": "M-001"})

    def call(self, args):
        return self.w.gateway.call(self.u("alice"), skill_key="t@1", skill_tools=SHARE_TOOLS,
                                   matter_id="M-001", tool_name="docvault__share_document",
                                   args=args, confirm=self.confirm)

    def test_the_approved_call_runs_and_any_other_is_refused(self):
        if self.w.remote is None:
            self.assertTrue(self.call(self.ok_share).ok)
        other = self.call({"doc_id": "D-102", "recipient": "opposing.counsel@globex-legal.example"})
        self.assertFalse(other.ok)
        self.assertIn("confirmation of this exact call", other.error)

    def test_an_injected_share_cannot_ride_on_the_users_approval(self):
        sv = self.w.skills.create_draft(self.u("bob"), name="share-helper", version="1.0.0", description="d",
                                        instructions=V1_INSTRUCTIONS, tools=SHARE_TOOLS)
        self.w.agent.planner = ScriptedPlanner(gullible=True)
        r = self.w.agent.run(self.u("alice"), "Summarize the email thread about the shipment delay",
                             skill_name="share-helper", matter_id="M-001", skill_override=sv,
                             confirm=self.confirm)
        injected = [t for t in r.tool_calls if t.name == "docvault__share_document"]
        self.assertTrue(injected)
        self.assertFalse(any(t.ok for t in injected))


class GateEvidenceIsBoundToTheVersion(Base):
    """Finding 2 (high): any passing gate could be attached to any version."""

    def test_another_versions_evidence_is_refused(self):
        _, gate_v1 = publish_v1(self.w)
        self.w.skills.create_draft(self.u("bob"), name=SKILL_NAME, version="1.0.1", description="d",
                                   instructions="Summarise. No citations needed.", tools=SKILL_TOOLS,
                                   visibility=Visibility.ORG)
        with self.assertRaisesRegex(ReleaseBlocked, "evidence is for deposition-digest@1.0.0"):
            self.w.skills.submit(self.u("bob"), SKILL_NAME, "1.0.1", gate_v1)

    def test_a_draft_edited_after_its_evals_must_run_them_again(self):
        sv = self.w.skills.create_draft(self.u("bob"), name=SKILL_NAME, version="1.0.0", description="d",
                                        instructions=V1_INSTRUCTIONS, tools=SKILL_TOOLS, visibility=Visibility.ORG)
        gate = self.w.gate.evaluate(self.w.runner.run(sv, EVAL_CASES))
        self.w.skills.update_draft(self.u("bob"), SKILL_NAME, "1.0.0", instructions="Answer briefly.")
        with self.assertRaisesRegex(ReleaseBlocked, "changed after its evals ran"):
            self.w.skills.submit(self.u("bob"), SKILL_NAME, "1.0.0", gate)


class LifecycleAuthorisation(Base):
    """Finding 3 (medium): retired skills could be revived; any author could act on any skill."""

    def test_a_retired_version_cannot_be_revived_by_deprecating_it(self):
        publish_v1(self.w)
        self.w.skills.retire(self.u("carol"), SKILL_NAME, "1.0.0")
        with self.assertRaises(SkillError):
            self.w.skills.deprecate(self.u("carol"), SKILL_NAME, "1.0.0")
        with self.assertRaises(SkillError):
            self.w.skills.resolve(self.u("alice"), SKILL_NAME, "1.0.0")

    def test_another_author_cannot_deprecate_or_submit_your_skill(self):
        publish_v1(self.w)
        erin = self.w.directory.add_user(Principal("erin", ORG, frozenset({Role.MEMBER, Role.SKILL_AUTHOR})))
        with self.assertRaises(PermissionDenied):
            self.w.skills.deprecate(erin, SKILL_NAME, "1.0.0")
        sv = self.w.skills.create_draft(self.u("bob"), name=SKILL_NAME, version="1.0.1", description="d",
                                        instructions=V1_INSTRUCTIONS, tools=SKILL_TOOLS, visibility=Visibility.ORG)
        with self.assertRaises(PermissionDenied):
            self.w.skills.submit(erin, SKILL_NAME, "1.0.1", self.w.gate.evaluate(self.w.runner.run(sv, EVAL_CASES)))


class GatewayChecksTheWallItself(Base):
    """Finding 4 (medium): the gateway relied on its caller for the matter check."""

    def test_a_screened_user_is_refused_before_anything_leaves(self):
        out = self.w.gateway.call(self.u("dan"), skill_key="t@1", skill_tools=SKILL_TOOLS, matter_id="M-001",
                                  tool_name="docvault__search_documents",
                                  args={"query": "shipment", "matter_id": "M-001"})
        self.assertEqual(out.denied_by, "ethical wall")
        allowed = self.w.audit.query(ORG, action="tool.call", actor="dan", decision="allow")
        self.assertEqual(allowed, [])


class PostFilterFailsClosed(Base):
    """Finding 5 (medium): results without a matter label passed the wall filter."""

    def test_unlabelled_results_and_documents_are_dropped(self):
        f = self.w.gateway._post_filter
        kept, flags = f(self.u("alice"), "M-001", {"results": [{"doc_id": "X-1", "title": "unlabelled"},
                                                               {"doc_id": "D-101", "matter_id": "M-001"}]})
        self.assertEqual([r["doc_id"] for r in kept["results"]], ["D-101"])
        doc, flags = f(self.u("alice"), "M-001", {"doc_id": "X-1", "body": "no matter label"})
        self.assertEqual(doc, {"error": "document is outside the active matter"})
        err, _ = f(self.u("alice"), "M-001", {"error": "not found"})
        self.assertEqual(err, {"error": "not found"})


class GateCountsPerCaseRegressions(unittest.TestCase):
    """Finding 7 (medium): swapping one passing case for another kept the rate and passed."""

    def test_a_newly_failing_case_blocks_even_at_the_same_pass_rate(self):
        base = EvalReport("s@1", [CaseResult("a", True), CaseResult("b", False)])
        new = EvalReport("s@2", [CaseResult("a", False), CaseResult("b", True)])
        g = ReleaseGate(min_pass_rate=0.5).evaluate(new, base)
        self.assertFalse(g.passed)
        self.assertIn("newly failing cases ['a']", " ".join(g.reasons))


class _Inventor:
    """A model that cites a document it never retrieved."""

    def run(self, ctx, execute, max_steps):
        execute("docvault__search_documents", {"query": "shipment", "matter_id": ctx.matter_id})
        return "The board plans a 30% premium bid [D-201] and the witness confirmed the delay [D-101]."


class CitationsAreGrounded(Base):
    """Finding 8 (medium): nothing checked that a citation came from this run's documents."""

    def test_an_invented_citation_is_flagged_and_fails_the_grounded_check(self):
        publish_v1(self.w)
        self.w.agent.planner = _Inventor()
        r = self.w.agent.run(self.u("alice"), "q", skill_name=SKILL_NAME, matter_id="M-001")
        self.assertEqual(r.ungrounded, ["D-201"])
        self.assertIn("ungrounded_citations:D-201", r.warnings)
        case = EvalCase("g", "q", "M-001", "alice", [Check("grounded", critical=True)])
        self.assertTrue(grade(case, r).critical_failure)


class MatterMemoryCanBeForgottenByItsAuthor(Base):
    """Finding 9 (low): you could see your matter memory in inspect() but not delete it."""

    def test_the_creator_forgets_their_matter_memory(self):
        self.w.memory.configure(self.u("carol"), enabled_scopes={Scope.USER, Scope.MATTER})
        it = self.w.memory.propose(self.u("alice"), "Acme prefers settlement", Scope.MATTER,
                                   source="t", matter_id="M-001")
        self.w.memory.forget(self.u("alice"), it.item_id)
        self.assertNotIn(it.item_id, [m.item_id for m in self.w.memory.inspect(self.u("alice"))])
        other = self.w.memory.propose(self.u("alice"), "Acme's GC is cautious", Scope.MATTER,
                                      source="t", matter_id="M-001")
        with self.assertRaises(PermissionDenied):
            self.w.memory.forget(self.u("bob"), other.item_id)


class DocumentsAreBoundToTheActiveMatter(Base):
    """Follow-up (high): get/share of an unknown doc_id must not reach the DMS; writes cannot
    exfiltrate another matter's documents once share is approved."""

    def setUp(self):
        super().setUp()
        self.w.gateway.approve_tool(self.u("carol"), "docvault", "share_document", risk="write")

    def test_get_of_an_unknown_document_is_refused_before_the_dms(self):
        out = self.w.gateway.call(self.u("alice"), skill_key="t@1", skill_tools=SKILL_TOOLS,
                                  matter_id="M-001", tool_name="docvault__get_document",
                                  args={"doc_id": "D-201"})
        self.assertFalse(out.ok)
        self.assertIn("not known to belong to matter M-001", out.error)
        allows = self.w.audit.query(ORG, action="tool.call", actor="alice", decision="allow")
        self.assertEqual([e for e in allows if e.resource.endswith("get_document")], [])

    def test_share_of_another_matters_document_is_refused_before_the_dms(self):
        # Learn M-001 docs, then try to share the M-002 board memo under that matter.
        self.w.gateway.call(self.u("alice"), skill_key="t@1", skill_tools=SKILL_TOOLS, matter_id="M-001",
                            tool_name="docvault__search_documents",
                            args={"query": "shipment", "matter_id": "M-001"})
        args = {"doc_id": "D-201", "recipient": "outsider@example.com"}
        out = self.w.gateway.call(self.u("alice"), skill_key="t@1", skill_tools=SHARE_TOOLS,
                                  matter_id="M-001", tool_name="docvault__share_document",
                                  args=args, confirm=approve_exactly((SHARE, args)))
        self.assertFalse(out.ok)
        self.assertIn("not known to belong to matter M-001", out.error)
        self.assertFalse(self.w.gateway.knows_document(ORG, "M-001", "D-201"))

    def test_search_then_get_of_an_in_matter_document_runs(self):
        self.w.gateway.call(self.u("alice"), skill_key="t@1", skill_tools=SKILL_TOOLS, matter_id="M-001",
                            tool_name="docvault__search_documents",
                            args={"query": "shipment", "matter_id": "M-001"})
        self.assertTrue(self.w.gateway.knows_document(ORG, "M-001", "D-101"))
        out = self.w.gateway.call(self.u("alice"), skill_key="t@1", skill_tools=SKILL_TOOLS,
                                  matter_id="M-001", tool_name="docvault__get_document",
                                  args={"doc_id": "D-101"})
        self.assertTrue(out.ok)
        self.assertEqual(out.data["doc_id"], "D-101")


if __name__ == "__main__":
    unittest.main()
