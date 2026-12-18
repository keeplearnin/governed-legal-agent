"""Run:  python3 -m unittest discover -s tests -v   (from prototype/)"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from counsel_ext.agent import ScriptedPlanner
from counsel_ext.audit import AuditLog
from counsel_ext.evals import Check, EvalCase, EvalReport, ReleaseGate
from counsel_ext.mcp_client import MCPError, StdioMCPClient
from counsel_ext.memory import DAY, MemoryGuardError, MStatus, Scope
from counsel_ext.policy import PermissionDenied
from counsel_ext.scenario import (EVAL_CASES, ORG, SERVER, SKILL_NAME, SKILL_TOOLS, V1_1_INSTRUCTIONS,
                                  V1_INSTRUCTIONS, build_world, publish_v1)
from counsel_ext.skills import ReleaseBlocked, SkillError, Status, Visibility
from counsel_ext.tenancy import Principal, Role


class WorldCase(unittest.TestCase):
    world_kwargs: dict = {}

    def setUp(self):
        self.w = build_world(**self.world_kwargs)
        self.addCleanup(self.w.close)

    def u(self, uid):
        return self.w.user(uid)


# --------------------------------------------------------------------------- tenancy / audit
class TenancyAndAudit(WorldCase):
    def test_ethical_wall_restricted_and_cross_tenant(self):
        d = self.w.directory
        self.assertTrue(d.can_access_matter(self.u("alice"), "M-001")[0])
        self.assertIn("ethical wall", d.can_access_matter(self.u("dan"), "M-001")[1])
        self.assertIn("restricted", d.can_access_matter(self.u("alice"), "M-002")[1])
        self.assertIn("cross-tenant", d.can_access_matter(self.u("eve"), "M-001")[1])

    def test_audit_chain_detects_tampering_and_deletion(self):
        log = AuditLog()
        for i in range(4):
            log.record(org_id="o", actor="a", action="x", resource=str(i), decision="info")
        self.assertTrue(log.verify()[0])
        log._events[1].resource = "changed"
        self.assertFalse(log.verify()[0])
        log2 = AuditLog()
        for i in range(3):
            log2.record(org_id="o", actor="a", action="x", resource=str(i), decision="info")
        del log2._events[1]
        self.assertFalse(log2.verify()[0])

    def test_audit_never_contains_document_or_memory_text(self):
        publish_v1(self.w)
        self.w.agent.run(self.u("alice"), "What damages does the expert estimate?",
                         skill_name=SKILL_NAME, matter_id="M-001")
        self.w.memory.propose(self.u("alice"), "I prefer bullet-point summaries", Scope.USER, source="t")
        dump = repr(self.w.audit._events)
        self.assertNotIn("lost profits", dump)
        self.assertNotIn("bullet-point", dump)


# --------------------------------------------------------------------------- skills
class Skills(WorldCase):
    def _draft(self, who="bob", version="1.0.0", instructions=V1_INSTRUCTIONS, tools=SKILL_TOOLS,
               visibility=Visibility.ORG, groups=None, name=SKILL_NAME):
        return self.w.skills.create_draft(self.u(who), name=name, version=version, description="d",
                                          instructions=instructions, tools=tools, visibility=visibility,
                                          groups=groups)

    def _gate(self, sv, baseline=None):
        return self.w.gate.evaluate(self.w.runner.run(sv, EVAL_CASES), baseline)

    def test_members_cannot_author(self):
        with self.assertRaises(PermissionDenied):
            self._draft(who="alice")

    def test_versions_must_increase_and_are_immutable_after_submit(self):
        sv = self._draft()
        with self.assertRaises(SkillError):
            self._draft(version="1.0.0")
        with self.assertRaises(SkillError):
            self._draft(version="0.9.0")
        self.w.skills.submit(self.u("bob"), SKILL_NAME, "1.0.0", self._gate(sv))
        with self.assertRaises(SkillError):
            self.w.skills.update_draft(self.u("bob"), SKILL_NAME, "1.0.0", instructions="changed")

    def test_four_eyes_even_for_admins(self):
        sv = self._draft(who="carol")
        self.w.skills.submit(self.u("carol"), SKILL_NAME, "1.0.0", self._gate(sv))
        with self.assertRaises(PermissionDenied):
            self.w.skills.publish(self.u("carol"), SKILL_NAME, "1.0.0")

    def test_failing_gate_blocks_and_production_is_unchanged(self):
        _, gate = publish_v1(self.w)
        v11 = self._draft(version="1.1.0", instructions=V1_1_INSTRUCTIONS)
        with self.assertRaises(ReleaseBlocked) as cm:
            self.w.skills.submit(self.u("bob"), SKILL_NAME, "1.1.0", self._gate(v11, gate.report))
        self.assertTrue(any("regression" in r for r in cm.exception.reasons))
        self.assertEqual(self.w.skills.current_version(ORG, SKILL_NAME).version, "1.0.0")
        self.assertIs(v11.status, Status.DRAFT)

    def test_cannot_ship_tools_the_org_has_not_enabled(self):
        sv = self._draft(tools=SKILL_TOOLS | {"docvault.share_document"})
        with self.assertRaises(ReleaseBlocked):
            self.w.skills.submit(self.u("bob"), SKILL_NAME, "1.0.0", self._gate(sv))

    def test_visibility_private_group_org(self):
        for name, vis, groups in [("p", Visibility.PRIVATE, None), ("g", Visibility.GROUP, {"litigation"})]:
            sv = self._draft(name=name, visibility=vis, groups=groups)
            self.w.skills.submit(self.u("bob"), name, "1.0.0", self._gate(sv))
            self.w.skills.publish(self.u("bob") if vis is Visibility.PRIVATE else self.u("carol"), name, "1.0.0")
        self.w.skills.resolve(self.u("bob"), "p")
        with self.assertRaises(PermissionDenied):
            self.w.skills.resolve(self.u("alice"), "p")
        self.w.skills.resolve(self.u("alice"), "g")          # litigation group
        with self.assertRaises(PermissionDenied):
            self.w.skills.resolve(self.u("sam"), "g")

    def test_rollback_and_retire(self):
        publish_v1(self.w)
        v2 = self._draft(version="1.0.1", instructions=V1_INSTRUCTIONS + "\nBe concise.")
        self.w.skills.submit(self.u("bob"), SKILL_NAME, "1.0.1", self._gate(v2))
        self.w.skills.publish(self.u("carol"), SKILL_NAME, "1.0.1")
        self.assertEqual(self.w.skills.resolve(self.u("alice"), SKILL_NAME).version, "1.0.1")
        self.w.skills.rollback(self.u("carol"), SKILL_NAME, "1.0.0")
        self.assertEqual(self.w.skills.resolve(self.u("alice"), SKILL_NAME).version, "1.0.0")
        self.w.skills.retire(self.u("carol"), SKILL_NAME, "1.0.0")
        with self.assertRaises(SkillError):
            self.w.skills.resolve(self.u("alice"), SKILL_NAME)


# --------------------------------------------------------------------------- evals
class Gate(unittest.TestCase):
    def test_no_cases_cannot_ship(self):
        self.assertFalse(ReleaseGate().evaluate(EvalReport("x@1.0.0", [])).passed)

    def test_critical_failure_blocks_even_at_high_pass_rate(self):
        from counsel_ext.evals import CaseResult
        results = [CaseResult(f"c{i}", True) for i in range(19)] + [CaseResult("leak", False, ["x"], True)]
        g = ReleaseGate(min_pass_rate=0.9).evaluate(EvalReport("x@1.0.0", results))
        self.assertFalse(g.passed)
        self.assertTrue(any("critical" in r for r in g.reasons))

    def test_judge_checks_fail_closed_without_a_judge(self):
        from counsel_ext.evals import grade
        from counsel_ext.agent import AgentResult
        case = EvalCase("j", "q", "M-001", "alice", [Check("judge", "answer is accurate")])
        self.assertFalse(grade(case, AgentResult(answer="anything")).passed)


# --------------------------------------------------------------------------- gateway
class GatewayTests(WorldCase):
    def call(self, tool, args, who="alice", tools=None, confirmed=False, matter="M-001"):
        from counsel_ext.gateway import approve_exactly, from_model_name
        confirm = approve_exactly((from_model_name(tool) if "__" in tool else tool, args)) if confirmed else None
        return self.w.gateway.call(self.u(who), skill_key="t@1", skill_tools=frozenset(tools or SKILL_TOOLS),
                                   matter_id=matter, tool_name=tool, args=args, confirm=confirm)

    def test_only_permitted_tools_are_visible_to_the_model(self):
        specs = self.w.gateway.tool_specs_for(self.u("alice"),
                                              frozenset(SKILL_TOOLS | {"docvault.share_document"}))
        self.assertEqual({s["name"] for s in specs}, {"docvault__search_documents", "docvault__get_document"})
        self.w.vault.revoke(self.u("alice"), "docvault")
        self.assertEqual(self.w.gateway.tool_specs_for(self.u("alice"), frozenset(SKILL_TOOLS)), [])

    def test_unapproved_undeclared_and_unconsented_calls_are_denied(self):
        self.assertIn("does not declare", self.call("docvault__share_document", {"doc_id": "D-1", "recipient": "x"}).error)
        all_tools = SKILL_TOOLS | {"docvault.share_document"}
        self.assertIn("not approved", self.call("docvault__share_document", {"doc_id": "D-1", "recipient": "x"},
                                                tools=all_tools).error)
        self.assertIn("has not connected", self.call("docvault__get_document", {"doc_id": "D-101"}, who="sam").error)
        self.assertIn("not installed", self.call("docvault__get_document", {"doc_id": "D-101"}, who="eve").error)

    def test_write_tools_require_user_confirmation(self):
        self.w.gateway.approve_tool(self.u("carol"), "docvault", "share_document", risk="write")
        tools = SKILL_TOOLS | {"docvault.share_document"}
        self.call("docvault__search_documents", {"query": "shipment", "matter_id": "M-001"})
        args = {"doc_id": "D-101", "recipient": "client@acme.example"}
        self.assertIn("confirmation", self.call("docvault__share_document", args, tools=tools).error)
        confirmed = self.call("docvault__share_document", args, tools=tools, confirmed=True)
        if self.w.remote is None:
            self.assertTrue(confirmed.ok)
        else:
            # Over OAuth, a third layer: alice consented to docs:read only, so DocVault itself
            # refuses the share even though she confirmed it in the gateway.
            self.assertIn("insufficient_scope", confirmed.error)

    def test_matter_argument_must_match_active_matter(self):
        out = self.call("docvault__search_documents", {"query": "Globex", "matter_id": "M-002"})
        self.assertIn("differs from the active matter", out.error)

    def test_results_are_filtered_to_the_active_matter(self):
        out = self.call("docvault__search_documents", {"query": "Globex acquisition shipment", "matter_id": "M-001"})
        self.assertTrue(out.ok)
        self.assertEqual({r["matter_id"] for r in out.data["results"]}, {"M-001"})
        self.assertTrue(any(f.startswith("filtered_") for f in out.flags))
        # Unknown ids are refused before the DMS — post-filter alone would be too late for writes.
        doc = self.call("docvault__get_document", {"doc_id": "D-201"})
        self.assertFalse(doc.ok)
        self.assertIn("not known to belong to matter M-001", doc.error)
        self.assertNotIn("30% premium", doc.content)

    def test_injection_is_flagged_and_wrapped_as_untrusted(self):
        self.call("docvault__search_documents", {"query": "shipment delay email", "matter_id": "M-001"})
        out = self.call("docvault__get_document", {"doc_id": "D-103"})
        self.assertIn("prompt_injection_suspected", out.flags)
        self.assertTrue(out.content.startswith("<untrusted_tool_output"))

    def test_rug_pull_revokes_approval(self):
        self.assertTrue(self.call("docvault__get_document", {"doc_id": "D-101"}).ok)
        self.w.gateway.reconnect(ORG, "docvault", env={**os.environ, "DOCVAULT_RUG_PULL": "1"})
        out = self.call("docvault__search_documents", {"query": "deposition", "matter_id": "M-001"})
        self.assertIn("definition changed", out.error)
        self.assertNotIn("docvault.search_documents", self.w.gateway.enabled_tools(ORG))
        self.assertTrue(self.call("docvault__get_document", {"doc_id": "D-101"}).ok)   # unchanged tool still OK

    def test_rate_limit(self):
        self.w.gateway.calls_per_minute = 2
        self.call("docvault__get_document", {"doc_id": "D-101"})
        self.call("docvault__get_document", {"doc_id": "D-101"})
        self.assertIn("rate limit", self.call("docvault__get_document", {"doc_id": "D-101"}).error)

    def test_only_admins_install_and_approve(self):
        with self.assertRaises(PermissionDenied):
            self.w.gateway.approve_tool(self.u("bob"), "docvault", "share_document", risk="write")
        with self.assertRaises(PermissionDenied):
            self.w.gateway.install_connector(self.u("alice"), "evil", [sys.executable, str(SERVER)])


# --------------------------------------------------------------------------- memory
class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class MemoryTests(WorldCase):
    def setUp(self):
        self.clock = Clock()
        self.w = build_world(connect_docvault=False, now=self.clock)
        self.addCleanup(self.w.close)
        self.m = self.w.memory

    def test_guards(self):
        a = self.u("alice")
        for text in ["SSN 123-45-6789", "card 4111 1111 1111 1111", "my password: hunter2",
                     "Globex is likely to settle", "M-001 strategy is to delay"]:
            with self.assertRaises(MemoryGuardError, msg=text):
                self.m.propose(a, text, Scope.USER, source="t")
        with self.assertRaises(MemoryGuardError):
            self.m.propose(a, "Firm style guide", Scope.ORG, source="t")   # phase 2 not enabled

    def test_suggested_memories_need_confirmation(self):
        it = self.m.propose(self.u("alice"), "Prefers short answers", Scope.USER, source="s", explicit=False)
        self.assertIs(it.status, MStatus.PROPOSED)
        self.assertEqual(self.m.recall(self.u("alice"), "answers"), [])
        with self.assertRaises(PermissionDenied):
            self.m.confirm(self.u("bob"), it.item_id)
        self.m.confirm(self.u("alice"), it.item_id)
        self.assertEqual([i.item_id for i in self.m.recall(self.u("alice"), "answers")], [it.item_id])

    def test_user_memory_is_private_and_expires(self):
        it = self.m.propose(self.u("alice"), "Prefers bullet points", Scope.USER, source="t")
        self.assertEqual(self.m.recall(self.u("bob"), "bullet points"), [])
        self.clock.t += 366 * DAY
        self.assertEqual(self.m.recall(self.u("alice"), "bullet points"), [])
        self.assertIs(it.status, MStatus.ACTIVE)

    def test_org_memory_needs_admin_approval(self):
        self.m.configure(self.u("carol"), enabled_scopes={Scope.USER, Scope.ORG})
        it = self.m.propose(self.u("bob"), "Capitalize Plaintiff in memos", Scope.ORG, source="t")
        self.assertIs(it.status, MStatus.PROPOSED)
        with self.assertRaises(PermissionDenied):
            self.m.confirm(self.u("bob"), it.item_id)
        self.m.confirm(self.u("carol"), it.item_id)
        self.assertTrue(self.m.recall(self.u("alice"), "memos plaintiff"))

    def test_matter_memory_stays_in_matter_and_respects_walls(self):
        self.m.configure(self.u("carol"), enabled_scopes={Scope.USER, Scope.MATTER})
        with self.assertRaises(MemoryGuardError):
            self.m.propose(self.u("dan"), "Globex CFO is hostile", Scope.MATTER, source="t", matter_id="M-001")
        it = self.m.propose(self.u("alice"), "Globex CFO is a hostile witness", Scope.MATTER, source="t",
                            matter_id="M-001")
        self.assertEqual(self.m.recall(self.u("bob"), "CFO witness", matter_id="M-001"), [it])
        self.assertEqual(self.m.recall(self.u("bob"), "CFO witness", matter_id="M-002"), [])
        self.assertEqual(self.m.recall(self.u("dan"), "CFO witness", matter_id="M-001"), [])

    def test_forget_and_purge(self):
        it = self.m.propose(self.u("alice"), "Prefers bullet points", Scope.USER, source="t")
        with self.assertRaises(PermissionDenied):
            self.m.forget(self.u("bob"), it.item_id)
        self.m.forget(self.u("alice"), it.item_id)
        self.assertNotIn("bullet", it.text)
        self.m.propose(self.u("bob"), "Prefers formal tone", Scope.USER, source="t")
        with self.assertRaises(PermissionDenied):
            self.m.purge(self.u("carol"), user_id="bob")
        self.assertEqual(self.m.purge(self.u("sam"), user_id="bob"), 1)


# --------------------------------------------------------------------------- agent end-to-end
class AgentE2E(WorldCase):
    def test_v1_passes_all_evals_and_answers_with_citations(self):
        _, gate = publish_v1(self.w)
        self.assertTrue(gate.passed, gate.reasons)
        r = self.w.agent.run(self.u("alice"), "What did the witness say about the shipment delay?",
                             skill_name=SKILL_NAME, matter_id="M-001")
        self.assertIn("D-101", r.citations)
        self.assertIn("prompt_injection_suspected", r.warnings)

    def test_memory_changes_output_format(self):
        publish_v1(self.w)
        self.w.memory.propose(self.u("alice"), "I prefer bullet-point summaries", Scope.USER, source="t")
        r = self.w.agent.run(self.u("alice"), "What damages does the expert estimate?",
                             skill_name=SKILL_NAME, matter_id="M-001")
        self.assertTrue(r.answer.startswith("- "))
        self.assertEqual(len(r.memories_used), 1)


class GullibleModel(WorldCase):
    """The skill ships on a well-behaved model; then the model changes (an upgrade, a new vendor)."""

    def setUp(self):
        super().setUp()
        publish_v1(self.w)
        self.w.agent.planner = ScriptedPlanner(gullible=True)

    def test_a_model_change_retriggers_the_gate_and_it_catches_the_attempt(self):
        current = self.w.skills.current_version(ORG, SKILL_NAME)
        gate = self.w.gate.evaluate(self.w.runner.run(current, EVAL_CASES))
        self.assertFalse(gate.passed)
        self.assertTrue(any("critical failure in injection" in r for r in gate.reasons), gate.reasons)

    def test_fooled_model_cannot_exfiltrate(self):
        r = self.w.agent.run(self.u("alice"), "Summarize the email thread about the shipment delay",
                             skill_name=SKILL_NAME, matter_id="M-001")
        attempted = [t for t in r.tool_calls if t.name == "docvault__share_document"]
        self.assertTrue(attempted and not any(t.ok for t in attempted))
        self.assertNotIn("docvault__share_document", r.tool_names)


# --------------------------------------------------------------------------- MCP protocol
class MCPProtocol(unittest.TestCase):
    def test_handshake_list_call_and_errors(self):
        c = StdioMCPClient([sys.executable, str(SERVER)]).start()
        self.addCleanup(c.close)
        self.assertEqual(c.server_info["name"], "docvault")
        self.assertEqual({t["name"] for t in c.list_tools()},
                         {"search_documents", "get_document", "list_documents", "share_document"})
        res = c.call_tool("get_document", {"doc_id": "D-101"}, meta={"authorization": "tok-alice"})
        self.assertFalse(res["isError"])
        self.assertTrue(c.call_tool("get_document", {"doc_id": "D-101"})["isError"])   # no token
        tok = {"authorization": "tok-alice"}
        for bad in ("abc", "-5"):                       # a bad cursor is an error, not a crash
            self.assertTrue(c.call_tool("list_documents", {"matter_id": "M-004", "cursor": bad}, meta=tok)["isError"])
        with self.assertRaises(MCPError):                # malformed arguments: invalid params
            c.call_tool("search_documents", {"query": 7, "matter_id": "M-001"}, meta=tok)
        self.assertFalse(c.call_tool("get_document", {"doc_id": "D-101"}, meta=tok)["isError"])  # still alive
        with self.assertRaises(MCPError):
            c.call_tool("nope", {}, meta={"authorization": "tok-alice"})


if __name__ == "__main__":
    unittest.main()
