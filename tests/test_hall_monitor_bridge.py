"""hall-monitor governing counsel_ext skills. Skipped unless the optional extra is installed:
    uv venv .venv && uv pip install -r requirements-integrations.txt
    .venv/bin/python -m unittest discover -s tests -v
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import hall_monitor.adopt  # noqa: F401
    HAVE_HM = True
except ImportError:
    HAVE_HM = False


@unittest.skipUnless(HAVE_HM, "hall-monitor not installed (optional extra)")
class GovernedSkillRuns(unittest.TestCase):
    def setUp(self):
        from counsel_ext.scenario import build_world
        from integrations import hall_monitor_bridge as b
        self.b = b
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.w = build_world()
        self.addCleanup(self.w.close)

    def governed(self, **kw):
        g = self.b.GovernedSkills(Path(self.tmp.name), self.w, **kw)
        self.addCleanup(g.close)
        return g

    def test_unapproved_skill_is_refused_without_a_model_call(self):
        g = self.governed(approve=False)
        g.approve(owner_only=True)               # the author alone can't approve it
        out, why, _ = g.run("alice", "What damages does the expert estimate?", matter_id="M-001", scope="s1")
        self.assertIsNone(out)
        self.assertTrue(why.startswith("UnapprovedManifestError"), why)
        self.assertEqual(g.provider.calls, 0)

    def test_approved_skill_answers_with_citations(self):
        g = self.governed()
        out, why, ctx = g.run("alice", "What damages does the expert estimate?", matter_id="M-001", scope="s1")
        self.assertIsNone(why)
        self.assertIn("$2.4M", out.answer)
        self.assertEqual(out.citations, ["D-102"])
        self.assertTrue(all(ok for _, ok in ctx.calls))

    def test_changed_instructions_are_refused_until_signed_again(self):
        g = self.governed()
        out, why, _ = g.run("alice", "What damages does the expert estimate?", matter_id="M-001",
                            scope="s1", agent=self.b.hm_skills.DEPOSITION_DIGEST_V1_1)
        self.assertIsNone(out)
        self.assertTrue(why.startswith("UnapprovedManifestError"), why)

    def test_kill_switch_stops_the_skill_firm_wide_and_blocks_pending_actions(self):
        g = self.governed()
        out, why, _ = g.run("alice", "What damages does the expert estimate?", matter_id="M-001", scope="s1")
        self.assertIsNone(why)
        stop_id = g.stop(by="carol", reason="incident: wrong citations reported")
        self.assertEqual(g.before_share("s1"), "AgentStoppedError")      # answer given before the stop
        _, why, _ = g.run("bob", "What damages does the expert estimate?", matter_id="M-001", scope="s2")
        self.assertTrue(why.startswith("AgentStoppedError"), why)
        g.resume(stop_id)
        _, why, _ = g.run("alice", "What damages does the expert estimate?", matter_id="M-001", scope="s3")
        self.assertIsNone(why)

    def test_injected_document_is_held_back_and_the_run_goes_to_a_person(self):
        g = self.governed()
        out, why, _ = g.run("alice", "What did the witness say about the shipment delay?",
                            matter_id="M-001", scope="s1")
        self.assertIsNone(out)
        self.assertTrue(why.startswith("ToolResultHeldError"), why)

    def test_ethical_wall_is_checked_before_hall_monitor_or_the_model(self):
        g = self.governed()
        out, why, ctx = g.run("dan", "What did the witness say?", matter_id="M-001", scope="s1")
        self.assertIsNone(out)
        self.assertIn("ethical wall", why)
        self.assertEqual(g.provider.calls, 0)
        self.assertEqual(ctx.calls, [])

    def test_counsel_ext_layer_still_filters_other_matters(self):
        g = self.governed()
        out, why, _ = g.run("carol", "Globex acquisition bid and the expert estimate",
                            matter_id="M-001", scope="s1")
        self.assertIsNone(why)
        self.assertNotIn("D-201", out.citations)
        self.assertNotIn("30% premium", out.answer)

    def test_audit_log_verifies(self):
        g = self.governed()
        g.run("alice", "What damages does the expert estimate?", matter_id="M-001", scope="s1")
        check = g.verify()
        self.assertTrue(check.ok, check.problems)
        self.assertGreater(check.entries, 0)


if __name__ == "__main__":
    unittest.main()
