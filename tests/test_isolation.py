"""Matter isolation: what the result filter trusts, what it inspects, and what it discloses."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from counsel_ext.scenario import ORG, SKILL_NAME, SKILL_TOOLS, build_world, publish_v1  # noqa: E402
from counsel_ext.tenancy import NO_ACCESS  # noqa: E402

DEAL = {"doc_id": "D-201", "matter_id": "M-002", "title": "Board memo", "snippet": "Initech intends to bid"}


class Base(unittest.TestCase):
    def setUp(self):
        self.w = build_world(transport="inprocess")
        self.alice = self.w.user("alice")

    def tearDown(self):
        self.w.close()

    def filt(self, payload, user="alice"):
        return self.w.gateway._post_filter(self.w.user(user), "M-001", payload)


class FailsClosedOnShape(Base):
    """Finding 19: only two result shapes were filtered; anything else passed untouched."""

    def test_documents_under_any_key_or_depth_are_filtered(self):
        for payload in ({"items": [DEAL]}, {"value": [DEAL]}, {"data": {"page": {"docs": [DEAL]}}},
                        {"doc_id": "D-101", "matter_id": "M-001", "body": "ok", "related": [DEAL]}):
            out, flags = self.filt(payload)
            self.assertNotIn("Initech", str(out), payload)
            self.assertIn("filtered_1_out_of_matter_results", flags)

    def test_unlabelled_text_refuses_the_whole_result(self):
        for payload in ({"text": "D-201: Board memo. Initech intends to bid for Globex in Q3"},
                        {"value": ["Strictly confidential: Initech intends to bid for Globex at a premium"]}):
            out, flags = self.filt(payload)
            self.assertIn("blocked_unlabelled_content", flags)
            self.assertNotIn("Initech", str(out))

    def test_short_metadata_and_errors_still_pass(self):
        for payload in ({"error": "not found"}, {"shared": "D-101", "with": "x@example.com"},
                        {"results": [], "nextCursor": "10"}):
            self.assertEqual(self.filt(payload), (payload, []))

    def test_in_matter_documents_keep_their_full_text(self):
        doc = {"doc_id": "D-101", "matter_id": "M-001", "body": "The witness testified " * 20}
        self.assertEqual(self.filt(doc), (doc, []))


class PlacedByTheFirmsRecords(Base):
    """Finding 20: the filter trusted the document system's own matter labels."""

    def test_a_dms_label_that_disagrees_with_the_records_drops_the_document(self):
        out, flags = self.filt({"results": [{**DEAL, "matter_id": "M-001"}]})
        self.assertEqual(out["results"], [])
        self.assertIn("label_mismatch:D-201", flags)

    def test_a_document_the_firm_never_filed_is_dropped(self):
        out, _ = self.filt({"results": [{"doc_id": "D-999", "matter_id": "M-001", "title": "?"}]})
        self.assertEqual(out["results"], [])

    def test_get_by_id_needs_no_prior_search_but_must_be_filed_in_the_matter(self):
        call = lambda d: self.w.gateway.call(self.alice, skill_key="t@1", skill_tools=SKILL_TOOLS,  # noqa: E731
                                             matter_id="M-001", tool_name="docvault__get_document",
                                             args={"doc_id": d})
        self.assertTrue(call("D-101").ok)
        self.assertFalse(call("D-201").ok)

    def test_refiling_a_document_moves_it_out_of_the_old_matter_at_once(self):
        self.w.directory.file_document("D-102", "M-002")       # moved behind the deal team's wall
        self.assertFalse(self.w.gateway.knows_document(ORG, "M-001", "D-102"))
        out, _ = self.filt({"results": [{"doc_id": "D-102", "matter_id": "M-001", "title": "Expert report"}]})
        self.assertEqual(out["results"], [])


class DisclosesNothing(Base):
    """Finding 21: removal counts and refusal reasons confirmed that other matters exist."""

    def setUp(self):
        super().setUp()
        publish_v1(self.w)

    def run_as(self, user, matter, request="summarize the matter"):
        return self.w.agent.run(self.w.user(user), request, skill_name=SKILL_NAME, matter_id=matter)

    def test_unknown_restricted_and_screened_matters_get_one_refusal(self):
        denials = {self.run_as(u, m).denied for u, m in [("alice", "M-002"), ("dan", "M-001"), ("alice", "M-999")]}
        self.assertEqual(denials, {NO_ACCESS})
        reasons = {e.reason for e in self.w.audit.query(ORG, action="matter.access", decision="deny")}
        self.assertEqual(len(reasons), 3)                         # the admin still sees exactly why

    def test_the_lawyer_is_not_told_that_results_were_removed(self):
        r = self.run_as("alice", "M-001", "shipment delay and the Globex acquisition bid")
        self.assertFalse(any("filtered" in w for w in r.warnings))
        flags = [f for e in self.w.audit.query(ORG, action="tool.call") for f in e.details.get("flags", [])]
        self.assertTrue(any(f.startswith("filtered_") for f in flags))   # but the audit is

    def test_the_model_is_told_no_access_not_why(self):
        out = self.w.gateway.call(self.w.user("dan"), skill_key="t@1", skill_tools=SKILL_TOOLS, matter_id="M-001",
                                  tool_name="docvault__search_documents", args={"query": "x", "matter_id": "M-001"})
        self.assertNotIn("screened", out.content)
        self.assertEqual(out.denied_by, "ethical wall")


if __name__ == "__main__":
    unittest.main()
