"""Production-foundation: Confirm-only writes, sealed checkpoints, kill switch, adapters."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from counsel_ext.adapters.dms import mcp_tool_contract  # noqa: E402
from counsel_ext.adapters.identity import (  # noqa: E402
    MatterRecord, StaticIdentityAdapter, UserRecord, apply_identity,
)
from counsel_ext.adapters.runtime import KillSwitch  # noqa: E402
from counsel_ext.gateway import approve_exactly  # noqa: E402
from counsel_ext.scenario import ORG, SKILL_TOOLS, build_world  # noqa: E402
from counsel_ext.tenancy import Directory  # noqa: E402
from counsel_ext.workflow import Budget, Run, State, WorkflowError, checkpoint_key  # noqa: E402


class ConfirmOnly(unittest.TestCase):
    def test_boolean_bypass_is_gone_and_writes_need_confirm(self):
        w = build_world()
        try:
            w.gateway.approve_tool(w.user("carol"), "docvault", "share_document", risk="write")
            tools = SKILL_TOOLS | {"docvault.share_document"}
            w.gateway.call(w.user("alice"), skill_key="t@1", skill_tools=SKILL_TOOLS, matter_id="M-001",
                           tool_name="docvault__search_documents",
                           args={"query": "shipment", "matter_id": "M-001"})
            args = {"doc_id": "D-101", "recipient": "x@example.com"}
            denied = w.gateway.call(w.user("alice"), skill_key="t@1", skill_tools=tools, matter_id="M-001",
                                    tool_name="docvault__share_document", args=args)
            self.assertFalse(denied.ok)
            self.assertIn("confirmation", denied.error or "")
            with self.assertRaises(TypeError):
                w.gateway.call(w.user("alice"), skill_key="t@1", skill_tools=tools, matter_id="M-001",
                               tool_name="docvault__share_document", args=args, user_confirmed=True)  # type: ignore[call-arg]
            ok = w.gateway.call(w.user("alice"), skill_key="t@1", skill_tools=tools, matter_id="M-001",
                                tool_name="docvault__share_document", args=args,
                                confirm=approve_exactly(("docvault.share_document", args)))
            if w.remote is None:
                self.assertTrue(ok.ok)
        finally:
            w.close()


class SealedCheckpoints(unittest.TestCase):
    def test_seal_round_trip_and_tamper_detection(self):
        run = Run(run_id="r1", org_id=ORG, matter_id="M-004", requester="alice",
                  skill_key="contract-review@1.0.0", batch_size=4,
                  budget=Budget(10, 1.0), state=State.PLANNED)
        sealed = run.seal()
        restored = Run.unseal(sealed)
        self.assertEqual(restored.run_id, "r1")
        env = json.loads(sealed)
        env["sig"] = "0" * 64
        with self.assertRaises(WorkflowError):
            Run.unseal(json.dumps(env))
        self.assertGreaterEqual(len(checkpoint_key()), 16)


class KillSwitchGate(unittest.TestCase):
    def test_engaged_kill_switch_blocks_before_connector(self):
        w = build_world()
        try:
            ks = KillSwitch()
            w.gateway.kill_switch = ks
            ks.engage("carol", "incident-42")
            out = w.gateway.call(w.user("alice"), skill_key="t@1", skill_tools=SKILL_TOOLS, matter_id="M-001",
                                 tool_name="docvault__search_documents",
                                 args={"query": "x", "matter_id": "M-001"})
            self.assertFalse(out.ok)
            self.assertEqual(out.denied_by, "kill switch")
            self.assertIn("firm-wide stop", out.error or "")
            ks.release("carol")
            out2 = w.gateway.call(w.user("alice"), skill_key="t@1", skill_tools=SKILL_TOOLS, matter_id="M-001",
                                  tool_name="docvault__search_documents",
                                  args={"query": "shipment", "matter_id": "M-001"})
            self.assertTrue(out2.ok)
        finally:
            w.close()


class Adapters(unittest.TestCase):
    def test_identity_sync_files_documents_into_directory(self):
        d = Directory()
        adapter = StaticIdentityAdapter(
            users=[UserRecord("pat", "org-x", frozenset({"org_admin"}))],
            matters=[MatterRecord("M-9", "org-x", "Client", documents={"D-9": "M-9"})],
        )
        apply_identity(d, adapter, "org-x")
        self.assertEqual(d.matter_of("D-9"), "M-9")
        self.assertTrue(d.can_access_matter(d.users["pat"], "M-9")[0])

    def test_dms_contract_lists_required_tools(self):
        c = mcp_tool_contract()
        self.assertIn("search_documents", c["required_read"])
        self.assertIn("share_document", c["optional_write"])


if __name__ == "__main__":
    unittest.main()
