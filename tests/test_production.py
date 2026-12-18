"""Production foundation: confirm-only writes, identity sync, the firm-wide stop, sealed checkpoints."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from counsel_ext.adapters import (MatterRecord, StaticIdentityAdapter, UserRecord, apply_identity,  # noqa: E402
                                  mcp_tool_contract)
from counsel_ext.audit import AuditLog  # noqa: E402
from counsel_ext.gateway import approve_exactly  # noqa: E402
from counsel_ext.policy import PermissionDenied, PolicyEngine  # noqa: E402
from counsel_ext.scenario import ORG, SKILL_NAME, SKILL_TOOLS, build_world, publish_v1  # noqa: E402
from counsel_ext.tenancy import Directory, Principal  # noqa: E402
from counsel_ext.workflow import (KEY_VAR, Budget, CheckpointStore, ContractReviewWorkflow, Run, State,  # noqa: E402
                                  WorkflowError, publish_contract_review)

KEY = b"a-test-key-that-is-32-bytes-long"
PUBLISHED_KEY = b"counsel-ext-demo-checkpoint-key-not-for-production"      # in the repo's history


class World(unittest.TestCase):
    def setUp(self):
        self.w = build_world()
        self.alice, self.carol, self.sam, self.eve = (self.w.user(u) for u in ("alice", "carol", "sam", "eve"))

    def tearDown(self):
        self.w.close()

    def search(self, p=None, matter="M-001"):
        return self.w.gateway.call(p or self.alice, skill_key="t@1", skill_tools=SKILL_TOOLS, matter_id=matter,
                                   tool_name="docvault__search_documents",
                                   args={"query": "shipment", "matter_id": matter})


class ConfirmOnly(World):
    def test_writes_need_a_confirmation_of_that_exact_call(self):
        self.w.gateway.approve_tool(self.carol, "docvault", "share_document", risk="write")
        args = {"doc_id": "D-101", "recipient": "x@example.com"}

        def share(**kw):
            return self.w.gateway.call(self.alice, skill_key="t@1", matter_id="M-001", args=args,
                                       skill_tools=SKILL_TOOLS | {"docvault.share_document"},
                                       tool_name="docvault__share_document", **kw)
        self.assertEqual(share().denied_by, "user confirmation")
        other = approve_exactly(("docvault.share_document", {**args, "recipient": "y@example.com"}))
        self.assertEqual(share(confirm=other).denied_by, "user confirmation")
        with self.assertRaises(TypeError):
            share(user_confirmed=True)
        if self.w.remote is None:                       # over HTTP alice's token lacks docs:share
            self.assertTrue(share(confirm=approve_exactly(("docvault.share_document", args))).ok)


class IdentitySync(unittest.TestCase):
    """Finding 26: a sync only added records, so a leaver kept their access."""

    USERS = [UserRecord("pat", "org-x"), UserRecord("lee", "org-x", frozenset({"org_admin"}))]
    MATTERS = [MatterRecord("M-9", "org-x", "Client", documents={"D-8": "M-9", "D-9": "M-9"}),
               MatterRecord("M-10", "org-x", "Other")]

    def setUp(self):
        self.d, self.audit = Directory(), AuditLog()
        self.sync()

    def sync(self, users=None, matters=None, org="org-x"):
        class Adapter:                                   # reports exactly what it is given
            def list_users(_, org_id): return self.USERS if users is None else users
            def list_matters(_, org_id): return self.MATTERS if matters is None else matters
        return apply_identity(self.d, Adapter(), org, audit=self.audit)

    def test_a_first_sync_files_documents_and_grants_access(self):
        self.assertEqual(self.d.matter_of("D-9"), "M-9")
        self.assertTrue(self.d.can_access_matter(self.d.users["pat"], "M-9")[0])

    def test_a_leaver_loses_access_even_in_an_open_session(self):
        session = self.d.users["pat"]                    # what pat's signed-in session still holds
        removed = self.sync(users=self.USERS[1:])
        self.assertEqual(removed["users"], ["pat"])
        self.assertFalse(self.d.can_access_matter(session, "M-9")[0])
        self.assertEqual(self.audit._events[-1].details["removed"]["users"], ["pat"])

    def test_a_lost_role_stops_working_in_an_open_session(self):
        policy, session = PolicyEngine(self.d, self.audit), self.d.users["lee"]
        self.assertTrue(policy.check(session, "connector.install", "x"))
        self.sync(users=[self.USERS[0], UserRecord("lee", "org-x")])
        self.assertFalse(policy.check(session, "connector.install", "x"))

    def test_groups_and_admin_overrides_follow_the_directory_too(self):
        w = build_world()
        try:
            publish_v1(w)
            key, carol, alice = (SKILL_NAME, "1.0.0"), w.user("carol"), w.user("alice")      # open sessions
            w.skills.resolve_for_test(carol, *key)       # an admin may test someone else's draft
            w.directory.add_user(Principal("carol", ORG))
            with self.assertRaises(PermissionDenied):
                w.skills.resolve_for_test(carol, *key)
            self.assertTrue(w.skills.list_visible(alice))
            del w.directory.users["alice"]
            self.assertEqual(w.skills.list_visible(alice), [])
        finally:
            w.close()

    def test_unfiled_documents_and_closed_matters_disappear(self):
        self.sync(matters=[MatterRecord("M-9", "org-x", "Client", documents={"D-9": "M-9"})])
        self.assertEqual((self.d.matter_of("D-8"), self.d.matter_of("D-9")), (None, "M-9"))
        self.assertNotIn("M-10", self.d.matters)

    def test_a_document_may_be_filed_under_a_matter_listed_later(self):
        self.sync(matters=[MatterRecord("M-9", "org-x", "Client", documents={"D-9": "M-10"}), self.MATTERS[1]])
        self.assertEqual(self.d.matter_of("D-9"), "M-10")

    def test_a_bad_sync_changes_nothing(self):
        self.d.file_document("D-9", "M-9")
        before = (dict(self.d.users), dict(self.d.matters), dict(self.d.documents))
        for kw in ({"users": []},                                                              # an outage
                   {"users": [UserRecord("pat", "org-y")]},                                    # wrong firm
                   {"matters": [MatterRecord("M-9", "org-x", "C", documents={"D-9": "M-77"})]},   # unknown matter
                   {"matters": [MatterRecord("M-9", "org-x", "C", documents={"D-9": "M-9"}),      # filed twice
                                MatterRecord("M-10", "org-x", "O", documents={"D-9": "M-10"})]}):
            with self.assertRaises(ValueError):
                self.sync(**kw)
            self.assertEqual(before, (self.d.users, self.d.matters, self.d.documents))

    def test_one_firms_sync_leaves_another_firm_alone(self):
        y = [UserRecord("yan", "org-y")], [MatterRecord("M-Y", "org-y", "Y", documents={"D-Y": "M-Y"})]
        self.sync(*y, org="org-y")
        self.assertIn("pat", self.d.users)
        for users, matters in (([UserRecord("pat", "org-y")], y[1]),
                               (y[0], [MatterRecord("M-Y", "org-y", "Y", documents={"D-9": "M-Y"})])):
            with self.assertRaises(ValueError):          # taking over org-x's user or document
                self.sync(users, matters, org="org-y")

    def test_the_static_adapter_and_tool_contract(self):
        d = Directory()
        apply_identity(d, StaticIdentityAdapter(self.USERS, self.MATTERS), "org-x")
        self.assertEqual(set(d.users), {"pat", "lee"})
        self.assertIn("search_documents", mcp_tool_contract()["required_read"])


class FirmWideStop(World):
    """Findings 27-28: no permission check, no audit, off by default, and it hit every firm."""

    def test_it_is_on_every_gateway_and_stops_calls_first(self):
        self.w.gateway.kill_switch.engage(self.carol, "incident 42")
        out = self.search()
        self.assertEqual((out.ok, out.denied_by, len(out.checks)), (False, "kill switch", 1))
        self.assertNotIn("incident 42", out.content)      # the reason is for the admins
        self.w.gateway.kill_switch.release(self.sam)
        self.assertTrue(self.search().ok)

    def test_only_this_firms_admins_engage_or_release_it(self):
        ks = self.w.gateway.kill_switch
        with self.assertRaises(PermissionDenied):
            ks.engage(self.alice, "x")
        self.assertIsNone(ks.status(ORG))
        ks.engage(self.carol, "incident 42")
        with self.assertRaises(PermissionDenied):
            ks.release(self.alice)
        ks.release(self.eve)                              # another firm's admin: touches only their own
        self.assertIsNotNone(ks.status(ORG))

    def test_one_firms_stop_does_not_stop_another(self):
        self.w.gateway.kill_switch.engage(self.carol, "incident 42")
        self.assertEqual(self.search(self.eve).denied_by, "connector")

    def test_every_attempt_is_audited(self):
        ks = self.w.gateway.kill_switch
        with self.assertRaises(PermissionDenied):
            ks.engage(self.alice, "x")
        ks.engage(self.carol, "incident 42")
        ks.release(self.sam)
        got = [(e.actor, e.action, e.decision) for e in self.w.audit.query(ORG, action="killswitch")]
        self.assertEqual(got, [("alice", "killswitch.engage", "deny"), ("carol", "killswitch.engage", "allow"),
                               ("carol", "killswitch.engaged", "info"), ("sam", "killswitch.release", "allow"),
                               ("sam", "killswitch.released", "info")])


class Review(World):
    def setUp(self):
        super().setUp()
        publish_contract_review(self.w)
        self.wf = ContractReviewWorkflow(self.w)
        self.run_ = self.wf.plan(self.alice, "M-004")
        self.wf.approve_plan(self.alice, self.run_)


class ReviewUnderAStop(Review):
    """Finding 29: a stop marked a whole batch of contracts as failed."""

    def test_a_stop_between_batches_pauses_the_run_and_loses_nothing(self):
        ks = self.w.gateway.kill_switch
        ks.engage(self.carol, "incident 42")
        self.wf.run_batch(self.run_)
        self.assertEqual((self.run_.state, len(self.run_.pending), self.run_.items), (State.BLOCKED, 24, []))
        with self.assertRaises(WorkflowError):           # not while the stop is on
            self.wf.resume(self.alice, self.run_)
        ks.release(self.carol)
        self.wf.resume(self.alice, self.run_)
        self.wf.run_batch(self.run_)
        self.assertEqual(sum(t.status == "done" for t in self.run_.tasks), 8)

    def test_a_stop_or_a_revoked_tool_mid_batch_keeps_the_rest_pending(self):
        real, n = self.w.gateway.call, []

        def call(p, **kw):
            n.append(1)
            if len(n) == 4:
                self.w.gateway.kill_switch.engage(self.carol, "incident 42")
            return real(p, **kw)
        with mock.patch.object(self.w.gateway, "call", call):
            self.wf.run_batch(self.run_)
        self.assertEqual(self.run_.state, State.BLOCKED)
        self.assertEqual([t.status for t in self.run_.tasks[:5]], ["done"] * 3 + ["pending"] * 2)

    def test_a_run_whose_lawyer_left_the_firm_blocks(self):
        del self.w.directory.users["alice"]
        self.wf.run_batch(self.run_)
        self.assertEqual(self.run_.state, State.BLOCKED)
        self.assertIn("no longer a user", self.run_.halt_reason)
        with self.assertRaises(WorkflowError):
            self.wf.resume(self.carol, self.run_)

    def test_an_admin_who_lost_the_role_cannot_stop_a_run(self):
        self.w.directory.add_user(Principal("carol", ORG))      # demoted; self.carol is the old session
        with self.assertRaises(WorkflowError):
            self.wf.stop(self.carol, self.run_)


class Checkpoints(Review):
    """Findings 30-31: a published fallback key, and older copies that could be replayed."""

    def test_an_edited_or_forged_checkpoint_is_refused(self):
        sealed = self.run_.seal(KEY)
        self.assertEqual(Run.unseal(sealed, KEY), self.run_)
        env = json.loads(sealed)
        edited = {**env, "payload": env["payload"].replace('"max_tool_calls": 60', '"max_tool_calls": 9999')}
        self.assertNotEqual(edited, env)
        for bad in (json.dumps(edited), self.run_.seal(PUBLISHED_KEY), env["payload"], "[]", "not json",
                    json.dumps({**env, "sig": None}), json.dumps({**env, "payload": 7})):
            with self.assertRaises(WorkflowError):
                Run.unseal(bad, KEY)

    def test_saved_checkpoints_need_a_configured_key(self):
        with tempfile.TemporaryDirectory() as t:
            with mock.patch.dict(os.environ):
                os.environ.pop(KEY_VAR, None)
                with self.assertRaisesRegex(WorkflowError, KEY_VAR):
                    CheckpointStore(t)
                CheckpointStore()                        # in memory: a random key that dies with it
            with self.assertRaisesRegex(WorkflowError, "32 bytes"):
                CheckpointStore(t, key=b"short")
            with mock.patch.dict(os.environ, {KEY_VAR: KEY.decode()}):
                CheckpointStore(t)

    def test_an_older_copy_cannot_undo_a_stop(self):
        old = Run.unseal(self.run_.seal(KEY), KEY)       # a perfectly sealed copy, from before the stop
        self.wf.stop(self.carol, self.run_, "incident")
        for act in (lambda: self.wf.run_batch(old), lambda: self.wf.stop(self.carol, old),
                    lambda: self.wf.approve_plan(self.alice, old)):
            with self.assertRaisesRegex(WorkflowError, "out of date"):
                act()
        self.assertEqual(self.wf.load(self.alice, old.run_id).state, State.STOPPED)

    def test_files_survive_a_restart_and_a_rolled_back_file_is_caught(self):
        with tempfile.TemporaryDirectory() as t:
            wf = ContractReviewWorkflow(self.w, CheckpointStore(t, key=KEY))
            run = wf.plan(self.alice, "M-004", run_id="wf-files")
            f = Path(t) / "wf-files.json"
            planned = f.read_text()
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)
            wf.approve_plan(self.alice, run)
            again = ContractReviewWorkflow(self.w, CheckpointStore(t, key=KEY))      # a new process
            self.assertEqual(again.load(self.alice, "wf-files"), run)
            f.write_text(planned)                         # someone restores yesterday's file
            with self.assertRaisesRegex(WorkflowError, "older than the audit log"):
                again.load(self.alice, "wf-files")

    def test_loading_checks_access_and_the_run_id(self):
        with self.assertRaises(WorkflowError):
            self.wf.load(self.eve, self.run_.run_id)      # another firm
        self.w.directory.matters["M-004"].screened.add("dan")
        with self.assertRaises(WorkflowError):
            self.wf.load(self.w.user("dan"), self.run_.run_id)
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaisesRegex(WorkflowError, "invalid run id"):
                CheckpointStore(t, key=KEY).load("../secrets")


if __name__ == "__main__":
    unittest.main()
