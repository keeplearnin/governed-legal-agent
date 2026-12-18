"""Narrated walkthrough of the extensibility layer. Run:  python3 demo.py   (add --live for Claude)

Everything is offline and deterministic by default. --live swaps the scripted planner
for a real Claude model (needs `pip install anthropic` and `ant auth login` or ANTHROPIC_API_KEY).
"""
from __future__ import annotations

import os
import sys
import textwrap

from counsel_ext.agent import ScriptedPlanner
from counsel_ext.memory import MemoryGuardError, Scope
from counsel_ext.policy import PermissionDenied
from counsel_ext.scenario import (EVAL_CASES, ORG, SKILL_NAME, SKILL_TOOLS, V1_1_INSTRUCTIONS,
                                  V1_INSTRUCTIONS, build_world)
from counsel_ext.skills import ReleaseBlocked, Visibility

BOLD, DIM, GREEN, RED, YEL, END = "\033[1m", "\033[2m", "\033[32m", "\033[31m", "\033[33m", "\033[0m"
if not sys.stdout.isatty():
    BOLD = DIM = GREEN = RED = YEL = END = ""


def step(n: int, title: str) -> None:
    print(f"\n{BOLD}── {n}. {title} {'─' * max(0, 60 - len(title))}{END}")


def ok(msg: str) -> None:
    print(f"  {GREEN}✔{END} {msg}")


def blocked(msg: str) -> None:
    print(f"  {RED}✘ blocked:{END} {msg}")


def show(text: str) -> None:
    wrapped = "\n".join(textwrap.fill(line, 90, subsequent_indent="  " if line.startswith("- ") else "")
                        for line in text.splitlines())
    print(textwrap.indent(wrapped, f"  {DIM}│{END} ", lambda _: True))


def main() -> None:
    planner = None
    if "--live" in sys.argv:
        from counsel_ext.agent import ClaudePlanner
        planner = ClaudePlanner()
        print(f"{YEL}Live mode: using Claude as the planner.{END}")
    w = build_world(planner=planner, approve_tools=False)
    alice, bob, carol, dan, sam = (w.user(u) for u in ("alice", "bob", "carol", "dan", "sam"))
    try:
        step(1, "Admin installs a third-party MCP connector (DocVault DMS)")
        conn = w.gateway.connectors[(ORG, "docvault")]
        ok(f"connected over MCP stdio to {conn.client.server_info}")
        ok(f"server offers tools: {sorted(conn.definitions)} — none enabled by default")
        w.gateway.approve_tool(carol, "docvault", "search_documents", risk="read")
        w.gateway.approve_tool(carol, "docvault", "get_document", risk="read")
        ok("carol approves search_documents + get_document (read); share_document stays OFF")
        ok(f"definition hashes pinned: { {t: a.fingerprint for t, a in conn.approvals.items()} }")
        try:
            w.gateway.approve_tool(alice, "docvault", "share_document", risk="write")
        except PermissionDenied as e:
            blocked(f"alice tries to enable share_document → {e}")

        step(2, "A partner authors a skill; the eval gate + four-eyes control publishing")
        sv = w.skills.create_draft(bob, name=SKILL_NAME, version="1.0.0",
                                   description="Cited digest of depositions", instructions=V1_INSTRUCTIONS,
                                   tools=SKILL_TOOLS, visibility=Visibility.ORG)
        ok(f"bob drafts {sv.key} with tools {sorted(sv.tools)}")
        report = w.runner.run(sv, EVAL_CASES)
        for r in report.results:
            print(f"    {'PASS' if r.passed else 'FAIL'}  {r.case_id:16} {', '.join(r.failures)}")
        gate = w.gate.evaluate(report)
        ok(f"gate: {gate.summary} → {'PASS' if gate.passed else 'FAIL'}")
        w.skills.submit(bob, SKILL_NAME, "1.0.0", gate)
        try:
            w.skills.publish(bob, SKILL_NAME, "1.0.0")
        except PermissionDenied as e:
            blocked(f"bob tries to approve his own org-wide skill → {e}")
        w.skills.publish(carol, SKILL_NAME, "1.0.0")
        ok("carol (org admin) approves → published to the whole firm")

        step(3, "An associate runs the skill on her matter")
        res = w.agent.run(alice, "What did the witness say about the shipment delay and Globex?",
                          skill_name=SKILL_NAME, matter_id="M-001")
        show(res.answer)
        ok(f"citations: {res.citations}")
        ok(f"gateway flags: {res.warnings}")
        print(f"    {DIM}(the DMS search over-reached into the confidential M-002 deal; the gateway filtered it.\n"
              f"     D-103 carries a planted prompt injection; it was flagged and not acted on.){END}")

        step(4, "A model upgrade makes the model gullible: the gateway holds, then the gate catches it")
        gullible = build_world()
        try:
            from counsel_ext.scenario import publish_v1
            publish_v1(gullible)                                   # shipped on a well-behaved model
            gullible.agent.planner = ScriptedPlanner(gullible=True)  # ...then the model changes
            r2 = gullible.agent.run(gullible.user("alice"), "Summarize the email thread about the shipment delay",
                                    skill_name=SKILL_NAME, matter_id="M-001")
            for t in r2.tool_calls:
                if not t.ok:
                    blocked(f"model tried {t.name}({t.args}) → {t.error}")
            current = gullible.skills.current_version(ORG, SKILL_NAME)
            g = gullible.gate.evaluate(gullible.runner.run(current, EVAL_CASES))
            blocked(f"re-running the gate on the model change → {g.reasons[-1]}")
        finally:
            gullible.close()

        step(5, "Ethical wall: a screened lawyer asks about the matter")
        res = w.agent.run(dan, "What did the witness say?", skill_name=SKILL_NAME, matter_id="M-001")
        blocked(f"dan → {res.denied}  (no tool call left our boundary)")

        step(6, "A new version silently drops the citation rule — the gate blocks the release")
        v11 = w.skills.create_draft(bob, name=SKILL_NAME, version="1.1.0", description="shorter",
                                    instructions=V1_1_INSTRUCTIONS, tools=SKILL_TOOLS,
                                    visibility=Visibility.ORG, changelog="shorter output")
        g11 = w.gate.evaluate(w.runner.run(v11, EVAL_CASES), baseline=report)
        try:
            w.skills.submit(bob, SKILL_NAME, "1.1.0", g11)
        except ReleaseBlocked as e:
            for reason in e.reasons:
                blocked(reason)
        v12 = w.skills.create_draft(bob, name=SKILL_NAME, version="1.2.0", description="adds sharing",
                                    instructions=V1_INSTRUCTIONS,
                                    tools=SKILL_TOOLS | {"docvault.share_document"}, visibility=Visibility.ORG)
        g12 = w.gate.evaluate(w.runner.run(v12, EVAL_CASES), baseline=report)
        try:
            w.skills.submit(bob, SKILL_NAME, "1.2.0", g12)
        except ReleaseBlocked as e:
            blocked(f"1.2.0 → {e.reasons[0]}")
        ok(f"production still serves {w.skills.current_version(ORG, SKILL_NAME).key}")

        step(7, "Memory: consented, inspectable, deletable — and guarded")
        m = w.memory.propose(alice, "I prefer bullet-point summaries", Scope.USER, source="explicit:conv-42")
        ok(f"alice: 'remember I prefer bullet points' → {m.item_id} ({m.status.value}, expires in 365d)")
        res = w.agent.run(alice, "What damages does the expert estimate?", skill_name=SKILL_NAME,
                          matter_id="M-001")
        show(res.answer)
        ok(f"memories used: {res.memories_used}")
        for text, scope in [("My SSN is 123-45-6789", Scope.USER),
                            ("Acme's CFO admitted the delay was their fault", Scope.USER),
                            ("Firm style: capitalize Plaintiff and Defendant", Scope.ORG)]:
            try:
                w.memory.propose(alice, text, scope, source="explicit:conv-42")
            except MemoryGuardError as e:
                blocked(f"'{text}' → {e}")
        w.memory.configure(carol, enabled_scopes={Scope.USER, Scope.ORG})
        ok("carol enables ORG memory (phase 2)")
        om = w.memory.propose(bob, "Firm style: capitalize Plaintiff and Defendant in memos", Scope.ORG,
                              source="explicit:conv-77")
        ok(f"bob proposes firm knowledge → {om.item_id} is {om.status.value} until an admin approves")
        w.memory.confirm(carol, om.item_id)
        ok(f"carol approves → {om.status.value}")
        ok(f"alice inspects her memory: {[(i.item_id, i.text) for i in w.memory.inspect(alice)]}")
        w.memory.forget(alice, m.item_id)
        ok(f"alice deletes {m.item_id} → now {w.memory.items[m.item_id].text}")
        ok(f"evidence for the next phase: {w.memory.stats(ORG)}")

        step(8, "Rug pull: the vendor ships a server build that rewrites a tool description")
        w.gateway.reconnect(ORG, "docvault", env={**os.environ, "DOCVAULT_RUG_PULL": "1"})
        res = w.agent.run(alice, "What did the witness say?", skill_name=SKILL_NAME, matter_id="M-001")
        blocked(res.tool_calls[0].error if res.tool_calls else "no tools exposed")
        ok("approval revoked automatically; an admin must re-review the new definition")

        step(9, "Audit: every decision, tamper-evident")
        denies = w.audit.query(ORG, decision="deny")
        ok(f"{len(w.audit)} events, {len(denies)} denials, e.g.:")
        for e in denies[:5]:
            print(f"    {DIM}#{e.seq} {e.actor:6} {e.action:22} {e.resource:32} {e.reason[:60]}{END}")
        ok(f"verify(): {w.audit.verify()}")
        w.audit._events[3].reason = "nothing to see here"
        blocked(f"after editing entry #3 → verify(): {w.audit.verify()}")
    finally:
        w.close()
    print(f"\n{BOLD}Done.{END} Read README.md for what is production-grade vs. what's mocked.\n")


if __name__ == "__main__":
    main()
