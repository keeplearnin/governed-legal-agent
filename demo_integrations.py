"""The prototype connected to hall-monitor and vigilant-engine. Run with the optional extras:

    .venv/bin/python demo_integrations.py

Act 1: vigilant-engine delivers a new skill (contract review) through its engineering gates,
       then counsel_ext's product gate decides whether the firm may use it.
Act 2: hall-monitor governs a published skill at run time: signed approval, pinned
       instructions, held-back injection, firm-wide kill switch, verified audit log.
Offline: scripted model, public demo keys, no API calls, no cost.
"""
from __future__ import annotations

import sys
import tempfile
import textwrap
from pathlib import Path

from counsel_ext.scenario import build_world
from integrations import hm_skills
from integrations.hall_monitor_bridge import GovernedSkills
from integrations.vigilant_delivery import deliver_and_register

BOLD, DIM, GREEN, RED, END = "\033[1m", "\033[2m", "\033[32m", "\033[31m", "\033[0m"
if not sys.stdout.isatty():
    BOLD = DIM = GREEN = RED = END = ""


def act(title):
    print(f"\n{BOLD}━━ {title} {'━' * max(0, 66 - len(title))}{END}")


def step(n, title):
    print(f"\n{BOLD}── {n}. {title}{END}")


def ok(msg):
    print(f"  {GREEN}✔{END} {msg}")


def blocked(msg):
    print(f"  {RED}✘ refused:{END} {msg}")


def show(text):
    for line in text.splitlines():
        print(f"  {DIM}│{END} {textwrap.shorten(line, 110) if line else ''}")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="counsel-integrations-"))
    w = build_world()
    try:
        act("Act 1 · vigilant-engine delivers a new skill")
        step(1, "Engineering gate: plan → design → pytest on the commit → signed release → prod")
        d, pkg, sv, gate = deliver_and_register(w, tmp / "vigilant")
        for s in d.steps:
            ok(textwrap.shorten(s, 120))
        step(2, "Product gate: the skill's own evals on the real agent, then four-eyes publish")
        for r in gate.report.results:
            print(f"    {'PASS' if r.passed else 'FAIL'}  {r.case_id:24} {', '.join(r.failures)}")
        ok(f"{gate.summary}; published by {sv.approved_by} (author {sv.author})")
        ok(f"provenance in the registry: {sv.changelog}")
        step(3, "An associate runs it on Acme's contracts matter")
        r = w.agent.run(w.user("alice"), pkg.skill.REQUEST, skill_name="contract-review", matter_id="M-003")
        show(r.answer)

        act("Act 2 · hall-monitor governs a skill at run time")
        g = GovernedSkills(tmp / "hall-monitor", w, approve=False)
        q = "What damages does the expert estimate?"
        step(4, "No signed approval, no run")
        g.approve(owner_only=True)
        _, why, _ = g.run("alice", q, matter_id="M-001", scope="m-001.r1")
        blocked(f"after only the author (bob) signs → {why.split(':')[0]}; model calls: {g.provider.calls}")
        g.approve()
        ok(f"carol (org admin) co-signs as risk approver → {g.status()}")
        out, _, ctx = g.run("alice", q, matter_id="M-001", scope="m-001.r2")
        show(out.answer)
        ok(f"citations {out.citations}; tool calls through both gateways: {ctx.calls}")

        step(5, "Instructions changed without re-approval")
        _, why, _ = g.run("alice", q, matter_id="M-001", scope="m-001.r3", agent=hm_skills.DEPOSITION_DIGEST_V1_1)
        blocked(why.split(':')[0] + " — v1.1's instructions aren't the ones bob and carol signed")

        step(6, "A planted injection in a document")
        _, why, _ = g.run("alice", "What did the witness say about the shipment delay?",
                          matter_id="M-001", scope="m-001.r4")
        blocked(textwrap.shorten(why, 140))
        print(f"    {DIM}hall-monitor holds the result and sends the work to a person; counsel_ext alone\n"
              f"    flags it and answers. Which is right for legal evidence is a design choice.{END}")

        step(7, "Ethical wall: checked before hall-monitor or any model call")
        _, why, ctx = g.run("dan", "What did the witness say?", matter_id="M-001", scope="m-001.r5")
        blocked(f"{why}; tool calls: {ctx.calls}")

        step(8, "Incident: the firm stops the skill everywhere, at once")
        stop_id = g.stop(by="carol", reason="incident: client reported a wrong citation")
        ok(f"{stop_id}: carol stopped deposition_digest (no approval needed to stop)")
        blocked(f"sharing r2's answer → {g.before_share('m-001.r2')} (answer given before the stop)")
        _, why, _ = g.run("bob", q, matter_id="M-001", scope="m-001.r6")
        blocked(f"next run → {why.split(':')[0]}")
        g.resume(stop_id)
        _, why, _ = g.run("alice", q, matter_id="M-001", scope="m-001.r7")
        ok(f"bob signs the restart → runs again ({'ok' if why is None else why})")

        step(9, "Two audit trails, both verifiable")
        hm = g.verify()
        ok(f"hall-monitor (keyed, hash-chained SQLite): ok={hm.ok}, {hm.entries} entries")
        ok(f"counsel_ext (hash-chained): {w.audit.verify()}")
        g.close()
    finally:
        w.close()
    print(f"\n{BOLD}Done.{END} Working files: {tmp}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
