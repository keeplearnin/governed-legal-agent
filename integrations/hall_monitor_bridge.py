"""Run counsel_ext skills under hall-monitor's governance (adoption interface 0.1).

Two layers on every tool call, in this order:
  hall-monitor  hall pass + signed approval (owner and a different risk approver), kill switch
                read before every round, tool allow-list and pinned tool definitions,
                identifier redaction, results that address the model held back, keyed and
                hash-chained audit log, bounded tool loop.
  counsel_ext   tenant + matter + ethical wall, skill-declared scopes, connector approval and
                hash pins, per-user delegated tokens, out-of-matter result filtering.

Mapping of roles: the skill's author is the hall-monitor owner; the firm's org admin is the
risk approver. Four-eyes publishing therefore becomes two Ed25519 signatures.

Demo keys only (public seeds): fine for a prototype, refused by hall-monitor in a deployment.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from hall_monitor.adopt import Governance, Refused, ScriptedProvider, escape, load_config
from hall_monitor.adopt import setup as hm_setup
from hall_monitor.governance.approval_signing import ROOT_ID

from counsel_ext.agent import CITATION_RE, compose_answer
from counsel_ext.scenario import SKILL_TOOLS

from . import hm_skills
from .hm_skills import CURRENT, DigestAnswer, RunContext

OWNER, RISK = "bob", "carol"

CONFIG = """\
governance_dir: governance
audit_log: var/audit.sqlite
provider: anthropic
people_generation: 1
people:
  - id: bob
    name: Bob (fictional partner)
    role: Skill author and owner
  - id: carol
    name: Carol (fictional)
    role: Org admin, risk approver for firm-wide skills
    risk_approver: true
agents:
  - agent: integrations.hm_skills:DEPOSITION_DIGEST
    name: Deposition digest skill
    version: 1.0.0
    owner: bob
    purpose: Cited digest of depositions and related documents in one matter. A lawyer reviews it.
    risk_tier: medium
    model: claude-opus-5-5
    effort: medium
    data_classes: []
    tools:
      - name: search_documents
        reads: The active matter's documents in the firm's DMS, through the counsel_ext gateway
        returns: []
      - name: get_document
        reads: One document of the active matter, through the counsel_ext gateway
        returns: []
"""


def _results_seen(request: dict[str, Any]) -> list[Any]:
    """Tool results exactly as hall-monitor passed them back to the model (after redaction and
    screening). The offline model may only use what the governed loop let it see."""
    seen = []
    for msg in request.get("messages", []):
        if msg.get("role") != "user" or not isinstance(msg.get("content"), list):
            continue
        for block in msg["content"]:
            if isinstance(block, dict) and block.get("type") == "tool_result":
                raw = block.get("content", "")
                try:
                    raw = json.loads(raw)
                except (TypeError, json.JSONDecodeError):
                    pass
                seen.append(raw)
    return seen


def _payload(result: Any) -> dict[str, Any] | None:
    """Pull the JSON payload out of a gateway result wrapped in <untrusted_tool_output>."""
    text = json.dumps(result) if not isinstance(result, str) else result
    if isinstance(result, dict):
        for v in result.values():
            if isinstance(v, str) and "<untrusted_tool_output" in v:
                text = v
    m = re.search(r"<untrusted_tool_output[^>]*>\s*(?:WARNING:[^\n]*\n)?(.*)</untrusted_tool_output>",
                  text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except json.JSONDecodeError:
        return None


class PlanningProvider(ScriptedProvider):
    """Offline stand-in for the model: search, read the top hits, write a cited digest.
    Decides each round from the tool results hall-monitor handed back, nothing else."""

    def __init__(self, docs_to_read: int = 3):
        super().__init__(self._answer)
        self.docs_to_read = docs_to_read
        self._last_request: dict[str, Any] = {}

    def parse(self, **request):
        self._last_request = request
        if not self._tool_calls:
            nxt = self._plan(request)
            if nxt:
                self._tool_calls.append(nxt)
        return super().parse(**request)

    def _plan(self, request: dict[str, Any]) -> tuple[str, dict] | None:
        seen = [_payload(r) for r in _results_seen(request)]
        if not seen:
            question = re.sub(r"</?request>", "", request["messages"][0]["content"])
            return ("search_documents", {"query": question})
        hits = (seen[0] or {}).get("results", [])
        wanted = [h["doc_id"] for h in hits[: self.docs_to_read]]
        if len(seen) - 1 < len(wanted):
            return ("get_document", {"doc_id": wanted[len(seen) - 1]})
        return None

    def _answer(self, output_type, _input):
        docs = [p for p in (_payload(r) for r in _results_seen(self._last_request)[1:])
                if p and "title" in p]
        instructions = self._last_request.get("system")
        if isinstance(instructions, list):
            instructions = " ".join(b.get("text", "") for b in instructions if isinstance(b, dict))
        text = compose_answer(str(instructions or ""), docs, [])
        return output_type(answer=text, citations=sorted(set(CITATION_RE.findall(text))))


class GovernedSkills:
    """Sets up a hall-monitor governance directory for the firm's skills and runs them."""

    def __init__(self, workdir: Path, world, *, provider=None, approve: bool = True):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.world = world
        (self.workdir / "hall-monitor.yaml").write_text(CONFIG)
        self.config = load_config(self.workdir / "hall-monitor.yaml")
        self.provider = provider if provider is not None else PlanningProvider()
        hm_setup.record(self.config)
        if approve:
            self.approve()
        self.gov = Governance(self.config, provider=self.provider)

    def _key(self, person: str):
        return hm_setup.signing_key(self.config, person, demo=True, key_path=None)

    def approve(self, *, owner_only: bool = False) -> dict[str, str]:
        hm_setup.sign_people(self.config, self._key(ROOT_ID))
        hm_setup.sign(self.config, OWNER, self._key(OWNER))
        if not owner_only:
            hm_setup.sign(self.config, RISK, self._key(RISK))
        return self.status()

    def status(self) -> dict[str, str]:
        return hm_setup.status(self.config)

    def run(self, user_id: str, request: str, *, matter_id: str, scope: str,
            agent=hm_skills.DEPOSITION_DIGEST) -> tuple[DigestAnswer | None, str | None, RunContext]:
        """Returns (answer, refusal reason, context). A refusal means a lawyer picks it up."""
        p = self.world.user(user_id)
        ctx = RunContext(principal=p, matter_id=matter_id, skill_key=f"{agent.id}@{agent.prompt_version}",
                         skill_tools=frozenset(SKILL_TOOLS), gateway=self.world.gateway)
        access = self.world.policy.check_matter(p, matter_id, via=f"hall-monitor:{agent.id}")
        if not access:
            return None, f"MatterAccessDenied: {access.reason}", ctx   # before any model call
        token = CURRENT.set(ctx)
        try:
            out = self.gov.run(agent, scope=scope, input=f"<request>{escape(request)}</request>", carries=[])
            return out, None, ctx
        except Refused as r:
            return None, f"{r.reason}: {r}", ctx
        finally:
            CURRENT.reset(token)

    def before_share(self, scope: str) -> str | None:
        try:
            self.gov.before_action(scope=scope, action="share_document")
            return None
        except Refused as r:
            return r.reason

    def stop(self, by: str, reason: str) -> str:
        return self.gov.stop("deposition_digest", by=by, reason=reason)

    def resume(self, stop_id: str) -> None:
        hm_setup.resume(self.config, stop_id, OWNER, self._key(OWNER))

    def verify(self):
        return self.gov.verify_audit()

    def close(self) -> None:
        self.gov.close()
