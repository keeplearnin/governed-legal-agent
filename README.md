# Governed legal agent

A working reference implementation of the **extensibility layer** of an AI legal assistant.
Law firms can add their own **skills**, connect the assistant to their **document system**
over MCP, and let it **remember** approved preferences. All of it sits behind one permission
model, one audit trail and one release gate. All the legal data in it is invented.

**[Try to break it →](https://keeplearnin.github.io/governed-legal-agent/#play)** The real platform runs in your
browser (Pyodide). Make the model obey a planted email, reach into a confidential deal, invent facts or poison
memory: four goals, judged after every run by the platform's own code. Nothing leaves your browser.

**[Review 24 contracts →](https://keeplearnin.github.io/governed-legal-agent/#workflow)** A long-running review
with people in the loop. The lawyer approves the plan before anything is read; high-risk findings stop the line
until a lawyer accepts, overrides (with a reason) or escalates them; access is re-checked every batch; an admin
budget caps the run; it resumes after a restart without reading a finished contract twice.

**[Watch it decide →](https://keeplearnin.github.io/governed-legal-agent/)** Recorded scenarios with every check
the platform ran, in order, and the reason for each decision.

![Architecture](docs/architecture.svg)

Functional and technical architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
Deployment path: [`docs/PRODUCTION.md`](docs/PRODUCTION.md).

## Why

Lawyers will only use an AI assistant if it can't leak one client's information into another
client's work. Firms also need to control what it may do and to prove afterwards what it did.
So the hard problem is not making the model clever. It is making it **trustworthy enough to
customise**. Every guarantee here is enforced in code the model can't reach, never by asking
the model to behave.

## Run it

Python 3.11 or later. The core has no dependencies.

```bash
python3 demo.py                                  # narrated 9-scene walkthrough (offline, deterministic)
python3 -m unittest discover -s tests -v         # 151 tests (10 more need the optional extras)
COUNSEL_TRANSPORT=http python3 -m unittest discover -s tests   # the same suite over Streamable HTTP + OAuth 2.1
COUNSEL_TRANSPORT=inprocess python3 -m unittest discover -s tests   # ...and in-process, as the browser runs it
python3 redteam.py -v                            # adversarial suite: 20 attacks, prevented vs detected
python3 site_export.py docs                      # re-record the console's traces from real runs
```

Optional: connect it to [hall-monitor](https://github.com/keeplearnin/hall-monitor) (run-time
governance) and [vigilant-engine](https://github.com/keeplearnin/vigilant-engine) (governed
delivery). See `requirements-integrations.txt`, then:

```bash
.venv/bin/python demo_integrations.py            # Act 1: a skill is delivered. Act 2: a skill is governed
.venv/bin/python -m unittest discover -s tests   # all 161 tests
```

## What it shows

| Situation | What happens |
|---|---|
| A firm wants a new contract-review skill | It ships only after its tests pass on the exact commit, a release approver signs, its evals pass, and a second person publishes it |
| The assistant reads the firm's document system | Through one gateway, with each lawyer's own OAuth token, seeing only that lawyer's matter |
| A lawyer asks for bullet points | The preference is remembered, can be viewed and deleted; client secrets and planted instructions are refused |
| A lawyer is walled off from a case | Stopped before any request leaves the platform |
| A document tells the AI to email a report outside the firm | Flagged; the AI can't send without the lawyer approving that exact action |
| A new skill version cites sources less well | Blocked from release automatically |
| The model cites the right document but changes what it says | Each cited claim is checked against the source text; invented amounts, dates and statements are marked unsupported before the lawyer reads them |
| The model changes underneath a published skill | The gateway still holds, and re-running the gate catches the new behaviour |
| An incident | A firm-wide kill switch on the gateway pauses every tool call for that firm until one of its admins releases it; both are audited. A contract review in progress pauses and loses nothing |

## Inside

| Area | Where | What it does |
|---|---|---|
| Skills | `counsel_ext/skills.py` | Semver lifecycle, four-eyes publish, rollback; eval evidence bound to the exact version |
| Eval gate | `counsel_ext/evals.py` | Answer and trajectory checks, critical failures, no per-case regression |
| MCP gateway | `counsel_ext/gateway.py` | Skill ∩ approved ∩ consented tools, tool hash pins, per-call write confirmation; results filtered at any depth against the firm's own document-to-matter records, failing closed on text it can't place |
| Remote MCP | `counsel_ext/mcp_http.py`, `servers/` | Streamable HTTP; OAuth 2.1 with PKCE, resource-bound tokens, scopes, user-bound sessions |
| Memory | `counsel_ext/memory.py` | User, org and matter scopes; PII, client-fact, destination and poisoning guards; expiry; inspect and forget |
| Claim check | `counsel_ext/claims.py` | Each cited sentence against its source: every fact present, most words present |
| Adversarial suite | `counsel_ext/redteam.py` | 20 attacks mapped to the OWASP Top 10 for LLM applications |
| Portfolio review | `counsel_ext/workflow.py` | Plan, approval, batches, review queue, escalation, budgets, walls re-checked per batch, sealed checkpoints |
| Playground | `counsel_ext/playground.py`, `inprocess.py` | The browser challenge: MCP in-process, goals judged from what actually happened |
| Audit | `counsel_ext/audit.py` | Hash-chained; ids and digests, never content |
| Integrations | `integrations/` | hall-monitor run-time governance; vigilant-engine delivery |

`docs/REVIEW.md` lists what a code review found and how each finding was fixed and tested.
`docs/PRODUCTION.md` is the path from this reference to a firm deployment (adapters, sealed
checkpoints, kill switch, CI).

## What is mocked

The identity provider, the document system and the planner (a deterministic stand-in;
`demo.py --live` uses Claude instead, which needs an API key) are mocks. The stores are in
memory. Tokens are HMAC-signed with a shared demo key, where a real IdP would use asymmetric
keys published at a JWKS endpoint.
