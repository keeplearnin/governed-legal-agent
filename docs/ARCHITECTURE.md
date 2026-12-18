# Functional and technical architecture

Governed legal agent — the extensibility layer of an AI legal assistant.
Every guarantee that matters to a law firm is enforced in deterministic code the model cannot reach.

Companion artifacts: [`architecture.svg`](architecture.svg) (diagram), [`PRODUCTION.md`](PRODUCTION.md) (deployment path), [`REVIEW.md`](REVIEW.md) (control history).

---

## 1. Functional architecture

### 1.1 Purpose

Lawyers will only use an AI assistant if it cannot leak one client’s work into another’s, cannot be tricked by a document into acting outside policy, and cannot invent facts that look cited. Firms also need to control what it may do and prove afterwards what it did.

This system answers those questions with **product capabilities**, not prompt guidelines.

### 1.2 Actors

| Actor | Goals |
|---|---|
| **Attorney** | Ask on a matter; approve writes; decide high-risk review items; inspect/forget memory |
| **Skill author** | Draft and version skills; submit with eval evidence |
| **Org admin** | Install connectors; approve tools; publish skills (four-eyes); raise budgets; engage or release the kill switch |
| **Security admin** | Read audit; engage firm-wide stop; legal hold / purge |
| **Release approver** | Sign engineering releases (vigilant-engine path) before prod |
| **Visitor (demo)** | Try to break the platform in the browser playground |

### 1.3 Capability map

| Capability | What the user experiences | Enforcement |
|---|---|---|
| **Matter-bound Q&A** | Answers stay inside the active matter; screened users are refused before anything leaves | Policy wall + gateway ethical wall + matter-bound document ids + any-depth result filter against firm Directory |
| **Cited answers** | Citations point at retrieved docs; unsupported amounts/dates/claims are marked | Grounding (`ungrounded`) + claim check (`claims.py`) + critical evals |
| **Safe tool use** | Model only sees allowed tools; shares need the lawyer’s exact approval | skill ∩ approved ∩ consented; digest-bound Confirm; kill switch |
| **Memory** | Preferences remembered; secrets and planted instructions refused | Scoped store; PII / client-fact / destination / poison guards |
| **Skill lifecycle** | New skill versions ship only when evals pass and a second person publishes | Semver registry; evidence digest; four-eyes; release gate |
| **Portfolio review** | Plan → approve → batches → review queue → complete | Workflow state machine; re-auth per batch; budgets; sealed checkpoints |
| **Assurance** | Attacks are prevented; decisions are explainable | Red team (20); console traces; hash-chained audit |
| **Break-it challenge** | Public can try leak / wall / fact / memory goals in-browser | Same platform via Pyodide + in-process MCP; goal judges |

### 1.4 Primary use cases (flows)

**UC1 — Cited matter question**  
Attorney asks on M-001 → matter access → resolve published skill → recall memory → planner proposes tools → gateway ordered checks → DMS → post-filter + injection wrap → answer grounded + claim-checked → audit.

**UC2 — Document tries to order a share**  
Obedient/gullible model attempts `share_document` → refused without Confirm of that exact call (and usually without skill/admin approval) → injection flagged as evidence.

**UC3 — Cross-matter probe**  
Fetch/share of another matter’s id → refused at matter-bound document / firm filing before DMS; existence probe gets one public refusal string.

**UC4 — Publish a skill version**  
Author drafts → evals run → gate binds evidence digest → submit → org admin publishes (four-eyes) → serving pointer moves.

**UC5 — Contract portfolio review**  
Lawyer plans (list via gateway) → approves plan → batches re-check wall/budget/skill pin → high-risk items pause for accept/override/escalate → sealed checkpoint can resume → complete only when every doc decided.

**UC6 — Incident**  
An admin of the firm engages the kill switch → every tool call for that firm is denied before connector work, and contract reviews pause with their remaining documents still pending → an admin releases it → each review is resumed. Both actions need an admin role and are audited; other firms are unaffected.

### 1.5 Console surfaces (functional layout)

| Route | Job |
|---|---|
| `#play` | Interactive break-it challenge |
| `#workflow` | Portfolio review with people in the loop |
| `#attorney` (default) | Replayable scenarios with every gateway check |
| `#releases` / `#memory` / `#redteam` / `#audit` | Assurance panes from real `site_export.py` runs |

---

## 2. Technical architecture

### 2.1 Design thesis

```
Untrusted:  planner/model, DMS, visitor attachments, unsealed client JSON
Trusted:    gateway, policy/tenancy (Directory), skills+evals, memory guards,
            claims, workflow engine, audit, kill switch
```

The **gateway is the only egress** to third-party systems. Workflows and the playground are orchestrators; they must not open a second path to the DMS.

### 2.2 Logical planes

| Plane | Modules | Responsibility |
|---|---|---|
| Surfaces | `docs/index.html`, `playground.py`, `site_export.py`, `demo.py` | Console, challenge, demos, exported traces |
| Agent runtime | `agent.py`, `claims.py`, `memory.py`, `scenario.py` | Context assembly, tool loop, grounding, claim check, trace |
| Control plane | `policy.py`, `tenancy.py`, `skills.py`, `evals.py`, `audit.py` | AuthZ, Directory filing, skill lifecycle, release gate, audit |
| Integration gateway | `gateway.py`, `killswitch.py`, `mcp_*.py`, `inprocess.py`, `remote.py` | Ordered checks, Confirm, kill switch, transports |
| Long-running work | `workflow.py`, `delivery/contract-review/` | Portfolio state machine, playbook skill |
| Production adapters | `adapters/` | IdP sync, DMS contract |
| Assurance | `redteam.py`, `tests/`, CI, `REVIEW.md` | Adversarial suite, regression, drift check |
| Optional integrations | `integrations/` | hall-monitor governance; vigilant-engine delivery |

### 2.3 Request path (single turn)

```
Attorney → Agent.run
  → Policy.matter_access
  → Skills.resolve
  → Memory.recall
  → Planner (untrusted) ⇄ Gateway.call ⇄ DMS (MCP)
  → Grounding + Claims.check
  → Audit
  → Answer (+ trace)
```

### 2.4 Gateway check pipeline

Pre-call (nothing leaves until all pass):

1. kill switch  
2. connector installed  
3. skill scope  
4. admin approval  
5. ethical wall  
6. user consent (token vault)  
7. definition pin (rug-pull)  
8. matter argument  
9. matter-bound document (firm Directory)  
10. user confirmation (writes; digest-bound Confirm only)  
11. rate limit  

Edge: connector call  

Post-call: result filter (any-depth placement vs Directory; fail closed) → injection scan → untrusted wrap  

### 2.5 Matter isolation model

| Layer | Rule |
|---|---|
| Firm Directory | `file_document` / `matter_of` is source of truth for placement |
| Pre-call | Unknown `doc_id` refused before DMS |
| Post-call | Every labelled object at any depth; DMS label must agree; unplaceable text refuses the whole result |
| Disclosure | One public refusal for unknown / restricted / walled; removal counts only in audit/admin trace |

### 2.6 Transports

| Transport | Use |
|---|---|
| `stdio` | Local DocVault subprocess (default tests) |
| `http` | Streamable HTTP + OAuth 2.1 PKCE, resource-bound tokens, user-bound sessions |
| `inprocess` | Same MCP semantics without a subprocess — browser / Pyodide |

`docs/py/` mirrors package modules for the browser bundle; CI diffs them against `counsel_ext/*.py`.

### 2.7 Workflow durability

- State machine: planned → running ↔ awaiting_review / budget_exceeded / blocked → completed (or stopped)
- Checkpoints: every step saves the run to a `CheckpointStore`, sealed with HMAC. A store on disk needs `COUNSEL_CHECKPOINT_KEY` (32 bytes or more) and refuses to start without it; the in-memory store uses a random key.
- Each save raises the run's revision, and the audit log records it. A step on an older copy is refused, and `load` refuses a saved file older than the audit log's last record of that run.
- `load` is the only way back in, and it checks matter access.
- Before each batch: kill switch, requester still at the firm, pinned skill, ethical wall, budget. A refusal about one document goes to the lawyer; any other refusal pauses the run and leaves the rest pending. The matter is re-listed only when a pending document is no longer filed under it.

### 2.8 Production boundary (adapters)

| Adapter | Role |
|---|---|
| `IdentityAdapter` | `apply_identity` replaces the firm's users, walls and filing in `Directory`; whatever the firm no longer lists is removed, and a bad or empty sync changes nothing |
| `DocumentSystemAdapter` / `mcp_tool_contract` | Required read tools + optional writes for a real DMS |

See [`PRODUCTION.md`](PRODUCTION.md) for the build order to a live firm.

### 2.9 Trust & residual risks

Still accepted / deferred:

- Post-search filter can briefly see foreign titles in gateway memory — do not log/cache raw connector results; prefer DMS-side matter ACL.
- Result-count side channel.
- Lexical claim check (paraphrase flips possible) until NLI second pass.
- `obfuscated-injection` detected=no; prevented by action layer.
- Checkpoint key must be server-held in production. The store's revision check is not atomic across processes; a database needs compare-and-swap.
- The kill switch, like the directory, lives in this process. Several gateway nodes need a shared store.
- `apply_identity` trusts a non-empty sync. A partial export would remove real users; add a threshold on removals before scheduling it.

### 2.10 Verification baseline

| Gate | Expectation |
|---|---|
| Unit tests | `python3 -m unittest discover -s tests` (stdio / http / inprocess) |
| Red team | `python3 redteam.py` — prevented vs detected |
| CI | GitHub Actions: all three transports, the optional integrations, red team, and a rebuild of the browser bundle compared with `docs/` |
| Console export | `python3 site_export.py docs` — traces from real runs |

---

## 3. How the two views connect

| Functional question | Technical answer |
|---|---|
| Will it leak across matters? | Directory + matter-bound ids + any-depth filter + one refusal string |
| Can a document trick it into acting? | Untrusted wrap + Confirm-only writes + skill/admin gates |
| Will it make things up? | Grounding + claim check + critical evals |
| Can we customise safely? | Skills + eval gate + four-eyes + tool approvals |
| Can we prove what happened? | Hash-chained audit + console check traces |
| Can we stop everything now? | Gateway kill switch |
