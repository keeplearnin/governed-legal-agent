# Toward a real deployment

This repository is a reference extensibility layer. To put client matters on it, build in this order.
Architecture (functional + technical): [`ARCHITECTURE.md`](ARCHITECTURE.md). Diagram: [`architecture.svg`](architecture.svg).

## Done in-repo (foundation)

- Writes require digest-bound `confirm` only — no `user_confirmed` boolean
- Portfolio-review checkpoints are sealed with HMAC and versioned (`CheckpointStore`); edited, forged and out-of-date copies are refused, and there is no default key
- `KillSwitch` on every gateway: per firm, admin-only, audited, checked before any connector call
- Adapter contracts: `counsel_ext/adapters/` (identity sync, DMS tool surface). No real IdP or DMS is connected yet; the sync runs on fixture data
- CI: unit tests (stdio, HTTP + OAuth, in-process, and with the optional integrations), red team, browser bundle check

## Next (needs firm systems)

1. **Identity adapter** — implement `IdentityAdapter` against the firm IdP + matter DB; call `apply_identity` on a schedule or webhook.
2. **DMS connector** — MCP server for iManage / NetDocuments / SharePoint matching `mcp_tool_contract()`; install through the existing gateway.
3. **Ops UI** — lawyer Confirm dialogs, review queue, admin tool approval / kill switch / skill publish.
4. **Model path** — hosted or private LLM with the manual tool loop only; keep lexical claim check, add NLI second pass.
5. **Procurement pack** — control ↔ code ↔ test ↔ audit event table from `docs/REVIEW.md`.

## Environment

| Variable | Purpose |
|---|---|
| `COUNSEL_CHECKPOINT_KEY` | Server-held HMAC key for workflow checkpoints (32 bytes or more; a store on disk will not start without it) |
| `COUNSEL_TRANSPORT` | `stdio` (default), `http`, or `inprocess` |

Runs are read back only through `ContractReviewWorkflow.load`; never accept a run from a client. Do not log raw connector results before the result filter.
