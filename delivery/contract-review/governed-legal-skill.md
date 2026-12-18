# Pattern: Governed legal skill

<!--
Owner: Skills platform          Version: 1.0          Last reviewed: 2026-12-19
Drives the design agent. A pattern is a solution shape; keep it out of intake.
-->

Use this pattern when a legal skill reads matter documents and reports findings an attorney
will rely on. Do not use it when the skill writes, sends or changes documents: that needs a
confirmation step this pattern does not describe.

## Participants

| Ref | Responsibility |
|---|---|
| `rules` | Holds the firm's review rules; never reads documents itself |
| `checker` | Applies each rule to one document and reports compliant, deviation or missing with the value found; never guesses a value |
| `writer` | Turns findings into the answer, citing each finding's document; adds no fact the findings lack |
| `manifest` | Declares the skill's instructions, version, read-only tools and eval cases for the registry |

## Invariants

- **G1.** Every rule yields exactly one finding per document, because a silent rule looks like a pass.
- **G2.** Every finding names the value it found, because an attorney must be able to check it by hand.
- **G3.** Every finding line cites its source document, because uncited findings cannot be relied on.
- **G4.** The answer ends with the attorney review notice, because the skill assists and does not decide.
- **G5.** The manifest declares only read tools, because a reviewing skill must not send or change documents.

## Collaborations

1. **Review.** A request names a contract → `checker` applies each of the `rules` → `writer` cites each finding. Findings are recorded with their document id.
2. **Register.** `manifest` is read by the registry → its eval cases gate the release. The version and tools are recorded.

## Data to name

- **Finding:** rule id, clause, status, the value found, document id; never the full clause text.
- **Manifest:** name, version, instructions, tools, eval cases.

## Design record

| Heading | What to write |
|---|---|
| Pattern | This pattern's name and version |
| Participant map | Each participant bound to a component ref from the delivery plan, or a reason |
| Invariant map | Each invariant, its component, and the story criterion that proves it |
| Collaborations | The sequences above, with this product's names |
| Data | The records above, named for this product |
| Left out | Deferred story refs and the seam that adds them later |
| Assumptions | Anything the backlog does not say |
