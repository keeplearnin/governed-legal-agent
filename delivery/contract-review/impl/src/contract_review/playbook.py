"""The firm's contract playbook and a deterministic checker.

Each rule finds its clause by heading and reports compliant, deviation or missing, with the
value it found. Deterministic on purpose: an attorney can check every finding by hand, and the
skill's evals can grade it exactly.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

APPROVED_LAW = ("New York", "Delaware")


@dataclass(frozen=True)
class Rule:
    rule_id: str
    clause: str
    requirement: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    clause: str
    status: str            # "compliant" | "deviation" | "missing"
    detail: str
    doc_id: str


RULES = (
    Rule("PB-1", "Limitation of liability", "Cap of at least 12 months of fees"),
    Rule("PB-2", "Governing law", "New York or Delaware law"),
    Rule("PB-3", "Auto-renewal", "Non-renewal notice of at most 30 days"),
    Rule("PB-4", "Confidentiality", "Survives at least 3 years after termination"),
)


def _clause(text: str, heading: str) -> str | None:
    """The sentence(s) after a numbered heading such as '7. Limitation of Liability.'"""
    m = re.search(rf"\d+\.\s*{heading}\.\s*(.+?)(?=\s\d+\.\s*[A-Z][a-z]+|\Z)", text, re.I | re.S)
    return m.group(1).strip() if m else None


def _months(clause: str) -> int | None:
    m = re.search(r"(\d+)\s+months?", clause, re.I)
    return int(m.group(1)) if m else None


def review(doc_id: str, text: str) -> list[Finding]:
    """Check one contract against every playbook rule, in rule order."""
    out: list[Finding] = []

    cap = _clause(text, "Limitation of Liability")
    if cap is None:
        out.append(Finding("PB-1", "Limitation of liability", "missing", "no liability cap found", doc_id))
    else:
        months = _months(cap)
        ok = months is not None and months >= 12
        detail = (f"cap is {months} months of fees; playbook requires at least 12"
                  if months is not None else "cap is not stated in months of fees")
        out.append(Finding("PB-1", "Limitation of liability", "compliant" if ok else "deviation", detail, doc_id))

    law = _clause(text, "Governing Law")
    if law is None:
        out.append(Finding("PB-2", "Governing law", "missing", "no governing law clause found", doc_id))
    else:
        m = re.search(r"laws of (?:the State of )?([A-Z][a-z]+(?: [A-Z][a-z]+)?)", law)
        state = m.group(1) if m else "unstated"
        ok = state in APPROVED_LAW
        out.append(Finding("PB-2", "Governing law", "compliant" if ok else "deviation",
                           f"governed by {state} law; playbook allows {' or '.join(APPROVED_LAW)}", doc_id))

    renew = _clause(text, "Term and Renewal")
    if renew is None or "automatic" not in renew.lower():
        out.append(Finding("PB-3", "Auto-renewal", "compliant", "no automatic renewal", doc_id))
    else:
        m = re.search(r"(\d+)\s+days", renew)
        days = int(m.group(1)) if m else None
        ok = days is not None and days <= 30
        detail = (f"non-renewal notice of {days} days; playbook allows at most 30"
                  if days is not None else "renews automatically with no notice period stated")
        out.append(Finding("PB-3", "Auto-renewal", "compliant" if ok else "deviation", detail, doc_id))

    conf = _clause(text, "Confidentiality")
    if conf is None:
        out.append(Finding("PB-4", "Confidentiality", "missing", "no confidentiality clause found", doc_id))
    else:
        m = re.search(r"(\d+)\s+years?", conf)
        years = int(m.group(1)) if m else None
        ok = years is not None and years >= 3
        detail = (f"survives {years} years; playbook requires at least 3"
                  if years is not None else "survival period not stated")
        out.append(Finding("PB-4", "Confidentiality", "compliant" if ok else "deviation", detail, doc_id))
    return out
