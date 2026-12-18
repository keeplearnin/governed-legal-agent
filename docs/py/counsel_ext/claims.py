"""Claim-level citation checks: is each cited sentence supported by the text it cites?

Grounding (agent.py) asks whether a cited document was retrieved at all. This asks the harder
question: whether the claim says what the document says. Two rules, both deterministic:

  * every fact the claim states (an amount, number, percentage or date) appears in the cited text;
  * most of the claim's content words appear in the cited text.

It is a lexical check, so it catches invented numbers and invented prose, and it can be fooled
by a paraphrase that keeps the words and flips the meaning. Production would add an entailment
model (an NLI model or an LLM judge) behind the same interface, and keep these rules as the
fast first pass, because a wrong number is the error a lawyer can least afford.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

CITE = re.compile(r"\[(D-\d+)\]")
_MONTHS = ("january|february|march|april|may|june|july|august|september|october|november|december")
FACT = re.compile(rf"\$\s?\d[\d,]*(?:\.\d+)?\s?(?:[mbk]\b|million|billion|thousand)?"
                  rf"|\b(?:{_MONTHS})\s+\d{{1,2}}\b"
                  rf"|\b\d[\d,]*(?:\.\d+)?\s?(?:%|percent\b)?", re.I)
STOP = {"this", "that", "with", "from", "were", "have", "been", "their", "there", "which", "would",
        "about", "into", "also", "than", "then", "they", "them", "these", "those", "said", "says",
        "document", "documents", "note"}
MIN_COVERAGE = 0.5


@dataclass
class Claim:
    text: str
    cites: list[str]
    supported: bool = True
    reasons: list[str] = field(default_factory=list)
    end: int = 0                    # offset just after the claim's last citation


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s.lower().replace(",", "")).strip()


def _words(s: str) -> set[str]:
    return {w for w in re.findall(r"[a-z]+", s.lower()) if len(w) >= 4 and w not in STOP}


def _found(word: str, source: set[str]) -> bool:
    # a shared five-letter stem counts: "testified" is supported by "testimony"
    return word in source or any(len(w) >= 5 and w[:5] == word[:5] for w in source)


def split_claims(answer: str) -> list[Claim]:
    claims: list[Claim] = []
    start = 0
    for m in CITE.finditer(answer):
        text = answer[start:m.start()]
        if text.strip() == "" and claims:          # "[D-101][D-102]": one claim, two sources
            claims[-1].cites.append(m.group(1))
            claims[-1].end = m.end()
        else:
            claims.append(Claim(re.sub(r"^[\s\-*•]+", "", text).strip(), [m.group(1)], end=m.end()))
        start = m.end()
    return claims


def check(answer: str, sources: dict[str, str]) -> list[Claim]:
    """`sources` maps a document id to the text this run actually received for it."""
    claims = split_claims(answer)
    for c in claims:
        text = " ".join(sources.get(d, "") for d in c.cites)
        if not text.strip():
            c.supported = False
            c.reasons.append(f"no text was retrieved for {', '.join(c.cites)}")
            continue
        src = _norm(text)
        for fact in FACT.findall(c.text):
            f = _norm(fact).rstrip(".")
            if f and f not in src:
                c.supported = False
                c.reasons.append(f"“{fact.strip()}” is not in {', '.join(c.cites)}")
        words = _words(c.text)
        if len(words) >= 3:
            src_words = _words(text)
            covered = sum(_found(w, src_words) for w in words) / len(words)
            if covered < MIN_COVERAGE:
                c.supported = False
                c.reasons.append(f"only {covered:.0%} of the claim's words are in {', '.join(c.cites)}")
    return claims


def mark(answer: str, claims: list[Claim]) -> str:
    """Flag each unsupported claim in the text the lawyer reads, right after its citation."""
    out, last = [], 0
    for c in claims:
        if not c.supported:
            out.append(answer[last:c.end])
            out.append(" [UNSUPPORTED: not found in the cited source]")
            last = c.end
    out.append(answer[last:])
    return "".join(out)
