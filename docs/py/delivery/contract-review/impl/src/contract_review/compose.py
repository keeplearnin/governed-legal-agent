"""Write the skill's answer from the documents the agent read (the offline stand-in for the model)."""
from __future__ import annotations

import re
from typing import Any

from .playbook import review

_CLAUSE_HEADING = re.compile(r"\d+\.\s*(Limitation of Liability|Governing Law|Term and Renewal|Confidentiality)\.", re.I)


def compose(instructions: str, docs: list[dict[str, Any]], memory_texts: list[str]) -> str:
    """One line per playbook finding, each citing its document; the skill's closing line last."""
    contracts = [d for d in docs if _CLAUSE_HEADING.search(d.get("body", ""))]
    if not contracts:
        return "I found no contract in this matter to review against the playbook."
    cite = "cite" in instructions.lower()
    bullets = any("bullet" in t.lower() for t in memory_texts)
    lines = []
    for d in contracts:
        for f in review(d["doc_id"], d["body"]):
            lines.append(f"{f.rule_id} {f.clause}: {f.status} ({f.detail})" + (f" [{f.doc_id}]" if cite else ""))
    sep = "\n- " if bullets else "\n"
    answer = (("- " if bullets else "") + sep.join(lines))
    m = re.search(r"always end with:\s*(.+)", instructions, re.I)
    if m:
        answer += "\n\n" + m.group(1).strip()
    return answer
