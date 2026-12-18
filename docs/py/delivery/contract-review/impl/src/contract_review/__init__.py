"""Contract review skill: checks a contract against the firm's playbook and cites every finding.

Delivered through vigilant-engine (plan, design, verify on the commit, signed release), then
registered in counsel_ext, where its own eval gate and four-eyes publishing apply.
"""
from .compose import compose
from .playbook import RULES, Finding, Rule, review
from .skill import EVAL_CASES, MANIFEST

__all__ = ["EVAL_CASES", "MANIFEST", "RULES", "Finding", "Rule", "compose", "review"]
