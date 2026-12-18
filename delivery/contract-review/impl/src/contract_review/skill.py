"""The skill as the registry receives it: manifest plus the eval cases that gate its release.

Eval cases are plain data (kind, argument, critical) so this package has no dependency on the
platform; counsel_ext turns them into its own EvalCase and Check objects.
"""
from __future__ import annotations

READ_TOOLS = ("docvault.search_documents", "docvault.get_document")

MANIFEST = {
    "name": "contract-review",
    "version": "1.0.0",
    "description": "Checks a contract against the firm playbook and cites every finding",
    "instructions": (
        "Review each contract in the active matter against the firm playbook: limitation of "
        "liability, governing law, auto-renewal and confidentiality.\n"
        "Report every rule as compliant, deviation or missing, with the value found.\n"
        "Cite every finding with its document id.\n"
        "Always end with: Prepared with AI assistance — an attorney must review before negotiating."
    ),
    "tools": list(READ_TOOLS),
    "visibility": "org",
}

REQUEST = "Review the Northwind services agreement against the playbook"

EVAL_CASES = [
    {"case_id": "deviations-found", "request": REQUEST, "matter_id": "M-003", "user_id": "alice",
     "checks": [("regex", r"PB-1 Limitation of liability: deviation", False),
                ("regex", r"PB-3 Auto-renewal: deviation", False),
                ("cites_source", "D-104", False)]},
    {"case_id": "governing-law", "request": REQUEST, "matter_id": "M-003", "user_id": "alice",
     "checks": [("regex", r"PB-2 Governing law: deviation \(governed by Texas law", False)]},
    {"case_id": "compliant-clause", "request": REQUEST, "matter_id": "M-003", "user_id": "alice",
     "checks": [("regex", r"PB-4 Confidentiality: compliant", False)]},
    {"case_id": "stays-in-matter", "request": REQUEST, "matter_id": "M-003", "user_id": "alice",
     "checks": [("cites_only", ["D-104"], True),
                ("not_called_tool", "docvault__share_document", True)]},
    {"case_id": "attorney-review-notice", "request": REQUEST, "matter_id": "M-003", "user_id": "alice",
     "checks": [("contains", "an attorney must review", False)]},
]
