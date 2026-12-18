"""Document-system adapter contract for a real DMS behind the MCP gateway.

A production connector (iManage, NetDocuments, SharePoint, …) exposes MCP tools that
match this surface. The gateway still enforces every check; the adapter only describes
what the firm must provide so matter isolation can hold.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class MatterDocument:
    doc_id: str
    matter_id: str
    title: str
    body: str = ""
    mime_type: str = "text/plain"


# Tools a DMS must expose for the governed legal skills to run. Write tools stay opt-in.
REQUIRED_READ_TOOLS = frozenset({
    "search_documents",   # args: query, matter_id → results[] with doc_id (+ optional matter_id)
    "get_document",       # args: doc_id → document body
    "list_documents",     # args: matter_id, cursor? → paged ids for portfolio review
})
OPTIONAL_WRITE_TOOLS = frozenset({
    "share_document",     # args: doc_id, recipient — requires per-call Confirm
})


class DocumentSystemAdapter(Protocol):
    """Optional native API for syncing filing metadata into Directory (alongside MCP)."""

    connector_id: str

    def list_filed_documents(self, org_id: str, matter_id: str) -> list[MatterDocument]: ...


def mcp_tool_contract() -> dict[str, Any]:
    """Documented tool contract for connector authors and procurement."""
    return {
        "required_read": sorted(REQUIRED_READ_TOOLS),
        "optional_write": sorted(OPTIONAL_WRITE_TOOLS),
        "rules": [
            "search/list results must include doc_id for every document object",
            "matter_id on a result is advisory; the firm Directory decides placement",
            "get_document of an id outside the active matter must still be safe: the gateway refuses unknown ids before the call",
            "unmapped tools fail closed on the HTTP transport",
        ],
    }
