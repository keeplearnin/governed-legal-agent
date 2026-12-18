"""Production adapter contracts: wire a real IdP and DMS without changing the gateway.

The reference Directory and DocVault are in-memory / synthetic. A firm deployment
implements these protocols and feeds the same Directory + MCP gateway the prototype uses.
"""
from .dms import DocumentSystemAdapter, MatterDocument, mcp_tool_contract
from .identity import IdentityAdapter, MatterRecord, StaticIdentityAdapter, UserRecord, apply_identity

__all__ = [
    "DocumentSystemAdapter",
    "IdentityAdapter",
    "MatterDocument",
    "MatterRecord",
    "StaticIdentityAdapter",
    "UserRecord",
    "apply_identity",
    "mcp_tool_contract",
]
