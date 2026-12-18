"""MCP in the same process: real JSON-RPC messages, no subprocess.

Used where a subprocess can't run: in the browser playground (Pyodide), and as a third
transport for the test suite (COUNSEL_TRANSPORT=inprocess). Each client loads its own copy
of the server module, so one world's documents never leak into another's. The handshake,
the messages and every gateway check are the same as over stdio or HTTP.
"""
from __future__ import annotations

import importlib.util
import itertools
import json
import os
from pathlib import Path
from types import ModuleType
from typing import Any

from .mcp_client import PROTOCOL_VERSION, MCPError

_copies = itertools.count(1)


def load_server(path: Path, env: dict[str, str] | None = None) -> ModuleType:
    """A fresh copy of a server module. `env` is visible to it while it loads, the way a
    new server build reads its environment at start-up."""
    saved = dict(os.environ)
    try:
        if env is not None:
            os.environ.clear()
            os.environ.update(env)
        spec = importlib.util.spec_from_file_location(f"_mcp_server_{next(_copies)}", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # type: ignore[union-attr]
        return module
    finally:
        os.environ.clear()
        os.environ.update(saved)


class InProcessMCPClient:
    def __init__(self, server: ModuleType):
        self.server = server
        self._ids = itertools.count(1)
        self.server_info: dict[str, Any] = {}

    def start(self) -> "InProcessMCPClient":
        result = self._request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                              "clientInfo": {"name": "counsel-ext-gateway", "version": "0.1.0"}})
        if "tools" not in result.get("capabilities", {}):
            raise MCPError("server does not offer tools")
        self.server_info = result.get("serverInfo", {})
        self._exchange({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return self

    def close(self) -> None:
        pass

    def list_tools(self) -> list[dict[str, Any]]:
        return self._request("tools/list", {}).get("tools", [])

    def call_tool(self, name: str, arguments: dict[str, Any],
                  meta: dict[str, Any] | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": arguments}
        if meta:
            params["_meta"] = meta
        return self._request("tools/call", params)

    def _exchange(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        # serialise both ways, as a transport would: no shared objects cross the boundary
        reply = self.server.handle(json.loads(json.dumps(msg)))
        return None if reply is None else json.loads(json.dumps(reply))

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        msg = self._exchange({"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params})
        if msg is None:
            raise MCPError(f"no reply to {method}")
        if "error" in msg:
            raise MCPError(f"{msg['error'].get('code')}: {msg['error'].get('message')}")
        return msg["result"]
