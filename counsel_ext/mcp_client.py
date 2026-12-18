"""A minimal Model Context Protocol client over the stdio transport.

MCP is JSON-RPC 2.0. Over stdio each message is one line of JSON. The handshake is
`initialize` (version + capability negotiation) followed by the
`notifications/initialized` notification; then `tools/list` and `tools/call`.

Dependency-free on purpose so the prototype runs anywhere; in production you'd use
the official SDK and the Streamable HTTP transport with OAuth 2.1 for remote servers.
"""
from __future__ import annotations

import itertools
import json
import queue
import subprocess
import threading
from typing import Any

PROTOCOL_VERSION = "2025-06-18"


class MCPError(Exception):
    pass


class StdioMCPClient:
    def __init__(self, command: list[str], env: dict[str, str] | None = None, timeout: float = 10.0):
        self.command = command
        self.env = env
        self.timeout = timeout
        self._ids = itertools.count(1)
        self._proc: subprocess.Popen[str] | None = None
        self._reader: threading.Thread | None = None
        self._inbox: "queue.Queue[dict[str, Any] | None]" = queue.Queue()
        self.server_info: dict[str, Any] = {}

    # ---- lifecycle -------------------------------------------------------
    def start(self) -> "StdioMCPClient":
        self._proc = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, text=True, bufsize=1, env=self.env)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        result = self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "counsel-ext-gateway", "version": "0.1.0"},
        })
        if "tools" not in result.get("capabilities", {}):
            raise MCPError("server does not offer tools")
        self.server_info = result.get("serverInfo", {})
        self._notify("notifications/initialized")
        return self

    def close(self) -> None:
        if not self._proc:
            return
        if self._proc.poll() is None:
            self._proc.stdin.close()  # type: ignore[union-attr]
            try:
                self._proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
        if self._reader:
            self._reader.join(timeout=2)
        if self._proc.stdout:
            self._proc.stdout.close()

    # ---- MCP methods -----------------------------------------------------
    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor = None
        while True:
            res = self._request("tools/list", {"cursor": cursor} if cursor else {})
            tools.extend(res.get("tools", []))
            cursor = res.get("nextCursor")
            if not cursor:
                return tools

    def call_tool(self, name: str, arguments: dict[str, Any],
                  meta: dict[str, Any] | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"name": name, "arguments": arguments}
        if meta:
            params["_meta"] = meta
        return self._request("tools/call", params)

    # ---- JSON-RPC plumbing -------------------------------------------------
    def _send(self, msg: dict[str, Any]) -> None:
        if not self._proc or self._proc.poll() is not None:
            raise MCPError("server process is not running")
        self._proc.stdin.write(json.dumps(msg) + "\n")  # type: ignore[union-attr]
        self._proc.stdin.flush()  # type: ignore[union-attr]

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, **({"params": params} if params else {})})

    def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        req_id = next(self._ids)
        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        while True:
            try:
                msg = self._inbox.get(timeout=self.timeout)
            except queue.Empty:
                raise MCPError(f"timeout waiting for {method}") from None
            if msg is None:
                raise MCPError("server closed the connection")
            if msg.get("id") != req_id:
                continue                      # a notification or a stale response
            if "error" in msg:
                err = msg["error"]
                raise MCPError(f"{method}: {err.get('code')} {err.get('message')}")
            return msg.get("result", {})

    def _read_loop(self) -> None:
        assert self._proc and self._proc.stdout
        for line in self._proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self._inbox.put(json.loads(line))
            except json.JSONDecodeError:
                continue                      # servers must not write non-JSON to stdout
        self._inbox.put(None)
