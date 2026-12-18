"""DocVault over MCP's Streamable HTTP transport, as an OAuth 2.1 protected resource.

The same mock DMS as docvault_server.py (same documents, same flaws), served remotely:
  * one MCP endpoint, POST /mcp, one JSON-RPC message per request; a reply comes back as
    application/json or, for tools/call when the client accepts it, as a text/event-stream
  * initialize returns an Mcp-Session-Id; later requests must carry it, the session is bound to
    the token's user, and DELETE /mcp ends it
  * a request with an Origin header from anywhere is refused (DNS-rebinding defence); it binds
    to 127.0.0.1 only
  * every request needs a Bearer token: signature, issuer, expiry, and audience == this server's
    own URL (RFC 8707). A token minted for another resource is refused: no token passthrough
  * 401 carries WWW-Authenticate with resource_metadata, which points at
    /.well-known/oauth-protected-resource (RFC 9728), so a client can discover the IdP
  * per-tool scopes: docs:read for search, get and list, docs:share for share_document, refused with
    403 insufficient_scope

Run by the prototype as a subprocess:
    DOCVAULT_ISSUER=http://127.0.0.1:N DOCVAULT_TOKEN_KEY=<hex> python3 servers/docvault_http.py
It prints "LISTENING <port>" and exits when its stdin closes.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import docvault_server as dv  # noqa: E402
from oauth_server import verify_token  # noqa: E402

SUPPORTED_VERSIONS = {"2025-06-18", "2025-03-26"}
TOOL_SCOPES = {"search_documents": "docs:read", "get_document": "docs:read", "list_documents": "docs:read",
               "share_document": "docs:share"}
UNMAPPED = "docs:admin"      # a tool missing from the table needs a scope nobody is granted: fail closed


class ResourceServer:
    def __init__(self, issuer: str, key: bytes, port: int = 0) -> None:
        self.issuer = issuer
        self.key = key
        self.sessions: dict[str, str] = {}            # session id -> user it is bound to
        self.lock = threading.Lock()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), self._handler())
        self.httpd.daemon_threads = True

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    @property
    def resource(self) -> str:
        return f"{self.base}/mcp"

    def metadata(self) -> dict[str, Any]:
        return {"resource": self.resource, "authorization_servers": [self.issuer],
                "scopes_supported": sorted(set(TOOL_SCOPES.values())),
                "bearer_methods_supported": ["header"]}

    def authenticate(self, header: str) -> tuple[dict[str, Any] | None, str | None]:
        """(claims, None) for a good token, else (None, the error code for WWW-Authenticate)."""
        if not header.startswith("Bearer "):
            return None, None
        claims = verify_token(header[7:].strip(), self.key)
        if claims is None or claims.get("iss") != self.issuer:
            return None, "invalid_token"
        if claims.get("exp", 0) < time.time():
            return None, "invalid_token"
        if claims.get("aud") != self.resource:            # minted for someone else: refuse
            return None, "invalid_token"
        return claims, None

    def _handler(self):
        rs = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a: Any) -> None:
                pass

            def _reply(self, status: int, body: Any = None, headers: dict[str, str] | None = None,
                       ctype: str = "application/json") -> None:
                data = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
                self.send_response(status)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                if data:
                    self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _challenge(self, error: str | None = None, scope: str | None = None) -> str:
                parts = [f'resource_metadata="{rs.base}/.well-known/oauth-protected-resource"']
                if error:
                    parts.insert(0, f'error="{error}"')
                if scope:
                    parts.append(f'scope="{scope}"')
                return "Bearer " + ", ".join(parts)

            def do_GET(self) -> None:
                if self.path.startswith("/.well-known/oauth-protected-resource"):
                    return self._reply(200, rs.metadata())
                if self.path == "/mcp":
                    # no server-initiated stream offered: allowed by the transport spec
                    return self._reply(405, {"error": "no SSE stream on GET"}, {"Allow": "POST, DELETE"})
                self._reply(404, {"error": "not_found"})

            def _gate(self) -> tuple[dict[str, Any] | None, bool]:
                if self.headers.get("Origin"):
                    self._reply(403, {"error": "origin not allowed"})
                    return None, False
                claims, err = rs.authenticate(self.headers.get("Authorization", ""))
                if claims is None:
                    self._reply(401, {"error": err or "unauthorized"},
                                {"WWW-Authenticate": self._challenge(err)})
                    return None, False
                return claims, True

            def do_DELETE(self) -> None:
                claims, ok = self._gate()
                if not ok:
                    return
                sid = self.headers.get("Mcp-Session-Id", "")
                with rs.lock:
                    owner = rs.sessions.get(sid)
                    if owner == claims["sub"]:
                        del rs.sessions[sid]
                self._reply(204 if owner == claims["sub"] else 404)

            def do_POST(self) -> None:
                if self.path != "/mcp":
                    return self._reply(404, {"error": "not_found"})
                claims, ok = self._gate()
                n = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(n)
                if not ok:
                    return
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    return self._reply(400, {"jsonrpc": "2.0", "id": None,
                                             "error": {"code": -32700, "message": "parse error"}})
                if not isinstance(msg, dict):
                    return self._reply(400, {"jsonrpc": "2.0", "id": None,
                                             "error": {"code": -32600, "message": "one message per request"}})
                user, method = claims["sub"], msg.get("method")
                headers: dict[str, str] = {}

                if method == "initialize":
                    sid = secrets.token_urlsafe(18)
                    with rs.lock:
                        rs.sessions[sid] = user
                    headers["Mcp-Session-Id"] = sid
                else:
                    sid = self.headers.get("Mcp-Session-Id")
                    if not sid:
                        return self._reply(400, {"error": "Mcp-Session-Id required"})
                    with rs.lock:
                        owner = rs.sessions.get(sid)
                    if owner is None:
                        return self._reply(404, {"error": "unknown or expired session"})
                    if owner != user:
                        return self._reply(403, {"error": "session belongs to another user"})
                    version = self.headers.get("MCP-Protocol-Version", "2025-03-26")
                    if version not in SUPPORTED_VERSIONS:
                        return self._reply(400, {"error": f"unsupported MCP-Protocol-Version {version}"})

                if method == "tools/call":
                    need = TOOL_SCOPES.get((msg.get("params") or {}).get("name", ""), UNMAPPED)
                    if need not in claims.get("scope", "").split():
                        return self._reply(403, {"error": "insufficient_scope"},
                                           {"WWW-Authenticate": self._challenge("insufficient_scope", need)})

                resp = dv.handle(msg, user=user)
                if resp is None:                          # a notification
                    return self._reply(202, None, headers)
                if method == "tools/call" and "text/event-stream" in self.headers.get("Accept", ""):
                    event = f"event: message\ndata: {json.dumps(resp)}\n\n".encode()
                    return self._reply(200, event, headers, ctype="text/event-stream")
                self._reply(200, resp, headers)

        return Handler

    def serve(self) -> None:
        self.httpd.serve_forever()


def main() -> None:
    rs = ResourceServer(os.environ["DOCVAULT_ISSUER"], bytes.fromhex(os.environ["DOCVAULT_TOKEN_KEY"]),
                        int(os.environ.get("DOCVAULT_PORT", "0")))
    threading.Thread(target=rs.serve, daemon=True).start()
    print(f"LISTENING {rs.httpd.server_address[1]}", flush=True)
    sys.stdin.read()                                      # parent closes stdin to stop us
    rs.httpd.shutdown()
    rs.httpd.server_close()


if __name__ == "__main__":
    main()
