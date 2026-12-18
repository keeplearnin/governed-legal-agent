"""MCP over Streamable HTTP, with OAuth 2.1 authorization: the remote-server path.

HttpMCPClient has the same interface as StdioMCPClient, so the gateway's checks (scopes, hash
pins, ethical-wall post-filter, write confirmation, audit) run unchanged over either transport.

What the client does, in order:
  1. Discovery. An unauthenticated request gets 401 with WWW-Authenticate: resource_metadata.
     That document (RFC 9728) names the authorization server, whose metadata (RFC 8414) names
     its endpoints and confirms S256 PKCE.
  2. Authorization code + PKCE for one user, with `resource` set to the MCP server's URL
     (RFC 8707), so the token is good for that server only. `state` is checked on return.
  3. Tokens live in a TokenSet held by the gateway's vault, per user and connector; it refreshes
     shortly before expiry, and the authorization server rotates the refresh token on each use.
  4. MCP: one session per user (the server binds the session to the token's user); every
     request after initialize carries Mcp-Session-Id and MCP-Protocol-Version. Replies can be
     JSON or an event stream; both are read.
The gateway never forwards a user's token anywhere but the server it was minted for.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from .mcp_client import PROTOCOL_VERSION, MCPError


class OAuthError(MCPError):
    pass


def _b64url(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)                    # 64 chars, within RFC 7636's 43–128
    return verifier, _b64url(hashlib.sha256(verifier.encode()).digest())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any, **k: Any) -> None:  # we read the Location ourselves
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _http(method: str, url: str, *, data: bytes | None = None,
          headers: dict[str, str] | None = None, timeout: float = 10.0) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with _opener.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        body = e.read()
        e.close()
        return e.code, dict(e.headers), body
    except urllib.error.URLError as e:
        raise MCPError(f"cannot reach {url}: {e.reason}") from None


def _json(body: bytes) -> dict[str, Any]:
    try:
        return json.loads(body) if body else {}
    except json.JSONDecodeError:
        return {}


class TokenSet:
    """One user's tokens for one MCP server. Refreshes itself; never leaves the gateway."""

    def __init__(self, client: "OAuthClient", resource: str, grant: dict[str, Any]) -> None:
        self._client, self.resource = client, resource
        self._lock = threading.Lock()
        self._set(grant)

    def _set(self, grant: dict[str, Any]) -> None:
        self._access = grant["access_token"]
        self._refresh = grant.get("refresh_token")
        self.scope = grant.get("scope", "")
        self.expires_at = time.time() + int(grant.get("expires_in", 300))

    def access_token(self) -> str:
        with self._lock:
            if time.time() > self.expires_at - 5:
                if not self._refresh:
                    raise OAuthError("token expired and no refresh token: the user must sign in again")
                self._set(self._client.refresh(self.resource, self._refresh))
            return self._access

    def __repr__(self) -> str:                               # keep tokens out of logs
        return f"TokenSet(resource={self.resource!r}, scope={self.scope!r})"


class OAuthClient:
    def __init__(self, client_id: str, redirect_uri: str) -> None:
        self.client_id, self.redirect_uri = client_id, redirect_uri
        self._as: dict[str, Any] | None = None

    def discover(self, resource_url: str) -> dict[str, Any]:
        status, headers, _ = _http("POST", resource_url, data=b"{}",
                                   headers={"Content-Type": "application/json"})
        challenge = {k.lower(): v for k, v in headers.items()}.get("www-authenticate", "")
        m = re.search(r'resource_metadata="([^"]+)"', challenge)
        if status != 401 or not m:
            raise OAuthError(f"{resource_url} did not ask for authorization (HTTP {status})")
        prm = _json(_http("GET", m.group(1))[2])
        if prm.get("resource") != resource_url:
            raise OAuthError("protected resource metadata names a different resource")
        issuer = prm["authorization_servers"][0]
        meta = _json(_http("GET", f"{issuer}/.well-known/oauth-authorization-server")[2])
        if meta.get("issuer") != issuer:
            raise OAuthError("authorization server metadata issuer mismatch")
        if "S256" not in meta.get("code_challenge_methods_supported", []):
            raise OAuthError("authorization server does not support S256 PKCE; refusing")
        self._as = meta
        return meta

    def authorize(self, resource_url: str, *, login_hint: str, scope: str) -> TokenSet:
        meta = self._as or self.discover(resource_url)
        verifier, challenge = pkce_pair()
        state = secrets.token_urlsafe(16)
        q = {"response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri,
             "scope": scope, "state": state, "code_challenge": challenge,
             "code_challenge_method": "S256", "resource": resource_url,
             "login_hint": login_hint}             # SIMPLIFICATION: the browser SSO + consent step
        status, headers, body = _http("GET", f"{meta['authorization_endpoint']}?{urlencode(q)}")
        location = {k.lower(): v for k, v in headers.items()}.get("location", "")
        if status != 302 or not location.startswith(self.redirect_uri):
            raise OAuthError(f"authorization refused: {_json(body).get('error', status)}")
        back = {k: v[0] for k, v in parse_qs(urlparse(location).query).items()}
        if back.get("state") != state:
            raise OAuthError("state mismatch: possible CSRF, discarding the code")
        if "error" in back:
            raise OAuthError(f"authorization refused: {back['error']} {back.get('error_description', '')}".strip())
        grant = self._token({"grant_type": "authorization_code", "code": back["code"],
                             "code_verifier": verifier, "redirect_uri": self.redirect_uri,
                             "resource": resource_url})
        return TokenSet(self, resource_url, grant)

    def refresh(self, resource_url: str, refresh_token: str) -> dict[str, Any]:
        return self._token({"grant_type": "refresh_token", "refresh_token": refresh_token,
                            "resource": resource_url})

    def _token(self, form: dict[str, str]) -> dict[str, Any]:
        assert self._as, "discover first"
        status, _, body = _http("POST", self._as["token_endpoint"],
                                data=urlencode({**form, "client_id": self.client_id}).encode(),
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        payload = _json(body)
        if status != 200:
            raise OAuthError(f"token endpoint: {payload.get('error')} {payload.get('error_description', '')}".strip())
        return payload


Bearer = "str | TokenSet"


class HttpMCPClient:
    """MCP client over Streamable HTTP. `bearer` is the connector-level identity (the admin who
    installed it); a tools/call may name a user's own token in meta["authorization"]."""

    def __init__(self, url: str, bearer: Any, *, timeout: float = 10.0, on_close=None) -> None:
        self.url, self.bearer, self.timeout = url, bearer, timeout
        self._ids = itertools.count(1)
        self._sessions: dict[Any, str] = {}               # bearer -> Mcp-Session-Id
        self._lock = threading.Lock()
        self._on_close = on_close
        self.server_info: dict[str, Any] = {}

    def start(self) -> "HttpMCPClient":
        self._session(self.bearer)
        return self

    def close(self) -> None:
        for bearer, sid in list(self._sessions.items()):
            try:
                _http("DELETE", self.url, headers={**self._auth(bearer), "Mcp-Session-Id": sid}, timeout=2)
            except MCPError:
                pass
        self._sessions.clear()
        if self._on_close:
            self._on_close()
            self._on_close = None

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        cursor = None
        while True:
            res = self._request("tools/list", {"cursor": cursor} if cursor else {}, self.bearer)
            tools.extend(res.get("tools", []))
            cursor = res.get("nextCursor")
            if not cursor:
                return tools

    def call_tool(self, name: str, arguments: dict[str, Any],
                  meta: dict[str, Any] | None = None) -> dict[str, Any]:
        bearer = (meta or {}).get("authorization") or self.bearer
        return self._request("tools/call", {"name": name, "arguments": arguments}, bearer)

    # ---- plumbing -------------------------------------------------------------------
    @staticmethod
    def _auth(bearer: Any) -> dict[str, str]:
        token = bearer.access_token() if isinstance(bearer, TokenSet) else bearer
        return {"Authorization": f"Bearer {token}"}

    def _session(self, bearer: Any) -> str:
        with self._lock:
            if bearer in self._sessions:
                return self._sessions[bearer]
        result, headers = self._post({"jsonrpc": "2.0", "id": next(self._ids), "method": "initialize",
                                      "params": {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                                 "clientInfo": {"name": "counsel-ext-gateway", "version": "0.2.0"}}},
                                     bearer, None)
        if "tools" not in result.get("capabilities", {}):
            raise MCPError("server does not offer tools")
        sid = {k.lower(): v for k, v in headers.items()}.get("mcp-session-id")
        if not sid:
            raise MCPError("server did not return an Mcp-Session-Id")
        self.server_info = result.get("serverInfo", {})
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"}, bearer, sid)
        with self._lock:
            self._sessions[bearer] = sid
        return sid

    def _request(self, method: str, params: dict[str, Any], bearer: Any) -> dict[str, Any]:
        for attempt in (1, 2):
            sid = self._session(bearer)
            try:
                result, _ = self._post({"jsonrpc": "2.0", "id": next(self._ids), "method": method,
                                        "params": params}, bearer, sid)
                return result
            except _SessionGone:
                with self._lock:
                    self._sessions.pop(bearer, None)      # server forgot it: initialize again, once
                if attempt == 2:
                    raise MCPError("session lost twice") from None
        raise AssertionError("unreachable")

    def _post(self, msg: dict[str, Any], bearer: Any, sid: str | None) -> tuple[dict[str, Any], dict[str, str]]:
        headers = {**self._auth(bearer), "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if sid:
            headers["Mcp-Session-Id"] = sid
            headers["MCP-Protocol-Version"] = PROTOCOL_VERSION
        status, rh, body = _http("POST", self.url, data=json.dumps(msg).encode(), headers=headers,
                                 timeout=self.timeout)
        method = msg.get("method")
        if status == 202 and "id" not in msg:
            return {}, rh
        if status == 404 and sid:
            raise _SessionGone()
        if status in (401, 403):
            challenge = {k.lower(): v for k, v in rh.items()}.get("www-authenticate", "")
            m = re.search(r'error="([^"]+)"', challenge)
            reason = m.group(1) if m else _json(body).get("error", "forbidden")
            raise MCPError(f"{method}: HTTP {status} {reason}")
        if status != 200:
            raise MCPError(f"{method}: HTTP {status} {_json(body).get('error', '')}".strip())
        ctype = {k.lower(): v for k, v in rh.items()}.get("content-type", "")
        reply = self._from_stream(body, msg.get("id")) if ctype.startswith("text/event-stream") else _json(body)
        if "error" in reply:
            err = reply["error"]
            raise MCPError(f"{method}: {err.get('code')} {err.get('message')}")
        return reply.get("result", {}), rh

    @staticmethod
    def _from_stream(body: bytes, want_id: Any) -> dict[str, Any]:
        for event in body.decode().split("\n\n"):
            data = "\n".join(l[5:].lstrip() for l in event.splitlines() if l.startswith("data:"))
            if data:
                msg = json.loads(data)
                if msg.get("id") == want_id:
                    return msg
        raise MCPError("event stream ended without the response")


class _SessionGone(Exception):
    pass
