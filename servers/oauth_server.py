"""A mock OAuth 2.1 authorization server: the firm's identity provider, as MCP authorization uses it.

What it enforces, and the standard each rule comes from:
  * metadata at /.well-known/oauth-authorization-server               (RFC 8414)
  * authorization code flow with PKCE, S256 only, `plain` refused     (OAuth 2.1, RFC 7636)
  * exact redirect URI match for a registered client                  (OAuth 2.1)
  * a `resource` parameter naming the MCP server; the token's `aud`
    is that resource and nothing else                                 (RFC 8707)
  * single-use, short-lived codes; refresh tokens rotate on use       (OAuth 2.1 §4.3.1)
  * scopes limited to what the user's role may consent to

Simplifications, each marked where it happens: `login_hint` stands in for the SSO login and
consent screen; tokens are HMAC-signed with a key shared with the resource server, where a
real IdP signs with an asymmetric key published at a JWKS endpoint. stdlib only.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlparse


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign_token(claims: dict[str, Any], key: bytes) -> str:
    head = b64url(json.dumps({"alg": "HS256", "typ": "at+jwt"}).encode())
    body = b64url(json.dumps(claims, sort_keys=True).encode())
    sig = b64url(hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


def verify_token(token: str, key: bytes) -> dict[str, Any] | None:
    """Claims if the signature is good, else None. The caller checks iss, aud and exp."""
    try:
        head, body, sig = token.split(".")
    except ValueError:
        return None
    want = b64url(hmac.new(key, f"{head}.{body}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(want, sig):
        return None
    try:
        return json.loads(b64url_decode(body))
    except (ValueError, json.JSONDecodeError):
        return None


class AuthorizationServer:
    def __init__(self, *, consentable: dict[str, set[str]], clients: dict[str, set[str]],
                 key: bytes, token_ttl: int = 300, now: Callable[[], float] = time.time) -> None:
        self.consentable = consentable          # user -> scopes their role lets them grant
        self.clients = clients                  # client_id -> registered redirect URIs
        self.key = key
        self.token_ttl = token_ttl
        self.now = now
        self._codes: dict[str, dict[str, Any]] = {}
        self._refresh: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None

    @property
    def issuer(self) -> str:
        assert self._httpd, "not started"
        return f"http://127.0.0.1:{self._httpd.server_address[1]}"

    def metadata(self) -> dict[str, Any]:
        return {"issuer": self.issuer,
                "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"]}   # public client + PKCE

    # ---- the two endpoints ------------------------------------------------------
    def authorize(self, q: dict[str, str]) -> tuple[int, dict[str, str], dict[str, Any] | None]:
        """Returns (status, headers, json body). A redirect carries the code or the error."""
        client, redirect = q.get("client_id", ""), q.get("redirect_uri", "")
        if redirect not in self.clients.get(client, set()):
            # never redirect to an unregistered URI: that is how codes get stolen
            return 400, {}, {"error": "invalid_request", "error_description": "unknown client or redirect_uri"}

        def back(**params: str) -> tuple[int, dict[str, str], None]:
            params = {**params, **({"state": q["state"]} if "state" in q else {})}
            return 302, {"Location": f"{redirect}?{urlencode(params)}"}, None

        if q.get("response_type") != "code":
            return back(error="unsupported_response_type")
        if not q.get("code_challenge") or q.get("code_challenge_method") != "S256":
            return back(error="invalid_request", error_description="PKCE with S256 is required")
        if not q.get("resource"):
            return back(error="invalid_target", error_description="resource is required (RFC 8707)")
        user = q.get("login_hint", "")           # SIMPLIFICATION: stands in for SSO login + consent
        if user not in self.consentable:
            return back(error="access_denied")
        scope = set(q.get("scope", "").split())
        if not scope or not scope <= self.consentable[user]:
            return back(error="invalid_scope", error_description=f"{user} may not grant {sorted(scope)}")
        code = secrets.token_urlsafe(24)
        with self._lock:
            self._codes[code] = {"client_id": client, "redirect_uri": redirect, "user": user,
                                 "challenge": q["code_challenge"], "scope": " ".join(sorted(scope)),
                                 "resource": q["resource"], "exp": self.now() + 60}
        return back(code=code)

    def token(self, f: dict[str, str]) -> tuple[int, dict[str, Any]]:
        grant = f.get("grant_type")
        if grant == "authorization_code":
            with self._lock:
                c = self._codes.pop(f.get("code", ""), None)     # single use: gone after one try
            if c is None or c["exp"] < self.now():
                return 400, {"error": "invalid_grant", "error_description": "unknown, used or expired code"}
            if f.get("client_id") != c["client_id"] or f.get("redirect_uri") != c["redirect_uri"]:
                return 400, {"error": "invalid_grant", "error_description": "client or redirect_uri mismatch"}
            verifier = f.get("code_verifier", "")
            if b64url(hashlib.sha256(verifier.encode()).digest()) != c["challenge"]:
                return 400, {"error": "invalid_grant", "error_description": "PKCE verification failed"}
            if f.get("resource") != c["resource"]:
                return 400, {"error": "invalid_target", "error_description": "resource differs from the authorization request"}
            return 200, self._issue(c["user"], c["client_id"], c["scope"], c["resource"])
        if grant == "refresh_token":
            with self._lock:
                r = self._refresh.pop(f.get("refresh_token", ""), None)   # rotation: old one dies
            if r is None or f.get("client_id") != r["client_id"]:
                return 400, {"error": "invalid_grant", "error_description": "unknown or used refresh token"}
            if f.get("resource", r["resource"]) != r["resource"]:
                return 400, {"error": "invalid_target"}
            return 200, self._issue(r["user"], r["client_id"], r["scope"], r["resource"])
        return 400, {"error": "unsupported_grant_type"}

    def _issue(self, user: str, client: str, scope: str, resource: str) -> dict[str, Any]:
        now = int(self.now())
        claims = {"iss": self.issuer, "sub": user, "aud": resource, "scope": scope, "client_id": client,
                  "iat": now, "exp": now + self.token_ttl, "jti": secrets.token_hex(8)}
        refresh = secrets.token_urlsafe(32)
        with self._lock:
            self._refresh[refresh] = {"user": user, "client_id": client, "scope": scope, "resource": resource}
        return {"access_token": sign_token(claims, self.key), "token_type": "Bearer",
                "expires_in": self.token_ttl, "refresh_token": refresh, "scope": scope}

    # ---- HTTP plumbing ------------------------------------------------------------
    def start(self) -> "AuthorizationServer":
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def _send(self, status: int, body: dict[str, Any] | None, headers: dict[str, str] | None = None) -> None:
                data = json.dumps(body).encode() if body is not None else b""
                self.send_response(status)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                u = urlparse(self.path)
                if u.path == "/.well-known/oauth-authorization-server":
                    return self._send(200, server.metadata())
                if u.path == "/authorize":
                    q = {k: v[0] for k, v in parse_qs(u.query).items()}
                    status, headers, body = server.authorize(q)
                    return self._send(status, body, headers)
                self._send(404, {"error": "not_found"})

            def do_POST(self) -> None:
                if urlparse(self.path).path != "/token":
                    return self._send(404, {"error": "not_found"})
                n = int(self.headers.get("Content-Length", 0))
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
                status, body = server.token(form)
                self._send(status, body)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()
        return self

    def close(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
