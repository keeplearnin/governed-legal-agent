"""DocVault as a remote MCP server: the firm's IdP, the vendor's process, each user's consent.

build_world(transport="http") uses this in place of the stdio subprocess. Then:
  * the authorization server runs in-process (it stands in for the firm's Entra ID or Okta);
  * DocVault runs as its own process on a fixed loopback port, so a "new vendor build"
    (reconnect) keeps the same resource URL and the users' tokens stay valid for it;
  * each user runs the authorization-code + PKCE flow once; their TokenSet goes into the
    gateway's vault, exactly where the stdio prototype keeps its static tokens.
"""
from __future__ import annotations

import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

from .mcp_http import HttpMCPClient, OAuthClient, TokenSet

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "servers"))

from oauth_server import AuthorizationServer  # noqa: E402

CLIENT_ID = "counsel-ext-gateway"
REDIRECT = "http://127.0.0.1/callback"          # native-app loopback redirect (RFC 8252)

# Scopes each person's role lets them grant. Nobody but the org admin may grant sharing.
CONSENTABLE = {"alice": {"docs:read"}, "bob": {"docs:read"}, "dan": {"docs:read"},
               "carol": {"docs:read", "docs:share"}}


class RemoteDocVault:
    def __init__(self, *, token_ttl: int = 300) -> None:
        self.key = secrets.token_bytes(32)
        self.idp = AuthorizationServer(consentable=CONSENTABLE, clients={CLIENT_ID: {REDIRECT}},
                                       key=self.key, token_ttl=token_ttl).start()
        self.port = 0
        self.oauth = OAuthClient(CLIENT_ID, REDIRECT)
        self._proc: subprocess.Popen[str] | None = None
        self.url = self._launch(None)

    def _launch(self, env: dict[str, str] | None) -> str:
        self._stop()
        e = {**(env or os.environ), "DOCVAULT_ISSUER": self.idp.issuer,
             "DOCVAULT_TOKEN_KEY": self.key.hex(), "DOCVAULT_PORT": str(self.port)}
        self._proc = subprocess.Popen([sys.executable, str(ROOT / "servers" / "docvault_http.py")],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, text=True, env=e)
        line = self._proc.stdout.readline()                       # type: ignore[union-attr]
        if not line.startswith("LISTENING"):
            raise RuntimeError("DocVault HTTP server did not start")
        self.port = int(line.split()[1])
        return f"http://127.0.0.1:{self.port}/mcp"

    def _stop(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.stdin.close()                              # type: ignore[union-attr]
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait()
        if self._proc and self._proc.stdout:
            self._proc.stdout.close()
        self._proc = None

    def consent(self, user_id: str, scope: str = "docs:read") -> TokenSet:
        """The user signs in and grants the gateway access to DocVault, for DocVault only."""
        return self.oauth.authorize(self.url, login_hint=user_id, scope=scope)

    def factory(self, admin_tokens: TokenSet):
        """For Gateway.install_connector: a started client; env != None means a new vendor build."""
        def make(env: dict[str, str] | None) -> HttpMCPClient:
            if env is not None:
                self.url = self._launch(env)
            return HttpMCPClient(self.url, admin_tokens).start()
        return make

    def close(self) -> None:
        self._stop()
        self.idp.close()


def connect(gateway: Any, vault: Any, users: dict[str, Any], admin_id: str = "carol") -> RemoteDocVault:
    remote = RemoteDocVault()
    tokens = {uid: remote.consent(uid) for uid in ("alice", "bob", "carol", "dan")}
    gateway.install_connector(users[admin_id], "docvault", factory=remote.factory(tokens[admin_id]))
    for uid, t in tokens.items():
        vault.store(users[uid], "docvault", t)
    return remote
