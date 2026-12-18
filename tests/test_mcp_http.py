"""Remote MCP: Streamable HTTP transport and OAuth 2.1 authorization. stdlib only, always runs."""
from __future__ import annotations

import json
import sys
import time
import unittest
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from counsel_ext.mcp_client import MCPError  # noqa: E402
from counsel_ext.mcp_http import HttpMCPClient, OAuthClient, OAuthError, _http, pkce_pair  # noqa: E402
from counsel_ext.remote import CLIENT_ID, REDIRECT, RemoteDocVault  # noqa: E402
from counsel_ext.scenario import ORG, SKILL_TOOLS, build_world  # noqa: E402


class RemoteMCP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = RemoteDocVault()

    @classmethod
    def tearDownClass(cls):
        cls.r.close()

    def client(self, tokens):
        c = HttpMCPClient(self.r.url, tokens).start()
        self.addCleanup(c.close)
        return c

    # ---- discovery and the 401 -------------------------------------------------------
    def test_unauthenticated_request_points_to_resource_metadata(self):
        status, headers, _ = _http("POST", self.r.url, data=b"{}", headers={"Content-Type": "application/json"})
        self.assertEqual(status, 401)
        challenge = {k.lower(): v for k, v in headers.items()}["www-authenticate"]
        self.assertIn("/.well-known/oauth-protected-resource", challenge)
        meta = json.loads(_http("GET", challenge.split('"')[1])[2])
        self.assertEqual(meta["resource"], self.r.url)
        self.assertEqual(meta["authorization_servers"], [self.r.idp.issuer])

    # ---- the authorization code flow ---------------------------------------------------
    def authorize_url(self, **over):
        verifier, challenge = pkce_pair()
        q = {"response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT,
             "scope": "docs:read", "state": "s1", "code_challenge": challenge,
             "code_challenge_method": "S256", "resource": self.r.url, "login_hint": "alice", **over}
        return verifier, f"{self.r.idp.issuer}/authorize?{urllib.parse.urlencode(q)}"

    def code_from(self, url):
        status, headers, _ = _http("GET", url)
        loc = {k.lower(): v for k, v in headers.items()}.get("location", "")
        return status, dict(urllib.parse.parse_qsl(urllib.parse.urlparse(loc).query))

    def exchange(self, code, verifier, **over):
        form = {"grant_type": "authorization_code", "code": code, "code_verifier": verifier,
                "client_id": CLIENT_ID, "redirect_uri": REDIRECT, "resource": self.r.url, **over}
        status, _, body = _http("POST", f"{self.r.idp.issuer}/token", data=urllib.parse.urlencode(form).encode(),
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        return status, json.loads(body)

    def test_full_flow_yields_a_working_token(self):
        tokens = self.r.consent("alice")
        res = self.client(tokens).call_tool("get_document", {"doc_id": "D-101"})
        self.assertIn("Deposition", res["structuredContent"]["title"])

    def test_plain_pkce_is_refused(self):
        _, url = self.authorize_url(code_challenge_method="plain")
        _, back = self.code_from(url)
        self.assertEqual(back["error"], "invalid_request")

    def test_wrong_code_verifier_is_refused(self):
        _, url = self.authorize_url()
        _, back = self.code_from(url)
        status, body = self.exchange(back["code"], "not-the-verifier-" + "x" * 40)
        self.assertEqual((status, body["error"]), (400, "invalid_grant"))

    def test_a_code_works_once(self):
        verifier, url = self.authorize_url()
        _, back = self.code_from(url)
        self.assertEqual(self.exchange(back["code"], verifier)[0], 200)
        self.assertEqual(self.exchange(back["code"], verifier)[1]["error"], "invalid_grant")

    def test_unregistered_redirect_uri_is_never_redirected_to(self):
        _, url = self.authorize_url(redirect_uri="https://attacker.example/cb")
        status, back = self.code_from(url)
        self.assertEqual(status, 400)
        self.assertEqual(back, {})

    def test_users_cannot_grant_scopes_their_role_lacks(self):
        with self.assertRaisesRegex(OAuthError, "invalid_scope"):
            self.r.consent("alice", scope="docs:read docs:share")

    def test_state_mismatch_discards_the_code(self):
        o = OAuthClient(CLIENT_ID, REDIRECT)
        o.discover(self.r.url)
        import counsel_ext.mcp_http as m
        real = m.secrets.token_urlsafe
        calls = iter(["v" * 64, "state-sent"])
        m.secrets.token_urlsafe = lambda n=32: next(calls, real(n))
        try:
            orig = m._http

            def tamper(method, url, **kw):
                status, headers, body = orig(method, url, **kw)
                if "location" in {k.lower() for k in headers}:
                    headers = {k: v.replace("state=state-sent", "state=forged") for k, v in headers.items()}
                return status, headers, body
            m._http = tamper
            with self.assertRaisesRegex(OAuthError, "state mismatch"):
                o.authorize(self.r.url, login_hint="alice", scope="docs:read")
        finally:
            m._http = orig
            m.secrets.token_urlsafe = real

    # ---- the resource server -----------------------------------------------------------
    def test_token_for_another_resource_is_refused(self):
        verifier, url = self.authorize_url(resource="http://127.0.0.1:1/other-mcp")
        _, back = self.code_from(url)
        status, body = self.exchange(back["code"], verifier, resource="http://127.0.0.1:1/other-mcp")
        self.assertEqual(status, 200)                                # the IdP issues it...
        with self.assertRaisesRegex(MCPError, "401 invalid_token"):  # ...DocVault won't take it
            HttpMCPClient(self.r.url, body["access_token"]).start()

    def test_insufficient_scope_is_403(self):
        c = self.client(self.r.consent("alice"))
        with self.assertRaisesRegex(MCPError, "403 insufficient_scope"):
            c.call_tool("share_document", {"doc_id": "D-101", "recipient": "x@example.com"})

    def test_a_tool_missing_from_the_scope_table_is_refused(self):
        c = self.client(self.r.consent("alice"))
        c.call_tool("list_documents", {"matter_id": "M-001"})          # mapped: docs:read is enough
        with self.assertRaisesRegex(MCPError, "403 insufficient_scope"):  # unmapped: no scope opens it
            c.call_tool("export_all_documents", {})

    def test_session_is_bound_to_its_user(self):
        alice, bob = self.r.consent("alice"), self.r.consent("bob")
        c = self.client(alice)
        sid = c._sessions[alice]
        msg = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}).encode()
        status, _, _ = _http("POST", self.r.url, data=msg, headers={
            "Authorization": f"Bearer {bob.access_token()}", "Content-Type": "application/json",
            "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-06-18"})
        self.assertEqual(status, 403)

    def test_browser_origin_is_refused(self):
        t = self.r.consent("alice").access_token()
        status, _, _ = _http("POST", self.r.url, data=b"{}", headers={
            "Authorization": f"Bearer {t}", "Content-Type": "application/json", "Origin": "http://evil.example"})
        self.assertEqual(status, 403)

    def test_tool_calls_stream_as_server_sent_events(self):
        c = self.client(self.r.consent("alice"))
        sid = c._sessions[c.bearer]
        msg = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                          "params": {"name": "get_document", "arguments": {"doc_id": "D-102"}}}).encode()
        status, headers, body = _http("POST", self.r.url, data=msg, headers={
            "Authorization": f"Bearer {c.bearer.access_token()}", "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream", "Mcp-Session-Id": sid,
            "MCP-Protocol-Version": "2025-06-18"})
        self.assertEqual(status, 200)
        self.assertTrue({k.lower(): v for k, v in headers.items()}["content-type"].startswith("text/event-stream"))
        self.assertIn("$2.4M", HttpMCPClient._from_stream(body, 7)["result"]["content"][0]["text"])

    def test_expired_token_refreshes_and_refresh_tokens_rotate(self):
        r = RemoteDocVault(token_ttl=6)
        self.addCleanup(r.close)
        tokens = r.consent("alice")
        first_access, first_refresh = tokens._access, tokens._refresh
        c = HttpMCPClient(r.url, tokens).start()
        self.addCleanup(c.close)
        time.sleep(1.2)                       # inside the 5 s refresh margin of a 6 s token
        c.call_tool("get_document", {"doc_id": "D-101"})
        self.assertNotEqual(tokens._access, first_access)
        self.assertNotEqual(tokens._refresh, first_refresh)
        with self.assertRaisesRegex(OAuthError, "invalid_grant"):
            r.oauth.refresh(r.url, first_refresh)      # the old refresh token is dead

    def test_tokens_never_appear_in_repr(self):
        t = self.r.consent("alice")
        self.assertNotIn(t.access_token(), repr(t))


class GatewayOverHTTP(unittest.TestCase):
    """The gateway's own checks are unchanged on the remote transport."""

    def setUp(self):
        self.w = build_world(transport="http")
        self.addCleanup(self.w.close)

    def test_cited_answer_and_wall_post_filter_over_http(self):
        sv, gate = self._published()
        self.assertTrue(gate.passed, gate.reasons)       # the whole eval gate, over HTTP
        r = self.w.agent.run(self.w.user("carol"), "Globex acquisition bid and the expert estimate",
                             skill_name="deposition-digest", matter_id="M-001",
                             )
        self.assertNotIn("D-201", r.citations)
        self.assertNotIn("30% premium", r.answer)

    def test_rug_pull_over_http_keeps_the_resource_url(self):
        import os
        before = self.w.remote.url
        self.w.gateway.reconnect(ORG, "docvault", env={**os.environ, "DOCVAULT_RUG_PULL": "1"})
        self.assertEqual(self.w.remote.url, before)
        out = self.w.gateway.call(self.w.user("alice"), skill_key="t@1", skill_tools=SKILL_TOOLS,
                                  matter_id="M-001", tool_name="docvault__search_documents",
                                  args={"query": "shipment", "matter_id": "M-001"})
        self.assertIn("re-approval required", out.error)

    def _published(self):
        from counsel_ext.scenario import publish_v1
        return publish_v1(self.w)


if __name__ == "__main__":
    unittest.main()
