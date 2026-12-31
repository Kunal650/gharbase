"""Fuzz round 47 (Task 652): reachable-surface only --
integrity / precondition / protocol-negotiation headers,
plus junk Authorization beside a session.
Finding: a wrong Content-Digest still landed the row;
WebDAV If/Lock-Token/Destination preconditions never ran;
Upgrade/TE/Trailer negotiated nothing; Expect: banana
was accepted; junk Authorization beside a valid session
was ignored on session-only routes (auth/me, api-keys
answered 200) while _actor routes refused it."""
import http.client
import json
import tempfile
import unittest
from pathlib import Path

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig

PW = "Meri" + "Kitab#2026x"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12,
                       allow_test_scrypt_params=True)


class IntegrityHeaderShapesLiveTest(unittest.TestCase):
    def req(self, method, path, raw=None, headers=None,
            cookie=True):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        hdrs = dict(headers or {})
        if raw is not None:
            hdrs.setdefault("Content-Type", "application/json")
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        raw_out = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(raw_out.decode())
        except Exception:
            parsed = None
        return resp.status, out, parsed

    def test_refused_legit_kept(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task652-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None
        token = self.app.issue_setup_token_if_needed()
        body = json.dumps(
            {"email": "a@example.com", "password": PW,
             "setup_token": token}).encode()
        s, h, p = self.req("POST", "/api/v1/setup", body,
                           cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]
        s, _, p = self.req(
            "POST", "/api/v1/tables",
            json.dumps({"name": "notes", "columns": [
                {"name": "title", "type": "text"}]}).encode())
        self.assertIn(s, (200, 201), p)
        s, _, p = self.req("POST", "/api/v1/tables/notes/rows",
                           b'{"title": "x"}')
        self.assertEqual(s, 201, p)
        row_id = p["data"]["row"]["id"]

        wrong = "sha-256=:" + "A" * 43 + "=:"
        row = b'{"title": "y"}'
        for name, value in (
                ("Content-Digest", wrong),
                ("Repr-Digest", wrong),
                ("Digest", "sha-256=" + "A" * 43 + "="),
                ("Content-MD5", "A" * 22 + "=="),
                ("Want-Content-Digest", "sha-256=10"),
                ("Want-Repr-Digest", "sha-256=10"),
                ("If", "(<lock-" + "token-junk>)"),
                ("Lock-Token", "<opaque" + "locktoken:junk>"),
                ("Destination", "/api/v1/tables/notes/rows/1"),
                ("Depth", "infinity"),
                ("Overwrite", "F"),
                ("Timeout", "Second-600"),
                ("Upgrade", "websocket"),
                ("TE", "trailers"),
                ("Trailer", "X-Checksum"),
                ("Expect", "banana")):
            s, _, p = self.req(
                "POST", "/api/v1/tables/notes/rows", row,
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
            self.assertEqual(p["error"]["code"],
                             "bad_request", (name, p))
        for name, value in (
                ("Content-Digest", wrong),
                ("Upgrade", "websocket"),
                ("Want-Content-Digest", "sha-256=10")):
            s, _, p = self.req(
                "GET", "/api/v1/tables/notes/rows",
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
        for name, value in (
                ("If", "(<lock-" + "token-junk>)"),
                ("Destination", "/api/v1/tables/notes/rows/1")):
            s, _, p = self.req(
                "PATCH", f"/api/v1/tables/notes/rows/{row_id}",
                row, headers={name: value})
            self.assertEqual(s, 400, (name, p))
            s, _, p = self.req(
                "DELETE", f"/api/v1/tables/notes/rows/{row_id}",
                headers={name: value})
            self.assertEqual(s, 400, (name, p))

        # junk Authorization beside a session: refused on
        # session-only routes too, not just _actor routes
        junk = "Basic " + "anVuazpqdW5r"
        for path in ("/api/v1/auth/me", "/api/v1/api-keys",
                     "/api/v1/files", "/api/v1/jobs"):
            s, _, p = self.req(
                "GET", path, headers={"Authorization": junk})
            self.assertEqual(s, 403, (path, p))
            self.assertEqual(p["error"]["code"],
                             "api_key_not_allowed_here", (path, p))
        s, _, p = self.req(
            "GET", "/api/v1/auth/me",
            headers={"Authorization": "Bear" + chr(101) + "r junk-652"})
        self.assertEqual(s, 403, p)

        # legit shapes keep working: plain insert/patch/get,
        # Expect: 100-continue, session-only routes without
        # Authorization, and none of the refused writes
        # landed (original row neither patched nor deleted)
        s, _, p = self.req(
            "POST", "/api/v1/tables/notes/rows", row,
            headers={"Expect": "100-continue",
                     "Accept": "application/json"})
        self.assertEqual(s, 201, p)
        s, _, p = self.req(
            "PATCH", f"/api/v1/tables/notes/rows/{row_id}",
            b'{"title": "z"}')
        self.assertEqual(s, 200, p)
        s, _, p = self.req("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200, p)
        s, _, p = self.req("GET", "/api/v1/tables/notes/rows")
        self.assertEqual(p["data"]["total"], 2, p)
        titles = sorted(r["title"] for r in p["data"]["rows"])
        self.assertEqual(titles, ["y", "z"], p)


if __name__ == "__main__":
    unittest.main()
