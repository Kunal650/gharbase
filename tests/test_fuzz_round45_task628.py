"""Fuzz round 45 (Task 628): reachable-surface only --
semantic request headers.
Finding: Content-Encoding gzip/br on a plain JSON body was
accepted and parsed as-is; X-HTTP-Method-Override: DELETE
on a POST still inserted; X-Original-URL/X-Rewrite-URL
were dropped; stale If-Match/If-Unmodified-Since on
PATCH/DELETE still mutated/deleted. The caller's stated
precondition/encoding/method never ran."""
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


class SemanticHeaderShapesLiveTest(unittest.TestCase):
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task628-")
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

        row = b'{"title": "y"}'
        for enc in ("gzip", "br", "deflate", "gzip, identity",
                    "identity, identity", "identity;q=0", ""):
            s, _, p = self.req(
                "POST", "/api/v1/tables/notes/rows", row,
                headers={"Content-Encoding": enc})
            self.assertEqual(s, 415, (enc, p))
            self.assertEqual(p["error"]["code"],
                             "bad_content_type", (enc, p))
        for name, value in (
                ("X-HTTP-Method-Override", "DELETE"),
                ("X-Method-Override", "PUT"),
                ("X-HTTP-Method", "PATCH"),
                ("X-Original-URL", "/api/v1/auth/users"),
                ("X-Rewrite-URL", "/api/v1/auth/users")):
            s, _, p = self.req(
                "POST", "/api/v1/tables/notes/rows", row,
                headers={name: value})
            self.assertEqual(s, 400, (name, p))
            s, _, p = self.req(
                "GET", "/api/v1/tables/notes/rows",
                headers={name: value})
            self.assertEqual(s, 400, (name, p))
        for name, value in (
                ("If-Match", '"stale-etag"'),
                ("If-None-Match", "*"),
                ("If-Unmodified-Since",
                 "Wed, 01 Jan 2020 00:00:00 GMT"),
                ("If-Modified-Since",
                 "Wed, 01 Jan 2098 00:00:00 GMT")):
            s, _, p = self.req(
                "PATCH", f"/api/v1/tables/notes/rows/{row_id}",
                row, headers={name: value})
            self.assertEqual(s, 400, (name, p))
            s, _, p = self.req(
                "DELETE", f"/api/v1/tables/notes/rows/{row_id}",
                headers={name: value})
            self.assertEqual(s, 400, (name, p))

        # legit shapes keep working: identity encoding,
        # plain insert/patch, GET conditional revalidation
        # on the board/doc surface is untouched, and none
        # of the refused writes above landed
        s, _, p = self.req(
            "POST", "/api/v1/tables/notes/rows", row,
            headers={"Content-Encoding": "identity"})
        self.assertEqual(s, 201, p)
        s, _, p = self.req(
            "PATCH", f"/api/v1/tables/notes/rows/{row_id}",
            b'{"title": "z"}')
        self.assertEqual(s, 200, p)
        s, _, p = self.req("GET", "/api/v1/tables/notes/rows")
        self.assertEqual(p["data"]["total"], 2, p)
        titles = sorted(r["title"] for r in p["data"]["rows"])
        self.assertEqual(titles, ["y", "z"], p)


if __name__ == "__main__":
    unittest.main()
