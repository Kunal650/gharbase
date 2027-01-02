"""Fuzz round 53 (Task 724): reachable-surface only --
translation / print-render / clone-merge / pin-
favourite / reaction-rating / relation-link / order-
position headers. Finding (pre-fix live-probed, 49
shapes, all accepted, rows landed): X-Language /
X-Translate translated nothing; X-Print / X-Pdf
printed nothing; X-Clone / X-Merge duplicated and
merged nothing; X-Pin / X-Favorite pinned nothing;
X-Reaction / X-Rating rated nothing; X-Parent /
X-Link linked nothing; X-Order / X-Position
reordered nothing."""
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
JUNK = "jun" + "k"


class TranslationHeaderShapesLiveTest(unittest.TestCase):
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task724-")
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
        for name, value in (
                ("X-Language", "junk"),
                ("X-Translate", "junk"),
                ("X-Translation", "junk"),
                ("X-Target-Language", "junk"),
                ("X-Source-Language", "junk"),
                ("X-Language-Code", "junk"),
                ("X-Dialect", "junk"),
                ("X-Print", "junk"),
                ("X-Print-Format", "junk"),
                ("X-Pdf", "junk"),
                ("X-Render", "junk"),
                ("X-Render-Mode", "junk"),
                ("X-Template", "junk"),
                ("X-Layout", "junk"),
                ("X-Duplicate", "junk"),
                ("X-Clone", "junk"),
                ("X-Copy-From", "junk"),
                ("X-Merge", "junk"),
                ("X-Merge-With", "junk"),
                ("X-Split", "junk"),
                ("X-Move-To", "junk"),
                ("X-Pin", "junk"),
                ("X-Pinned", "junk"),
                ("X-Star", "junk"),
                ("X-Starred", "junk"),
                ("X-Favorite", "junk"),
                ("X-Favourite", "junk"),
                ("X-Bookmark", "junk"),
                ("X-Reaction", "junk"),
                ("X-Like", "junk"),
                ("X-Vote", "junk"),
                ("X-Rating", "junk"),
                ("X-Review", "junk"),
                ("X-Feedback", "junk"),
                ("X-Reply", "junk"),
                ("X-Parent", "junk"),
                ("X-Parent-Id", "junk"),
                ("X-Related", "junk"),
                ("X-Related-To", "junk"),
                ("X-Link", "junk"),
                ("X-Linked-To", "junk"),
                ("X-Reference", "junk"),
                ("X-Order", "junk"),
                ("X-Position", "junk"),
                ("X-Sequence", "junk"),
                ("X-Rank", "junk"),
                ("X-Sort-Order", "junk"),
                ("X-Display-Order", "junk"),
                ("X-Index", "junk"),
                ):
            s, _, p = self.req(
                "POST", "/api/v1/tables/notes/rows", row,
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
            self.assertEqual(p["error"]["code"],
                             "bad_request", (name, p))
        for name, value in (
                ("X-Language", "hi"),
                ("X-Print", "true"),
                ("X-Order", "1")):
            s, _, p = self.req(
                "GET", "/api/v1/tables/notes/rows",
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
        # hoisted gate: refused on non-API routes too
        s, _, p = self.req(
            "GET", "/health", headers={"X-Clone": "true"},
            cookie=False)
        self.assertEqual(s, 400, p)
        for name, value in (
                ("X-Merge-With", "junk"),
                ("X-Pin", "true")):
            s, _, p = self.req(
                "PATCH", f"/api/v1/tables/notes/rows/{row_id}",
                row, headers={name: value})
            self.assertEqual(s, 400, (name, p))
            s, _, p = self.req(
                "DELETE", f"/api/v1/tables/notes/rows/{row_id}",
                headers={name: value})
            self.assertEqual(s, 400, (name, p))

        # legit shapes keep working: plain insert/patch/get,
        # advisory Accept + Cache-Control/Priority (browsers
        # and proxies send them), and none of the refused writes landed
        # (original row neither patched nor deleted)
        s, _, p = self.req(
            "POST", "/api/v1/tables/notes/rows", row,
            headers={"Accept": "application/json",
                     "Cache-Control": "no-cache",
                     "Priority": "u=1"})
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
