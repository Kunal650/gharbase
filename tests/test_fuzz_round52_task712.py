"""Fuzz round 52 (Task 712): reachable-surface only --
visibility-share / money-payment / geo-device /
import-export / tags-labels / notify-channel /
attribution-source headers. Finding (pre-fix
live-probed, 49 shapes, all accepted, rows landed):
X-Visibility / X-Share-With shared nothing;
X-Amount / X-Payment charged nothing; X-Latitude /
X-Device-Id located and identified nothing;
X-Export / X-Snapshot exported nothing; X-Tags /
X-Category tagged nothing; X-Channel / X-Email-To
sent nothing; X-Source / X-Campaign attributed
nothing."""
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


class VisibilityShareHeaderShapesLiveTest(unittest.TestCase):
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task712-")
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
                ("X-Visibility", "junk"),
                ("X-Public", "junk"),
                ("X-Share", "junk"),
                ("X-Share-With", "junk"),
                ("X-Shared-With", "junk"),
                ("X-Permissions", "junk"),
                ("X-Acl", "junk"),
                ("X-Amount", "junk"),
                ("X-Currency", "junk"),
                ("X-Payment", "junk"),
                ("X-Payment-Method", "junk"),
                ("X-Invoice", "junk"),
                ("X-Price", "junk"),
                ("X-Total", "junk"),
                ("X-Latitude", "junk"),
                ("X-Longitude", "junk"),
                ("X-Location", "junk"),
                ("X-Geo", "junk"),
                ("X-Device", "junk"),
                ("X-Device-Id", "junk"),
                ("X-Device-Type", "junk"),
                ("X-Export", "junk"),
                ("X-Export-Format", "junk"),
                ("X-Import", "junk"),
                ("X-Import-Mode", "junk"),
                ("X-Snapshot", "junk"),
                ("X-Archive", "junk"),
                ("X-Backup", "junk"),
                ("X-Tags", "junk"),
                ("X-Tag", "junk"),
                ("X-Labels", "junk"),
                ("X-Label", "junk"),
                ("X-Category", "junk"),
                ("X-Group", "junk"),
                ("X-Folder", "junk"),
                ("X-Channel", "junk"),
                ("X-Email-To", "junk"),
                ("X-Sms-To", "junk"),
                ("X-Push", "junk"),
                ("X-Recipient", "junk"),
                ("X-Recipients", "junk"),
                ("X-Alert", "junk"),
                ("X-Source", "junk"),
                ("X-Campaign", "junk"),
                ("X-Referrer", "junk"),
                ("X-Utm-Source", "junk"),
                ("X-Utm-Campaign", "junk"),
                ("X-Attribution", "junk"),
                ("X-Tracking", "junk"),):
            s, _, p = self.req(
                "POST", "/api/v1/tables/notes/rows", row,
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
            self.assertEqual(p["error"]["code"],
                             "bad_request", (name, p))
        for name, value in (
                ("X-Visibility", "public"),
                ("X-Amount", "100"),
                ("X-Export", "csv")):
            s, _, p = self.req(
                "GET", "/api/v1/tables/notes/rows",
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
        # hoisted gate: refused on non-API routes too
        s, _, p = self.req(
            "GET", "/health", headers={"X-Snapshot": "now"},
            cookie=False)
        self.assertEqual(s, 400, p)
        for name, value in (
                ("X-Share-With", "someone-else"),
                ("X-Tags", "a,b")):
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
