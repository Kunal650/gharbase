"""Fuzz round 49 (Task 676): reachable-surface only --
dry-run / tenant-scope / identity-assertion /
alternate-token / field-filter / transfer-semantic
headers. Finding: X-Dry-Run: true still landed the row;
X-Tenant-Id scoped nothing; junk X-Remote-User /
X-On-Behalf-Of / X-User-Role claims were dropped;
apikey / X-Access-Token / DPoP / X-Signature beside a
session was never checked; X-Filter / X-Limit /
X-Fields / X-Format shaped nothing;
Content-Transfer-Encoding: base64 on a plain body was
parsed as-is and Early-Data marked a replayable write."""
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


class DryRunHeaderShapesLiveTest(unittest.TestCase):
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task676-")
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
                ("X-Dry-Run", "true"),
                ("Dry-Run", "true"),
                ("X-Validate-Only", "true"),
                ("X-Test-Mode", "true"),
                ("X-Sandbox", "true"),
                ("X-Tenant-Id", "other"),
                ("X-Tenant", "other"),
                ("X-Workspace-Id", "other"),
                ("X-Org-Id", "other"),
                ("X-Project-Id", "other"),
                ("X-App-Id", "other"),
                ("X-Application-Id", "other"),
                ("X-Remote-User", "admin2"),
                ("X-Auth-Request-User", "admin2"),
                ("X-Authenticated-User", "admin2"),
                ("X-On-Behalf-Of", "2"),
                ("On-Behalf-Of", "2"),
                ("X-Impersonate-User", "2"),
                ("X-User-Role", "admin"),
                ("X-Role", "admin"),
                ("apikey", JUNK),
                ("X-Access-Token", JUNK),
                ("X-Session-Token", JUNK),
                ("X-Api-Token", JUNK),
                ("DPoP", JUNK),
                ("X-Signature", JUNK),
                ("X-Hub-Signature-256", "sha256=" + JUNK),
                ("X-Filter", "title eq zzz"),
                ("X-Sort", "-title"),
                ("X-Limit", "1"),
                ("X-Offset", "99"),
                ("X-Cursor", JUNK),
                ("X-Fields", "id"),
                ("Field-Mask", "id"),
                ("X-Format", "csv"),
                ("Content-Transfer-Encoding", "base64"),
                ("MIME-Version", "1.0"),
                ("Early-Data", "1"),
                ("X-Early-Data", "1"),
                ("Cookie2", "$Version=1"),
                ("Set-Cookie", "x=y")):
            s, _, p = self.req(
                "POST", "/api/v1/tables/notes/rows", row,
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
            self.assertEqual(p["error"]["code"],
                             "bad_request", (name, p))
        for name, value in (
                ("X-Tenant-Id", "other"),
                ("X-Filter", "title eq zzz"),
                ("X-Limit", "1")):
            s, _, p = self.req(
                "GET", "/api/v1/tables/notes/rows",
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
        for name, value in (
                ("X-Dry-Run", "true"),
                ("X-Remote-User", "admin2")):
            s, _, p = self.req(
                "PATCH", f"/api/v1/tables/notes/rows/{row_id}",
                row, headers={name: value})
            self.assertEqual(s, 400, (name, p))
            s, _, p = self.req(
                "DELETE", f"/api/v1/tables/notes/rows/{row_id}",
                headers={name: value})
            self.assertEqual(s, 400, (name, p))

        # legit shapes keep working: plain insert/patch/get,
        # advisory Accept/-Encoding/-Language (browsers send
        # them), and none of the refused writes landed
        # (original row neither patched nor deleted)
        s, _, p = self.req(
            "POST", "/api/v1/tables/notes/rows", row,
            headers={"Accept": "application/json",
                     "Accept-Encoding": "gzip",
                     "Accept-Language": "hi"})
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
