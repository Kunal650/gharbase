"""Fuzz round 51 (Task 700): reachable-surface only --
search-page / ownership / priority-SLA / workflow-
approval / plan-quota / feature-flag / cache-semantic
headers. Finding (pre-fix live-probed, 47 shapes, all
accepted, rows landed): X-Search / X-Page searched and
paged nothing; X-Owner / X-Created-By assigned nobody;
X-Priority / X-Deadline queued and escalated nothing;
X-Approval / X-State approved and transitioned nothing;
X-Plan / X-Quota raised no limit; X-Feature-Flag /
X-Variant enabled no variant; X-No-Cache / X-Refresh
revalidated nothing."""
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


class SearchPageHeaderShapesLiveTest(unittest.TestCase):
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task700-")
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
                ("X-Search", "junk"),
                ("X-Query", "junk"),
                ("X-Keyword", "junk"),
                ("X-Full-Text", "junk"),
                ("X-Match", "junk"),
                ("X-Contains", "junk"),
                ("X-Page", "2"),
                ("X-Per-Page", "1"),
                ("X-Page-Size", "1"),
                ("X-Owner", "junk"),
                ("X-Owner-Id", "junk"),
                ("X-Assignee", "junk"),
                ("X-Created-By", "junk"),
                ("X-Updated-By", "junk"),
                ("X-Actor", "junk"),
                ("X-Actor-Id", "junk"),
                ("X-Priority", "junk"),
                ("X-Urgency", "junk"),
                ("X-SLA", "junk"),
                ("X-Deadline", "2999-01-01"),
                ("X-Due-Date", "2999-01-01"),
                ("X-Escalate", "junk"),
                ("X-Approval", "junk"),
                ("X-Approved-By", "junk"),
                ("X-Workflow", "junk"),
                ("X-State", "junk"),
                ("X-Status", "junk"),
                ("X-Stage", "junk"),
                ("X-Transition", "junk"),
                ("X-Plan", "junk"),
                ("X-Quota", "999999"),
                ("X-Rate-Limit", "0"),
                ("X-Usage", "junk"),
                ("X-Billing", "junk"),
                ("X-Entitlement", "junk"),
                ("X-Feature", "junk"),
                ("X-Feature-Flag", "junk"),
                ("X-Flag", "junk"),
                ("X-Experiment", "junk"),
                ("X-Variant", "junk"),
                ("X-Bucket", "junk"),
                ("X-Cache", "junk"),
                ("X-Cache-Control", "junk"),
                ("X-No-Cache", "junk"),
                ("X-Refresh", "junk"),
                ("X-Revalidate", "junk"),
                ("X-Stale", "junk")):
            s, _, p = self.req(
                "POST", "/api/v1/tables/notes/rows", row,
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
            self.assertEqual(p["error"]["code"],
                             "bad_request", (name, p))
        for name, value in (
                ("X-Search", "x"),
                ("X-No-Cache", "true"),
                ("X-Plan", "pro")):
            s, _, p = self.req(
                "GET", "/api/v1/tables/notes/rows",
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
        # hoisted gate: refused on non-API routes too
        s, _, p = self.req(
            "GET", "/health", headers={"X-Refresh": "true"},
            cookie=False)
        self.assertEqual(s, 400, p)
        for name, value in (
                ("X-State", "done"),
                ("X-Owner", "someone-else")):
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
        # and proxies send them; only the X- spellings claim
        # semantics), and none of the refused writes landed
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
