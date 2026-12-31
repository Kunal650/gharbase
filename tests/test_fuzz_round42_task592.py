"""Fuzz round 42 (Task 592): reachable-surface only --
duplicate JSON keys, duplicate/blank query parameters,
files/export unknown parameters, file-delete body.
Finding: duplicate JSON keys were last-wins (a duplicated
"enabled"/"title" judged only the last spelling), duplicate
query parameters first-wins (?force=0&force=1), blank values
(?limit=) dropped to defaults, ?limt= on files and
?limit=/?filter= on export silently ignored (full export),
and a {"force": true} file-delete body read and discarded."""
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


class DuplicateAndBlankShapesLiveTest(unittest.TestCase):
    def req(self, method, path, body=None, raw=None,
            ctype="application/json", cookie=True):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        headers, data = {}, raw
        if raw is not None:
            headers["Content-Type"] = ctype
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if cookie and self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            headers["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=headers)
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task592-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None
        token = self.app.issue_setup_token_if_needed()
        s, h, p = self.req(
            "POST", "/api/v1/setup",
            {"email": "a@example.com", "password": PW,
             "setup_token": token}, cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]
        s, _, p = self.req("POST", "/api/v1/tables", {
            "name": "notes",
            "columns": [{"name": "title", "type": "text"}]})
        self.assertIn(s, (200, 201), p)
        s, _, p = self.req("POST", "/api/v1/tables/notes/rows",
                           {"title": "x"})
        self.assertEqual(s, 201, p)
        rid = p["data"]["row"]["id"]
        s, _, p = self.req(
            "POST", "/api/v1/files?filename=a.txt",
            raw=b"hello", ctype="text/plain")
        self.assertEqual(s, 201, p)
        fid = p["data"]["file"]["id"]

        refused = [
            # duplicate JSON keys, top level and nested
            ("POST", "/api/v1/tables/notes/rows", None,
             b'{"title": "a", "title": "b"}'),
            ("POST", "/api/v1/tables", None,
             b'{"name": "t2", "columns": '
             b'[{"name": "a", "name": "b", "type": "text"}]}'),
            ("POST", "/api/v1/auth/login", None,
             b'{"email": "x@example.com", '
             b'"email": "a@example.com", "password": "'
             + PW.encode() + b'"}'),
            # duplicate query parameters (filter is the exception)
            ("GET", "/api/v1/tables/notes/rows?limit=1&limit=50",
             None, None),
            ("GET", "/api/v1/audit?action=auth.login"
             "&action=user.create", None, None),
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}"
             "?force=0&force=1", None, None),
            # blank query values no longer become defaults
            ("GET", "/api/v1/tables/notes/rows?limit=", None, None),
            ("GET", "/api/v1/files?limit=", None, None),
            ("GET", "/api/v1/audit?bogus=", None, None),
            ("DELETE", f"/api/v1/tables/notes/rows/{rid}?force=",
             None, None),
            # files / export unknown parameters
            ("GET", "/api/v1/files?limt=1", None, None),
            ("GET", f"/api/v1/files/{fid}?inline=1", None, None),
            ("GET", f"/api/v1/files/{fid}/preview?bogus=1",
             None, None),
            ("GET", "/api/v1/tables/notes/export?limit=1",
             None, None),
            ("GET", "/api/v1/tables/notes/export.csv"
             "?filter=title:eq:x", None, None),
            # file delete takes no body / query
            ("DELETE", f"/api/v1/files/{fid}", {"force": True}, None),
            ("DELETE", f"/api/v1/files/{fid}?force=true", None, None),
        ]
        for method, path, body, raw in refused:
            s, _, p = self.req(method, path, body, raw=raw)
            self.assertEqual(s, 400, (method, path, p))
            self.assertNotIn("title", json.dumps(p))

        # upload unknown parameter (raw body route)
        s, _, p = self.req(
            "POST", "/api/v1/files?filename=b.txt&overwrite=true",
            raw=b"hello", ctype="text/plain")
        self.assertEqual(s, 400, p)

        # legit shapes still work, incl. repeated filter and
        # the file/row the refused deletes must not have touched
        for method, path in (
                ("GET", "/api/v1/tables/notes/rows?limit=10"
                 "&filter=title:eq:x&filter=id:gt:0"),
                ("GET", "/api/v1/files?limit=10&offset=0"),
                ("GET", f"/api/v1/files/{fid}"),
                ("GET", f"/api/v1/files/{fid}/preview"),
                ("GET", "/api/v1/tables/notes/export"),
                ("GET", "/api/v1/tables/notes/export.csv"),
                ("GET", "/api/v1/audit?action=auth.login&limit=5")):
            s, _, p = self.req(method, path)
            self.assertEqual(s, 200, (method, path, p))
        s, _, p = self.req("DELETE", f"/api/v1/files/{fid}")
        self.assertEqual(s, 200, p)


if __name__ == "__main__":
    unittest.main()
