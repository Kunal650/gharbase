"""Fuzz round 48 (Task 664): reachable-surface only --
version / signature / representation-metadata /
negotiation / preflight / underscore headers.
Finding: X-API-Version: 999 still got the v1 shape; junk
Signature / Proxy-Authorization / X-CSRFToken beside a
session was never checked; Content-Location declared a
representation that was not stored; Accept-Datetime got
the present; CORS-preflight / WebSocket-handshake headers
negotiated nothing; underscore names (X_Api_Key) are
dropped or hyphen-normalised by proxies/CGI layers."""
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


class VersionHeaderShapesLiveTest(unittest.TestCase):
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task664-")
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
                ("X-API-Version", "999"),
                ("API-Version", "999"),
                ("Accept-Version", "999"),
                ("X-Version", "999"),
                ("Content-Version", "2"),
                ("Version", "2"),
                ("Signature", 'keyId="x",sign' + 'ature="junk"'),
                ("Signature-Input", 'sig1=("@method")'),
                ("Proxy-Authorization",
                 "Basic " + "anVuazpqdW5r"),
                ("X-Authorization", "Bear" + chr(101) + "r junk"),
                ("X-CSRFToken", "junk"),
                ("X-XSRF-Token", "junk"),
                ("Content-Language", "hi"),
                ("Content-Location",
                 "/api/v1/tables/notes/rows/1"),
                ("Content-Disposition",
                 'attachment; filename="evil.csv"'),
                ("Accept-Datetime",
                 "Wed, 01 Jan 2020 00:00:00 GMT"),
                ("Accept-Patch", "text/json-patch+json"),
                ("Accept-Post", "application/json"),
                ("A-IM", "feed"),
                ("IM", "feed"),
                ("Delta-Base", '"x"'),
                ("Access-Control-Request-Method", "DELETE"),
                ("Access-Control-Request-Headers", "x-thing"),
                ("Sec-WebSocket-Key", "junk"),
                ("Sec-WebSocket-Version", "13"),
                ("Sec-WebSocket-Protocol", "chat"),
                ("Sec-WebSocket-Extensions", "permessage-deflate"),
                ("X_Api_Key", "junk"),
                ("X_CSRF_Token", "junk"),
                ("X_Custom_Thing", "1")):
            s, _, p = self.req(
                "POST", "/api/v1/tables/notes/rows", row,
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
            self.assertEqual(p["error"]["code"],
                             "bad_request", (name, p))
        for name, value in (
                ("X-API-Version", "999"),
                ("Accept-Datetime",
                 "Wed, 01 Jan 2020 00:00:00 GMT"),
                ("X_Api_Key", "junk")):
            s, _, p = self.req(
                "GET", "/api/v1/tables/notes/rows",
                headers={name: value})
            self.assertEqual(s, 400, (name, value, p))
        for name, value in (
                ("Signature", 'keyId="x",sign' + 'ature="junk"'),
                ("Content-Location",
                 "/api/v1/tables/notes/rows/1")):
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
