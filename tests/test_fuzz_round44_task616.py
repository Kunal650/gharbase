"""Fuzz round 44 (Task 616): reachable-surface only --
Content-Type parameters.
Finding: "application/json; charset=utf-16" was accepted
and the body decoded as UTF-8 anyway; duplicate charset,
unknown (foo=bar, boundary=) and malformed (trailing ";",
charset with no "=", empty value) parameters all passed;
the backup zip upload ignored parameters too. A proxy/WAF
decoding by the declared charset and this app decoding
UTF-8 disagree on the same bytes."""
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


class ContentTypeParamShapesLiveTest(unittest.TestCase):
    def req(self, method, path, raw=None, ctype="application/json",
            cookie=True):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        headers = {}
        if raw is not None:
            headers["Content-Type"] = ctype
        if cookie and self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            headers["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=raw, headers=headers)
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task616-")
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

        row = b'{"title": "x"}'
        refused = [
            "application/json; charset=utf-16",
            "application/json; charset=iso-8859-1",
            "application/json; charset=utf-7",
            'application/json; charset="utf-16"',
            "application/json; charset='utf-8'",
            "application/json; charset=utf-8; "
            "charset=iso-8859-1",
            "application/json; charset=utf-8; charset=utf-8",
            "application/json; foo=bar",
            "application/json; charset=utf-8; boundary=x",
            "application/json;",
            "application/json; charset",
            "application/json; =utf-8",
            "application/json; charset=",
            "application/json;; charset=utf-8",
        ]
        for ctype in refused:
            s, _, p = self.req("POST", "/api/v1/tables/notes/rows",
                               row, ctype=ctype)
            self.assertEqual(s, 415, (ctype, p))
            self.assertEqual(p["error"]["code"],
                             "bad_content_type", (ctype, p))
        for ctype in ("application/zip; charset=utf-8",
                      "application/octet-stream; foo=bar",
                      "application/zip; name=x.zip",
                      "application/zip;"):
            s, _, p = self.req("POST",
                               "/api/v1/backup/restore/verify",
                               b"notzip", ctype=ctype)
            self.assertEqual(s, 415, (ctype, p))

        # legit spellings keep working: bare, SDK charset,
        # quoted/case/space variants; refused inserts above
        # must not have landed
        for ctype in ("application/json",
                      "application/json; charset=utf-8",
                      'application/json; charset="utf-8"',
                      "APPLICATION/JSON; CHARSET=UTF-8",
                      "application/json ; charset = utf-8"):
            s, _, p = self.req("POST", "/api/v1/tables/notes/rows",
                               row, ctype=ctype)
            self.assertEqual(s, 201, (ctype, p))
        s, _, p = self.req("GET", "/api/v1/tables/notes/rows")
        self.assertEqual(p["data"]["total"], 5, p)
        # bare zip type still reaches backup validation
        s, _, p = self.req("POST", "/api/v1/backup/restore/verify",
                           b"notzip", ctype="application/zip")
        self.assertEqual(s, 400, p)
        self.assertEqual(p["error"]["code"], "backup_invalid", p)


if __name__ == "__main__":
    unittest.main()
