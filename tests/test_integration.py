"""End-to-end integration tests — Wave 3 Task 17.

Real HTTP against a real app on 127.0.0.1 (ephemeral port), fake demo
data only, fully offline. Run from the task17-integration directory:

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import http.client
import json
import socket
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import (GharBaseApp, restore_with_session_revoke,
                          session_cookie_header)
from gharbase.auth import AuthConfig

# Test-only weak scrypt so the suite stays fast; production default is
# 2**15 and AuthConfig refuses weak params without this explicit flag.
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "mera-lamba-p" + "assphrase-42"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "dusra-lamba-passphrase-43"


class Client:
    """Tiny cookie/CSRF-aware HTTP client (one connection per request)."""

    def __init__(self, app: GharBaseApp):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, headers=None, raw=False,
                use_cookie=True, use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            if raw:
                data = body
            else:
                data = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
        if use_cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if use_csrf and self.csrf and method in ("POST", "PATCH", "DELETE"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        resp_headers = {}
        for name, value in resp.getheaders():
            resp_headers.setdefault(name.lower(), []).append(value)
        conn.close()
        parsed = None
        if payload and "application/json" in (
                resp_headers.get("content-type", [""])[0]):
            parsed = json.loads(payload.decode("utf-8"))
        return resp.status, resp_headers, parsed, payload

    def adopt_session(self, headers, parsed):
        set_cookie = headers["set-cookie"][0]
        self.cookie = set_cookie.split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]
        return set_cookie


class IntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task17-")
        self.data_dir = Path(self.tmp.name) / "data"
        self.app = GharBaseApp(self.data_dir, host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    # -- helpers -------------------------------------------------------------
    def setup_admin(self, client=None):
        client = client or Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        self.assertIsNotNone(token)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        set_cookie = client.adopt_session(headers, parsed)
        return client, set_cookie

    def login(self, email, password):
        client = Client(self.app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt_session(headers, parsed)
        return client

    def make_member_table(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "notes",
             "columns": [{"name": "title", "type": "text", "required": True},
                         {"name": "qty", "type": "int"}]})
        self.assertEqual(status, 201, parsed)
        status, _, parsed, _ = admin.request(
            "PATCH", "/api/v1/tables/notes/permissions",
            {"read_rule": "member", "write_rule": "member",
             "owner_only": True, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)

    def make_member(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        return self.login(MEMBER_EMAIL, MEMBER_PASSWORD)

    def open_sse(self, client, table="notes"):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        conn.request("GET", f"/api/v1/events?table={table}",
                     headers={"Cookie": client.cookie})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertIn("text/event-stream",
                      resp.getheader("Content-Type"))
        resp.fp.raw._sock.settimeout(5)  # noqa: SLF001 - test socket
        first = resp.readline()
        self.assertIn(b"connected", first)
        resp.readline()  # blank line
        self.addCleanup(conn.close)
        return conn, resp

    def read_sse_until(self, resp, needle: bytes, timeout=5.0):
        deadline = time.time() + timeout
        buf = b""
        while time.time() < deadline:
            try:
                line = resp.readline()
            except (socket.timeout, TimeoutError):
                break
            if not line:
                break
            buf += line
            if needle in buf:
                return buf
        return buf

    # -- the full flow ---------------------------------------------------------
    def test_e2e_setup_login_table_file_sse_backup_restore(self):
        anon = Client(self.app)
        status, _, parsed, _ = anon.request("GET", "/api/v1/health",
                                            use_cookie=False)
        self.assertEqual(status, 200)
        # Audit2 Low 13: unauthenticated health is bare liveness.
        self.assertEqual(set(parsed["data"]), {"status", "service"})
        status, _, parsed, _ = anon.request("GET", "/api/v1/setup/status",
                                            use_cookie=False)
        self.assertTrue(parsed["data"]["needs_setup"])

        admin, set_cookie = self.setup_admin()
        # Cookie flags over plain loopback HTTP: HttpOnly + SameSite + Path,
        # and NO Secure (browser would drop it); Secure is HTTPS-only.
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)
        self.assertIn("Path=/", set_cookie)
        self.assertNotIn("Secure", set_cookie)
        self.assertTrue(set_cookie.startswith("gb_session="))

        # Create table + insert via API.
        self.make_member_table(admin)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/notes/rows",
            {"title": "pehli note (fake demo)", "qty": 7})
        self.assertEqual(status, 201, parsed)
        row_id = parsed["data"]["row"]["id"]
        status, _, parsed, _ = admin.request(
            "GET", "/api/v1/tables/notes/rows")
        self.assertEqual(parsed["data"]["total"], 1)

        # Upload + list + download a file.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/files?filename=demo-note.txt",
            b"Namaste, ye fake demo file hai.\n", raw=True,
            headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 201, parsed)
        file_id = parsed["data"]["file"]["id"]
        status, _, parsed, _ = admin.request("GET", "/api/v1/files")
        self.assertEqual([f["id"] for f in parsed["data"]["files"]],
                         [file_id])
        status, headers, _, payload = admin.request(
            "GET", f"/api/v1/files/{file_id}")
        self.assertEqual(status, 200)
        self.assertEqual(payload, b"Namaste, ye fake demo file hai.\n")
        self.assertEqual(headers["x-content-type-options"], ["nosniff"])
        self.assertIn("attachment", headers["content-disposition"][0])

        # SSE: subscribe, then insert, event must arrive on the stream.
        conn, resp = self.open_sse(admin)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/notes/rows",
            {"title": "sse wali note", "qty": 8})
        self.assertEqual(status, 201, parsed)
        sse_row_id = parsed["data"]["row"]["id"]
        received = self.read_sse_until(resp, b"sse wali note")
        self.assertIn(b"event: row.created", received)
        self.assertIn(b"sse wali note", received)
        conn.close()

        # Backup create + verify through the API.
        status, _, parsed, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, parsed)
        backup = parsed["data"]["backup"]
        self.assertFalse(backup["encrypted"])
        status, _, parsed, _ = admin.request(
            "GET", f"/api/v1/backup/{backup['filename']}/verify")
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["backup"]["ok"])
        self.assertGreaterEqual(
            parsed["data"]["backup"]["database_row_counts"]["notes"], 2)

        # The server secret must not be inside the backup.
        zip_path = self.data_dir / "backups" / backup["filename"]
        with zipfile.ZipFile(zip_path) as zf:
            names = zf.namelist()
        self.assertNotIn("data/config.json", names)
        self.assertIn("data/gharbase.db", names)
        self.assertTrue(any(n.startswith("data/storage/files/")
                            for n in names), names)

        old_cookie = admin.cookie
        self.app.stop()
        self.app.close()

        # Restore into a fresh dir and boot a second app on it.
        restored_dir = Path(self.tmp.name) / "restored"
        report = restore_with_session_revoke(zip_path, restored_dir)
        self.assertGreater(report["files_restored"], 0)
        app2 = GharBaseApp(restored_dir, host="127.0.0.1", port=0,
                           auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        app2.start()
        try:
            # Old session must not survive the restore.
            stale = Client(app2)
            stale.cookie = old_cookie
            status, _, parsed, _ = stale.request("GET", "/api/v1/auth/me")
            self.assertEqual(status, 401, parsed)
            # Fresh login: table data and file data are present.
            admin2 = Client(app2)
            status, headers, parsed, _ = admin2.request(
                "POST", "/api/v1/auth/login",
                {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
                use_cookie=False, use_csrf=False)
            self.assertEqual(status, 200, parsed)
            admin2.adopt_session(headers, parsed)
            status, _, parsed, _ = admin2.request(
                "GET", "/api/v1/tables/notes/rows")
            titles = [r["title"] for r in parsed["data"]["rows"]]
            self.assertIn("pehli note (fake demo)", titles)
            self.assertIn("sse wali note", titles)
            self.assertIn(row_id, [r["id"] for r in parsed["data"]["rows"]])
            self.assertIn(sse_row_id,
                          [r["id"] for r in parsed["data"]["rows"]])
            status, _, parsed, _ = admin2.request("GET", "/api/v1/files")
            self.assertEqual([f["id"] for f in parsed["data"]["files"]],
                             [file_id])
            status, _, _, payload = admin2.request(
                "GET", f"/api/v1/files/{file_id}")
            self.assertEqual(payload, b"Namaste, ye fake demo file hai.\n")
        finally:
            app2.stop()
            app2.close()

    # -- denials -----------------------------------------------------------------
    def test_unauthenticated_denied_everywhere(self):
        admin, _ = self.setup_admin()
        self.make_member_table(admin)
        anon = Client(self.app)
        checks = [
            ("GET", "/api/v1/auth/me", None),
            ("GET", "/api/v1/tables", None),
            ("GET", "/api/v1/tables/notes/rows", None),
            ("POST", "/api/v1/tables/notes/rows", {"title": "x"}),
            ("GET", "/api/v1/files", None),
            ("POST", "/api/v1/files?filename=a.txt", None),
            ("GET", "/api/v1/events?table=notes", None),
            ("POST", "/api/v1/backup", {}),
            ("GET", "/api/v1/backup", None),
            ("POST", "/api/v1/auth/users",
             {"email": "x@example.com", "password": MEMBER_PASSWORD}),
        ]
        for method, path, body in checks:
            status, _, parsed, _ = anon.request(
                method, path, body, use_cookie=False, use_csrf=False)
            self.assertEqual(status, 401, (method, path, parsed))

    def test_csrf_and_origin_protection(self):
        admin, _ = self.setup_admin()
        # No CSRF header.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "t1", "columns": [{"name": "a", "type": "text"}]},
            use_csrf=False)
        self.assertEqual(status, 403, parsed)
        # Wrong CSRF header.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "t1", "columns": [{"name": "a", "type": "text"}]},
            headers={"X-CSRF-Token": "galat-token"}, use_csrf=False)
        self.assertEqual(status, 403, parsed)
        # Correct CSRF but cross-origin Origin header.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "t1", "columns": [{"name": "a", "type": "text"}]},
            headers={"Origin": "http://evil.example.com"})
        self.assertEqual(status, 403, parsed)
        # Correct CSRF, same origin: works.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "t1", "columns": [{"name": "a", "type": "text"}]},
            headers={"Origin": f"http://{self.app.host}:{self.app.port}"})
        self.assertEqual(status, 201, parsed)

    def test_secure_cookie_flags_when_https(self):
        https_cookie = session_cookie_header("tok", secure=True,
                                             max_age=3600)
        self.assertTrue(https_cookie.startswith("__Host-gb_session=tok"))
        self.assertIn("Secure", https_cookie)
        self.assertIn("HttpOnly", https_cookie)
        self.assertIn("SameSite=Lax", https_cookie)
        self.assertIn("Path=/", https_cookie)

    def test_cross_owner_denied_rows_files_and_sse(self):
        admin, _ = self.setup_admin()
        self.make_member_table(admin)
        member = self.make_member(admin)

        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "admin ki note"})
        admin_row = parsed["data"]["row"]["id"]
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "member ki note"})
        self.assertEqual(status, 201, parsed)
        member_row = parsed["data"]["row"]["id"]
        self.assertNotEqual(parsed["data"]["row"]["owner_id"],
                            str(1))  # not admin's id

        # Member sees only own rows; admin row is 404 (not 403) for member.
        status, _, parsed, _ = member.request(
            "GET", "/api/v1/tables/notes/rows")
        self.assertEqual([r["id"] for r in parsed["data"]["rows"]],
                         [member_row])
        for method, body in (("GET", None), ("PATCH", {"title": "hack"}),
                             ("DELETE", None)):
            status, _, parsed, _ = member.request(
                method, f"/api/v1/tables/notes/rows/{admin_row}", body)
            self.assertEqual(status, 404, (method, parsed))

        # Member cannot do admin things.
        for method, path, body in (
                ("POST", "/api/v1/tables",
                 {"name": "t2", "columns": [{"name": "a", "type": "text"}]}),
                ("POST", "/api/v1/backup", {}),
                ("POST", "/api/v1/auth/users",
                 {"email": "y@example.com", "password": MEMBER_PASSWORD}),
                ("PATCH", "/api/v1/tables/notes/permissions",
                 {"read_rule": "public"})):
            status, _, parsed, _ = member.request(method, path, body)
            self.assertEqual(status, 403, (method, path, parsed))

        # Files are owner-scoped both ways.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/files?filename=admin.txt", b"admin file\n",
            raw=True, headers={"Content-Type": "text/plain"})
        admin_file = parsed["data"]["file"]["id"]
        status, _, parsed, _ = member.request(
            "GET", f"/api/v1/files/{admin_file}")
        self.assertEqual(status, 404, parsed)
        status, _, parsed, _ = member.request("GET", "/api/v1/files")
        self.assertEqual(parsed["data"]["files"], [])

        # SSE: member must not receive admin's row event, but gets own.
        conn, resp = self.open_sse(member)
        admin.request("POST", "/api/v1/tables/notes/rows",
                      {"title": "admin secret note"})
        leaked = self.read_sse_until(resp, b"admin secret note", timeout=1.2)
        self.assertNotIn(b"admin secret note", leaked)
        member.request("POST", "/api/v1/tables/notes/rows",
                       {"title": "member apni note"})
        received = self.read_sse_until(resp, b"member apni note")
        self.assertIn(b"member apni note", received)
        conn.close()

    def test_actor_only_from_session_not_client_claims(self):
        admin, _ = self.setup_admin()
        self.make_member_table(admin)
        member = self.make_member(admin)
        # Mass assignment of owner_id is rejected, not honoured.
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/tables/notes/rows",
            {"title": "spoof", "owner_id": "1"})
        self.assertEqual(status, 400, parsed)
        # Spoofed identity headers do not grant admin; since
        # fuzz49 (Task 676) identity-assertion headers are
        # refused typed 400 before any role check.
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/tables",
            {"name": "t3", "columns": [{"name": "a", "type": "text"}]},
            headers={"X-User-Id": "1", "X-Role": "admin",
                     "X-Owner-Id": "1"})
        self.assertEqual(status, 400, parsed)
        self.assertEqual(parsed["error"]["code"], "bad_request")
        # Same refusal on a row write: nothing lands spoofed.
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "spoof2"},
            headers={"X-User-Id": "1", "X-Role": "admin"})
        self.assertEqual(status, 400, parsed)
        # Audit37 Auth L1 (Task 711): X-User-Id alone is now also
        # refused typed 400 (Audit36 set included).
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "spoof3"},
            headers={"X-User-Id": "1"})
        self.assertEqual(status, 400, parsed)
        self.assertEqual(parsed["error"]["code"], "bad_request")
        # Inserted row owner is the member from the session alone.
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "asli owner"})
        self.assertEqual(status, 201, parsed)
        self.assertNotEqual(parsed["data"]["row"]["owner_id"], "1")

    def test_setup_closes_and_logout_revokes(self):
        anon = Client(self.app)
        # Wrong setup token.
        self.app.issue_setup_token_if_needed()
        status, _, parsed, _ = anon.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": "galat"}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 401, parsed)
        admin, _ = self.setup_admin()
        # Setup is closed forever after first admin.
        status, _, parsed, _ = anon.request(
            "POST", "/api/v1/setup",
            {"email": "second@example.com", "password": MEMBER_PASSWORD,
             "setup_token": "kuch-bhi"}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 409, parsed)
        # Wrong password: generic 401.
        status, _, parsed, _ = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": ADMIN_EMAIL, "password": "galat-password-123"},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 401, parsed)
        # Logout revokes the session server-side.
        status, headers, parsed, _ = admin.request(
            "POST", "/api/v1/auth/logout", {})
        self.assertEqual(status, 200, parsed)
        self.assertIn("Max-Age=0", headers["set-cookie"][0])
        status, _, parsed, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401, parsed)

    def test_upload_jail_through_http_and_dashboard(self):
        admin, _ = self.setup_admin()
        # Script content renamed .txt is rejected by magic/content checks.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/files?filename=evil.txt",
            b"<script>alert(1)</script>\n", raw=True,
            headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 400, parsed)
        # Disallowed extension rejected.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/files?filename=evil.html",
            b"<html>hi</html>\n", raw=True,
            headers={"Content-Type": "text/html"})
        self.assertEqual(status, 400, parsed)
        # Dashboard shell + security headers still served.
        anon = Client(self.app)
        status, headers, _, payload = anon.request("GET", "/",
                                                   use_cookie=False)
        self.assertEqual(status, 200)
        self.assertIn(b"GharBase", payload)
        self.assertIn("content-security-policy", headers)
        self.assertEqual(headers["x-content-type-options"], ["nosniff"])

    def test_jobs_enqueue_registered_only(self):
        admin, _ = self.setup_admin()
        # Audit12 L11: cleanup enqueue needs step-up.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/jobs/sessions.cleanup",
            {"admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 202, parsed)
        job_id = parsed["data"]["job_id"]
        # No shell/eval path: unregistered names are refused.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/jobs/os.system", {"cmd": "id"})
        self.assertEqual(status, 400, parsed)
        self.app.jobs.process_due()
        status, _, parsed, _ = admin.request(
            "GET", f"/api/v1/jobs/{job_id}")
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["job"]["status"], "done")


if __name__ == "__main__":
    unittest.main()
