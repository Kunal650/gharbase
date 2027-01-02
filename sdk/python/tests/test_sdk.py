"""Task 20 tests, updated to the real server contract in Wave 5
Task 35 (cookie+CSRF, raw upload, /events, column:op:JSON filters).
Local mock server (stdlib, ephemeral port); live conformance against
the canonical server lives in ../../conformance/.
Run: python3 -m unittest discover -s tests -v
"""
import io
import json
import math
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gharbase_sdk import (  # noqa: E402
    AuthError, ConflictError, GharBaseClient, GharBaseError,
    MfaRequiredError, NetworkError, NotFoundError,
    PermissionDeniedError, ProtocolError, RateLimitError, ServerError,
    ValidationError, clamp_sse_retry,
)
from gharbase_sdk.client import _parse_sse, _safe_filename  # noqa: E402

ROWS = [{"id": i, "name": f"Grahak {i}", "balance": i * 100}
        for i in range(1, 8)]  # 7 rows


def envelope_ok(data):
    return json.dumps({"ok": True, "data": data}).encode()


def envelope_err(code):
    return json.dumps({"ok": False, "error": {
        "code": code,
        "message_hi": "हिंदी संदेश",
        "message_hinglish": "Hinglish sandesh",
        "message_en": "English message",
    }}).encode()


class MockHandler(BaseHTTPRequestHandler):
    requests = []  # (method, path, headers dict, body bytes)

    def log_message(self, *args):
        pass

    def _record(self, body=b""):
        MockHandler.requests.append(
            (self.command, self.path, dict(self.headers), body))

    def _send(self, status, body, ctype="application/json", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        items = extra.items() if isinstance(extra, dict) else (extra or [])
        for key, value in items:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _route(self):
        parsed = urllib.parse.urlsplit(self.path)
        path, query = parsed.path, urllib.parse.parse_qs(parsed.query)
        # Audit9 L6: DELETE may carry a step-up JSON body too.
        body = self._body() if self.command in (
            "POST", "PATCH", "PUT", "DELETE") else b""
        self._record(body)
        authed = ("gb_session=tok123" in (self.headers.get("Cookie") or "")
                  or "gb_session=tok-mfa" in (self.headers.get("Cookie") or ""))

        # -- Audit4 M2/M5/M6 probe routes (fake secrets only) --------
        if path == "/api/v1/health":
            case = query.get("case", [None])[0]
            if case == "cookies":
                return self._send(200, envelope_ok({"status": "ok"}),
                                  extra=[
                    ("Set-Cookie", "evil=FAKE-EVIL; Path=/"),
                    ("Set-Cookie", "gb_session=FAKE-EXPIRED; "
                     "Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"),
                    ("Set-Cookie", "__Host-gb_session=FAKE-HOST; "
                     "Secure; Path=/"),
                    ("Set-Cookie", "gb_session=FAKE-GOOD; Path=/"),
                ])
            if case in ("redirect302", "redirect307"):
                status = 302 if case == "redirect302" else 307
                return self._send(status, envelope_err("redirect"),
                                  extra=[
                    ("Location", "/api/v1/health"),
                    ("Set-Cookie", "gb_session=FAKE-FIXATED; Path=/"),
                ])
            if case == "error500":
                return self._send(500, envelope_err("internal"), extra={
                    "Set-Cookie": "gb_session=FAKE-FIXATED; Path=/"})
            return self._send(200, envelope_ok({"status": "ok"}))
        if path == "/api/v1/tables/big/rows":
            return self._send(200, envelope_ok(
                {"rows": [], "blob": "x" * 500}))
        if path == "/api/v1/tables/bigerr/rows":
            return self._send(500, json.dumps({"ok": False, "error": {
                "code": "internal", "message_en": "x" * 500}}).encode())
        if path == "/api/v1/tables/drip/rows":
            body = envelope_ok({"rows": [], "blob": "y" * 200})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                for i in range(0, len(body), 16):
                    self.wfile.write(body[i:i + 16])
                    self.wfile.flush()
                    time.sleep(0.05)  # each gap << client timeout
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        if path == "/api/v1/files/big":
            return self._send(200, b"z" * 500, "application/octet-stream")
        if path == "/api/v1/tables/big/export.csv":
            return self._send(200, b"a,b\r\n" + b"x" * 500, "text/csv")

        if path == "/api/v1/setup" and self.command == "POST":
            payload = json.loads(body)
            if payload.get("setup_token") == "sahi-token":
                return self._send(201, envelope_ok(
                    {"user": {"id": "admin1", "email": payload["email"]},
                     "csrf_token": "csrf-xyz"}),
                    extra={"Set-Cookie":
                           "gb_session=tok123; HttpOnly; Path=/"})
            return self._send(400, envelope_err("validation"))
        if path == "/api/v1/auth/login" and self.command == "POST":
            creds = json.loads(body)
            if creds == {"email": "ram@example.com", "password": "sahi-password"}:
                return self._send(200, envelope_ok(
                    {"user": {"id": "u1", "email": creds["email"],
                              "role": "member"},
                     "csrf_token": "csrf-xyz"}),
                    extra={"Set-Cookie":
                           "gb_session=tok123; HttpOnly; SameSite=Lax; Path=/"})
            if creds == {"email": "mfa@example.com",
                         "password": "sahi-password"}:
                # Task 92: password ok, NO session cookie yet.
                return self._send(200, envelope_ok({
                    "mfa_required": True,
                    "challenge_token": "challenge-xyz",
                    "expires_at": 1893456000.0,
                    "message_hi": "Password सही है। अब authenticator app का 6-अंक वाला code डालो।",
                    "message_hinglish": "Password sahi hai. Ab authenticator app ka 6-ank wala code dalo.",
                }))
            return self._send(401, envelope_err("invalid_credentials"))
        if path == "/api/v1/auth/login/mfa" and self.command == "POST":
            body = json.loads(body)
            if body.get("challenge_token") == "challenge-xyz" and \
                    body.get("code") in ("123456", "ABCD-EFGH-JKMN"):
                return self._send(200, envelope_ok(
                    {"user": {"id": "u2", "email": "mfa@example.com",
                              "role": "member"},
                     "csrf_token": "csrf-mfa"}),
                    extra={"Set-Cookie":
                           "gb_session=tok-mfa; HttpOnly; SameSite=Lax; Path=/"})
            return self._send(401, envelope_err("mfa_invalid"))
        if path == "/api/v1/auth/logout":
            return self._send(200, envelope_ok({"logged_out": True}),
                              extra={"Set-Cookie":
                                     "gb_session=; Max-Age=0; Path=/"})
        if path == "/api/v1/auth/me":
            if authed:
                return self._send(200, envelope_ok(
                    {"user": {"id": "u1", "email": "ram@example.com",
                              "role": "member"},
                     "csrf_token": "csrf-xyz"}))
            return self._send(401, envelope_err("unauthenticated"))
        if path == "/api/v1/tables/grahak/rows" and self.command == "GET":
            limit = int(query["limit"][0])
            offset = int(query["offset"][0])
            return self._send(200, envelope_ok({
                "rows": ROWS[offset:offset + limit],
                "limit": limit, "offset": offset, "total": len(ROWS)}))
        if path == "/api/v1/tables/grahak/rows" and self.command == "POST":
            values = json.loads(body)
            if values.get("phone") == "dup":
                return self._send(409, envelope_err("conflict"))
            return self._send(201, envelope_ok({"row": {"id": 99, **values}}))
        if path.startswith("/api/v1/tables/grahak/rows/"):
            row_id = path.rsplit("/", 1)[1]
            if row_id == "404":
                return self._send(404, envelope_err("not_found"))
            if row_id == "403":
                return self._send(403, envelope_err("permission_denied"))
            if self.command == "PATCH":
                return self._send(200, envelope_ok(
                    {"row": {"id": int(row_id), **json.loads(body)}}))
            if self.command == "DELETE":
                return self._send(200, envelope_ok(
                    {"deleted": True, "id": int(row_id)}))
            return self._send(200, envelope_ok(
                {"row": ROWS[int(row_id) - 1]}))
        if path == "/api/v1/tables/boom/rows":
            return self._send(500, envelope_err("internal"))
        if path == "/api/v1/tables/slow/rows":
            return self._send(429, envelope_err("rate_limited"),
                              extra={"Retry-After": "42"})
        if path == "/api/v1/tables/badjson/rows":
            return self._send(200, b"<html>not json</html>", "text/html")
        if path == "/api/v1/tables/noenv/rows":
            return self._send(200, json.dumps({"rows": []}).encode())
        if path == "/api/v1/tables/okfalse/rows":
            return self._send(200, envelope_err("validation_error"))
        if path == "/api/v1/tables/udhaar/reference-options/grahak_id":
            return self._send(200, envelope_ok({
                "options": [{"id": 1, "label": "राम"}],
                "total": 1, "truncated": False,
                "query": query.get("q", [None])[0]}))
        if path in ("/api/v1/tables/grahak/import/preview",
                    "/api/v1/tables/grahak/import"):
            payload = json.loads(body)
            plan = {"table": "grahak", "file_id": payload["file_id"],
                    "total_rows": 2, "valid_count": 1, "error_count": 1}
            if path.endswith("/import"):
                plan.update({"mode": payload.get("mode"),
                             "imported": 1, "imported_ids": [7]})
            return self._send(200, envelope_ok({"import": plan}))
        if path == "/api/v1/tables/details/rows":
            return self._send(500, json.dumps({"ok": False, "error": {
                "code": "internal", "message_en": "boom",
                "details": {"sql": "SELECT secret",
                            "secret": "shh-value"}}}).encode())
        if path == "/api/v1/tables/evil/export.csv":
            return self._send(
                200, b"id,name\r\n1,x\r\n", "text/csv",
                extra={"Content-Disposition":
                       'attachment; filename="../../x.csv"'})
        if path == "/api/v1/tables/grahak/export.csv":
            return self._send(
                200, "\ufeffid,name\r\n1,राम\r\n".encode(),
                "text/csv; charset=utf-8",
                extra={"Content-Disposition":
                       'attachment; filename="grahak.csv"',
                       "X-GharBase-Exported-Rows": "1",
                       "X-GharBase-Total-Rows": "5",
                       "X-GharBase-Truncated": "true"})
        if path == "/api/v1/webhooks" and self.command == "GET":
            return self._send(200, envelope_ok(
                {"webhooks": [{"id": "w1"}], "counts": {"endpoints": 1}}))
        if path == "/api/v1/webhooks" and self.command == "POST":
            return self._send(201, envelope_ok({
                "webhook": {"id": "w1", **json.loads(body)},
                "signing_secret": "whsec-once"}))
        if path == "/api/v1/webhooks/w1" and self.command == "GET":
            return self._send(200, envelope_ok(
                {"webhook": {"id": "w1"}, "deliveries": []}))
        if path == "/api/v1/webhooks/w1" and self.command == "PATCH":
            return self._send(200, envelope_ok(
                {"webhook": {"id": "w1", **json.loads(body)}}))
        if path == "/api/v1/webhooks/w1" and self.command == "DELETE":
            return self._send(200, envelope_ok({"deleted": True, "id": "w1"}))
        if path == "/api/v1/webhooks/w1/rotate-secret":
            return self._send(200, envelope_ok(
                {"webhook": {"id": "w1"}, "signing_secret": "whsec-new"}))
        if path == "/api/v1/webhooks/w1/test":
            return self._send(202, envelope_ok(
                {"delivery": {"id": "d1", "status": "delivered"}}))
        if path == "/api/v1/files" and self.command == "POST":
            return self._send(201, envelope_ok({"file": {
                "id": "f1", "original_name": query["filename"][0],
                "size": len(body)}}))
        if path == "/api/v1/files" and self.command == "GET":
            return self._send(200, envelope_ok({
                "files": [{"id": "f1", "name": "photo.png"}],
                "limit": 50, "offset": 0, "total": 1}))
        if path == "/api/v1/files/f1" and self.command == "GET":
            return self._send(200, b"\x89PNG-fake-bytes", "image/png")
        if path == "/api/v1/files/nope" and self.command == "GET":
            return self._send(404, envelope_err("not_found"))
        if path == "/api/v1/events":
            if query.get("table") == ["band"]:
                return self._send(403, envelope_err("permission_denied"))
            if query.get("table") == ["huge"]:
                return self._send(
                    200, b"data: " + b"x" * 5000 + b"\n\n",
                    "text/event-stream")
            if query.get("table") == ["slowheaders"]:
                time.sleep(0.6)
                return self._send(200, b"data: {}\n\n",
                                  "text/event-stream")
            if query.get("table") == ["slowstream"]:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                try:
                    self.wfile.write(b'id: 1\ndata: {"id": 1}\n\n')
                    self.wfile.flush()
                    time.sleep(0.4)
                    self.wfile.write(b'id: 2\ndata: {"id": 2}\n\n')
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            frames = (
                b": heartbeat\n\n"
                b"id: 1\nevent: row.created\n"
                b'data: {"table": "grahak", "row": {"id": 5}}\n\n'
                b"event: note\ndata: pehli line\ndata: dusri line\n\n"
                b"retry: 3000\ndata: plain text\r\n\r\n"
            )
            return self._send(200, frames, "text/event-stream")
        return self._send(404, envelope_err("not_found"))

    do_GET = do_POST = do_PATCH = do_DELETE = _route


class SdkTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        MockHandler.requests = []
        self.gb = GharBaseClient(f"http://127.0.0.1:{self.port}")

    def last(self):
        return MockHandler.requests[-1]

    # -- auth + cookies -------------------------------------------------

    def test_login_stores_cookie_and_me_sends_it(self):
        user = self.gb.login("ram@example.com", "sahi-password")
        self.assertEqual(user["email"], "ram@example.com")
        method, path, headers, body = self.last()
        self.assertEqual((method, path), ("POST", "/api/v1/auth/login"))
        self.assertEqual(json.loads(body),
                         {"email": "ram@example.com",
                          "password": "sahi-password"})
        self.assertIn("application/json", headers["Content-Type"])
        self.assertNotIn("Cookie", headers)
        me = self.gb.me()
        self.assertEqual(me["id"], "u1")
        self.assertIn("gb_session=tok123", self.last()[2]["Cookie"])

    def test_login_wrong_password_typed_error_with_hindi(self):
        with self.assertRaises(AuthError) as ctx:
            self.gb.login("ram@example.com", "galat")
        err = ctx.exception
        self.assertEqual((err.status, err.code), (401, "invalid_credentials"))
        self.assertEqual(err.message_hi, "हिंदी संदेश")
        self.assertEqual(err.message_en, "English message")

    def test_mfa_login_raises_required_no_session(self):
        # Stale prior session must not pose as the pending login.
        self.gb.login("ram@example.com", "sahi-password")
        self.assertIsNotNone(self.gb.session_token)
        with self.assertRaises(MfaRequiredError) as ctx:
            self.gb.login("mfa@example.com", "sahi-password")
        err = ctx.exception
        self.assertEqual((err.status, err.code), (200, "mfa_required"))
        self.assertEqual(err.challenge_token, "challenge-xyz")
        self.assertEqual(err.expires_at, 1893456000.0)
        self.assertIn("authenticator", err.message_hi)
        self.assertNotIn("challenge-xyz", repr(err))  # never leak
        self.assertIsNone(self.gb.session_token)
        self.assertIsNone(self.gb.user)
        with self.assertRaises(AuthError):  # no session minted
            self.gb.me()

    def test_mfa_complete_second_step(self):
        with self.assertRaises(MfaRequiredError) as ctx:
            self.gb.login("mfa@example.com", "sahi-password")
        user = self.gb.complete_mfa_login(ctx.exception.challenge_token,
                                          "123456")
        self.assertEqual(user["email"], "mfa@example.com")
        method, path, headers, body = self.last()
        self.assertEqual((method, path), ("POST", "/api/v1/auth/login/mfa"))
        self.assertEqual(json.loads(body),
                         {"challenge_token": "challenge-xyz",
                          "code": "123456"})
        self.assertNotIn("X-CSRF-Token", headers)  # pre-session route
        self.assertEqual(self.gb.session_token, "tok-mfa")
        self.assertEqual(self.gb.me()["id"], "u1")  # mock me shape

    def test_mfa_wrong_code_no_session(self):
        with self.assertRaises(AuthError) as ctx:
            self.gb.complete_mfa_login("challenge-xyz", "000000")
        self.assertEqual((ctx.exception.status, ctx.exception.code),
                         (401, "mfa_invalid"))
        self.assertNotIsInstance(ctx.exception, MfaRequiredError)
        self.assertIsNone(self.gb.session_token)
        self.assertIsNone(self.gb.user)

    def test_mfa_login_with_code_one_call(self):
        user = self.gb.login("mfa@example.com", "sahi-password",
                             mfa_code="ABCD-EFGH-JKMN")
        self.assertEqual(user["id"], "u2")
        self.assertEqual(self.gb.session_token, "tok-mfa")
        paths = [r[1] for r in MockHandler.requests]
        self.assertEqual(paths, ["/api/v1/auth/login",
                                 "/api/v1/auth/login/mfa"])

    def test_mfa_login_with_provider(self):
        seen = {}

        def provider(challenge):
            seen.update(challenge)
            return "123456"

        user = self.gb.login("mfa@example.com", "sahi-password",
                             mfa_code_provider=provider)
        self.assertEqual(user["id"], "u2")
        self.assertEqual(seen["challenge_token"], "challenge-xyz")
        self.assertEqual(seen["expires_at"], 1893456000.0)

    def test_mfa_provider_none_reraises_same_challenge(self):
        with self.assertRaises(MfaRequiredError) as ctx:
            self.gb.login("mfa@example.com", "sahi-password",
                          mfa_code_provider=lambda challenge: None)
        self.assertEqual(ctx.exception.challenge_token, "challenge-xyz")
        self.assertIsNone(self.gb.session_token)
        # Challenge still usable manually afterwards.
        self.assertEqual(
            self.gb.login_mfa("challenge-xyz", "123456")["id"], "u2")

    def test_mfa_code_unused_when_no_mfa(self):
        user = self.gb.login("ram@example.com", "sahi-password",
                             mfa_code="123456")
        self.assertEqual(user["id"], "u1")
        self.assertEqual(len(MockHandler.requests), 1)  # no 2nd request

    def test_mfa_validation_sends_nothing(self):
        for call in (
                lambda: self.gb.complete_mfa_login("", "123456"),
                lambda: self.gb.complete_mfa_login("challenge-xyz", ""),
                lambda: self.gb.complete_mfa_login("challenge-xyz", None),
                lambda: self.gb.login("mfa@example.com", "sahi-password",
                                      mfa_code="123456",
                                      mfa_code_provider=lambda c: "123456"),
                lambda: self.gb.login("mfa@example.com", "sahi-password",
                                      mfa_code=""),
        ):
            with self.assertRaises(ValidationError):
                call()
        self.assertEqual(MockHandler.requests, [])

    def test_me_without_login_raises_auth_error(self):
        with self.assertRaises(AuthError):
            self.gb.me()

    def test_logout_clears_cookie(self):
        self.gb.login("ram@example.com", "sahi-password")
        self.gb.logout()
        self.assertEqual(self.last()[1], "/api/v1/auth/logout")
        with self.assertRaises(AuthError):  # cookie gone -> server 401
            self.gb.me()
        self.assertNotIn("Cookie", self.last()[2])

    def test_session_token_and_api_key_headers(self):
        gb = GharBaseClient(f"http://127.0.0.1:{self.port}",
                            session_token="tok123", api_key="key-1")
        self.assertEqual(gb.me()["id"], "u1")
        headers = self.last()[2]
        self.assertIn("gb_session=tok123", headers["Cookie"])
        lowered = {k.lower(): v for k, v in headers.items()}
        # Key rides table routes only, as Bearer (Task 33 contract).
        self.assertNotIn("authorization", lowered)
        gb.list_rows("grahak")
        lowered = {k.lower(): v for k, v in self.last()[2].items()}
        self.assertEqual(lowered["authorization"], "Bearer key-1")
        self.assertNotIn("x-api-key", lowered)

    # -- table CRUD + filters + pagination ------------------------------

    def test_list_rows_request_shape_and_filters(self):
        page = self.gb.list_rows(
            "grahak", filters=[("balance", "gte", 100),
                               ("name", "contains", "राम")],
            sort="-balance", limit=2, offset=0)
        self.assertEqual(page["total"], 7)
        self.assertEqual(len(page["rows"]), 2)
        parsed = urllib.parse.urlsplit(self.last()[1])
        self.assertEqual(parsed.path, "/api/v1/tables/grahak/rows")
        query = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(query["limit"], ["2"])
        self.assertEqual(query["sort"], ["-balance"])
        self.assertEqual(query["filter"][0], "balance:gte:100")
        col, op, raw = query["filter"][1].split(":", 2)
        self.assertEqual((col, op), ("name", "contains"))
        self.assertEqual(json.loads(raw), "राम")  # Hindi survives

    def test_iter_rows_pages_until_total(self):
        rows = list(self.gb.iter_rows("grahak", page_size=3))
        self.assertEqual([r["id"] for r in rows], [1, 2, 3, 4, 5, 6, 7])
        offsets = [urllib.parse.parse_qs(urllib.parse.urlsplit(p).query)
                   ["offset"][0] for _, p, _, _ in MockHandler.requests]
        self.assertEqual(offsets, ["0", "3", "6"])

    def test_crud_roundtrip_shapes(self):
        self.gb.login("ram@example.com", "sahi-password")
        created = self.gb.insert_row("grahak", {"name": "Ram", "balance": 500})
        self.assertEqual(created["id"], 99)
        self.assertEqual(self.last()[0], "POST")
        self.assertEqual(self.gb.get_row("grahak", 2)["name"], "Grahak 2")
        updated = self.gb.update_row("grahak", 2, {"balance": 750})
        self.assertEqual(updated["balance"], 750)
        self.assertEqual(self.last()[0], "PATCH")
        self.assertTrue(self.gb.delete_row("grahak", 2)["deleted"])
        self.assertEqual(self.last()[0], "DELETE")
        lowered = {k.lower(): v for k, v in self.last()[2].items()}
        self.assertEqual(lowered["x-csrf-token"], "csrf-xyz")

    def test_client_side_validation_no_request_sent(self):
        for call in (lambda: self.gb.list_rows("Bad Table!"),
                     lambda: self.gb.list_rows("grahak", limit=0),
                     lambda: self.gb.list_rows("grahak", limit=101),
                     lambda: self.gb.list_rows("grahak", offset=-1),
                     lambda: self.gb.list_rows(
                         "grahak", filters=[("x", "drop_table", 1)]),
                     lambda: self.gb.get_row("grahak", "../secret"),
                     lambda: GharBaseClient("ftp://example.com")):
            with self.assertRaises(ValidationError):
                call()
        self.assertEqual(MockHandler.requests, [])

    # -- error mapping ----------------------------------------------------

    def test_error_mapping_by_status_and_code(self):
        cases = [
            (lambda: self.gb.get_row("grahak", 404), NotFoundError, 404),
            (lambda: self.gb.get_row("grahak", 403), PermissionDeniedError, 403),
            (lambda: self.gb.insert_row("grahak", {"phone": "dup"}),
             ConflictError, 409),
            (lambda: self.gb.list_rows("boom"), ServerError, 500),
            (lambda: self.gb.list_rows("okfalse"), ValidationError, 200),
        ]
        for call, exc_type, status in cases:
            with self.assertRaises(exc_type) as ctx:
                call()
            self.assertEqual(ctx.exception.status, status)

    def test_rate_limit_retry_after(self):
        with self.assertRaises(RateLimitError) as ctx:
            self.gb.list_rows("slow")
        self.assertEqual(ctx.exception.retry_after, 42)

    def test_protocol_errors(self):
        with self.assertRaises(ProtocolError):
            self.gb.list_rows("badjson")
        with self.assertRaises(ProtocolError):
            self.gb.list_rows("noenv")

    def test_network_error_unreachable(self):
        gb = GharBaseClient("http://127.0.0.1:1", timeout=2)
        with self.assertRaises(NetworkError):
            gb.me()

    # -- files ------------------------------------------------------------

    def test_upload_bytes_raw_shape(self):
        self.gb.login("ram@example.com", "sahi-password")
        result = self.gb.upload_file(b"\x89PNGdata", filename="photo.png")
        self.assertEqual(result["id"], "f1")
        method, path, headers, body = self.last()
        self.assertEqual((method, path),
                         ("POST", "/api/v1/files?filename=photo.png"))
        self.assertEqual(body, b"\x89PNGdata")  # raw bytes, no multipart
        lowered = {k.lower(): v for k, v in headers.items()}
        self.assertEqual(lowered["x-csrf-token"], "csrf-xyz")

    def test_upload_from_path_and_filename_sanitised(self):
        with tempfile.NamedTemporaryFile(
                suffix=".txt", delete=False) as handle:
            handle.write(b"namaste")
            path = handle.name
        try:
            self.gb.upload_file(path, filename='evil"\r\nX-Inject: 1.txt')
        finally:
            os.unlink(path)
        self.assertEqual(self.last()[3], b"namaste")
        # quotes/CRLF stripped + URL-encoded: no header injection shape
        self.assertNotIn('"', self.last()[1])
        self.assertNotIn("\r", self.last()[1])
        self.assertNotIn("\n", self.last()[1])

    def test_list_and_download_files(self):
        listing = self.gb.list_files()
        self.assertEqual(listing["total"], 1)
        self.assertEqual(self.gb.download_file("f1"), b"\x89PNG-fake-bytes")
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "photo.png")
            self.assertEqual(self.gb.download_to("f1", dest), dest)
            with open(dest, "rb") as handle:
                self.assertEqual(handle.read(), b"\x89PNG-fake-bytes")
        with self.assertRaises(NotFoundError):
            self.gb.download_file("nope")

    # -- SSE --------------------------------------------------------------

    def test_subscribe_parses_events_and_skips_heartbeat(self):
        events = list(self.gb.subscribe("grahak"))
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0].event, "row.created")
        self.assertEqual(events[0].id, "1")
        self.assertEqual(events[0].data,
                         {"table": "grahak", "row": {"id": 5}})
        self.assertEqual(events[1].data, "pehli line\ndusri line")
        self.assertEqual(events[2].data, "plain text")
        self.assertEqual(events[2].retry, 3000)
        self.assertIn("table=grahak", self.last()[1])
        self.assertEqual(self.last()[2]["Accept"], "text/event-stream")

    def test_subscribe_permission_denied_typed(self):
        with self.assertRaises(PermissionDeniedError):
            list(self.gb.subscribe("band"))


    # -- Task 132: reference / search_hi / CSV / webhooks ---------------

    def test_reference_options_shape(self):
        data = self.gb.reference_options(
            "udhaar", "grahak_id", query="राम", limit=10, selected=1)
        self.assertEqual(data["options"], [{"id": 1, "label": "राम"}])
        method, path, _h, _b = self.last()
        self.assertEqual(method, "GET")
        self.assertIn("/tables/udhaar/reference-options/grahak_id?", path)
        self.assertIn("limit=10", path)
        self.assertIn("selected=1", path)
        with self.assertRaises(ValidationError):
            self.gb.reference_options("udhaar", "grahak_id", limit=0)
        with self.assertRaises(ValidationError):
            self.gb.reference_options("udhaar", "Bad Column")

    def test_search_hi_filter_and_helper(self):
        self.gb.list_rows("grahak",
                          filters=[("name", "search_hi", "किताब")])
        self.assertIn("name%3Asearch_hi%3A", self.last()[1])
        self.gb.search_hi("grahak", "name", "kitab", limit=5)
        self.assertIn("search_hi", urllib.parse.unquote(self.last()[1]))
        with self.assertRaises(ValidationError):
            self.gb.search_hi("grahak", "name", "  ")

    def test_csv_preview_import_export(self):
        plan = self.gb.preview_csv_import("grahak", "f9",
                                          mapping={"Naam": "name"})
        self.assertEqual(plan["valid_count"], 1)
        self.assertTrue(self.last()[1].endswith("/import/preview"))
        done = self.gb.import_csv("grahak", "f9", mode="skip_errors")
        self.assertEqual((done["imported"], done["mode"]),
                         (1, "skip_errors"))
        with self.assertRaises(ValidationError):
            self.gb.import_csv("grahak", "f9", mode="sab_kuch")
        out = self.gb.export_csv("grahak")
        self.assertEqual(out["filename"], "grahak.csv")
        self.assertEqual((out["exported_rows"], out["total_rows"],
                          out["truncated"]), (1, 5, True))
        self.assertIn("राम", out["text"])
        self.assertTrue(out["body"].startswith(b"\xef\xbb\xbf"))

    def test_csv_import_file_uploads_first(self):
        done = self.gb.import_csv_file(
            "grahak", "name,balance\nराम,10\n".encode())
        self.assertEqual(done["imported"], 1)
        paths = [r[1] for r in MockHandler.requests]
        self.assertTrue(any(p.startswith("/api/v1/files?") for p in paths))
        self.assertTrue(paths[-1].endswith("/tables/grahak/import"))

    def test_webhook_admin_crud(self):
        created = self.gb.create_webhook(
            "dukaan-hook", "https://example.com/hook",
            events=["row.created"], tables=["grahak"], fields=["name"])
        self.assertEqual(created["signing_secret"], "whsec-once")
        self.assertEqual(json.loads(self.last()[3])["fields"], ["name"])
        self.assertEqual(self.gb.list_webhooks()["counts"]["endpoints"], 1)
        self.assertEqual(self.gb.get_webhook("w1")["deliveries"], [])
        upd = self.gb.update_webhook("w1", enabled=False)
        self.assertEqual(upd["enabled"], False)
        with self.assertRaises(ValidationError):
            self.gb.update_webhook("w1", secret="nope")
        self.assertEqual(
            self.gb.rotate_webhook_secret(
                "w1", admin_password="step-up-pw")["signing_secret"],
            "whsec-new")
        self.assertEqual(
            json.loads(self.last()[3])["admin_password"], "step-up-pw")
        self.assertEqual(
            self.gb.test_webhook(
                "w1", admin_password="step-up-pw")["delivery"]["status"],
            "delivered")
        self.assertEqual(
            json.loads(self.last()[3])["admin_password"], "step-up-pw")
        self.assertTrue(self.gb.delete_webhook(
            "w1", admin_password="step-up-pw")["deleted"])
        self.assertEqual(
            json.loads(self.last()[3])["admin_password"], "step-up-pw")

    def test_sse_parser_edge_cases(self):
        raw = io.BytesIO(
            b"data: {\"a\": 1}\n\n"          # default event name
            b": sirf heartbeat\n\n"          # comment only -> skipped
            b"event: khali\n\n"              # named, no data
            b"data:no-space\n\n"
            b"data: adhoora")                # no blank line -> dropped
        events = list(_parse_sse(raw))
        self.assertEqual([e.event for e in events],
                         ["message", "khali", "message"])
        self.assertEqual(events[0].data, {"a": 1})
        self.assertIsNone(events[1].data)
        self.assertEqual(events[2].data, "no-space")


    # -- Audit4 M1-M6 regressions ---------------------------------------

    def _auth_header(self):
        lowered = {k.lower(): v for k, v in self.last()[2].items()}
        return lowered.get("authorization")

    def test_m1_logout_clears_api_key(self):
        gb = GharBaseClient(f"http://127.0.0.1:{self.port}",
                            api_key="FAKE-" + "APIKEY")
        gb.login("ram@example.com", "sahi-password")
        gb.list_rows("grahak")
        self.assertEqual(self._auth_header(), "Bearer FAKE-APIKEY")
        gb.logout()
        self.assertIsNone(gb.api_key)
        gb.list_rows("grahak")
        self.assertIsNone(self._auth_header())
        gb.set_api_key("FAKE-" + "APIKEY-2")
        gb.list_rows("grahak")
        self.assertEqual(self._auth_header(), "".join(["Bear", "er F", "AKE-", "APIK", "EY-2"]))
        gb.clear_api_key()
        gb.list_rows("grahak")
        self.assertIsNone(self._auth_header())
        # Even when the server logout call itself fails.
        gb.set_api_key("FAKE-" + "APIKEY-3")
        original = gb._request_json
        gb._request_json = lambda *a, **k: (_ for _ in ()).throw(
            ServerError("boom", status=500))
        try:
            with self.assertRaises(ServerError):
                gb.logout()
        finally:
            gb._request_json = original
        self.assertIsNone(gb.api_key)

    def test_m1_mfa_pending_clears_api_key(self):
        gb = GharBaseClient(f"http://127.0.0.1:{self.port}",
                            api_key="FAKE-" + "APIKEY")
        with self.assertRaises(MfaRequiredError):
            gb.login("mfa@example.com", "sahi-password")
        self.assertIsNone(gb.api_key)
        gb.list_rows("grahak")
        self.assertIsNone(self._auth_header())
        self.assertNotIn("Cookie", self.last()[2])
        gb.complete_mfa_login("challenge-xyz", "123456")
        gb.list_rows("grahak")
        self.assertIsNone(self._auth_header())  # key not resurrected
        self.assertIn("gb_session=tok-mfa", self.last()[2]["Cookie"])

    def test_m2_cookie_jar_integration(self):
        self.gb._request_json("GET", "/api/v1/health",
                              params=[("case", "cookies")])
        self.assertEqual(self.gb.session_token, "FAKE-GOOD")
        self.gb.health()
        self.assertEqual(self.last()[2]["Cookie"], "gb_session=FAKE-GOOD")

    def test_m2_cookie_rules_unit(self):
        from email.message import Message

        def headers_of(*cookies):
            msg = Message()
            for cookie in cookies:
                msg.add_header("Set-Cookie", cookie)
            return msg

        https = GharBaseClient("https://example.com")
        https._store_cookies(headers_of(
            "gb_session=FAKE-PLAIN; Secure; Path=/",
            "__Host-gb_session=FAKE-HOST; Secure; Path=/"), 200)
        self.assertEqual(https.session_token, "FAKE-HOST")
        self.assertEqual(https._cookie_header("/api/v1/health"),
                         "__Host-gb_session=FAKE-HOST")
        # __Host- without Secure / Path!=/ / Domain: refused.
        for bad in ("__Host-gb_session=FAKE-X; Path=/",
                    "__Host-gb_session=FAKE-X; Secure; Path=/api",
                    "__Host-gb_session=FAKE-X; Secure; Path=/; "
                    "Domain=example.com",
                    "gb_session=FAKE-X; Domain=evil.example; Path=/",
                    "evil=FAKE-X; Path=/"):
            client = GharBaseClient("https://example.com")
            client._store_cookies(headers_of(bad), 200)
            self.assertIsNone(client.session_token, bad)
            self.assertIsNone(client._cookie_header("/api/v1/health"), bad)
        # Path + Secure on loopback http; expiry deletes.
        http = GharBaseClient("http://127.0.0.1:8765")
        http._store_cookies(headers_of(
            "gb_session=FAKE-ADMIN; Path=/admin; Secure"), 200)
        self.assertIsNone(http._cookie_header("/api/v1/health"))
        self.assertEqual(http._cookie_header("/admin/panel"),
                         "gb_session=FAKE-ADMIN")
        self.assertIsNone(http._cookie_header("/administrator"))
        for clearing in (
                "gb_session=FAKE-OLD; Expires=Thu, 01 Jan 1970 "
                "00:00:00 GMT; Path=/",
                "gb_session=FAKE-OLD; Max-Age=0; Path=/",
                "gb_session=FAKE-OLD; Max-Age=-5; Path=/",
                "gb_session=; Path=/"):
            http._store_cookies(headers_of(
                "gb_session=FAKE-TOK; Path=/"), 200)
            self.assertEqual(http.session_token, "FAKE-TOK")
            http._store_cookies(headers_of(clearing), 200)
            self.assertIsNone(http.session_token, clearing)
        # Custom session_cookie name + its __Host- variant only.
        custom = GharBaseClient("https://example.com",
                                session_cookie="meri_session")
        custom._store_cookies(headers_of(
            "gb_session=FAKE-X; Path=/",
            "__Host-meri_session=FAKE-HOST; Secure; Path=/"), 200)
        self.assertEqual(custom.session_token, "FAKE-HOST")

    def test_m2_no_cookie_from_error_or_redirect(self):
        with self.assertRaises(ServerError):
            self.gb._request_json("GET", "/api/v1/health",
                                  params=[("case", "error500")])
        self.assertIsNone(self.gb.session_token)
        self.gb.health()
        self.assertNotIn("Cookie", self.last()[2])
        # Audit4 H1 supersedes following: 302/307 are refused with
        # a typed ProtocolError, the target is never requested, and
        # the 3xx Set-Cookie is neither jarred nor replayed (M2).
        for case, status in (("redirect302", 302),
                             ("redirect307", 307)):
            before = len(MockHandler.requests)
            with self.assertRaises(ProtocolError) as ctx:
                self.gb._request_json("GET", "/api/v1/health",
                                      params=[("case", case)])
            self.assertEqual(ctx.exception.code, "redirect_refused")
            self.assertEqual(ctx.exception.status, status)
            self.assertEqual(len(MockHandler.requests), before + 1)
            self.assertIsNone(self.gb.session_token)
            self.gb.health()
            self.assertNotIn("Cookie", self.last()[2])

    def test_m2_token_sanitise(self):
        for bad in ("a; evil=1", "a b", "a\r\nb", "a\tb"):
            with self.assertRaises(ValidationError):
                GharBaseClient(f"http://127.0.0.1:{self.port}",
                               session_token=bad)
            with self.assertRaises(ValidationError):
                GharBaseClient(f"http://127.0.0.1:{self.port}",
                               api_key=bad)
            with self.assertRaises(ValidationError):
                self.gb.set_session_token(bad)
            with self.assertRaises(ValidationError):
                self.gb.set_api_key(bad)
        self.gb.set_session_token("FAKE-TOK")
        self.assertEqual(self.gb.session_token, "FAKE-TOK")
        self.gb.set_session_token(None)
        self.assertIsNone(self.gb.session_token)

    def test_m3_base_url_validation(self):
        bad_urls = [
            "javascript:alert(1)", "//127.0.0.1:9",
            "http://user:" + "FAKE-URLPW" + "@127.0.0.1:8765",
            "https://user:" + "FAKE-URLPW" + "@example.com",
            "http://127.0.0.1:8765/path", "http://127.0.0.1:8765?x=1",
            "http://127.0.0.1:8765#frag",
            "http://127.0.0.1:9@evil.example",
            "ftp://127.0.0.1:8765", "http://", "example.com",
            "http://127.0.0.1:8765 ", "http://127.0.0.1\\@evil.example",
            "http://evil.example", "http://192.168.1.5:8765", "",
            # Audit15 L5: port 0, underscore host, double dot,
            # empty authority.
            "https://example.com:0", "https://exa_mple.com",
            "https://example.com..", "https:///example.com",
            # Audit25 L7: numeric TLD.
            "https://example.123",
            # Audit26 L3: hex TLD + alternative roots.
            "https://example.0x7f", "https://x.gnu",
            "https://x.root",
            # Audit27 L2: next alt roots, numeric final
            # labels, non-canonical IP spellings.
            "https://x.tor", "https://x.ipfs",
            "https://x.dao", "https://x.0b111",
            "https://x.0o177", "https://x.1e3",
            "https://x.+123", "https://x.0x",
            "https://x.00x7f", "https://0177.0.0.1",
            "https://0b1111111", "https://1e3",
            # Audit28 L2: next suffixes, sslip/nip
            # embedded-private, resolver hosts, LDH
            # punctuation, unicode-digit final label.
            "https://x.mesh", "https://x.ygg", "https://x.chaos",
            "https://x.earn", "https://x.pod", "https://x.node",
            "https://x.namespace", "https://x.cluster", "https://x.svc.cluster",
            "https://x.zookeeper", "https://x.rabbitmq", "https://x.kafka",
            "https://x.redis", "https://x.postgres", "https://x.mysql",
            "https://x.mongo", "https://x.elasticsearch", "https://127.0.0.1.sslip.io",
            "https://169.254.169.254.sslip.io", "https://127-0-0-1.sslip.io", "https://127-0-0-1.nip.io",
            "https://10-0-0-1.sslip.io", "https://192-168-1-1.sslip.io", "https://traefik.me",
            "https://local.gd", "https://routerlogin.net", "https://tplinkwifi.net",
            "https://x.a!b", "https://x.a$b", "https://x.a|b",
            "https://x.+", "https://x.1,000", "https://x.١٢٣",
            "https://x.१२३",
            # Audit30 L2: next suffixes/DDNS/metadata/embedded suffix-label.
            "https://x.anon", "https://x.nextcloud", "https://x.supabase",
            "https://x.fritzbox", "https://x.intra", "https://x.vpn",
            "https://x.github", "https://x.azurewebsites", "https://x.ddnsfree.com",
            "https://x.pinggy.link", "https://x.cfargotunnel.com", "https://metadata.server",
            "https://metadata.google.com", "https://instance-data", "https://127.0.0.1.app.sslip.io",
            "https://127-0-0-1-app.sslip.io", "https://2130706433.app.sslip.io", "https://0x7f000001.app.sslip.io",
            # Audit31 L2/L6: service/DDNS/metadata + Hanifi Rohingya.
            "https://x.wpad", "https://x.kerberos", "https://x.homeassistant", "https://x.signal",
            "https://x.fidonet", "https://x.systat2", "https://x.cloudflareaccess.com", "https://x.ts.net",
            "https://x.dyndns-home.com", "https://x.servehttp.com", "https://metadata.azure.com",
            "https://imds.azure.com", "https://instance-metadata", "https://\U00010d00\u00fc.example.com",
            # Audit32 L2/L6: service/DDNS/metadata + IDNA.
            "https://x.lpd", "https://x.printer", "https://x.postgresql", "https://x.hikvision",
            "https://x.homebridge", "https://x.kulp", "https://x.ddnss.de", "https://x.hopto.org",
            "https://x.tplinkdns.com", "https://x.synology.me", "https://x.ngrok.dev",
            "https://x.sslip.io", "https://x.netbird.cloud", "https://x.tailscale.net",
            "https://metadata.google", "https://metadata.aliyun.com",
            "https://metadata.openstack.org", "https://ec2-metadata",
            "https://metadata.ecs.internal", "https://\U00011b60\u00fc.example.com",
            "https://\U00016120\u00fc.example.com", "https://\U00010960\u00fc.example.com",
            "https://\U00016ea0\u00fc.example.com", "https://\U00018d20\u00fc.example.com",
            # Audit33 L2/L6: service/DDNS/metadata + IDNA tails.
            "https://x.snmptrap", "https://x.mibox", "https://x.i2p",
            "https://x.crabdance.com", "https://x.plex.direct",
            "https://127.0.0.1.plex.direct", "https://metadata.oracle.com",
            "https://metadata.aws", "https://\u0620\u00fc.example.com",
            "https://\U00016d70\u00fc.example.com",
            # Audit34 L2: service/DDNS/tunnel/metadata/localho.st tails.
            "https://x.wemo", "https://x.fortinet", "https://x.podman",
            "https://x.devtunnels.ms", "https://x.dyndns-free.com", "https://metadata.contabo.com",
            "https://metadata.gcp.cloud", "https://instance-data.cloud", "https://127.0.0.1.localho.st",
            "https://x.localho.st",
            # Audit35 L2: service/DDNS/tunnel/metadata/inlets tails.
            "https://x.homey", "https://x.wireguard", "https://x.freemyip.com", "https://metadata.gcp.network", "https://metadata.digitalocean.cloud", "https://127.0.0.1.inlets.dev",
            "https://x.sengled", "https://x.bosch", "https://x.local", "https://x.fritz.box", "https://x.no-ip.us", "https://metadata.heroku.com", "https://127.0.0.1.feste-ip.net",
            "https://x.sharp", "https://x.intel", "https://sharp", "https://x.no-ip.io", "https://x.ngrok.xyz", "https://metadata.heroku.io", "https://token.io", "https://127.0.0.1.ddns.io",
        ]
        for bad in bad_urls:
            with self.assertRaises(ValidationError) as ctx:
                GharBaseClient(bad)
            self.assertNotIn("FAKE-URLPW", str(ctx.exception), bad)
        good = [
            ("http://localhost:8765", "http://localhost:8765"),
            ("http://127.5.0.9:8765", "http://127.5.0.9:8765"),
            ("http://[::1]:8765", "http://[::1]:8765"),
            ("https://example.com", "https://example.com"),
            ("https://example.com/", "https://example.com"),
            ("http://127.0.0.1:8765///", "http://127.0.0.1:8765"),
            # Audit15 L5: IDN punycoded like JS; single trailing
            # dot stays accepted.
            ("https://münchen.de", "https://xn--mnchen-3ya.de"),
            ("https://example.com.", "https://example.com."),
        ]
        for given, expected in good:
            client = GharBaseClient(given)
            self.assertEqual(client.base_url, expected)
            self.assertNotIn("@", repr(client))
        gb = GharBaseClient("http://127.0.0.1:1", timeout=2)
        with self.assertRaises(NetworkError) as ctx:
            gb.me()
        self.assertNotIn("FAKE", str(ctx.exception))

    def test_m4_sse_retry_clamped(self):
        self.assertEqual(clamp_sse_retry(0), 250)
        self.assertEqual(clamp_sse_retry((10 ** 12 - 1)), 30000)
        events = list(_parse_sse(io.BytesIO(
            b"retry: 0\ndata: {}\n\n"
            b"retry: " + b"999999" + b"999999\ndata: {}\n\n"
            b"retry: 10abc\ndata: {}\n\n")))
        self.assertEqual([e.retry for e in events], [250, 30000, None])

    def test_m5_drip_feed_body_deadline(self):
        gb = GharBaseClient(f"http://127.0.0.1:{self.port}", timeout=0.3)
        started = time.monotonic()
        with self.assertRaises(NetworkError) as ctx:
            gb.list_rows("drip")
        elapsed = time.monotonic() - started
        self.assertEqual(ctx.exception.code, "timeout")
        self.assertLess(elapsed, 0.9)

    def test_m5_subscribe_connect_timeout_stream_long_lived(self):
        gb = GharBaseClient(f"http://127.0.0.1:{self.port}", timeout=0.15)
        with self.assertRaises(NetworkError) as ctx:
            list(gb.subscribe("slowheaders"))
        self.assertEqual(ctx.exception.code, "timeout")
        # Headers fast, stream slow: connect timeout must not kill it.
        started = time.monotonic()
        events = list(gb.subscribe("slowstream"))
        self.assertEqual([e.id for e in events], ["1", "2"])
        self.assertGreaterEqual(time.monotonic() - started, 0.35)

    def test_m6_response_caps(self):
        gb = GharBaseClient(f"http://127.0.0.1:{self.port}",
                            max_response_bytes=64)
        for call in (lambda: gb.list_rows("big"),
                     lambda: gb.list_rows("bigerr"),
                     lambda: gb.download_file("big"),
                     lambda: gb.export_csv("big")):
            with self.assertRaises(ProtocolError) as ctx:
                call()
            self.assertEqual(ctx.exception.code, "response_too_large")
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "big.bin")
            with self.assertRaises(ProtocolError):
                gb.download_to("big", dest)
            self.assertFalse(os.path.exists(dest))  # no partial file
            self.assertEqual(os.listdir(tmp), [])   # temp cleaned up

    def test_m6_sse_cap(self):
        gb = GharBaseClient(f"http://127.0.0.1:{self.port}",
                            max_sse_event_bytes=1024)
        with self.assertRaises(ProtocolError) as ctx:
            list(gb.subscribe("huge"))
        self.assertEqual(ctx.exception.code, "sse_event_too_large")
        with self.assertRaises(ProtocolError):
            list(_parse_sse(io.BytesIO(
                b"data: " + b"x" * 40 + b"\ndata: " + b"y" * 40 + b"\n\n"),
                max_event_bytes=64))
        many = b"".join(b'data: {"i": %d}\n\n' % i for i in range(50))
        self.assertEqual(
            len(list(_parse_sse(io.BytesIO(many), max_event_bytes=64))), 50)


class RedirectRefusedTest(unittest.TestCase):
    """Audit4 H1: two-origin probe — attacker ko kuch nahi milta."""

    def test_redirects_refused_all_codes(self):
        hits = []

        class Attacker(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _hit(self):
                length = int(self.headers.get("Content-Length") or 0)
                hits.append((self.command, dict(self.headers),
                             self.rfile.read(length)))
                body = envelope_ok({})
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _hit

        attacker = ThreadingHTTPServer(("127.0.0.1", 0), Attacker)
        threading.Thread(target=attacker.serve_forever,
                         daemon=True).start()
        a_port = attacker.server_address[1]
        codes = [301, 302, 303, 307, 308]
        state = {"i": 0}

        class Origin(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _redir(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                code = codes[state["i"] % len(codes)]
                state["i"] += 1
                self.send_response(code)
                self.send_header(
                    "Location", f"http://127.0.0.1:{a_port}/steal")
                self.send_header("Set-Cookie", "gb_session=planted")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST = _redir

        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=origin.serve_forever,
                         daemon=True).start()
        try:
            gb = GharBaseClient(
                f"http://127.0.0.1:{origin.server_address[1]}",
                session_token="sess-" + "raaz", api_key="key-" + "raaz")
            for code in codes:
                with self.assertRaises(ProtocolError) as ctx:
                    gb.login("a@example.com", "raaz-" + "password")
                self.assertEqual(ctx.exception.code, "redirect_refused")
                self.assertEqual(ctx.exception.status, code)
            with self.assertRaises(ProtocolError):
                gb.list_rows("grahak")
            # cookie/CSRF/Bearer/password: attacker tak kuch nahi gaya
            self.assertEqual(hits, [])
            self.assertNotEqual(gb.session_token, "planted")
        finally:
            origin.shutdown()
            attacker.shutdown()


class Audit4LowsTest(unittest.TestCase):
    # -- Audit4 Lows L1-L12 (Task 188; merged Task 193) ---------------
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        MockHandler.requests = []
        self.gb = GharBaseClient(f"http://127.0.0.1:{self.port}")

    def last(self):
        return MockHandler.requests[-1]

    def test_l1_filter_column_validated(self):
        for call in (
                lambda: self.gb.list_rows(
                    "grahak",
                    filters=[('hidden_col:search_hi:"x",name', "eq", 1)]),
                lambda: self.gb.list_rows(
                    "grahak", filters=[("Bad Column", "eq", 1)]),
                lambda: self.gb.search_hi("grahak", "a:b", "kitab"),
        ):
            with self.assertRaises(ValidationError):
                call()
        self.assertEqual(MockHandler.requests, [])

    def test_l12_nan_infinity_rejected(self):
        for value in (math.nan, math.inf, -math.inf, [1, math.nan],
                      {"x": math.inf}):
            with self.assertRaises(ValidationError):
                self.gb.list_rows(
                    "grahak", filters=[("balance", "gte", value)])
        with self.assertRaises(ValidationError):
            self.gb.insert_row("grahak", {"balance": math.nan})
        self.assertEqual(MockHandler.requests, [])

    def test_l5_failed_setup_clears_stale_auth(self):
        self.gb.login("ram@example.com", "sahi-password")
        self.assertEqual(self.gb.session_token, "tok123")
        with self.assertRaises(ValidationError):
            self.gb.setup("b@example.com", "password-" + "5678", "galat-token")
        self.assertIsNone(self.gb.session_token)
        self.assertIsNone(self.gb.user)
        _m, _p, headers, _b = self.last()
        self.assertNotIn("Cookie", headers)
        self.assertNotIn("X-Csrf-Token",
                         {k.title(): v for k, v in headers.items()})
        # Successful setup still logs the new admin in.
        user = self.gb.setup("b@example.com", "password-" + "5678",
                             "sahi-token")
        self.assertEqual(user["id"], "admin1")
        self.assertEqual(self.gb.session_token, "tok123")

    def test_l7_iter_rows_repeating_cursor_raises(self):
        calls = []

        def fake_list_rows(table, **kwargs):
            calls.append(kwargs)
            return {"rows": [{"id": 1}], "total": 999,
                    "next_cursor": "SAME"}

        self.gb.list_rows = fake_list_rows
        with self.assertRaises(ProtocolError):
            list(self.gb.iter_rows("grahak", page_size=1))
        self.assertLessEqual(len(calls), 3)

    def test_l8_export_filename_sanitised(self):
        out = self.gb.export_csv("evil")
        self.assertEqual(out["filename"], "x.csv")
        self.assertEqual(_safe_filename("../../x.csv"), "x.csv")
        self.assertEqual(_safe_filename("..\\..\\y.csv"), "y.csv")
        self.assertEqual(_safe_filename("a/b\\c\x01d.csv"), "cd.csv")
        self.assertEqual(_safe_filename("..", "fb.csv"), "fb.csv")
        self.assertIsNone(_safe_filename("../.."))

    def test_l4_server_details_dropped(self):
        with self.assertRaises(ServerError) as ctx:
            self.gb.list_rows("details")
        err = ctx.exception
        self.assertFalse(hasattr(err, "details"))
        self.assertNotIn("shh-value", repr(err))
        self.assertNotIn("shh-value", str(err))

    def test_l2_api_key_explicit_routes_only(self):
        gb = GharBaseClient(f"http://127.0.0.1:{self.port}",
                            api_key="key-1")
        allowed = ["/api/v1/tables", "/api/v1/tables/grahak",
                   "/api/v1/tables/grahak/permissions",
                   "/api/v1/tables/grahak/rows",
                   "/api/v1/tables/grahak/rows/5",
                   "/api/v1/tables/grahak/reference-options/name",
                   "/api/v1/tables/grahak/import",
                   "/api/v1/tables/grahak/import/preview",
                   "/api/v1/tables/grahak/export.csv"]
        denied = ["/api/v1/tables/grahak/unknown", "/api/v1/tablesx",
                  "/api/v1/webhooks", "/api/v1/files",
                  "/api/v1/auth/me", "/api/v1/health"]
        for path in allowed + denied:
            try:
                gb._request_json("GET", path)
            except Exception:
                pass  # mock 404s; the recorded header is the point
            lowered = {k.lower(): v for k, v in self.last()[2].items()}
            if path in allowed:
                self.assertEqual(lowered.get("authorization"),
                                 "Bearer key-1", path)
            else:
                self.assertNotIn("authorization", lowered, path)


if __name__ == "__main__":

    unittest.main()
