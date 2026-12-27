"""Task 20 tests, updated to the real server contract in Wave 5
Task 35 (cookie+CSRF, raw upload, /events, column:op:JSON filters).
Local mock server (stdlib, ephemeral port); live conformance against
the canonical server lives in ../../conformance/.
Run: python3 -m unittest discover -s tests -v
"""
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gharbase_sdk import (  # noqa: E402
    AuthError, ConflictError, GharBaseClient, MfaRequiredError,
    NetworkError, NotFoundError,
    PermissionDeniedError, ProtocolError, RateLimitError, ServerError,
    ValidationError,
)
from gharbase_sdk.client import _parse_sse  # noqa: E402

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
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _route(self):
        parsed = urllib.parse.urlsplit(self.path)
        path, query = parsed.path, urllib.parse.parse_qs(parsed.query)
        body = self._body() if self.command in ("POST", "PATCH") else b""
        self._record(body)
        authed = ("gb_session=tok123" in (self.headers.get("Cookie") or "")
                  or "gb_session=tok-mfa" in (self.headers.get("Cookie") or ""))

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
            self.gb.rotate_webhook_secret("w1")["signing_secret"],
            "whsec-new")
        self.assertEqual(
            self.gb.test_webhook("w1")["delivery"]["status"], "delivered")
        self.assertTrue(self.gb.delete_webhook("w1")["deleted"])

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


if __name__ == "__main__":
    unittest.main()
