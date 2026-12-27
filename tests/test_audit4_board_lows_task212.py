#!/usr/bin/env python3
"""Task 212 slice C: Audit4 board/public-docs Lows L3-L8.

L3 one shared api_anon bucket -> separate per-surface buckets
   (shell / board+docs / health / setup-status / probing), each
   keeping the old 60/min/IP ceiling.
L4 no ETag on public docs -> strong content-hash ETag +
   If-None-Match 304; Cache-Control stays no-store deliberately.
L5 non-allowlisted probing unrated + non-GET docs 404 -> probing
   budget on unknown paths, 405 + Allow on known public paths.
L6 // and %-encoded doc names canonicalised -> refused (400);
   %-encoding outside the public surface is untouched.
L7 markdown inline -> Content-Disposition attachment, fixed name.
L8 board page stale + pre-printed denominator -> 60s refresh while
   visible, fetched-at stamp, dash denominator until load,
   language-switch re-render.

Stdlib only, offline, shipped public/ copied to a temp dir.
"""
import hashlib
import http.client
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.app import GharBaseApp, _PUBLIC_RATE_RULES  # noqa: E402
from gharbase.auth import AuthConfig                      # noqa: E402
from gharbase.rate_limit import Rule                      # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
HUGE = Rule(limit=1_000_000, window_seconds=60)


class BoardLowsCase(unittest.TestCase):
    def make_app(self, rate_rules=None):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task212-")
        self.addCleanup(tmp.cleanup)
        public = Path(tmp.name) / "public"
        shutil.copytree(ROOT / "public", public,
                        ignore=shutil.ignore_patterns("reports"))
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          public_dir=public, rate_rules=rate_rules)
        app.start()
        self.addCleanup(self._shutdown, app)
        return app

    @staticmethod
    def _shutdown(app):
        try:
            app.stop()
        except Exception:
            pass
        try:
            app.close()
        except Exception:
            pass

    def req(self, app, method, path, headers=None, body=None,
            conn=None):
        own = conn is None
        conn = conn or http.client.HTTPConnection(
            app.host, app.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        if own:
            conn.close()
        return resp.status, hdrs, data


class TestL3SeparateBuckets(BoardLowsCase):
    def test_defaults_are_60_per_minute_per_surface(self):
        self.assertEqual(
            set(_PUBLIC_RATE_RULES),
            {"public_shell", "public_board_docs", "public_health",
             "setup_status", "public_probe", "setup_junk"})
        for surface, rule in _PUBLIC_RATE_RULES.items():
            # Task 227: junk setup POSTs get a tighter 30/min bucket.
            expected = 30 if surface == "setup_junk" else 60
            self.assertEqual(
                rule, Rule(limit=expected, window_seconds=60), surface)

    def test_exhausting_one_surface_leaves_the_others_open(self):
        app = self.make_app(rate_rules={
            name: Rule(limit=2, window_seconds=60)
            for name in _PUBLIC_RATE_RULES})
        # Shell: 2 allowed, 3rd limited.
        self.assertEqual(self.req(app, "GET", "/")[0], 200)
        self.assertEqual(self.req(app, "GET", "/static/app.js")[0], 200)
        self.assertEqual(self.req(app, "GET", "/")[0], 429)
        # Health, board+docs and setup-status are NOT locked out.
        self.assertEqual(self.req(app, "GET", "/health")[0], 200)
        self.assertEqual(self.req(app, "GET", "/api/v1/board")[0], 200)
        self.assertEqual(
            self.req(app, "GET", "/public/BOARD.md")[0], 200)
        # Board+docs bucket now spent (board + doc): next doc limited,
        # but health/setup still have their own second slot.
        self.assertEqual(
            self.req(app, "GET", "/public/LEDGER.md")[0], 429)
        self.assertEqual(self.req(app, "GET", "/api/v1/health")[0], 200)
        self.assertEqual(
            self.req(app, "GET", "/api/v1/setup/status")[0], 200)
        self.assertEqual(
            self.req(app, "GET", "/api/v1/setup/status")[0], 200)
        self.assertEqual(
            self.req(app, "GET", "/api/v1/setup/status")[0], 429)
        # Probing junk does not burn a real surface either: the probe
        # bucket is its own (2 here), and health was already spent
        # above on its own merits, not by the probes below.
        self.assertEqual(self.req(app, "GET", "/public/nope.md")[0], 404)
        self.assertEqual(self.req(app, "GET", "/nope")[0], 404)
        self.assertEqual(self.req(app, "GET", "/also-nope")[0], 429)

    def test_legacy_api_anon_override_sets_per_bucket_limit(self):
        # An operator/test api_anon override still caps each public
        # surface, but no longer as one shared ceiling.
        app = self.make_app(rate_rules={
            "api_anon": Rule(limit=1, window_seconds=60)})
        self.assertEqual(self.req(app, "GET", "/health")[0], 200)
        self.assertEqual(self.req(app, "GET", "/")[0], 200)
        self.assertEqual(self.req(app, "GET", "/api/v1/board")[0], 200)
        self.assertEqual(self.req(app, "GET", "/health")[0], 429)


class TestL4L7EtagAndDisposition(BoardLowsCase):
    def setUp(self):
        self.app = self.make_app(rate_rules={"api_anon": HUGE})

    def test_strong_etag_disposition_and_no_store(self):
        status, hdrs, body = self.req(self.app, "GET", "/public/BOARD.md")
        self.assertEqual(status, 200)
        self.assertTrue(body)
        etag = hdrs.get("etag", "")
        self.assertRegex(etag, r'^"[0-9a-f]{64}"$')
        self.assertEqual(
            etag, '"' + hashlib.sha256(body).hexdigest() + '"')
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertEqual(hdrs.get("content-disposition"),
                         'attachment; filename="BOARD.md"')
        self.assertIn("text/markdown", hdrs.get("content-type", ""))

    def test_if_none_match_304_variants(self):
        _, hdrs, body = self.req(self.app, "GET", "/public/LEDGER.md")
        etag = hdrs["etag"]
        for value in (etag, "W/" + etag, '"stale", ' + etag, "*"):
            status, h2, b2 = self.req(
                self.app, "GET", "/public/LEDGER.md",
                headers={"If-None-Match": value})
            self.assertEqual(status, 304, value)
            self.assertEqual(b2, b"")
            self.assertEqual(h2.get("etag"), etag)
            self.assertEqual(h2.get("cache-control"), "no-store")
            # RFC 9110: a 304 Content-Length is the would-be 200 one.
            self.assertEqual(h2.get("content-length"), str(len(body)))
        # Non-matching validator: full body again.
        status, _, b3 = self.req(
            self.app, "GET", "/public/LEDGER.md",
            headers={"If-None-Match": '"0000"'})
        self.assertEqual(status, 200)
        self.assertEqual(b3, body)

    def test_head_carries_etag_and_disposition_no_body(self):
        status, hdrs, body = self.req(self.app, "HEAD",
                                      "/public/OPEN-BOOKS.md")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertRegex(hdrs.get("etag", ""), r'^"[0-9a-f]{64}"$')
        self.assertEqual(hdrs.get("content-disposition"),
                         'attachment; filename="OPEN-BOOKS.md"')
        self.assertGreater(int(hdrs["content-length"]), 0)
        status, _, body = self.req(
            self.app, "HEAD", "/public/OPEN-BOOKS.md",
            headers={"If-None-Match": hdrs["etag"]})
        self.assertEqual((status, body), (304, b""))


class TestL5ProbeBudgetAnd405(BoardLowsCase):
    def test_unknown_paths_spend_probe_budget(self):
        app = self.make_app(rate_rules={
            "api_anon": HUGE,
            "public_probe": Rule(limit=3, window_seconds=60)})
        self.assertEqual(self.req(app, "GET", "/public/secret.md")[0],
                         404)
        self.assertEqual(self.req(app, "GET", "/favicon.ico")[0], 404)
        self.assertEqual(self.req(app, "GET", "/api/v1/nope")[0], 404)
        self.assertEqual(self.req(app, "GET", "/public/other.md")[0],
                         429)
        # A real doc is unaffected by the spent probing budget.
        self.assertEqual(self.req(app, "GET", "/public/BOARD.md")[0],
                         200)

    def test_wrong_method_known_paths_405_allow(self):
        app = self.make_app(rate_rules={"api_anon": HUGE})
        cases = [
            ("POST", "/public/BOARD.md", "GET, HEAD"),
            ("DELETE", "/public/LEDGER.md", "GET, HEAD"),
            ("POST", "/api/v1/board", "GET, HEAD"),
            ("PUT", "/health", "GET, HEAD"),
            ("POST", "/", "GET, HEAD"),
            ("POST", "/static/app.js", "GET, HEAD"),
            ("POST", "/api/v1/setup/status", "GET"),
            ("HEAD", "/api/v1/setup/status", "GET"),
            ("OPTIONS", "/public/BOARD.md", "GET, HEAD"),
            ("OPTIONS", "/api/v1/setup/status", "GET"),
        ]
        for method, path, allow in cases:
            status, hdrs, _ = self.req(app, method, path)
            self.assertEqual(status, 405, (method, path))
            self.assertEqual(hdrs.get("allow"), allow, (method, path))
        # OPTIONS elsewhere keeps the CORS-deny 405 (no Allow invented
        # for routes this slice does not own).
        status, hdrs, _ = self.req(app, "OPTIONS", "/api/v1/tables")
        self.assertEqual(status, 405)
        self.assertNotIn("allow", hdrs)

    def test_405_with_body_keeps_connection_usable(self):
        app = self.make_app(rate_rules={"api_anon": HUGE})
        conn = http.client.HTTPConnection(app.host, app.port, timeout=10)
        try:
            status, _, _ = self.req(
                app, "POST", "/public/BOARD.md", body=b"{}",
                headers={"Content-Type": "application/json"}, conn=conn)
            self.assertEqual(status, 405)
            status, _, _ = self.req(app, "GET", "/health", conn=conn)
            self.assertEqual(status, 200)
        finally:
            conn.close()


class TestL6EncodedShapesRefused(BoardLowsCase):
    def test_encoded_and_double_slash_doc_shapes_400(self):
        app = self.make_app(rate_rules={"api_anon": HUGE})
        for path in ("/public/%4CEDGER.md",      # %4C = L
                     "/public/LEDGER%2Emd",      # %2E = .
                     "/%70ublic/LEDGER.md",      # %70 = p
                     "/public/%2e%2e/LEDGER.md",
                     "//public/LEDGER.md",
                     "/public//LEDGER.md"):
            status, _, body = self.req(app, "GET", path)
            self.assertEqual(status, 400, path)
            self.assertNotIn(b"tasks passed", body.lower())
        # The literal allowlisted path still serves.
        self.assertEqual(self.req(app, "GET", "/public/LEDGER.md")[0],
                         200)

    def test_percent_encoding_outside_public_surface_untouched(self):
        # %-encoded table names are legitimate API input; the refusal
        # is scoped to the public surface. Unauthenticated -> 401,
        # proving the path was routed, not shape-refused.
        app = self.make_app(rate_rules={"api_anon": HUGE})
        status, _, _ = self.req(
            app, "GET", "/api/v1/tables/%E0%A4%A6%E0%A5%81%E0%A4%95"
                        "%E0%A4%BE%E0%A4%A8")
        self.assertEqual(status, 401)


class TestL8BoardPageFreshness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dash = ROOT / "gharbase" / "dashboard"
        cls.html = (dash / "index.html").read_text(encoding="utf-8")
        cls.js = (dash / "app.js").read_text(encoding="utf-8")

    def test_denominator_dashes_until_load(self):
        m = re.search(r'id="tasks-total">([^<]*)<', self.html)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "–")

    def test_periodic_refresh_while_visible(self):
        self.assertIn("var BOARD_REFRESH_MS = 60000;", self.js)
        self.assertIn("setInterval(function () {", self.js)
        self.assertIn('document.visibilityState !== "visible"', self.js)
        self.assertIn('el("view-board").hidden', self.js)
        self.assertIn('"visibilitychange"', self.js)
        # Refresh is armed from loadBoard, once (timer guard).
        self.assertIn("if (boardRefreshTimer !== null) return;", self.js)
        self.assertIn("ensureBoardRefresh();", self.js)

    def test_fetched_at_and_language_rerender(self):
        # String defined in all three languages.
        self.assertEqual(self.js.count('"board_fetched_at":'), 3)
        self.assertIn('t("board_fetched_at")', self.js)
        self.assertIn("state.boardFetchedAt = Date.now();", self.js)
        # applyLang re-renders the last payload in the new language.
        apply = self.js[self.js.index("function applyLang"):]
        apply = apply[:apply.index("\n}\n")]
        self.assertIn("renderBoard(state.lastBoard, "
                      "state.boardFetchedAt)", apply)
        # A failed fetch clears the remembered payload (no resurrection
        # of unconfirmed figures on a language switch).
        self.assertIn("state.lastBoard = null;", self.js)

    def test_js_syntax(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        result = subprocess.run(
            [node, "--check",
             str(ROOT / "gharbase" / "dashboard" / "app.js")],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
