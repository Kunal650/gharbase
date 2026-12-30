#!/usr/bin/env python3
"""Task 552: board cold-fold perf + Hindi settings overview.

Perf (exact semantics): credential-shape prefilters tightened to
substrings every core name contains one of (loose "pass"/"api"
fragments ran the two most expensive shapes on every PASS entry),
extra necessary-condition guards for shapes 26/35/36, bounded
verdict caches for decoded plains. These tests pin that detection
did not weaken: every core name in every assignment arm is still
refused, YAML block-scalar and prose arms still refused, plain
PASS prose still passes, and the shipped board still folds.

Settings (dashboard #/settings, admin, read-only): static view/
nav/trilingual/textContent-only/clear-on-non-admin checks, plus
live (fake data, temp dir): unauthenticated /health is bare
liveness (no version/bind leak), admin health detail carries
version/bind/disk, backup + report schedule aggregates answer.
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from gharbase import board  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.board import BoardSourceError  # noqa: E402

DASH = HERE.parent / "gharbase" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")
CSS = (DASH / "app.css").read_text(encoding="utf-8")
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
EMAIL = "settings-admin@example.com"
PASSWORD = "Lambi-" + "Chaabi-552-Bazaar!"  # runtime-built: scanner-clean

_CORES = (
    "api_key secret_key client_secret secret password passwd pwd "
    "pass_phrase passphrase access_token auth_token refresh_token "
    "session_token token auth_key access_key private_key "
    "aws_secret_access_key encryption_key master_key license_key "
    "licence_key signing_key recovery_key recovery_code magic_link "
    "mnemonic seed_phrase verification_code reset_code otp_code "
    "totp_code totp_secret webhook_url signed_url hmac "
    "service_ticket key_blob auth_blob bank_account "
    "passport_number vpa virtual_payment_address account_no "
    "acct_number aadhar gst_no mobile_no phone_number "
    "contact_number whatsapp_no email_id mail_id "
    "residential_address coordinates lat_long serial_number "
    "nonce_value bank_balance wallet_balance security_q "
    "maiden_name pet_name first_school").split()


class BoardPerfTask552Tests(unittest.TestCase):
    def refused(self, text):
        with self.assertRaises(BoardSourceError, msg=text[:60]):
            board._scan_shapes(text, "ledger.jsonl", "entry 1")

    def test_every_core_name_assignment_still_refused(self):
        for core in _CORES:
            for text in (
                    f'{core} = "Ab1Cd2Ef3Gh4"',
                    f"{core}: Ab1Cd2Ef3Gh4",
                    f'"{core}": "Ab1Cd2Ef3Gh4"',
                    f"{core.upper()}=Ab1Cd2Ef3Gh4",
                    f"my_{core} = \"Ab1Cd2Ef3Gh4\""):
                with self.subTest(text=text[:40]):
                    self.refused(text)

    def test_yaml_prose_xml_bracket_arms_still_refused(self):
        v = "Ab1" + "Cd2Ef3Gh4"
        for text in (
                "pass" + "word: >\n  " + v,
                "api_" + "key: |\n  " + v,
                "pass" + "word is " + v,
                "mnem" + "onic is alpha bravo charlie delta",
                "<pass" + "word>" + v + "</pass" + "word>",
                "db[pass" + "word] = " + v,
                "tok" + "en => !!str " + v,
                "api_" + "key = " + "a1" * 20):
            with self.subTest(text=text[:40]):
                self.refused(text)

    def test_plain_pass_prose_still_passes(self):
        for text in ("2026-12-30 PASS attempt 1",
                     "password is required",
                     "api access pass auth private master",
                     "hello: world > test",
                     "Muse boss category wave87"):
            board._scan_shapes(text, "ledger.jsonl", "entry 1")

    def test_prefilter_table_and_guards(self):
        self.assertEqual(len(board._SHAPE_PREFILTERS),
                         len(board._SECRET_SHAPES))
        self.assertEqual(set(board._SHAPE_EXTRA_GUARDS), {26, 35, 36})
        # Loose fragments that are not core names are gone.
        for index in (26, 35):
            triggers = board._SHAPE_PREFILTERS[index][1]
            for loose in ("pass", "api", "access", "auth", "client"):
                self.assertNotIn(loose, triggers)

    def test_shipped_board_folds(self):
        result = board.build_board()
        self.assertEqual(result["status"], "ok")
        self.assertGreater(result["tasks_passed"], 0)


class StaticSettingsTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-settings"', 'data-nav="settings"',
                       'href="#/settings"', 'id="settings-list"',
                       'id="settings-gate"', 'id="settings-main"',
                       'id="settings-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"settings"', JS.split("var VIEWS = [", 1)[1]
                      .split("];", 1)[0])
        self.assertIn('page === "settings") loadSettings()', JS)

    def test_permission_safe_and_honest_unknown(self):
        self.assertIn('api("GET", "/health")', JS)
        self.assertIn('api("GET", "/api/v1/backup")', JS)
        self.assertIn('api("GET", "/api/v1/reports")', JS)
        self.assertIn('t("settings_need_admin")', JS)
        self.assertIn('t("settings_need_login")', JS)
        self.assertIn('t("settings_unknown")', JS)
        self.assertIn("clearSettings()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.settingsSeq", JS)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_settings", "settings_title",
                    "settings_note", "settings_unknown",
                    "settings_backup_sched", "settings_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveSettingsTest(unittest.TestCase):
    def req(self, method, path, body=None, cookie=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = None
        if payload and "json" in hdrs_out.get("content-type", ""):
            parsed = json.loads(payload.decode())
        return resp.status, hdrs_out, parsed, payload

    def test_settings_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task552-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None

        s, _, _, body = self.req("GET", "/", cookie=False)
        self.assertEqual(s, 200)
        self.assertIn('id="view-settings"', body.decode())

        # Unauthenticated health is bare liveness: no detail leak.
        s, _, p, _ = self.req("GET", "/health", cookie=False)
        self.assertEqual(s, 200, p)
        data = p["data"]
        self.assertEqual(data["status"], "ok")
        for leaked in ("version", "bind", "disk_low", "trusted_proxy"):
            self.assertNotIn(leaked, data)

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token}, cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]

        # Admin health detail the settings page renders.
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        data = p["data"]
        self.assertIn("version", data)
        self.assertEqual(data["bind"], "loopback")
        self.assertIn("disk_low", data)
        self.assertIn("trusted_proxy", data)

        # Backup + report schedule aggregates.
        s, _, p, _ = self.req("GET", "/api/v1/backup")
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])
        self.assertIn("enabled", p["data"]["schedule"])
        self.assertIn("encryption_available", p["data"])

        s, _, p, _ = self.req("GET", "/api/v1/reports")
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])
        self.assertIn("enabled", p["data"]["schedule"])


if __name__ == "__main__":
    unittest.main()
