"""Task 293 — step-up 401 must not bounce a logged-in admin to login.

Bug (found Task 271, confirmed Task 280): a wrong step-up
(confirmation) password returns HTTP 401, and the dashboard's
handleErr treated EVERY 401 as "session dead", redirecting to
#/login even though the session was alive.

Fix, both layers:
- Server: in-session password proof failure is now 401 with the
  distinct code "step_up_failed" (StepUpFailed, still an
  InvalidCredentials). Dead session stays 401 "unauthenticated";
  wrong login stays 401 "invalid_credentials".
- Dashboard: handleErr redirects to #/login only for a dead
  session (unauthenticated, or a bare 401 with no error code);
  step_up_failed / invalid_credentials / mfa_invalid show the
  error in place and keep the session state.

Fake data, offline.
Run: python3 -m unittest tests.test_login_bounce_task293 -v
"""
import http.client
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gharbase.app import GharBaseApp
from gharbase.auth import (AuthConfig, InvalidCredentials, StepUpFailed)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
WRONG_PW = "wrong-" + "password-123"
ROOT = Path(__file__).resolve().parent.parent


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        payload = r.read()
        hdrs_out = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return r.status, hdrs_out, parsed


class HttpTest(unittest.TestCase):
    def make_app(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        return app

    def setup_admin(self, app):
        c = Client(app)
        token = app.issue_setup_token_if_needed()
        s, h, p = c.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": token})
        self.assertEqual(s, 201, p)
        c.cookie = h["set-cookie"].split(";")[0]
        c.csrf = p["data"]["csrf_token"]
        return c

    def test_wrong_stepup_is_step_up_failed_and_session_lives(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        payload = {"name": "hook", "url": "https://example.com/hook",
                   "events": ["row.created"],
                   "admin_password": WRONG_PW}
        s, _, p = admin.request("POST", "/api/v1/webhooks", payload)
        self.assertEqual(s, 401, p)
        self.assertEqual(p["error"]["code"], "step_up_failed", p)
        # Honest message: still logged in, in all three languages.
        self.assertIn("logged in", p["error"]["message_en"])
        self.assertIn("login", p["error"]["message_hinglish"])
        self.assertRegex(p["error"]["message_hi"], r"[\u0900-\u097F]")
        self.assertEqual(app.webhooks.list_endpoints(), [])
        # The session really is alive after the refusal.
        s, _, p = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200, p)
        # And the same act with the correct password succeeds.
        payload["admin_password"] = ADMIN_PW
        s, _, p = admin.request("POST", "/api/v1/webhooks", payload)
        self.assertEqual(s, 201, p)

    def test_dead_session_and_wrong_login_keep_their_codes(self):
        app = self.make_app()
        self.setup_admin(app)
        anon = Client(app)
        s, _, p = anon.request("GET", "/api/v1/auth/me")
        self.assertEqual((s, p["error"]["code"]),
                         (401, "unauthenticated"), p)
        s, _, p = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": WRONG_PW})
        self.assertEqual((s, p["error"]["code"]),
                         (401, "invalid_credentials"), p)

    def test_mfa_enrol_wrong_password_is_step_up_failed(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p = admin.request("POST", "/api/v1/auth/mfa/enrol",
                                {"password": WRONG_PW})
        self.assertEqual((s, p["error"]["code"]),
                         (401, "step_up_failed"), p)
        s, _, p = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200, p)

    def test_step_up_failed_is_an_invalid_credentials(self):
        # Existing except-InvalidCredentials callers keep working.
        self.assertTrue(issubclass(StepUpFailed, InvalidCredentials))


class DashboardHandleErrTest(unittest.TestCase):
    """Run the real handleErr/isSessionDead from app.js under node."""

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_redirect_matrix(self):
        js = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
            encoding="utf-8")
        start = js.index("function errorCode(")
        end = js.index("\n}\n", js.index("function handleErr(")) + 3
        harness = """
var state = { user: { email: "a@example.com" }, csrf: "tok" };
var location = { hash: "#/keys" };
var shown = null, cleared = false, rendered = false;
function clearAllSecrets() { cleared = true; }
function renderUser() { rendered = true; }
function showError(m) { shown = m; }
function t(k) { return k; }
""" + js[start:end] + """
function err(status, code) {
  var e = new Error("msg-" + code); e.status = status;
  e.body = code ? { ok: false, error: { code: code } } : null;
  return e;
}
function run(e, redirect) {
  location.hash = "#/keys"; shown = null; cleared = false;
  state.user = { email: "a@example.com" }; state.csrf = "tok";
  handleErr(e, redirect);
  return { hash: location.hash, shown: shown, cleared: cleared,
           user: !!state.user, csrf: state.csrf };
}
var out = {
  stepUp: run(err(401, "step_up_failed"), true),
  invalidCreds: run(err(401, "invalid_credentials"), true),
  mfaInvalid: run(err(401, "mfa_invalid"), true),
  dead: run(err(401, "unauthenticated"), true),
  bare401: run(err(401, null), true),
  deadNoRedirect: run(err(401, "unauthenticated"), false),
  forbidden: run(err(403, "forbidden"), true)
};
console.log(JSON.stringify(out));
"""
        proc = subprocess.run(["node", "-e", harness],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        # In-session proof failures: stay on the page, keep session.
        for name in ("stepUp", "invalidCreds", "mfaInvalid"):
            self.assertEqual(out[name]["hash"], "#/keys", name)
            self.assertTrue(out[name]["user"], name)
            self.assertEqual(out[name]["csrf"], "tok", name)
            self.assertFalse(out[name]["cleared"], name)
            self.assertTrue(out[name]["shown"].startswith("msg-"), name)
        # Dead session: bounce to login and clear local auth state.
        for name in ("dead", "bare401"):
            self.assertEqual(out[name]["hash"], "#/login", name)
            self.assertFalse(out[name]["user"], name)
            self.assertEqual(out[name]["csrf"], "", name)
            self.assertTrue(out[name]["cleared"], name)
            self.assertEqual(out[name]["shown"], "need_login", name)
        # Login form (redirectLogin=false) and non-401 never bounce.
        self.assertEqual(out["deadNoRedirect"]["hash"], "#/keys")
        self.assertEqual(out["forbidden"]["hash"], "#/keys")

    def test_step_up_string_in_all_languages(self):
        js = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
            encoding="utf-8")
        self.assertEqual(js.count('"err_step_up_failed"'), 3)
        self.assertIsNone(re.search(r'err\.status === 401 && redirectLogin',
                                    js))


if __name__ == "__main__":
    unittest.main()
