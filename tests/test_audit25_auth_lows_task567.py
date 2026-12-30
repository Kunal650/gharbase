#!/usr/bin/env python3
"""Task 567: Audit25 auth Lows (2).

L1: loadHealthPage (admin health detail) and loadMe (identity
adoption) missed the per-user epoch guard -- a late response after
logout / user switch repopulated cleared state / resurrected the
previous identity over a newer login.
L2: email OTP verify_otp raised raw TypeError on a poisoned
attempts/expires_at/code_hash row inside BEGIN IMMEDIATE and leaked
the transaction, breaking every later issue/verify until restart.

Static + Node stub-DOM (real app.js, fake data only) for L1;
service-level poison rows (fake outbox, temp DB) for L2.
"""
from __future__ import annotations

import json
import re
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from email import policy
from email.parser import BytesParser
from pathlib import Path

from gharbase.email_otp import EmailOtpService, OutboxTransport

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
JS = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")
USER = "user@example.com"


def function_body(name):
    match = re.search(r"function " + name + r"\([^)]*\) \{", JS)
    assert match, name
    start, depth, pos = match.end(), 1, match.end()
    while depth:
        depth += {"{": 1, "}": -1}.get(JS[pos], 0)
        pos += 1
    return JS[start:pos]


class StaticEpochTest(unittest.TestCase):
    def test_health_page_and_loadme_check_epoch(self):
        for name in ("loadHealthPage", "loadMe"):
            body = function_body(name)
            self.assertIn("perUserEpoch()", body, name)
            self.assertIn("perUserStale(epoch)", body, name)
        # Both health fetches + the error path are guarded.
        health = function_body("loadHealthPage")
        self.assertGreaterEqual(health.count("perUserStale(epoch)"), 3)
        self.assertIn("handleErr(e, true)", health)
        # loadMe success AND failure paths are guarded.
        load_me = function_body("loadMe")
        self.assertGreaterEqual(load_me.count("perUserStale(epoch)"), 2)

    def test_epoch_comment_names_admin_health_page_per_user(self):
        self.assertNotIn("Public board/ledger/health state", JS)
        self.assertIn("admin health PAGE detail (loadHealthPage", JS)

    def test_public_liveness_dot_still_unguarded(self):
        # loadHealth is the public status dot only; a logout must
        # not freeze it (contrast loadHealthPage above).
        self.assertNotIn("perUserStale", function_body("loadHealth"))

    def test_textcontent_only(self):
        self.assertNotIn("inner" + "HTML", JS)


STUB = r"""
class El {
  constructor(id) { this.id = id || ""; this.children = [];
    this.value = ""; this.textContent = ""; this.hidden = false;
    this.disabled = false; this.checked = false; this.className = "";
    this.dataset = {}; this.style = {}; this.attrs = {};
    this._listeners = {}; this.options = []; }
  get firstChild() { return this.children[0] || null; }
  get lastChild() { return this.children[this.children.length - 1] || null; }
  appendChild(c) { this.children.push(c); c.parentNode = this; return c; }
  removeChild(c) { this.children = this.children.filter(x => x !== c);
    return c; }
  remove() {}
  addEventListener(t, f) { (this._listeners[t] =
    this._listeners[t] || []).push(f); }
  removeEventListener() {}
  setAttribute(k, v) { this.attrs[k] = v; }
  getAttribute(k) { return this.attrs[k] === undefined ? null
    : this.attrs[k]; }
  removeAttribute(k) { delete this.attrs[k]; }
  querySelectorAll() { return []; }
  querySelector() { return null; }
  focus() {} select() {} click() {} reset() {}
  get offsetParent() { return null; }
}
El.prototype.classList = { toggle() {}, add() {}, remove() {},
  contains() { return false; } };
var els = {};
function getEl(id) { return els[id] || (els[id] = new El(id)); }
var document = { getElementById: getEl,
  createElement: t => new El(t), querySelectorAll: () => [],
  querySelector: () => null, body: new El("body"),
  documentElement: new El("html"), activeElement: null, title: "",
  addEventListener() {}, hidden: false, contains: () => false };
var window = { addEventListener() {}, confirm: () => true,
  setTimeout: setTimeout, clearTimeout: clearTimeout,
  TextEncoder: TextEncoder,
  matchMedia: () => ({ matches: false, addEventListener() {} }) };
var location = { hash: "#/board" };
var localStorage = { getItem: k => k === "gb_onboard_done" ? "1" : "hi",
  setItem() {} };
var navigator = {};
function addEventListener() {}
var pending = [];
function fetch(url) {
  return new Promise(res => pending.push({ url: String(url), res }));
}
"""

SCENARIOS = r"""
function takePending(part) {
  var i = pending.findIndex(p => p.url.indexOf(part) !== -1);
  if (i === -1) throw new Error("no pending fetch for " + part +
    " have " + pending.map(p => p.url).join(","));
  return pending.splice(i, 1)[0];
}
function respond(entry, data) {
  entry.res({ status: 200,
    json: () => Promise.resolve({ ok: true, data: data }) });
}
function respondErr(entry, status) {
  entry.res({ status: status, json: () => Promise.resolve(
    { ok: false, error: { code: "unauthenticated",
      message_en: "no" } }) });
}
function tick() { return new Promise(r => setTimeout(r, 0)); }
async function ticks(n) { for (var i = 0; i < n; i++) await tick(); }
var HEALTH = { status: "ok", version: "9.9.9", uptime_seconds: 60,
  bind: "loopback", disk_low: false,
  jobs: { queued: 1, running: 0, done: 2, dead: 0 },
  audit_events: 3, webhooks: { endpoints: 1 } };
function healthDom() {
  return { last: !!state.lastHealth,
    kids: el("health-stats").children.length,
    verdict: el("health-verdict").textContent };
}
function asAdmin() {
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  renderUser();
}
function logoutClear() { state.user = null; clearAllSecrets(); }
(async function () {
  var out = {};
  /* init: loadMe refuses, liveness ok, board fetch refused */
  respondErr(takePending("/api/v1/auth/me"), 401);
  respond(takePending("/health"), { status: "ok" });
  await ticks(4);
  if (pending.some(p => p.url.indexOf("/api/v1/board") !== -1)) {
    respondErr(takePending("/api/v1/board"), 500);
  }
  await ticks(4);
  pending.length = 0;

  /* 1. late health detail after logout-clear is discarded and
        the reports fetch is never issued */
  asAdmin();
  var p1 = loadHealthPage();
  var h1 = takePending("/health");
  logoutClear(); renderUser();
  out.healthDuringFlight = healthDom();
  respond(h1, HEALTH);
  await p1; await ticks(3);
  out.healthAfterLate = healthDom();
  out.healthReportsIssued = pending.some(
    p => p.url.indexOf("/api/v1/reports") !== -1);
  pending.length = 0;

  /* 2. health first stage lands, reports stage lands after clear */
  asAdmin();
  var p2 = loadHealthPage();
  respond(takePending("/health"), HEALTH);
  await ticks(4);
  out.healthFresh = healthDom();
  var r2 = takePending("/api/v1/reports");
  logoutClear(); renderUser();
  respond(r2, { schedule: { enabled: true, latest: null } });
  await p2; await ticks(3);
  out.healthAfterLateReports = healthDom();
  pending.length = 0;

  /* 3. late health error after clear + member login does not
        clear the member or bounce to #/login */
  asAdmin();
  var p3 = loadHealthPage();
  var h3 = takePending("/health");
  logoutClear();
  state.user = { id: 2, role: "user", email: "b@example.com" };
  state.csrf = "member-csrf"; renderUser();
  location.hash = "#/tables";
  respondErr(h3, 401);
  await p3; await ticks(3);
  out.healthLateError = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash };
  pending.length = 0;

  /* 4. late loadMe success does not resurrect the old identity
        over a newer login */
  logoutClear();
  var p4 = loadMe();
  var m4 = takePending("/api/v1/auth/me");
  afterAuth({ user: { id: 2, role: "user",
    email: "b@example.com" } });
  state.csrf = "member-csrf";
  respond(m4, { user: { id: 1, role: "admin",
    email: "a@example.com" }, csrf_token: "a1" });
  await p4; await ticks(3);
  out.loadMeLateSuccess = { user: state.user && state.user.id,
    role: state.user && state.user.role, csrf: state.csrf,
    label: el("user-label").textContent };
  pending.length = 0;

  /* 5. late loadMe failure does not clear the newer login */
  logoutClear();
  var p5 = loadMe();
  var m5 = takePending("/api/v1/auth/me");
  afterAuth({ user: { id: 2, role: "user",
    email: "b@example.com" } });
  state.csrf = "member-csrf";
  respondErr(m5, 401);
  await p5; await ticks(3);
  out.loadMeLateFailure = { user: state.user && state.user.id,
    csrf: state.csrf, label: el("user-label").textContent };
  pending.length = 0;

  /* 6. fresh loadMe success still adopts; fresh failure clears */
  logoutClear(); renderUser();
  var p6 = loadMe();
  respond(takePending("/api/v1/auth/me"),
    { user: { id: 1, role: "admin", email: "a@example.com" },
      csrf_token: "a1" });
  await p6; await ticks(3);
  out.loadMeFresh = { user: state.user && state.user.id,
    csrf: state.csrf, label: el("user-label").textContent };
  var p7 = loadMe();
  respondErr(takePending("/api/v1/auth/me"), 401);
  await p7; await ticks(3);
  out.loadMeFreshFailure = { user: state.user, csrf: state.csrf };
  console.log(JSON.stringify(out));
  process.exit(0);
})().catch(function (e) {
  console.error(e && e.stack || e); process.exit(1);
});
"""


@unittest.skipUnless(shutil.which("node"), "node not available")
class NodeStubDomTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(
                prefix="gharbase-task567-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def test_late_health_discarded(self):
        self.assertEqual(self.out["healthDuringFlight"]["kids"], 0)
        after = self.out["healthAfterLate"]
        self.assertFalse(after["last"])
        self.assertEqual(after["kids"], 0)
        self.assertEqual(after["verdict"], "")
        self.assertFalse(self.out["healthReportsIssued"])

    def test_fresh_health_renders_then_late_reports_discarded(self):
        fresh = self.out["healthFresh"]
        self.assertTrue(fresh["last"])
        self.assertGreater(fresh["kids"], 0)
        self.assertNotEqual(fresh["verdict"], "")
        after = self.out["healthAfterLateReports"]
        self.assertFalse(after["last"])
        self.assertEqual(after["kids"], 0)
        self.assertEqual(after["verdict"], "")

    def test_late_health_error_keeps_new_user(self):
        self.assertEqual(self.out["healthLateError"],
                         {"user": 2, "csrf": "member-csrf",
                          "hash": "#/tables"})

    def test_late_loadme_success_keeps_new_identity(self):
        self.assertEqual(self.out["loadMeLateSuccess"],
                         {"user": 2, "role": "user",
                          "csrf": "member-csrf",
                          "label": "b@example.com"})

    def test_late_loadme_failure_keeps_new_identity(self):
        self.assertEqual(self.out["loadMeLateFailure"],
                         {"user": 2, "csrf": "member-csrf",
                          "label": "b@example.com"})

    def test_fresh_loadme_still_adopts_and_clears(self):
        self.assertEqual(self.out["loadMeFresh"],
                         {"user": 1, "csrf": "a1",
                          "label": "a@example.com"})
        self.assertEqual(self.out["loadMeFreshFailure"],
                         {"user": None, "csrf": ""})


class FakeClock:
    def __init__(self):
        self.now = 1_700_000_000.0

    def __call__(self):
        return self.now


class OtpPoisonBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.clock = FakeClock()
        self.svc = EmailOtpService(
            self.root / "email.db",
            OutboxTransport(self.root / "outbox"),
            secret="x" * 40, clock=self.clock)
        self.addCleanup(self.svc.close)

    def issued_code(self):
        bodies = []
        for path in sorted((self.root / "outbox").glob("*.eml")):
            msg = BytesParser(policy=policy.default).parsebytes(
                path.read_bytes())
            bodies.append(msg.get_content())
        match = re.search(r"कोड है: (\d{6})", bodies[-1])
        self.assertIsNotNone(match)
        return match.group(1)

    def issue(self, email=USER):
        self.svc.issue_otp("login", email, ip="127.0.0.1")
        return self.issued_code()

    def poison(self, column, value, email=USER):
        conn = sqlite3.connect(self.root / "email.db")
        try:
            conn.execute(
                f"UPDATE otp_codes SET {column}=? WHERE email=?",
                (value, email))
            conn.commit()
        finally:
            conn.close()

    def row(self, email=USER):
        conn = sqlite3.connect(self.root / "email.db")
        conn.row_factory = sqlite3.Row
        try:
            return dict(conn.execute(
                "SELECT * FROM otp_codes WHERE email=? "
                "ORDER BY id DESC LIMIT 1", (email,)).fetchone())
        finally:
            conn.close()


class TestOtpPoisonedRow(OtpPoisonBase):
    def test_poisoned_attempts_fail_closed_no_leak(self):
        for value in ("poison", 2.5, -1, b"\x01\x02"):
            with self.subTest(attempts=value):
                self.setUp()
                code = self.issue()
                self.poison("attempts", value)
                # Correct code refused, no raw TypeError.
                self.assertFalse(
                    self.svc.verify_otp("login", USER, code))
                self.assertFalse(
                    self.svc.verify_otp("login", USER, code))
                # Transaction not leaked: next issue works, and
                # repairing the counter makes the code verify.
                self.issue("other@example.com")
                self.poison("attempts", 0)
                self.assertTrue(
                    self.svc.verify_otp("login", USER, code))
                self.svc.close()
                self.tmp.cleanup()

    def test_poisoned_expires_fail_closed_no_leak(self):
        for value in ("poison", float("inf"), float("-inf"),
                      b"\x01\x02"):
            with self.subTest(expires_at=value):
                self.setUp()
                code = self.issue()
                self.poison("expires_at", value)
                self.assertFalse(
                    self.svc.verify_otp("login", USER, code))
                self.issue("other@example.com")
                self.poison("expires_at", self.clock.now + 600)
                self.assertTrue(
                    self.svc.verify_otp("login", USER, code))
                self.svc.close()
                self.tmp.cleanup()

    def test_poisoned_code_hash_no_match_burns_attempt(self):
        for value in (b"\x00\xff", "é" * 64, "not-a-hash"):
            with self.subTest(code_hash=type(value).__name__):
                self.setUp()
                code = self.issue()
                good_hash = self.row()["code_hash"]
                self.poison("code_hash", value)
                self.assertFalse(
                    self.svc.verify_otp("login", USER, code))
                # Wrong-code path still ran: one attempt burned,
                # transaction committed (not leaked).
                self.assertEqual(self.row()["attempts"], 1)
                self.poison("code_hash", good_hash)
                self.assertTrue(
                    self.svc.verify_otp("login", USER, code))
                self.svc.close()
                self.tmp.cleanup()

    def test_poisoned_or_raising_clock_no_leak(self):
        code = self.issue()
        real_clock = self.svc._clock
        for bad in ("poison", float("nan"), float("inf"), None):
            with self.subTest(clock=bad):
                self.svc._clock = lambda bad=bad: bad
                self.assertFalse(
                    self.svc.verify_otp("login", USER, code))
        def boom():
            raise RuntimeError("clock boom")
        self.svc._clock = boom
        with self.assertRaises(RuntimeError):
            self.svc.verify_otp("login", USER, code)
        # Wrapper rolled back: verify and issue both work again.
        self.svc._clock = real_clock
        self.assertTrue(self.svc.verify_otp("login", USER, code))
        self.issue("other@example.com")

    def test_normal_wrong_then_correct_still_works(self):
        code = self.issue()
        wrong = "000000" if code != "000000" else "111111"
        self.assertFalse(self.svc.verify_otp("login", USER, wrong))
        self.assertEqual(self.row()["attempts"], 1)
        self.assertTrue(self.svc.verify_otp("login", USER, code))
        self.assertFalse(self.svc.verify_otp("login", USER, code))


if __name__ == "__main__":
    unittest.main()
