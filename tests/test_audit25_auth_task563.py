#!/usr/bin/env python3
"""Task 563: Audit25 auth M1 -- generation/epoch guard missing on
secret-revealing / downloading mutation handlers in dashboard/app.js.

Task 551 guarded per-user GET loaders + CSRF adoption; a mutation
started before logout / user switch could still land afterwards and
reveal a raw API key / MFA secret / recovery codes / webhook signing
secret into the cleared SPA, auto-click a backup/CSV download, or
(via handleErr on a stale 401) clear a newer user's SPA.

Static: every reveal/download handler segment captures the epoch and
checks perUserStale; api()/restoreApi() mark in-flight-epoch-moved
errors stalePerUser and handleErr drops them.
Node stub-DOM (real app.js, fake data only): each probed race is
replayed -- start act, logout-clear (or clear + new login) during
flight, land the late success/error -- and the secret/download/error
must be discarded; fresh acts still reveal/download, and a fresh
session-dead error still bounces to #/login. Acts that ask for the
admin password first must not even send when the epoch moved while
the dialog was open.

Not claimed here: Audit25 auth L1 (loadHealthPage / loadMe success
paths have no epoch guard -- Lows task). The central stale-error
marking does also drop a stale loadHealthPage *error*; that is a
side effect, not the Low fix.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
JS = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")


def function_body(name):
    match = re.search(r"function " + name + r"\([^)]*\) \{", JS)
    assert match, name
    start, depth, pos = match.end(), 1, match.end()
    while depth:
        depth += {"{": 1, "}": -1}.get(JS[pos], 0)
        pos += 1
    return JS[start:pos]


def segment(start_marker, end_marker):
    return JS.split(start_marker, 1)[1].split(end_marker, 1)[0]


class StaticEpochMutationTest(unittest.TestCase):
    def test_api_marks_stale_errors_and_handleerr_drops_them(self):
        api = function_body("api")
        self.assertIn("err.stalePerUser = true", api)
        self.assertIn("perUserStale(epoch)", api)
        self.assertIn("err.stalePerUser = true",
                      function_body("restoreApi"))
        handle = function_body("handleErr")
        self.assertIn("err.stalePerUser", handle)
        # The drop must precede the session-dead clear/redirect.
        self.assertLess(handle.index("stalePerUser"),
                        handle.index("clearAllSecrets"))

    def test_secret_reveal_handlers_capture_epoch(self):
        segments = {
            "key create": segment('el("create-key-form").addEventListener',
                                  "/* ---------------- jobs"),
            "key rotate": segment('t("confirm_rotate_key")',
                                  't("confirm_revoke_key")'),
            "mfa enrol": segment('el("mfa-enrol-form").addEventListener',
                                 'el("mfa-secret-copy-btn").addEventListener'),
            "mfa confirm": segment('el("mfa-confirm-form").addEventListener',
                                   'el("mfa-recovery-copy-btn").addEventListener'),
            "mfa regen": segment('el("mfa-regen-form").addEventListener',
                                 'el("mfa-disable-form").addEventListener'),
            "webhook create": segment('el("webhook-form").addEventListener',
                                      "export/import wizard"),
            "webhook rotate": segment('t("webhook_confirm_rotate")',
                                      't("webhook_confirm_delete")'),
        }
        for name, seg in segments.items():
            self.assertIn("perUserEpoch()", seg, name)
            self.assertIn("perUserStale(epoch)", seg, name)

    def test_download_handlers_capture_epoch(self):
        self.assertIn("perUserStale(epoch)",
                      function_body("downloadBackup"))
        for name, seg in {
            "csv export": segment('el("csv-export-btn").addEventListener',
                                  "/* ---------------- files"),
            "data export": segment('el("data-export-btn").addEventListener',
                                   'el("data-backup-create-btn").addEventListener'),
        }.items():
            self.assertIn("perUserEpoch()", seg, name)
            self.assertIn("perUserStale(epoch)", seg, name)
            # Guard precedes the auto-click.
            self.assertLess(seg.index("perUserStale(epoch)"),
                            seg.index("link.click()"), name)
        backup = function_body("downloadBackup")
        self.assertLess(backup.index("perUserStale(epoch)"),
                        backup.index("link.click()"))

    def test_asksecret_acts_recheck_before_sending(self):
        # Epoch moved while the password dialog was open: the act
        # must not be sent under the newer session at all.
        for name, seg in {
            "key create": segment('el("create-key-form").addEventListener',
                                  "/* ---------------- jobs"),
            "webhook create": segment('el("webhook-form").addEventListener',
                                      "export/import wizard"),
            "webhook rotate": segment('t("webhook_confirm_rotate")',
                                      't("webhook_confirm_delete")'),
        }.items():
            self.assertIn("perUserStale(epoch)) return", seg, name)
        self.assertIn("perUserStale(epoch)) return",
                      function_body("downloadBackup"))

    def test_reveal_callers_are_the_guarded_handlers(self):
        # reveal* helpers stay dumb; every call site sits in a
        # segment that stale-checks first (pinned above). No new
        # unguarded caller may appear silently.
        self.assertEqual(JS.count("revealRawKey(data)"), 3)
        self.assertEqual(JS.count("revealRecoveryCodes(data)"), 3)
        self.assertEqual(JS.count("revealWebhookSecret(data)"), 2)
        self.assertEqual(JS.count("revealWebhookSecret(result)"), 1)

    def test_textcontent_only(self):
        self.assertNotIn("inner" + "HTML", JS)


STUB = r"""
class El {
  constructor(id) { this.id = id || ""; this.children = [];
    this.value = ""; this.textContent = ""; this.hidden = false;
    this.disabled = false; this.checked = false; this.className = "";
    this.dataset = {}; this.style = {}; this.attrs = {};
    this._listeners = {}; this.options = []; this.clicked = 0; }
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
  focus() {} select() {} reset() {} scrollIntoView() {}
  click() { this.clicked += 1; }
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
var URL = { createObjectURL: () => "blob:fake",
  revokeObjectURL() {} };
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
function hasPending(part) {
  return pending.some(p => p.url.indexOf(part) !== -1);
}
function respond(entry, data) {
  entry.res({ ok: true, status: 200,
    json: () => Promise.resolve({ ok: true, data: data }) });
}
function respondErr(entry, status, code) {
  entry.res({ ok: false, status: status, json: () => Promise.resolve(
    { ok: false, error: { code: code || "unauthenticated",
      message_en: "no" } }) });
}
function respondBlob(entry) {
  entry.res({ ok: true, status: 200,
    headers: { get: () => "3" },
    blob: () => Promise.resolve({ fake: "blob" }),
    json: () => Promise.resolve({ ok: true, data: {} }) });
}
function tick() { return new Promise(r => setTimeout(r, 0)); }
async function ticks(n) { for (var i = 0; i < n; i++) await tick(); }
function submit(id) {
  return el(id)._listeners.submit[0]({ preventDefault: function () {} });
}
function click(id) { return el(id)._listeners.click[0](); }
function answerSecret(value) {
  var dialogs = document.body.children.filter(
    c => c.id === "dialog" && c.children.length);
  var form = dialogs[dialogs.length - 1].children[0];
  form.children[1].value = value;
  form._listeners.submit[0]({ preventDefault: function () {} });
}
function downloadClicks() {
  return document.body.children
    .filter(c => c.id === "a" && c.clicked > 0).length;
}
function asAdmin() {
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  state.csrf = "admin-csrf";
}
function logoutClear() { state.user = null; clearAllSecrets(); }
function asNewUser() {
  state.user = { id: 2, role: "user", email: "b@example.com" };
  state.csrf = "member-csrf"; renderUser();
  location.hash = "#/tables";
  el("error-box").hidden = true; el("error-box").textContent = "";
}

(async function () {
  var out = {};
  respondErr(takePending("/api/v1/auth/me"), 401);
  respond(takePending("/health"), { status: "ok" });
  await ticks(4);
  if (hasPending("/health")) respond(takePending("/health"),
    { status: "ok" });
  if (hasPending("/api/v1/board")) {
    respondErr(takePending("/api/v1/board"), 500, "boom");
  }
  await ticks(4);
  pending.length = 0;

  /* 1. API-key create: late success after logout-clear */
  asAdmin();
  state.chosenScopes = ["read:*"];
  el("key-name").value = "probe"; el("key-rate").value = "60";
  el("key-ttl").value = "30";
  submit("create-key-form"); await ticks(2);
  var keyFetch = takePending("/api/v1/api-keys");
  logoutClear();
  respond(keyFetch, { raw_key: "gbk_FAKE-" + "RAW-KEY-123" });
  await ticks(4);
  out.keyStale = { raw: el("key-raw").value,
    revealHidden: el("key-reveal").hidden, user: state.user,
    loadKeysIssued: hasPending("/api/v1/api-keys") };

  /* 2. API-key create: fresh success still reveals */
  asAdmin();
  state.chosenScopes = ["read:*"];
  el("key-name").value = "probe"; el("key-rate").value = "60";
  el("key-ttl").value = "30";
  submit("create-key-form"); await ticks(2);
  respond(takePending("/api/v1/api-keys"),
    { raw_key: "gbk_FAKE-" + "FRESH-KEY" });
  await ticks(3);
  if (hasPending("/api/v1/tables")) {
    respond(takePending("/api/v1/tables"), []);
  }
  if (hasPending("/api/v1/api-keys")) {
    respond(takePending("/api/v1/api-keys"), []);
  }
  await ticks(3);
  out.keyFresh = { raw: el("key-raw").value,
    revealHidden: el("key-reveal").hidden };

  /* 3. API-key rotate: late success after logout-clear */
  asAdmin();
  renderKeys([{ id: 7, name: "k", prefix: "gbk", scopes: ["read:*"],
    expires_at: Math.floor(Date.now() / 1000) + 86400, rate_limit_per_minute: 60, owner_id: 1 }]);
  var keyItem = el("keys-list").children[0];
  var rotateBtn = keyItem.children.filter(
    c => c.id === "button")[0];
  rotateBtn._listeners.click[0](); await ticks(2);
  var rotateFetch = takePending("/rotate");
  logoutClear();
  el("key-raw").value = ""; el("key-reveal").hidden = true;
  respond(rotateFetch, { raw_key: "gbk_FAKE-" + "ROTATED" });
  await ticks(4);
  out.keyRotateStale = { raw: el("key-raw").value,
    revealHidden: el("key-reveal").hidden };

  /* 4. MFA enrol: late secret after logout-clear */
  asAdmin();
  el("mfa-enrol-password").value = "whatever";
  el("mfa-confirm-form").hidden = true;
  submit("mfa-enrol-form"); await ticks(2);
  var enrolFetch = takePending("/api/v1/auth/mfa/enrol");
  logoutClear();
  respond(enrolFetch, { secret: "FAKE" + "SECRET234567",
    otpauth_uri: "otpauth://totp/fake" });
  await ticks(4);
  out.mfaEnrolStale = { secret: el("mfa-secret").value,
    revealHidden: el("mfa-secret-reveal").hidden,
    confirmHidden: el("mfa-confirm-form").hidden, user: state.user };

  /* 5. MFA enrol: fresh success still reveals */
  asAdmin();
  el("mfa-enrol-password").value = "whatever";
  submit("mfa-enrol-form"); await ticks(2);
  respond(takePending("/api/v1/auth/mfa/enrol"),
    { secret: "FRESH" + "SECRET2345", otpauth_uri: "otpauth://totp/f" });
  await ticks(3);
  if (hasPending("/api/v1/auth/users")) {
    respond(takePending("/api/v1/auth/users"), { users: [] });
  }
  if (hasPending("/api/v1/auth/mfa/status")) {
    respond(takePending("/api/v1/auth/mfa/status"),
      { enabled: false, pending: true });
  }
  await ticks(4);
  if (hasPending("/api/v1/auth/users")) {
    respond(takePending("/api/v1/auth/users"), { users: [] });
  }
  await ticks(3);
  out.mfaEnrolFresh = { secret: el("mfa-secret").value,
    revealHidden: el("mfa-secret-reveal").hidden };

  /* 6. MFA confirm: late recovery codes after logout-clear */
  asAdmin();
  el("mfa-confirm-code").value = "123456";
  el("mfa-confirm-password").value = "whatever";
  el("flash").hidden = true; el("flash").textContent = "";
  submit("mfa-confirm-form"); await ticks(2);
  var confirmFetch = takePending("/api/v1/auth/mfa/confirm");
  logoutClear();
  respond(confirmFetch, { recovery_codes: ["FAKE-CODE-1"] });
  await ticks(4);
  out.mfaConfirmStale = { codes: el("mfa-recovery-codes").value,
    revealHidden: el("mfa-recovery-reveal").hidden,
    flashHidden: el("flash").hidden };

  /* 7. MFA regen: late recovery codes after logout-clear */
  asAdmin();
  el("mfa-regen-password").value = "whatever";
  el("mfa-regen-code").value = "123456";
  submit("mfa-regen-form"); await ticks(2);
  var regenFetch = takePending("/api/v1/auth/mfa/recovery-codes");
  logoutClear();
  respond(regenFetch, { recovery_codes: ["FAKE-CODE-2"] });
  await ticks(4);
  out.mfaRegenStale = { codes: el("mfa-recovery-codes").value,
    revealHidden: el("mfa-recovery-reveal").hidden };

  /* 8. Webhook create: late signing secret after logout-clear */
  asAdmin();
  el("webhook-name").value = "hook";
  el("webhook-url").value = "https://example.com/hook";
  el("webhook-event-created").checked = true;
  submit("webhook-form"); await ticks(2);
  answerSecret("admin-pw"); await ticks(2);
  var hookFetch = takePending("/api/v1/webhooks");
  logoutClear();
  respond(hookFetch, { signing_secret: "FAKE-" + "WEBHOOK-SECRET" });
  await ticks(4);
  out.webhookStale = { raw: el("webhook-secret-raw").value,
    revealHidden: el("webhook-secret-reveal").hidden };

  /* 9. Webhook create: epoch moves while password dialog open ->
        the act is never sent */
  asAdmin();
  el("webhook-name").value = "hook2";
  el("webhook-url").value = "https://example.com/hook2";
  el("webhook-event-created").checked = true;
  submit("webhook-form"); await ticks(2);
  logoutClear(); asNewUser();
  answerSecret("admin-pw"); await ticks(3);
  out.webhookStaleBeforeSend = {
    sent: hasPending("/api/v1/webhooks"),
    user: state.user && state.user.id };

  /* 10. Webhook rotate-secret: late secret after logout-clear */
  asAdmin();
  renderWebhooks({ webhooks: [{ id: 3, name: "h",
      url: "https://example.com/h", events: ["created"],
      tables: [], fields: [], enabled: true }],
    counts: { endpoints: 1, deliveries: {} } });
  var hookItem = el("webhooks-list").children[0];
  var hookButtons = hookItem.children.filter(c => c.id === "button");
  /* edit, disable, test, deliveries, rotate, delete */
  hookButtons[4]._listeners.click[0](); await ticks(2);
  answerSecret("admin-pw"); await ticks(2);
  var hookRotateFetch = takePending("/rotate-secret");
  logoutClear();
  respond(hookRotateFetch, { signing_secret: "FAKE-" + "ROTATED-SECRET" });
  await ticks(4);
  out.webhookRotateStale = { raw: el("webhook-secret-raw").value,
    revealHidden: el("webhook-secret-reveal").hidden };

  /* 11. CSV export (rows page): no auto-download after logout */
  asAdmin();
  state.currentTable = { name: "vault" };
  var clicksBefore = downloadClicks();
  click("csv-export-btn"); await ticks(2);
  var csvFetch = takePending("/export.csv");
  logoutClear();
  el("csv-export-result").textContent = "";
  respondBlob(csvFetch); await ticks(4);
  out.csvStale = { clicks: downloadClicks() - clicksBefore,
    result: el("csv-export-result").textContent, user: state.user };

  /* 12. CSV export fresh still downloads */
  asAdmin();
  state.currentTable = { name: "vault" };
  clicksBefore = downloadClicks();
  click("csv-export-btn"); await ticks(2);
  respondBlob(takePending("/export.csv")); await ticks(4);
  out.csvFresh = { clicks: downloadClicks() - clicksBefore,
    resultSet: el("csv-export-result").textContent.length > 0 };

  /* 13. Data-wizard CSV export: no auto-download after logout */
  asAdmin();
  el("data-table").value = "vault";
  clicksBefore = downloadClicks();
  click("data-export-btn"); await ticks(2);
  var dataCsvFetch = takePending("/export.csv");
  logoutClear();
  el("data-export-result").textContent = "";
  respondBlob(dataCsvFetch); await ticks(4);
  out.dataCsvStale = { clicks: downloadClicks() - clicksBefore,
    result: el("data-export-result").textContent };

  /* 14. Backup download: no auto-download after logout */
  asAdmin();
  clicksBefore = downloadClicks();
  downloadBackup("fake-backup.zip"); await ticks(2);
  answerSecret("admin-pw"); await ticks(2);
  var backupFetch = takePending("/download");
  logoutClear();
  respondBlob(backupFetch); await ticks(4);
  out.backupStale = { clicks: downloadClicks() - clicksBefore,
    user: state.user };

  /* 15. Backup download: epoch moves while dialog open -> no fetch */
  asAdmin();
  downloadBackup("fake-backup.zip"); await ticks(2);
  logoutClear(); asNewUser();
  answerSecret("admin-pw"); await ticks(3);
  out.backupStaleBeforeSend = { sent: hasPending("/download"),
    user: state.user && state.user.id };

  /* 16. Stale mutation error must not clear a newer user's SPA */
  asAdmin();
  click("backup-create-btn"); await ticks(2);
  var mutFetch = takePending("/api/v1/backup");
  logoutClear(); asNewUser();
  respondErr(mutFetch, 401); await ticks(4);
  out.staleError = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash,
    errorHidden: el("error-box").hidden };

  /* 17. Fresh session-dead mutation error still bounces to login */
  asAdmin();
  location.hash = "#/backup";
  click("backup-create-btn"); await ticks(2);
  respondErr(takePending("/api/v1/backup"), 401); await ticks(4);
  out.freshError = { user: state.user, hash: location.hash,
    errorHidden: el("error-box").hidden };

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
                prefix="gharbase-task563-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def test_key_create_stale_discarded_fresh_reveals(self):
        stale = self.out["keyStale"]
        self.assertEqual(stale["raw"], "")
        self.assertTrue(stale["revealHidden"])
        self.assertIsNone(stale["user"])
        self.assertFalse(stale["loadKeysIssued"])
        self.assertEqual(self.out["keyFresh"]["raw"],
                         "gbk_FAKE-FRESH-KEY")
        self.assertFalse(self.out["keyFresh"]["revealHidden"])

    def test_key_rotate_stale_discarded(self):
        self.assertEqual(self.out["keyRotateStale"]["raw"], "")
        self.assertTrue(self.out["keyRotateStale"]["revealHidden"])

    def test_mfa_enrol_stale_discarded_fresh_reveals(self):
        stale = self.out["mfaEnrolStale"]
        self.assertEqual(stale["secret"], "")
        self.assertTrue(stale["revealHidden"])
        self.assertTrue(stale["confirmHidden"])
        self.assertIsNone(stale["user"])
        self.assertEqual(self.out["mfaEnrolFresh"]["secret"],
                         "FRESHSECRET2345")
        self.assertFalse(self.out["mfaEnrolFresh"]["revealHidden"])

    def test_mfa_recovery_codes_stale_discarded(self):
        for key in ("mfaConfirmStale", "mfaRegenStale"):
            self.assertEqual(self.out[key]["codes"], "", key)
            self.assertTrue(self.out[key]["revealHidden"], key)
        self.assertTrue(self.out["mfaConfirmStale"]["flashHidden"])

    def test_webhook_secret_stale_discarded(self):
        for key in ("webhookStale", "webhookRotateStale"):
            self.assertEqual(self.out[key]["raw"], "", key)
            self.assertTrue(self.out[key]["revealHidden"], key)

    def test_stale_before_send_never_sends(self):
        self.assertFalse(self.out["webhookStaleBeforeSend"]["sent"])
        self.assertEqual(self.out["webhookStaleBeforeSend"]["user"], 2)
        self.assertFalse(self.out["backupStaleBeforeSend"]["sent"])
        self.assertEqual(self.out["backupStaleBeforeSend"]["user"], 2)

    def test_downloads_stale_discarded_fresh_downloads(self):
        self.assertEqual(self.out["csvStale"]["clicks"], 0)
        self.assertEqual(self.out["csvStale"]["result"], "")
        self.assertIsNone(self.out["csvStale"]["user"])
        self.assertEqual(self.out["csvFresh"]["clicks"], 1)
        self.assertTrue(self.out["csvFresh"]["resultSet"])
        self.assertEqual(self.out["dataCsvStale"]["clicks"], 0)
        self.assertEqual(self.out["dataCsvStale"]["result"], "")
        self.assertEqual(self.out["backupStale"]["clicks"], 0)
        self.assertIsNone(self.out["backupStale"]["user"])

    def test_stale_mutation_error_keeps_new_user(self):
        stale = self.out["staleError"]
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["csrf"], "member-csrf")
        self.assertEqual(stale["hash"], "#/tables")
        self.assertTrue(stale["errorHidden"])

    def test_fresh_session_dead_error_still_bounces(self):
        fresh = self.out["freshError"]
        self.assertIsNone(fresh["user"])
        self.assertEqual(fresh["hash"], "#/login")
        self.assertFalse(fresh["errorHidden"])


if __name__ == "__main__":
    unittest.main()
