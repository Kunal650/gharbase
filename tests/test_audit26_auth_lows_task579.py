#!/usr/bin/env python3
"""Task 579: Audit26 auth Lows L1-L6.

L1 identity-rotating stale successes (login / MFA-login / setup
   overwriting a newer SPA identity; stale logout / logout-all /
   change-password / MFA self-reset clearing the new user) now
   capture epoch + user id (captureIdentityAct) and drop stale
   completions whole, CSRF adoption included. The Set-Cookie
   caveat stands: JS cannot retract a cookie, but SPA identity,
   CSRF and hash no longer follow it.
L2 stale non-secret mutation completions (restore-verify
   summary + verifiedKey, backup-create x4 skipped filenames,
   deactivate/activate email flash, incl. epoch re-check after
   askSecret) are epoch-captured and discarded stale.
L3 per-user clear resets the retained inventory: dynamic select
   options (key-scope-table back to all-tables only,
   rows-search-column / data-table / data-backup-select empty),
   start link/note, jobs registered/zombie warning,
   backup-schedule + key form defaults, create-table column
   draft, flash/error banners.
L4 open askSecret dialogs are tracked and cancelled (typed
   password cleared, promise resolves null) by clearAllSecrets.
L5 GET export audit rows (CSV, JSON, audit export; denied rows
   too) route through audit_event_surviving_restore, so an
   export during restore staging is queued to survive the swap.
   export_json takes an audit_hook for its own row: exactly one
   row, still inside the exported blob.
L6 admin-act user-id and jobs GET id path segments must be
   canonical (_plain_id_segment over _plain_non_negative_int):
   +2, " 2", Devanagari digit and 02 aliases answer typed 404;
   legit ids keep working.

Stub-DOM replays the Audit26 probe3 scenarios against real
app.js (fake data only); live tests use loopback + temp dirs.
Not claimed: Audit26 Mediums (Task 575, parallel branch --
CSV/wizard/starter-pack epoch guards are not in this slice).
"""
from __future__ import annotations

import http.client
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402

JS = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")
APP_PY = (ROOT / "gharbase" / "app.py").read_text(encoding="utf-8")
AUDIT_PY = (ROOT / "gharbase" / "audit_log.py").read_text(
    encoding="utf-8")


def function_body(name, source=JS):
    match = re.search(r"function " + name + r"\([^)]*\) \{", source)
    assert match, name
    start, depth, pos = match.end(), 1, match.end()
    while depth:
        depth += {"{": 1, "}": -1}.get(source[pos], 0)
        pos += 1
    return source[start:pos]


def segment(start_marker, end_marker):
    return JS.split(start_marker, 1)[1].split(end_marker, 1)[0]


class StaticAuthLowsTest(unittest.TestCase):
    def test_l1_identity_acts_capture_and_drop_stale(self):
        self.assertIn("function captureIdentityAct()", JS)
        api = function_body("api")
        self.assertIn("stillCurrent", api)
        # CSRF adoption and stale-error marking both consult it.
        self.assertIn("(!stillCurrent || stillCurrent())", api)
        self.assertIn("err.stalePerUser = true", api)
        for name, seg in {
            "login": segment('el("login-form").addEventListener',
                             "function renderMfaLoginExpiry"),
            "mfa login": segment(
                'el("mfa-login-form").addEventListener',
                'el("setup-form").addEventListener'),
            "setup": segment('el("setup-form").addEventListener',
                             'el("logout-btn").addEventListener'),
            "logout": segment('el("logout-btn").addEventListener',
                              "first-run onboarding"),
            "change-password": segment(
                'el("change-password-form").addEventListener',
                'el("logout-all-btn").addEventListener'),
            "logout-all": segment(
                'el("logout-all-btn").addEventListener',
                "function renderUsers"),
        }.items():
            self.assertIn("captureIdentityAct()", seg, name)
            self.assertIn("if (!stillCurrent()) return", seg, name)
        mfa_reset = segment("function renderMfaUsers",
                            "function loadAccount")
        self.assertIn("perUserEpoch()", mfa_reset)
        self.assertIn("perUserStale(epoch)", mfa_reset)

    def test_l2_mutation_completions_epoch_guarded(self):
        for name, seg in {
            "restore verify": segment(
                'el("restore-verify-btn").addEventListener',
                'el("restore-btn").addEventListener'),
            "backup create": segment(
                'el("backup-create-btn").addEventListener',
                "/* ---------------- API keys"),
            "enc backup create": segment(
                'el("enc-backup-create-btn").addEventListener',
                "account security"),
            "start backup create": segment(
                'el("start-backup-btn").addEventListener',
                'el("start-done-btn").addEventListener'),
            "data backup create": segment(
                'el("data-backup-create-btn").addEventListener',
                'el("data-backup-download-btn").addEventListener'),
            "deactivate/activate": segment(
                "function renderUsers", "function loadUsers"),
        }.items():
            self.assertIn("perUserEpoch()", seg, name)
            self.assertIn("perUserStale(epoch)", seg, name)
        # Deactivate/activate re-check after askSecret (never send
        # stale), like the Task 563 step-up acts.
        users = segment("function renderUsers", "function loadUsers")
        self.assertEqual(
            users.count("if (!pw || perUserStale(epoch)) return"), 2)

    def test_l3_clear_inventory(self):
        clear = function_body("clearPerUserState")
        for ident in ("key-scope-table", "rows-search-column",
                      "data-table", "data-backup-select",
                      "start-first-table-link", "start-backup-note",
                      "start-created", "jobs-registered",
                      "jobs-zombie-warning", "sched-enabled",
                      "sched-cadence", "sched-weekday", "sched-time",
                      "sched-retention", "key-scope-action",
                      "key-ttl", "key-ttl-never-warning", "key-rate",
                      "column-rows", "flash", "error-box",
                      "rows-search-mode", "csv-mode", "data-mode"):
            self.assertIn('"%s"' % ident, clear, ident)
        # Defaults match index.html.
        for default in ('"02:30"', '"7"', '"600"', '"365"',
                        '"daily"', '"read"', '"search"',
                        '"all_or_nothing"', '"#/tables"'):
            self.assertIn(default, clear, default)
        self.assertIn("addColumnRow()", clear)
        self.assertIn("scope_all_tables", clear)

    def test_l4_asksecret_tracked_and_cancelled_on_clear(self):
        self.assertIn("openAskSecrets", JS)
        self.assertIn("cancelOpenAskSecrets()",
                      function_body("clearAllSecrets"))
        ask = function_body("askSecret")
        self.assertIn("openAskSecrets.push(cancelSelf)", ask)
        self.assertIn("openAskSecrets.splice", ask)

    def test_l5_export_audit_surviving(self):
        # No plain data.export audit_event left in app.py.
        self.assertNotIn('audit_event(user["email"], "data.export"',
                         APP_PY)
        self.assertNotIn('audit_event(state["user"]["email"]',
                         APP_PY)
        surviving = re.findall(
            r"audit_event_surviving_restore\(\s*"
            r"(?:user\[.email.\]|state\[.user.\]\[.email.\]), "
            r"\"data\.export\"", APP_PY)
        # JSON x5 (describe/paging/send denied, success,
        # incomplete) + CSV x3 (render/send denied, final).
        self.assertEqual(len(surviving), 8)
        self.assertIn("audit_hook=app.audit_event_surviving_restore",
                      APP_PY)
        self.assertIn("audit_hook", AUDIT_PY)

    def test_l6_canonical_id_segments(self):
        self.assertIsNone(re.search(r"(?<![A-Za-z_])int\(rest\[",
                                    APP_PY))
        self.assertEqual(APP_PY.count("_plain_id_segment(rest["), 3)
        self.assertIn("def _plain_id_segment", APP_PY)
        self.assertIn("_plain_non_negative_int(raw)", APP_PY)

    def test_textcontent_only(self):
        self.assertNotIn("inner" + "HTML", JS)


STUB = r"""
class El {
  constructor(id) { this.id = id || ""; this.children = [];
    this.value = ""; this.textContent = ""; this.hidden = false;
    this.disabled = false; this.checked = false; this.className = "";
    this.dataset = {}; this.style = {}; this.attrs = {};
    this._listeners = {}; this.options = []; this.clicked = 0;
    this.files = []; this.removed = false;
    this.classList = { toggle() {}, add() {}, remove() {},
      contains() { return false; } }; }
  get firstChild() { return this.children[0] || null; }
  get lastChild() { return this.children[this.children.length - 1] || null; }
  appendChild(c) { this.children.push(c); c.parentNode = this; return c; }
  removeChild(c) { this.children = this.children.filter(x => x !== c);
    return c; }
  remove() { this.removed = true; }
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
function tick() { return new Promise(r => setTimeout(r, 0)); }
async function ticks(n) { for (var i = 0; i < n; i++) await tick(); }
function submit(id) {
  return el(id)._listeners.submit[0]({ preventDefault: function () {} });
}
function click(id) { return el(id)._listeners.click[0](); }
function answerSecret(value) {
  var dialogs = document.body.children.filter(
    c => c.id === "dialog" && c.children.length && !c.removed);
  var form = dialogs[dialogs.length - 1].children[0];
  form.children[1].value = value;
  form._listeners.submit[0]({ preventDefault: function () {} });
}
function asAdmin() {
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  state.csrf = "admin-csrf"; renderUser();
}
function logoutClear() {
  state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
}
function asNewUser() {
  state.user = { id: 2, role: "user", email: "b@example.com" };
  state.csrf = "member-csrf"; renderUser();
  location.hash = "#/tables";
}
function resetFlash() {
  el("flash").hidden = true; el("flash").textContent = "";
  el("error-box").hidden = true; el("error-box").textContent = "";
}
var SKIPPED = { backup: { skipped_changed_during_backup:
  ["raaz-file.txt"], skipped_changed_count: 1 } };

(async function () {
  var out = {};
  respondErr(takePending("/api/v1/auth/me"), 401);
  if (hasPending("/health")) respond(takePending("/health"),
    { status: "ok" });
  await ticks(4);
  if (hasPending("/api/v1/board")) {
    respondErr(takePending("/api/v1/board"), 500, "boom");
  }
  if (hasPending("/health")) respond(takePending("/health"),
    { status: "ok" });
  await ticks(4);
  pending.length = 0;

  /* L1: stale login must not overwrite the new user's identity */
  logoutClear();
  el("login-email").value = "a@example.com";
  el("login-password").value = "pw";
  submit("login-form"); await ticks(2);
  var li = takePending("/auth/login");
  asNewUser();
  respond(li, { user: { id: 1, role: "admin",
      email: "a@example.com" }, csrf_token: "admin-" + "csrf-2" });
  await ticks(4);
  out.loginStale = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash };

  /* L1: fresh login still adopts identity + CSRF */
  logoutClear();
  el("login-email").value = "a@example.com";
  el("login-password").value = "pw";
  submit("login-form"); await ticks(2);
  respond(takePending("/auth/login"),
    { user: { id: 1, role: "admin", email: "a@example.com" },
      csrf_token: "fresh-" + "csrf" });
  await ticks(4);
  out.loginFresh = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash,
    passwordCleared: el("login-password").value === "" };

  /* L1: stale MFA login dropped */
  logoutClear();
  state.mfaChallenge = "challenge-1";
  el("mfa-login-code").value = "123456";
  submit("mfa-login-form"); await ticks(2);
  var ml = takePending("/auth/login/mfa");
  asNewUser();
  respond(ml, { user: { id: 1, role: "admin",
      email: "a@example.com" }, csrf_token: "admin-" + "csrf-3" });
  await ticks(4);
  out.mfaLoginStale = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash };

  /* L1: stale setup dropped */
  logoutClear();
  el("setup-email").value = "a@example.com";
  el("setup-password").value = "pw-long-enough";
  el("setup-token").value = "tok";
  submit("setup-form"); await ticks(2);
  var su = takePending("/api/v1/setup");
  asNewUser();
  respond(su, { user: { id: 1, role: "admin",
      email: "a@example.com" }, csrf_token: "admin-" + "csrf-4" });
  await ticks(4);
  out.setupStale = { user: state.user && state.user.id,
    csrf: state.csrf };

  /* L1: stale logout must not clear the new user */
  asAdmin();
  click("logout-btn"); await ticks(2);
  var lo = takePending("/auth/logout");
  logoutClear(); asNewUser(); resetFlash();
  respond(lo, {}); await ticks(4);
  out.logoutStale = { user: state.user && state.user.id,
    hash: location.hash, flashHidden: el("flash").hidden };

  /* L1: fresh logout still clears + flashes after the clear */
  asAdmin(); location.hash = "#/tables";
  click("logout-btn"); await ticks(2);
  respond(takePending("/auth/logout"), {}); await ticks(4);
  out.logoutFresh = { user: state.user, hash: location.hash,
    flashHidden: el("flash").hidden,
    flashSet: el("flash").textContent.length > 0 };

  /* L1: stale change-password login_required keeps new user */
  asAdmin();
  el("current-password").value = "old";
  el("new-password").value = "newpw1";
  el("new-password-again").value = "newpw1";
  submit("change-password-form"); await ticks(2);
  var cp = takePending("/auth/change-password");
  logoutClear(); asNewUser();
  respond(cp, { login_required: true }); await ticks(4);
  out.changePwStale = { user: state.user && state.user.id,
    hash: location.hash };

  /* L1: fresh change-password login_required still logs out */
  asAdmin();
  el("current-password").value = "old";
  el("new-password").value = "newpw1";
  el("new-password-again").value = "newpw1";
  submit("change-password-form"); await ticks(2);
  respond(takePending("/auth/change-password"),
    { login_required: true }); await ticks(4);
  out.changePwFresh = { user: state.user, hash: location.hash };

  /* L1: stale MFA self-reset keeps new user */
  asAdmin();
  state.mfaUsers = [{ id: 1, email: "a@example.com", role: "admin" }];
  renderMfaUsers();
  var resetBtn = el("mfa-users-list").children[0].children
    .filter(c => c.id === "button")[0];
  resetBtn._listeners.click[0](); await ticks(2);
  answerSecret("admin-pw"); await ticks(2);
  answerSecret("123456"); await ticks(3);
  var rm = takePending("/reset-mfa");
  logoutClear(); asNewUser();
  respond(rm, { mfa_reset: true }); await ticks(4);
  out.mfaResetStale = { user: state.user && state.user.id,
    hash: location.hash };

  /* L1/L4: clear while the code dialog is open -> never sent */
  asAdmin();
  state.mfaUsers = [{ id: 1, email: "a@example.com", role: "admin" }];
  renderMfaUsers();
  resetBtn = el("mfa-users-list").children[0].children
    .filter(c => c.id === "button")[0];
  resetBtn._listeners.click[0](); await ticks(2);
  answerSecret("admin-pw"); await ticks(2);
  logoutClear(); await ticks(3);
  out.mfaResetStaleBeforeSend = { sent: hasPending("/reset-mfa"),
    user: state.user };

  /* L2: restore verify stale summary/verifiedKey discarded */
  asAdmin();
  el("restore-file").files = [{ name: "b.zip", size: 10,
    lastModified: 5 }];
  click("restore-verify-btn"); await ticks(2);
  var rv = takePending("/backup/restore/verify");
  logoutClear();
  respond(rv, { backup: { created_at: "2026-01-01",
    file_count: 42, total_bytes: 123456 } }); await ticks(4);
  out.restoreVerifyStale = {
    summary: el("restore-summary").textContent,
    verifiedKey: state.restoreVerifiedKey, user: state.user };
  asNewUser(); await ticks(2);
  out.restoreVerifyAfterNewLogin = {
    summary: el("restore-summary").textContent,
    verifiedKey: state.restoreVerifiedKey };

  /* L2: restore verify fresh still renders + sets the key */
  asAdmin();
  el("restore-file").files = [{ name: "b.zip", size: 10,
    lastModified: 5 }];
  click("restore-verify-btn"); await ticks(2);
  respond(takePending("/backup/restore/verify"),
    { backup: { created_at: "2026-01-01", file_count: 42,
      total_bytes: 123456 } }); await ticks(4);
  out.restoreVerifyFresh = {
    summaryHas42: el("restore-summary").textContent
      .indexOf("42") !== -1,
    verifiedKey: state.restoreVerifiedKey };

  /* L2: backup create stale on all four surfaces */
  var surfaces = [
    ["backupCreate", "backup-create-btn", "/api/v1/backup",
     "backup-status"],
    ["encBackupCreate", "enc-backup-create-btn",
     "/backup/encrypted", "enc-backup-status"],
    ["dataBackupCreate", "data-backup-create-btn",
     "/api/v1/backup", "data-backup-status"],
    ["startBackupCreate", "start-backup-btn", "/api/v1/backup",
     null],
  ];
  for (var si = 0; si < surfaces.length; si++) {
    var name = surfaces[si][0], btn = surfaces[si][1],
        part = surfaces[si][2], statusId = surfaces[si][3];
    asAdmin();
    if (name === "encBackupCreate") {
      el("enc-backup-password").value = "long-enough-pw1";
      el("enc-backup-password2").value = "long-enough-pw1";
    }
    click(btn); await ticks(2);
    var bc = takePending(part);
    logoutClear(); resetFlash();
    if (statusId) el(statusId).textContent = "";
    respond(bc, SKIPPED); await ticks(4);
    out[name + "Stale"] = { flash: el("flash").textContent,
      flashHidden: el("flash").hidden,
      status: statusId ? el(statusId).textContent : null,
      user: state.user, extraFetch: pending.length };
    pending.length = 0;
  }

  /* L2: backup create fresh still flashes the skipped name */
  asAdmin();
  click("backup-create-btn"); await ticks(2);
  respond(takePending("/api/v1/backup"), SKIPPED); await ticks(4);
  out.backupCreateFresh = {
    flashHasName: el("flash").textContent
      .indexOf("raaz-file.txt") !== -1,
    statusHasName: el("backup-status").textContent
      .indexOf("raaz-file.txt") !== -1 };
  pending.length = 0;

  /* L2: deactivate stale email flash discarded */
  asAdmin();
  renderUsers([{ id: 9, email: "victim@example.com", role: "user",
    is_active: true, created_at: 1700000000 }]);
  var offBtn = el("users-list").children[0].children
    .filter(c => c.id === "button")[0];
  offBtn._listeners.click[0](); await ticks(2);
  answerSecret("admin-pw"); await ticks(3);
  var deact = takePending("/deactivate");
  logoutClear(); asNewUser(); resetFlash();
  respond(deact, { api_keys_revoked: 3 }); await ticks(4);
  out.deactivateStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    user: state.user && state.user.id,
    loadUsersIssued: hasPending("/api/v1/auth/users") };
  pending.length = 0;

  /* L2/L4: clear while deactivate dialog open -> never sent */
  asAdmin();
  renderUsers([{ id: 9, email: "victim@example.com", role: "user",
    is_active: true, created_at: 1700000000 }]);
  offBtn = el("users-list").children[0].children
    .filter(c => c.id === "button")[0];
  offBtn._listeners.click[0](); await ticks(2);
  logoutClear(); await ticks(3);
  out.deactivateStaleBeforeSend = {
    sent: hasPending("/deactivate"), user: state.user };
  pending.length = 0;

  /* L2: activate stale email flash discarded */
  asAdmin();
  renderUsers([{ id: 9, email: "victim@example.com", role: "user",
    is_active: false, created_at: 1700000000 }]);
  var onBtn = el("users-list").children[0].children
    .filter(c => c.id === "button")[0];
  onBtn._listeners.click[0](); await ticks(2);
  answerSecret("admin-pw"); await ticks(3);
  var act = takePending("/activate");
  logoutClear(); asNewUser(); resetFlash();
  respond(act, {}); await ticks(4);
  out.activateStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden };
  pending.length = 0;

  /* L2: deactivate fresh still flashes the email */
  asAdmin();
  renderUsers([{ id: 9, email: "victim@example.com", role: "user",
    is_active: true, created_at: 1700000000 }]);
  offBtn = el("users-list").children[0].children
    .filter(c => c.id === "button")[0];
  offBtn._listeners.click[0](); await ticks(2);
  answerSecret("admin-pw"); await ticks(3);
  respond(takePending("/deactivate"), { api_keys_revoked: 3 });
  await ticks(3);
  out.deactivateFresh = {
    flashHasEmail: el("flash").textContent
      .indexOf("victim@example.com") !== -1 };
  if (hasPending("/api/v1/auth/users")) {
    respond(takePending("/api/v1/auth/users"), { users: [] });
  }
  await ticks(3);
  pending.length = 0;

  /* L3: clear retention sweep */
  asAdmin();
  var kst = el("key-scope-table"); clear(kst);
  ["", "vault", "grahak"].forEach(function (n) {
    var o = make("option", null, n); o.value = n;
    kst.appendChild(o); });
  kst.value = "vault";
  var rsc = el("rows-search-column"); clear(rsc);
  ["naam", "raaz_column"].forEach(function (n) {
    var o = make("option", null, n); o.value = n;
    rsc.appendChild(o); });
  var dt = el("data-table"); clear(dt);
  var dto = make("option", null, "vault"); dto.value = "vault";
  dt.appendChild(dto);
  var dbs = el("data-backup-select"); clear(dbs);
  var dbo = make("option", null, "raaz-backup.zip");
  dbo.value = "raaz-backup.zip"; dbs.appendChild(dbo);
  el("start-first-table-link").textContent = "vault";
  el("start-first-table-link").href = "#/table/vault";
  el("start-backup-note").textContent = "3 backups";
  var sc = el("start-created"); clear(sc);
  sc.appendChild(make("li", null, "vault created"));
  el("jobs-registered").textContent = "registered: backup.create";
  el("jobs-zombie-warning").textContent = "zombie 2";
  el("jobs-zombie-warning").hidden = false;
  el("sched-enabled").checked = true;
  el("sched-time").value = "03:45";
  el("sched-retention").value = "3";
  el("sched-cadence").value = "weekly";
  el("sched-weekday").value = "4";
  el("key-rate").value = "9999"; el("key-ttl").value = "never";
  el("key-ttl-never-warning").hidden = false;
  el("key-scope-action").value = "admin";
  el("rows-search-mode").value = "contains";
  el("csv-mode").value = "skip_errors";
  el("data-mode").value = "skip_errors";
  var colRows = el("column-rows"); clear(colRows);
  var draft = make("input"); draft.value = "raaz_draft_column";
  colRows.appendChild(draft);
  flashText("victim@example.com deactivated");
  showError("raaz error");
  logoutClear();
  function texts(node) {
    var t = (node.textContent || "") + " " + (node.value || "");
    (node.children || []).forEach(function (c) {
      t += " " + texts(c); });
    return t;
  }
  out.clearRetention = {
    keyScopeValues: el("key-scope-table").children
      .map(c => c.value),
    keyScopeValue: el("key-scope-table").value,
    rowsSearchOptions: el("rows-search-column").children.length,
    dataTableOptions: el("data-table").children.length,
    dataBackupOptions: el("data-backup-select").children.length,
    startLink: el("start-first-table-link").textContent,
    startLinkHref: el("start-first-table-link").href,
    startBackupNote: el("start-backup-note").textContent,
    startCreated: el("start-created").children.length,
    jobsRegistered: el("jobs-registered").textContent,
    jobsZombie: el("jobs-zombie-warning").textContent,
    jobsZombieHidden: el("jobs-zombie-warning").hidden,
    sched: [el("sched-enabled").checked, el("sched-time").value,
      el("sched-retention").value, el("sched-cadence").value,
      el("sched-weekday").value],
    keyRate: el("key-rate").value, keyTtl: el("key-ttl").value,
    keyTtlWarnHidden: el("key-ttl-never-warning").hidden,
    keyScopeAction: el("key-scope-action").value,
    rowsSearchMode: el("rows-search-mode").value,
    csvMode: el("csv-mode").value, dataMode: el("data-mode").value,
    columnRows: el("column-rows").children.length,
    columnDraftKept: texts(el("column-rows"))
      .indexOf("raaz_draft_column") !== -1,
    flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    error: el("error-box").textContent,
    errorHidden: el("error-box").hidden,
    user: state.user,
  };

  /* L4: askSecret dialog (typed password) cancelled by clear */
  asAdmin();
  var p = askSecret("admin password");
  await ticks(2);
  var dialogs = document.body.children.filter(
    c => c.id === "dialog" && c.children.length && !c.removed);
  var dlg = dialogs[dialogs.length - 1];
  var input = dlg.children[0].children[1];
  input.value = "typed-admin-pw";
  logoutClear();
  var resolved = await p;
  out.askSecretClear = { dialogRemoved: !!dlg.removed,
    inputValue: input.value, resolved: resolved,
    user: state.user };

  /* L4: askSecret fresh still resolves the typed value */
  asAdmin();
  var p2 = askSecret("admin password");
  await ticks(2);
  answerSecret("typed-admin-pw");
  out.askSecretFresh = { resolved: await p2 };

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
                prefix="gharbase-task579-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def test_l1_stale_login_family_keeps_new_user(self):
        for key in ("loginStale", "mfaLoginStale", "setupStale"):
            self.assertEqual(self.out[key]["user"], 2, key)
            self.assertEqual(self.out[key]["csrf"], "member-csrf", key)
        self.assertEqual(self.out["loginStale"]["hash"], "#/tables")

    def test_l1_fresh_login_still_works(self):
        fresh = self.out["loginFresh"]
        self.assertEqual(fresh["user"], 1)
        self.assertEqual(fresh["csrf"], "fresh-csrf")
        self.assertEqual(fresh["hash"], "#/tables")
        self.assertTrue(fresh["passwordCleared"])

    def test_l1_stale_clearing_acts_keep_new_user(self):
        self.assertEqual(self.out["logoutStale"]["user"], 2)
        self.assertEqual(self.out["logoutStale"]["hash"], "#/tables")
        self.assertTrue(self.out["logoutStale"]["flashHidden"])
        self.assertEqual(self.out["changePwStale"]["user"], 2)
        self.assertEqual(self.out["changePwStale"]["hash"], "#/tables")
        self.assertEqual(self.out["mfaResetStale"]["user"], 2)
        self.assertEqual(self.out["mfaResetStale"]["hash"], "#/tables")
        self.assertFalse(self.out["mfaResetStaleBeforeSend"]["sent"])

    def test_l1_fresh_clearing_acts_still_work(self):
        self.assertIsNone(self.out["logoutFresh"]["user"])
        self.assertEqual(self.out["logoutFresh"]["hash"], "#/board")
        self.assertFalse(self.out["logoutFresh"]["flashHidden"])
        self.assertTrue(self.out["logoutFresh"]["flashSet"])
        self.assertIsNone(self.out["changePwFresh"]["user"])
        self.assertEqual(self.out["changePwFresh"]["hash"], "#/login")

    def test_l2_restore_verify_stale_and_fresh(self):
        stale = self.out["restoreVerifyStale"]
        self.assertEqual(stale["summary"], "")
        self.assertIsNone(stale["verifiedKey"])
        self.assertIsNone(stale["user"])
        after = self.out["restoreVerifyAfterNewLogin"]
        self.assertEqual(after["summary"], "")
        self.assertIsNone(after["verifiedKey"])
        fresh = self.out["restoreVerifyFresh"]
        self.assertTrue(fresh["summaryHas42"])
        self.assertEqual(fresh["verifiedKey"], "b.zip:10:5")

    def test_l2_backup_create_stale_all_surfaces_and_fresh(self):
        for key in ("backupCreateStale", "encBackupCreateStale",
                    "dataBackupCreateStale",
                    "startBackupCreateStale"):
            self.assertEqual(self.out[key]["flash"], "", key)
            self.assertTrue(self.out[key]["flashHidden"], key)
            self.assertIsNone(self.out[key]["user"], key)
            self.assertEqual(self.out[key]["extraFetch"], 0, key)
            if self.out[key]["status"] is not None:
                self.assertEqual(self.out[key]["status"], "", key)
        self.assertTrue(self.out["backupCreateFresh"]["flashHasName"])
        self.assertTrue(
            self.out["backupCreateFresh"]["statusHasName"])

    def test_l2_deactivate_activate_stale_and_fresh(self):
        for key in ("deactivateStale", "activateStale"):
            self.assertEqual(self.out[key]["flash"], "", key)
            self.assertTrue(self.out[key]["flashHidden"], key)
        self.assertFalse(
            self.out["deactivateStale"]["loadUsersIssued"])
        self.assertFalse(self.out["deactivateStaleBeforeSend"]["sent"])
        self.assertTrue(self.out["deactivateFresh"]["flashHasEmail"])

    def test_l3_clear_retention(self):
        r = self.out["clearRetention"]
        self.assertEqual(r["keyScopeValues"], [""])
        self.assertEqual(r["keyScopeValue"], "")
        self.assertEqual(r["rowsSearchOptions"], 0)
        self.assertEqual(r["dataTableOptions"], 0)
        self.assertEqual(r["dataBackupOptions"], 0)
        self.assertNotIn("vault", r["startLink"])
        self.assertEqual(r["startLinkHref"], "#/tables")
        self.assertNotEqual(r["startBackupNote"], "3 backups")
        self.assertTrue(r["startBackupNote"])
        self.assertEqual(r["startCreated"], 0)
        self.assertEqual(r["jobsRegistered"], "")
        self.assertEqual(r["jobsZombie"], "")
        self.assertTrue(r["jobsZombieHidden"])
        self.assertEqual(r["sched"],
                         [False, "02:30", "7", "daily", "0"])
        self.assertEqual(r["keyRate"], "600")
        self.assertEqual(r["keyTtl"], "365")
        self.assertTrue(r["keyTtlWarnHidden"])
        self.assertEqual(r["keyScopeAction"], "read")
        self.assertEqual(r["rowsSearchMode"], "search")
        self.assertEqual(r["csvMode"], "all_or_nothing")
        self.assertEqual(r["dataMode"], "all_or_nothing")
        self.assertEqual(r["columnRows"], 1)
        self.assertFalse(r["columnDraftKept"])
        self.assertEqual(r["flash"], "")
        self.assertTrue(r["flashHidden"])
        self.assertEqual(r["error"], "")
        self.assertTrue(r["errorHidden"])
        self.assertIsNone(r["user"])

    def test_l4_asksecret_cancelled_by_clear(self):
        cleared = self.out["askSecretClear"]
        self.assertTrue(cleared["dialogRemoved"])
        self.assertEqual(cleared["inputValue"], "")
        self.assertIsNone(cleared["resolved"])
        self.assertIsNone(cleared["user"])
        self.assertEqual(self.out["askSecretFresh"]["resolved"],
                         "typed-admin-pw")


CFG = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PW = "Kitaab!" + "Ghoda-" + "42x"
EMAIL = "admin@example.com"
MEMBER = "member@example.com"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def req(self, method, path, body=None, cookie=True, headers=None,
            raw=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=20)
        hdrs, data = dict(headers or {}), raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload)
        except ValueError:
            parsed = None
        return resp.status, out, parsed, payload

    def adopt(self, headers, payload):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = payload["data"]["csrf_token"]


class AppBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.app = GharBaseApp(Path(self.td.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=CFG)
        self.app.start()
        self.addCleanup(self.app.close)
        self.addCleanup(self.app.stop)
        self.admin = Client(self.app)
        status, headers, payload, _ = self.admin.req(
            "POST", "/api/v1/setup",
            {"email": EMAIL, "password": PW,
             "setup_token": self.app.issue_setup_token_if_needed()},
            cookie=False)
        assert status == 201, payload
        self.admin.adopt(headers, payload)
        self.admin_id = payload["data"]["user"]["id"]

    def login(self, email, password=PW):
        client = Client(self.app)
        status, headers, payload, _ = client.req(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password}, cookie=False)
        if status == 200 and payload["data"].get("csrf_token"):
            client.adopt(headers, payload)
        return status, client, payload

    def audit_rows(self, action=None):
        db = self.app.data_dir / "audit.db"
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT action, result, target, details_json "
                "FROM audit_events ORDER BY seq").fetchall()
        finally:
            conn.close()
        if action is not None:
            rows = [r for r in rows if r[0] == action]
        return rows

    def wait_for(self, predicate, what):
        # Export audit rows are appended after the body is sent,
        # so the client can return before the row lands.
        deadline = time.time() + 10
        while time.time() < deadline:
            if predicate():
                return
            time.sleep(0.05)
        self.fail("timed out waiting for " + what)

    def make_vault(self):
        status, _, payload, _ = self.admin.req(
            "POST", "/api/v1/tables",
            {"name": "vault",
             "columns": [{"name": "naam", "type": "text"}]})
        assert status in (200, 201), payload


def alias_spellings(ident):
    devanagari = "".join(
        chr(0x966 + int(d)) for d in str(ident))
    return ["0%d" % ident, "+%d" % ident, "%%20%d" % ident,
            urllib.parse.quote(devanagari), "%d_0" % ident,
            "-%d" % ident]


class TestL6CanonicalIds(AppBase):
    def test_user_id_aliases_404_legit_acts_work(self):
        member = self.app.auth.create_user(MEMBER, PW, role="user")
        mid = member["id"]
        for alias in alias_spellings(mid):
            status, _, payload, _ = self.admin.req(
                "POST", f"/api/v1/auth/users/{alias}/deactivate",
                {"admin_password": PW})
            self.assertEqual(status, 404, (alias, payload))
            self.assertEqual(payload["error"]["code"], "not_found")
            status, _, payload, _ = self.admin.req(
                "POST", f"/api/v1/auth/users/{alias}/reset-mfa",
                {"password": PW})
            self.assertEqual(status, 404, (alias, payload))
        self.assertTrue(self.app.auth.get_user(mid)["is_active"])
        # Legit deactivate works; aliases cannot reactivate.
        status, _, payload, _ = self.admin.req(
            "POST", f"/api/v1/auth/users/{mid}/deactivate",
            {"admin_password": PW})
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["data"]["user"]["is_active"])
        for alias in alias_spellings(mid):
            status, _, payload, _ = self.admin.req(
                "POST", f"/api/v1/auth/users/{alias}/activate",
                {"admin_password": PW})
            self.assertEqual(status, 404, (alias, payload))
        self.assertFalse(self.app.auth.get_user(mid)["is_active"])
        status, _, payload, _ = self.admin.req(
            "POST", f"/api/v1/auth/users/{mid}/activate",
            {"admin_password": PW})
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["data"]["user"]["is_active"])
        # Legit reset-mfa works (no MFA enrolled: had_mfa false).
        status, _, payload, _ = self.admin.req(
            "POST", f"/api/v1/auth/users/{mid}/reset-mfa",
            {"password": PW})
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["data"]["had_mfa"])

    def test_job_id_aliases_404_legit_get_works(self):
        job_id = self.app.jobs.enqueue("sessions.cleanup", {})
        status, _, payload, _ = self.admin.req(
            "GET", f"/api/v1/jobs/{job_id}")
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["data"]["job"]["id"], job_id)
        for alias in alias_spellings(job_id):
            status, _, payload, _ = self.admin.req(
                "GET", f"/api/v1/jobs/{alias}")
            self.assertEqual(status, 404, (alias, payload))
            self.assertEqual(payload["error"]["code"], "not_found")


class TestL5ExportAudit(AppBase):
    def test_exports_audit_exactly_one_row_normally(self):
        self.make_vault()
        before = len(self.audit_rows("data.export"))
        status, _, _, payload = self.admin.req(
            "GET", "/api/v1/tables/vault/export.csv")
        self.assertEqual(status, 200, payload[:200])
        self.wait_for(
            lambda: len(self.audit_rows("data.export")) == before + 1,
            "csv export audit row")
        status, _, payload, _ = self.admin.req(
            "GET", "/api/v1/tables/vault/export")
        self.assertEqual(status, 200, payload)
        self.wait_for(
            lambda: len(self.audit_rows("data.export")) == before + 2,
            "json export audit row")
        rows = self.audit_rows("data.export")
        self.assertEqual(len(rows), before + 2)
        self.assertTrue(all(r[1] == "success" for r in rows[-2:]))
        # Audit export: exactly one new row, and the blob
        # contains that row (appended before generation).
        before_audit = len(self.audit_rows("audit.export"))
        status, _, _, payload = self.admin.req(
            "GET", "/api/v1/audit/export",
            headers={"X-Admin-Password": PW})
        self.assertEqual(status, 200, payload[:200])
        after_audit = len(self.audit_rows("audit.export"))
        self.assertEqual(after_audit, before_audit + 1)
        blob = json.loads(payload)
        in_blob = [e for e in blob["events"]
                   if e["action"] == "audit.export"]
        self.assertEqual(len(in_blob), after_audit)

    def test_exports_queue_surviving_rows_during_fence(self):
        self.make_vault()
        self.app.auth.create_user(MEMBER, PW, role="user")
        status, member, _ = self.login(MEMBER)
        self.assertEqual(status, 200)
        with self.app._restore_state_lock:
            self.app._restore_acting_admin_id = self.admin_id
            self.app._restore_generation += 1
            self.app._restore_audit_queue = []
            self.app._restore_pending_reports = []
            self.app._restore_accepting_deferrals = True
        self.app._write_lock.raise_fence()
        try:
            queue = self.app._restore_audit_queue
            status, _, _, payload = self.admin.req(
                "GET", "/api/v1/tables/vault/export.csv")
            self.assertEqual(status, 200, payload[:200])
            self.wait_for(lambda: len(queue) == 1,
                          "csv export queue entry")
            self.assertEqual(queue[-1]["action"], "data.export")
            self.assertEqual(queue[-1]["result"], "success")
            self.assertEqual(queue[-1]["details"].get("format"),
                             "csv")
            status, _, payload, _ = self.admin.req(
                "GET", "/api/v1/tables/vault/export")
            self.assertEqual(status, 200, payload)
            self.wait_for(lambda: len(queue) == 2,
                          "json export queue entry")
            self.assertEqual(queue[-1]["action"], "data.export")
            status, _, _, payload = self.admin.req(
                "GET", "/api/v1/audit/export",
                headers={"X-Admin-Password": PW})
            self.assertEqual(status, 200, payload[:200])
            self.assertEqual(len(queue), 3)
            self.assertEqual(queue[-1]["action"], "audit.export")
            # Denied export (member, admin-only table) queues too.
            status, _, payload, _ = member.req(
                "GET", "/api/v1/tables/vault/export.csv")
            self.assertEqual(status, 403, payload)
            self.assertEqual(len(queue), 4)
            self.assertEqual(queue[-1]["action"], "data.export")
            self.assertEqual(queue[-1]["result"], "denied")
        finally:
            self.app._write_lock.lower_fence()
            with self.app._restore_state_lock:
                self.app._restore_audit_queue = []
                self.app._restore_acting_admin_id = None
                self.app._restore_accepting_deferrals = False

    def test_export_row_survives_real_restore_swap(self):
        self.make_vault()
        status, _, payload, _ = self.admin.req(
            "POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, payload)
        name = payload["data"]["backup"]["filename"]
        archive = (self.app.backups_dir / name).read_bytes()
        entered, release = threading.Event(), threading.Event()
        orig = self.app.verify_uploaded_backup
        state = {"done": False}

        def wrapper(*args, **kwargs):
            if not state["done"]:
                state["done"] = True
                entered.set()
                release.wait(25)
            return orig(*args, **kwargs)

        self.app.verify_uploaded_backup = wrapper
        self.addCleanup(
            setattr, self.app, "verify_uploaded_backup", orig)
        box = {}
        thread = threading.Thread(target=lambda: box.update(
            r=self.admin.req(
                "POST", "/api/v1/backup/restore", raw=archive,
                headers={"Content-Type": "application/zip",
                         "X-Confirm-Restore": "RESTORE",
                         "X-Admin-Password": PW})))
        thread.start()
        self.assertTrue(entered.wait(10), "restore never staged")
        self.assertTrue(self.app._write_lock.fence_active)
        status, _, _, payload = self.admin.req(
            "GET", "/api/v1/tables/vault/export.csv")
        self.assertEqual(status, 200, payload[:200])
        release.set()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(box["r"][0], 200, box["r"][2])
        self.assertFalse(self.app._write_lock.fence_active)
        rows = [r for r in self.audit_rows("data.export")
                if json.loads(r[3]).get("during_restore")]
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0][1], "success")
        self.assertEqual(json.loads(rows[0][3]).get("format"), "csv")


if __name__ == "__main__":
    unittest.main()
