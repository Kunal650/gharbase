#!/usr/bin/env python3
"""Task 627: Audit30 auth Low L1 fix.

loadHealthOv() (Task 612) and loadSettings() had no primary
fetch: every source ended .catch(done), so a 401
unauthenticated (dead session) from backup/reports was
swallowed as "source failed -> unknown" and the session-death
clear/redirect every sibling admin loader performs never ran.
loadSetOv() (Task 620, in canonical v101) copied the identical
no-primary-fetch shape and is fixed in the same change.
Secondary-fetch .catch(done) precedents (actOv/searchOv/
tablesOv) are deliberately untouched.

Static shape checks + Node stub-DOM (real app.js, fake fetch,
fake data only): dead-session 401 clears identity + redirects
#/login on all three loaders; a 500 (or a non-death 401) from
one source still renders unknowns and keeps the admin; stale
completions after logout neither repopulate nor clear the
newer user.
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


class StaticSessionDeathTest(unittest.TestCase):
    def test_no_primary_fetch_loaders_route_session_death(self):
        for name in ("loadSettings", "loadHealthOv", "loadSetOv"):
            body = function_body(name)
            self.assertIn("isSessionDead(e)", body, name)
            self.assertIn("handleErr(e, true)", body, name)
            self.assertIn(".catch(fail)", body, name)
            # The swallow shape itself is gone from these loaders.
            self.assertNotIn(".catch(done)", body, name)

    def test_secondary_fetch_precedent_untouched(self):
        # Task 651 (Audit32 auth L2) later fixed the
        # secondary-fetch precedents this task left alone:
        # actOv/searchOv now route secondary session death
        # through fail()/handleErr like the loaders above,
        # keeping their primary-fetch handleErr.
        for name in ("loadActOv", "loadSearchOv"):
            body = function_body(name)
            self.assertIn("handleErr(e, true)", body, name)
            self.assertIn("isSessionDead(e)", body, name)
            self.assertNotIn(".catch(done)", body, name)

    def test_textcontent_only(self):
        self.assertNotIn("inner" + "HTML", JS)


STUB = r"""
class El {
  constructor(id) { this.id = id || ""; this.children = [];
    this.value = ""; this.textContent = ""; this.hidden = false;
    this.disabled = false; this.checked = false; this.className = "";
    this.dataset = {}; this.style = {}; this.attrs = {};
    this._listeners = {}; this.options = []; this.files = [];
    this.focused = 0; this.selected = 0; this.open = false; }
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
  focus() { this.focused += 1; document.activeElement = this; }
  select() { this.selected += 1; } reset() {} scrollIntoView() {}
  click() {}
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
var navigator = { clipboard: { writeText: () => Promise.resolve() } };
function addEventListener() {}
var URL = { createObjectURL: () => "blob:fake", revokeObjectURL() {} };
var Blob = function () {};
var pending = [];
function fetch(url, options) {
  return new Promise(res => pending.push({ url: String(url),
    method: (options && options.method) || "GET", res: res }));
}
"""

SCENARIOS = r"""
var out = {};
function takePending(part) {
  var i = pending.findIndex(p => p.url.indexOf(part) !== -1);
  if (i === -1) throw new Error("no pending " + part + " have " +
    pending.map(p => p.method + " " + p.url).join(","));
  return pending.splice(i, 1)[0];
}
function respond(e, data) { e.res({ ok: true, status: 200,
  json: () => Promise.resolve({ ok: true, data: data }) }); }
function respondErr(e, status, code) { e.res({ ok: false,
  status: status, json: () => Promise.resolve({ ok: false,
    error: { code: code || "unauthenticated",
             message_en: "no" } }) }); }
function tick() { return new Promise(r => setTimeout(r, 0)); }
async function ticks(n) { for (var i = 0; i < n; i++) await tick(); }
function asAdmin() {
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  state.csrf = "admin-csrf"; renderUser();
}
function logoutClear() {
  state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
}
function asMember() {
  state.user = { id: 2, role: "user", email: "b@example.com" };
  state.csrf = "member-csrf"; renderUser(); location.hash = "#/tables";
}
function texts(node) {
  var s = node.textContent || "";
  (node.children || []).forEach(c => { s += " " + texts(c); });
  return s;
}
var healthDetail = { status: "ok", version: "9.9.9",
  uptime_seconds: 3600, bind: "loopback", disk_low: false,
  trusted_proxy: false, needs_setup: false,
  jobs: { queued: 1, running: 0, done: 5, dead: 0 },
  jobs_zombie_threads: 0, jobs_registered: ["backup.create"],
  hooks_registered: [], audit_events: 42,
  webhooks: { endpoints: 2 } };
var backupAgg = { backups: [], encrypted_backups: [],
  schedule: { enabled: true, cadence: "daily", daily_at: "02:30",
    retention: 7, next_run: "2027-01-01T02:30:00Z" },
  encryption_available: true };
var reportAgg = { schedule: { enabled: true, cadence: "daily",
  daily_at: "08:00", retention: 30, deliver_outbox: false,
  history: [], latest: null } };

(async function () {
  /* Boot drain: anonymous me/health/board. */
  respondErr(takePending("/api/v1/auth/me"), 401);
  if (pending.some(p => p.url.indexOf("/health") !== -1)) {
    respond(takePending("/health"), { status: "ok" });
  }
  await ticks(4);
  if (pending.some(p => p.url.indexOf("/api/v1/board") !== -1)) {
    respondErr(takePending("/api/v1/board"), 500, "boom");
  }
  await ticks(4); pending.length = 0;

  /* 1. Health-overview on a dead session: bare /health 200,
     backup+reports 401 unauthenticated -> clear + #/login. */
  asAdmin(); location.hash = "#/health-overview";
  loadHealthOv(); await ticks(2);
  respond(takePending("/health"), { status: "ok" });
  respondErr(takePending("/api/v1/backup"), 401);
  respondErr(takePending("/api/v1/reports"), 401);
  await ticks(6);
  out.healthDead = { user: state.user, csrf: state.csrf,
    hash: location.hash, mainHidden: el("healthov-main").hidden,
    last: !!state.lastHealthOv,
    list: texts(el("healthov-list")).trim() };
  pending.length = 0;

  /* 2. Settings twin on a dead session. */
  asAdmin(); location.hash = "#/settings";
  loadSettings(); await ticks(2);
  respond(takePending("/health"), { status: "ok" });
  respondErr(takePending("/api/v1/backup"), 401);
  respondErr(takePending("/api/v1/reports"), 401);
  await ticks(6);
  out.settingsDead = { user: state.user, csrf: state.csrf,
    hash: location.hash, mainHidden: el("settings-main").hidden,
    last: !!state.lastSettings,
    list: texts(el("settings-list")).trim() };
  pending.length = 0;

  /* 3. Settings-overview (Task 620 twin) on a dead session:
     every admin source 401s, /health stays bare 200. */
  asAdmin(); location.hash = "#/settings-overview";
  loadSetOv(); await ticks(2);
  respond(takePending("/health"), { status: "ok" });
  respondErr(takePending("/api/v1/auth/users"), 401);
  respondErr(takePending("/api/v1/webhooks"), 401);
  respondErr(takePending("/api/v1/backup"), 401);
  respondErr(takePending("/api/v1/reports"), 401);
  respondErr(takePending("/api/v1/tables"), 401);
  await ticks(6);
  out.setOvDead = { user: state.user, csrf: state.csrf,
    hash: location.hash, mainHidden: el("setov-main").hidden,
    last: !!state.lastSetOv,
    list: texts(el("setov-list")).trim() };
  pending.length = 0;

  /* 4. Genuine source failure: backup 500, others fine ->
     admin stays, unknowns render beside real counts. */
  asAdmin(); location.hash = "#/health-overview";
  loadHealthOv(); await ticks(2);
  respond(takePending("/health"), healthDetail);
  respondErr(takePending("/api/v1/backup"), 500, "boom");
  respond(takePending("/api/v1/reports"), reportAgg);
  await ticks(6);
  var rendered4 = texts(el("healthov-list"));
  out.health500 = { user: state.user && state.user.role,
    hash: location.hash, mainHidden: el("healthov-main").hidden,
    unknown: rendered4.indexOf(t("healthov_unknown")) !== -1,
    counts: rendered4.indexOf("42") !== -1 };
  pending.length = 0;

  /* 5. Settings 500 from one source -> admin stays, unknown. */
  asAdmin(); location.hash = "#/settings";
  loadSettings(); await ticks(2);
  respond(takePending("/health"), healthDetail);
  respondErr(takePending("/api/v1/backup"), 500, "boom");
  respond(takePending("/api/v1/reports"), reportAgg);
  await ticks(6);
  out.settings500 = { user: state.user && state.user.role,
    hash: location.hash, mainHidden: el("settings-main").hidden,
    unknown: texts(el("settings-list"))
      .indexOf(t("settings_unknown")) !== -1 };
  pending.length = 0;

  /* 6. Non-death 401 (step-up) is not session death: the
     admin is not bounced to login. */
  asAdmin(); location.hash = "#/health-overview";
  loadHealthOv(); await ticks(2);
  respond(takePending("/health"), healthDetail);
  respondErr(takePending("/api/v1/backup"), 401, "step_up_failed");
  respond(takePending("/api/v1/reports"), reportAgg);
  await ticks(6);
  out.healthStepUp401 = { user: state.user && state.user.role,
    hash: location.hash, mainHidden: el("healthov-main").hidden };
  pending.length = 0;

  /* 7. Stale dead-session 401s landing after logout + member
     login must not clear the newer user. */
  asAdmin(); location.hash = "#/health-overview";
  loadHealthOv(); await ticks(2);
  var h7 = takePending("/health"), b7 = takePending("/api/v1/backup"),
      r7 = takePending("/api/v1/reports");
  logoutClear(); asMember();
  respond(h7, { status: "ok" });
  respondErr(b7, 401); respondErr(r7, 401);
  await ticks(6);
  out.staleDead = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash,
    mainHidden: el("healthov-main").hidden,
    last: !!state.lastHealthOv,
    list: texts(el("healthov-list")).trim() };
  pending.length = 0;

  /* 8. Stale success completions after logout + member login
     must not repopulate settings. */
  asAdmin(); location.hash = "#/settings";
  loadSettings(); await ticks(2);
  var h8 = takePending("/health"), b8 = takePending("/api/v1/backup"),
      r8 = takePending("/api/v1/reports");
  logoutClear(); asMember();
  respond(h8, healthDetail); respond(b8, backupAgg);
  respond(r8, reportAgg);
  await ticks(6);
  out.staleSuccess = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash,
    mainHidden: el("settings-main").hidden,
    last: !!state.lastSettings,
    list: texts(el("settings-list")).trim() };
  pending.length = 0;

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
                prefix="gharbase-task627-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def assert_cleared(self, got):
        self.assertIsNone(got["user"])
        self.assertEqual(got["csrf"], "")
        self.assertEqual(got["hash"], "#/login")
        self.assertTrue(got["mainHidden"])
        self.assertFalse(got["last"])
        self.assertEqual(got["list"], "")

    def test_health_overview_dead_session_clears(self):
        self.assert_cleared(self.out["healthDead"])

    def test_settings_dead_session_clears(self):
        self.assert_cleared(self.out["settingsDead"])

    def test_settings_overview_dead_session_clears(self):
        self.assert_cleared(self.out["setOvDead"])

    def test_500_still_renders_unknowns(self):
        for key in ("health500", "settings500"):
            got = self.out[key]
            self.assertEqual(got["user"], "admin", key)
            self.assertFalse(got["mainHidden"], key)
            self.assertTrue(got["unknown"], key)
        self.assertEqual(self.out["health500"]["hash"],
                         "#/health-overview")
        self.assertTrue(self.out["health500"]["counts"])
        self.assertEqual(self.out["settings500"]["hash"],
                         "#/settings")

    def test_step_up_401_is_not_session_death(self):
        got = self.out["healthStepUp401"]
        self.assertEqual(got["user"], "admin")
        self.assertEqual(got["hash"], "#/health-overview")
        self.assertFalse(got["mainHidden"])

    def test_stale_dead_401_keeps_newer_user(self):
        got = self.out["staleDead"]
        self.assertEqual(got["user"], 2)
        self.assertEqual(got["csrf"], "member-csrf")
        self.assertEqual(got["hash"], "#/tables")
        self.assertTrue(got["mainHidden"])
        self.assertFalse(got["last"])
        self.assertEqual(got["list"], "")

    def test_stale_success_does_not_repopulate(self):
        got = self.out["staleSuccess"]
        self.assertEqual(got["user"], 2)
        self.assertEqual(got["csrf"], "member-csrf")
        self.assertEqual(got["hash"], "#/tables")
        self.assertTrue(got["mainHidden"])
        self.assertFalse(got["last"])
        self.assertEqual(got["list"], "")


if __name__ == "__main__":
    unittest.main()
