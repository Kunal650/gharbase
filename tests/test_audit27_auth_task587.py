#!/usr/bin/env python3
"""Task 587 (auth slice): Audit27 auth M1 -- backup/report
schedule-save handlers in dashboard/app.js had no epoch guard.

An admin schedule save landing after logout-clear + member login
rendered admin schedule metadata into the member session
(sched-status with last scheduled backup filename/next run/
count/size/last-run failure, recent-failures list; report-status
+ history), adopted state.lastSchedule / state.lastReportSchedule
(re-rendering on language switch), flashed "saved", and chained
loadBackups() under the new session. Destructive saves also sent
after askSecret with no epoch recheck.

Fix follows the Audit24-26 pattern: capture perUserEpoch() at
handler start, recheck after askSecret (stale act never sent),
discard a stale completion whole -- no render, no state
adoption, no flash/pruned warning, no chained reload -- and drop
stale errors so they cannot clear the newer user's SPA.

Static: both handlers capture the epoch and stale-check before
rendering/flashing/chaining/sending. Node stub-DOM (real app.js,
fake data only): each race is replayed -- start save, logout-
clear + member login (or epoch move while the step-up dialog is
open), land the late success/error -- and the metadata/flash/
reload/send must be discarded; fresh saves (incl. destructive
step-up saves) still render, flash/warn, and chain loadBackups,
and a fresh session-dead error still bounces to #/login.

Not claimed here: Audit27 auth Lows L1-L5 (remaining unguarded
mutation completions, askSecret rechecks on other handlers,
poll/timer chains, unknown JSON keys on auth routes, API-key
scope reach case). The askSecret recheck added here covers only
the two schedule-save handlers, per the M1 fix shape.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
JS = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")


def segment(start_marker, end_marker):
    return JS.split(start_marker, 1)[1].split(end_marker, 1)[0]


class StaticEpochScheduleSaveTest(unittest.TestCase):
    def test_backup_schedule_save_guarded(self):
        seg = segment('el("sched-save-btn").addEventListener',
                      'el("sched-run-btn").addEventListener')
        self.assertIn("var epoch = perUserEpoch();", seg)
        # Capture precedes the step-up dialog and the POST.
        self.assertLess(seg.index("perUserEpoch()"),
                        seg.index("askSecret("))
        self.assertLess(seg.index("perUserEpoch()"),
                        seg.index('api("POST", "/api/v1/backup/schedule"'))
        # Stale discard precedes render, flash, pruned warning,
        # and the chained loadBackups under the newer session.
        stale = seg.index("if (perUserStale(epoch)) return;")
        for marker in ("renderSchedule(data.schedule",
                       'flash("sched_saved")',
                       'showError(t("sched_pruned")',
                       "return loadBackups();"):
            self.assertLess(stale, seg.index(marker), marker)
        # Destructive path rechecks the epoch after askSecret,
        # before the password is adopted / the act is sent.
        self.assertIn("if (pw && !perUserStale(epoch))", seg)
        # Stale errors are dropped, not handed to handleErr.
        self.assertIn("if (!perUserStale(epoch)) handleErr(e, true);",
                      seg)

    def test_report_schedule_save_guarded(self):
        seg = segment('el("report-save-btn").addEventListener',
                      'el("report-run-btn").addEventListener')
        self.assertIn("var epoch = perUserEpoch();", seg)
        self.assertLess(seg.index("perUserEpoch()"),
                        seg.index("askSecret("))
        self.assertLess(seg.index("perUserEpoch()"),
                        seg.index('api("POST", "/api/v1/reports/schedule"'))
        stale = seg.index("if (perUserStale(epoch)) return;")
        for marker in ("renderReportSchedule(data.schedule",
                       'flash("report_saved")',
                       'showError(t("report_pruned")'):
            self.assertLess(stale, seg.index(marker), marker)
        self.assertIn("if (pw && !perUserStale(epoch))", seg)
        self.assertIn("if (!perUserStale(epoch)) handleErr(e, true);",
                      seg)

    def test_textcontent_only(self):
        self.assertNotIn("inner" + "HTML", JS)


STUB = r"""
class El {
  constructor(id) { this.id = id || ""; this.children = [];
    this.value = ""; this.textContent = ""; this.hidden = false;
    this.disabled = false; this.checked = false; this.className = "";
    this.dataset = {}; this.style = {}; this.attrs = {};
    this._listeners = {}; this.options = []; this.clicked = 0;
    this.files = []; }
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
var Blob = function () {};
var pending = [];
function fetch(url, options) {
  return new Promise(res => pending.push({
    url: String(url),
    method: (options && options.method) || "GET", res: res }));
}
"""

SCENARIOS = r"""
function takePending(part, method) {
  var i = pending.findIndex(p => p.url.indexOf(part) !== -1 &&
    (!method || p.method === method));
  if (i === -1) throw new Error("no pending fetch for " + part +
    " have " + pending.map(p => p.method + " " + p.url).join(","));
  return pending.splice(i, 1)[0];
}
function hasPending(part, method) {
  return pending.some(p => p.url.indexOf(part) !== -1 &&
    (!method || p.method === method));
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
function click(id) { return el(id)._listeners.click[0](); }
function asAdmin() {
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  state.csrf = "admin-csrf"; renderUser();
}
function logoutClear() {
  state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
}
function asMember() {
  state.user = { id: 2, role: "user", email: "b@example.com" };
  state.csrf = "member-csrf"; renderUser();
  location.hash = "#/tables";
  el("error-box").hidden = true; el("error-box").textContent = "";
  el("flash").hidden = true; el("flash").textContent = "";
}
function texts(node) {
  var out = node.textContent || "";
  (node.children || []).forEach(c => { out += " " + texts(c); });
  return out;
}
function resetBanners() {
  el("flash").hidden = true; el("flash").textContent = "";
  el("error-box").hidden = true; el("error-box").textContent = "";
}
function schedSetup(destructive) {
  asAdmin(); resetBanners();
  el("sched-status").textContent = "";
  clear(el("sched-failures"));
  state.lastSchedule = destructive
    ? { enabled: true, cadence: "daily", retention: 7,
        scheduled_count: 0 }
    : { enabled: false, cadence: "daily", retention: 7,
        scheduled_count: 0 };
  el("sched-enabled").checked = !destructive;
  el("sched-cadence").value = "daily";
  el("sched-weekday").value = "0"; el("sched-time").value = "02:30";
  el("sched-retention").value = "7";
}
function reportSetup(destructive) {
  asAdmin(); resetBanners();
  el("report-status").textContent = "";
  clear(el("report-failures")); clear(el("report-history"));
  state.lastReportSchedule = destructive
    ? { enabled: true, cadence: "daily", retention: 30,
        deliver_outbox: false, history: [] }
    : { enabled: false, cadence: "daily", retention: 30,
        deliver_outbox: false, history: [] };
  el("report-enabled").checked = !destructive;
  el("report-cadence").value = "daily";
  el("report-weekday").value = "0"; el("report-time").value = "08:00";
  el("report-retention").value = "30";
  el("report-deliver").checked = false;
}
function submitSecretDialog() {
  var dlg = document.body.children[document.body.children.length - 1];
  var form = dlg.children[0];
  form.children[1].value = "fake-pw";
  form._listeners.submit[0]({ preventDefault() {} });
}
var SCHED = { enabled: true, cadence: "daily", daily_at: "02:30",
  weekday: 0, retention: 7, next_run: "2027-01-01T02:30:00",
  scheduled_count: 3, scheduled_total_bytes: 1234,
  last_backup: { filename: "FAKE-BACKUP-NAME.zip",
    created_at: "2026-12-30T02:30:00", size_bytes: 999 },
  last_run: { status: "done", finished_at: 1798650000,
    last_error: "FAKE-FAILURE-TEXT" },
  recent_failures: [{ id: 9, status: "dead",
    finished_at: 1798650000, last_error: "FAKE-FAILURE-TEXT" }],
  pruned: [] };
var RSCHED = { enabled: true, cadence: "daily", daily_at: "08:00",
  weekday: 0, retention: 30, deliver_outbox: false,
  next_run: "2027-01-01T08:00:00",
  history: [{ filename: "FAKE-REPORT-2026-12-30.json",
    cadence: "daily", created_at: "2026-12-30T08:00:00",
    size_bytes: 555 }],
  recent_failures: [], warnings: [], pruned: [] };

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

  /* 1. Backup schedule save lands after logout + member login:
        no status/failures render, no state adoption, no flash or
        pruned warning, no loadBackups under the member session */
  schedSetup(false);
  click("sched-save-btn"); await ticks(2);
  var e1 = takePending("/api/v1/backup/schedule", "POST");
  logoutClear(); asMember();
  var prunedSched = Object.assign({}, SCHED, { pruned: ["x.zip"] });
  respond(e1, { schedule: prunedSched }); await ticks(4);
  out.schedSaveStale = {
    status: el("sched-status").textContent,
    failures: texts(el("sched-failures")).trim(),
    flashHidden: el("flash").hidden,
    errorHidden: el("error-box").hidden,
    error: el("error-box").textContent,
    loadBackupsIssued: hasPending("/api/v1/backup", "GET"),
    lastScheduleSet: !!state.lastSchedule,
    user: state.user && state.user.id, csrf: state.csrf };
  pending.length = 0;

  /* 2. Backup schedule save fresh still renders, warns on prune,
        and chains loadBackups */
  schedSetup(false);
  click("sched-save-btn"); await ticks(2);
  respond(takePending("/api/v1/backup/schedule", "POST"),
    { schedule: prunedSched });
  await ticks(3);
  var chained = hasPending("/api/v1/backup", "GET");
  if (chained) {
    respond(takePending("/api/v1/backup", "GET"),
      { backups: [], schedule: SCHED });
  }
  await ticks(4);
  out.schedSaveFresh = {
    statusHasFake: el("sched-status").textContent
      .indexOf("FAKE-BACKUP-NAME.zip") !== -1,
    failuresHasFake: texts(el("sched-failures"))
      .indexOf("FAKE-FAILURE-TEXT") !== -1,
    errorShown: !el("error-box").hidden &&
      el("error-box").textContent.length > 0,
    loadBackupsIssued: chained,
    lastScheduleSet: !!state.lastSchedule };
  pending.length = 0;

  /* 3. Stale backup-save error must not clear the member */
  schedSetup(false);
  click("sched-save-btn"); await ticks(2);
  var e3 = takePending("/api/v1/backup/schedule", "POST");
  logoutClear(); asMember();
  respondErr(e3, 401); await ticks(4);
  out.schedSaveStaleError = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash,
    errorHidden: el("error-box").hidden };
  pending.length = 0;

  /* 4. Fresh session-dead backup-save error still bounces */
  schedSetup(false);
  location.hash = "#/backup";
  click("sched-save-btn"); await ticks(2);
  respondErr(takePending("/api/v1/backup/schedule", "POST"), 401);
  await ticks(4);
  out.schedSaveFreshError = { user: state.user, hash: location.hash,
    errorHidden: el("error-box").hidden };
  pending.length = 0;

  /* 5. Report schedule save lands after logout + member login */
  reportSetup(false);
  click("report-save-btn"); await ticks(2);
  var e5 = takePending("/api/v1/reports/schedule", "POST");
  logoutClear(); asMember();
  var prunedReport = Object.assign({}, RSCHED, { pruned: ["x.json"] });
  respond(e5, { schedule: prunedReport }); await ticks(4);
  out.reportSaveStale = {
    status: el("report-status").textContent,
    history: texts(el("report-history")).trim(),
    flashHidden: el("flash").hidden,
    errorHidden: el("error-box").hidden,
    error: el("error-box").textContent,
    lastReportScheduleSet: !!state.lastReportSchedule,
    user: state.user && state.user.id, csrf: state.csrf };
  pending.length = 0;

  /* 6. Report schedule save fresh still renders + flashes */
  reportSetup(false);
  click("report-save-btn"); await ticks(2);
  respond(takePending("/api/v1/reports/schedule", "POST"),
    { schedule: RSCHED });
  await ticks(4);
  out.reportSaveFresh = {
    statusSet: el("report-status").textContent.length > 0,
    historyChildren: el("report-history").children.length,
    flashShown: !el("flash").hidden &&
      el("flash").textContent.length > 0,
    lastReportScheduleSet: !!state.lastReportSchedule };
  pending.length = 0;

  /* 7. Stale report-save error must not clear the member */
  reportSetup(false);
  click("report-save-btn"); await ticks(2);
  var e7 = takePending("/api/v1/reports/schedule", "POST");
  logoutClear(); asMember();
  respondErr(e7, 401); await ticks(4);
  out.reportSaveStaleError = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash,
    errorHidden: el("error-box").hidden };
  pending.length = 0;

  /* 8. Destructive backup save: epoch moves while the step-up
        dialog is open -> submitting must not send the act */
  schedSetup(true);
  click("sched-save-btn"); await ticks(2);
  perUserGeneration += 1; /* new-session epoch bump, dialog open */
  asMember();
  submitSecretDialog(); await ticks(4);
  out.schedDestructiveStaleSend = {
    postIssued: hasPending("/api/v1/backup/schedule", "POST"),
    user: state.user && state.user.id };
  pending.length = 0;

  /* 9. Destructive backup save fresh: step-up sends, renders,
        flashes, chains loadBackups */
  schedSetup(true);
  click("sched-save-btn"); await ticks(2);
  submitSecretDialog(); await ticks(3);
  var e9 = hasPending("/api/v1/backup/schedule", "POST");
  if (e9) {
    respond(takePending("/api/v1/backup/schedule", "POST"),
      { schedule: SCHED });
  }
  await ticks(3);
  var chained9 = hasPending("/api/v1/backup", "GET");
  if (chained9) {
    respond(takePending("/api/v1/backup", "GET"),
      { backups: [], schedule: SCHED });
  }
  await ticks(4);
  out.schedDestructiveFresh = { postIssued: e9,
    statusHasFake: el("sched-status").textContent
      .indexOf("FAKE-BACKUP-NAME.zip") !== -1,
    flashShown: !el("flash").hidden &&
      el("flash").textContent.length > 0,
    loadBackupsIssued: chained9 };
  pending.length = 0;

  /* 10. Destructive report save: epoch moves while the step-up
         dialog is open -> submitting must not send the act */
  reportSetup(true);
  click("report-save-btn"); await ticks(2);
  perUserGeneration += 1;
  asMember();
  submitSecretDialog(); await ticks(4);
  out.reportDestructiveStaleSend = {
    postIssued: hasPending("/api/v1/reports/schedule", "POST"),
    user: state.user && state.user.id };
  pending.length = 0;

  /* 11. Destructive report save fresh: step-up sends + renders */
  reportSetup(true);
  click("report-save-btn"); await ticks(2);
  submitSecretDialog(); await ticks(3);
  var e11 = hasPending("/api/v1/reports/schedule", "POST");
  if (e11) {
    respond(takePending("/api/v1/reports/schedule", "POST"),
      { schedule: RSCHED });
  }
  await ticks(4);
  out.reportDestructiveFresh = { postIssued: e11,
    statusSet: el("report-status").textContent.length > 0,
    historyChildren: el("report-history").children.length,
    flashShown: !el("flash").hidden &&
      el("flash").textContent.length > 0 };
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
                prefix="gharbase-task587-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def test_backup_save_stale_discarded_fresh_renders(self):
        stale = self.out["schedSaveStale"]
        self.assertEqual(stale["status"], "")
        self.assertEqual(stale["failures"], "")
        self.assertTrue(stale["flashHidden"])
        self.assertTrue(stale["errorHidden"])
        self.assertEqual(stale["error"], "")
        self.assertFalse(stale["loadBackupsIssued"])
        self.assertFalse(stale["lastScheduleSet"])
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["csrf"], "member-csrf")
        fresh = self.out["schedSaveFresh"]
        self.assertTrue(fresh["statusHasFake"])
        self.assertTrue(fresh["failuresHasFake"])
        self.assertTrue(fresh["errorShown"])
        self.assertTrue(fresh["loadBackupsIssued"])
        self.assertTrue(fresh["lastScheduleSet"])

    def test_backup_save_stale_error_keeps_member_fresh_bounces(self):
        stale = self.out["schedSaveStaleError"]
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["csrf"], "member-csrf")
        self.assertEqual(stale["hash"], "#/tables")
        self.assertTrue(stale["errorHidden"])
        fresh = self.out["schedSaveFreshError"]
        self.assertIsNone(fresh["user"])
        self.assertEqual(fresh["hash"], "#/login")
        self.assertFalse(fresh["errorHidden"])

    def test_report_save_stale_discarded_fresh_renders(self):
        stale = self.out["reportSaveStale"]
        self.assertEqual(stale["status"], "")
        self.assertEqual(stale["history"], "")
        self.assertTrue(stale["flashHidden"])
        self.assertTrue(stale["errorHidden"])
        self.assertEqual(stale["error"], "")
        self.assertFalse(stale["lastReportScheduleSet"])
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["csrf"], "member-csrf")
        fresh = self.out["reportSaveFresh"]
        self.assertTrue(fresh["statusSet"])
        self.assertGreater(fresh["historyChildren"], 0)
        self.assertTrue(fresh["flashShown"])
        self.assertTrue(fresh["lastReportScheduleSet"])

    def test_report_save_stale_error_keeps_member(self):
        stale = self.out["reportSaveStaleError"]
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["csrf"], "member-csrf")
        self.assertEqual(stale["hash"], "#/tables")
        self.assertTrue(stale["errorHidden"])

    def test_destructive_saves_never_send_stale(self):
        sched = self.out["schedDestructiveStaleSend"]
        self.assertFalse(sched["postIssued"])
        self.assertEqual(sched["user"], 2)
        report = self.out["reportDestructiveStaleSend"]
        self.assertFalse(report["postIssued"])
        self.assertEqual(report["user"], 2)

    def test_destructive_saves_fresh_still_send_and_render(self):
        sched = self.out["schedDestructiveFresh"]
        self.assertTrue(sched["postIssued"])
        self.assertTrue(sched["statusHasFake"])
        self.assertTrue(sched["flashShown"])
        self.assertTrue(sched["loadBackupsIssued"])
        report = self.out["reportDestructiveFresh"]
        self.assertTrue(report["postIssued"])
        self.assertTrue(report["statusSet"])
        self.assertGreater(report["historyChildren"], 0)
        self.assertTrue(report["flashShown"])


if __name__ == "__main__":
    unittest.main()
