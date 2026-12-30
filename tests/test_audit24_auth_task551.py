#!/usr/bin/env python3
"""Task 551: Audit24 auth M1 -- search-everywhere results survive
logout / user switch, and in-flight per-user responses repopulate
cleared state.

Static: clear path covers search results/query/summary, the epoch
bump sits in clearPerUserState/afterAuth, every per-user loader
checks perUserStale, public health is not guarded.
Node stub-DOM (real app.js, fake data only): rendered search rows
clear on logout and on login-as-different-user; late activity /
search / reports / wizard responses landing after the clear are
discarded; a fresh fetch after the clear still renders. The two
Audit24 Low overlap items on the same path (restore-password,
activity filter) are also exercised here. Task 555 later fixed
the rest of that Low (row-form draft via resetRowForm, MFA status
text); the stub El carries form reset() for that clear path.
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


class StaticEpochTest(unittest.TestCase):
    def test_clear_path_covers_search_and_bumps_epoch(self):
        body = function_body("clearPerUserState")
        self.assertIn("perUserGeneration += 1", body)
        self.assertIn("clearGlobalSearch()", body)
        clear_search = function_body("clearGlobalSearch")
        for needle in ("gsearch-results", "gsearch-summary",
                       "gsearch-q", "gsearch-clear"):
            self.assertIn(needle, clear_search)
        self.assertIn("clearGlobalSearch()",
                      function_body("loadGlobalSearch"))

    def test_new_session_bumps_epoch(self):
        body = function_body("afterAuth")
        self.assertIn("clearPerUserState()", body)
        self.assertIn("perUserGeneration += 1", body)

    def test_per_user_loaders_check_epoch(self):
        for name in ("loadActivity", "loadReports", "loadWizard",
                     "loadTables", "loadRows", "loadFiles",
                     "loadBackups", "loadKeys", "loadJobs",
                     "loadWebhooks", "loadUsers", "loadAccount",
                     "loadQuota", "loadStart", "loadReferenceOptions"):
            body = function_body(name)
            self.assertIn("perUserEpoch()", body, name)
            self.assertIn("perUserStale(epoch)", body, name)
        # Search submit handler is anonymous; check its segment.
        segment = JS.split('el("gsearch-form")', 1)[1] \
                    .split('el("gsearch-clear").addEventListener',
                           1)[0]
        self.assertIn("perUserEpoch()", segment)
        self.assertIn("perUserStale(epoch)", segment)
        self.assertIn("renderGlobalResults", segment)

    def test_stale_response_cannot_readopt_csrf(self):
        self.assertIn("!perUserStale(epoch)", function_body("api"))

    def test_public_health_not_guarded(self):
        # /health is public status only, not per-user data; a logout
        # must not freeze the status dot.
        self.assertNotIn("perUserStale", function_body("loadHealth"))

    def test_low_overlap_same_path_items(self):
        self.assertIn("restore-password",
                      function_body("clearAllSecrets"))
        self.assertIn("activity-filter-text",
                      function_body("clearActivity"))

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
function searchDom() {
  return { kids: el("gsearch-results").children.length,
    summary: el("gsearch-summary").textContent,
    query: el("gsearch-q").value,
    clearHidden: el("gsearch-clear").hidden };
}
function renderFakeSearch() {
  el("gsearch-q").value = "secretword";
  el("gsearch-clear").hidden = false;
  renderGlobalResults([{ table: { name: "vault",
      columns: [{ name: "note", type: "text" }] },
    rows: [{ id: 7, note: "FAKE-ROW-VALUE" }], more: false }], false);
}
(async function () {
  var out = {};
  /* init: loadMe refuses, health ok, board fetch refused */
  respondErr(takePending("/api/v1/auth/me"), 401);
  respond(takePending("/health"), { status: "ok" });
  await ticks(4);
  if (pending.some(p => p.url.indexOf("/health") !== -1)) {
    respond(takePending("/health"), { status: "ok" });
  }
  if (pending.some(p => p.url.indexOf("/api/v1/board") !== -1)) {
    respondErr(takePending("/api/v1/board"), 500);
  }
  await ticks(4);
  out.pendingAfterInit = pending.length;

  /* 1. search + restore-pw + activity filter clear on logout */
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  renderFakeSearch();
  out.searchBefore = searchDom();
  el("restore-password").value = "fake-restore-value";
  el("activity-filter-text").value = "admin@example.com";
  el("activity-filter-result").value = "ok";
  state.user = null; clearAllSecrets(); loadGlobalSearch();
  out.searchAfterLogout = searchDom();
  out.restorePwAfterLogout = el("restore-password").value;
  out.activityFilterAfterLogout = el("activity-filter-text").value;
  out.activityFilterResultAfterLogout =
    el("activity-filter-result").value;

  /* 2. search clears on login as a different user */
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  renderFakeSearch();
  afterAuth({ user: { id: 2, role: "user",
    email: "b@example.com" } });
  out.searchAfterSwitch = searchDom();
  out.userAfterSwitch = state.user && state.user.id;

  /* 3. late activity response after logout-clear is discarded */
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  var pAct = loadActivity();
  var auditFetch = takePending("/api/v1/audit");
  state.user = null; clearAllSecrets();
  out.activityDuringFlight = { kids: el("activity-list").children.length,
    last: !!state.lastActivity };
  respond(auditFetch, { total: 1, events: [{ action: "auth.login",
    result: "success", ts: new Date().toISOString(),
    actor: "admin@example.com", target: "user:1" }] });
  await Promise.race([pAct, ticks(5)]);
  var reportsIssued = pending.some(
    p => p.url.indexOf("/api/v1/reports") !== -1);
  if (reportsIssued) {
    respond(takePending("/api/v1/reports"),
      { schedule: { history: [] } });
    await pAct; await ticks(3);
  }
  out.activityAfterLate = { kids: el("activity-list").children.length,
    summary: el("activity-summary").textContent,
    last: !!state.lastActivity,
    reportsFetchIssued: reportsIssued };

  /* 4. late search response after logout-clear is discarded */
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  el("gsearch-q").value = "secretword";
  el("gsearch-form")._listeners.submit[0](
    { preventDefault: function () {} });
  respond(takePending("/api/v1/tables"),
    [{ name: "vault", columns: [{ name: "note", type: "text" }] }]);
  await ticks(4);
  var rowsFetch = takePending("/rows?");
  state.user = null; clearAllSecrets(); loadGlobalSearch();
  respond(rowsFetch, { rows: [{ id: 7, note: "FAKE-ROW-VALUE" }],
    total: 1 });
  await ticks(5);
  out.searchAfterLate = searchDom();

  /* 5. late reports response after clear is discarded */
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  var pRep = loadReports();
  var repFetch = takePending("/api/v1/reports");
  state.user = null; clearAllSecrets();
  respond(repFetch, { schedule: { enabled: false, cadence: "daily",
    weekday: 0, daily_at: "08:00", retention: 30,
    deliver_outbox: false, next_run: null, latest: null,
    history: [], recent_failures: [] } });
  await pRep; await ticks(3);
  out.reportsAfterLate = { schedule: !!state.lastReportSchedule,
    viewing: !!state.reportViewing,
    historyKids: el("report-history").children.length };

  /* 6. late wizard responses after clear are discarded */
  state.user = { id: 1, role: "admin", email: "a@example.com" };
  loadWizard();
  var wizTables = takePending("/api/v1/tables");
  var wizBackups = takePending("/api/v1/backup");
  state.user = null; clearAllSecrets();
  respond(wizTables, ["vault"]);
  respond(wizBackups, { backups: [{ filename: "fake.zip" }],
    encrypted_backups: [] });
  await ticks(5);
  out.wizardAfterLate = { tables: state.wizTables.length,
    backups: state.wizBackups.length };

  /* 7. fresh activity fetch after the clear still renders */
  state.user = { id: 9, role: "admin", email: "c@example.com" };
  var pFresh = loadActivity();
  respond(takePending("/api/v1/audit"), { total: 1,
    events: [{ action: "auth.login", result: "success",
      ts: new Date().toISOString(), actor: "c@example.com",
      target: "user:9" }] });
  await ticks(4);
  respond(takePending("/api/v1/reports"),
    { schedule: { history: [] } });
  await pFresh; await ticks(3);
  out.activityFresh = { kids: el("activity-list").children.length,
    last: !!state.lastActivity };
  console.log(JSON.stringify(out));
  process.exit(0); /* board refresh timer would hold node open */
})().catch(function (e) {
  console.error(e && e.stack || e); process.exit(1);
});
"""


@unittest.skipUnless(shutil.which("node"), "node not available")
class NodeStubDomTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(
                prefix="gharbase-task551-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def test_search_clears_on_logout(self):
        self.assertEqual(self.out["searchBefore"]["kids"], 1)
        self.assertEqual(self.out["searchBefore"]["query"],
                         "secretword")
        after = self.out["searchAfterLogout"]
        self.assertEqual(after["kids"], 0)
        self.assertEqual(after["summary"], "")
        self.assertEqual(after["query"], "")
        self.assertTrue(after["clearHidden"])

    def test_low_overlap_items_clear_on_logout(self):
        self.assertEqual(self.out["restorePwAfterLogout"], "")
        self.assertEqual(self.out["activityFilterAfterLogout"], "")
        self.assertEqual(
            self.out["activityFilterResultAfterLogout"], "")

    def test_search_clears_on_user_switch(self):
        after = self.out["searchAfterSwitch"]
        self.assertEqual(after["kids"], 0)
        self.assertEqual(after["summary"], "")
        self.assertEqual(after["query"], "")
        self.assertEqual(self.out["userAfterSwitch"], 2)

    def test_late_activity_discarded(self):
        self.assertEqual(self.out["activityDuringFlight"]["kids"], 0)
        after = self.out["activityAfterLate"]
        self.assertEqual(after["kids"], 0)
        self.assertEqual(after["summary"], "")
        self.assertFalse(after["last"])
        self.assertFalse(after["reportsFetchIssued"])

    def test_late_search_discarded(self):
        after = self.out["searchAfterLate"]
        self.assertEqual(after["kids"], 0)
        self.assertEqual(after["summary"], "")
        self.assertEqual(after["query"], "")

    def test_late_reports_and_wizard_discarded(self):
        self.assertFalse(self.out["reportsAfterLate"]["schedule"])
        self.assertFalse(self.out["reportsAfterLate"]["viewing"])
        self.assertEqual(self.out["wizardAfterLate"]["tables"], 0)
        self.assertEqual(self.out["wizardAfterLate"]["backups"], 0)

    def test_fresh_fetch_still_renders(self):
        self.assertEqual(self.out["activityFresh"]["kids"], 1)
        self.assertTrue(self.out["activityFresh"]["last"])


if __name__ == "__main__":
    unittest.main()
