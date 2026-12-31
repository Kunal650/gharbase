#!/usr/bin/env python3
"""Task 591: Audit27 auth Lows L1-L5 (canonical v92 base).

L1 remaining unguarded mutation completions (webhook
   enable/disable/test/delete, API-key revoke, row create/patch/
   delete, file delete/upload, create-table, MFA disable) now
   capture perUserEpoch() and discard a stale completion whole:
   no flash, no chained reload, no form reset, no stale error.
   (Admin reset-MFA, restore and deactivate/activate were
   already guarded in v92 by the Audit26 L1/L2 merge.)
L2 askSecret step-ups for webhook enable/test/delete and
   cross-owner key revoke re-check the epoch before send, so a
   stale act is never sent under the newer session.
   Schedule-save destructive saves are Audit27 Medium M1
   (Task 587 parallel branch) -- deliberately not touched here.
L3 poll/timer/probe chains (report-run poll, backup
   schedule-run timer, probeStartFirstRow) capture the epoch
   and stop before the next request after a user switch.
L4 auth-route unknown JSON keys: already fixed in canonical
   v92 by fuzz41 (Task 580) -- regression-tested live here,
   no code change in this slice.
L5 API-key scope reach lowercases to the real lowercase-only
   table-name shape (read:DUKAAN -> live read:dukaan) and a
   reach that can never name a table (read:_dukaan) refuses
   typed instead of minting a silently dead key.

Stub-DOM replays the Audit27 probe4 shapes against real app.js
(fake data only); live tests use loopback + temp dirs.
"""
from __future__ import annotations

import http.client
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.api_keys import (  # noqa: E402
    ValidationError, has_scope, normalize_scopes)
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402

JS = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")
APP_PY = (ROOT / "gharbase" / "app.py").read_text(encoding="utf-8")


def segment(start_marker, end_marker):
    return JS.split(start_marker, 1)[1].split(end_marker, 1)[0]


class StaticAuthLowsTest(unittest.TestCase):
    def test_l1_l2_l3_handlers_epoch_guarded(self):
        for name, seg in {
            "probe": segment("function probeStartFirstRow",
                             "function renderStartSteps"),
            "create-table": segment(
                'el("create-table-form").addEventListener',
                "/* ---------------- rows"),
            "row delete": segment("function renderRows",
                                  "function forceDeleteRow"),
            "row form": segment('el("row-form").addEventListener',
                                "/* ---------------- CSV import"),
            "file delete": segment("function renderFiles",
                                   "function showPreview"),
            "file upload": segment(
                'el("upload-form").addEventListener',
                "/* ---------------- backup"),
            "sched-run timer": segment(
                'el("sched-run-btn").addEventListener',
                "/* Task 118"),
            "report-run poll": segment(
                'el("report-run-btn").addEventListener',
                "/* Audit11 L3"),
            "key revoke": segment("function renderKeys",
                                  "function loadKeyTables"),
            "mfa disable": segment(
                'el("mfa-disable-form").addEventListener',
                "/* ---------------- webhooks"),
            "webhooks": segment("function renderWebhooks",
                                "function loadWebhooks"),
        }.items():
            self.assertIn("perUserEpoch()", seg, name)
            self.assertIn("perUserStale(epoch)", seg, name)
            self.assertIn("Audit27 auth L", seg, name)

    def test_l2_asksecret_rechecks_before_send(self):
        hooks = segment("function renderWebhooks",
                        "function loadWebhooks")
        # enable, test, delete (+ rotate from Audit25).
        self.assertGreaterEqual(
            hooks.count("perUserStale(epoch)) return"), 3)
        self.assertIn("if (pw && !perUserStale(epoch))", hooks)
        keys = segment("function renderKeys", "function loadKeyTables")
        self.assertIn(
            "if (perUserStale(epoch)) return; /* stale: never send */",
            keys)

    def test_schedule_save_not_touched_by_this_slice(self):
        # Audit27 Medium M1 (Task 587) merged canonical v93;
        # at merge v94 the guard is present exactly once.
        for seg in (segment('el("sched-save-btn").addEventListener',
                            'el("sched-run-btn").addEventListener'),
                    segment('el("report-save-btn").addEventListener',
                            'el("report-run-btn").addEventListener')):
            self.assertIn("Audit27 auth M1", seg)
            self.assertIn("perUserStale(epoch)", seg)

    def test_l4_unknown_key_refusals_present_in_canonical(self):
        # fuzz41 (Task 580) already in v92: every auth route the
        # Audit27 L4 probe named refuses unknown keys.
        for allowed in ('{"email", "password"}',
                        '{"challenge_token", "code"}',
                        '{"current_password", "new_password"}'):
            self.assertIn(allowed, APP_PY)
        self.assertGreaterEqual(
            APP_PY.count('_refuse_unknown_keys(\n'
                          '                        '
                          'self._read_optional_json(), set(), '
                          '"Logout")'), 2)

    def test_textcontent_only(self):
        self.assertNotIn("inner" + "HTML", JS)


class TestL5ScopeCase(unittest.TestCase):
    def test_reach_lowercases_to_live_table(self):
        self.assertEqual(normalize_scopes(["read:DUKAAN"]),
                         ("read:dukaan",))
        self.assertEqual(normalize_scopes(["READ:Dukaan", "read:dukaan"]),
                         ("read:dukaan",))
        self.assertTrue(has_scope(["read:DUKAAN"], "read", "dukaan"))
        self.assertTrue(has_scope(["Write:Orders"], "write", "orders"))
        self.assertFalse(has_scope(["read:DUKAAN"], "read", "grahak"))

    def test_dead_reach_refuses_typed(self):
        for bad in (["read:_dukaan"], ["read:9dukaan"],
                    ["read:dukaan-1"], ["read:" + "a" * 64]):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                normalize_scopes(bad)
        # Table argument is the real lowercase shape only.
        with self.assertRaises(ValidationError):
            has_scope(["read:dukaan"], "read", "DUKAAN")
        with self.assertRaises(ValidationError):
            has_scope(["read:dukaan"], "read", "_dukaan")

    def test_global_and_normal_scopes_unchanged(self):
        self.assertEqual(normalize_scopes(["READ", "write:*"]),
                         ("read:*", "write:*"))
        self.assertTrue(has_scope(["admin"], "write", "dukaan"))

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
function buttonsOf(listId) {
  return el(listId).children[0].children
    .filter(c => c.id === "button");
}
function hookData(enabled) {
  return { webhooks: [{ id: 7, name: "hook", enabled: enabled,
    url: "https://example.com/x", events: ["row.created"],
    tables: [], fields: [], consecutive_dead: 0 }],
    counts: { endpoints: 1, deliveries: {} } };
}

(async function () {
  var out = {};
  respondErr(takePending("/api/v1/auth/me"), 401);
  await ticks(4);
  if (hasPending("/api/v1/board")) {
    respondErr(takePending("/api/v1/board"), 500, "boom");
  }
  if (hasPending("/health")) respond(takePending("/health"),
    { status: "ok" });
  await ticks(4);
  pending.length = 0;

  /* L1: webhook disable stale flash/reload discarded */
  asAdmin(); renderWebhooks(hookData(true));
  buttonsOf("webhooks-list")[1]._listeners.click[0]();
  await ticks(2);
  var wd = takePending("/api/v1/webhooks/7");
  logoutClear(); asNewUser(); resetFlash();
  respond(wd, {}); await ticks(4);
  out.webhookDisableStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    reload: hasPending("/api/v1/webhooks") };
  pending.length = 0;

  /* L1/L2: webhook enable dialog answered after clear: never sent.
     (clearAllSecrets cancels the dialog, resolving null.) */
  asAdmin(); renderWebhooks(hookData(false));
  buttonsOf("webhooks-list")[1]._listeners.click[0]();
  await ticks(2);
  perUserGeneration += 1; /* epoch moved, dialog still open */
  answerSecret("admin-pw"); await ticks(3);
  out.webhookEnableStaleBeforeSend = {
    sent: hasPending("/api/v1/webhooks/7") };
  pending.length = 0;

  /* L1/L2: webhook test stale completion discarded */
  asAdmin(); renderWebhooks(hookData(true));
  buttonsOf("webhooks-list")[2]._listeners.click[0]();
  await ticks(2);
  answerSecret("admin-pw"); await ticks(3);
  var wt = takePending("/test");
  logoutClear(); asNewUser(); resetFlash();
  respond(wt, { delivery: { status: "delivered",
    status_code: 200 } }); await ticks(4);
  out.webhookTestStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    reload: hasPending("/api/v1/webhooks") };
  pending.length = 0;

  /* L1/L2: webhook delete stale completion discarded, form kept */
  asAdmin(); renderWebhooks(hookData(true));
  state.editingWebhookId = 7;
  buttonsOf("webhooks-list")[5]._listeners.click[0]();
  await ticks(2);
  answerSecret("admin-pw"); await ticks(3);
  var wdel = takePending("/api/v1/webhooks/7");
  logoutClear(); asNewUser(); resetFlash();
  state.editingWebhookId = 7;
  respond(wdel, {}); await ticks(4);
  out.webhookDeleteStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    reload: hasPending("/api/v1/webhooks"),
    editingKept: state.editingWebhookId };
  pending.length = 0;

  /* L1: webhook disable fresh still flashes + reloads */
  asAdmin(); renderWebhooks(hookData(true));
  buttonsOf("webhooks-list")[1]._listeners.click[0]();
  await ticks(2);
  respond(takePending("/api/v1/webhooks/7"), {}); await ticks(3);
  out.webhookDisableFresh = {
    flashSet: el("flash").textContent.length > 0,
    reload: hasPending("/api/v1/webhooks") };
  if (hasPending("/api/v1/webhooks")) {
    respond(takePending("/api/v1/webhooks"), hookData(false));
  }
  await ticks(3); pending.length = 0;

  /* L1/L2: cross-owner key revoke stale completion discarded */
  asAdmin();
  renderKeys([{ id: "k1", name: "key", prefix: "gb_live_x",
    scopes: ["read:dukaan"], owner_id: 9, expires_at: 2000000000,
    created_at: 1700000000, last_used_at: null,
    rate_limit_per_minute: 600, revoked_at: null }]);
  buttonsOf("keys-list")[1]._listeners.click[0]();
  await ticks(2);
  answerSecret("admin-pw"); await ticks(3);
  var kr = takePending("/api/v1/api-keys/k1");
  logoutClear(); asNewUser(); resetFlash();
  respond(kr, {}); await ticks(4);
  out.keyRevokeStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    reload: hasPending("/api/v1/api-keys") };
  pending.length = 0;

  /* L2: cross-owner revoke dialog cleared -> never sent */
  asAdmin();
  renderKeys([{ id: "k1", name: "key", prefix: "gb_live_x",
    scopes: ["read:dukaan"], owner_id: 9, expires_at: 2000000000,
    created_at: 1700000000, last_used_at: null,
    rate_limit_per_minute: 600, revoked_at: null }]);
  buttonsOf("keys-list")[1]._listeners.click[0]();
  await ticks(2);
  perUserGeneration += 1;
  answerSecret("admin-pw"); await ticks(3);
  out.keyRevokeStaleBeforeSend = {
    sent: hasPending("/api/v1/api-keys/k1") };
  pending.length = 0;

  /* L1: own key revoke fresh still flashes + reloads */
  asAdmin();
  renderKeys([{ id: "k2", name: "key", prefix: "gb_live_y",
    scopes: ["read:dukaan"], owner_id: 1, expires_at: 2000000000,
    created_at: 1700000000, last_used_at: null,
    rate_limit_per_minute: 600, revoked_at: null }]);
  buttonsOf("keys-list")[1]._listeners.click[0]();
  await ticks(3);
  respond(takePending("/api/v1/api-keys/k2"), {}); await ticks(3);
  out.keyRevokeFresh = {
    flashSet: el("flash").textContent.length > 0,
    reload: hasPending("/api/v1/api-keys") };
  pending.length = 0;

  /* L1: row create stale flash/reset/reload discarded */
  asAdmin();
  state.currentTable = { name: "dukaan", columns: [] };
  state.editingRowId = null; state.rowsSearchQuery = "";
  submit("row-form"); await ticks(2);
  var rc = takePending("/tables/dukaan/rows");
  logoutClear(); asNewUser(); resetFlash();
  respond(rc, {}); await ticks(4);
  out.rowCreateStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    reload: hasPending("/tables/dukaan/rows") };
  pending.length = 0;

  /* L1: row patch fresh still flashes */
  asAdmin();
  state.currentTable = { name: "dukaan", columns: [] };
  state.editingRowId = 5;
  submit("row-form"); await ticks(2);
  respond(takePending("/tables/dukaan/rows/5"), {}); await ticks(3);
  out.rowPatchFresh = {
    flashSet: el("flash").textContent.length > 0,
    reload: hasPending("/tables/dukaan/rows") };
  pending.length = 0;

  /* L1: row delete stale flash/reload discarded */
  asAdmin();
  state.currentTable = { name: "dukaan",
    columns: [{ name: "naam", type: "text" }] };
  state.lastRows = [{ id: 3, naam: "x" }]; state.rowsPage = 1;
  state.rowsTotal = 1; state.rowsSearchQuery = "";
  renderRows(state.lastRows);
  var rowCells = el("rows-body").children[0].children
    .filter(c => c.id === "td");
  var rowBtns = rowCells[rowCells.length - 1].children
    .filter(c => c.id === "button");
  rowBtns[1]._listeners.click[0](); await ticks(2);
  var rd = takePending("/tables/dukaan/rows/3");
  logoutClear(); asNewUser(); resetFlash();
  respond(rd, {}); await ticks(4);
  out.rowDeleteStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    reload: hasPending("/tables/dukaan/rows") };
  pending.length = 0;

  /* L1: file delete stale + upload stale discarded */
  asAdmin();
  renderFiles([{ id: 4, original_name: "a.txt", size: 3,
    content_type: "text/plain", created_at: "" }]);
  buttonsOf("files-list")[1]._listeners.click[0]();
  await ticks(2);
  var fd = takePending("/api/v1/files/4");
  logoutClear(); asNewUser(); resetFlash();
  respond(fd, {}); await ticks(4);
  out.fileDeleteStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    reload: hasPending("/api/v1/files") };
  pending.length = 0;

  asAdmin();
  el("upload-file").files = [{ name: "b.txt" }];
  submit("upload-form"); await ticks(2);
  var fu = takePending("/api/v1/files?filename=");
  logoutClear(); asNewUser(); resetFlash();
  respond(fu, {}); await ticks(4);
  out.fileUploadStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    reload: hasPending("/api/v1/files") };
  pending.length = 0;

  /* L1: upload fresh still flashes + reloads */
  asAdmin();
  el("upload-file").files = [{ name: "b.txt" }];
  submit("upload-form"); await ticks(2);
  respond(takePending("/api/v1/files?filename="), {});
  await ticks(3);
  out.fileUploadFresh = {
    flashSet: el("flash").textContent.length > 0,
    reload: hasPending("/api/v1/files") };
  pending.length = 0;

  /* L1: create-table stale flash/reset/reload discarded */
  asAdmin();
  el("table-name").value = "dukaan";
  var colRow = new El("div");
  colRow.querySelector = function (sel) {
    return { value: sel === ".col-name" ? "naam" : "text",
      checked: false };
  };
  el("column-rows").children = [colRow];
  submit("create-table-form"); await ticks(2);
  var ct = takePending("/api/v1/tables");
  logoutClear(); asNewUser(); resetFlash();
  el("table-name").value = "member-draft";
  respond(ct, {}); await ticks(4);
  out.createTableStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    nameKept: el("table-name").value,
    reload: hasPending("/api/v1/tables") };
  pending.length = 0;

  /* L1: MFA disable stale flash/reload discarded */
  asAdmin();
  el("mfa-disable-password").value = "pw";
  el("mfa-disable-code").value = "123456";
  submit("mfa-disable-form"); await ticks(2);
  var md = takePending("/auth/mfa/disable");
  logoutClear(); asNewUser(); resetFlash();
  respond(md, {}); await ticks(4);
  out.mfaDisableStale = { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    reload: hasPending("/auth/mfa/status") };
  pending.length = 0;

  /* L1: MFA disable fresh still flashes + reloads */
  asAdmin();
  el("mfa-disable-password").value = "pw";
  el("mfa-disable-code").value = "123456";
  submit("mfa-disable-form"); await ticks(2);
  respond(takePending("/auth/mfa/disable"), {}); await ticks(3);
  out.mfaDisableFresh = {
    flashSet: el("flash").textContent.length > 0,
    reload: hasPending("/auth/mfa/status") };
  pending.length = 0;

  /* L3: probe chain stops after user switch */
  asAdmin();
  var probeP = probeStartFirstRow(["dukaan", "grahak"]);
  await ticks(2);
  var pr = takePending("/tables/dukaan/rows");
  logoutClear(); asNewUser();
  respond(pr, { rows: [], total: 0 }); await ticks(4);
  out.probeStale = { result: await probeP,
    secondIssued: hasPending("/tables/grahak/rows") };
  pending.length = 0;

  /* L3: probe fresh still walks to the row */
  asAdmin();
  probeP = probeStartFirstRow(["dukaan", "grahak"]);
  await ticks(2);
  respond(takePending("/tables/dukaan/rows"),
    { rows: [], total: 0 }); await ticks(3);
  respond(takePending("/tables/grahak/rows"),
    { rows: [{ id: 1 }], total: 1 }); await ticks(3);
  out.probeFresh = { result: await probeP };
  pending.length = 0;

  /* L3: report-run poll stops after user switch */
  asAdmin();
  state.lastReportSchedule = { history: [{ filename: "old.json" }] };
  click("report-run-btn"); await ticks(2);
  respond(takePending("/reports/schedule/run"), {}); await ticks(3);
  var poll1 = takePending("/api/v1/reports");
  logoutClear(); asNewUser(); resetFlash();
  respond(poll1, { schedule: { history:
    [{ filename: "old.json" }] } });
  await new Promise(r => setTimeout(r, 1700));
  out.reportPollStale = {
    secondPoll: hasPending("/api/v1/reports"),
    flash: el("flash").textContent,
    error: el("error-box").textContent };
  pending.length = 0;

  /* L3: backup schedule-run timer does not fire under new user */
  asAdmin();
  click("sched-run-btn"); await ticks(2);
  respond(takePending("/backup/schedule/run"), {}); await ticks(3);
  logoutClear(); asNewUser(); resetFlash();
  await new Promise(r => setTimeout(r, 1700));
  out.schedTimerStale = {
    loadBackupsIssued: hasPending("/api/v1/backup"),
    flash: el("flash").textContent,
    error: el("error-box").textContent };
  pending.length = 0;

  /* L3: schedule-run fresh timer still reloads */
  asAdmin();
  click("sched-run-btn"); await ticks(2);
  respond(takePending("/backup/schedule/run"), {}); await ticks(3);
  await new Promise(r => setTimeout(r, 1700));
  out.schedTimerFresh = {
    loadBackupsIssued: hasPending("/api/v1/backup") };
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
                prefix="gharbase-task591-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def assertStale(self, key, reload_key="reload"):
        got = self.out[key]
        self.assertEqual(got["flash"], "", key)
        self.assertTrue(got["flashHidden"], key)
        self.assertFalse(got[reload_key], key)

    def test_l1_webhook_stale_and_fresh(self):
        self.assertStale("webhookDisableStale")
        self.assertStale("webhookTestStale")
        self.assertStale("webhookDeleteStale")
        self.assertEqual(self.out["webhookDeleteStale"]["editingKept"], 7)
        fresh = self.out["webhookDisableFresh"]
        self.assertTrue(fresh["flashSet"])
        self.assertTrue(fresh["reload"])

    def test_l2_asksecret_never_sent_stale(self):
        self.assertFalse(
            self.out["webhookEnableStaleBeforeSend"]["sent"])
        self.assertFalse(self.out["keyRevokeStaleBeforeSend"]["sent"])

    def test_l1_key_revoke_stale_and_fresh(self):
        self.assertStale("keyRevokeStale")
        fresh = self.out["keyRevokeFresh"]
        self.assertTrue(fresh["flashSet"])
        self.assertTrue(fresh["reload"])

    def test_l1_rows_files_table_mfa_stale_and_fresh(self):
        for key in ("rowCreateStale", "rowDeleteStale",
                    "fileDeleteStale", "fileUploadStale",
                    "createTableStale", "mfaDisableStale"):
            self.assertStale(key)
        self.assertEqual(
            self.out["createTableStale"]["nameKept"], "member-draft")
        for key in ("rowPatchFresh", "fileUploadFresh",
                    "mfaDisableFresh"):
            self.assertTrue(self.out[key]["flashSet"], key)
            self.assertTrue(self.out[key]["reload"], key)

    def test_l3_chains_stop_stale_and_run_fresh(self):
        self.assertFalse(self.out["probeStale"]["result"])
        self.assertFalse(self.out["probeStale"]["secondIssued"])
        self.assertTrue(self.out["probeFresh"]["result"])
        poll = self.out["reportPollStale"]
        self.assertFalse(poll["secondPoll"])
        self.assertEqual(poll["flash"], "")
        self.assertEqual(poll["error"], "")
        timer = self.out["schedTimerStale"]
        self.assertFalse(timer["loadBackupsIssued"])
        self.assertEqual(timer["error"], "")
        self.assertTrue(
            self.out["schedTimerFresh"]["loadBackupsIssued"])


CFG = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PW = "Kitaab!" + "Ghoda-" + "42x"
EMAIL = "admin@example.com"
MEMBER = "member@example.com"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def req(self, method, path, body=None, cookie=True):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=20)
        hdrs, data = {}, None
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
        return resp.status, out, parsed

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
        status, headers, payload = self.admin.req(
            "POST", "/api/v1/setup",
            {"email": EMAIL, "password": PW,
             "setup_token": self.app.issue_setup_token_if_needed()},
            cookie=False)
        assert status == 201, payload
        self.admin.adopt(headers, payload)
        self.admin_id = payload["data"]["user"]["id"]


class TestL4UnknownKeysAlreadyFixed(AppBase):
    """Regression only: fuzz41 in canonical v92 fixed L4."""

    def test_auth_routes_refuse_unknown_keys(self):
        member = self.app.auth.create_user(MEMBER, PW, role="user")
        mid = member["id"]
        cases = [
            # (client, path, body) -- unknown key must 400
            # validation, never silently act.
            (Client(self.app), "/api/v1/auth/login",
             {"email": EMAIL, "password": PW, "remember": True}),
            (Client(self.app), "/api/v1/auth/login/mfa",
             {"challenge_token": "x", "code": "123456",
              "remember": True}),
            (self.admin, "/api/v1/auth/logout", {"all": True}),
            (self.admin, "/api/v1/auth/logout-all", {"all": True}),
            (self.admin, "/api/v1/auth/change-password",
             {"current_password": PW, "new_password": PW + "2",
              "keep_sessions": True}),
            (self.admin, "/api/v1/auth/mfa/enrol",
             {"password": PW, "label": "x"}),
            (self.admin, "/api/v1/auth/mfa/confirm",
             {"password": PW, "code": "123456", "label": "x"}),
            (self.admin, "/api/v1/auth/mfa/disable",
             {"password": PW, "code": "123456", "force": True}),
            (self.admin, "/api/v1/auth/mfa/recovery-codes",
             {"password": PW, "code": "123456", "count": 5}),
            (self.admin, f"/api/v1/auth/users/{mid}/reset-mfa",
             {"password": PW, "force": True}),
            (self.admin, f"/api/v1/auth/users/{mid}/deactivate",
             {"admin_password": PW, "revoke_keys": False}),
            (self.admin, f"/api/v1/auth/users/{mid}/activate",
             {"admin_password": PW, "restore_keys": True}),
        ]
        for client, path, body in cases:
            status, _, payload = client.req("POST", path, body)
            self.assertEqual(status, 400, (path, payload))
            self.assertEqual(payload["error"]["code"], "validation",
                             (path, payload))
        # Nothing acted: member still active, admin session live.
        self.assertTrue(self.app.auth.get_user(mid)["is_active"])
        status, _, payload = self.admin.req("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200, payload)
        # Legit login still works.
        fresh = Client(self.app)
        status, headers, payload = fresh.req(
            "POST", "/api/v1/auth/login",
            {"email": EMAIL, "password": PW}, cookie=False)
        self.assertEqual(status, 200, payload)


class TestL5ScopeMintLive(AppBase):
    def test_uppercase_reach_mints_live_lowercase_scope(self):
        status, _, payload = self.admin.req(
            "POST", "/api/v1/tables",
            {"name": "dukaan",
             "columns": [{"name": "naam", "type": "text"}]})
        self.assertIn(status, (200, 201), payload)
        status, _, payload = self.admin.req(
            "POST", "/api/v1/api-keys",
            {"name": "case-key", "scopes": ["read:DUKAAN"],
             "ttl_seconds": 86400})
        self.assertEqual(status, 201, payload)
        self.assertEqual(payload["data"]["api_key"]["scopes"],
                         ["read:dukaan"])

    def test_dead_reach_mint_refused_no_key_created(self):
        status, _, payload = self.admin.req(
            "POST", "/api/v1/api-keys",
            {"name": "dead-key", "scopes": ["read:_dukaan"],
             "ttl_seconds": 86400})
        self.assertEqual(status, 400, payload)
        self.assertEqual(payload["error"]["code"], "validation")
        status, _, payload = self.admin.req("GET", "/api/v1/api-keys")
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["data"]["api_keys"], [])


if __name__ == "__main__":
    unittest.main()
