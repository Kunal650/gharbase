#!/usr/bin/env python3
"""Task 575 (auth slice): Audit26 auth M1 -- CSV preview/import +
wizard import + starter-pack chain had no epoch guard in
dashboard/app.js.

A preview/import completion landing after logout / user switch
rendered the previous user's sample row values into the cleared
SPA, the upload -> preview chain could POST the preview under the
newer session (wizPreview then captured the NEW epoch and
rendered), and the starter-pack chain kept POSTing table-creates
under whatever session was current (api() reads state.csrf at
send time).

Fix follows the Audit24/25 pattern: capture perUserEpoch() at
handler start, discard stale completions whole (no DOM render, no
flash/result, no chained POST/GET, no rows reload), stop the
starter-pack chain between steps, and drop stale errors so they
cannot clear the newer user's SPA.

Static: every handler in the family captures the epoch and
stale-checks before rendering/chaining. Node stub-DOM (real
app.js, fake data only): each probed race is replayed -- start
act, logout-clear (or clear + new login) during flight, land the
late success/error -- and the sample/result/next POST must be
discarded; fresh acts still preview/import/create, and a fresh
session-dead error still bounces to #/login.

Not claimed here: Audit26 auth Lows L1-L6 (identity-rotating
stale successes, restore-verify/backup-create/deactivate stale
flashes, clear retention, askSecret dialog retention, export
audit queue, admin-act id aliases).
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


class StaticEpochImportTest(unittest.TestCase):
    def test_preview_functions_guard_before_render(self):
        for name, render in (("csvPreview", "renderCsvPreview"),
                             ("wizPreview", "renderWizPreview")):
            body = function_body(name)
            self.assertIn("perUserEpoch()", body, name)
            self.assertIn("perUserStale(epoch)", body, name)
            self.assertLess(body.index("perUserStale(epoch)"),
                            body.index(render), name)

    def test_upload_chains_and_import_commits_capture_epoch(self):
        segments = {
            "csv upload->preview": segment(
                'el("csv-preview-btn").addEventListener',
                'el("csv-repreview-btn").addEventListener'),
            "csv repreview": segment(
                'el("csv-repreview-btn").addEventListener',
                'el("csv-import-btn").addEventListener'),
            "csv import": segment(
                'el("csv-import-btn").addEventListener',
                'el("csv-export-btn").addEventListener'),
            "wizard upload->preview": segment(
                'el("data-preview-btn").addEventListener',
                'el("data-repreview-btn").addEventListener'),
            "wizard repreview": segment(
                'el("data-repreview-btn").addEventListener',
                'el("data-import-btn").addEventListener'),
            "wizard import": segment(
                'el("data-import-btn").addEventListener',
                'el("data-export-btn").addEventListener'),
        }
        for name, seg in segments.items():
            self.assertIn("perUserEpoch()", seg, name)
            self.assertIn("perUserStale(epoch)", seg, name)
        # Import-commit guards precede the sample render.
        self.assertLess(
            segments["csv import"].index("perUserStale(epoch)"),
            segments["csv import"].index("renderCsvPreview(plan)"))
        self.assertLess(
            segments["wizard import"].index("perUserStale(epoch)"),
            segments["wizard import"].index("renderWizPreview(plan)"))
        # Upload-chain guards precede adopting the file id /
        # chaining the preview POST under a newer session.
        self.assertLess(
            segments["csv upload->preview"].index("perUserStale(epoch)"),
            segments["csv upload->preview"].index("state.csvFileId ="))
        self.assertLess(
            segments["wizard upload->preview"].index(
                "perUserStale(epoch)"),
            segments["wizard upload->preview"].index("state.wizFileId ="))

    def test_starter_pack_chain_stops_between_steps(self):
        seg = segment('el("start-create-btn").addEventListener',
                      'el("start-backup-btn").addEventListener')
        self.assertIn("perUserEpoch()", seg)
        # Per-step guard precedes the table-create POST, so a stale
        # chain never sends the next create under a new session.
        self.assertLess(seg.index("perUserStale(epoch)) return null"),
                        seg.index('api("POST", "/api/v1/tables"'))
        # Conflict-describe chaining is stale-checked too, and the
        # final render/loadStart is discarded whole when stale.
        self.assertIn("if (perUserStale(epoch)) return null;", seg)
        final = seg.split('busy(el("start-create-btn")', 1)[1]
        self.assertLess(final.index("perUserStale(epoch)"),
                        final.index("start-created"))
        self.assertLess(final.index("perUserStale(epoch)"),
                        final.index("loadStart()"))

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
function asNewUser() {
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
var PLAN = { total_rows: 1, valid_count: 1, error_count: 0,
  headers: ["naam"], columns: [{ name: "naam", type: "text" }],
  mapping: { naam: "naam" }, warnings: [], errors: [],
  sample: [{ naam: "FAKE-ROW-VALUE" }], imported: 1 };
function csvSetup() {
  asAdmin();
  state.currentTable = { name: "vault", columns: [] };
  state.csvFileId = "file1"; state.csvPreview = PLAN;
  el("csv-mode").value = "append";
}
function wizSetup() {
  asAdmin();
  state.wizFileId = "file1"; state.wizPreview = PLAN;
  el("data-table").value = "vault"; el("data-mode").value = "append";
}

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

  /* 1. CSV preview lands after logout-clear: no sample render */
  csvSetup(); state.csvPreview = null;
  el("csv-import-btn").disabled = true;
  click("csv-repreview-btn"); await ticks(2);
  var csvPrev = takePending("/import/preview", "POST");
  logoutClear();
  respond(csvPrev, { import: PLAN }); await ticks(4);
  out.csvPreviewStale = { sample: texts(el("csv-sample")).trim(),
    summary: el("csv-summary").textContent,
    previewSet: !!state.csvPreview, user: state.user,
    importDisabled: el("csv-import-btn").disabled };

  /* 2. CSV preview fresh still renders + enables import */
  csvSetup(); state.csvPreview = null;
  el("csv-import-btn").disabled = true;
  click("csv-repreview-btn"); await ticks(2);
  respond(takePending("/import/preview", "POST"), { import: PLAN });
  await ticks(4);
  out.csvPreviewFresh = {
    sampleHasValue: texts(el("csv-sample")).indexOf("FAKE-ROW-VALUE") !== -1,
    previewSet: !!state.csvPreview,
    importDisabled: el("csv-import-btn").disabled };

  /* 3. CSV upload lands after logout + new user: no preview POST
        chained under the new session, file id not adopted */
  csvSetup(); state.csvFileId = null; state.csvPreview = null;
  el("csv-file").files = [{ name: "fake.csv" }];
  click("csv-preview-btn"); await ticks(2);
  var csvUpload = takePending("/api/v1/files", "POST");
  logoutClear(); asNewUser();
  respond(csvUpload, { file: { id: "file-stale" } }); await ticks(4);
  out.csvUploadStale = {
    previewIssued: hasPending("/import/preview", "POST"),
    csvFileId: state.csvFileId, user: state.user && state.user.id };

  /* 4. CSV upload fresh still chains the preview */
  csvSetup(); state.csvFileId = null; state.csvPreview = null;
  el("csv-file").files = [{ name: "fake.csv" }];
  click("csv-preview-btn"); await ticks(2);
  respond(takePending("/api/v1/files", "POST"),
    { file: { id: "file-fresh" } });
  await ticks(3);
  var chained = hasPending("/import/preview", "POST");
  if (chained) {
    respond(takePending("/import/preview", "POST"), { import: PLAN });
  }
  await ticks(4);
  out.csvUploadFresh = { previewIssued: chained,
    csvFileId: state.csvFileId,
    sampleHasValue: texts(el("csv-sample")).indexOf("FAKE-ROW-VALUE") !== -1 };

  /* 5. CSV import commit lands after logout + new user */
  csvSetup();
  click("csv-import-btn"); await ticks(2);
  var csvImp = takePending("/import", "POST");
  logoutClear(); asNewUser();
  respond(csvImp, { import: PLAN }); await ticks(4);
  out.csvImportStale = { sample: texts(el("csv-sample")).trim(),
    summary: el("csv-summary").textContent,
    result: el("csv-result").textContent,
    previewSet: !!state.csvPreview,
    rowsReloadIssued: hasPending("/rows?limit=", "GET"),
    user: state.user && state.user.id, csrf: state.csrf,
    flashHidden: el("flash").hidden };

  /* 6. CSV import fresh still renders + reloads rows */
  csvSetup();
  click("csv-import-btn"); await ticks(2);
  respond(takePending("/import", "POST"), { import: PLAN });
  await ticks(3);
  var rowsIssued = hasPending("/rows?limit=", "GET");
  if (rowsIssued) {
    respond(takePending("/rows?limit=", "GET"),
      { rows: [], total: 0 });
  }
  await ticks(4);
  out.csvImportFresh = {
    sampleHasValue: texts(el("csv-sample")).indexOf("FAKE-ROW-VALUE") !== -1,
    resultSet: el("csv-result").textContent.length > 0,
    rowsReloadIssued: rowsIssued };

  /* 7. Wizard upload lands after logout + new user: no preview
        POST under the new session, file id not adopted */
  wizSetup(); state.wizFileId = null; state.wizPreview = null;
  el("data-csv-file").files = [{ name: "fake.csv" }];
  click("data-preview-btn"); await ticks(2);
  var wizUpload = takePending("/api/v1/files", "POST");
  logoutClear(); asNewUser();
  respond(wizUpload, { file: { id: "file-stale" } }); await ticks(4);
  out.wizUploadStale = {
    previewIssued: hasPending("/import/preview", "POST"),
    wizFileId: state.wizFileId, user: state.user && state.user.id,
    sample: texts(el("data-sample")).trim() };

  /* 8. Wizard preview lands after logout-clear (pre-existing
        guard, pinned with the family) */
  wizSetup(); state.wizPreview = null;
  click("data-repreview-btn"); await ticks(2);
  var wizPrev = takePending("/import/preview", "POST");
  logoutClear();
  respond(wizPrev, { import: PLAN }); await ticks(4);
  out.wizPreviewStale = { sample: texts(el("data-sample")).trim(),
    summary: el("data-summary").textContent,
    previewSet: !!state.wizPreview, user: state.user };

  /* 9. Wizard import commit lands after logout + new user */
  wizSetup();
  click("data-import-btn"); await ticks(2);
  var wizImp = takePending("/import", "POST");
  logoutClear(); asNewUser();
  respond(wizImp, { import: PLAN }); await ticks(4);
  out.wizImportStale = { sample: texts(el("data-sample")).trim(),
    summary: el("data-summary").textContent,
    result: el("data-import-result").textContent,
    previewSet: !!state.wizPreview,
    user: state.user && state.user.id, csrf: state.csrf,
    flashHidden: el("flash").hidden };

  /* 10. Wizard import fresh still renders */
  wizSetup();
  click("data-import-btn"); await ticks(2);
  respond(takePending("/import", "POST"), { import: PLAN });
  await ticks(4);
  out.wizImportFresh = {
    sampleHasValue: texts(el("data-sample")).indexOf("FAKE-ROW-VALUE") !== -1,
    resultSet: el("data-import-result").textContent.length > 0 };

  /* 11. Starter-pack chain: first create lands after logout +
         new user -> no second POST, no render, no loadStart */
  asAdmin();
  el("start-pack-list").querySelector = () => ({ value: "kirana" });
  clear(el("start-created")); el("start-result").textContent = "";
  click("start-create-btn"); await ticks(2);
  var firstCreate = takePending("/api/v1/tables", "POST");
  logoutClear(); asNewUser();
  respond(firstCreate, { table: { name: "kirana_saaman" } });
  await ticks(5);
  out.startChainStale = {
    secondPostIssued: hasPending("/api/v1/tables", "POST"),
    loadStartIssued: hasPending("/api/v1/tables", "GET"),
    createdChildren: el("start-created").children.length,
    result: el("start-result").textContent,
    user: state.user && state.user.id, csrf: state.csrf };

  /* 12. Starter-pack conflict lands after switch: no describe
         GET and no next POST under the new session */
  asAdmin();
  clear(el("start-created")); el("start-result").textContent = "";
  click("start-create-btn"); await ticks(2);
  var conflictCreate = takePending("/api/v1/tables", "POST");
  logoutClear(); asNewUser();
  respondErr(conflictCreate, 409, "conflict"); await ticks(5);
  out.startConflictStale = {
    describeIssued: hasPending("/api/v1/tables/", "GET"),
    secondPostIssued: hasPending("/api/v1/tables", "POST"),
    createdChildren: el("start-created").children.length,
    result: el("start-result").textContent,
    user: state.user && state.user.id };

  /* 13. Starter-pack fresh chain creates all tables + renders */
  asAdmin();
  clear(el("start-created")); el("start-result").textContent = "";
  click("start-create-btn"); await ticks(2);
  var creates = 0;
  for (var i = 0; i < 3; i++) {
    respond(takePending("/api/v1/tables", "POST"),
      { table: { name: "t" + i } });
    creates += 1; await ticks(3);
  }
  await ticks(3);
  if (hasPending("/api/v1/tables", "GET")) {
    respond(takePending("/api/v1/tables", "GET"), []);
    await ticks(3);
  }
  if (hasPending("/api/v1/backup", "GET")) {
    respond(takePending("/api/v1/backup", "GET"), { backups: [] });
    await ticks(3);
  }
  out.startChainFresh = { creates: creates,
    createdChildren: el("start-created").children.length,
    resultSet: el("start-result").textContent.length > 0 };

  /* 14. Stale CSV import error must not clear the new user */
  csvSetup();
  click("csv-import-btn"); await ticks(2);
  var staleErrFetch = takePending("/import", "POST");
  logoutClear(); asNewUser();
  respondErr(staleErrFetch, 401); await ticks(4);
  out.staleImportError = { user: state.user && state.user.id,
    csrf: state.csrf, hash: location.hash,
    errorHidden: el("error-box").hidden };

  /* 15. Fresh session-dead import error still bounces to login */
  csvSetup();
  location.hash = "#/table/vault";
  click("csv-import-btn"); await ticks(2);
  respondErr(takePending("/import", "POST"), 401); await ticks(4);
  out.freshImportError = { user: state.user, hash: location.hash,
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
                prefix="gharbase-task575-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def test_csv_preview_stale_discarded_fresh_renders(self):
        stale = self.out["csvPreviewStale"]
        self.assertEqual(stale["sample"], "")
        self.assertEqual(stale["summary"], "")
        self.assertFalse(stale["previewSet"])
        self.assertIsNone(stale["user"])
        self.assertTrue(stale["importDisabled"])
        fresh = self.out["csvPreviewFresh"]
        self.assertTrue(fresh["sampleHasValue"])
        self.assertTrue(fresh["previewSet"])
        self.assertFalse(fresh["importDisabled"])

    def test_csv_upload_chain_stale_stops_fresh_chains(self):
        stale = self.out["csvUploadStale"]
        self.assertFalse(stale["previewIssued"])
        self.assertIsNone(stale["csvFileId"])
        self.assertEqual(stale["user"], 2)
        fresh = self.out["csvUploadFresh"]
        self.assertTrue(fresh["previewIssued"])
        self.assertEqual(fresh["csvFileId"], "file-fresh")
        self.assertTrue(fresh["sampleHasValue"])

    def test_csv_import_stale_discarded_fresh_renders(self):
        stale = self.out["csvImportStale"]
        self.assertEqual(stale["sample"], "")
        self.assertEqual(stale["summary"], "")
        self.assertEqual(stale["result"], "")
        self.assertFalse(stale["previewSet"])
        self.assertFalse(stale["rowsReloadIssued"])
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["csrf"], "member-csrf")
        self.assertTrue(stale["flashHidden"])
        fresh = self.out["csvImportFresh"]
        self.assertTrue(fresh["sampleHasValue"])
        self.assertTrue(fresh["resultSet"])
        self.assertTrue(fresh["rowsReloadIssued"])

    def test_wizard_upload_and_preview_stale_discarded(self):
        stale = self.out["wizUploadStale"]
        self.assertFalse(stale["previewIssued"])
        self.assertIsNone(stale["wizFileId"])
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["sample"], "")
        preview = self.out["wizPreviewStale"]
        self.assertEqual(preview["sample"], "")
        self.assertEqual(preview["summary"], "")
        self.assertFalse(preview["previewSet"])
        self.assertIsNone(preview["user"])

    def test_wizard_import_stale_discarded_fresh_renders(self):
        stale = self.out["wizImportStale"]
        self.assertEqual(stale["sample"], "")
        self.assertEqual(stale["summary"], "")
        self.assertEqual(stale["result"], "")
        self.assertFalse(stale["previewSet"])
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["csrf"], "member-csrf")
        self.assertTrue(stale["flashHidden"])
        fresh = self.out["wizImportFresh"]
        self.assertTrue(fresh["sampleHasValue"])
        self.assertTrue(fresh["resultSet"])

    def test_starter_chain_stale_stops_between_steps(self):
        stale = self.out["startChainStale"]
        self.assertFalse(stale["secondPostIssued"])
        self.assertFalse(stale["loadStartIssued"])
        self.assertEqual(stale["createdChildren"], 0)
        self.assertEqual(stale["result"], "")
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["csrf"], "member-csrf")
        conflict = self.out["startConflictStale"]
        self.assertFalse(conflict["describeIssued"])
        self.assertFalse(conflict["secondPostIssued"])
        self.assertEqual(conflict["createdChildren"], 0)
        self.assertEqual(conflict["result"], "")
        self.assertEqual(conflict["user"], 2)

    def test_starter_chain_fresh_creates_all(self):
        fresh = self.out["startChainFresh"]
        self.assertEqual(fresh["creates"], 3)
        self.assertEqual(fresh["createdChildren"], 3)
        self.assertTrue(fresh["resultSet"])

    def test_stale_import_error_keeps_new_user(self):
        stale = self.out["staleImportError"]
        self.assertEqual(stale["user"], 2)
        self.assertEqual(stale["csrf"], "member-csrf")
        self.assertEqual(stale["hash"], "#/tables")
        self.assertTrue(stale["errorHidden"])

    def test_fresh_session_dead_error_still_bounces(self):
        fresh = self.out["freshImportError"]
        self.assertIsNone(fresh["user"])
        self.assertEqual(fresh["hash"], "#/login")
        self.assertFalse(fresh["errorHidden"])


if __name__ == "__main__":
    unittest.main()
