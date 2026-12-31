#!/usr/bin/env python3
"""Task 603 (auth slice): Audit28 auth Low L1 (canonical v95 base).

Clipboard-copy completions (report copy, API-key copy,
copyFromInput for MFA secret/recovery, webhook-secret copy) and
the reference-picker 250 ms debounce had no epoch guard: a copy
resolving/rejecting after logout + another login flashed /
ran manual() (error banner, focus/selection, report <details>
open) in the new session, and a debounce armed before the
switch issued its reference-options GET under the new session
with the previous user's query.

Fix: capture perUserEpoch() at click/input, drop a stale
clipboard completion whole (no flash, no manual()), and check
the epoch inside the debounce callback before issuing the
fetch. Stub-DOM replays the Audit28 probe2 shapes against the
real app.js (fake data only, no network).
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")


def segment(start_marker, end_marker):
    return JS.split(start_marker, 1)[1].split(end_marker, 1)[0]


CLIPBOARD_SEGMENTS = {
    "report copy": ('el("report-copy-btn").addEventListener',
                    'el("report-refresh-btn").addEventListener'),
    "api-key copy": ('el("key-copy-btn").addEventListener',
                     'el("key-hide-btn").addEventListener'),
    "copyFromInput (MFA)": ("function copyFromInput",
                            "function renderMfaStatus"),
    "webhook-secret copy": (
        'el("webhook-secret-copy-btn").addEventListener',
        'el("webhook-secret-hide-btn").addEventListener'),
}


class StaticAuthLowsTest(unittest.TestCase):
    def test_clipboard_sites_epoch_guarded_both_branches(self):
        # Exactly the four writeText sites Audit28 L1 named.
        self.assertEqual(JS.count("navigator.clipboard.writeText("), 4)
        self.assertNotIn(".catch(manual)", JS)
        for name, (start, end) in CLIPBOARD_SEGMENTS.items():
            seg = segment(start, end)
            self.assertIn("var epoch = perUserEpoch();"
                          " /* Audit28 auth L1 */", seg, name)
            # Resolve branch drops the flash; reject branch drops
            # manual() whole.
            self.assertEqual(seg.count("if (perUserStale(epoch)) return;"),
                             2, name)
            self.assertIn("/* no manual() */", seg, name)
            # Capture precedes the clipboard call.
            self.assertLess(seg.index("perUserEpoch()"),
                            seg.index("navigator.clipboard.writeText("),
                            name)
            # Synchronous no-clipboard fallback stays (epoch cannot
            # have moved within the click).
            self.assertIn("} else manual();", seg, name)

    def test_reference_debounce_epoch_checked_before_fetch(self):
        seg = segment("function buildReferencePicker",
                      "function renderRowForm")
        listener = seg.split('search.addEventListener("input"', 1)[1]
        self.assertIn("var epoch = perUserEpoch();"
                      " /* Audit28 auth L1 */", listener)
        # Capture at input, stale check inside the timer callback,
        # before loadReferenceOptions issues the fetch.
        self.assertLess(listener.index("perUserEpoch()"),
                        listener.index("window.setTimeout"))
        self.assertLess(listener.index("window.setTimeout"),
                        listener.index("if (perUserStale(epoch)) return;"))
        self.assertLess(
            listener.index("if (perUserStale(epoch)) return;"),
            listener.index("loadReferenceOptions("))

    def test_textcontent_only(self):
        self.assertNotIn("inner" + "HTML", JS)


STUB = r"""
class El {
  constructor(id) { this.id = id || ""; this.children = [];
    this.value = ""; this.textContent = ""; this.hidden = false;
    this.disabled = false; this.checked = false; this.className = "";
    this.dataset = {}; this.style = {}; this.attrs = {};
    this._listeners = {}; this.options = []; this.clicked = 0;
    this.files = []; this.removed = false; this.focused = 0;
    this.selected = 0; this.open = false; this.selectedIndex = 0;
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
  focus() { this.focused += 1; document.activeElement = this; }
  select() { this.selected += 1; }
  reset() {} scrollIntoView() {}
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
var clipPending = [];
var navigator = { clipboard: { writeText: function (text) {
  return new Promise((res, rej) =>
    clipPending.push({ text: text, res: res, rej: rej }));
} } };
function addEventListener() {}
var URL = { createObjectURL: () => "blob:fake",
  revokeObjectURL() {} };
var Blob = function () {};
var pending = [];
function fetch(url, options) {
  return new Promise(res => pending.push({ url: String(url),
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
  location.hash = "#/tables"; resetFlash();
}
function resetFlash() {
  el("flash").hidden = true; el("flash").textContent = "";
  el("error-box").hidden = true; el("error-box").textContent = "";
}
function snap(inputId) {
  var input = inputId ? el(inputId) : null;
  return { flash: el("flash").textContent,
    flashHidden: el("flash").hidden,
    error: el("error-box").textContent,
    errorHidden: el("error-box").hidden,
    focused: input ? input.focused : 0,
    selected: input ? input.selected : 0,
    detailsOpen: el("report-text-details").open,
    user: state.user ? state.user.id : null };
}
/* Click a copy button as admin, switch user while the clipboard
   promise is in flight, then settle it. Counters/banners are
   reset after the switch so only the stale completion can move
   them. */
async function staleCopy(btnId, inputId, settle) {
  asAdmin();
  if (inputId) el(inputId).value = "FAKE-SECRET";
  click(btnId); await ticks(2);
  var c = clipPending.shift();
  if (!c) throw new Error("no clipboard write for " + btnId);
  logoutClear(); asMember();
  if (inputId) { el(inputId).focused = 0; el(inputId).selected = 0; }
  el("report-text-details").open = false;
  if (settle === "resolve") c.res(); else c.rej(new Error("denied"));
  await ticks(4);
  var out = snap(inputId);
  out.clipText = c.text;
  out.inputValue = inputId ? el(inputId).value : null;
  return out;
}
async function freshCopy(btnId, inputId, settle) {
  asAdmin(); resetFlash();
  if (inputId) {
    el(inputId).value = "FAKE-SECRET";
    el(inputId).focused = 0; el(inputId).selected = 0;
  }
  el("report-text-details").open = false;
  click(btnId); await ticks(2);
  var c = clipPending.shift();
  if (!c) throw new Error("no clipboard write for " + btnId);
  if (settle === "resolve") c.res(); else c.rej(new Error("denied"));
  await ticks(4);
  return snap(inputId);
}
function armReport() {
  state.reportViewing = { filename: "FAKE.json",
    report: { text_hi: "FAKE-REPORT-TEXT" } };
}

(async function () {
  var out = {};
  respondErr(takePending("/api/v1/auth/me", "GET"), 401);
  if (hasPending("/health")) respond(takePending("/health"),
    { status: "ok" });
  await ticks(4);
  if (hasPending("/api/v1/board")) {
    respondErr(takePending("/api/v1/board"), 500, "boom");
  }
  await ticks(4);
  pending.length = 0;

  /* API-key copy: stale resolve + stale reject dropped whole */
  out.keyStaleResolve = await staleCopy("key-copy-btn", "key-raw",
                                        "resolve");
  out.keyStaleReject = await staleCopy("key-copy-btn", "key-raw",
                                       "reject");
  /* API-key copy: fresh still flashes / manual()s */
  out.keyFreshResolve = await freshCopy("key-copy-btn", "key-raw",
                                        "resolve");
  out.keyFreshReject = await freshCopy("key-copy-btn", "key-raw",
                                       "reject");

  /* MFA secret + recovery copies (copyFromInput): stale dropped */
  out.mfaStaleReject = await staleCopy("mfa-secret-copy-btn",
                                       "mfa-secret", "reject");
  out.mfaRecoveryStaleResolve = await staleCopy(
    "mfa-recovery-copy-btn", "mfa-recovery-codes", "resolve");
  out.mfaFreshResolve = await freshCopy("mfa-secret-copy-btn",
                                        "mfa-secret", "resolve");
  out.mfaFreshReject = await freshCopy("mfa-secret-copy-btn",
                                       "mfa-secret", "reject");

  /* Webhook-secret copy: stale dropped, fresh manual() kept */
  out.webhookStaleResolve = await staleCopy(
    "webhook-secret-copy-btn", "webhook-secret-raw", "resolve");
  out.webhookStaleReject = await staleCopy(
    "webhook-secret-copy-btn", "webhook-secret-raw", "reject");
  out.webhookFreshResolve = await freshCopy(
    "webhook-secret-copy-btn", "webhook-secret-raw", "resolve");
  out.webhookFreshReject = await freshCopy(
    "webhook-secret-copy-btn", "webhook-secret-raw", "reject");

  /* Report copy: stale dropped (no flash/error/details-open).
     Inline: report state must be set between asAdmin and click. */
  async function staleReport(settle) {
    asAdmin(); armReport();
    click("report-copy-btn"); await ticks(2);
    var c = clipPending.shift();
    logoutClear(); asMember();
    el("report-text-details").open = false;
    if (settle === "resolve") c.res(); else c.rej(new Error("denied"));
    await ticks(4);
    var o = snap(null); o.clipText = c.text;
    o.reportViewingSet = !!state.reportViewing;
    return o;
  }
  async function freshReport(settle) {
    asAdmin(); armReport(); resetFlash();
    el("report-text-details").open = false;
    click("report-copy-btn"); await ticks(2);
    var c = clipPending.shift();
    if (settle === "resolve") c.res(); else c.rej(new Error("denied"));
    await ticks(4);
    return snap(null);
  }
  out.reportStaleResolve = await staleReport("resolve");
  out.reportStaleReject = await staleReport("reject");
  out.reportFreshResolve = await freshReport("resolve");
  out.reportFreshReject = await freshReport("reject");

  /* No clipboard API: synchronous manual() fallback still runs */
  asAdmin(); resetFlash();
  el("key-raw").value = "FAKE-SECRET";
  el("key-raw").focused = 0; el("key-raw").selected = 0;
  var savedNavigator = navigator;
  navigator = {};
  click("key-copy-btn"); await ticks(2);
  navigator = savedNavigator;
  out.keyNoClipboardFresh = snap("key-raw");

  /* Reference-picker debounce: armed as admin, switch inside
     250 ms -> no fetch under the member session. A fresh input
     after the switch (new epoch) still fetches. */
  asAdmin();
  state.currentTable = { name: "vault", columns: [
    { name: "ref", type: "reference", references: "other",
      required: false }] };
  renderRowForm(); await ticks(2);
  if (hasPending("reference-options", "GET")) {
    respond(takePending("reference-options", "GET"), { options: [] });
  }
  await ticks(3); pending.length = 0;
  var search = null;
  (function walk(n) { if (!n || search) return;
    if (n.id === "row-field-ref-search") { search = n; return; }
    (n.children || []).forEach(walk); })(el("row-fields"));
  if (!search) throw new Error("reference search input not built");
  search.value = "FAKEQUERY";
  search._listeners.input[0]();
  logoutClear(); asMember();
  await new Promise(r => setTimeout(r, 400));
  out.refDebounceStale = {
    requestIssued: hasPending("reference-options", "GET"),
    pendingUrls: pending.map(p => p.method + " " + p.url),
    user: state.user.id };
  pending.length = 0;

  search.value = "MEMBERQUERY";
  search._listeners.input[0]();
  await new Promise(r => setTimeout(r, 400));
  out.refDebounceFreshAfterSwitch = {
    requestIssued: hasPending("reference-options", "GET"),
    pendingUrls: pending.map(p => p.method + " " + p.url) };
  if (hasPending("reference-options", "GET")) {
    respond(takePending("reference-options", "GET"),
      { options: [{ id: 7, label: "FAKE-LABEL" }] });
  }
  await ticks(4);
  pending.length = 0;

  /* Reference-picker debounce fresh (no switch) still fetches */
  asAdmin();
  search.value = "ADMINQUERY";
  search._listeners.input[0]();
  await new Promise(r => setTimeout(r, 400));
  out.refDebounceFresh = {
    requestIssued: hasPending("reference-options", "GET"),
    pendingUrls: pending.map(p => p.method + " " + p.url) };
  if (hasPending("reference-options", "GET")) {
    respond(takePending("reference-options", "GET"),
      { options: [] });
  }
  await ticks(4);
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
                prefix="gharbase-task603-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def assertStaleDropped(self, key):
        got = self.out[key]
        self.assertEqual(got["flash"], "", key)
        self.assertTrue(got["flashHidden"], key)
        self.assertEqual(got["error"], "", key)
        self.assertTrue(got["errorHidden"], key)
        self.assertEqual(got["focused"], 0, key)
        self.assertEqual(got["selected"], 0, key)
        self.assertFalse(got["detailsOpen"], key)
        self.assertEqual(got["user"], 2, key)

    def test_key_copy_stale_dropped_fresh_kept(self):
        self.assertStaleDropped("keyStaleResolve")
        self.assertStaleDropped("keyStaleReject")
        # Secret was handed to clipboard by admin's own click and
        # the input was cleared on logout (pre-existing behaviour).
        self.assertEqual(self.out["keyStaleResolve"]["clipText"],
                         "FAKE-SECRET")
        self.assertEqual(self.out["keyStaleResolve"]["inputValue"], "")
        fresh = self.out["keyFreshResolve"]
        self.assertTrue(fresh["flash"])
        self.assertFalse(fresh["flashHidden"])
        manual = self.out["keyFreshReject"]
        self.assertTrue(manual["error"])
        self.assertEqual(manual["focused"], 1)
        self.assertEqual(manual["selected"], 1)

    def test_mfa_copy_stale_dropped_fresh_kept(self):
        self.assertStaleDropped("mfaStaleReject")
        self.assertStaleDropped("mfaRecoveryStaleResolve")
        self.assertTrue(self.out["mfaFreshResolve"]["flash"])
        manual = self.out["mfaFreshReject"]
        self.assertTrue(manual["error"])
        self.assertEqual(manual["focused"], 1)
        self.assertEqual(manual["selected"], 1)

    def test_webhook_secret_copy_stale_dropped_fresh_kept(self):
        self.assertStaleDropped("webhookStaleResolve")
        self.assertStaleDropped("webhookStaleReject")
        self.assertTrue(self.out["webhookFreshResolve"]["flash"])
        manual = self.out["webhookFreshReject"]
        self.assertTrue(manual["error"])
        self.assertEqual(manual["focused"], 1)
        self.assertEqual(manual["selected"], 1)

    def test_report_copy_stale_dropped_fresh_kept(self):
        self.assertStaleDropped("reportStaleResolve")
        self.assertStaleDropped("reportStaleReject")
        self.assertEqual(self.out["reportStaleReject"]["clipText"],
                         "FAKE-REPORT-TEXT")
        self.assertFalse(
            self.out["reportStaleReject"]["reportViewingSet"])
        self.assertTrue(self.out["reportFreshResolve"]["flash"])
        self.assertFalse(self.out["reportFreshResolve"]["detailsOpen"])
        manual = self.out["reportFreshReject"]
        self.assertTrue(manual["error"])
        self.assertTrue(manual["detailsOpen"])

    def test_no_clipboard_fallback_still_manual(self):
        got = self.out["keyNoClipboardFresh"]
        self.assertTrue(got["error"])
        self.assertEqual(got["focused"], 1)
        self.assertEqual(got["selected"], 1)

    def test_reference_debounce_stale_issues_no_fetch(self):
        stale = self.out["refDebounceStale"]
        self.assertFalse(stale["requestIssued"])
        self.assertEqual(stale["pendingUrls"], [])
        self.assertEqual(stale["user"], 2)
        # Fresh input after the switch captures the new epoch and
        # fetches with the new query only.
        fresh = self.out["refDebounceFreshAfterSwitch"]
        self.assertTrue(fresh["requestIssued"])
        self.assertTrue(any("q=MEMBERQUERY" in u
                            for u in fresh["pendingUrls"]), fresh)
        self.assertFalse(any("FAKEQUERY" in u
                             for u in fresh["pendingUrls"]), fresh)
        admin = self.out["refDebounceFresh"]
        self.assertTrue(admin["requestIssued"])
        self.assertTrue(any("q=ADMINQUERY" in u
                            for u in admin["pendingUrls"]), admin)


if __name__ == "__main__":
    unittest.main()
