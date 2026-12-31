#!/usr/bin/env python3
"""Task 639: Audit31 auth Lows L1 (remainder) + L2 fix.

L2: clearUsOv() was missing from clearPerUserState(), so a
direct admin->admin switch retained the previous admin's
people-overview counts (including own API-key posture) in
state/DOM and a stale in-flight success rendered under the
new admin. clearSchOv() (Task 632 schema overview) had the
identical omission and is swept in the same change (same
shape, not a separately counted Low).

L1 remainder: loadSetOv()'s primary sources already route
session death to handleErr(e, true) (Task 627); the per-table
describe chain still swallowed every failure, so on a dead
session up to 50 describes kept firing. The describe catch
now stops the chain and hands a current-sequence
session-death 401 to handleErr(e, true); other failures keep
the unchecked-count swallow and stale completions drop.

Static shape checks + Node stub-DOM (real app.js, fake fetch,
fake data only).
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


class StaticAuthLowsTest(unittest.TestCase):
    def test_clear_per_user_state_clears_usov_and_schov(self):
        body = function_body("clearPerUserState")
        self.assertIn("clearSetOv();", body)
        self.assertIn("clearUsOv();", body)
        self.assertIn("clearSchOv();", body)
        # Beside the sibling overview clears, after clearSetOv.
        self.assertLess(body.index("clearSetOv();"),
                        body.index("clearUsOv();"))
        self.assertLess(body.index("clearUsOv();"),
                        body.index("clearSchOv();"))

    def test_setov_describe_chain_stops_on_session_death(self):
        body = function_body("loadSetOv")
        # Primary-source session-death routing (Task 627) kept.
        self.assertIn("isSessionDead(e)", body)
        self.assertIn("handleErr(e, true)", body)
        self.assertIn(".catch(fail)", body)
        # Describe chain: dead-session guard checked per step,
        # catch routes death instead of swallowing everything.
        self.assertIn("chainDead", body)
        self.assertIn("if (chainDead || seq !== state.setOvSeq)",
                      body)
        self.assertNotIn(
            ".catch(function () { /* unchecked count says so */ })",
            body)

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
function asAdmin(id) {
  state.user = { id: id, role: "admin",
    email: "a" + id + "@example.com" };
  state.csrf = "admin-csrf"; renderUser();
}
function texts(node) {
  var s = node.textContent || "";
  (node.children || []).forEach(c => { s += " " + texts(c); });
  return s;
}
function describePending() {
  return pending.filter(p =>
    p.url.indexOf("/api/v1/tables/") !== -1).length;
}
var keys7 = { api_keys: [1, 2, 3, 4, 5, 6, 7].map(function () {
  return { scopes: ["admin:dukaan"], expires_at: null,
    last_used_at: null, revoked_at: null }; }) };
var users2 = { users: [
  { id: 1, role: "admin", is_active: true, created_at: 1700000000 },
  { id: 2, role: "user", is_active: true, created_at: 1700000000 }] };
var audit0 = { events: [], total: 0 };
var reportsNone = { schedule: { enabled: true, latest: null } };
var tables2 = { tables: [{ name: "alpha" }, { name: "beta" }] };
var tables3 = { tables: [{ name: "alpha" }, { name: "beta" },
  { name: "gamma" }] };
var descOk = { table: { read_rule: "public", write_rule: "member",
  owner_only: false, columns: [{ type: "text", hidden: true },
  { type: "int" }] } };
function dataFor(url) {
  if (url.indexOf("/api/v1/api-keys") !== -1) return keys7;
  if (url.indexOf("/api/v1/audit") !== -1) return audit0;
  if (url.indexOf("/api/v1/auth/users") !== -1) return users2;
  if (url.indexOf("/api/v1/reports") !== -1) return reportsNone;
  if (url.indexOf("/api/v1/tables") !== -1) return tables2;
  return {};
}
function ovSnapshot() {
  return { userId: state.user && state.user.id,
    lastUsOv: !!state.lastUsOv, lastSchOv: !!state.lastSchOv,
    usMainHidden: el("usov-main").hidden,
    schMainHidden: el("schov-main").hidden,
    usList: texts(el("usov-list")).trim(),
    schList: texts(el("schov-list")).trim(),
    usVerdict: el("usov-verdict").textContent,
    schVerdict: el("schov-verdict").textContent };
}
async function loadSetOvToDescribes() {
  asAdmin(1); location.hash = "#/settings-overview";
  loadSetOv(); await ticks(2);
  respond(takePending("/health"), { status: "ok" });
  respond(takePending("/api/v1/auth/users"), { users: [] });
  respond(takePending("/api/v1/webhooks"), { webhooks: [] });
  respond(takePending("/api/v1/backup"),
    { schedule: { enabled: true }, encryption_available: true,
      backups: [], encrypted_backups: [] });
  respond(takePending("/api/v1/reports"),
    { schedule: { enabled: true } });
  respond(takePending("/api/v1/tables"), tables3);
  await ticks(4);
}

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

  /* 1. L2: admin1 loads users+schema overviews fully, starts a
     second load, then admin9 logs in directly (afterAuth
     different-user path). Retained state/DOM must clear and
     the stale admin1 successes must render nothing. */
  asAdmin(1); location.hash = "#/users-overview";
  loadUsOv(); loadSchOv(); await ticks(2);
  respond(takePending("/api/v1/api-keys"), keys7);
  respond(takePending("/api/v1/audit"), audit0);
  respond(takePending("/api/v1/reports"), reportsNone);
  respond(takePending("/api/v1/auth/users"), users2);
  respond(takePending("/api/v1/reports"), reportsNone);
  respond(takePending("/api/v1/tables"), tables2);
  await ticks(4);
  respond(takePending("/api/v1/tables/"), descOk);
  await ticks(4);
  respond(takePending("/api/v1/tables/"), descOk);
  await ticks(4);
  out.beforeSwitch = ovSnapshot();
  out.beforeSwitch.keysTotal = state.lastUsOv.keysTotal;
  out.beforeSwitch.described = state.lastSchOv.described;
  pending.length = 0;
  loadUsOv(); loadSchOv(); await ticks(2);
  var stale = pending.slice(); pending.length = 0;
  var usSeqBefore = state.usOvSeq, schSeqBefore = state.schOvSeq;
  afterAuth({ user: { id: 9, role: "admin",
    email: "a9@example.com" } });
  await ticks(4);
  out.afterSwitch = ovSnapshot();
  out.afterSwitch.usSeqBumped = state.usOvSeq > usSeqBefore;
  out.afterSwitch.schSeqBumped = state.schOvSeq > schSeqBefore;
  stale.forEach(function (e) { respond(e, dataFor(e.url)); });
  await ticks(8);
  out.afterStale = ovSnapshot();
  out.afterStale.describePending = describePending();
  out.afterStale.pendingTotal = pending.length;
  pending.length = 0;

  /* 2. L1 remainder: tables list lands, then the session is
     dead -- first describe 401s. Chain must stop (no beta /
     gamma describe fires) and identity clears to #/login. */
  await loadSetOvToDescribes();
  out.describeDeathBefore = describePending();
  respondErr(takePending("/api/v1/tables/"), 401);
  await ticks(8);
  out.describeDeath = { user: state.user, csrf: state.csrf,
    hash: location.hash, mainHidden: el("setov-main").hidden,
    last: !!state.lastSetOv,
    list: texts(el("setov-list")).trim(),
    describePending: describePending(),
    pendingTotal: pending.length };
  pending.length = 0;

  /* 3. A 500 describe is not session death: chain continues,
     admin stays, unchecked table shows in the checked pair
     and the partial warning. */
  await loadSetOvToDescribes();
  respondErr(takePending("/api/v1/tables/"), 500, "boom");
  await ticks(4);
  out.describe500Mid = describePending();
  respond(takePending("/api/v1/tables/"), descOk);
  await ticks(4);
  respond(takePending("/api/v1/tables/"), descOk);
  await ticks(6);
  out.describe500 = { user: state.user && state.user.role,
    hash: location.hash, mainHidden: el("setov-main").hidden,
    checked: state.lastSetOv && state.lastSetOv.tablesChecked,
    total: state.lastSetOv && state.lastSetOv.tablesTotal,
    list: texts(el("setov-list")),
    verdict: el("setov-verdict").textContent,
    describePending: describePending() };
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
                prefix="gharbase-task639-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS, encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def assert_ov_cleared(self, got, user_id):
        self.assertEqual(got["userId"], user_id)
        self.assertFalse(got["lastUsOv"])
        self.assertFalse(got["lastSchOv"])
        self.assertTrue(got["usMainHidden"])
        self.assertTrue(got["schMainHidden"])
        self.assertEqual(got["usList"], "")
        self.assertEqual(got["schList"], "")
        self.assertEqual(got["usVerdict"], "")
        self.assertEqual(got["schVerdict"], "")

    def test_admin_switch_clears_usov_and_schov(self):
        before = self.out["beforeSwitch"]
        # Retained counts really were rendered for admin1.
        self.assertEqual(before["keysTotal"], 7)
        self.assertEqual(before["described"], 2)
        self.assertFalse(before["usMainHidden"])
        self.assertFalse(before["schMainHidden"])
        self.assertIn("7", before["usList"])
        after = self.out["afterSwitch"]
        self.assert_ov_cleared(after, 9)
        self.assertTrue(after["usSeqBumped"])
        self.assertTrue(after["schSeqBumped"])

    def test_stale_success_renders_nothing_after_switch(self):
        got = self.out["afterStale"]
        self.assert_ov_cleared(got, 9)
        self.assertEqual(got["describePending"], 0)
        self.assertEqual(got["pendingTotal"], 0)

    def test_describe_session_death_stops_chain_and_clears(self):
        self.assertEqual(self.out["describeDeathBefore"], 1)
        got = self.out["describeDeath"]
        self.assertIsNone(got["user"])
        self.assertEqual(got["csrf"], "")
        self.assertEqual(got["hash"], "#/login")
        self.assertTrue(got["mainHidden"])
        self.assertFalse(got["last"])
        self.assertEqual(got["list"], "")
        # No further describes fired into the dead session.
        self.assertEqual(got["describePending"], 0)
        self.assertEqual(got["pendingTotal"], 0)

    def test_describe_500_continues_and_renders_unchecked(self):
        self.assertEqual(self.out["describe500Mid"], 1)
        got = self.out["describe500"]
        self.assertEqual(got["user"], "admin")
        self.assertEqual(got["hash"], "#/settings-overview")
        self.assertFalse(got["mainHidden"])
        self.assertEqual(got["checked"], 2)
        self.assertEqual(got["total"], 3)
        self.assertIn("2 / 3", got["list"])
        self.assertIn("1", got["verdict"])
        self.assertEqual(got["describePending"], 0)


if __name__ == "__main__":
    unittest.main()
