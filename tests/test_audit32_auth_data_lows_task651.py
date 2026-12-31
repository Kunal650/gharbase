#!/usr/bin/env python3
"""Task 651 (auth/data slice): Audit32 Lows auth L1/L2, data L1.

Auth L1 was already fixed in v107 (Task 639 swept
clearSchOv() into clearPerUserState() beside clearUsOv();
Task 644 wired clearJhOv() the same way) -- pinned live
below, no redundant change. Auth L2: secondary/describe
session death in the older overview loaders (loadActivity,
loadHealthPage, loadTablesOv, loadFilesOv, loadSearchOv,
loadActOv; loadSetOv's describe chain was already fixed
by Task 639) was swallowed as unknown/unread, leaving a
zombie logged-in SPA on partial counts after a mid-load
death. Those catches now route a current-sequence
session-death 401 through handleErr(e, true) (describe
chains stop), while non-death failures keep rendering
unknown/unread exactly as before. Identical-shape
secondary catches swept the same way: afterAuth's tables
probe, probeStartFirstRow, loadStart's backup source,
loadQuota, reference options, loadKeyTables and global
search describe/rows.

Data L1: OOXML HTML-consumer shapes stored -- href
spellings an extracted-SVG-as-HTML consumer decodes
(java&Tab;script:, javascript&colon;, &Tab;javascript:,
java&NewLine;script:, &#106avascript: with no semicolon,
unquoted href=javascript:...) and external src/srcset
loads on img/image/input/video/audio/source/track
(while image/use href=https refused). The SVG walk now
captures quoted and unquoted occurrences, judges each
value XML- and HTML-decoded, and judges src/srcset
like href on image-like locals; the bulk grammar is
narrowed in step (named-reference guard, judgement-safe
unquoted link values, colon/entity-free srcset, safe
kind for the HTML image-like locals) so dense spellings
of the same shapes refuse instead of bulk-cleaning,
while dense benign shapes stay bulk.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit32_auth_data_lows_task651 -v
"""
from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S  # noqa: E402
from gharbase.storage import UploadJail  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")
ACTIVE = "java" + "script:alert(1)"
HTTPS = "https://example.invalid/x.png"


def function_body(name):
    match = re.search(r"function " + name + r"\([^)]*\) \{", JS)
    assert match, name
    start, depth, pos = match.end(), 1, match.end()
    while depth:
        depth += {"{": 1, "}": -1}.get(JS[pos], 0)
        pos += 1
    return JS[start:pos]


class StaticAuthLowsTest(unittest.TestCase):
    def test_clear_per_user_state_clears_schov_and_jhov(self):
        # Auth L1 already fixed (Task 639) + jobs-health
        # twin (Task 644): pin the wiring, in order.
        body = function_body("clearPerUserState")
        for clear in ("clearUsOv();", "clearSchOv();",
                      "clearStOv();", "clearJhOv();"):
            self.assertIn(clear, body)
        self.assertLess(body.index("clearUsOv();"),
                        body.index("clearSchOv();"))
        self.assertLess(body.index("clearSchOv();"),
                        body.index("clearJhOv();"))

    def test_secondary_catches_route_session_death(self):
        for name in ("loadActivity", "loadHealthPage",
                     "loadTablesOv", "loadFilesOv",
                     "loadSearchOv", "loadActOv", "loadSetOv",
                     "loadQuota", "loadKeyTables", "afterAuth",
                     "probeStartFirstRow", "loadStart"):
            body = function_body(name)
            with self.subTest(loader=name):
                self.assertIn("isSessionDead(e)", body)
                self.assertIn("handleErr(e, true)", body)
        # The old swallow shapes are gone from the named
        # loaders (non-death failures still render
        # unknown/unread through fail()/done()).
        for name in ("loadTablesOv", "loadSearchOv",
                     "loadActOv"):
            self.assertNotIn("}).catch(done);",
                             function_body(name))
        self.assertNotIn("strip already says no report",
                         function_body("loadActivity"))
        self.assertNotIn("stats already say unknown",
                         function_body("loadHealthPage"))
        # Describe chains stop on death (Tables/Search,
        # SetOv already did).
        for name in ("loadTablesOv", "loadSearchOv",
                     "loadSetOv"):
            self.assertIn("chainDead", function_body(name))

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
  pending.length = 0;
  state.user = { id: id, role: "admin",
    email: "a" + id + "@example.com" };
  state.csrf = "x"; renderUser();
}
function texts(node) {
  var s = node.textContent || "";
  (node.children || []).forEach(c => { s += " " + texts(c); });
  return s;
}
function snap() {
  return { user: state.user && state.user.email,
    hash: location.hash,
    describePending: pending.filter(p =>
      p.url.indexOf("/api/v1/tables/") !== -1).length,
    pendingTotal: pending.length };
}
var reportsNone = { schedule: { enabled: true, latest: null,
  history: [] } };
var tables3 = { tables: [{ name: "alpha" }, { name: "beta" },
  { name: "gamma" }] };
var descOk = { table: { read_rule: "public", write_rule: "member",
  owner_only: false, columns: [{ type: "text", hidden: true },
  { type: "int" }] } };
var healthOk = { status: "ok", version: "0", uptime_seconds: 5,
  bind: "loopback", disk_low: false, jobs: {}, audit_events: 0,
  webhooks: {}, needs_setup: false };

(async function () {
  respondErr(takePending("/api/v1/auth/me"), 401);
  if (pending.some(p => p.url.indexOf("/health") !== -1)) {
    respond(takePending("/health"), { status: "ok" });
  }
  await ticks(4);
  if (pending.some(p => p.url.indexOf("/api/v1/board") !== -1)) {
    respondErr(takePending("/api/v1/board"), 500, "boom");
  }
  await ticks(4); pending.length = 0;

  /* Auth L1 (already fixed): SchOv describe in flight,
     direct admin->admin switch clears state/DOM, bumps
     seqs (jobs-health twin too), stale describe renders
     nothing under the new admin. */
  asAdmin(1); location.hash = "#/schema-overview";
  loadSchOv(); await ticks(2);
  respond(takePending("/api/v1/reports"), reportsNone);
  respond(takePending("/api/v1/tables"), tables3);
  await ticks(4);
  state.lastJhOv = { marker: 1 };
  var schSeq = state.schOvSeq, jhSeq = state.jhOvSeq;
  afterAuth({ user: { id: 9, role: "admin",
    email: "a9@example.com" } });
  await ticks(4);
  out.l1AfterSwitch = { user: state.user.email,
    lastSchOv: !!state.lastSchOv, lastJhOv: !!state.lastJhOv,
    schSeqBumped: state.schOvSeq > schSeq,
    jhSeqBumped: state.jhOvSeq > jhSeq,
    schMainHidden: el("schov-main").hidden,
    schList: texts(el("schov-list")).trim() };
  respond(takePending("/api/v1/tables/"), descOk);
  await ticks(6);
  out.l1AfterStale = { user: state.user.email,
    lastSchOv: !!state.lastSchOv,
    schList: texts(el("schov-list")).trim(),
    describePending: snap().describePending };

  /* loadActivity: reports source dies / 500s. */
  asAdmin(1); location.hash = "#/activity";
  loadActivity(); await ticks(2);
  respond(takePending("/api/v1/audit"), { events: [], total: 0 });
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 401);
  await ticks(5); out.activityDead = snap();
  asAdmin(1); location.hash = "#/activity";
  loadActivity(); await ticks(2);
  respond(takePending("/api/v1/audit"), { events: [], total: 0 });
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 500, "boom");
  await ticks(5); out.activity500 = snap();

  /* loadHealthPage: reports source dies / 500s. */
  asAdmin(1); location.hash = "#/health";
  loadHealthPage(); await ticks(2);
  respond(takePending("/health"), healthOk);
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 401);
  await ticks(5); out.healthDead = snap();
  asAdmin(1); location.hash = "#/health";
  loadHealthPage(); await ticks(2);
  respond(takePending("/health"), healthOk);
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 500, "boom");
  await ticks(5); out.health500 = snap();

  /* loadTablesOv: reports dies; describe dies (chain
     stops); describe 500s (chain continues). */
  asAdmin(1); location.hash = "#/tables-overview";
  loadTablesOv(); await ticks(2);
  respond(takePending("/api/v1/tables"), tables3);
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 401);
  await ticks(5); out.tablesReportsDead = snap();
  pending.length = 0;
  asAdmin(1); location.hash = "#/tables-overview";
  loadTablesOv(); await ticks(2);
  respond(takePending("/api/v1/reports"), reportsNone);
  respond(takePending("/api/v1/tables"), tables3);
  await ticks(4);
  respondErr(takePending("/api/v1/tables/"), 401);
  await ticks(6); out.tablesDescribeDead = snap();
  asAdmin(1); location.hash = "#/tables-overview";
  loadTablesOv(); await ticks(2);
  respond(takePending("/api/v1/reports"), reportsNone);
  respond(takePending("/api/v1/tables"), tables3);
  await ticks(4);
  respondErr(takePending("/api/v1/tables/"), 500, "boom");
  await ticks(4); out.tablesDescribe500Mid = snap();
  respond(takePending("/api/v1/tables/"), descOk);
  await ticks(4);
  respond(takePending("/api/v1/tables/"), descOk);
  await ticks(5); out.tablesDescribe500 = snap();
  out.tablesDescribe500.described =
    state.lastTablesOv && state.lastTablesOv.descs.length;

  /* loadFilesOv: reports dies / 500s. */
  asAdmin(1); location.hash = "#/files-overview";
  loadFilesOv(); await ticks(2);
  respond(takePending("/api/v1/files"), { files: [] });
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 401);
  await ticks(5); out.filesDead = snap();
  asAdmin(1); location.hash = "#/files-overview";
  loadFilesOv(); await ticks(2);
  respond(takePending("/api/v1/files"), { files: [] });
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 500, "boom");
  await ticks(5); out.files500 = snap();
  out.files500.reportChecked =
    !!(state.lastFilesOv && state.lastFilesOv.reportChecked);

  /* loadSearchOv: reports dies; describe dies. */
  asAdmin(1); location.hash = "#/search-overview";
  loadSearchOv(); await ticks(2);
  respond(takePending("/api/v1/tables"), tables3);
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 401);
  await ticks(5); out.searchReportsDead = snap();
  pending.length = 0;
  asAdmin(1); location.hash = "#/search-overview";
  loadSearchOv(); await ticks(2);
  respond(takePending("/api/v1/reports"), reportsNone);
  respond(takePending("/api/v1/tables"), tables3);
  await ticks(4);
  respondErr(takePending("/api/v1/tables/"), 401);
  await ticks(6); out.searchDescribeDead = snap();

  /* loadActOv: reports dies / 500s. */
  asAdmin(1); location.hash = "#/activity-overview";
  loadActOv(); await ticks(2);
  respond(takePending("/api/v1/audit"), { events: [], total: 0 });
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 401);
  await ticks(5); out.actDead = snap();
  asAdmin(1); location.hash = "#/activity-overview";
  loadActOv(); await ticks(2);
  respond(takePending("/api/v1/audit"), { events: [], total: 0 });
  await ticks(3);
  respondErr(takePending("/api/v1/reports"), 500, "boom");
  await ticks(5); out.act500 = snap();

  /* loadSetOv describe death (already fixed, Task 639):
     pin it beside the newly fixed twins. */
  asAdmin(1); location.hash = "#/settings-overview";
  loadSetOv(); await ticks(2);
  respond(takePending("/health"), healthOk);
  respond(takePending("/api/v1/auth/users"), { users: [] });
  respond(takePending("/api/v1/webhooks"), { webhooks: [] });
  respond(takePending("/api/v1/backup"),
    { schedule: { enabled: true }, encryption_available: true,
      backups: [], encrypted_backups: [] });
  respond(takePending("/api/v1/reports"), reportsNone);
  respond(takePending("/api/v1/tables"), tables3);
  await ticks(4);
  respondErr(takePending("/api/v1/tables/"), 401);
  await ticks(6); out.setovDescribeDead = snap();

  /* Sweep: loadQuota / loadKeyTables session death. */
  asAdmin(1); location.hash = "#/tables";
  loadQuota(); await ticks(2);
  respondErr(takePending("/api/v1/quota"), 401);
  await ticks(5); out.quotaDead = snap();
  asAdmin(1); location.hash = "#/tables";
  loadQuota(); await ticks(2);
  respondErr(takePending("/api/v1/quota"), 500, "boom");
  await ticks(5); out.quota500 = snap();
  asAdmin(1); location.hash = "#/keys";
  loadKeyTables(); await ticks(2);
  respondErr(takePending("/api/v1/tables"), 401);
  await ticks(5); out.keyTablesDead = snap();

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
                prefix="gharbase-task651-") as td:
            script = Path(td) / "harness.js"
            script.write_text(STUB + JS + SCENARIOS,
                              encoding="utf-8")
            proc = subprocess.run(["node", str(script)],
                                  capture_output=True, text=True,
                                  timeout=60)
        assert proc.returncode == 0, proc.stderr
        cls.out = json.loads(proc.stdout.strip().splitlines()[-1])

    def assert_dead(self, key):
        got = self.out[key]
        self.assertIsNone(got["user"], key)
        self.assertEqual(got["hash"], "#/login", key)

    def assert_alive(self, key):
        got = self.out[key]
        self.assertEqual(got["user"], "a1@example.com", key)
        self.assertNotEqual(got["hash"], "#/login", key)

    def test_l1_admin_switch_clears_schov_and_jhov(self):
        got = self.out["l1AfterSwitch"]
        self.assertEqual(got["user"], "a9@example.com")
        self.assertFalse(got["lastSchOv"])
        self.assertFalse(got["lastJhOv"])
        self.assertTrue(got["schSeqBumped"])
        self.assertTrue(got["jhSeqBumped"])
        self.assertTrue(got["schMainHidden"])
        self.assertEqual(got["schList"], "")
        stale = self.out["l1AfterStale"]
        self.assertEqual(stale["user"], "a9@example.com")
        self.assertFalse(stale["lastSchOv"])
        self.assertEqual(stale["schList"], "")
        self.assertEqual(stale["describePending"], 0)

    def test_secondary_session_death_clears_and_redirects(self):
        for key in ("activityDead", "healthDead",
                    "tablesReportsDead", "tablesDescribeDead",
                    "filesDead", "searchReportsDead",
                    "searchDescribeDead", "actDead",
                    "setovDescribeDead", "quotaDead",
                    "keyTablesDead"):
            self.assert_dead(key)
        # Describe chains stop: no further describes fire
        # into the dead session.
        for key in ("tablesDescribeDead", "searchDescribeDead",
                    "setovDescribeDead"):
            self.assertEqual(self.out[key]["describePending"], 0,
                             key)
            self.assertEqual(self.out[key]["pendingTotal"], 0,
                             key)

    def test_non_death_secondary_failure_stays_unknown(self):
        for key in ("activity500", "health500", "files500",
                    "act500", "quota500",
                    "tablesDescribe500"):
            self.assert_alive(key)
        self.assertTrue(self.out["files500"]["reportChecked"])
        # Describe 500: chain continued to the next table
        # and the remaining two describes landed.
        self.assertEqual(
            self.out["tablesDescribe500Mid"]["describePending"], 1)
        self.assertEqual(
            self.out["tablesDescribe500"]["described"], 2)


def svg(inner):
    return ('<svg xmlns="http://www.w3.org/2000/svg">'
            + inner + "</svg>")


class TestOoxmlHtmlConsumerShapes(unittest.TestCase):
    REFUSE = (
        # HTML named references / semicolon-less numeric
        '<a href="java&Tab;script:alert(1)"><rect/></a>',
        '<a href="javascript&colon;alert(1)"><rect/></a>',
        '<a href="&Tab;javascript:alert(1)"><rect/></a>',
        '<a href="java&NewLine;script:alert(1)"><rect/></a>',
        '<a href="&#106avascript:alert(1)"><rect/></a>',
        "<a href='java&Tab;script:alert(1)'><rect/></a>",
        '<hyperlink location="java&Tab;script:alert(1)"/>',
        '<animate values="page.html;javascript&colon;x"/>',
        '<animate values="java&Tab;script:alert(1)"/>',
        # Unquoted values
        '<a href=javascript:alert(1)><rect/></a>',
        '<image href=https://example.invalid/x.png/>',
        '<img src=https://example.invalid/x.png/>',
        '<rect onclick=alert(1)/>',
        '<animate values=javascript:alert(1)/>',
        '<img srcset=javascript:alert(1)/>',
        # External src/srcset on image-like locals
        '<img src="' + HTTPS + '"/>',
        '<image src="' + HTTPS + '"/>',
        '<input type="image" src="' + HTTPS + '"/>',
        '<video src="' + HTTPS + '"/>',
        '<audio src="' + HTTPS + '"/>',
        '<source src="' + HTTPS + '"/>',
        '<track src="' + HTTPS + '"/>',
        '<use src="' + HTTPS + '"/>',
        '<feImage src="' + HTTPS + '"/>',
        '<img srcset="' + HTTPS + ' 1x"/>',
        '<image srcset="' + HTTPS + ' 1x"/>',
        '<source srcset="img.png 1x, ' + HTTPS + ' 2x"/>',
        '<img src="//example.invalid/x.png"/>',
        '<img src="file:///etc/passwd"/>',
        '<img srcset="javascript:alert(1) 1x"/>',
        # Controls that already refused
        '<image href="' + HTTPS + '"/>',
        '<use href="' + HTTPS + '"/>',
        '<a href="' + ACTIVE + '"><rect/></a>',
    )
    STORE = (
        '<a href="https://example.invalid/">x</a>',
        '<a href="page.html">x</a>',
        '<a href="page&#39;s.html">x</a>',
        '<a href="https://example.invalid/?a&Tab;b">x</a>',
        '<a href="&amp;javascript:alert(1)">x</a>',
        '<a href=page.html>x</a>',
        '<a href=https://example.invalid/>x</a>',
        '<img src="img.png"/>',
        '<img srcset="img.png 1x, img2.png 2x"/>',
        '<img srcset="data:image/png;base64,iVBORw0KGgo= 1x"/>',
        '<image href="img.png"/>',
        '<image src="img.png"/>',
        '<video src="movie.mp4"/>',
        '<a src="' + HTTPS + '"/>',
        '<rect src="' + HTTPS + '"/>',
        '<rect x="1" y="2"/>',
        '<animate values="0;1"/>',
        '<animate values=0;1/>',
    )

    def test_html_consumer_shapes_refuse(self):
        for inner in self.REFUSE:
            with self.subTest(inner=inner):
                self.assertTrue(
                    S._ooxml_xml_has_active(svg(inner)))
                self.assertTrue(
                    S._ooxml_marker_text_has_active(svg(inner)))

    def test_benign_shapes_store(self):
        for inner in self.STORE:
            with self.subTest(inner=inner):
                self.assertFalse(
                    S._ooxml_xml_has_active(svg(inner)))
                self.assertFalse(
                    S._ooxml_marker_text_has_active(svg(inner)))

    def test_dense_shapes_bulk_and_refuse(self):
        # Dense benign shapes stay on the bulk proof.
        benign = (
            '<rect x="1" y="2"/>' * 200,
            "".join('<a href="https://example.invalid/p%d">x</a>'
                    % i for i in range(200)),
            "".join('<img src="x%d.png"/>' % i
                    for i in range(200)),
            "".join('<img srcset="x%d.png 1x"/>' % i
                    for i in range(200)),
            "".join('<a href=https://example.invalid/p%d>x</a>'
                    % i for i in range(200)),
            "".join('<animate values="%d;%d"/>' % (i, i + 1)
                    for i in range(200)),
        )
        for body in benign:
            with self.subTest(body=body[:60]):
                self.assertTrue(
                    S._ooxml_dense_shape_bulk_clean(svg(body)))
                self.assertFalse(
                    S._ooxml_xml_has_active(svg(body)))
        # Dense spellings of the refused shapes must not
        # bulk-clean past the walk.
        hostile = (
            "".join('<a href="java&Tab;script:alert(%d)">x</a>'
                    % i for i in range(200)),
            "".join('<a href=javascript:alert(%d)>x</a>' % i
                    for i in range(200)),
            "".join('<img src="https://example.invalid/'
                    'x%d.png"/>' % i for i in range(200)),
            "".join('<img srcset="https://example.invalid/'
                    'x%d.png 1x"/>' % i for i in range(200)),
        )
        for body in hostile:
            with self.subTest(body=body[:60]):
                self.assertFalse(
                    S._ooxml_dense_shape_bulk_clean(svg(body)))
                self.assertTrue(
                    S._ooxml_xml_has_active(svg(body)))


def docx(body):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.'
            'openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" '
            'ContentType="application/xml"/></Types>')
        z.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><w:document><w:body>'
            + body + "</w:body></w:document>")
    return buf.getvalue()


class TestDocxStoreVerdicts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.jail = UploadJail(str(Path(self.tmp.name) / "jail"))
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.jail.close)

    def test_html_consumer_docx_refuses_benign_stores(self):
        for inner in (
                '<a href="java&Tab;script:alert(1)">'
                '<rect/></a>',
                '<a href=javascript:alert(1)><rect/></a>',
                '<img src="' + HTTPS + '"/>',
                '<img srcset="' + HTTPS + ' 1x"/>'):
            with self.subTest(inner=inner):
                with self.assertRaises(Exception):
                    self.jail.store(
                        "o", "a.docx",
                        io.BytesIO(docx(svg(inner))))
        stored = self.jail.store(
            "o", "b.docx",
            io.BytesIO(docx(svg(
                '<a href="https://example.invalid/">x</a>'
                '<img src="img.png"/>'))))
        self.assertTrue(stored.id)


if __name__ == "__main__":
    unittest.main()
