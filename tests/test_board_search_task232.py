#!/usr/bin/env python3
"""Task 232: search filter for the rendered ledger view.

The ledger is now 186+ tasks over several pages; finding one task
meant paging. A Hindi-first search box filters table rows and list
items in the browser (every word must match), keeps the nearest
heading for context, folds Devanagari digits, and pagination then
applies to the matches. DOM safety contract from Task 192 is
unchanged; no server change.
"""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASH = ROOT / "gharbase" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")
CSS = (DASH / "app.css").read_text(encoding="utf-8")

NEW_KEYS = [
    "ledger_search_label", "ledger_search_placeholder",
    "ledger_search_clear", "ledger_search_results",
    "ledger_search_none",
]


def lang_block(lang):
    m = re.search(r'"' + lang + r'":\s*\{(.*?)\n  \}', JS, re.S)
    return m.group(1) if m else ""


NODE_SCRIPT = r"""
const fs = require("fs");
const assert = require("assert");
const js = fs.readFileSync(process.argv[1], "utf8");
const sec = js.split("/* Task192 markdown start */")[1]
              .split("/* Task192 markdown end */")[0];
eval(sec);

const doc = mdParse([
  "# Ledger", "",
  "## Tasks", "",
  "| Task | Title | Verdict |",
  "|---|---|---|",
  "| 171 | Audit4 | PASS |",
  "| 186 | Templates | PASS |",
  "| 100 | Demo gate | BLOCKED |",
  "",
  "## Notes", "",
  "- audit phir se hoga",
  "- kuch aur baat",
  "",
  "Aakhri paragraph BLOCKED par hai.",
].join("\n"));

/* empty query keeps everything */
let all = mdFilterBlocks(doc.blocks, "  ");
assert.strictEqual(all.searching, false);
assert.strictEqual(all.matchedUnits, all.totalUnits);

/* single word: matching rows + heading context, header kept */
let f = mdFilterBlocks(doc.blocks, "audit");
assert.strictEqual(f.searching, true);
let tables = f.blocks.filter(b => b.type === "table");
assert.strictEqual(tables.length, 1);
assert.strictEqual(tables[0].rows.length, 1);
assert.ok(JSON.stringify(tables[0].header).includes("Verdict"));
assert.ok(f.blocks.some(b => b.type === "heading" &&
  JSON.stringify(b).includes("Tasks")), "heading context kept");
let lists = f.blocks.filter(b => b.type === "list");
assert.strictEqual(lists.length, 1);
assert.strictEqual(lists[0].items.length, 1);

/* AND semantics: both words must be in the same unit */
assert.strictEqual(mdFilterBlocks(doc.blocks, "audit templates")
  .matchedUnits, 0);
assert.strictEqual(mdFilterBlocks(doc.blocks, "100 blocked")
  .matchedUnits, 1); /* only the row has both */

/* case-insensitive + Devanagari digits fold */
assert.strictEqual(mdFilterBlocks(doc.blocks, "BLOCKED")
  .matchedUnits, 2);
assert.strictEqual(mdFilterBlocks(doc.blocks, "१८६")
  .matchedUnits, 1);
assert.strictEqual(mdNormalizeSearch("  Audit   १८६ "), "audit 186");

/* no match: empty, honest zero */
let none = mdFilterBlocks(doc.blocks, "zzzqqq");
assert.strictEqual(none.matchedUnits, 0);
assert.strictEqual(none.blocks.length, 0);

/* shipped ledger: real search finds real rows, paginates matches */
const ledgerText = fs.readFileSync(process.argv[2] + "/LEDGER.md", "utf8");
const ledger = mdParse(ledgerText);
let blocked = mdFilterBlocks(ledger.blocks, "BLOCKED");
assert.ok(blocked.matchedUnits >= 1, "BLOCKED rows: " +
          blocked.matchedUnits);
let audit = mdFilterBlocks(ledger.blocks, "audit");
assert.ok(audit.matchedUnits >= 3, "audit rows: " +
          audit.matchedUnits);
const paged = mdPaginate(audit.blocks, 1);
assert.ok(paged.totalUnits < mdPaginate(ledger.blocks, 1).totalUnits,
          "filtered is smaller than whole ledger");

/* renderer with query builds only matches, no script/img nodes */
function FakeNode(tag) {
  this.tag = tag; this.children = []; this.attrs = {};
  this.style = {}; this.className = ""; this._text = "";
}
Object.defineProperty(FakeNode.prototype, "textContent", {
  get() { return this._text + this.children.map(c => c.textContent).join(""); },
  set(v) { this._text = String(v); this.children = []; },
});
Object.defineProperty(FakeNode.prototype, "firstChild", {
  get() { return this.children[0] || null; },
});
FakeNode.prototype.appendChild = function (c) { this.children.push(c); };
FakeNode.prototype.removeChild = function (c) {
  this.children = this.children.filter(x => x !== c);
};
FakeNode.prototype.setAttribute = function (k, v) { this.attrs[k] = v; };
const fakeDoc = {
  createElement: t => new FakeNode(t),
  createTextNode: t => { const n = new FakeNode("#text");
                         n._text = String(t); return n; },
};
const box = new FakeNode("article");
const res = mdRender(box, ledgerText, fakeDoc, 1, "BLOCKED");
assert.strictEqual(res.searching, true);
assert.ok(res.matchedUnits >= 1);
assert.ok(box.textContent.includes("BLOCKED"));
assert.ok(!box.textContent.includes("Audit4"),
          "non-matching rows not rendered");
console.log("node-ok");
"""


class BoardSearchTask232(unittest.TestCase):
    def test_search_ui_present_hindi_first(self):
        self.assertIn('id="ledger-search"', HTML)
        self.assertIn('type="search"', HTML)
        self.assertIn('id="ledger-search-clear"', HTML)
        self.assertIn('id="ledger-search-results"', HTML)
        self.assertIn('aria-live="polite"', HTML)
        self.assertIn("इस काग़ज़ में खोजो", HTML)
        self.assertIn(".ledger-search", CSS)

    def test_i18n_keys_all_languages(self):
        for lang in ("hi", "hinglish", "en"):
            block = lang_block(lang)
            self.assertTrue(block, lang)
            for key in NEW_KEYS:
                self.assertIn('"%s"' % key, block, "%s %s" % (lang, key))

    def test_wiring(self):
        self.assertIn("mdFilterBlocks", JS)
        self.assertIn("state.ledgerQuery", JS)
        self.assertIn('el("ledger-search")', JS)
        # search re-renders from cache, page resets to 1
        self.assertIn("loadLedgerDoc(state.ledgerDoc, 1)", JS)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_filter_logic_node(self):
        proc = subprocess.run(
            ["node", "-e", NODE_SCRIPT, str(DASH / "app.js"),
             str(ROOT / "public")],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("node-ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
