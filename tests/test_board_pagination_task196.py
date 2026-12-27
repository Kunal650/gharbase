#!/usr/bin/env python3
"""Task 196: pagination for the rendered ledger view.

Task 192 rendered the whole document at once (its own stated
limitation: at 10,000 tasks the cap + truncation note + raw link
were the only path). Now the rendered view paginates by units
(one table row / list item / other block = one unit, 50 per page):
the table header repeats on every page, page state is remembered
per document, the hash route carries the page
(#/ledger/<doc>/<page>), and out-of-range pages clamp instead of
erroring. DOM safety contract from Task 192 is unchanged.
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
    "ledger_page_first", "ledger_page_prev", "ledger_page_next",
    "ledger_page_last", "ledger_page_info", "ledger_pager_label",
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
assert.strictEqual(MD_PAGE_UNITS, 50);

/* --- a 120-row table paginates 50/50/20, header kept --- */
let rows = [];
for (let i = 1; i <= 120; i++) rows.push("| " + i + " | PASS |");
let doc = mdParse("# Ledger\n\n| Task | Verdict |\n|---|---|\n" +
                  rows.join("\n"));
/* units: heading 1 + 120 rows = 121 -> 3 pages */
let p1 = mdPaginate(doc.blocks, 1);
assert.strictEqual(p1.pages, 3);
assert.strictEqual(p1.totalUnits, 121);
assert.strictEqual(p1.from, 1); assert.strictEqual(p1.to, 50);
let t1 = p1.blocks.find(b => b.type === "table");
assert.strictEqual(t1.rows.length, 49); /* heading took one unit */
assert.strictEqual(t1.rowStart, 0);
let p2 = mdPaginate(doc.blocks, 2);
let t2 = p2.blocks.find(b => b.type === "table");
assert.strictEqual(t2.rows.length, 50);
assert.strictEqual(t2.rowStart, 49);
assert.ok(JSON.stringify(t2.header).includes("Task"),
          "header repeats on page 2");
assert.ok(JSON.stringify(t2.rows[0]).includes('"50"'),
          "page 2 starts at row 50");
let p3 = mdPaginate(doc.blocks, 3);
assert.strictEqual(p3.blocks.find(b => b.type === "table").rows.length, 21);
assert.strictEqual(p3.to, 121);

/* --- clamping: never an error page --- */
assert.strictEqual(mdPaginate(doc.blocks, 99).page, 3);
assert.strictEqual(mdPaginate(doc.blocks, 0).page, 1);
assert.strictEqual(mdPaginate(doc.blocks, -5).page, 1);
assert.strictEqual(mdPaginate(doc.blocks, "abc").page, 1);
assert.strictEqual(mdPaginate(doc.blocks, undefined).page, 1);
assert.strictEqual(mdPaginate([], 7).pages, 1);
assert.strictEqual(mdPaginate([], 7).page, 1);

/* --- lists split with numbering offset; small docs = 1 page --- */
let list = mdParse(Array.from({length: 60}, (_, i) => (i + 1) + ". item")
                   .join("\n"));
let lp2 = mdPaginate(list.blocks, 2);
assert.strictEqual(lp2.blocks[0].items.length, 10);
assert.strictEqual(lp2.blocks[0].itemStart, 50);
let small = mdParse("# Board\n\n**162 / 10,000**\n\n- one\n- two");
assert.strictEqual(mdPaginate(small.blocks, 1).pages, 1);

/* --- shipped ledger: >1 page, page 1 bounded, last page real --- */
const ledgerText = fs.readFileSync(process.argv[2] + "/LEDGER.md", "utf8");
const ledger = mdParse(ledgerText);
const first = mdPaginate(ledger.blocks, 1);
assert.ok(first.pages > 1, "ledger pages: " + first.pages);
let firstTable = first.blocks.find(b => b.type === "table");
assert.ok(firstTable.rows.length <= 50);
const last = mdPaginate(ledger.blocks, first.pages);
assert.ok(last.blocks.length > 0);
const allRows = ledger.blocks.find(b => b.type === "table").rows.length;
let seen = 0;
for (let pg = 1; pg <= first.pages; pg++) {
  const t = mdPaginate(ledger.blocks, pg).blocks
    .find(b => b.type === "table");
  if (t) seen += t.rows.length;
}
assert.strictEqual(seen, allRows, "every row on exactly one page");

/* --- renderer builds only the requested page --- */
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
  createTextNode: t => { const n = new FakeNode("#text"); n._text = t; return n; },
};
function countTag(node, tag) {
  return (node.tag === tag ? 1 : 0) +
    node.children.reduce((a, c) => a + countTag(c, tag), 0);
}
const box = new FakeNode("article");
const rendered = mdRender(box,
  "# Ledger\n\n| Task | Verdict |\n|---|---|\n" + rows.join("\n"),
  fakeDoc, 2);
assert.strictEqual(rendered.page, 2);
assert.strictEqual(rendered.pages, 3);
assert.strictEqual(countTag(box, "tr"), 51, "50 rows + header row");
assert.strictEqual(countTag(box, "th"), 2, "header repeated");
assert.ok(box.textContent.includes("50"));
assert.ok(!box.textContent.includes("120"), "later rows not built");
const olBox = new FakeNode("article");
mdRender(olBox,
  Array.from({length: 60}, (_, i) => (i + 1) + ". item").join("\n"),
  fakeDoc, 2);
assert.strictEqual(olBox.children[0].attrs.start, "51",
                   "ordered list numbering continues");
console.log("NODE-OK pages=" + first.pages + " rows=" + allRows);
"""


class BoardPaginationTask196(unittest.TestCase):
    def test_pager_shell_top_and_bottom_hindi_first(self):
        for element_id in ("ledger-pager-top", "ledger-pager-bottom"):
            self.assertIn(f'id="{element_id}"', HTML)
        for kind in ("first", "prev", "next", "last"):
            self.assertEqual(
                HTML.count(f'data-ledger-page="{kind}"'), 2, kind)
        self.assertIn("पहला पेज", HTML)
        self.assertIn("अगला पेज", HTML)
        self.assertIn('class="ledger-page-info"', HTML)

    def test_new_strings_in_all_three_languages(self):
        for lang in ("hi", "hinglish", "en"):
            block = lang_block(lang)
            self.assertTrue(block, lang)
            for key in NEW_KEYS:
                self.assertIn(f'"{key}":', block, f"{lang}:{key}")

    def test_route_carries_page_and_state_per_doc(self):
        self.assertIn('loadLedgerDoc(parts[1] || "ledger", parts[2])', JS)
        self.assertIn("ledgerPages: { ledger: 1, board: 1, books: 1 }", JS)
        self.assertIn('"#/ledger/" + state.ledgerDoc + "/" + target', JS)
        self.assertIn("renderLedgerPager", JS)
        # Pager hides for single-page docs / on failure: no stale info.
        self.assertIn("info.pages > 1", JS)
        self.assertIn("state.ledgerPageInfo = null;", JS)

    def test_css_pager(self):
        self.assertIn(".ledger-pager", CSS)
        self.assertIn(".ledger-pager[hidden]", CSS)
        self.assertIn(".ledger-page-info", CSS)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_pagination_under_node(self):
        proc = subprocess.run(
            ["node", "-e", NODE_SCRIPT,
             str(DASH / "app.js"), str(ROOT / "public")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("NODE-OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
