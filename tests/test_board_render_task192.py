#!/usr/bin/env python3
"""Task 192: board rendered ledger view.

The board links used to open raw markdown (Task 167 limitation).
Now #/ledger renders the same generated public documents inside the
dashboard. Safety contract under test:

- DOM is built only with createElement + textContent (the markdown
  section contains no HTML-string sink at all);
- raw HTML in a document stays literal text, images never load,
  and links are created only for an allowlist of href shapes
  (javascript:/data:/protocol-relative/userinfo are plain text);
- the three documents come from a fixed allowlist map, never from
  the route segment; raw markdown links remain available;
- the shipped LEDGER/BOARD/OPEN-BOOKS parse into the expected
  blocks (headings, the task table, lists) with no truncation.

Parser/renderer behaviour is exercised for real under Node (when
present) with a recording fake DOM; static checks always run.
"""
import json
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
    "ledger_title", "ledger_note", "ledger_doc_ledger",
    "ledger_doc_board", "ledger_doc_books", "ledger_raw",
    "ledger_loading", "ledger_failed", "ledger_back",
    "ledger_truncated",
]


def lang_block(lang):
    m = re.search(r'"' + lang + r'":\s*\{(.*?)\n  \}', JS, re.S)
    return m.group(1) if m else ""


def md_section():
    return JS.split("/* Task192 markdown start */")[1].split(
        "/* Task192 markdown end */")[0]


NODE_SCRIPT = r"""
const fs = require("fs");
const assert = require("assert");
const js = fs.readFileSync(process.argv[1], "utf8");
const sec = js.split("/* Task192 markdown start */")[1]
              .split("/* Task192 markdown end */")[0];
eval(sec);

/* --- href allowlist --- */
assert.strictEqual(mdSafeHref("javascript:alert(1)"), null);
assert.strictEqual(mdSafeHref("JaVaScRiPt:alert(1)"), null);
assert.strictEqual(mdSafeHref("data:text/html,<b>x</b>"), null);
assert.strictEqual(mdSafeHref("vbscript:x"), null);
assert.strictEqual(mdSafeHref("//evil.example/x"), null);
assert.strictEqual(mdSafeHref("https://user@evil.example/"), null);
assert.strictEqual(mdSafeHref("/\\evil.example"), null);
assert.strictEqual(mdSafeHref("java\tscript:x"), null);
assert.strictEqual(mdSafeHref("https://example.com/a"), "https://example.com/a");
assert.strictEqual(mdSafeHref("/public/LEDGER.md"), "/public/LEDGER.md");
assert.strictEqual(mdSafeHref("#/ledger/board"), "#/ledger/board");
assert.strictEqual(mdSafeHref("docs/guide.md"), "docs/guide.md");
assert.strictEqual(mdSafeHref("mailto:namaste@example.com"),
                   "mailto:namaste@example.com");

/* --- inline subset --- */
let toks = mdParseInline(
  "**156** `ledger.jsonl` [ok](/public/LEDGER.md) " +
  "[bad](javascript:alert(1)) ![alt text](x.png) " +
  "<script>alert(1)</script> Auth &amp; security \\(note\\)");
let flat = JSON.stringify(toks);
assert.ok(flat.includes('"strong"') && flat.includes('"code"'));
assert.ok(flat.includes('"href":"/public/LEDGER.md"'));
assert.ok(!flat.includes("javascript:"), flat);
assert.ok(flat.includes("alt text") && !flat.includes("x.png"));
assert.ok(flat.includes("<script>alert(1)</script>"),
          "raw HTML stays literal text");
assert.ok(flat.includes("Auth & security (note)"));
assert.ok(!JSON.stringify(mdParseInline("snake_case_name"))
             .includes('"em"'), "underscore inside a word is not em");

/* --- blocks --- */
let doc = mdParse([
  "# Title", "", "Para **bold** text.", "",
  "| Task | Verdict |", "|---:|---|",
  "| 1 | PASS \\| ok |", "| 2 | BLOCKED |", "",
  "- one", "- two `x`", "", "1. first", "2. second", "",
  "> quoted", "", "---", "", "```", "<b>code</b>", "```",
].join("\n"));
let kinds = doc.blocks.map(b => b.type).join(",");
assert.strictEqual(kinds,
  "heading,paragraph,table,list,list,quote,hr,code", kinds);
assert.strictEqual(doc.truncated, false);
let table = doc.blocks[2];
assert.strictEqual(table.rows.length, 2);
assert.strictEqual(table.aligns[0], "right");
assert.ok(JSON.stringify(table.rows[0]).includes("PASS | ok"),
          "escaped pipe stays inside the cell");

/* --- caps --- */
let big = mdParse("x".repeat(MD_MAX_CHARS + 10));
assert.strictEqual(big.truncated, true);

/* --- shipped documents parse whole --- */
for (const name of ["LEDGER.md", "BOARD.md", "OPEN-BOOKS.md"]) {
  const text = fs.readFileSync(process.argv[2] + "/" + name, "utf8");
  const parsed = mdParse(text);
  assert.strictEqual(parsed.truncated, false, name);
  assert.ok(parsed.blocks.some(b => b.type === "table"), name);
  assert.ok(parsed.blocks.some(b => b.type === "heading"), name);
}
const ledger = mdParse(fs.readFileSync(process.argv[2] + "/LEDGER.md", "utf8"));
const lt = ledger.blocks.find(b => b.type === "table");
assert.strictEqual(lt.header.length, 6);
assert.ok(lt.rows.length >= 150, "task rows: " + lt.rows.length);

/* --- renderer: fake DOM records every element/text --- */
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
function tags(node, acc) {
  acc.push(node.tag);
  node.children.forEach(c => tags(c, acc));
  return acc;
}
const box = new FakeNode("article");
mdRender(box,
  "# Head\n\n<script>alert(1)</script> [x](javascript:alert(1)) " +
  "[ok](https://example.com) ![a](i.png)\n\n| A |\n|---|\n| 1 |",
  fakeDoc);
const all = tags(box, []);
assert.ok(!all.includes("script") && !all.includes("img"), all.join(","));
assert.ok(all.includes("h3") && all.includes("table") && all.includes("th"));
assert.ok(box.textContent.includes("<script>alert(1)</script>"));
let anchors = [];
(function walk(n) {
  if (n.tag === "a") anchors.push(n);
  n.children.forEach(walk);
})(box);
assert.strictEqual(anchors.length, 1, "only the safe link is an anchor");
assert.strictEqual(anchors[0].attrs.href, "https://example.com");
assert.strictEqual(anchors[0].attrs.rel, "noopener noreferrer");
console.log("NODE-OK");
"""


class BoardRenderTask192(unittest.TestCase):
    def test_ledger_view_in_shell_hindi_first(self):
        for element_id in ("view-ledger", "ledger-title", "ledger-doc",
                           "ledger-status", "ledger-doc-ledger",
                           "ledger-doc-board", "ledger-doc-books",
                           "ledger-raw-link"):
            self.assertIn(f'id="{element_id}"', HTML)
        self.assertIn("Ledger — पढ़ने लायक रूप में", HTML)
        self.assertIn('aria-live="polite"', HTML)

    def test_board_links_rendered_and_raw_both_available(self):
        for href in ("#/ledger", "#/ledger/board", "#/ledger/books"):
            self.assertIn(f'href="{href}"', HTML)
        # Raw markdown stays one click away (Task 167 contract).
        for href in ("/public/LEDGER.md", "/public/BOARD.md",
                     "/public/OPEN-BOOKS.md"):
            self.assertIn(f'href="{href}"', HTML)

    def test_new_strings_in_all_three_languages(self):
        for lang in ("hi", "hinglish", "en"):
            block = lang_block(lang)
            self.assertTrue(block, lang)
            for key in NEW_KEYS:
                self.assertIn(f'"{key}":', block, f"{lang}:{key}")

    def test_markdown_section_has_no_html_sink(self):
        sec = md_section()
        for token in ("inner" + "HTML", "outer" + "HTML",
                      "insertAdjacent" + "HTML", "document.write",
                      "eval(", "new Function"):
            self.assertNotIn(token, sec)
        self.assertIn("createElement", sec)
        self.assertIn("textContent", sec)
        self.assertIn("createTextNode", sec)

    def test_docs_from_fixed_allowlist_not_route(self):
        self.assertIn('ledger: "/public/LEDGER.md"', JS)
        self.assertIn('board: "/public/BOARD.md"', JS)
        self.assertIn('books: "/public/OPEN-BOOKS.md"', JS)
        self.assertIn("if (!LEDGER_DOCS[name]) name = \"ledger\";", JS)
        self.assertIn('loadLedgerDoc(parts[1] || "ledger", parts[2])', JS)
        self.assertIn('"ledger"', JS.split("var VIEWS")[1][:200])

    def test_failure_is_honest_and_race_guarded(self):
        self.assertIn('t("ledger_failed")', JS)
        self.assertIn("state.ledgerSeq", JS)
        self.assertIn('t("ledger_truncated")', JS)

    def test_css_rendered_doc_and_forced_colors(self):
        self.assertIn(".md-doc", CSS)
        self.assertIn(".md-table-wrap", CSS)
        self.assertIn(".ledger-switch .btn.active", CSS)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_parser_and_renderer_under_node(self):
        proc = subprocess.run(
            ["node", "-e", NODE_SCRIPT,
             str(DASH / "app.js"), str(ROOT / "public")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("NODE-OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
