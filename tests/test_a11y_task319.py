#!/usr/bin/env python3
"""Task 319: dashboard accessibility audit fixes.

Static checks over index.html / app.js / app.css plus a Node DOM-stub
run of the two behaviours that are pure DOM logic (askSecret focus
restore + dialog naming, markInvalid error association). No server,
no browser: real phone / screen-reader testing is still owed and is
not claimed here.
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


class TestLiveRegions(unittest.TestCase):
    def test_whole_lists_are_not_live_regions(self):
        # Re-rendering a whole list inside aria-live either announces
        # the entire list or nothing useful; the action result is
        # already announced by flash()/showError().
        for element_id in ("keys-list", "schedules-list",
                           "webhooks-list", "tables-list", "files-list"):
            self.assertNotIn(f'id="{element_id}" class="file-list" aria-live',
                             HTML, element_id)
            self.assertNotRegex(
                HTML, rf'id="{element_id}"[^>]*aria-live', element_id)

    def test_report_pre_is_not_live(self):
        self.assertNotRegex(HTML, r'id="report-latest"[^>]*aria-live')

    def test_only_top_ledger_pager_announces_page(self):
        self.assertEqual(HTML.count('class="ledger-page-info"'), 2)
        self.assertEqual(
            HTML.count('class="ledger-page-info" role="status"'), 1)

    def test_status_and_flash_still_live(self):
        self.assertIn('id="status-text" aria-live="polite"', HTML)
        self.assertIn('id="flash" class="flash" role="status"', HTML)
        self.assertIn('id="error-box" class="flash error" role="alert"',
                      HTML)


class TestHeadingOrder(unittest.TestCase):
    def test_board_title_before_status_card(self):
        self.assertLess(HTML.index('id="board-title"'),
                        HTML.index('data-i18n="status_title"'))
        self.assertIn('<h3 data-i18n="status_title">', HTML)

    def test_no_heading_level_skips_in_static_html(self):
        levels = [int(n) for n in re.findall(r"<h([1-6])\b", HTML)]
        for prev, cur in zip(levels, levels[1:]):
            # Views are siblings: dropping back to h2 is fine, but a
            # jump down of more than one level skips a rank.
            self.assertLessEqual(cur, prev + 1, levels)


class TestProgressbars(unittest.TestCase):
    def test_board_bar_label_follows_language(self):
        self.assertIn('el("board-progressbar").setAttribute('
                      '"aria-label", t("board_progress"))', JS)

    def test_bars_carry_valuetext(self):
        # Board, per-category and quota bars: a bare percent/number
        # with no unit or denominator is not the visible truth.
        self.assertGreaterEqual(JS.count('"aria-valuetext"'), 3)


class TestContextNames(unittest.TestCase):
    def test_report_history_buttons_named_with_context(self):
        self.assertIn('t("report_view") + ": " + label', JS)

    def test_reference_clear_named_with_column(self):
        self.assertIn('t("reference_clear") + " — " + col.name', JS)
        self.assertIn('select.setAttribute("aria-describedby", status.id)',
                      JS)

    def test_csv_mapping_select_named_with_header(self):
        self.assertIn('t("csv_mapping_title") + ": " + header', JS)

    def test_webhook_deliveries_toggle_expanded(self):
        self.assertIn('deliveriesBtn.setAttribute("aria-expanded", "false")',
                      JS)
        self.assertIn('deliveriesBtn.setAttribute("aria-controls", panel.id)',
                      JS)
        self.assertIn('panel.id = "webhook-deliveries-" + hook.id', JS)


class TestPreviewAndTables(unittest.TestCase):
    def test_preview_panel_labelled_and_focus_managed(self):
        self.assertIn('aria-labelledby="file-preview-title"', HTML)
        self.assertIn('<h3 id="file-preview-title" tabindex="-1"', HTML)
        self.assertIn('el("file-preview-title").focus()', JS)
        self.assertIn("previewOpener.focus()", JS)
        self.assertIn('img.alt = t("preview_title")', JS)

    def test_jobs_table_region_scrollable_and_named(self):
        self.assertIn('id="jobs-list-title"', HTML)
        self.assertIn('role="region" aria-labelledby="jobs-list-title"',
                      HTML)

    def test_rendered_md_tables_scrollable_and_named(self):
        self.assertIn('node.setAttribute("tabindex", "0")', JS)
        self.assertIn('node.setAttribute("role", "region")', JS)


class TestDialogAndTargets(unittest.TestCase):
    def test_ask_secret_dialog_named_and_labelled(self):
        self.assertIn('dlg.setAttribute("aria-labelledby", uid + "-label")',
                      JS)
        self.assertIn('text.htmlFor = uid + "-input"', JS)
        self.assertIn('ok.textContent = t("confirm_ok")', JS)
        self.assertIn("opener.focus()", JS)

    def test_confirm_ok_in_all_languages(self):
        self.assertEqual(JS.count('"confirm_ok":'), 3)

    def test_dialog_css_layout(self):
        self.assertIn(".secret-dialog {", CSS)
        self.assertIn("width: min(92vw, 24rem)", CSS)
        self.assertIn(".secret-dialog::backdrop", CSS)

    def test_link_and_summary_targets(self):
        self.assertIn(".board-links a, .board-raw-links a", CSS)
        self.assertRegex(CSS, r"summary \{[^}]*min-height: 2\.75rem")

    def test_numeric_inputmodes(self):
        for element_id in ("mfa-regen-code", "mfa-disable-code",
                           "key-rate", "sched-retention",
                           "report-retention"):
            tag = re.search(rf'<input id="{element_id}"[^>]*>', HTML)
            self.assertIsNotNone(tag, element_id)
            self.assertIn('inputmode="numeric"', tag.group(0), element_id)


def _css_vars(block):
    return dict(re.findall(r"(--[a-z-]+):\s*(#[0-9a-f]{6})", block))


def _luminance(hexcolor):
    rgb = [int(hexcolor[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    rgb = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
           for c in rgb]
    return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]


def _contrast(a, b):
    la, lb = _luminance(a), _luminance(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


class TestContrastExtraPairs(unittest.TestCase):
    """Pairs the Task 70 static suite does not cover."""

    def test_extra_text_pairs_meet_aa(self):
        light = _css_vars(CSS.split("@media (prefers-color-scheme: dark)")[0])
        dark = dict(light)
        dark.update(_css_vars(
            CSS.split("@media (prefers-color-scheme: dark)")[1]))
        for theme, v in (("light", light), ("dark", dark)):
            for fg, bg in (("--accent", "--accent-soft"),
                           ("--ok", "--card"),
                           ("--bad", "--card"),
                           ("--danger", "--card"),
                           ("--muted", "--accent-soft")):
                ratio = _contrast(v[fg], v[bg])
                self.assertGreaterEqual(
                    ratio, 4.5, f"{theme} {fg} on {bg} = {ratio:.2f}")


NODE_STUB = r"""
class El {
  constructor(tag) {
    this.tagName = tag; this.children = []; this.attrs = {};
    this.listeners = {}; this.className = ""; this.textContent = "";
    this.value = ""; this.open = false; this.removed = false;
    this.focused = false;
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  appendChild(c) { c.parent = this; this.children.push(c); return c; }
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }
  removeEventListener(type, fn) {
    this.listeners[type] = (this.listeners[type] || [])
      .filter(function (f) { return f !== fn; });
  }
  emit(type, ev) {
    (this.listeners[type] || []).slice()
      .forEach(function (f) { f(ev || {}); });
  }
  focus() { this.focused = true; document.activeElement = this; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  remove() {
    this.removed = true;
    if (this.parent) {
      this.parent.children =
        this.parent.children.filter((c) => c !== this);
    }
  }
}
var opener = new El("button");
global.document = {
  body: new El("body"),
  activeElement: opener,
  createElement: function (tag) { return new El(tag); },
  contains: function (node) { return node === opener; },
};
function t(key) { return { confirm_ok: "OK-LOCAL",
                           cancel_edit: "CANCEL-LOCAL" }[key] || key; }
"""


def _extract(function_name):
    start = JS.index(f"function {function_name}(")
    # Functions here end at the first closing brace in column 0.
    end = JS.index("\n}\n", start) + 3
    return JS[start:end]


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestDomBehaviour(unittest.TestCase):
    def run_node(self, script):
        proc = subprocess.run(
            ["node", "-e", script], capture_output=True, text=True,
            timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_ask_secret_names_dialog_and_restores_focus(self):
        script = NODE_STUB + "var askSecretSeq = 0; var openAskSecrets = [];\n" \
            + _extract("askSecret") + r"""
var promise = askSecret("Admin password dobara dalo");
var dlg = document.body.children[0];
var form = dlg.children[0];
var label = form.children[0];
var input = form.children[1];
var actions = form.children[2];
var result = {
  dialogClass: dlg.className,
  labelledBy: dlg.getAttribute("aria-labelledby"),
  labelId: label.id, labelFor: label.htmlFor,
  labelText: label.textContent,
  inputId: input.id, inputType: input.type,
  inputAriaLabel: input.getAttribute("aria-label"),
  okText: actions.children[0].textContent,
  cancelText: actions.children[1].textContent,
  inputFocused: input.focused, dialogOpen: dlg.open,
};
input.value = "s3cret-value";
form.emit("submit", { preventDefault: function () {} });
promise.then(function (value) {
  result.resolved = value;
  result.inputCleared = input.value === "";
  result.dialogRemoved = dlg.removed;
  result.focusRestored = document.activeElement === opener;
  console.log(JSON.stringify(result));
});
"""
        r = self.run_node(script)
        self.assertEqual(r["dialogClass"], "secret-dialog")
        self.assertEqual(r["labelledBy"], r["labelId"])
        self.assertEqual(r["labelFor"], r["inputId"])
        self.assertEqual(r["labelText"], "Admin password dobara dalo")
        self.assertEqual(r["inputType"], "password")
        self.assertEqual(r["inputAriaLabel"], "Admin password dobara dalo")
        self.assertEqual(r["okText"], "OK-LOCAL")
        self.assertTrue(r["inputFocused"] and r["dialogOpen"])
        self.assertEqual(r["resolved"], "s3cret-value")
        self.assertTrue(r["inputCleared"] and r["dialogRemoved"])
        self.assertTrue(r["focusRestored"])

    def test_ask_secret_cancel_restores_focus_and_resolves_null(self):
        script = NODE_STUB + "var askSecretSeq = 0; var openAskSecrets = [];\n" \
            + _extract("askSecret") + r"""
var promise = askSecret("Password?");
var dlg = document.body.children[0];
var cancel = dlg.children[0].children[2].children[1];
cancel.emit("click");
promise.then(function (value) {
  console.log(JSON.stringify({
    resolved: value,
    focusRestored: document.activeElement === opener,
    dialogRemoved: dlg.removed,
  }));
});
"""
        r = self.run_node(script)
        self.assertIsNone(r["resolved"])
        self.assertTrue(r["focusRestored"] and r["dialogRemoved"])

    def test_mark_invalid_associates_and_restores_describedby(self):
        script = NODE_STUB + _extract("markInvalid") + r"""
var input = new El("input");
input.setAttribute("aria-describedby", "hint-1");
markInvalid(input);
var during = {
  invalid: input.getAttribute("aria-invalid"),
  describedBy: input.getAttribute("aria-describedby"),
  focused: input.focused,
};
input.emit("input");
console.log(JSON.stringify({
  during: during,
  afterInvalid: input.getAttribute("aria-invalid"),
  afterDescribedBy: input.getAttribute("aria-describedby"),
}));
"""
        r = self.run_node(script)
        self.assertEqual(r["during"]["invalid"], "true")
        self.assertEqual(r["during"]["describedBy"], "hint-1 error-box")
        self.assertTrue(r["during"]["focused"])
        self.assertIsNone(r["afterInvalid"])
        self.assertEqual(r["afterDescribedBy"], "hint-1")


if __name__ == "__main__":
    unittest.main()
