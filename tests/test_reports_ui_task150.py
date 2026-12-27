#!/usr/bin/env python3
"""Task 150: scheduled-reports dashboard UI.

The reports page already existed (Task 118: schedule form + latest
Hindi text + plain-text history). Task 150 adds the viewing half:
structured aggregate cards, clickable history that opens an older
report, .txt download, refresh, bounded run-now polling, and the
weekday select disabled unless cadence is weekly. These checks pin
the wiring and the trilingual strings; live behaviour (history
fetch, traversal refusal, aggregates shape) is in
tests/qa_dashboard_http.py.
"""
import re
import unittest
from pathlib import Path

DASH = Path(__file__).resolve().parent.parent / "gharbase" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")

NEW_KEYS = [
    "report_view", "report_viewing", "report_refresh", "report_download",
    "report_ready", "report_waiting", "report_text_label",
    "report_privacy_view", "report_period_daily", "report_period_weekly",
    "report_made_at", "report_tables", "report_rows_total",
    "report_rows_new", "report_rows_updated", "report_users",
    "report_users_new", "report_files", "report_files_new",
    "report_jobs", "report_backup_age", "report_backup_none",
    "report_backup_failures", "report_table_line", "report_skipped",
    "report_no_tables",
]


def lang_block(lang):
    m = re.search(r'"' + lang + r'":\s*\{(.*?)\n  \}', JS, re.S)
    return m.group(1) if m else ""


class ReportsUiTask150(unittest.TestCase):
    def test_viewer_elements_in_shell(self):
        for element_id in ("report-viewing-title", "report-meta",
                           "report-summary", "report-tables",
                           "report-skipped", "report-text-details",
                           "report-latest", "report-refresh-btn",
                           "report-download-btn", "report-history"):
            self.assertIn(f'id="{element_id}"', HTML)

    def test_new_strings_in_all_three_languages(self):
        for lang in ("hi", "hinglish", "en"):
            block = lang_block(lang)
            self.assertTrue(block, lang)
            for key in NEW_KEYS:
                self.assertIn(f'"{key}":', block, f"{lang}:{key}")

    def test_history_opens_report_via_admin_route(self):
        self.assertIn('"/api/v1/reports/"', JS)
        self.assertIn("encodeURIComponent(row.filename)", JS)
        self.assertIn("renderReportViewer(data.report, row.filename)", JS)

    def test_aggregate_cards_render_counts_only(self):
        for marker in ("reportStat(\"report_tables\"",
                       "reportStat(\"report_rows_total\"",
                       "reportStat(\"report_users\"",
                       "reportStat(\"report_files\"",
                       "reportStat(\"report_jobs\"",
                       "reportStat(\"report_backup_age\""):
            self.assertIn(marker, JS)
        # Rendering stays textContent-only (static suite bans the
        # markup-assignment token globally; pin it here too).
        self.assertNotIn("inner" + "HTML", JS)

    def test_download_refresh_and_polling_wired(self):
        self.assertIn('el("report-download-btn")', JS)
        self.assertIn("new Blob([viewing.report.text_hi]", JS)
        self.assertIn('el("report-refresh-btn")', JS)
        self.assertIn("tries < 10", JS)  # bounded run-now polling
        self.assertIn('flash("report_ready")', JS)

    def test_weekday_only_for_weekly(self):
        self.assertIn("function syncReportWeekday()", JS)
        self.assertIn('el("report-weekday").disabled =', JS)
        self.assertIn('el("report-cadence").addEventListener("change"',
                      JS)

    def test_privacy_wording_next_to_viewer(self):
        self.assertIn('data-i18n="report_privacy_view"', HTML)
        self.assertIn("छिपे column", lang_block("hi"))


if __name__ == "__main__":
    unittest.main()
