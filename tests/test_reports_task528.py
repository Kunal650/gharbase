#!/usr/bin/env python3
"""Task 528: reports dashboard user milestone (dashboard only).

Adds, on top of the Task 118/150 reports page: a health strip with
plain-language warnings (schedule off, no report yet, backup
missing/stale, backup failures, dead jobs), a live plain-language
schedule preview, relative "made ... ago" time, per-table activity
bars sorted by new+changed rows, a copy-report button, history
search/cadence filter, and empty-state steps. Zero backend changes:
every number comes from the existing GET /api/v1/reports payload,
which holds aggregates only. These checks pin the wiring and the
trilingual strings.
"""
import re
import unittest
from pathlib import Path

DASH = Path(__file__).resolve().parent.parent / "gharbase" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")
CSS = (DASH / "app.css").read_text(encoding="utf-8")

NEW_KEYS = [
    "report_health", "report_health_ok", "report_warn_off",
    "report_warn_no_report", "report_warn_backup_none",
    "report_warn_backup_stale", "report_warn_failures",
    "report_warn_dead_jobs", "report_preview_off",
    "report_preview_daily", "report_preview_weekly", "report_copy",
    "report_copied", "report_copy_manual", "report_filter_label",
    "report_filter_cadence", "report_filter_all", "report_showing",
    "report_no_match", "report_empty_step1", "report_empty_step2",
    "report_empty_step3", "report_tables_sorted", "report_just_now",
    "report_ago_min", "report_ago_hour", "report_ago_day",
]


def lang_block(lang):
    m = re.search(r'"' + lang + r'":\s*\{(.*?)\n  \}', JS, re.S)
    return m.group(1) if m else ""


class ReportsTask528(unittest.TestCase):
    def test_new_elements_in_shell(self):
        for element_id in ("report-health", "report-warnings",
                           "report-preview", "report-copy-btn",
                           "report-filter-text", "report-filter-cadence",
                           "report-showing", "report-empty-steps"):
            self.assertIn(f'id="{element_id}"', HTML)
        # Filter inputs are labelled (static suite checks this too).
        self.assertIn('for="report-filter-text"', HTML)
        self.assertIn('for="report-filter-cadence"', HTML)

    def test_new_strings_in_all_three_languages(self):
        for lang in ("hi", "hinglish", "en"):
            block = lang_block(lang)
            self.assertTrue(block, lang)
            for key in NEW_KEYS:
                self.assertIn(f'"{key}":', block, f"{lang}:{key}")

    def test_health_warnings_from_existing_payload(self):
        self.assertIn("function renderReportHealth(sched)", JS)
        self.assertIn("renderReportHealth(sched);", JS)
        for marker in ('t("report_warn_off")', 't("report_warn_no_report")',
                       't("report_warn_backup_none")',
                       't("report_warn_backup_stale")',
                       't("report_warn_failures")',
                       't("report_warn_dead_jobs")',
                       't("report_health_ok")'):
            self.assertIn(marker, JS)
        self.assertIn("age > 48", JS)  # stale-backup threshold

    def test_schedule_preview_live(self):
        self.assertIn("function reportPreview()", JS)
        for element_id in ("report-enabled", "report-cadence",
                           "report-weekday", "report-time",
                           "report-retention"):
            self.assertIn(f'"{element_id}"', JS)
        self.assertIn('addEventListener("input", reportPreview)', JS)
        self.assertIn('t("report_preview_weekly")', JS)
        self.assertIn('t("report_preview_daily")', JS)
        self.assertIn('t("report_preview_off")', JS)

    def test_relative_time_and_sorted_activity_bars(self):
        self.assertIn("function reportRelTime(iso)", JS)
        self.assertIn("reportRelTime(report.generated_at)", JS)
        # Sorted copy: the server order is never mutated in place.
        self.assertIn("rows.slice().sort(", JS)
        self.assertIn('"report-bar"', JS)
        # Bars are decoration; the counts stay in text.
        self.assertIn('track.setAttribute("aria-hidden", "true")', JS)
        self.assertIn(".report-bar-fill", CSS)
        self.assertIn("forced-colors", CSS)

    def test_copy_button_clipboard_with_manual_fallback(self):
        self.assertIn('el("report-copy-btn")', JS)
        self.assertIn("navigator.clipboard.writeText(viewing.report.text_hi)",
                      JS)
        self.assertIn('flash("report_copied")', JS)
        self.assertIn('showError(t("report_copy_manual"))', JS)
        self.assertIn('el("report-copy-btn").disabled', JS)

    def test_history_filter_client_side_only(self):
        self.assertIn('el("report-filter-text")', JS)
        self.assertIn('el("report-filter-cadence")', JS)
        self.assertIn('t("report_showing")', JS)
        self.assertIn('t("report_no_match")', JS)
        # Filtering re-renders the already-fetched schedule; it must
        # not invent a new endpoint.
        self.assertIn("renderReportSchedule(state.lastReportSchedule, false)",
                      JS)

    def test_empty_steps_toggle_with_no_report(self):
        self.assertIn('el("report-empty-steps").hidden = !!report', JS)

    def test_textcontent_only(self):
        self.assertNotIn("inner" + "HTML", JS)


if __name__ == "__main__":
    unittest.main()
