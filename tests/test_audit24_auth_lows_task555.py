#!/usr/bin/env python3
"""Task 555 (auth slice) — Audit24 auth Low L1 regression.

L1: the encrypted-backup restore password, the row create/edit
form draft values, the MFA status DOM text and the activity
filter text survived the logout clear on a shared browser,
unlike the neighbouring secret inputs. All four now clear on
logout / session-death (clearAllSecrets) and on login as a
different user (afterAuth), via clearPerUserState/clearActivity.

Static checks following the Task 539 dashboard pattern (no
browser in this suite; node --check covers syntax).
Fake data only; no external calls.
Run: python3 -m unittest tests.test_audit24_auth_lows_task555 -v
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestAudit24AuthLowL1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = (ROOT / "gharbase" / "dashboard" / "app.js") \
            .read_text(encoding="utf-8")

    def function_body(self, name):
        match = re.search(
            r"function " + name + r"\([^)]*\) \{", self.js)
        self.assertIsNotNone(match, name)
        start = match.end()
        depth = 1
        pos = start
        while depth:
            char = self.js[pos]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            pos += 1
        return self.js[start:pos]

    def test_restore_password_cleared_with_other_secrets(self):
        # Logout / session-death path: same list as the other
        # password inputs, not only on file change / success.
        body = self.function_body("clearAllSecrets")
        self.assertIn('"restore-password"', body)
        self.assertIn('"enc-backup-password"', body)

    def test_restore_password_cleared_on_user_switch(self):
        # afterAuth clears per-user state (not clearAllSecrets)
        # when a different user logs in, so the field must be in
        # that reset too.
        self.assertIn('"restore-password"',
                      self.function_body("clearPerUserState"))
        self.assertIn("clearPerUserState()",
                      self.function_body("afterAuth"))

    def test_row_form_draft_cleared(self):
        body = self.function_body("clearPerUserState")
        self.assertIn('"row-fields"', body)
        self.assertIn("clear(rowFields)", body)
        self.assertIn("resetRowForm()", body)
        self.assertIn("state.editingRowId = null", body)
        reset = self.function_body("resetRowForm")
        self.assertIn('el("row-form-title").textContent', reset)
        self.assertIn('el("row-cancel-btn").hidden = true', reset)
        self.assertIn('el("row-form").reset()', reset)

    def test_mfa_status_dom_text_cleared(self):
        body = self.function_body("clearPerUserState")
        self.assertIn("state.mfaStatus = null", body)
        self.assertIn("renderMfaStatus()", body)
        render = self.function_body("renderMfaStatus")
        self.assertIn('el("mfa-status")', render)
        self.assertIn('el("mfa-status-detail")', render)
        # Null status blanks both nodes instead of leaving the
        # previous user's rendered text in place.
        self.assertIn('if (!st) { status.textContent = ""; '
                      'detail.textContent = ""; return; }', render)

    def test_activity_filter_cleared(self):
        body = self.function_body("clearActivity")
        self.assertIn('"activity-filter-text"', body)
        self.assertIn('"activity-filter-result"', body)
        self.assertIn('node.value = ""', body)
        # Reached from the per-user reset (logout/session-death/
        # user-switch), not only from the activity view itself.
        self.assertIn("clearActivity()",
                      self.function_body("clearPerUserState"))

    def test_clear_paths_cover_logout_and_session_death(self):
        self.assertIn("clearPerUserState()",
                      self.function_body("clearAllSecrets"))
        self.assertGreaterEqual(self.js.count("clearAllSecrets()"), 5)


if __name__ == "__main__":
    unittest.main()
