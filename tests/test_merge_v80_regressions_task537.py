"""Merge v80 regression pins (Task 537, uncounted merge).

Clean-clone of canonical v78 (Task 534) found three deterministic
failures that the v78/v79 merge reports had not reproduced. Two
were stale test pins superseded by intentional Audit22 fixes
(Task 527) and were updated in place to pin the stronger
behaviour:

- tests.test_audit21_auth_task515: in-session password change no
  longer clears the MFA attempt lock (Audit22 Auth M1).
- tests.test_audit9_data_lows_task307: inner images charge full
  size against the scanned-inner cap, not a 512-byte head
  (Audit22 Data M1).

The third was a real bug, fixed in gharbase/audit_log.py and
pinned here: redact() was not idempotent when an already
redacted nested value's "[REDACTED]" marker was split by the
outer assignment value terminator "]", so each pass appended
another "]".
"""

import unittest

from gharbase.audit_log import redact


class RedactIdempotenceMergeV80(unittest.TestCase):
    def assert_idempotent(self, value):
        once = redact(value)
        self.assertEqual(redact(once), once)
        return once

    def test_fuzz_repro_nested_token(self):
        # Exact clean-clone v78 fuzz repro shape.
        cleaned = self.assert_idempotent(
            {"note": '{"nested":{"token":-0'})
        self.assertEqual(
            cleaned["note"], '{"nested":{"token":[REDACTED]')

    def test_nested_quoted_secret(self):
        cleaned = self.assert_idempotent(
            {"note": '{"nested":{"token":"abc123"}}'})
        self.assertNotIn("abc123", cleaned["note"])

    def test_deeply_nested_assignment(self):
        cleaned = self.assert_idempotent(
            {"note": 'x {"a":{"b":{"password":"hunter2"}}}'})
        self.assertNotIn("hunter2", cleaned["note"])

    def test_scrubbed_key_becoming_sensitive(self):
        # Fuzz seed 537: a card/UPI shape inside a dict key
        # scrubs to "[CARD]"/"[UPI]", a sensitive name on the
        # second pass -- the first pass must already redact.
        for key in ('{"co,,,,,,,,,2222222222222223456}',
                    '{"phone":||||222222222222222',
                    '{"n,,,,,,,,,lca' + '@' + 'example. om please"}'):
            cleaned = self.assert_idempotent({key: "visible?"})
            self.assertEqual(list(cleaned.values()), ["[REDACTED]"])

    def test_marker_as_value_stays(self):
        cleaned = self.assert_idempotent(
            {"note": '{"token":[REDACTED]}'})
        self.assertEqual(cleaned["note"], '{"token":[REDACTED]}')


if __name__ == "__main__":
    unittest.main()
