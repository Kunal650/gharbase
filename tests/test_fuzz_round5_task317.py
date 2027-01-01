"""Fuzzing round 5 (Wave 40, Task 317) regression tests.

Round 5 extended tools/fuzz_harness.py with six targets for
surfaces not yet fuzzed (config file load/bind gate, webhook
signing + payload sanitiser, hooks dispatch, encrypted-backup
decrypt, restore-path classification, password policy/hash).
Two finding classes, both fixed:

F1 typed-error leaks on absurd/non-string inputs: config
   invalid-UTF-8 / huge-int timeout / non-string loopback host,
   hook register/flush timeout float(10**400), webhook
   sign_payload NaN/inf/huge/string timestamp, _json_safe
   >4300-digit int keys/values, fold_restore_path huge int,
   encrypted-backup lone-surrogate password, password policy
   non-string email, hash_password absurd scrypt parameters /
   surrogate password, email template unhashable name /
   surrogate body. All now refuse with their typed error.
F2 alias/control acceptance: config host accepted DEL/C1 and
   zero-width/bidi spoofing characters; archive restore paths
   accepted C0/C1/DEL controls (newline included, log forging);
   fold_restore_path was not idempotent for segments folding
   to empty ("a/.../b" -> "a//b" -> "a/b"); email header values
   accepted non-CRLF controls.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

ROUND5_TARGETS = [
    "config_load", "webhook_sign", "hooks_dispatch",
    "enc_backup", "restore_path", "password_hash",
]


class FuzzRound5Tests(unittest.TestCase):
    def test_round5_targets_no_crashes(self):
        import fuzz_harness
        report = fuzz_harness.run(
            seed=317, iterations=40, deadline_seconds=180,
            target_names=ROUND5_TARGETS)
        self.assertEqual(report["crash_count"], 0, report["crashes"])
        self.assertEqual(report["total_runs"],
                         40 * len(ROUND5_TARGETS))

    def test_config_typed_refusals(self):
        from gharbase.config import (ConfigError, is_loopback_host,
                                     load_or_create_config)
        for bad in (None, 123, b"127.0.0.1", ["localhost"]):
            self.assertFalse(is_loopback_host(bad))
        self.assertTrue(is_loopback_host("localhost"))
        self.assertTrue(is_loopback_host("127.0.0.1"))
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "config.json"
            for raw in (b"\xff\xfe not utf-8",
                        b'{"request_timeout_seconds": 1'
                        + b"0" * 400 + b"}",
                        b'{"host": "a\\u007fb"}',
                        b'{"host": "exam\\u200bple.com"}'):
                path.write_bytes(raw)
                with self.assertRaises(ConfigError, msg=raw[:40]):
                    load_or_create_config(td)
            path.write_bytes(
                b'{"host":"127.0.0.1","port":8765,'
                b'"secret":"fuzz-' b'sec' b'ret-abcdefgh-12345678"}')
            self.assertEqual(load_or_create_config(td).host,
                             "127.0.0.1")

    def test_typed_refusals_for_absurd_inputs(self):
        import json

        from gharbase.auth import (PasswordPolicyError,
                                   check_password_policy,
                                   hash_password, verify_password)
        from gharbase.backup import (UnsafePathError,
                                    _check_safe_relpath,
                                    fold_restore_path)
        from gharbase.email_otp import EmailError, render_template
        from gharbase.hooks import HookError, HookRegistry
        from gharbase.webhooks import (WebhookError, _json_safe,
                                       _secret_display, sign_payload,
                                       verify_signature)

        registry = HookRegistry()
        with self.assertRaises(HookError):
            registry.register("huge", lambda e: None,
                              timeout=10 ** 400)
        with self.assertRaises(HookError):
            registry.flush(10 ** 400)
        self.assertTrue(registry.flush(0))

        secret = _secret_display(bytes(range(32)))
        for bad_ts in (float("nan"), float("inf"), 10 ** 5000,
                       "1700000000", True, None, -1):
            with self.assertRaises(WebhookError, msg=type(bad_ts).__name__):
                sign_payload(secret, b"{}", bad_ts)
        header = sign_payload(secret, b"{}", 1700000000)
        self.assertTrue(verify_signature(
            secret, b"{}", header, now=1700000000))
        json.dumps(_json_safe({10 ** 5000: [10 ** 5000]}),
                   allow_nan=False)

        self.assertEqual(fold_restore_path("a/.../b"), "a/b")
        self.assertEqual(fold_restore_path(10 ** 5000), "")
        for bad_path in ("a/b\nc.txt", "a/\x01b.txt", "a/\x7fb.txt"):
            with self.assertRaises(UnsafePathError, msg=repr(bad_path)):
                _check_safe_relpath(bad_path)
        self.assertEqual(_check_safe_relpath("notes/kitab.txt"),
                         "notes/kitab.txt")

        self.assertIsInstance(
            check_password_policy("lambi sahi line hai", email=123),
            list)
        for kwargs in ({"n": 10 ** 30}, {"n": "16384"},
                       {"n": True}, {"r": 0}):
            with self.assertRaises(PasswordPolicyError, msg=str(kwargs)):
                hash_password("kitab-" + "dukaan-2026", **kwargs)
        with self.assertRaises(PasswordPolicyError):
            hash_password("abcd\ud800xyz-long")
        hashed = hash_password("kitab-dukaan-" + "mohalla-2026", n=16384)
        self.assertTrue(verify_password(
            "kitab-dukaan-mohalla-2026", hashed))

        with self.assertRaises(EmailError):
            render_template(["otp"])


if __name__ == "__main__":
    unittest.main()
