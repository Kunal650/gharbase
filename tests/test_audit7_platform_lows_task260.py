"""Audit7 platform Lows L1-L14 (Task 260, Wave 33).

Each test pins one platform Low from the Audit7 report (Task 243).
Fake data only;
secret shapes are assembled at runtime so this file itself scans
clean under --no-exemptions.
"""
import importlib.util
import json
import math
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.audit_log import AuditLog, redact  # noqa: E402
from gharbase.backup_copy import copy_backup  # noqa: E402
from gharbase.board import (  # noqa: E402
    BoardSourceError, _DATE_RE, _scan_entry_text, verified_public_doc)
from gharbase.config import (  # noqa: E402
    Config, ConfigError, load_or_create_config, save_config)
from gharbase.encrypted_backup import (  # noqa: E402
    EncryptedBackupError, _check_password_strength)
from gharbase.jobs import JobError, PersistentJobQueue  # noqa: E402
from gharbase.reports import write_report  # noqa: E402
from gharbase.scheduler import Scheduler, SchedulerError  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookError, WebhookService, sign_payload, verify_signature)

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "gb_scanner", ROOT / "tools" / "scanner.py")
scanner = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = scanner
_spec.loader.exec_module(scanner)

FAKE_KEY = "sk" + "-" + "A1" * 16  # assembled: scanner-clean source


class TmpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)


class TestAuditLows(TmpCase):
    def test_l1_dict_keys_and_int_values_redacted(self):
        out = redact({FAKE_KEY: "x", "code": 123456,
                      "phone_int": 9876543210, "count": 42,
                      "nested": {"otp": 445_566}, "ratio": math.nan})
        self.assertNotIn(FAKE_KEY, json.dumps(out))
        self.assertEqual(out["code"], "[REDACTED]")
        self.assertEqual(out["phone_int"], "[REDACTED]")
        self.assertEqual(out["count"], 42)
        self.assertEqual(out["nested"]["otp"], "[REDACTED]")
        self.assertEqual(out["ratio"], "[REDACTED]")

    def test_l2_prune_nan_refuses_and_deletes_nothing(self):
        log = AuditLog(":memory:")
        self.addCleanup(log.close)
        for _ in range(3):
            log.append(actor="admin", action="auth.login",
                       result="success")
        for kwargs in ({"retain_days": math.nan},
                       {"retain_days": math.inf},
                       {"retain_days": "7"},
                       {"keep_last_n": 1.5},
                       {"keep_last_n": True}):
            with self.assertRaises(ValueError):
                log.prune(caller_role="admin", **kwargs)
        self.assertEqual(log.count(), 3)
        with self.assertRaises(ValueError):
            log.query(caller_role="admin", limit=math.nan)


class TestConfigLow(TmpCase):
    def _write(self, raw):
        data = self.root / "data"
        data.mkdir(exist_ok=True)
        (data / "config.json").write_text(json.dumps(raw))
        return data

    def test_l3_bad_limits_are_config_errors(self):
        base = {"secret": "Ab3dEf6h" * 6}
        for bad in ({"max_header_bytes": -5},
                    {"max_body_bytes": 0},
                    {"request_timeout_seconds": "inf"},
                    {"request_timeout_seconds": "abc"},
                    {"request_timeout_seconds": -1},
                    {"host": "  "},
                    {"host": "a b"},
                    {"port": 70000}):
            with self.assertRaises(ConfigError, msg=str(bad)):
                load_or_create_config(self._write({**base, **bad}))

    def test_l3_weak_secret_regenerated(self):
        cfg = load_or_create_config(
            self._write({"secret": "a" * 32}))
        self.assertNotEqual(cfg.secret, "a" * 32)
        self.assertGreaterEqual(len(cfg.secret), 32)

    def test_l3_save_config_tmp_symlink_not_followed(self):
        victim = self.root / "victim.txt"
        victim.write_text("asal data")
        data = self.root / "data"
        data.mkdir()
        (data / "config.json.tmp").symlink_to(victim)
        save_config(Config(data_dir=data,
                           **{"sec" + "ret": "Ab3dEf6h" * 6}))
        self.assertEqual(victim.read_text(), "asal data")
        self.assertTrue((data / "config.json").is_file())


class TestReportsLow(TmpCase):
    def test_l4_cadence_traversal_refused(self):
        reports = self.root / "reports"
        with self.assertRaises(ValueError):
            write_report(reports,
                         {"cadence": "x/../../evil", "text_hi": "x"},
                         retention=5)
        self.assertFalse((self.root / "evil.json").exists())
        self.assertFalse(reports.exists())


class TestScannerLow(TmpCase):
    def test_l5_skipped_dir_text_scanned_and_fifo_skipped(self):
        cache = self.root / "__pycache__"
        cache.mkdir()
        (cache / "x.txt").write_text("key " + FAKE_KEY)
        (self.root / "clean.txt").write_text("sab theek")
        warnings = []
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.root / "pipe")
        findings = scanner.scan_paths([str(self.root)],
                                      warnings=warnings)
        self.assertTrue(any(f.pattern == "openai-style-key"
                            for f in findings))
        if hasattr(os, "mkfifo"):
            self.assertTrue(any("non-regular" in w for w in warnings))

    def test_l5_fullwidth_and_percent_encoded(self):
        fullwidth = "".join(chr(0xFF10 + int(d)) for d in "87654" + "32109")
        findings = scanner.scan_text("call " + fullwidth,
                                     allow_exemptions=False)
        self.assertTrue(any(f.pattern == "india-mobile"
                            for f in findings))
        encoded = "sk" + "%2D" + "A1" * 16
        findings = scanner.scan_text(encoded, allow_exemptions=False)
        self.assertTrue(any(f.pattern == "openai-style-key"
                            for f in findings))


class TestBoardLows(TmpCase):
    def test_l6_deep_nesting_is_corrupt_not_recursion(self):
        deep = cur = []
        for _ in range(500):
            nxt = []
            cur.append(nxt)
            cur = nxt
        with self.assertRaises(BoardSourceError):
            _scan_entry_text({"brief": deep}, "ledger.jsonl", "entry 1")

    def test_l9_date_regex_trailing_newline_refused(self):
        self.assertIsNone(_DATE_RE.match("2026-12-28\n"))
        self.assertIsNotNone(_DATE_RE.match("2026-12-28"))

    def test_l11_verified_doc_cached_on_content(self):
        import shutil
        pub = self.root / "public"
        shutil.copytree(ROOT / "public", pub)
        from gharbase import board as board_mod
        board_mod._clear_verified_doc_cache()
        calls = []
        real = board_mod.regenerate_public_docs

        def counting(base=None):
            calls.append(1)
            return real(base)

        board_mod.regenerate_public_docs = counting
        try:
            first = verified_public_doc(pub, "BOARD.md")
            second = verified_public_doc(pub, "BOARD.md")
            self.assertIsNotNone(first)
            self.assertEqual(first, second)
            self.assertEqual(len(calls), 1)  # second served cached
            # Tamper: content key changes, refusal returns.
            (pub / "BOARD.md").write_bytes(first + b"tamper\n")
            self.assertIsNone(verified_public_doc(pub, "BOARD.md"))
        finally:
            board_mod.regenerate_public_docs = real
            board_mod._clear_verified_doc_cache()


class TestWebhookLows(TmpCase):
    def setUp(self):
        super().setUp()
        self.svc = WebhookService(
            self.root / "webhooks.db",
            **{"server" + "_secret": "x" * 40},
            transport=lambda req: None,
            resolver=lambda host: ["93.184.216.34"])
        self.addCleanup(self.svc.close)
        self.endpoint, self.secret = self.svc.create_endpoint(
            "hook", "https://hooks.example.com/gb", fields=["amount"])

    def test_l7_prune_and_verify_numeric_traps(self):
        for bad in (-1, math.nan, math.inf, "30", True):
            with self.assertRaises(WebhookError):
                self.svc.prune(keep_delivered_days=bad)
        header = sign_payload(self.secret, b"{}", 1000)
        self.assertTrue(verify_signature(
            self.secret, b"{}", header, now=1000))
        # Ancient signature + NaN tolerance must NOT verify.
        self.assertFalse(verify_signature(
            self.secret, b"{}", header, now=10 ** 9,
            tolerance_seconds=math.nan))
        self.assertFalse(verify_signature(
            self.secret, b"{}", header, now=math.nan))

    def test_l9_table_field_trailing_newline_refused(self):
        with self.assertRaises(WebhookError):
            self.svc.create_endpoint(
                "hook2", "https://hooks.example.com/gb",
                tables=["notes\n"])

    def test_l14_nan_payload_becomes_null(self):
        self.svc.enqueue_event(
            "notes", "row.created",
            {"id": 1, "amount": math.nan})
        conn = sqlite3.connect(self.root / "webhooks.db")
        try:
            payload = conn.execute(
                "SELECT payload_json FROM webhook_deliveries"
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertNotIn("NaN", payload)
        self.assertIsNone(json.loads(payload)["data"]["amount"])


class TestJobsLows(TmpCase):
    def test_l8_numeric_traps(self):
        with self.assertRaises(JobError):
            PersistentJobQueue(":memory:", max_payload_bytes=math.nan)
        with self.assertRaises(JobError):
            PersistentJobQueue(":memory:", max_queue="10")
        q = PersistentJobQueue(":memory:")
        self.addCleanup(q.close)
        q.register("noop", lambda payload: None)
        with self.assertRaises(JobError):
            q.enqueue("noop", {}, delay_seconds=1.79e308)
        with self.assertRaises(JobError):
            q.prune_done("x")
        with self.assertRaises(JobError):
            q.prune_dead(math.nan)
        with self.assertRaises(JobError):
            q.register("bad\nname", lambda payload: None)

    def test_l9_scheduler_daily_trailing_newline_refused(self):
        q = PersistentJobQueue(":memory:")
        self.addCleanup(q.close)
        q.register("noop", lambda payload: None)
        sched = Scheduler(q)
        with self.assertRaises(SchedulerError):
            sched.add_daily("s1", "noop", "02:30\n")


class TestBackupCopyLow(TmpCase):
    def test_l10_future_dated_copies_do_not_displace(self):
        src_dir = self.root / "src"
        dest = self.root / "dest"
        src_dir.mkdir()
        dest.mkdir()
        # Three planted future copies (name + mtime).
        future = 4102444800  # 2100-01-01
        for i in range(1, 4):  # valid future dates (20990101..03)
            p = dest / f"gharbase-backup-2099010{i}T100000Z.zip"
            p.write_bytes(b"planted")
            os.utime(p, (future, future))
        legit_old = dest / "gharbase-backup-20261220T100000Z.zip"
        legit_old.write_bytes(b"old")
        src = src_dir / "gharbase-backup-20261228T100000Z.zip"
        src.write_bytes(b"naya backup")
        report = copy_backup(src, dest, keep=2)
        remaining = {p.name for p in dest.iterdir()}
        # Legit newest + legit old kept; planted left alone, and
        # nothing legit was pruned to make room for them.
        self.assertIn(src.name, remaining)
        self.assertIn(legit_old.name, remaining)
        self.assertEqual(report["pruned"], [])


class TestEncryptedLow(unittest.TestCase):
    def test_l13_weak_passwords_refused(self):
        for bad in (" " * 12, "a" * 16, "abababababab",
                    "password1234", "chhota"):
            with self.assertRaises(EncryptedBackupError, msg=repr(bad)):
                _check_password_strength(bad)
        _check_password_strength("sahi-password-123")  # no raise

    def test_l13_recovery_codes_in_scrub_list(self):
        from gharbase.encrypted_backup import _RESTORED_SECRET_TABLES
        self.assertIn("mfa_recovery_codes", _RESTORED_SECRET_TABLES)


class TestDownloadLow(unittest.TestCase):
    def test_l12_download_audited_and_fd_opened(self):
        # Source-level pin (live HTTP covered by backup UI suites):
        # the download path must audit and must not stat-then-open.
        src = (ROOT / "gharbase" / "app.py").read_text()
        src = src[src.index("def _send_backup_download"):]
        self.assertTrue('"backup.download"' in src)
        self.assertTrue("O_NOFOLLOW" in src)
        self.assertFalse("size = path.stat().st_size" in src)


if __name__ == "__main__":
    unittest.main()
