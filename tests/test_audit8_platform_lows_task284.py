"""Audit8 platform Lows L1-L11 (Task 284, Wave 36).

Each test pins one platform Low from the Audit8 report (Task 267).
Fake data only; secret shapes assembled at runtime so this file
itself scans clean under --no-exemptions.
"""
import importlib.util
import io
import json
import math
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk"
                       / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.backup_copy import copy_backup  # noqa: E402
from gharbase.hooks import HookError, HookRegistry  # noqa: E402
from gharbase.jobs import JobError, PersistentJobQueue  # noqa: E402
from gharbase.reports import list_reports, prune_reports  # noqa: E402
from gharbase.scheduler import Scheduler, SchedulerError  # noqa: E402
from gharbase.webhooks import WebhookError, WebhookService  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "gb_scanner284", ROOT / "tools" / "scanner.py")
scanner = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = scanner
_spec.loader.exec_module(scanner)

import decisions  # noqa: E402  (tools/ on sys.path)

from gharbase_sdk import GharBaseClient  # noqa: E402
from gharbase_sdk.client import _parse_sse  # noqa: E402
from gharbase_sdk.errors import ProtocolError, ValidationError  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
KEY = "sk" + "-" + "A" * 24          # assembled: scanner-clean source
EXAMPLE = "sk" + "-" + "A" * 23 + "B"  # same head+length, other value
MOBILE = "98123" + "45678"


class TmpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)


class TestL1Scanner(TmpCase):
    def test_exemption_does_not_suppress_different_split_key(self):
        text = (f"{EXAMPLE} scan-allow: openai-style-key documented "
                f"fake example shape.\n{KEY[:10]}\n{KEY[10:]}\n")
        patterns = [f.pattern for f in scanner.scan_text(text, "x.md")]
        self.assertIn("openai-style-key", patterns)
        # The documented example alone still exempts cleanly.
        only = (f"{EXAMPLE} scan-allow: openai-style-key documented "
                "fake example shape\n")
        self.assertEqual(scanner.scan_text(only, "x.md"), [])

    def test_nested_symlinked_dir_is_scanned(self):
        real = self.root / "real"
        real.mkdir()
        (real / "secret.txt").write_text(KEY + "\n")
        tree = self.root / "tree"
        tree.mkdir()
        (tree / "linkdir").symlink_to(real, target_is_directory=True)
        warnings = []
        findings = scanner.scan_paths([str(tree)], warnings=warnings)
        self.assertIn("openai-style-key", [f.pattern for f in findings])

    def test_symlink_cycle_reported_not_looped(self):
        tree = self.root / "tree"
        tree.mkdir()
        (tree / "clean.txt").write_text("clean\n")
        (tree / "cycle").symlink_to(tree, target_is_directory=True)
        warnings = []
        findings = scanner.scan_paths([str(tree)], warnings=warnings)
        self.assertEqual(findings, [])
        self.assertTrue(any("already scanned" in w for w in warnings))

    def test_tests_dotdot_path_cannot_exempt(self):
        self.assertFalse(scanner._exemptions_allowed_for_path(
            "repo/tests/../gharbase/app.py"))
        self.assertTrue(scanner._exemptions_allowed_for_path(
            "repo/tests/test_demo.py"))

    def test_hex_padded_mobile_blocks_hash_still_clean(self):
        padded = "a" * 12 + MOBILE + "f" * 12   # 34 hex chars, no hash
        self.assertIn("india-mobile",
                      [f.pattern for f in scanner.scan_text(padded)])
        fake_hash = "a" * 27 + MOBILE + "b" * 27  # 64: SHA-256 shape
        self.assertEqual(scanner.scan_text(f'"hash":"{fake_hash}"'), [])


class TestL2Recursion(TmpCase):
    def _queue_scheduler(self):
        queue = PersistentJobQueue(str(self.root / "jobs.db"))
        self.addCleanup(queue.close)
        queue.register("noop", lambda payload: None)
        return queue, Scheduler(queue)

    def test_deep_stored_schedule_listed_invalid_and_disabled(self):
        queue, sched = self._queue_scheduler()
        sched.add_interval("deep", "noop", 3600)
        deep = '{"a":' * 60000 + "1" + "}" * 60000
        with queue._lock:
            queue._conn.execute(
                "UPDATE schedules SET payload_json=? WHERE name='deep'",
                (deep,))
        listed = sched.list_schedules()
        self.assertTrue(listed[0]["invalid"])
        sched.tick(datetime.now(timezone.utc))   # disables, no crash
        sched.tick(datetime.now(timezone.utc))   # stays disabled
        with queue._lock:
            enabled = queue._conn.execute(
                "SELECT enabled FROM schedules WHERE name='deep'"
            ).fetchone()[0]
        self.assertEqual(enabled, 0)

    def test_deep_hook_row_truncates_never_raises(self):
        reg = HookRegistry()
        reg.register("h", lambda e: None)
        row = {"id": 1}
        deep = row
        for _ in range(60000):
            deep = {"a": deep}
        results = reg.dispatch("notes", "row.created", deep)
        self.assertEqual(results[0]["status"], "queued")
        self.assertTrue(reg.flush(timeout=5))

    def test_sdk_deep_envelope_and_sse_typed(self):
        gb = GharBaseClient("http://127.0.0.1:8765")
        deep = ('{"ok":true,"data":' + "[" * 60000 + "]" * 60000
                + "}").encode()
        err = gb._error_from_body(deep, 500, {})
        self.assertEqual(err.status, 500)
        events = list(_parse_sse(
            [b"data: " + b"[" * 60000 + b"]" * 60000, b""]))
        self.assertEqual(len(events), 1)
        self.assertIsInstance(events[0].data, str)


class TestL3Jobs(TmpCase):
    def setUp(self):
        super().setUp()
        self.queue = PersistentJobQueue(str(self.root / "jobs.db"))
        self.addCleanup(self.queue.close)
        self.queue.register("noop", lambda payload: None)

    def test_process_due_non_finite_now_refused(self):
        self.queue.enqueue("noop", {}, delay_seconds=99999)
        for bad in (math.inf, -math.inf, math.nan, "now", True):
            with self.assertRaises(JobError):
                self.queue.process_due(now=bad)

    def test_shared_subdict_dag_refused_fast(self):
        payload = {"x": 1}
        for _ in range(24):
            payload = {"a": payload, "b": payload}
        started = time.monotonic()
        with self.assertRaises(JobError):
            self.queue.enqueue("noop", payload)
        self.assertLess(time.monotonic() - started, 5)

    def test_non_string_keys_refused_no_silent_loss(self):
        with self.assertRaises(JobError):
            self.queue.enqueue("noop", {1: "a", "1": "b"})
        with self.assertRaises(JobError):
            self.queue.enqueue("noop", {"nested": {2: "x"}})

    def test_register_bool_caps_refused(self):
        with self.assertRaises(JobError):
            self.queue.register("b1", lambda p: None,
                                timeout_seconds=True)
        with self.assertRaises(JobError):
            self.queue.register("b2", lambda p: None, max_retries=True)


class TestL4Hooks(unittest.TestCase):
    def test_flush_bad_timeout_refused_not_hung(self):
        reg = HookRegistry()
        for bad in (math.nan, math.inf, -1, "5", True):
            with self.assertRaises(HookError):
                reg.flush(timeout=bad)
        self.assertTrue(reg.flush(timeout=0))

    def test_unregister_unhashable_returns_false(self):
        reg = HookRegistry()
        self.assertFalse(reg.unregister(["x"]))
        self.assertFalse(reg.unregister(None))

    def test_fractional_and_negative_depth_fail_closed(self):
        seen = []
        reg = HookRegistry()
        reg.register("h", lambda e: seen.append(e))
        for bad in (0.9, -1, "0", True, 1.0):
            results = reg.dispatch("notes", "row.created", {"id": 1},
                                   depth=bad)
            self.assertEqual(results[0]["status"], "skipped_recursion",
                             f"depth={bad!r}")
        results = reg.dispatch("notes", "row.created", {"id": 1},
                               depth=0)
        self.assertEqual(results[0]["status"], "queued")
        self.assertTrue(reg.flush(timeout=5))
        self.assertEqual(len(seen), 1)


class TestL5WebhookListing(TmpCase):
    def test_nan_limit_and_poisoned_timestamps(self):
        svc = WebhookService(
            self.root / "webhooks.db", server_secret="s" * 32,
            resolver=lambda host: ["93.184.216.34"])
        self.addCleanup(svc.close)
        ep, _secret = svc.create_endpoint(
            "hook", "https://hooks.example.com/gb", fields=["title"])
        svc.enqueue_event("notes", "row.created",
                          {"id": 1, "title": "t"})
        with self.assertRaises(WebhookError):
            svc.list_deliveries(ep["id"], limit=math.nan)
        conn = sqlite3.connect(str(self.root / "webhooks.db"))
        conn.execute("UPDATE webhook_deliveries SET "
                     "next_attempt_at='junk', created_at='junk', "
                     "delivered_at='junk'")
        conn.commit()
        conn.close()
        rows = svc.list_deliveries(ep["id"])
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["next_attempt_at"])
        self.assertIsNone(rows[0]["created_at"])
        self.assertIsNone(rows[0]["delivered_at"])


class TestL6BackupCopy(TmpCase):
    def setUp(self):
        super().setUp()
        self.src_dir = self.root / "src"
        self.src_dir.mkdir()
        self.dest = self.root / "usb"

    def _src(self, name="gharbase-backup-20261228T100000Z.zip",
             data=b"backup-bytes"):
        path = self.src_dir / name
        path.write_bytes(data)
        return path

    def test_already_present_copy_permissions_tightened(self):
        src = self._src()
        copy_backup(src, self.dest)
        copied = self.dest / src.name
        os.chmod(copied, 0o644)
        report = copy_backup(src, self.dest)
        self.assertTrue(report["already_present"])
        self.assertEqual(oct(copied.stat().st_mode)[-3:], "600")

    def test_uppercase_suffix_counts_in_retention(self):
        self.dest.mkdir()
        (self.dest / "gharbase-backup-20261227T100000Z.ZIP") \
            .write_bytes(b"old")
        src = self._src()
        report = copy_backup(src, self.dest, keep=1)
        self.assertEqual(report["pruned"],
                         ["gharbase-backup-20261227T100000Z.ZIP"])
        self.assertTrue((self.dest / src.name).exists())


class TestL7BoardSingleflight(TmpCase):
    def test_concurrent_readers_fold_once(self):
        import gharbase.app as app_mod
        app = GharBaseApp(self.root / "data", host="127.0.0.1", port=0,
                          auth_config=TEST_AUTH,
                          public_dir=self.root / "public")
        self.addCleanup(app.close)
        calls = []
        real = app_mod.build_board

        def counting(public_dir):
            calls.append(1)
            time.sleep(0.2)
            return real(public_dir)

        app_mod.build_board = counting
        try:
            results = []
            threads = [threading.Thread(
                target=lambda: results.append(app.board()))
                for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
        finally:
            app_mod.build_board = real
        self.assertEqual(len(results), 8)
        self.assertEqual(len(calls), 1)


class TestL8SchedulerShapes(TmpCase):
    def test_non_str_and_truthy_shapes_scheduler_error(self):
        queue = PersistentJobQueue(str(self.root / "jobs.db"))
        self.addCleanup(queue.close)
        queue.register("noop", lambda payload: None)
        sched = Scheduler(queue)
        with self.assertRaises(SchedulerError):
            sched.add_interval(123, "noop", 3600)
        with self.assertRaises(SchedulerError):
            sched.add_daily("s2", "noop", 123)
        with self.assertRaises(SchedulerError):
            sched.ensure_daily("s3", "noop", None)
        sched.add_interval("ok", "noop", 3600)
        with self.assertRaises(SchedulerError):
            sched.set_enabled("ok", "yes")
        sched.set_enabled("ok", False)
        with self.assertRaises(SchedulerError):
            Scheduler(queue, max_schedules=True)


class TestL9RetentionTrust(TmpCase):
    def test_future_reports_do_not_displace_or_head(self):
        reports = self.root / "reports"
        reports.mkdir()
        for day in ("20261225", "20261226", "20261227"):
            base = f"gharbase-report-daily-{day}T100000.000000Z"
            (reports / (base + ".json")).write_text("{}")
            (reports / (base + ".txt")).write_text("x")
        future = "gharbase-report-daily-20990101T100000.000000Z"
        (reports / (future + ".json")).write_text("{}")
        (reports / (future + ".txt")).write_text("x")
        listed = list_reports(reports)
        self.assertEqual(listed[0]["filename"],
                         "gharbase-report-daily-20261227T100000"
                         ".000000Z.json")
        self.assertEqual(listed[-1]["filename"], future + ".json")
        pruned = prune_reports(reports, 2)
        self.assertEqual(sorted(pruned), [
            "gharbase-report-daily-20261225T100000.000000Z.json",
            "gharbase-report-daily-20261225T100000.000000Z.txt"])
        self.assertTrue((reports / (future + ".json")).exists())

    def test_future_manual_backups_do_not_displace_legit(self):
        app = GharBaseApp(self.root / "data", host="127.0.0.1", port=0,
                          auth_config=TEST_AUTH,
                          public_dir=self.root / "public")
        self.addCleanup(app.close)
        for day in range(1, 22):   # 21 legit manual backups
            name = (f"gharbase-backup-202612{day:02d}"
                    "T100000.000000Z.zip")
            (app.backups_dir / name).write_bytes(b"old")
        for i in range(3):         # planted future-dated
            name = f"gharbase-backup-2099010{i}T100000.000000Z.zip"
            (app.backups_dir / name).write_bytes(b"planted")
        app.create_backup_file()
        names = {p.name for p in app.backups_dir.glob("*.zip")}
        # 21 legit + just-made = 22 candidates, keep 20: only the
        # two oldest legit go; the third-oldest survives.
        self.assertNotIn(
            "gharbase-backup-20261201T100000.000000Z.zip", names)
        self.assertIn(
            "gharbase-backup-20261203T100000.000000Z.zip", names)
        self.assertIn(
            "gharbase-backup-20990100T100000.000000Z.zip", names)


class TestL10PythonSdk(TmpCase):
    def test_upload_cap_refused_before_read(self):
        gb = GharBaseClient("http://127.0.0.1:8765",
                            max_upload_bytes=8)
        with self.assertRaises(ValidationError):
            gb.upload_file(b"x" * 9, filename="note.txt")
        big = self.root / "big.txt"
        big.write_bytes(b"x" * 100)
        with self.assertRaises(ValidationError):
            gb.upload_file(big)
        stream = io.BytesIO(b"x" * 100)
        with self.assertRaises(ValidationError):
            gb.upload_file(stream, filename="note.txt")
        self.assertLessEqual(stream.tell(), 9)  # never read whole

    def test_iter_rows_page_bound_and_total_type(self):
        gb = GharBaseClient("http://127.0.0.1:8765")
        counter = {"n": 0}

        def endless(table, **kwargs):
            counter["n"] += 1
            return {"rows": [{"id": counter["n"]}],
                    "next_cursor": f"c{counter['n']}"}

        gb.list_rows = endless
        with self.assertRaises(ProtocolError):
            list(gb.iter_rows("grahak", page_size=1, max_pages=3))
        self.assertEqual(counter["n"], 3)

        gb.list_rows = lambda table, **kw: {
            "rows": [{"id": 1}], "total": "many"}
        with self.assertRaises(ProtocolError):
            list(gb.iter_rows("grahak", page_size=1))


class TestL11DecisionsTmp(TmpCase):
    def _legacy(self):
        path = self.root / "decisions.jsonl"
        entry = {
            "decision_id": "D-0001", "date_ist": "2026-12-27",
            "title": "T", "decision": "D", "reason": "R",
            "alternatives_considered": ["x"], "reverses": None,
            "task_refs": [284], "boss": "Muse",
        }
        path.write_text(json.dumps(entry) + "\n")
        return path

    def test_planted_tmp_symlink_not_followed(self):
        path = self._legacy()
        victim = self.root / "victim.txt"
        victim.write_text("precious")
        (self.root / "decisions.jsonl.tmp").symlink_to(victim)
        self.assertEqual(decisions.migrate(str(path)), 1)
        self.assertEqual(victim.read_text(), "precious")
        sealed = [json.loads(line)
                  for line in path.read_text().splitlines()]
        self.assertIn("hash", sealed[0])

    def test_symlinked_decisions_path_refused(self):
        path = self._legacy()
        link = self.root / "link.jsonl"
        link.symlink_to(path)
        with self.assertRaises(decisions.DecisionError):
            decisions.migrate(str(link))


if __name__ == "__main__":
    unittest.main()
