"""Audit17 platform Lows L1-L9 (Task 463).

Secret/PII-shaped literals are runtime-constructed so this file
itself stays scanner-clean with no exemptions. No external
network: webhook transport/resolver are fakes.
"""
import base64
import math
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import scanner  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.backup_copy import BackupCopyError, copy_backup  # noqa: E402
from gharbase.board import BoardSourceError  # noqa: E402
from gharbase.config import (  # noqa: E402
    Config, ConfigError, load_or_create_config, save_config)
from gharbase.jobs import PersistentJobQueue  # noqa: E402
from gharbase.reports import (  # noqa: E402
    REPORT_OUTBOX_MARKER, list_reports, prune_report_outbox,
    prune_reports, read_report)
from gharbase.scheduler import (  # noqa: E402
    PersistentScheduler, SchedulerError)
from gharbase.webhooks import (  # noqa: E402
    WebhookError, WebhookResponse, WebhookService, sign_payload,
    verify_signature)

PHONE = "9000000" + "001"          # fixture phone, built at runtime
PHONE2 = "98765" + "43210"         # fixture phone, built at runtime
KEY = "gh" + "p_" + "A1" * 20      # key shape, built at runtime


def cred(value):
    return "pass" + "word = \"" + value + "\""


def board_blocks(text):
    try:
        board_mod._scan_shapes(text, "ledger.jsonl", "entry 1")
    except BoardSourceError:
        return True
    return False


class L1BoardFixtureExemptionTest(unittest.TestCase):
    def test_fixture_phone_forms_still_pass(self):
        for text in (f"phone {PHONE}", f"+91 {PHONE}",
                     f"+91{PHONE}", f"0{PHONE}",
                     "phone " + PHONE[:5] + " " + PHONE[5:],
                     f"call {PHONE2}",
                     "owner" + "@" + "example" + ".in"):
            self.assertFalse(board_blocks(text), text)

    def test_credential_around_fixture_phone_blocks(self):
        shapes = (
            cred("a" + PHONE),
            cred("x" + PHONE2 + "y"),
            "postgres://svc:pass" + PHONE + "@dbhost/app",
            cred("zz123456" + "@" + "example" + ".com"),
        )
        for text in shapes:
            self.assertTrue(board_blocks(text), text)
            self.assertTrue(scanner.scan_text(text), text)

    def test_exemption_shape_positions_pinned(self):
        # Board shapes mirror scanner patterns, then email +
        # long-digit extras; prefilters stay parallel (Task 427).
        # Audit19 platform L1 (Task 487) inserted 9 shapes at
        # the mirror position: 52 -> 61, email 52 -> 61.
        # Audit21 platform L2 (Task 519) inserted 14 more:
        # 61 -> 75, email 61 -> 75, and the board email extra
        # widened to IDN forms (no longer scanner's pattern).
        self.assertEqual(
            [s.pattern for s in board_mod._SECRET_SHAPES[:75]],
            [rx.pattern for _name, rx in scanner._PATTERNS])
        self.assertEqual(len(board_mod._SECRET_SHAPES),
                         len(board_mod._SHAPE_PREFILTERS))
        mobile = dict(scanner._PATTERNS)["india-mobile"]
        self.assertEqual(
            board_mod._SECRET_SHAPES[40].pattern, mobile.pattern)
        self.assertEqual(
            board_mod._SECRET_SHAPES[75].pattern,
            board_mod._BOARD_IDN_EMAIL_RE)


class L2DoubleBase64Test(unittest.TestCase):
    def _enc(self, text):
        return base64.b64encode(text.encode()).decode()

    def _wrap(self, text, width=16):
        return "\n".join(text[i:i + width]
                         for i in range(0, len(text), width))

    def test_double_encoded_key_blocks_board_and_scanner(self):
        single = self._enc(KEY)
        double = self._enc(single)
        cases = (single, double, self._wrap(double),
                 self._enc(self._wrap(single)))
        for text in cases:
            self.assertTrue(board_blocks(text), text[:24])
            self.assertTrue(
                scanner.scan_text("note " + text + " end"),
                text[:24])

    def test_double_encoded_prose_passes(self):
        prose = "dukaan hisaab theek hai, kal phir milenge dost"
        double = self._enc(self._enc(prose))
        self.assertFalse(board_blocks(double))
        # Scanner may flag the long token as high-entropy (its
        # pre-existing generic arm); no key shape may be found.
        patterns = [f.pattern
                    for f in scanner.scan_text("note " + double)]
        self.assertFalse(
            [p for p in patterns if "base64" in p], patterns)

    def test_second_level_bounds_mirrored(self):
        self.assertEqual(board_mod._SECOND_LEVEL_MAX_PLAINS,
                         scanner._SECOND_LEVEL_MAX_PLAINS)
        self.assertEqual(board_mod._SECOND_LEVEL_MAX_CHARS,
                         scanner._SECOND_LEVEL_MAX_CHARS)


class L3BoardEntryScanBudgetTest(unittest.TestCase):
    def test_list_field_refuses_fast(self):
        start = time.monotonic()
        with self.assertRaises(BoardSourceError):
            board_mod._scan_entry_text(
                {"brief": ["x" * 7] * 128000},
                "ledger.jsonl", "entry 1")
        self.assertLess(time.monotonic() - start, 2.0)

    def test_total_chars_and_nested_empty_refuse(self):
        with self.assertRaises(BoardSourceError):
            board_mod._scan_entry_text(
                {f"f{i}": "x" * 1000 for i in range(9)},
                "ledger.jsonl", "entry 1")
        with self.assertRaises(BoardSourceError):
            board_mod._scan_entry_text(
                {"brief": [[[[[]] * 10] * 10] * 10]},
                "ledger.jsonl", "entry 1")
        with self.assertRaises(BoardSourceError):
            board_mod._scan_entry_text(
                {"brief": {str(i): "x" for i in range(5000)}},
                "ledger.jsonl", "entry 1")

    def test_legit_entry_and_split_secret(self):
        board_mod._scan_entry_text(
            {"brief": "normal kaam hua", "reason": "theek hai"},
            "ledger.jsonl", "entry 1")
        # Split across fields still blocks via concatenation.
        with self.assertRaises(BoardSourceError):
            board_mod._scan_entry_text(
                {"brief": "note " + KEY[:24],
                 "reason": KEY[24:] + " end"},
                "ledger.jsonl", "entry 1")


class L4SchedulerStopStartTest(unittest.TestCase):
    def _scheduler(self, td):
        queue = PersistentJobQueue(str(Path(td) / "jobs.db"))
        self.addCleanup(queue.close)
        return PersistentScheduler(queue)

    def _cron_threads(self):
        return [t for t in threading.enumerate()
                if t.name == "gharbase-cron" and t.is_alive()]

    def test_stop_timeout_then_start_never_two_loops(self):
        with tempfile.TemporaryDirectory() as td:
            sched = self._scheduler(td)
            entered = threading.Event()
            release = threading.Event()
            calls = []
            active = [0]
            max_active = [0]
            lock = threading.Lock()

            def blocking_tick(now):
                with lock:
                    calls.append(now)
                    active[0] += 1
                    max_active[0] = max(max_active[0], active[0])
                    first = len(calls) == 1
                if first:
                    entered.set()
                    release.wait(10)
                with lock:
                    active[0] -= 1
                return []

            sched.tick = blocking_tick
            sched.start(tick_seconds=0.01)
            self.assertTrue(entered.wait(5))
            sched.stop(timeout=0.1)   # join times out, tick blocked
            self.assertEqual(len(self._cron_threads()), 1)
            sched.start(tick_seconds=0.01)  # pending, not a 2nd loop
            self.assertEqual(len(self._cron_threads()), 1)
            release.set()
            deadline = time.monotonic() + 5
            while len(calls) < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertGreaterEqual(len(calls), 2)
            self.assertEqual(max_active[0], 1)
            self.assertEqual(len(self._cron_threads()), 1)
            sched.stop(timeout=5)
            self.assertEqual(self._cron_threads(), [])

    def test_stop_cancels_pending_restart(self):
        with tempfile.TemporaryDirectory() as td:
            sched = self._scheduler(td)
            entered = threading.Event()
            release = threading.Event()
            calls = []

            def blocking_tick(now):
                calls.append(now)
                entered.set()
                release.wait(10)
                return []

            sched.tick = blocking_tick
            sched.start(tick_seconds=0.01)
            self.assertTrue(entered.wait(5))
            sched.stop(timeout=0.1)
            sched.start(tick_seconds=0.01)
            sched.stop(timeout=0.1)   # cancels the pending restart
            release.set()
            deadline = time.monotonic() + 5
            while self._cron_threads() \
                    and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(self._cron_threads(), [])
            self.assertEqual(len(calls), 1)

    def test_huge_int_timing_clamps_not_raw(self):
        with tempfile.TemporaryDirectory() as td:
            sched = self._scheduler(td)
            sched.start(tick_seconds=10 ** 400)
            sched.stop(timeout=10 ** 400)
            self.assertEqual(self._cron_threads(), [])
            with self.assertRaises(SchedulerError):
                sched.start(tick_seconds=float("nan"))


class L5WebhookAbsurdClockTest(unittest.TestCase):
    BAD_CLOCKS = (math.nan, math.inf, -math.inf, 10 ** 400,
                  "x", None, -5, 4102444801, True)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = [1700000000.0]
        self.svc = WebhookService(
            Path(self.tmp.name) / "webhooks.db",
            server_secret="test-server-sec" + "ret-value-123456",
            transport=lambda req: WebhookResponse(200, {}),
            resolver=lambda host: ["93.184.216.34"],
            clock=lambda: self.now[0], jitter=lambda d: d)
        self.addCleanup(self.svc.close)

    def _create(self):
        return self.svc.create_endpoint(
            "dukaan-hook", "https://hooks.example.com/gb",
            fields=["title"])

    def test_create_refuses_absurd_clock_typed(self):
        for bad in self.BAD_CLOCKS:
            self.now[0] = bad
            with self.assertRaises(WebhookError, msg=repr(bad)):
                self._create()
        self.assertEqual(self.svc.list_endpoints(), [])

    def test_absurd_clock_no_wedge_then_delivery_works(self):
        endpoint, _secret = self._create()
        delivery_id = self.svc.enqueue_test(endpoint["id"])
        for bad in self.BAD_CLOCKS:
            self.now[0] = bad
            with self.assertRaises(WebhookError, msg=repr(bad)):
                self.svc.enqueue_test(endpoint["id"])
            with self.assertRaises(WebhookError, msg=repr(bad)):
                self.svc.deliver_one(delivery_id)
            with self.assertRaises(WebhookError, msg=repr(bad)):
                self.svc.prune()
            with self.assertRaises(WebhookError, msg=repr(bad)):
                self.svc.rotate_secret(endpoint["id"])
            self.assertEqual(
                self.svc.enqueue_event(
                    "items", "row.created", {"id": 1}),
                {"enqueued": 0, "dropped": 0})
        rows = self.svc.list_deliveries(endpoint["id"])
        self.assertEqual([r["status"] for r in rows], ["pending"])
        self.now[0] = 1700000000.0
        result = self.svc.deliver_one(delivery_id)
        self.assertEqual(result["status"], "delivered")

    def test_verify_and_prune_absurd_numbers_fail_closed(self):
        _endpoint, secret = self._create()
        body = b"{}"
        header = sign_payload(secret, body, 1700000000)
        self.assertTrue(verify_signature(
            secret, body, header, now=1700000000))
        for kwargs in ({"now": 10 ** 400},
                       {"now": math.nan},
                       {"now": math.inf},
                       {"now": 1700000000,
                        "tolerance_seconds": 10 ** 400},
                       {"now": 1700000000,
                        "tolerance_seconds": math.inf}):
            self.assertFalse(
                verify_signature(secret, body, header, **kwargs),
                repr(kwargs))
        with self.assertRaises(WebhookError):
            self.svc.prune(keep_delivered_days=10 ** 400)
        with self.assertRaises(WebhookError):
            WebhookService(
                Path(self.tmp.name) / "other.db",
                server_secret="test-server-sec" + "ret-value-123456",
                attempt_deadline_seconds=10 ** 400)


class L6L7ReportsTest(unittest.TestCase):
    def _eml(self, folder, name, mtime):
        path = folder / name
        path.write_text(
            f"{REPORT_OUTBOX_MARKER}: 1\nSubject: report\n\nbody\n",
            encoding="utf-8")
        os.utime(path, (mtime, mtime))
        return path

    def test_future_plant_does_not_displace_legit(self):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            now = time.time()
            old = self._eml(folder, "old.eml", now - 2 * 86400)
            new = self._eml(folder, "new.eml", now - 86400)
            plant = self._eml(
                folder, "plant.eml", now + 10 * 365 * 86400)
            pruned = prune_report_outbox(folder, 1)
            self.assertEqual(pruned, ["old.eml"])
            self.assertFalse(old.exists())
            self.assertTrue(new.exists())
            self.assertTrue(plant.exists())
            # Plant alone never pushes the last legit copy out.
            self.assertEqual(prune_report_outbox(folder, 1), [])
            self.assertTrue(new.exists())

    def test_str_path_works_absurd_path_typed(self):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            for stamp in ("20260101T000000.000000Z",
                          "20260102T000000.000000Z"):
                (folder / f"gharbase-report-daily-{stamp}.json"
                 ).write_text("{}", encoding="utf-8")
            listed = list_reports(str(folder))
            self.assertEqual(len(listed), 2)
            pruned = prune_reports(str(folder), 1)
            self.assertEqual(len(pruned), 1)
            self.assertEqual(len(list_reports(str(folder))), 1)
            self.assertIsNone(read_report(str(folder), "nope.json"))
            for bad in (123, None, "", ".", "./", True):
                with self.assertRaises(ValueError, msg=repr(bad)):
                    list_reports(bad)
                with self.assertRaises(ValueError, msg=repr(bad)):
                    prune_reports(bad, 1)
            self.assertIsNone(read_report(123, "nope.json"))


class L8CopyBackupEmptyDestTest(unittest.TestCase):
    def test_empty_dot_and_cwd_dest_refuse_nothing_pruned(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_dir = root / "src"
            src_dir.mkdir()
            src = src_dir / "gharbase-backup-20260101T000000Z.zip"
            src.write_bytes(b"backup-bytes")
            cwd = root / "cwd"
            cwd.mkdir()
            planted = cwd / "gharbase-backup-20250101T000000Z.zip"
            planted.write_bytes(b"old")
            old_cwd = os.getcwd()
            os.chdir(cwd)
            try:
                for dest in ("", ".", "./", "  ", str(cwd)):
                    with self.assertRaises(
                            BackupCopyError, msg=repr(dest)):
                        copy_backup(src, dest, keep=1)
                for bad_src in ("", "."):
                    with self.assertRaises(BackupCopyError):
                        copy_backup(bad_src, root / "dest")
            finally:
                os.chdir(old_cwd)
            self.assertTrue(planted.exists())
            self.assertEqual(
                sorted(p.name for p in cwd.iterdir()),
                [planted.name])
            # A real destination still works.
            report = copy_backup(src, root / "dest", keep=1)
            self.assertTrue(Path(report["destination"]).is_file())


class L9ConfigPathShapesTest(unittest.TestCase):
    def test_empty_and_absurd_data_dir_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            old_cwd = os.getcwd()
            mode_before = stat.S_IMODE(Path(td).stat().st_mode)
            os.chdir(td)
            try:
                for bad in ("", ".", "./", "  ", 123, None, True):
                    with self.assertRaises(
                            ConfigError, msg=repr(bad)):
                        load_or_create_config(bad)
                self.assertFalse((Path(td) / "config.json").exists())
                self.assertEqual(
                    stat.S_IMODE(Path(td).stat().st_mode),
                    mode_before)
            finally:
                os.chdir(old_cwd)

    def test_symlinked_data_dir_refused_target_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target"
            target.mkdir()
            os.chmod(target, 0o755)
            link = root / "link"
            link.symlink_to(target, target_is_directory=True)
            with self.assertRaises(ConfigError):
                load_or_create_config(link)
            with self.assertRaises(ConfigError):
                save_config(Config(
                    data_dir=link, secret="x" * 40))
            self.assertFalse((target / "config.json").exists())
            self.assertEqual(
                stat.S_IMODE(target.stat().st_mode), 0o755)

    def test_fifo_config_refuses_without_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo")
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            data.mkdir()
            os.mkfifo(data / "config.json")
            start = time.monotonic()
            with self.assertRaises(ConfigError):
                load_or_create_config(data)
            self.assertLess(time.monotonic() - start, 5.0)

    def test_normal_load_still_creates(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            config = load_or_create_config(data)
            self.assertTrue((data / "config.json").is_file())
            again = load_or_create_config(str(data))
            self.assertEqual(config.secret, again.secret)


if __name__ == "__main__":
    unittest.main()
