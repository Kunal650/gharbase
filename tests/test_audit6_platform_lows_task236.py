"""Task 236: Audit6 platform Lows L1-L17 regression tests.

Fake data/temp dirs only; no external calls. L2 (row copied at
dispatch) and L5-retention were already fixed by the Audit5 merge
into v25 -- pinned here so they cannot regress silently.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.backup import (  # noqa: E402
    BackupError, TamperedBackupError, restore_backup, verify_backup)
from gharbase.backup_copy import BackupCopyError, copy_backup  # noqa: E402
from gharbase.board import _fold_books, _fold_ledger  # noqa: E402
from gharbase.hooks import HookRegistry  # noqa: E402
from gharbase.jobs import JobError, PersistentJobQueue  # noqa: E402
from gharbase.reports import (  # noqa: E402
    build_report, list_reports, prune_reports, read_report,
    validate_report, write_report)
from gharbase.scheduler import Scheduler, SchedulerError  # noqa: E402
from gharbase.webhooks import WebhookError, WebhookService  # noqa: E402

GENESIS = "0" * 64


def seal(prefix, rows):
    out, prev = [], GENESIS
    for i, row in enumerate(rows, 1):
        entry = dict(row, seq=i, entry_id=f"{prefix}-{i:06d}",
                     prev_hash=prev)
        body = json.dumps(entry, sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False)
        entry["hash"] = hashlib.sha256(body.encode()).hexdigest()
        prev = entry["hash"]
        out.append(entry)
    return out


class TmpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)


class TestHooks(TmpCase):
    def test_l1_unregister_retires_worker_and_queue(self):
        reg = HookRegistry()
        for i in range(20):
            reg.register(f"l1retire{i}", lambda e: None)
            reg.dispatch("t", "row.created", {"id": i})
            self.assertTrue(reg.unregister(f"l1retire{i}"))
        self.assertTrue(reg.flush(5))
        # Workers retire via sentinel; give them a moment to exit.
        for _ in range(100):
            if not [t for t in threading.enumerate()
                    if t.name.startswith("gharbase-hook-worker-l1retire")
                    and t.is_alive()]:
                break
            threading.Event().wait(0.02)
        self.assertEqual(reg._hook_queues, {})
        self.assertFalse([t for t in threading.enumerate()
                          if t.name.startswith("gharbase-hook-worker-l1retire")
                          and t.is_alive()])

    def test_l2_row_mutation_after_dispatch_not_seen(self):
        seen, done = [], threading.Event()
        reg = HookRegistry()
        reg.register("h", lambda e: (seen.append(e["row"]["v"]),
                                     done.set()))
        row = {"id": 1, "v": "original"}
        reg.dispatch("t", "row.created", row)
        row["v"] = "x" * 500_000
        self.assertTrue(done.wait(5))
        self.assertEqual(seen, ["original"])

    def test_l3_dispatch_never_raises(self):
        reg = HookRegistry()
        reg.register("h", lambda e: None, tables=["notes"])
        self.assertEqual(
            reg.dispatch(["unhashable"], "row.created", {"id": 1}), [])

        class BadStr:
            def __str__(self):
                raise RuntimeError("boom")
        reg2 = HookRegistry()
        reg2.register("h", lambda e: None)
        results = reg2.dispatch("t", "row.created", {"id": 1},
                                actor=BadStr())
        self.assertEqual(results[0]["actor"], "")
        self.assertTrue(reg2.flush(5))


class TestReports(TmpCase):
    def _build(self, status):
        return build_report(
            data_dir=self.root, db_path=self.root / "none.db",
            cadence="daily", backup_status=status,
            now=datetime(2026, 12, 28, tzinfo=timezone.utc))

    def test_l4_malformed_backup_status_never_crashes(self):
        for status in (
                {"last_backup": "x", "scheduled_count": "abc",
                 "recent_failures": 5},
                {"last_backup": {"created_at": "2026-12-27T00:00:00",
                                 "size_bytes": "big"}},
                "not-a-dict", None):
            report = self._build(status)
            self.assertIn("text_hi", report)
        # Audit28 L5 supersedes: age without size degrades
        # to unknown together (both-or-neither), so the
        # built report round-trips validate_report.
        report = self._build(
            {"last_backup": {"created_at": "2026-12-27T00:00:00"}})
        self.assertIsNone(report["backup"]["last_backup_age_hours"])
        report = self._build(
            {"enabled": True, "scheduled_count": 1,
             "last_backup": {"created_at": "2026-12-27T00:00:00",
                             "size_bytes": 500}})
        self.assertIsNotNone(report["backup"]["last_backup_age_hours"])

    def test_l5_negative_limit_and_retention(self):
        with self.assertRaises(ValueError):
            list_reports(self.root, limit=-1)
        with self.assertRaises(ValueError):
            prune_reports(self.root, -1)

    def _valid_report(self):
        return self._build({})

    def test_l6_planted_strings_and_totals_refused(self):
        report = self._valid_report()
        self.assertIsNotNone(validate_report(report))
        bad = json.loads(json.dumps(report))
        bad["generated_at"] = "FAKE-SECRET-LINE\nnext"
        self.assertIsNone(validate_report(bad))
        bad = json.loads(json.dumps(report))
        bad["backup"]["next_run"] = "CALL-ME-FAKE"
        self.assertIsNone(validate_report(bad))
        bad = json.loads(json.dumps(report))
        bad["totals"]["rows"] = 999999
        self.assertIsNone(validate_report(bad))
        bad = json.loads(json.dumps(report))
        bad["users"] = {"total": 0, "active": 500, "admins": 400,
                        "new_in_period": 0}
        self.assertIsNone(validate_report(bad))

    def test_l7_symlinked_reports_dir_refused(self):
        victim = self.root / "victim"
        victim.mkdir()
        link = self.root / "reports"
        link.symlink_to(victim, target_is_directory=True)
        with self.assertRaises(ValueError):
            write_report(link, self._valid_report(), retention=5)
        self.assertEqual(list(victim.iterdir()), [])
        self.assertEqual(list_reports(link), [])
        self.assertEqual(prune_reports(link, 5), [])
        self.assertIsNone(read_report(
            link, "gharbase-report-daily-20261228T000000.000000Z.json"))

    def test_l11_question_mark_in_db_path(self):
        weird = self.root / "db?mode=rw"
        weird.mkdir()
        db = weird / "gharbase.db"
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE gb_tables (name TEXT)")
        conn.execute(
            "CREATE TABLE users (is_active INT, role TEXT, "
            "created_at REAL)")
        conn.commit()
        conn.close()
        report = build_report(
            data_dir=self.root, db_path=db, cadence="daily",
            backup_status={},
            now=datetime(2026, 12, 28, tzinfo=timezone.utc))
        self.assertEqual(report["users"]["total"], 0)


class TestBackupCopy(TmpCase):
    def test_l8_symlinked_parent_refused_both_sides(self):
        real = self.root / "real"
        real.mkdir()
        src = real / "gharbase-backup-20261228T000000Z.zip"
        src.write_bytes(b"fake")
        linkparent = self.root / "linkparent"
        linkparent.symlink_to(real, target_is_directory=True)
        with self.assertRaises(BackupCopyError):
            copy_backup(src, linkparent / "sub")
        dest = self.root / "dest"
        dest.mkdir()
        with self.assertRaises(BackupCopyError):
            copy_backup(linkparent / src.name, dest)


def make_archive(path, manifest, files, raw_manifest=None):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json",
                    raw_manifest or json.dumps(manifest))
        for name, data in files.items():
            zf.writestr(name, data)


def manifest_for(files, **over):
    entries = []
    for arc, data in files.items():
        entries.append({
            "path": arc, "restore_path": arc.removeprefix("data/"),
            "kind": "file", "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest()})
    manifest = {"format": "gharbase-backup", "version": 1,
                "files": entries, "file_count": len(entries),
                "total_bytes": sum(e["size"] for e in entries),
                "directories": [], "database": None}
    manifest.update(over)
    return manifest


class TestBackupManifest(TmpCase):
    def test_l9_dir_file_conflict(self):
        files = {"data/a": b"x"}
        archive = self.root / "b.zip"
        make_archive(archive, manifest_for(files, directories=["a"]),
                     files)
        with self.assertRaises(TamperedBackupError):
            verify_backup(archive)

    def test_l9_bool_numbers_refused(self):
        files = {"data/a": b"x"}
        for over in ({"file_count": True}, {"total_bytes": True}):
            archive = self.root / "b.zip"
            make_archive(archive, manifest_for(files, **over), files)
            with self.assertRaises(TamperedBackupError):
                verify_backup(archive)
        manifest = manifest_for(files)
        manifest["files"][0]["size"] = True
        archive = self.root / "b.zip"
        make_archive(archive, manifest, files)
        with self.assertRaises(TamperedBackupError):
            verify_backup(archive)

    def test_l9_duplicate_manifest_keys_refused(self):
        files = {"data/a": b"x"}
        raw = json.dumps(manifest_for(files))
        raw = raw.replace('"version": 1', '"version": 1, "version": 1')
        archive = self.root / "b.zip"
        make_archive(archive, None, files, raw_manifest=raw)
        with self.assertRaises(TamperedBackupError):
            verify_backup(archive)

    def test_l10_symlink_dest_refused_cleanly(self):
        files = {"data/a": b"x"}
        archive = self.root / "b.zip"
        make_archive(archive, manifest_for(files), files)
        empty = self.root / "empty"
        empty.mkdir()
        link = self.root / "dest"
        link.symlink_to(empty, target_is_directory=True)
        with self.assertRaises(BackupError):
            restore_backup(archive, link)


class TestJobsScheduler(TmpCase):
    def test_l12_robustness(self):
        queue = PersistentJobQueue(str(self.root / "jobs.db"))
        queue.register("noop", lambda payload: None)
        deep = current = {}
        for _ in range(5000):
            current["x"] = {}
            current = current["x"]
        with self.assertRaises(JobError):
            queue.enqueue("noop", deep)
        with self.assertRaises(JobError):
            queue.enqueue(["unhashable"])
        with self.assertRaises(JobError):
            queue.list_jobs(limit=float("nan"))
        queue.close()
        with self.assertRaises(JobError):
            queue.get(1)

    def test_l13_interval_type_checked(self):
        queue = PersistentJobQueue(str(self.root / "jobs.db"))
        self.addCleanup(queue.close)
        queue.register("noop", lambda payload: None)
        scheduler = Scheduler(queue)
        with self.assertRaises(SchedulerError):
            scheduler.add_interval("s1", "noop", "60")
        with self.assertRaises(SchedulerError):
            scheduler.ensure_interval("s2", "noop", True)


class TestWebhooks(TmpCase):
    def setUp(self):
        super().setUp()
        self.transport_calls = []
        self.svc = WebhookService(
            self.root / "webhooks.db", server_secret="s" * 32,
            transport=lambda req: self.transport_calls.append(req),
            resolver=lambda host: ["93.184.216.34"])
        self.addCleanup(self.svc.close)
        self.endpoint, _ = self.svc.create_endpoint(
            "hook", "https://hooks.example.com/gb", fields=["title"])

    def test_l14_enabled_string_refused(self):
        with self.assertRaises(WebhookError):
            self.svc.update_endpoint(self.endpoint["id"],
                                     enabled="false")

    def test_l15_reenable_drops_stale_pending(self):
        self.svc.enqueue_event("notes", "row.created",
                               {"id": 1, "title": "x"})
        self.svc.update_endpoint(self.endpoint["id"], enabled=False)
        result = self.svc.update_endpoint(self.endpoint["id"],
                                          enabled=True)
        self.assertEqual(result["pending_dropped"], 1)
        self.assertEqual(
            self.svc.list_deliveries(self.endpoint["id"]), [])


def ledger_row(event, attempt=1, **over):
    row = {"task_id": 1, "event": event, "date_ist": "2026-12-28",
           "wave": 30, "attempt": attempt, "boss": "Muse",
           "category": "Core platform", "role": None, "brief": None,
           "artifact": None, "reason": None, "corrects": None,
           "revised_verdict": None}
    row.update(over)
    return row


class TestBoard(TmpCase):
    def test_l16_correction_of_superseded_verdict_keeps_running(self):
        rows = [
            ledger_row("ASSIGNED", role="r", brief="b"),
            ledger_row("REJECT", reason="no"),
            ledger_row("ASSIGNED", attempt=2, role="r", brief="b"),
            ledger_row("CORRECTION", attempt=2, reason="was blocked",
                       corrects="L-000002", revised_verdict="BLOCKED"),
        ]
        folded = _fold_ledger(seal("L", rows))
        self.assertEqual(folded["running"], 1)
        self.assertEqual(folded["blocked"], 0)
        self.assertEqual(folded["ever_blocked"], 1)

    def test_l16_correction_of_standing_pass_still_flips(self):
        rows = [
            ledger_row("ASSIGNED", role="r", brief="b"),
            ledger_row("PASS", artifact="x/"),
            ledger_row("CORRECTION", reason="de-count",
                       corrects="L-000002", revised_verdict="REJECT"),
        ]
        folded = _fold_ledger(seal("L", rows))
        self.assertEqual(folded["passed"], 0)
        self.assertEqual(folded["rejected"], 1)

    def test_l16_books_correction_must_match_counterparty(self):
        def book(typ, amount, category, counterparty, **over):
            row = {"date": "2026-12-28", "type": typ,
                   "amount_paise": amount, "category": category,
                   "counterparty": counterparty, "note": "n",
                   "corrects": None, "approved_by": None}
            row.update(over)
            return row
        rows = [
            book("opening", 0, "opening", "none"),
            book("revenue", 1000, "setup-service", "Customer #1"),
            book("revenue", -1000, "setup-service", "Customer #99",
                 corrects="B-000002"),
        ]
        with self.assertRaises(Exception):
            _fold_books(seal("B", rows))
        rows[2]["counterparty"] = "Customer #1"
        folded = _fold_books(seal("B", rows))
        self.assertEqual(folded["revenue_paise"], 0)


class TestFaqCount(unittest.TestCase):
    def test_l17_faq_matches_board(self):
        root = Path(__file__).resolve().parent.parent
        import re
        board = (root / "public" / "BOARD.md").read_text()
        faq = (root / "docs" / "hi" / "15-faq.md").read_text()
        board_n = re.search(r"\*\*([\d,]+) / 10,000", board).group(1)
        faq_n = re.search(r"board पर ([\d,]+)/10,000", faq).group(1)
        self.assertEqual(faq_n.replace(",", ""),
                         board_n.replace(",", ""))


if __name__ == "__main__":
    unittest.main()
