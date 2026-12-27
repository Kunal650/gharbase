"""Task 212 slice B: Audit5 platform Lows L6-L11 + Audit4 board L1-L2.

Run: python3 -m unittest tests.test_audit5_lows2_b_task212 -v
Stdlib only, offline, fake data / temp dirs only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase import board as board_mod  # noqa: E402
from gharbase.backup import BackupError, TamperedBackupError, verify_backup  # noqa: E402
from gharbase.backup_copy import copy_backup  # noqa: E402
from gharbase.board import build_board  # noqa: E402
from gharbase.encrypted_backup import (  # noqa: E402
    EncryptedBackupError, WrongPasswordError, decrypt_backup_file,
    encrypt_backup_file, libsodium_status)
from gharbase.jobs import JobError, PersistentJobQueue  # noqa: E402
from gharbase.reports import (  # noqa: E402
    build_report, prune_report_outbox, prune_reports, write_report)

GENESIS = "0" * 64
TODAY = datetime.now(timezone.utc).date()


def seal_all(prefix, rows):
    out, prev = [], GENESIS
    for i, row in enumerate(rows, start=1):
        entry = dict(row)
        entry["seq"] = i
        entry["entry_id"] = f"{prefix}-{i:06d}"
        entry["prev_hash"] = prev
        body = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False)
        entry["hash"] = hashlib.sha256(body.encode()).hexdigest()
        prev = entry["hash"]
        out.append(entry)
    return out


def write_jsonl(path, entries):
    path.write_text("".join(
        json.dumps(e, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False) + "\n" for e in entries),
        encoding="utf-8")


def ledger_row(task_id, event, attempt=1, **kw):
    row = {"task_id": task_id, "event": event,
           "date_ist": TODAY.isoformat(), "wave": 27,
           "attempt": attempt, "boss": "Muse", "role": "Tester",
           "brief": f"task {task_id} {event}",
           "artifact": "wave27/task212/", "reason": "fixture reason",
           "category": "Core platform"}
    row.update(kw)
    return row


def opening_row(**kw):
    row = {"date": TODAY.isoformat(), "type": "opening",
           "amount_paise": 0, "category": "opening",
           "counterparty": "none", "note": "Opening zero.",
           "corrects": None, "approved_by": None}
    row.update(kw)
    return row


def revenue_row(amount, **kw):
    row = {"date": TODAY.isoformat(), "type": "revenue",
           "amount_paise": amount, "category": "other",
           "counterparty": "Customer #1", "note": "fixture",
           "corrects": None, "approved_by": None}
    row.update(kw)
    return row


class BoardCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.public = Path(self.tmp.name) / "public"
        self.public.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def board(self, ledger_rows, book_rows):
        write_jsonl(self.public / "ledger.jsonl",
                    seal_all("L", ledger_rows))
        write_jsonl(self.public / "open-books.jsonl",
                    seal_all("B", book_rows))
        return build_board(self.public)

    def assert_unavailable(self, board):
        self.assertEqual(board["status"], "unavailable", board)
        self.assertIsNone(board["tasks_passed"])
        self.assertIsNone(board["tasks_ever_rejected"])
        self.assertIsNone(board["revenue_paise"])


class TestL6ReportsRetention(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "reports"
        self.dir.mkdir()
        for i in range(3):
            for suffix in (".json", ".txt"):
                p = self.dir / f"gharbase-report-daily-2026122{i}T000000Z{suffix}"
                p.write_text("x")
                os.utime(p, (1000 + i, 1000 + i))

    def tearDown(self):
        self.tmp.cleanup()

    def test_retention_zero_and_friends_refused(self):
        for bad in (0, -1, True, "2", 2.0, None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                prune_reports(self.dir, bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                prune_report_outbox(self.dir, bad)
        # Nothing was pruned by the refused calls.
        self.assertEqual(len(list(self.dir.iterdir())), 6)

    def test_write_report_retention_zero_writes_nothing(self):
        report = build_report(
            data_dir=Path(self.tmp.name),
            db_path=Path(self.tmp.name) / "none.db", cadence="daily",
            backup_status={})
        with self.assertRaises(ValueError):
            write_report(self.dir, report, retention=0)
        self.assertEqual(len(list(self.dir.iterdir())), 6)

    def test_retention_one_keeps_newest(self):
        pruned = prune_reports(self.dir, 1)
        self.assertEqual(len(pruned), 4)
        self.assertEqual(len(list(self.dir.iterdir())), 2)


class TestL7BoardCrashes(BoardCase):
    def test_invalid_utf8_ledger_and_books_unavailable(self):
        write_jsonl(self.public / "open-books.jsonl",
                    seal_all("B", [opening_row()]))
        (self.public / "ledger.jsonl").write_bytes(b"\xff\xfe{}\n")
        self.assert_unavailable(build_board(self.public))
        write_jsonl(self.public / "ledger.jsonl", seal_all(
            "L", [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")]))
        (self.public / "open-books.jsonl").write_bytes(b"\xff\xfe{}\n")
        self.assert_unavailable(build_board(self.public))

    def test_invalid_utf8_anchor_unavailable(self):
        board = self.board([ledger_row(1, "ASSIGNED"),
                            ledger_row(1, "PASS")], [opening_row()])
        self.assertEqual(board["status"], "ok")
        (self.public / "HEAD-ANCHORS.json").write_bytes(b"\xff\xfe")
        self.assert_unavailable(build_board(self.public))

    def test_huge_revenue_unavailable_not_overflow(self):
        board = self.board(
            [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
            [opening_row(), revenue_row(10 ** 400)])
        self.assert_unavailable(board)

    def test_amount_at_cap_ok_cumulative_over_cap_unavailable(self):
        board = self.board(
            [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
            [opening_row(), revenue_row(10 ** 14)])
        self.assertEqual(board["status"], "ok", board)
        self.assertEqual(board["revenue_paise"], 10 ** 14)
        self.assertEqual(board["revenue_inr"], 10 ** 12)
        board = self.board(
            [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
            [opening_row(), revenue_row(6 * 10 ** 13),
             revenue_row(6 * 10 ** 13, counterparty="Customer #2")])
        self.assert_unavailable(board)

    def test_nonfinite_float_amount_unavailable_not_crash(self):
        write_jsonl(self.public / "ledger.jsonl", seal_all(
            "L", [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")]))
        (self.public / "open-books.jsonl").write_text(
            '{"amount_paise":1e400,"approved_by":null,'
            '"category":"opening","corrects":null,'
            '"counterparty":"none","date":"' + TODAY.isoformat() +
            '","entry_id":"B-000001","hash":"' + "a" * 64 +
            '","note":"x","prev_hash":"' + GENESIS +
            '","seq":1,"type":"opening"}\n', encoding="utf-8")
        self.assert_unavailable(build_board(self.public))


@unittest.skipUnless(libsodium_status()["available"],
                     "libsodium not available")
class TestL8EncryptedBackup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def hostile_header_file(self, kdf):
        header = {
            "format": "gharbase-encrypted-backup", "version": 1,
            "cipher": "libsodium-secretstream-xchacha20poly1305",
            "kdf": kdf, "chunk_plaintext_bytes": 65536,
            "stream_header_b64": base64.b64encode(b"\x00" * 24).decode(),
        }
        raw = json.dumps(header, sort_keys=True).encode()
        path = self.dir / "hostile.gbenc"
        path.write_bytes(b"GBENC1\n" + struct.pack(">I", len(raw)) + raw)
        return path

    def test_hostile_kdf_combined_work_refused_as_wrong_password(self):
        salt = base64.b64encode(b"\x01" * 16).decode()
        for kdf in (
                # Each knob within its old cap; combined = 512x work.
                {"name": "scrypt", "n": 2 ** 20, "r": 32, "p": 16,
                 "salt_b64": salt},
                # Shipped n/r but p pushes combined work over cap.
                {"name": "scrypt", "n": 32768, "r": 8, "p": 5,
                 "salt_b64": salt},
                # Memory cap: 128*n*r = 256 MiB.
                {"name": "scrypt", "n": 2 ** 18, "r": 8, "p": 1,
                 "salt_b64": salt},
                # Type coercion shapes.
                {"name": "scrypt", "n": "32768", "r": 8, "p": 1,
                 "salt_b64": salt},
                {"name": "scrypt", "n": 32768.9, "r": 8, "p": 1,
                 "salt_b64": salt},
                {"name": "scrypt", "n": True, "r": 8, "p": 1,
                 "salt_b64": salt}):
            path = self.hostile_header_file(kdf)
            out = self.dir / "out.zip"
            with self.assertRaises(WrongPasswordError, msg=str(kdf)):
                decrypt_backup_file(path, out, "hostile-password-1")
            self.assertFalse(out.exists())

    def test_decrypt_plain_size_cap_aborts_no_output(self):
        plain = self.dir / "plain.zip"
        plain.write_bytes(b"x" * 5000)
        enc = self.dir / "backup.gbenc"
        encrypt_backup_file(plain, enc, "correct-password-1")
        out = self.dir / "out.zip"
        with self.assertRaises(EncryptedBackupError):
            decrypt_backup_file(enc, out, "correct-password-1",
                                max_plain_bytes=4999)
        self.assertFalse(out.exists())
        info = decrypt_backup_file(enc, out, "correct-password-1",
                                   max_plain_bytes=5000)
        self.assertEqual(info["plain_bytes"], 5000)
        self.assertEqual(out.read_bytes(), b"x" * 5000)


class TestL9VerifyBackupCrc(unittest.TestCase):
    def make_archive(self, directory):
        payload = b"CRC-FIXTURE-PAYLOAD-" + b"y" * 200
        manifest = {
            "format": "gharbase-backup", "version": 1,
            "files": [{"path": "data/x.txt",
                       "restore_path": "x.txt", "kind": "file",
                       "size": len(payload),
                       "sha256": hashlib.sha256(payload).hexdigest()}],
            "directories": [], "file_count": 1,
            "total_bytes": len(payload),
        }
        path = Path(directory) / "backup.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr("data/x.txt", payload)
        return path, payload

    def test_crc_error_wrapped_as_tampered(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, payload = self.make_archive(tmp)
            self.assertEqual(verify_backup(path)["file_count"], 1)
            data = bytearray(path.read_bytes())
            at = data.find(payload)
            self.assertGreater(at, 0)
            data[at + 30] ^= 0xFF  # stored bytes: CRC now wrong
            path.write_bytes(bytes(data))
            with self.assertRaises(TamperedBackupError) as ctx:
                verify_backup(path)
            self.assertIsInstance(ctx.exception, BackupError)
            self.assertIn("cannot be read", str(ctx.exception))


class TestL10BackupCopyKeep(unittest.TestCase):
    def test_protected_oldest_counts_within_keep(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_dir, dest = Path(tmp) / "src", Path(tmp) / "dest"
            src_dir.mkdir(); dest.mkdir()
            old_name = "gharbase-backup-20260101T000000Z.zip"
            src = src_dir / old_name
            src.write_bytes(b"old-backup")
            names = []
            for i, day in enumerate(("02", "03")):
                name = f"gharbase-backup-202601{day}T000000Z.zip"
                (dest / name).write_bytes(b"newer-%d" % i)
                os.utime(dest / name, (2000 + i * 100, 2000 + i * 100))
                names.append(name)
            # The copy being made is the OLDEST by mtime.
            report = copy_backup(src, dest, keep=2)
            remaining = sorted(p.name for p in dest.iterdir())
            self.assertEqual(len(remaining), 2, remaining)
            self.assertIn(old_name, remaining)       # protect kept
            self.assertIn(names[1], remaining)       # newest kept
            self.assertEqual(report["pruned"], [names[0]])

    def test_keep_one_protected_oldest_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_dir, dest = Path(tmp) / "src", Path(tmp) / "dest"
            src_dir.mkdir(); dest.mkdir()
            src = src_dir / "gharbase-backup-20260101T000000Z.zip"
            src.write_bytes(b"old")
            (dest / "gharbase-backup-20260102T000000Z.zip").write_bytes(b"n")
            copy_backup(src, dest, keep=1)
            self.assertEqual([p.name for p in dest.iterdir()], [src.name])


class TestL11JobsSymlinkLock(unittest.TestCase):
    def test_symlink_file_and_dir_aliases_cannot_bypass_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            db = real_dir / "jobs.db"
            queue = PersistentJobQueue(str(db))
            try:
                alias = Path(tmp) / "alias.db"
                alias.symlink_to(db)
                with self.assertRaises(JobError):
                    PersistentJobQueue(str(alias))
                dir_alias = Path(tmp) / "dir-alias"
                dir_alias.symlink_to(real_dir, target_is_directory=True)
                with self.assertRaises(JobError):
                    PersistentJobQueue(str(dir_alias / "jobs.db"))
                with self.assertRaises(JobError):
                    PersistentJobQueue(str(db))
            finally:
                queue.close()
            # After close, the alias spelling opens the same queue.
            queue2 = PersistentJobQueue(str(Path(tmp) / "alias.db"))
            queue2.close()

    def test_symlinked_lock_file_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "jobs.db"
            elsewhere = Path(tmp) / "elsewhere.lock"
            elsewhere.write_text("x")
            (Path(tmp) / "jobs.db.lock").symlink_to(elsewhere)
            with self.assertRaises(JobError):
                PersistentJobQueue(str(db))


class TestAudit4BoardL1Attempts(BoardCase):
    def test_verdict_for_unassigned_attempt_unavailable(self):
        # ASSIGNED attempt 1, verdict claims attempt 2.
        board = self.board(
            [ledger_row(1, "ASSIGNED", 1), ledger_row(1, "PASS", 2)],
            [opening_row()])
        self.assert_unavailable(board)

    def test_attempt_backwards_unavailable(self):
        board = self.board(
            [ledger_row(1, "ASSIGNED", 1), ledger_row(1, "REWORK", 1),
             ledger_row(1, "ASSIGNED", 2), ledger_row(1, "PASS", 1)],
            [opening_row()])
        self.assert_unavailable(board)

    def test_first_attempt_not_one_and_skipped_attempt(self):
        board = self.board(
            [ledger_row(1, "ASSIGNED", 2), ledger_row(1, "PASS", 2)],
            [opening_row()])
        self.assert_unavailable(board)
        board = self.board(
            [ledger_row(1, "ASSIGNED", 1), ledger_row(1, "REWORK", 1),
             ledger_row(1, "ASSIGNED", 3), ledger_row(1, "PASS", 3)],
            [opening_row()])
        self.assert_unavailable(board)

    def test_delivered_without_assigned_same_attempt(self):
        board = self.board(
            [ledger_row(1, "ASSIGNED", 1), ledger_row(1, "REWORK", 1),
             ledger_row(1, "DELIVERED", 2), ledger_row(1, "PASS", 2)],
            [opening_row()])
        self.assert_unavailable(board)

    def test_valid_second_attempt_and_ever_counts(self):
        board = self.board(
            [ledger_row(1, "ASSIGNED", 1), ledger_row(1, "REJECT", 1),
             ledger_row(1, "ASSIGNED", 2), ledger_row(1, "DELIVERED", 2),
             ledger_row(1, "PASS", 2),
             ledger_row(2, "ASSIGNED", 1), ledger_row(2, "BLOCKED", 1),
             ledger_row(2, "ASSIGNED", 2), ledger_row(2, "PASS", 2),
             ledger_row(3, "ASSIGNED", 1), ledger_row(3, "PASS", 1)],
            [opening_row()])
        self.assertEqual(board["status"], "ok", board)
        self.assertEqual(board["tasks_passed"], 3)
        self.assertEqual(board["tasks_rejected"], 0)   # standing
        self.assertEqual(board["tasks_blocked"], 0)    # standing
        self.assertEqual(board["tasks_ever_rejected"], 1)
        self.assertEqual(board["tasks_ever_blocked"], 1)
        self.assertAlmostEqual(board["first_attempt_pass_rate"], 1 / 3)

    def test_correction_revised_reject_counts_as_ever(self):
        board = self.board(
            [ledger_row(1, "ASSIGNED", 1), ledger_row(1, "PASS", 1),
             ledger_row(1, "CORRECTION", 1, corrects="L-000002",
                        revised_verdict="REJECT")],
            [opening_row()])
        self.assertEqual(board["status"], "ok", board)
        self.assertEqual(board["tasks_passed"], 0)
        self.assertEqual(board["tasks_ever_rejected"], 1)


class TestAudit4BoardL2Allowlist(BoardCase):
    def test_unknown_fields_unavailable(self):
        board = self.board(
            [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS", extra="x")],
            [opening_row()])
        self.assert_unavailable(board)
        board = self.board(
            [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
            [opening_row(extra="x")])
        self.assert_unavailable(board)

    def test_secret_shaped_key_scanned_and_not_echoed(self):
        fake = "ghp_" + "A" * 40
        with self.assertRaises(board_mod.BoardSourceError) as ctx:
            board_mod._scan_entry_text({fake: "x"}, "ledger.jsonl",
                                       "entry 1")
        self.assertNotIn(fake, ctx.exception.detail)
        board = self.board(
            [ledger_row(1, "ASSIGNED"),
             ledger_row(1, "PASS", **{fake: "x"})],
            [opening_row()])
        self.assert_unavailable(board)
        self.assertNotIn(fake, board["error"]["detail"])

    def test_far_future_dates_unavailable_near_future_ok(self):
        far = (TODAY + timedelta(days=365)).isoformat()
        board = self.board(
            [ledger_row(1, "ASSIGNED", date_ist=far),
             ledger_row(1, "PASS", date_ist=far)],
            [opening_row()])
        self.assert_unavailable(board)
        board = self.board(
            [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
            [opening_row(), revenue_row(100, date=far)])
        self.assert_unavailable(board)
        near = (TODAY + timedelta(days=10)).isoformat()
        board = self.board(
            [ledger_row(1, "ASSIGNED", date_ist=near),
             ledger_row(1, "PASS", date_ist=near)],
            [opening_row(date=near)])
        self.assertEqual(board["status"], "ok", board)

    def test_type_sanity_no_coercion_no_unhashable_crash(self):
        for kw in ({"event": ["PASS"]}, {"category": ["Core platform"]},
                   {"reason": 123}, {"brief": 123}, {"wave": 10 ** 9},
                   {"attempt": 0}, {"artifact_sha256": "zz"},
                   {"corrects": "L-000001"}):
            row = ledger_row(1, "PASS")
            row.update(kw)
            board = self.board([ledger_row(1, "ASSIGNED"), row],
                               [opening_row()])
            self.assert_unavailable(board)

    def test_books_corrects_on_user_and_opening_refused(self):
        user = {"date": TODAY.isoformat(), "type": "user",
                "amount_paise": 0, "category": "users",
                "counterparty": "User #1", "note": "fixture",
                "corrects": None, "approved_by": None}
        board = self.board(
            [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
            [opening_row(), user,
             dict(user, counterparty="User #2", corrects="B-000002")])
        self.assert_unavailable(board)
        board = self.board(
            [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
            [opening_row(), opening_row(corrects="B-000001")])
        self.assert_unavailable(board)

    def test_counterparty_sanity(self):
        for counterparty in ("User #0", "User #01", "User #1234567890"):
            user = {"date": TODAY.isoformat(), "type": "user",
                    "amount_paise": 0, "category": "users",
                    "counterparty": counterparty, "note": "fixture",
                    "corrects": None, "approved_by": None}
            board = self.board(
                [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
                [opening_row(), user])
            self.assert_unavailable(board)

    def test_shipped_board_still_folds(self):
        board = build_board(ROOT / "public")
        self.assertEqual(board["status"], "ok", board)
        self.assertGreater(board["tasks_passed"], 0)
        self.assertIsInstance(board["tasks_ever_rejected"], int)
        self.assertIsInstance(board["tasks_ever_blocked"], int)


if __name__ == "__main__":
    unittest.main()
