"""Audit18 platform Lows L1-L11 (Task 475).

Secret-shaped literals are runtime-constructed so this file stays
scanner-clean with --no-exemptions.
"""
import base64
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import scanner  # noqa: E402
import open_books  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.audit_log import AuditLog  # noqa: E402
from gharbase.backup import (  # noqa: E402
    create_backup, is_secret_restore_path, restore_backup,
    verify_backup)
from gharbase.config import (  # noqa: E402
    ConfigError, load_or_create_config)
from gharbase.hooks import HookRegistry  # noqa: E402
from gharbase.jobs import (  # noqa: E402
    JobError, PersistentJobQueue, _is_credential_payload_key)
from gharbase.reports import build_report, outbox_message  # noqa: E402
from gharbase.scheduler import PersistentScheduler  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    is_public_ip, sign_payload, verify_signature)

FAKE = "FAKE" + "SECRETVALUE" + "1234567890"
CODE = "731" + "905"


def seal_books(rows):
    out, prev = [], "0" * 64
    for i, row in enumerate(rows, 1):
        entry = {"seq": i, "entry_id": f"B-{i:06d}", **row}
        entry["prev_hash"] = prev
        body = json.dumps(entry, sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False)
        entry["hash"] = hashlib.sha256(body.encode()).hexdigest()
        prev = entry["hash"]
        out.append(entry)
    return out


def book_row(day, typ, **over):
    row = {"date": day, "type": typ, "amount_paise": 0,
           "category": "opening", "counterparty": "none",
           "note": "entry note", "corrects": None,
           "approved_by": None}
    row.update(over)
    return row


class L1BackupScrubTest(unittest.TestCase):
    def _mkdb(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE sessions (id TEXT)")
        conn.execute("CREATE TABLE api_keys (id TEXT)")
        conn.execute("CREATE TABLE notes (id TEXT)")
        conn.execute("INSERT INTO sessions VALUES (?)", (FAKE,))
        conn.execute("INSERT INTO api_keys VALUES (?)", (FAKE,))
        conn.execute("INSERT INTO notes VALUES ('keep-me')")
        conn.commit()
        conn.close()

    def test_sqlite_any_name_and_nested_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            self._mkdb(data / "gharbase.db")
            names = ["copy.bin", "copy.db.bak", "copy.sqlite3.bak",
                     "email-copy", "sub/nested-copy"]
            for name in names:
                self._mkdb(data / name)
            (data / "sub").mkdir(exist_ok=True)
            (data / "sub" / "config.json").write_text(
                json.dumps({"secret": FAKE}))
            (data / "config.json").write_text(
                json.dumps({"secret": FAKE}))
            (data / "copy.bin-wal").write_text(FAKE)
            (data / "plain.txt").write_text("hello")
            out = Path(tmp) / "backup.zip"
            manifest = create_backup(data, data / "gharbase.db", out)
            aux = {e["restore_path"]: e
                   for e in manifest["auxiliary_databases"]}
            for name in names:
                self.assertIn(name, aux)
                self.assertEqual(
                    aux[name]["row_counts"]["sessions"], 0)
                self.assertEqual(
                    aux[name]["row_counts"]["api_keys"], 0)
                self.assertEqual(
                    aux[name]["row_counts"]["notes"], 1)
            with zipfile.ZipFile(out) as zf:
                zipped = zf.namelist()
                # Main DB api_keys ship by design (die at restore
                # revocation); aux copies must carry no FAKE.
                blob = b"".join(
                    zf.read("data/" + n) for n in names)
            self.assertNotIn("data/sub/config.json", zipped)
            self.assertNotIn("data/config.json", zipped)
            self.assertNotIn("data/copy.bin-wal", zipped)
            self.assertIn("data/plain.txt", zipped)
            self.assertNotIn(FAKE.encode(), blob)
            # Live copies untouched.
            conn = sqlite3.connect(data / "copy.bin")
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM sessions").fetchone()[0], 1)
            conn.close()
            verify_backup(out)
            dest = Path(tmp) / "restored"
            restore_backup(out, dest)
            self.assertFalse((dest / "sub" / "config.json").exists())
            conn = sqlite3.connect(dest / "copy.bin")
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM sessions").fetchone()[0], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM notes").fetchone()[0], 1)
            conn.close()

    def test_secret_restore_path_any_depth(self):
        self.assertTrue(is_secret_restore_path("sub/config.json"))
        self.assertTrue(is_secret_restore_path("a/b/CONFIG.JSON"))
        self.assertTrue(is_secret_restore_path("config.json.tmp"))
        self.assertFalse(is_secret_restore_path("sub/myconfig.json"))
        # Audit21 platform L1: editor-backup copy of the
        # secret file is secret too (was pinned allowed).
        self.assertTrue(is_secret_restore_path("sub/config.json.bak"))
        self.assertFalse(is_secret_restore_path("sub/myconfig.json.bak"))


class L2IncidentCardTest(unittest.TestCase):
    def test_older_failure_not_hidden_by_routine_window(self):
        log = AuditLog(":memory:")
        log.append(actor="marker", action="auth.login",
                   result="failure", target="incident-marker")
        for _ in range(510):
            log.append(actor="system", action="job.create",
                       result="success")
        card = log.export_incident_card(caller_role="admin", limit=20)
        self.assertIn("incident-marker", card)
        log.close()

    def test_truncation_labelled(self):
        log = AuditLog(":memory:")
        for i in range(5):
            log.append(actor="a", action="auth.login",
                       result="failure", target=f"t{i}")
        card = log.export_incident_card(caller_role="admin", limit=2)
        self.assertIn("कुल 6 सुरक्षा घटनाएँ", card)
        self.assertIn("सिर्फ़ आखिरी 2", card)
        log.close()


class L3CheckpointHashTest(unittest.TestCase):
    def _pruned_log(self):
        log = AuditLog(":memory:")
        for i in range(6):
            log.append(actor="a", action="job.create",
                       result="success", target=f"t{i}")
        out = log.prune(caller_role="admin", keep_last_n=2,
                        reason="retention policy")
        self.assertEqual(out["pruned"], 4)
        self.assertTrue(log.verify_chain().ok)
        return log

    def _tamper(self, log, sql, params=()):
        log._conn.execute(
            "DROP TRIGGER audit_checkpoints_no_update")
        log._conn.execute(sql, params)

    def test_reason_tamper_breaks_chain(self):
        log = self._pruned_log()
        self._tamper(log, "UPDATE audit_checkpoints "
                          "SET reason='forged-reason'")
        self.assertFalse(log.verify_chain().ok)
        log.close()

    def test_created_ts_tamper_breaks_chain(self):
        log = self._pruned_log()
        self._tamper(log, "UPDATE audit_checkpoints SET "
                          "created_ts='2020-01-01T00:00:00Z'")
        self.assertFalse(log.verify_chain().ok)
        log.close()

    def test_legacy_checkpoint_still_verifies(self):
        log = self._pruned_log()
        row = log._conn.execute(
            "SELECT * FROM audit_checkpoints").fetchone()
        legacy = hashlib.sha256(
            f"{row['prev_chain_hash']}\n{row['checkpoint_hash']}\n"
            f"{row['pruned_through_seq']}\n{row['pruned_count']}"
            .encode()).hexdigest()
        self._tamper(log, "UPDATE audit_checkpoints "
                          "SET chain_hash=?", (legacy,))
        self.assertTrue(log.verify_chain().ok)
        log.close()


class L4JobsCredentialTest(unittest.TestCase):
    def test_payload_key_names(self):
        for name in ("verification_code", "reset_code", "mnemonic",
                     "code", "key", "private", "seed", "dsn",
                     "database_url", "connection_string",
                     "connection_string_value", "magic_link",
                     "csrf", "xsrf", "jwt", "refresh", "2fa_code",
                     "authenticator_code", "session_id",
                     "security_answer", "backup_phrase",
                     "invite_code", "one_time_code", "key_material",
                     "verificationCode", "sessionId"):
            self.assertTrue(_is_credential_payload_key(name), name)
        for name in ("status_code", "token_count", "seed_count",
                     "monkey", "keyboard", "author", "kind"):
            self.assertFalse(_is_credential_payload_key(name), name)

    def test_enqueue_rejects_and_result_error_screened(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = PersistentJobQueue(str(Path(tmp) / "jobs.db"))
            q.register("t.ok", lambda p: {
                "api_key": FAKE, "verification_code": CODE,
                "ok": "done",
                "nested": [{"note": "token=" + FAKE}]})
            def boom(p):
                raise RuntimeError("boom " + FAKE)
            q.register("t.bad", boom, max_retries=0)
            for payload in ({"verification_code": CODE},
                            {"session_id": FAKE},
                            {"nested": {"reset_code": CODE}},
                            {"mnemo" + "nic": "alpha bravo"}):
                with self.assertRaises(JobError):
                    q.enqueue("t.ok", payload)
            ok_id = q.enqueue("t.ok", {"n": 1})
            bad_id = q.enqueue("t.bad", {"n": 2})
            self.assertEqual(q.process_due(), 2)
            result = q.get(ok_id, include_payload=True)["result"]
            self.assertNotIn(FAKE, json.dumps(result))
            self.assertNotIn(CODE, json.dumps(result))
            self.assertEqual(result["ok"], "done")
            error = q.get(bad_id)["last_error"]
            self.assertNotIn(FAKE, error)
            self.assertIn("RuntimeError", error)
            q.close()


class L5ScannerBoardTest(unittest.TestCase):
    def cases(self):
        rep = lambda c, n: c * n  # noqa: E731
        return {
            "linear": "lin" + "_api_" + rep("A1", 20),
            "ntn": "ntn_" + rep("1234567890", 5),
            "notion": "secret_" + rep("A1b2", 11),
            "figma": "figd_" + rep("A1_-", 11),
            "postman": "PMAK-" + rep("a1", 12) + "-" + rep("b2", 21),
            "xapp": f"xapp-{1}-A0123456789-1234567890123-"
                    + rep("a1", 32),
            "slack-wh": "https://hooks.slack.com/services/"
                        "T0123456789/B0123456789/" + rep("aB1", 8),
            "discord-wh": "https://discord.com/api/webhooks/"
                          "123456789012345678/" + rep("aB1-_", 13),
            "glrt": "glrt-" + rep("A1_-", 8),
            "gldt": "gldt-" + rep("A1_-", 8),
            "mnemonic": "mnemo" + "nic = \"alpha bravo charlie "
                        "delta echo foxtrot golf hotel\"",
            "seed": "seed_phrase = \"alpha bravo charlie delta "
                    "echo foxtrot golf hotel\"",
            "verif": "verification_code = \"" + CODE + "42\"",
            "verif6": "verification_code = \"" + CODE + "\"",
            "reset": "reset_code = \"" + CODE + "42\"",
            "otp": "otp_code = \"" + CODE + "\"",
            "cookie": "Cookie: session=" + rep("aB1", 10),
        }

    def test_shapes_block_scanner_and_board(self):
        for name, text in self.cases().items():
            with self.subTest(name=name):
                found = scanner.scan_text(
                    text, source="<t>", allow_exemptions=False)
                self.assertTrue(found, name)
                with self.assertRaises(Exception):
                    board_mod._scan_shapes(text, "t", "brief")

    def test_clean_controls_and_prefilter_parity(self):
        for text in ("seed_count is 42, status_code = 200",
                     "Cookie: theme=dark",
                     "session_cookie: \"gb_session\""):
            self.assertEqual(scanner.scan_text(
                text, source="<t>", allow_exemptions=False), [])
            board_mod._scan_shapes(text, "t", "brief")
        self.assertEqual(len(board_mod._SECRET_SHAPES),
                         len(board_mod._SHAPE_PREFILTERS))
        # Fixture-shape indexes moved +10 with the inserted
        # shapes (same index as scanner, prefilters parallel);
        # Audit19 platform L1 (Task 487) inserted 9 more at the
        # same mirror position, moving them +9 again.
        self.assertEqual(board_mod._FIXTURE_PHONE_SHAPE_INDEXES,
                         frozenset({39, 40, 76}))
        self.assertEqual(board_mod._EXAMPLE_EMAIL_SHAPE_INDEX, 75)
        self.assertEqual(
            [s.pattern for s in board_mod._SECRET_SHAPES[:75]],
            [rx.pattern for _n, rx in scanner._PATTERNS])


class L6WebhookTest(unittest.TestCase):
    def test_zone_id_not_public(self):
        self.assertFalse(is_public_ip("2606:4700:4700::1111%eth0"))
        self.assertFalse(is_public_ip("8.8.8.8%eth0"))
        self.assertTrue(is_public_ip("2606:4700:4700::1111"))
        self.assertTrue(is_public_ip("8.8.8.8"))

    def test_signature_duplicate_and_extra_fields(self):
        secret = "wh" + "sec_" + base64.urlsafe_b64encode(
            b"x" * 32).decode().rstrip("=")
        body = b"{}"
        header = sign_payload(secret, body, 1700000000)
        self.assertTrue(verify_signature(
            secret, body, header, now=1700000000))
        self.assertFalse(verify_signature(
            secret, body, "t=1," + header, now=1700000000))
        self.assertFalse(verify_signature(
            secret, body, header + ",v0=" + "0" * 64,
            now=1700000000))
        self.assertFalse(verify_signature(
            secret, body, header + "," + header.split(",")[1],
            now=1700000000))
        self.assertFalse(verify_signature(
            secret, body, header + ",", now=1700000000))


class L7SchedulerTest(unittest.TestCase):
    def test_ensure_reenables_disabled_system_schedule(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = PersistentJobQueue(str(Path(tmp) / "jobs.db"))
            q.register("sessions.cleanup", lambda p: None)
            sched = PersistentScheduler(q)
            t0 = datetime(2026, 12, 29, 2, 0, 0)
            self.assertTrue(sched.ensure_interval(
                "sessions-cleanup-hourly", "sessions.cleanup",
                3600, start_at=t0))
            sched.set_enabled("sessions-cleanup-hourly", False)
            self.assertFalse(sched.ensure_interval(
                "sessions-cleanup-hourly", "sessions.cleanup",
                3600, start_at=t0))
            rows = sched.list_schedules()
            self.assertTrue(rows[0]["enabled"])
            fired = sched.tick(t0 + timedelta(hours=2))
            self.assertEqual(len(fired), 1)
            q.close()

    def test_ensure_daily_reenables(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = PersistentJobQueue(str(Path(tmp) / "jobs.db"))
            q.register("backup.run", lambda p: None)
            sched = PersistentScheduler(q)
            sched.ensure_daily("nightly", "backup.run", "02:30")
            sched.set_enabled("nightly", False)
            sched.ensure_daily("nightly", "backup.run", "02:30")
            self.assertTrue(sched.list_schedules()[0]["enabled"])
            q.close()


class L8HooksFlushTest(unittest.TestCase):
    def test_flush_waits_for_zombie(self):
        done = threading.Event()
        reg = HookRegistry()
        def slow(event):
            time.sleep(0.6)
            done.set()
        reg.register("slow", slow, timeout=0.1)
        reg.dispatch("notes", "row.created", {"id": 1})
        # Queue drains at timeout; zombie keeps running. flush
        # with a short deadline must say False, then True once
        # the zombie actually finished.
        self.assertFalse(reg.flush(0.2))
        self.assertTrue(reg.flush(3))
        self.assertTrue(done.is_set())
        self.assertEqual(reg.stats()["zombie_threads"], 0)


class L9ConfigTest(unittest.TestCase):
    def test_reload_tightens_data_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            load_or_create_config(data)
            os.chmod(data, 0o755)
            os.chmod(data / "config.json", 0o644)
            load_or_create_config(data)
            self.assertEqual(
                os.stat(data).st_mode & 0o777, 0o700)
            self.assertEqual(
                os.stat(data / "config.json").st_mode & 0o777,
                0o600)

    def test_data_dir_as_file_typed(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "afile"
            f.write_text("x")
            with self.assertRaises(ConfigError):
                load_or_create_config(f)


class L10BooksDateTest(unittest.TestCase):
    def rows(self):
        return [
            book_row("2026-12-28", "opening"),
            book_row("2026-12-20", "revenue", amount_paise=10000,
                     category="setup-service",
                     counterparty="Customer #1"),
            book_row("2026-12-21", "user", category="users",
                     counterparty="User #1"),
        ]

    def test_backdated_books_refused_board_and_tools(self):
        with self.assertRaises(Exception):
            board_mod._fold_books(seal_books(self.rows()))
        with self.assertRaises(open_books.BooksError):
            open_books.validate_books(seal_books(self.rows()))

    def test_monotonic_books_fold(self):
        rows = self.rows()
        rows[1]["date"] = "2026-12-28"
        rows[2]["date"] = "2026-12-29"
        totals = board_mod._fold_books(seal_books(rows))
        self.assertEqual(totals["revenue_paise"], 10000)
        self.assertEqual(totals["users"], 1)
        open_books.validate_books(seal_books(rows))


class L11OutboxAddressTest(unittest.TestCase):
    def report(self, tmp):
        return build_report(data_dir=Path(tmp),
                            db_path=Path(tmp) / "no.db",
                            cadence="daily", backup_status={})

    def test_multi_and_display_name_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self.report(tmp)
            for bad in ("a@example.com, b@example.com",
                        "Evil <a@example.com>",
                        "a@example.com; b@example.com",
                        "a b@example.com", "a@@example.com",
                        ".a@example.com", "a@example..com",
                        "a@-example.com", "<a@example.com>"):
                with self.assertRaises(ValueError, msg=bad):
                    outbox_message(sender=bad, to="d@e.f",
                                   report=report)
                with self.assertRaises(ValueError, msg=bad):
                    outbox_message(sender="a@b.c", to=bad,
                                   report=report)
            msg = outbox_message(
                sender="gharbase" + "@" + "localhost",
                to="admin+reports@example.com", report=report)
            self.assertEqual(msg["From"], "gharbase" + "@" + "localhost")
            self.assertEqual(msg["To"],
                             "admin+reports@example.com")


if __name__ == "__main__":
    unittest.main()
