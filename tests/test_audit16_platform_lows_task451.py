"""Audit16 platform Lows L1-L6 (Task 451).

Secret-shaped literals are runtime-constructed (reversed /
concatenated) so this file itself stays scanner-clean with no
exemptions.
"""
import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import scanner  # noqa: E402
from gharbase import audit_log as audit_mod  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.audit_log import AuditLog  # noqa: E402
from gharbase.config import (  # noqa: E402
    _secret_is_weak, load_or_create_config)
from gharbase.jobs import JobError, PersistentJobQueue  # noqa: E402
from gharbase.reports import build_report  # noqa: E402
from gharbase.scheduler import (  # noqa: E402
    PersistentScheduler, SchedulerError)


def rev(text):
    return text[::-1]


VALUE = rev("t8Rw4Qp7Zm2k9X")  # 13-char mixed value, built at runtime


class L1JobsCredentialKeysTest(unittest.TestCase):
    def setUp(self):
        self.q = PersistentJobQueue(":memory:")
        self.q.register("x.y", lambda payload: {"ok": True})

    def tearDown(self):
        self.q.close()

    def test_credential_keys_refused_any_spelling_any_depth(self):
        keys = [
            "Admin_Password", "admin-password", "password",
            "step_up_password", "adminPassword", "ADMIN_PASSWORD",
            "db_password", "signing_secret", "client_secret",
            "access_token", "refresh-token", "passphrase",
            "pass_word", "recovery_code", "api_key", "apiKey",
            "private_key", "auth_token", "password_value",
            "my_api_key", "otp", "session_cookie",
        ]
        for key in keys:
            for payload in ({key: "v1"},
                            {"nested": {key: "v1"}},
                            {"items": [{"deep": {key: "v1"}}]}):
                with self.subTest(key=key, payload=str(payload)[:40]):
                    with self.assertRaises(JobError):
                        self.q.enqueue("x.y", payload)
        # Nothing persisted by any refused enqueue.
        self.assertEqual(self.q.counts()["queued"], 0)

    def test_metadata_keys_and_legit_payload_still_work(self):
        job_id = self.q.enqueue("x.y", {
            "retention": 3, "cadence": "daily",
            "token_count": 2, "password_policy": "strict",
            "secret-ish": 1, "author": "kunal",
            "nested": {"daily_at": "02:30", "manual": True},
        })
        self.assertEqual(self.q.process_due(), 1)
        self.assertEqual(self.q.get(job_id)["status"], "done")

    def test_scheduler_payload_refused_typed(self):
        sched = PersistentScheduler(self.q)
        with self.assertRaises(SchedulerError):
            sched.add_interval("s1", "x.y", 3600,
                               {"db_" + "password": "v1"})
        self.assertEqual(sched.list_schedules(), [])

    def test_stored_credential_payload_dead_letters_unrun(self):
        ran = []
        self.q.register("x.z", lambda payload: ran.append(payload))
        payload = json.dumps({"nested": {"api_" + "key": "v1"}})
        self.q._conn.execute(
            "INSERT INTO jobs (name, payload_json, status, attempts,"
            " max_retries, timeout_seconds, run_at, created_at)"
            " VALUES ('x.z', ?, 'queued', 0, 3, 60, 0, 0)",
            (payload,))
        self.assertEqual(self.q.process_due(now=1000.0), 1)
        self.assertEqual(ran, [])
        dead = self.q.dead_letter()
        self.assertEqual(len(dead), 1)
        self.assertIn("credential", dead[0]["last_error"])


class L2AuditChainTsEpochTest(unittest.TestCase):
    def _log(self):
        return AuditLog(":memory:", clock=lambda: 1700000000.5)

    def _poison(self, log, sql, params=()):
        log._conn.execute("DROP TRIGGER audit_events_no_update")
        log._conn.execute(sql, params)

    def test_new_entry_ts_epoch_poison_breaks_chain(self):
        log = self._log()
        log.append(actor="a", action="admin.login", result="success")
        self.assertTrue(log.verify_chain().ok)
        self._poison(log, "UPDATE audit_events SET ts_epoch=0")
        result = log.verify_chain()
        self.assertFalse(result.ok)
        self.assertEqual(result.first_bad_seq, 1)

    def test_int_clock_entry_verifies(self):
        log = AuditLog(":memory:", clock=lambda: 1700000000)
        log.append(actor="a", action="admin.login", result="success")
        self.assertTrue(log.verify_chain().ok)

    def test_legacy_entry_verifies_but_poisoned_ts_epoch_fails(self):
        log = self._log()
        fields = {
            "seq": 1, "ts": "2023-11-14T22:13:20Z", "actor": "a",
            "action": "admin.login", "target": "", "result": "success",
            "ip": "", "request_id": "legacy-req-1",
            "details_json": "{}",
        }
        entry_hash = audit_mod._entry_hash(
            audit_mod.GENESIS_HASH, fields)
        log._conn.execute(
            "INSERT INTO audit_events (seq, ts, ts_epoch, actor,"
            " action, target, result, ip, request_id, details_json,"
            " prev_hash, entry_hash)"
            " VALUES (1, ?, 1700000000.5, 'a', 'admin.login', '',"
            " 'success', '', 'legacy-req-1', '{}', ?, ?)",
            (fields["ts"], audit_mod.GENESIS_HASH, entry_hash))
        self.assertTrue(log.verify_chain().ok)
        # A new-format entry chains onto the legacy row cleanly.
        log.append(actor="a", action="auth.logout", result="success")
        self.assertTrue(log.verify_chain().ok)
        self._poison(
            log, "UPDATE audit_events SET ts_epoch=0 WHERE seq=1")
        result = log.verify_chain()
        self.assertFalse(result.ok)
        self.assertEqual(result.first_bad_seq, 1)

    def test_poisoned_details_tolerated_in_query_and_export(self):
        for bad in ("not json", "[1, 2]", '"text"', "123"):
            with self.subTest(bad=bad):
                log = self._log()
                log.append(actor="a", action="admin.login",
                           result="success", details={"ok": 1})
                self._poison(
                    log,
                    "UPDATE audit_events SET details_json=?",
                    (bad,))
                page = log.query(caller_role="admin")
                self.assertEqual(page["total"], 1)
                self.assertTrue(
                    page["events"][0]["details"]["_invalid"])
                exported = json.loads(
                    log.export_json(caller_role="admin"))
                self.assertFalse(exported["chain_ok"])
                log.close()

    def test_since_query_and_prune_guard(self):
        log = self._log()
        log.append(actor="a", action="admin.login", result="success")
        self.assertEqual(
            log.query(caller_role="admin",
                      since=1699999999)["total"], 1)
        self._poison(
            log, "UPDATE audit_events SET ts_epoch='soon'")
        out = log.prune(caller_role="admin", retain_days=0)
        self.assertEqual(out["pruned"], 0)
        self.assertFalse(log.verify_chain().ok)


class L3ReportsPoisonedAggregatesTest(unittest.TestCase):
    def _report(self, root, users=(), files=(), jobs=(),
                tables=None):
        data = root / "data"
        (data / "storage").mkdir(parents=True)
        db = data / "gharbase.db"
        conn = sqlite3.connect(db)
        conn.execute(
            "CREATE TABLE users (is_active REAL, role TEXT,"
            " created_at REAL)")
        conn.executemany("INSERT INTO users VALUES (?, ?, ?)", users)
        conn.execute("CREATE TABLE gb_tables (name TEXT)")
        for name, rows in (tables or {}).items():
            conn.execute("INSERT INTO gb_tables VALUES (?)", (name,))
            conn.execute(
                f'CREATE TABLE "{name}" (created_at TEXT,'
                " updated_at TEXT)")
            conn.executemany(
                f'INSERT INTO "{name}" VALUES (?, ?)', rows)
        conn.commit()
        conn.close()
        meta = sqlite3.connect(data / "storage" / "metadata.sqlite3")
        meta.execute(
            "CREATE TABLE files (size REAL, created_at TEXT)")
        meta.executemany("INSERT INTO files VALUES (?, ?)", files)
        meta.commit()
        meta.close()
        jobs_db = sqlite3.connect(data / "jobs.db")
        jobs_db.execute("CREATE TABLE jobs (status TEXT)")
        jobs_db.executemany(
            "INSERT INTO jobs VALUES (?)", [(s,) for s in jobs])
        jobs_db.commit()
        jobs_db.close()
        return build_report(
            data_dir=data, db_path=db, cadence="daily",
            backup_status={},
            now=datetime(2026, 12, 29, tzinfo=timezone.utc))

    def test_inf_active_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self._report(
                Path(tmp),
                users=[(float("inf"), "admin", 0)])
            self.assertEqual(report["users"]["total"], 1)
            self.assertEqual(report["users"]["active"], 0)

    def test_poisoned_user_values_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self._report(Path(tmp), users=[
                (5, "admin", 1900000000),
                (-3, "member", 0),
                (1, "member", 1900000000),
            ])
            users = report["users"]
            self.assertEqual(users["total"], 3)
            self.assertLessEqual(users["active"], 3)
            self.assertLessEqual(users["new_in_period"], 3)

    def test_poisoned_file_sizes_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self._report(Path(tmp), files=[
                (float("inf"), "2026-12-29"),
                (1e30, "2026-12-29"),
                (-50, "2020-01-01"),
            ])
            self.assertEqual(report["files"]["total"], 3)
            # Audit29 L5: both-or-neither floor, 1 byte/file.
            self.assertEqual(report["files"]["total_bytes"], 3)
            self.assertLessEqual(
                report["files"]["new_in_period"], 3)

    def test_legit_report_counts_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self._report(
                Path(tmp),
                users=[(1, "admin", 1900000000),
                       (1, "member", 0), (0, "member", 0)],
                files=[(2048, "2026-12-29T00:00:00"),
                       (1024, "2020-01-01T00:00:00")],
                jobs=["done", "done", "queued", "dead"],
                tables={"notes": [
                    ("2026-12-29T00:00:00", "2026-12-29T00:00:00"),
                    ("2020-01-01T00:00:00", "2026-12-29T00:00:00"),
                ]})
            self.assertEqual(report["users"], {
                "total": 3, "active": 2, "admins": 1,
                "new_in_period": 1})
            self.assertEqual(report["files"]["total_bytes"], 3072)
            self.assertEqual(report["jobs"]["done"], 2)
            self.assertEqual(report["tables"][0]["total_rows"], 2)
            self.assertIn("Users:", report["text_hi"])


class L4SchedulerStartAtTest(unittest.TestCase):
    def setUp(self):
        self.q = PersistentJobQueue(":memory:")
        self.q.register("x.y", lambda payload: None)
        self.sched = PersistentScheduler(self.q)

    def tearDown(self):
        self.q.close()

    def test_bad_start_at_refused_typed_everywhere(self):
        bad_values = ["tomorrow", 123, 1700000000.0,
                      date(2026, 12, 29), ["2026-12-29"],
                      datetime(9999, 1, 1), datetime(1969, 1, 1)]
        for bad in bad_values:
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(SchedulerError):
                    self.sched.add_interval(
                        "s-int", "x.y", 3600, start_at=bad)
                with self.assertRaises(SchedulerError):
                    self.sched.ensure_interval(
                        "s-ens", "x.y", 3600, start_at=bad)
                with self.assertRaises(SchedulerError):
                    self.sched.add_daily(
                        "s-day", "x.y", "02:30", start_at=bad)
        self.assertEqual(self.sched.list_schedules(), [])

    def test_legit_start_at_arms_next_run(self):
        start = datetime(2026, 12, 29, 10, 0,
                         tzinfo=timezone.utc)
        self.sched.add_interval("s1", "x.y", 3600, start_at=start)
        rows = self.sched.list_schedules()
        self.assertEqual(
            rows[0]["next_run"],
            (start + timedelta(hours=1)).isoformat())
        self.sched.add_daily("s2", "x.y", "02:30", start_at=start)
        self.sched.add_interval("s3", "x.y", 3600)  # None: first tick
        self.assertEqual(len(self.sched.list_schedules()), 3)


class L5ConfigPatternedSecretTest(unittest.TestCase):
    STRONG = (rev("p7Zm2k9X") + rev("3Yt8Rw4Q")
              + rev("Zx1Cv6Bn") + rev("j4Hg2Fd8Sa5"))

    def test_patterned_secrets_are_weak(self):
        patterned = [
            "Ab3dEf6h" * 6,                      # repeated unit
            "abcd1234" * 6,                      # repeated + runs
            rev("654321" + "mnbvcxzlkjhgfdsapoiuytrewq"),
            "1357924680" * 4,                    # constant step
            "X9" + "qwertyuiop" + "mZ7pQ4wR8tY3nB6vC1xZ5",  # keyboard
            "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk" + "123456",
        ]
        for secret in patterned:
            with self.subTest(secret=secret[:12]):
                self.assertGreaterEqual(len(secret), 32)
                self.assertTrue(_secret_is_weak(secret))

    def test_strong_secret_not_weak_and_preserved(self):
        self.assertFalse(_secret_is_weak(self.STRONG))
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            (data / "config.json").write_text(
                json.dumps({"secret": self.STRONG}))
            cfg = load_or_create_config(data)
            self.assertEqual(cfg.secret, self.STRONG)

    def test_patterned_secret_regenerated_on_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            weak = "Ab3dEf6h" * 6
            (data / "config.json").write_text(
                json.dumps({"secret": weak}))
            cfg = load_or_create_config(data)
            self.assertNotEqual(cfg.secret, weak)
            self.assertFalse(_secret_is_weak(cfg.secret))


class L6ScannerBoardShapesTest(unittest.TestCase):
    SHAPES = {
        "resend-key": rev("_er") + "A1b2C3d4" * 4,
        "mailchimp-key": "a1" * 16 + rev("41su-"),
        "docker-token": rev("_tap_rkcd") + "A1b2C3d4E5f6G7h8I9j0",
        "vault-token": rev(".svh") + "A1b2C3d4E5f6G7h8I9j0K1",
        "azure-connection-string-key":
            rev("=yeKtnuoccA") + "A1b2C3d4" * 8 + "==",
        # Audit15 shapes, pinned again (already landed).
        "airtable-token":
            rev("8h7G6f5E4d3C2b1A" + "tap") + "." + "a1" * 32,
        "square-token":
            rev("-pta0qs") + rev("1K0j9I8h7G6f5E4d3C2b1A"),
    }
    ASSIGNMENTS = [
        "db_" + "password = " + f'"{VALUE}"',
        "db_" + "password: " + VALUE,
        "signing_" + "secret: " + f'"{VALUE}"',
        "pass" + "phrase = " + f'"{VALUE}"',
        '"' + "pass" + 'phrase": ' + f'"{VALUE}"',
        "my_api_" + "key = " + f'"{VALUE}"',
        "<db_" + "password>" + VALUE + "</db_" + "password>",
    ]

    def test_scanner_and_board_block_each_shape(self):
        for pattern, text in self.SHAPES.items():
            with self.subTest(pattern=pattern):
                found = [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False)]
                self.assertIn(pattern, found)
                with self.assertRaises(Exception):
                    board_mod._scan_entry_text(
                        {"brief": text}, "ledger.jsonl", "entry x")

    def test_lowercase_prefixed_assignments_block(self):
        for text in self.ASSIGNMENTS:
            with self.subTest(text=text[:24]):
                found = [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False)]
                self.assertIn("credential-assignment", found)
                with self.assertRaises(Exception):
                    board_mod._scan_entry_text(
                        {"brief": text}, "ledger.jsonl", "entry x")

    def test_parity_and_prefilters(self):
        self.assertEqual(len(board_mod._SECRET_SHAPES),
                         len(board_mod._SHAPE_PREFILTERS))
        board_patterns = [s.pattern
                          for s in board_mod._SECRET_SHAPES]
        scanner_patterns = [rx.pattern
                            for _name, rx in scanner._PATTERNS]
        # Board mirrors every scanner pattern at the same index
        # (then adds email / digit-run shapes of its own).
        self.assertEqual(
            board_patterns[:len(scanner_patterns)],
            scanner_patterns)
        for name in self.SHAPES:
            self.assertIn(name, dict(scanner._PATTERNS))

    def test_negatives_stay_clean(self):
        negatives = [
            # Audit26 (Task 575): spaced caps assignment now flags.
            "token_count = " + '"12345678"',
            "password_policy = " + '"strict-mode-1"',
            "db_" + "password = " + '"short"',
            "signing_" + "secret = secret",
            "username = " + '"bob"',
            "re_compile = " + '"abcdefgh12345678"',
            # Recorded Audit14 trade-off, kept: lowercase
            # prefixed QUOTED keys stay clean (i18n/login
            # fixtures); the bare assignment arm above is the
            # Audit16 L6 fix.
            '{"my_' + 'password": "' + VALUE + '"}',
            # Audit26 (Task 575) superseded the Audit13
            # unspaced env/kwarg trade-off: those two shapes
            # moved to positives (merge v90 regression test).
            # Audit38 (Task 719): the Resend prefix shape
            # moved to positives (merge v126 regression test).
            "the patient. " + "a1" * 32,
        ]
        for text in negatives:
            with self.subTest(text=text[:24]):
                found = [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False)
                    if f.pattern in self.SHAPES
                    or f.pattern == "credential-assignment"]
                self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
