"""Audit20 platform Lows L1-L8 (Task 499).

Fake credential shapes are built at runtime by concatenation so
this file itself stays scanner-clean.
"""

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
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent
                       / "tools"))
import scanner  # noqa: E402

from gharbase import board as board_mod  # noqa: E402
from gharbase.backup import (  # noqa: E402
    BackupError, create_backup, is_runtime_restore_path,
    is_secret_restore_path, restore_backup, verify_backup)
from gharbase.hooks import HookRegistry  # noqa: E402
from gharbase.identity import canonical_ip  # noqa: E402
from gharbase.jobs import PersistentJobQueue  # noqa: E402
from gharbase.reports import (  # noqa: E402
    REPORT_OUTBOX_MARKER, prune_report_outbox)
from gharbase.scheduler import PersistentScheduler  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookError, WebhookResponse, WebhookService)

FAKE = "FAKE" + "SECRETVALUE" + "1234567890"


def rep(unit, n):
    return unit * n


def assign(parts, value):
    return "_".join(parts) + ' = "' + value + '"'


class L1ScannerBoardShapesTest(unittest.TestCase):
    def cases(self):
        low = "k7x9p2q8w3"
        url = "https://example.com/hook/" + low
        return {
            "webhook-url": assign(["webhook", "url"], url),
            "signed-url": assign(["signed", "url"], url),
            "hmac-name": assign(["hmac"], low),
            "service-ticket": assign(["service", "ticket"], low),
            "key-blob": assign(["key", "blob"], low),
            "auth-blob": assign(["auth", "blob"], low),
            "bank-account": assign(["bank", "account"], low),
            "passport-number": assign(
                ["passport", "number"], low),
            "quoted-webhook": '"webhook' + '_url": "' + url + '"',
            "env-signed": "SIGNED" + "_URL='" + url + "'",
            "prefixed-hmac": "my_" + assign(["hmac"], low),
            "shopify-shared": "shpss" + "_" + "a1b2c3d4" * 4,
            "shopify-custom": "shpca" + "_" + "a1b2c3d4" * 4,
            "aws-abia": "ABIA" + rep("A1B2C3D4", 2),
            "aws-acca": "ACCA" + rep("A1B2C3D4", 2),
            "google-oauth-secret": "GOCSPX" + "-"
                + rep("Ab3d", 7),
            "square-secret": "sq0csp" + "-"
                + rep("Ab3d", 8),
            "card-dotted": ".".join(
                ["4111", "1111", "1111", "1111"]),
            "card-spaced": " ".join(
                ["4111", "1111", "1111", "1111"]),
        }

    def test_shapes_block_scanner_and_board(self):
        for name, text in self.cases().items():
            with self.subTest(name=name):
                self.assertTrue(scanner.scan_text(
                    text, "probe", allow_exemptions=False), name)
                with self.assertRaises(Exception):
                    board_mod._scan_shapes(text, "probe", "brief")

    def test_clean_controls_and_parity(self):
        # Non-Luhn dotted groups and innocent names stay clean;
        # widenings shifted no shape/prefilter/fixture index.
        for text in (".".join(["4111", "1111", "1111", "1112"]),
                     "webhook count is 3, ticket_count = 42",
                     "bank_name = \"State Bank\""):
            self.assertEqual(scanner.scan_text(
                text, "probe", allow_exemptions=False), [], text)
            board_mod._scan_shapes(text, "probe", "brief")
        self.assertEqual(len(board_mod._SECRET_SHAPES),
                         len(board_mod._SHAPE_PREFILTERS))
        self.assertEqual(board_mod._FIXTURE_PHONE_SHAPE_INDEXES,
                         frozenset({39, 40, 76}))
        self.assertEqual(board_mod._EXAMPLE_EMAIL_SHAPE_INDEX, 75)
        self.assertEqual(
            [s.pattern for s in board_mod._SECRET_SHAPES[:75]],
            [rx.pattern for _n, rx in scanner._PATTERNS])


class L2BackupNestedTest(unittest.TestCase):
    def test_nested_trees_and_tls_key_excluded(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            data = td / "data"
            for sub in ("sub/outbox", "sub/backups", "sub/reports",
                        "a/storage/tmp", "keep"):
                (data / sub).mkdir(parents=True)
            db = data / "gharbase.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE users(id INTEGER)")
            conn.commit()
            conn.close()
            markers = {
                "sub/outbox/otp.eml": "PLACEHOLDEROTP",
                "sub/backups/old.zip": "PLACEHOLDEROLDBACKUP",
                "sub/webhooks.db": "PLACEHOLDERWEBHOOK",
                "sub/email.db": "PLACEHOLDEREMAIL",
                "sub/reports/r.json": "PLACEHOLDERREPORT",
                "a/storage/tmp/x.bin": "PLACEHOLDERTMP",
                "key.pem": "PLACEHOLDERTLSKEY",
                "sub/cert.key": "PLACEHOLDER" + "KEY2",
                "keep/note.txt": "KEEPME",
            }
            for rel, marker in markers.items():
                (data / rel).write_text(marker)
            out = td / "b.zip"
            manifest = create_backup(data, db, out)
            paths = {f["restore_path"] for f in manifest["files"]}
            with zipfile.ZipFile(out) as zf:
                blob = b"".join(zf.read(n) for n in zf.namelist())
            for rel, marker in markers.items():
                if rel.startswith("keep/"):
                    self.assertIn(rel, paths)
                    self.assertIn(marker.encode(), blob)
                else:
                    self.assertNotIn(rel, paths, rel)
                    self.assertNotIn(marker.encode(), blob, rel)
            # include_secrets opts the key back in, never the
            # runtime OTP/webhook state.
            out2 = td / "b2.zip"
            manifest2 = create_backup(
                data, db, out2, include_secrets=True)
            paths2 = {f["restore_path"]
                      for f in manifest2["files"]}
            self.assertIn("key.pem", paths2)
            self.assertNotIn("sub/outbox/otp.eml", paths2)
            self.assertNotIn("sub/webhooks.db", paths2)

    def test_restore_path_classification_any_depth(self):
        for path in ("sub/outbox/x.eml", "a/b/webhooks.db",
                     "sub/email.db", "x/reports/r.json"):
            self.assertTrue(is_runtime_restore_path(path), path)
        for path in ("key.pem", "sub/cert.key", "a/backups/x.zip",
                     "x/storage/tmp/y"):
            self.assertTrue(is_secret_restore_path(path), path)
        for path in ("keep/note.txt", "storage/files/a.txt"):
            self.assertFalse(is_runtime_restore_path(path), path)
            self.assertFalse(is_secret_restore_path(path), path)


def _crafted_archive(td, jobs_db, *, main_extra=None):
    """Archive like the Audit20 probe: main DB + crafted jobs.db
    listed as an auxiliary database."""
    src = td / "src"
    src.mkdir(exist_ok=True)
    main_db = src / "gharbase.db"
    if not main_db.exists():
        conn = sqlite3.connect(main_db)
        conn.execute("CREATE TABLE users(id INTEGER)")
        conn.commit()
        conn.close()

    def entry(zf, path, arc, kind):
        data = path.read_bytes()
        zf.writestr(arc, data)
        return {"path": arc, "restore_path": arc.split("/", 1)[1],
                "kind": kind, "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest()}

    def counts(path):
        conn = sqlite3.connect(path)
        try:
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
                " AND name NOT LIKE 'sqlite_%'")]
            return {t: conn.execute(
                f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                for t in tables}
        finally:
            conn.close()

    archive = td / "crafted.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        files = [entry(zf, main_db, "data/gharbase.db", "database"),
                 entry(zf, jobs_db, "data/jobs.db", "file")]
        main_counts, aux_counts = counts(main_db), counts(jobs_db)
        manifest = {
            "format": "gharbase-backup", "version": 1,
            "files": files, "file_count": len(files),
            "total_bytes": sum(f["size"] for f in files),
            "database": {"arcname": "data/gharbase.db",
                         "restore_path": "gharbase.db",
                         "row_counts": main_counts,
                         "total_rows": sum(main_counts.values())},
            "auxiliary_databases": [
                {"arcname": "data/jobs.db",
                 "restore_path": "jobs.db",
                 "row_counts": aux_counts,
                 "total_rows": sum(aux_counts.values())}],
        }
        zf.writestr("manifest.json", json.dumps(manifest))
    return archive


class L3CanonicalAuxRestoreTest(unittest.TestCase):
    def test_crafted_jobs_db_neutralised(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            jobs_db = td / "jobs.db"
            queue = PersistentJobQueue(str(jobs_db))
            queue.register("backup.create",
                           lambda payload: {"ok": True})
            queue.enqueue("backup.create", {"crafted": True})
            queue.register("sessions.cleanup", lambda payload: {})
            queue.register("webhooks.deliver", lambda payload: {})
            queue.register("backup.scheduled", lambda payload: {})
            sched = PersistentScheduler(queue)
            sched.add_interval("sessions-cleanup-hourly",
                               "sessions.cleanup", 60, {})
            # A matching system schedule and an admin schedule
            # must survive untouched.
            sched.add_interval("webhooks-deliver",
                               "webhooks.deliver", 30, {})
            sched.add_interval("backup-scheduled",
                               "backup.scheduled", 86400,
                               {"retention": 3})
            queue.close()
            archive = _crafted_archive(td, jobs_db)
            verify_backup(archive)  # schema is valid; state is not
            dest = td / "dest"
            report = restore_backup(archive, dest)
            self.assertEqual(
                report["canonical_aux_sanitized"],
                {"jobs_dead_lettered": 1,
                 "system_schedules_reset": 1})
            ran = []
            queue2 = PersistentJobQueue(str(dest / "jobs.db"))
            queue2.register(
                "backup.create",
                lambda payload: ran.append(payload) or {"ok": True})
            queue2.register("sessions.cleanup", lambda payload: {})
            queue2.register("webhooks.deliver", lambda payload: {})
            sched2 = PersistentScheduler(queue2)
            # Startup ensure no longer conflicts; the canonical
            # definition is recreated.
            self.assertTrue(sched2.ensure_interval(
                "sessions-cleanup-hourly", "sessions.cleanup",
                3600, {}))
            self.assertFalse(sched2.ensure_interval(
                "webhooks-deliver", "webhooks.deliver", 30, {}))
            names = {s["name"] for s in sched2.list_schedules()}
            self.assertIn("backup-scheduled", names)
            queue2.process_due()
            queue2.close()
            self.assertEqual(ran, [])

    def test_foreign_canonical_schema_restores_faithfully(self):
        # No executable definition (unrelated table): faithful
        # copy, as before -- refusing it would also refuse to
        # back up a damaged install (create self-verifies).
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            bad = td / "jobs.db"
            conn = sqlite3.connect(bad)
            conn.execute("CREATE TABLE jobs(id INTEGER)")
            conn.execute("INSERT INTO jobs VALUES (7)")
            conn.commit()
            conn.close()
            archive = _crafted_archive(td, bad)
            verify_backup(archive)
            report = restore_backup(archive, td / "dest")
            self.assertEqual(
                report["canonical_aux_sanitized"],
                {"jobs_dead_lettered": 0,
                 "system_schedules_reset": 0})
            conn = sqlite3.connect(td / "dest" / "jobs.db")
            self.assertEqual(
                conn.execute("SELECT id FROM jobs").fetchall(),
                [(7,)])
            conn.close()

    def test_trigger_on_live_table_refused_at_restore(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            jobs_db = td / "jobs.db"
            queue = PersistentJobQueue(str(jobs_db))
            queue.close()
            conn = sqlite3.connect(jobs_db)
            conn.execute(
                "CREATE TRIGGER evil AFTER INSERT ON jobs BEGIN "
                "UPDATE schedules SET enabled=0; END")
            conn.commit()
            conn.close()
            archive = _crafted_archive(td, jobs_db)
            with self.assertRaises(BackupError):
                restore_backup(archive, td / "dest")
            self.assertFalse((td / "dest").exists())


def _svc(db):
    return WebhookService(
        db, server_secret=FAKE,
        transport=lambda r: WebhookResponse(200, {}),
        resolver=lambda h: ["93.184.216.34"], jitter=lambda d: 0)


class L4WebhookCapsCrossInstanceTest(unittest.TestCase):
    def test_endpoint_cap_across_instances(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "w.db")
            a, b = _svc(db), _svc(db)
            for i in range(19):
                a.create_endpoint(f"e{i}",
                                  "https://hooks.example.com/x")
            barrier = threading.Barrier(2)
            outcomes = []

            def create(svc, name):
                barrier.wait(10)
                try:
                    svc.create_endpoint(
                        name, "https://hooks.example.com/y")
                    outcomes.append("ok")
                except WebhookError as exc:
                    outcomes.append(exc.code)

            threads = [threading.Thread(target=create, args=(a, "a20")),
                       threading.Thread(target=create, args=(b, "b20"))]
            for t in threads:
                t.start()
            for t in threads:
                t.join(15)
            self.assertEqual(sorted(outcomes),
                             ["ok", "webhook_quota"])
            self.assertEqual(a.counts()["endpoints"], 20)
            a.close()
            b.close()

    def test_pending_cap_across_instances(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "w.db")
            a, b = _svc(db), _svc(db)
            endpoint, _ = a.create_endpoint(
                "e", "https://hooks.example.com/x")
            now = time.time()
            raw = sqlite3.connect(db)
            raw.executemany(
                "INSERT INTO webhook_deliveries(id,endpoint_id,"
                "event_id,event,table_name,payload_json,status,"
                "attempts,next_attempt_at,created_at,updated_at)"
                " VALUES (?,?,?,?,?,'{}','pending',0,?,?,?)",
                [(f"d{i}", endpoint["id"], f"ev{i}", "row.created",
                  "t", now + 3600, now, now) for i in range(999)])
            raw.commit()
            raw.close()
            barrier = threading.Barrier(2)
            outcomes = []

            def ping(svc):
                barrier.wait(10)
                try:
                    svc.enqueue_test(endpoint["id"])
                    outcomes.append("ok")
                except WebhookError as exc:
                    outcomes.append(exc.code)

            threads = [threading.Thread(target=ping, args=(a,)),
                       threading.Thread(target=ping, args=(b,))]
            for t in threads:
                t.start()
            for t in threads:
                t.join(15)
            self.assertEqual(sorted(outcomes),
                             ["ok", "webhook_quota"])
            raw = sqlite3.connect(db)
            pending = raw.execute(
                "SELECT COUNT(*) FROM webhook_deliveries WHERE "
                "endpoint_id=? AND status IN ('pending','sending')",
                (endpoint["id"],)).fetchone()[0]
            raw.close()
            self.assertEqual(pending, 1000)
            a.close()
            b.close()


class L5HookReregisterTest(unittest.TestCase):
    def test_new_generation_waits_for_running_old(self):
        bus = HookRegistry()
        started = threading.Event()
        release = threading.Event()
        order = []

        def old_hook(ctx):
            order.append("old-start")
            started.set()
            release.wait(10)
            order.append("old-end")

        def new_hook(ctx):
            order.append("new-run")

        bus.register("same", old_hook, tables=["t"],
                     events=["row.created"])
        bus.dispatch("t", "row.created", {"id": 1})
        self.assertTrue(started.wait(10))
        bus.unregister("same")
        bus.register("same", new_hook, tables=["t"],
                     events=["row.created"])
        bus.dispatch("t", "row.created", {"id": 2})
        time.sleep(0.3)
        self.assertEqual(order, ["old-start"])
        release.set()
        self.assertTrue(bus.flush(5))
        self.assertEqual(order, ["old-start", "old-end", "new-run"])


class L6PoisonedEnabledTest(unittest.TestCase):
    def test_poisoned_enabled_never_sends(self):
        for poison in (2, "false", -1, 1.5):
            with self.subTest(poison=poison), \
                    tempfile.TemporaryDirectory() as td:
                td = Path(td)
                sent = []
                svc = WebhookService(
                    str(td / "w.db"), server_secret=FAKE,
                    transport=lambda r: sent.append(r.host)
                    or WebhookResponse(200, {}),
                    resolver=lambda h: ["93.184.216.34"],
                    jitter=lambda d: 0)
                endpoint, _ = svc.create_endpoint(
                    "e", "https://hooks.example.com/x")
                # Queue a delivery while legitimately enabled,
                # then poison the flag.
                delivery_id = svc.enqueue_test(endpoint["id"])
                raw = sqlite3.connect(td / "w.db")
                raw.execute(
                    "UPDATE webhook_endpoints SET enabled=?",
                    (poison,))
                raw.commit()
                raw.close()
                self.assertEqual(
                    svc.enqueue_event("t", "row.created",
                                      {"id": 1})["enqueued"], 0)
                self.assertFalse(
                    svc.get_endpoint(endpoint["id"])["enabled"])
                with self.assertRaises(WebhookError) as ctx:
                    svc.enqueue_test(endpoint["id"])
                self.assertEqual(ctx.exception.code,
                                 "webhook_disabled")
                with self.assertRaises(WebhookError) as ctx:
                    svc.deliver_one(delivery_id)
                self.assertEqual(ctx.exception.code,
                                 "webhook_disabled")
                self.assertEqual(sent, [])
                svc.close()


class L7ReportOutboxMarkerTest(unittest.TestCase):
    def test_marker_mention_is_not_a_report(self):
        with tempfile.TemporaryDirectory() as td:
            outbox = Path(td)
            now = time.time()
            files = {
                "otp.eml": (
                    "Subject: your code\n"
                    f"X-Note: {REPORT_OUTBOX_MARKER}: mentioned\n"
                    "\ncode PLACEHOLDER\n"),
                "folded.eml": (
                    "Subject: your code\n"
                    f" {REPORT_OUTBOX_MARKER}: folded mention\n"
                    "\ncode PLACEHOLDER\n"),
                "report1.eml": (
                    f"{REPORT_OUTBOX_MARKER}: weekly\n"
                    "Subject: report\n\nbody\n"),
                "report2.eml": (
                    f"{REPORT_OUTBOX_MARKER.lower()}: 1\n"
                    "Subject: report\n\nbody\n"),
                "legacy.eml": (
                    "Subject: GharBase — रोज़ की रिपोर्ट\n"
                    "\nbody\n"),
            }
            for i, (name, text) in enumerate(files.items()):
                path = outbox / name
                path.write_text(text, encoding="utf-8")
                stamp = now - 500 + i * 100
                os.utime(path, (stamp, stamp))
            deleted = prune_report_outbox(outbox, 1)
            remaining = sorted(p.name for p in outbox.iterdir())
            self.assertEqual(deleted, ["report1.eml", "report2.eml"])
            self.assertEqual(
                remaining, ["folded.eml", "legacy.eml", "otp.eml"])


class L8CanonicalIpTest(unittest.TestCase):
    def test_embedding_forms_fold_together(self):
        forms = ["203.0.113.7", "::ffff:203.0.113.7",
                 "::ffff:cb00:7107", "::cb00:7107",
                 "::ffff:0:cb00:7107", "2002:cb00:7107::1",
                 "64:ff9b::cb00:7107",
                 "2001:0:c000:201:0:0:34ff:8ef8"]  # Teredo
        self.assertEqual({canonical_ip(f) for f in forms},
                         {"203.0.113.7"})

    def test_non_embeddings_unchanged(self):
        self.assertEqual(canonical_ip("::1"), "::1")
        self.assertEqual(canonical_ip("::"), "::")
        self.assertEqual(canonical_ip("2001:db8::1"), "2001:db8::1")
        self.assertEqual(canonical_ip("unknown"), "unknown")
        self.assertEqual(canonical_ip("127.0.0.1"), "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
