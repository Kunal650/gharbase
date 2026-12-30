"""Audit8 platform Mediums M1-M7 regression tests (Task 277).

M1 backup verify quadratic dirs x files. M2 case/Windows-variant
secret paths. M3 append tooling vs board fold divergence. M4
webhook is_public_ip special ranges. M5 JS SSE (sdk/js tests).
M6 webhook outbox byte accounting scan. M7 scanner/board secret
shapes + encodings. Fake data only; no external calls.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from gharbase.backup import (BackupError, create_backup,  # noqa: E402
                             is_runtime_restore_path,
                             is_secret_restore_path, restore_backup,
                             verify_backup)
from gharbase.board import _scan_entry_text, BoardSourceError  # noqa: E402
from gharbase.webhooks import (WebhookService, is_public_ip,  # noqa: E402
                               validate_webhook_url, WebhookError)
import ledger as ledger_tool  # noqa: E402
import open_books as books_tool  # noqa: E402
import scanner as scanner_tool  # noqa: E402


def _entry(arc, restore, blob=b"x"):
    return {"path": arc, "restore_path": restore, "kind": "file",
            "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest()}


def _archive(path, files, directories=()):
    manifest = {"format": "gharbase-backup", "version": 1,
                "module_version": "0.3.0",
                "created_at": "2026-12-27T00:00:00Z",
                "encrypted": False, "file_count": len(files),
                "total_bytes": sum(e["size"] for e in files),
                "directories": list(directories),
                "skipped_non_regular": [], "files": files,
                "database": None}
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        for e in files:
            zf.writestr(e["path"], b"x" * e["size"])
    return path


class Audit8PlatformTask277Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-t277-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    # M1 + M2 ------------------------------------------------------
    def test_m1_verify_many_dirs_files_not_quadratic(self):
        files = [_entry(f"data/f{i}.txt", f"f{i}.txt")
                 for i in range(3000)]
        dirs = [f"d{i}" for i in range(3000)]
        arc = _archive(self.root / "big.zip", files, dirs)
        start = time.monotonic()
        verify_backup(arc)
        self.assertLess(time.monotonic() - start, 5.0)
        # Directory under a file still collides.
        bad = _archive(self.root / "bad.zip",
                       [_entry("data/a", "a")], ["a/b"])
        with self.assertRaises(BackupError):
            verify_backup(bad)

    def test_m2_case_windows_variants(self):
        for path in ("CONFIG.JSON", "config.json.", "config.json ",
                     "Backups/x.zip", "storage/TMP/x"):
            self.assertTrue(is_secret_restore_path(path), path)
        for path in ("Email.db", "OUTBOX/x.eml", "RATE.DB"):
            self.assertTrue(is_runtime_restore_path(path), path)
        for restore in ("config.json.", "config.json::$DATA",
                        "CON", "nul.txt", "COM1.txt", "a/b:c"):
            arc = _archive(self.root / "c.zip",
                           [_entry("data/x", restore)])
            with self.assertRaises(BackupError, msg=restore):
                verify_backup(arc)
        # Casefold + NFC/NFD restore collisions refused.
        for pair in (("File.txt", "file.txt"),
                     ("caf\u00e9.txt", "cafe\u0301.txt")):
            arc = _archive(self.root / "c2.zip", [
                _entry("data/one", pair[0]),
                _entry("data/two", pair[1])])
            with self.assertRaises(BackupError, msg=str(pair)):
                verify_backup(arc)

    def test_m2_create_backup_excludes_case_variants(self):
        data = self.root / "data"
        (data / "OUTBOX").mkdir(parents=True)
        (data / "CONFIG.JSON").write_text("secret")
        (data / "Email.db").write_text("otp")
        (data / "OUTBOX" / "x.eml").write_text("code")
        (data / "note.txt").write_text("namaste")
        arc = self.root / "out.zip"
        manifest = create_backup(data, None, arc)
        restores = {e["restore_path"] for e in manifest["files"]}
        self.assertEqual(restores, {"note.txt"})
        dest = self.root / "restored"
        restore_backup(arc, dest)
        self.assertTrue((dest / "note.txt").exists())

    # M3 -----------------------------------------------------------
    def test_m3_append_refuses_board_rejected_entries(self):
        path = str(self.root / "ledger.jsonl")
        base = {"task_id": 1, "event": "ASSIGNED",
                "date_ist": "2026-12-27", "wave": 35, "attempt": 1,
                "boss": "Muse", "role": "Tester", "brief": "check",
                "category": "Tests, fuzzing, security audits"}
        ledger_tool.append_entry(path, base)
        for over in ({"date_ist": "2099-01-01"}, {"wave": 10001},
                     {"attempt": 1001}, {"role": "x" * 65},
                     {"reason": "x" * 1800, "event": "REWORK"}):
            with self.assertRaises(ledger_tool.LedgerError,
                                   msg=str(over)[:40]):
                ledger_tool.append_entry(
                    path, {**base, "task_id": 2, **over})
        self.assertEqual(len(ledger_tool.read_entries(path)), 1)

        books = str(self.root / "books.jsonl")
        books_tool.init_books(books)
        for fields in (
                {"date": "2099-01-01", "type": "revenue",
                 "amount_paise": 100, "category": "other",
                 "counterparty": "Customer #1", "note": "x"},
                {"date": "2026-12-27", "type": "revenue",
                 "amount_paise": 100, "category": "other",
                 "counterparty": "Customer #0", "note": "x"},
                {"date": "2026-12-27", "type": "user",
                 "amount_paise": 0, "category": "users",
                 "counterparty": "User #1234567890", "note": "x"},
                {"date": "2026-12-27", "type": "revenue",
                 "amount_paise": 10 ** 15, "category": "other",
                 "counterparty": "Customer #1", "note": "x"}):
            with self.assertRaises(books_tool.BooksError,
                                   msg=str(fields)[:40]):
                books_tool.append_entry(books, fields)

    # M4 -----------------------------------------------------------
    def test_m4_special_ranges_not_public(self):
        for ip in ("fec0::1", "feff::1", "2001:20::1",
                   "2001:10::1", "192.88.99.1", "5f00::1",
                   "100::1", "198.18.0.1", "2001:2::1"):
            self.assertFalse(is_public_ip(ip), ip)
        for ip in ("8.8.8.8", "2001:4860:4860::8888",
                   "192.31.196.1"):
            self.assertTrue(is_public_ip(ip), ip)
        with self.assertRaises(WebhookError):
            validate_webhook_url("https://[fec0::1]/x")

    # M6 -----------------------------------------------------------
    def test_m6_outbox_bytes_stored_not_scanned(self):
        svc = WebhookService(self.root / "wh.db",
                             server_secret="test-se" + "cret-277")
        self.addCleanup(svc.close)
        ep, _secret = svc.create_endpoint(
            name="demo", url="https://example.com/hook",
            events=["row.created"], tables=[], fields=["name"])
        svc.enqueue_event("grahak", "row.created",
                          {"id": 1, "name": "x" * 5000})
        counts = svc.counts()
        self.assertGreater(counts["outbox_bytes"], 5000)
        conn = sqlite3.connect(str(self.root / "wh.db"))
        stored = conn.execute(
            "SELECT payload_bytes, LENGTH(CAST(payload_json AS BLOB))"
            " FROM webhook_deliveries").fetchone()
        self.assertEqual(stored[0], stored[1])
        # Direct-SQL payload rewrite keeps accounting honest
        # (trigger), and counts agree with the stored column.
        conn.execute("UPDATE webhook_deliveries "
                     "SET payload_json='{}'")
        conn.commit()
        conn.close()
        self.assertEqual(svc.counts()["outbox_bytes"], 2)
        self.assertTrue(svc.has_enabled_endpoints())
        svc.update_endpoint(ep["id"], enabled=False)
        self.assertFalse(svc.has_enabled_endpoints())

    def test_m6_old_db_migrates_payload_bytes(self):
        db = self.root / "old.db"
        conn = sqlite3.connect(str(db))
        conn.executescript("""
            CREATE TABLE webhook_endpoints (
                id TEXT PRIMARY KEY, name TEXT NOT NULL,
                url TEXT NOT NULL, host TEXT NOT NULL,
                events_json TEXT NOT NULL, tables_json TEXT NOT NULL,
                fields_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                secret_salt TEXT NOT NULL,
                consecutive_dead INTEGER NOT NULL DEFAULT 0,
                created_by TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL, updated_at REAL NOT NULL);
            CREATE TABLE webhook_deliveries (
                id TEXT PRIMARY KEY, event_id TEXT NOT NULL,
                endpoint_id TEXT NOT NULL, event TEXT NOT NULL,
                table_name TEXT NOT NULL DEFAULT '',
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at REAL NOT NULL,
                last_status_code INTEGER,
                last_error TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL, updated_at REAL NOT NULL,
                delivered_at REAL, claimed_at REAL);
            INSERT INTO webhook_deliveries VALUES
                ('d1','e1','ep1','row.created','t','{"a":1}',
                 'delivered',1,0,NULL,'',0,0,NULL,NULL);
        """)
        conn.commit()
        conn.close()
        svc = WebhookService(db, server_secret="test-se" + "cret-277")
        self.addCleanup(svc.close)
        self.assertEqual(svc.counts()["outbox_bytes"], 7)

    # M7 -----------------------------------------------------------
    def test_m7_scanner_new_shapes_and_encodings(self):
        cases = {
            "razorpay-key": "rzp_live_" + "A1" * 8,
            "gitlab-token": "glpat-" + "A1" * 12,
            "npm-token": "npm_" + "A1" * 20,
            "pypi-token": "pypi-" + "A1" * 30,
            "sendgrid-key": "SG." + "A" * 22 + "." + "B" * 43,
            "telegram-bot-token": "123456789:AA" + "A1" * 17,
            "twilio-api-key": "SK" + "a1" * 16,
            "india-mobile": "call " + ".".join(("98", "1234", "5678")),
            "india-pan": "-".join(("ABCDE", "1234", "F")),
        }
        for pattern, text in cases.items():
            found = {f.pattern for f in scanner_tool.scan_text(
                text, allow_exemptions=False)}
            self.assertIn(pattern, found, text[:20])
        key = "sk-" + "A1" * 12
        for text in (r'"\u0073k-' + "A1" * 12 + '"',
                     r'"\x73k-' + "A1" * 12 + '"',
                     "sk-" + "A" * 10 + "\n    " + "B" * 15,
                     '"sk-' + "A" * 10 + '" "' + "B" * 15 + '"',
                     "s\u00adk-" + "A1" * 12,
                     "s\u0301k-" + "A1" * 12,
                     base64.b64encode(key.encode()).decode()):
            found = scanner_tool.scan_text(
                text, allow_exemptions=False)
            self.assertTrue(found, text[:30])

    def test_m7_board_mirror_and_cross_field(self):
        for entry in ({"brief": "rzp_live_" + "A1" * 8},
                      {"brief": "sk-" + "A" * 10,
                       "reason": "B" * 15},
                      {"brief": r"\u0073k-" + "A1" * 12}):
            with self.assertRaises(BoardSourceError):
                _scan_entry_text(entry, "ledger.jsonl", "entry 1")
        _scan_entry_text({"brief": "dukaan ka kaam"},
                         "ledger.jsonl", "entry 1")


if __name__ == "__main__":
    unittest.main()
