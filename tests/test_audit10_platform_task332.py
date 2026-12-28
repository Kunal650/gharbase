"""Audit10 platform Mediums M1-M4 regression tests (Task 332).

M1 restore credential-revoke schema-variant safe on every path
   (app/CLI/encrypted): missing sessions/setup_tokens tables no
   longer crash, a RAISE(ABORT) trigger refuses as BackupError
   and leaves no destination tree with unrevoked keys.
M2 standalone board/weekly fold (tools/task_ledger.py) enforces
   the strict ledger rules: PASS without ASSIGNED, over-budget
   categories, unknown fields, absurd wave/attempt/date and
   boss != "Muse" are refused everywhere, not rendered.
M3 wrapped/grouped base64 key shapes are caught by the scanner
   and the board shape scan (16-col wrap, 8-char groups).
M4 webhook SSRF: Teredo and ISATAP-embedded forms refused whole.
Fake data only; secret shapes assembled at runtime so this file
itself stays scanner-clean.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import chain  # noqa: E402
import ledger as strict_ledger  # noqa: E402
import task_ledger  # noqa: E402
import board as tools_board  # noqa: E402
import weekly_report  # noqa: E402
from gharbase import board as runtime_board  # noqa: E402
from gharbase import encrypted_backup as eb  # noqa: E402
from gharbase.app import restore_with_session_revoke  # noqa: E402
from gharbase.backup import (BackupError, _main as backup_main,  # noqa: E402
                             create_backup)
from gharbase.webhooks import (WebhookError, is_public_ip,  # noqa: E402
                               validate_webhook_url)
from tools import scanner  # noqa: E402


def _archive(root: Path, ddl: list[str]) -> Path:
    data = root / "data"
    data.mkdir(parents=True, exist_ok=True)
    (data / "note.txt").write_text("namaste")
    db = data / "gharbase.db"
    conn = sqlite3.connect(str(db))
    for stmt in ddl:
        conn.execute(stmt)
    conn.commit()
    conn.close()
    archive = root / "backup.zip"
    create_backup(data, db, archive)
    return archive


def _trigger_archive(root: Path) -> Path:
    """Hand-made archive whose DB carries a RAISE(ABORT) delete
    trigger on sessions (create_backup itself refuses to scrub
    such a DB, so the archive is crafted by rebuilding a valid
    backup with a mutated DB payload + manifest, like the
    audit's crafted/legacy archive)."""
    archive = _archive(root, [
        "CREATE TABLE users (id INTEGER)",
        "INSERT INTO users VALUES (1)",
    ])
    with zipfile.ZipFile(archive) as zf:
        manifest = json.loads(zf.read("manifest.json"))
        payload = {n: zf.read(n) for n in zf.namelist()
                   if n != "manifest.json"}
    db_path = root / "crafted.db"
    db_path.write_bytes(payload["data/gharbase.db"])
    conn = sqlite3.connect(str(db_path))
    for stmt in (
            "CREATE TABLE sessions (id TEXT)",
            "INSERT INTO sessions VALUES ('old')",
            "CREATE TABLE api_keys (id TEXT, revoked_at REAL)",
            "INSERT INTO api_keys VALUES ('k1', NULL)",
            "CREATE TRIGGER no_delete BEFORE DELETE ON sessions "
            "BEGIN SELECT RAISE(ABORT, 'no'); END"):
        conn.execute(stmt)
    conn.commit()
    conn.close()
    blob = db_path.read_bytes()
    payload["data/gharbase.db"] = blob
    for entry in manifest["files"]:
        if entry["path"] == "data/gharbase.db":
            entry["size"] = len(blob)
            entry["sha256"] = hashlib.sha256(blob).hexdigest()
    manifest["total_bytes"] = sum(e["size"] for e in manifest["files"])
    manifest["database"]["row_counts"] = {
        "users": 1, "sessions": 1, "api_keys": 1}
    manifest["database"]["total_rows"] = 3
    crafted = root / "crafted.zip"
    with zipfile.ZipFile(crafted, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        for name, data in payload.items():
            zf.writestr(name, data)
    return crafted


class M1RestoreVariantTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-t332-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_missing_sessions_tables_app_restore_revokes_keys(self):
        # Audit10 probe A shape: users + api_keys, no
        # sessions/setup_tokens -- used to raise raw
        # OperationalError and leave the key unrevoked.
        archive = _archive(self.root, [
            "CREATE TABLE users (id INTEGER)",
            "INSERT INTO users VALUES (1)",
            "CREATE TABLE api_keys (id TEXT, revoked_at REAL)",
            "INSERT INTO api_keys VALUES ('k1', NULL)",
        ])
        dest = self.root / "restored"
        report = restore_with_session_revoke(archive, dest)
        self.assertEqual(report["api_keys_revoked"], 1)
        conn = sqlite3.connect(str(dest / "gharbase.db"))
        self.assertIsNotNone(conn.execute(
            "SELECT revoked_at FROM api_keys WHERE id='k1'"
        ).fetchone()[0])
        conn.close()

    def test_abort_trigger_refuses_and_removes_destination(self):
        archive = _trigger_archive(self.root)
        dest = self.root / "restored"
        with self.assertRaises(BackupError):
            restore_with_session_revoke(archive, dest)
        self.assertFalse(dest.exists(),
                         "failed restore left destination tree behind")

    def test_abort_trigger_preexisting_empty_dest_emptied(self):
        archive = _trigger_archive(self.root)
        dest = self.root / "restored"
        dest.mkdir()
        with self.assertRaises(BackupError):
            restore_with_session_revoke(archive, dest)
        self.assertTrue(dest.is_dir())
        self.assertEqual(list(dest.iterdir()), [])

    def test_abort_trigger_cli_restore_rc1_no_destination(self):
        archive = _trigger_archive(self.root)
        dest = self.root / "restored"
        with redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()):
            rc = backup_main(["restore", str(archive),
                              "--dest", str(dest)])
        self.assertEqual(rc, 1)
        self.assertFalse(dest.exists())

    def test_abort_trigger_create_backup_refuses_cleanly(self):
        # Same trigger in a live DB: backup creation must refuse
        # as BackupError, never ship an unscrubbed snapshot.
        with self.assertRaises(BackupError):
            _archive(self.root, [
                "CREATE TABLE sessions (id TEXT)",
                "INSERT INTO sessions VALUES ('old')",
                "CREATE TRIGGER no_delete BEFORE DELETE ON sessions "
                "BEGIN SELECT RAISE(ABORT, 'no'); END",
            ])

    @unittest.skipUnless(eb.libsodium_status()["available"],
                         "libsodium not present on this machine")
    def test_abort_trigger_encrypted_restore_no_destination(self):
        plain = _trigger_archive(self.root)
        enc = self.root / "backup.gbenc"
        eb.encrypt_backup_file(plain, enc, "sahi-password-123")
        dest = self.root / "restored"
        with self.assertRaises(BackupError):
            eb.restore_encrypted_backup(enc, dest, "sahi-password-123")
        self.assertFalse(dest.exists())


def _fields(task_id=1, event="ASSIGNED", **over):
    base = {"task_id": task_id, "event": event,
            "date_ist": "2026-12-28", "wave": 42, "attempt": 1,
            "boss": "Muse"}
    if event == "ASSIGNED":
        base.update(role="Tester", brief="Do a checkable thing",
                    category="Auth & security")
    if event in ("DELIVERED", "PASS"):
        base["artifact"] = "wave42/example.md"
    if event in ("REWORK", "REJECT", "BLOCKED", "CORRECTION"):
        base["reason"] = "specific falsifiable reason"
    base.update(over)
    return base


def _seal(specs):
    entries = []
    for fields in specs:
        entries.append(chain.seal(entries, "L", fields))
    return entries


class M2StrictFoldTest(unittest.TestCase):
    def test_pass_without_assigned_refused_everywhere(self):
        entries = _seal([_fields(event="PASS",
                                 category="Auth & security")])
        with self.assertRaises(task_ledger.TaskLedgerError):
            task_ledger.validate_task_ledger(entries)
        with self.assertRaises(strict_ledger.LedgerError):
            strict_ledger.validate_ledger(entries)
        with self.assertRaises(runtime_board.BoardSourceError):
            runtime_board._fold_ledger(entries)
        # Standalone renderers generate nothing from it.
        with self.assertRaises(chain.ChainError):
            tools_board.board_line(entries, [])
        with self.assertRaises(chain.ChainError):
            weekly_report.generate_report(entries, [],
                                          date(2026, 12, 28))

    def test_over_budget_category_refused(self):
        specs = []
        for task_id in range(1, 802):  # Auth & security budget 800
            specs.append(_fields(task_id=task_id, event="ASSIGNED"))
            specs.append(_fields(task_id=task_id, event="PASS"))
        entries = _seal(specs)
        with self.assertRaises(task_ledger.TaskLedgerError):
            task_ledger.validate_task_ledger(entries)

    def test_absurd_fields_refused(self):
        for over in ({"boss": "nobody"},
                     {"wave": 99999},
                     {"attempt": 99999},
                     {"date_ist": "2999-01-01"},
                     {"unknown_field": "x" * 5000},
                     {"category": "Not a category"}):
            entries = _seal([_fields(**over)])
            with self.assertRaises(task_ledger.TaskLedgerError,
                                   msg=str(over)):
                task_ledger.validate_task_ledger(entries)

    def test_legitimate_ledger_still_folds(self):
        entries = _seal([_fields(event="ASSIGNED"),
                         _fields(event="PASS")])
        counts = task_ledger.counts(
            task_ledger.validate_task_ledger(entries))
        self.assertEqual(counts["passed"], 1)
        self.assertEqual(counts["max_wave"], 42)
        self.assertEqual(
            counts["category_passed"]["Auth & security"], 1)


class M3WrappedBase64Test(unittest.TestCase):
    def setUp(self):
        self.key = "sk-" + "A1b2C3d4" * 4
        self.b64 = base64.b64encode(self.key.encode()).decode()

    def _variants(self):
        b64 = self.b64
        return {
            "wrap16": "\n".join(b64[i:i + 16]
                                for i in range(0, len(b64), 16)),
            "group8": " ".join(b64[i:i + 8]
                               for i in range(0, len(b64), 8)),
            "wrap64": "\n".join(b64[i:i + 64]
                                for i in range(0, len(b64), 64)),
            "indented": "  " + "\n  ".join(
                b64[i:i + 16] for i in range(0, len(b64), 16)),
        }

    def test_scanner_catches_wrapped_and_grouped(self):
        for label, text in self._variants().items():
            findings = scanner.scan_text(text, allow_exemptions=False)
            self.assertEqual(
                [f.pattern for f in findings],
                ["base64-openai-style-key"], label)

    def test_board_catches_wrapped_and_grouped(self):
        for label, text in self._variants().items():
            with self.assertRaises(runtime_board.BoardSourceError,
                                   msg=label):
                runtime_board._scan_shapes(text, "ledger.jsonl",
                                           "entry 1")

    def test_prose_and_hash_stay_clean(self):
        prose = ("this that with from they were been have will "
                 "would there their what when your")
        self.assertEqual(
            scanner.scan_text(prose, allow_exemptions=False), [])
        runtime_board._scan_shapes(prose, "ledger.jsonl", "entry 1")
        self.assertEqual(scanner.scan_text(
            "a" * 64, allow_exemptions=False), [])


class M4TransitionAddressTest(unittest.TestCase):
    def test_teredo_and_isatap_refused(self):
        for ip in (
                # Teredo server 127.0.0.1, client 8.8.8.8 (probe C)
                "2001:0:7f00:1:8000:0:f7f7:f7f7",
                # Teredo private client (already held)
                "2001:0:5db8:d822:8000:0:f7f7:f7f7",
                # ISATAP embedded 127.0.0.1 / metadata / public:
                # the whole form is refused, public embedding too.
                "2606:4700:4700::5efe:7f00:1",
                "2606:4700:4700::5efe:a9fe:a9fe",
                "2606:4700:4700::5efe:808:808"):
            self.assertFalse(is_public_ip(ip), ip)
        for ip in ("8.8.8.8", "2001:4860:4860::8888",
                   "64:ff9b::5db8:d822", "2002:5db8:d822::1"):
            self.assertTrue(is_public_ip(ip), ip)

    def test_teredo_isatap_urls_refused(self):
        for url in ("https://[2001:0:7f00:1:8000:0:f7f7:f7f7]/hook",
                    "https://[2606:4700:4700::5efe:7f00:1]/hook"):
            with self.assertRaises(WebhookError, msg=url) as ctx:
                validate_webhook_url(url)
            self.assertEqual(ctx.exception.code,
                             "webhook_blocked_address")


if __name__ == "__main__":
    unittest.main()
