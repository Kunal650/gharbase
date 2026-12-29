"""Audit15 platform Lows L1-L7 (Task 439).

Secret-shaped literals are runtime-constructed (reversed) so this
file itself stays scanner-clean with no exemptions.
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import scanner  # noqa: E402
import ledger  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.backup import BackupError, create_backup  # noqa: E402
from gharbase.backup_copy import _COPY_NAME_RE, copy_backup  # noqa: E402
from gharbase.hooks import HookRegistry  # noqa: E402
from gharbase.proxy import host_allowed  # noqa: E402
from gharbase.webhooks import WebhookError, validate_webhook_url  # noqa: E402
from gharbase_sdk import GharBaseClient  # noqa: E402
from gharbase_sdk.errors import ValidationError  # noqa: E402


def rev(text):
    return text[::-1]


class L1AuxScrubTest(unittest.TestCase):
    def _mkdb(self, path, case_variant=False):
        conn = sqlite3.connect(path)
        sessions = "Sessions" if case_variant else "sessions"
        conn.execute(f"CREATE TABLE {sessions} (id TEXT)")
        conn.execute("CREATE TABLE api_keys (id TEXT)")
        conn.execute("CREATE TABLE mfa_totp (id TEXT)")
        conn.execute("CREATE TABLE setup_tokens (id TEXT)")
        conn.execute("CREATE TABLE notes (id TEXT)")
        for table in (sessions, "api_keys", "mfa_totp",
                      "setup_tokens", "notes"):
            conn.execute(f"INSERT INTO {table} VALUES ('live')")
        conn.commit()
        conn.close()

    def _counts(self, blob):
        with tempfile.NamedTemporaryFile(suffix=".db") as fh:
            fh.write(blob)
            fh.flush()
            conn = sqlite3.connect(fh.name)
            try:
                tables = {name.lower(): name for (name,) in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                return {name: conn.execute(
                    f'SELECT COUNT(*) FROM "{actual}"').fetchone()[0]
                    for name, actual in tables.items()}
            finally:
                conn.close()

    def test_aux_db_scrubbed_whole_credential_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            self._mkdb(data / "gharbase.db")
            self._mkdb(data / "copy.db", case_variant=True)
            out = Path(tmp) / "created.zip"
            manifest = create_backup(data, data / "gharbase.db", out)
            with zipfile.ZipFile(out) as zf:
                aux = self._counts(zf.read("data/copy.db"))
                main = self._counts(zf.read("data/gharbase.db"))
            # Aux: no restore-revocation path, whole set empty.
            for table in ("sessions", "api_keys", "mfa_totp",
                          "setup_tokens"):
                self.assertEqual(aux[table], 0, table)
            self.assertEqual(aux["notes"], 1)
            # Main contract unchanged: session-shaped scrubbed,
            # API keys ship and die at restore revocation.
            self.assertEqual(main["sessions"], 0)
            self.assertEqual(main["api_keys"], 1)
            aux_info = {e["restore_path"]: e
                        for e in manifest["auxiliary_databases"]}
            self.assertEqual(
                aux_info["copy.db"]["row_counts"]["Sessions"], 0)
            # Live DBs untouched.
            self.assertEqual(
                self._counts((data / "copy.db").read_bytes())
                ["sessions"], 1)

    def test_aux_resurrecting_trigger_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            self._mkdb(data / "gharbase.db")
            self._mkdb(data / "copy.db")
            conn = sqlite3.connect(data / "copy.db")
            conn.execute(
                "CREATE TRIGGER resurrect AFTER DELETE ON notes "
                "BEGIN INSERT INTO sessions VALUES ('live'); END")
            conn.commit()
            conn.close()
            with self.assertRaises(BackupError):
                create_backup(data, data / "gharbase.db",
                              Path(tmp) / "created.zip")


class L2ScannerBoardShapesTest(unittest.TestCase):
    SHAPES = {
        "yaml-block-scalar-secret":
            rev("ZZs8pLx2Wmz9kQ7rT  \n| :drowssap") + "\n",
        "basic-auth-credential":
            rev("==gWh8OLpxeymzk9ilcjUjpclXN"
                "d cisaB :noitazirohtuA") + "\n",
        "airtable-token":
            rev("8h7G6f5E4d3C2b1A" + "tap") + "." + "a1" * 32,
        "square-token":
            rev("-pta0qs") + rev("1K0j9I8h7G6f5E4d3C2b1A"),
    }

    def test_scanner_and_board_block_each_shape(self):
        for pattern, text in self.SHAPES.items():
            with self.subTest(pattern=pattern):
                found = [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False)]
                self.assertIn(pattern, found)
                with self.assertRaises(Exception):
                    board_mod._scan_entry_text(
                        {"brief": text}, "ledger.jsonl", "entry x")

    def test_parity_and_prefilters(self):
        self.assertEqual(len(board_mod._SECRET_SHAPES),
                         len(board_mod._SHAPE_PREFILTERS))
        board_patterns = [s.pattern for s in board_mod._SECRET_SHAPES]
        for name in self.SHAPES:
            self.assertIn(dict(scanner._PATTERNS)[name].pattern,
                          board_patterns)

    def test_negatives_stay_clean(self):
        for text in (
                rev("2bob :emanresu\n| :drowssap") + "\n",
                rev("ereh drowssap ruoy  \n| :drowssap") + "\n",
                rev(">46esab< cisaB :noitazirohtuA") + "\n",
                "the patient. " + "a1" * 32):
            self.assertEqual(
                [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False)
                 if f.pattern in self.SHAPES], [], text)


def ledger_entry(seq, task_id, event, **over):
    entry = {"seq": seq, "entry_id": f"L-{seq:06d}",
             "task_id": task_id, "event": event,
             "date_ist": "2026-12-28", "wave": 57, "attempt": 1,
             "boss": "Muse", "role": "Tester",
             "brief": "checkable thing",
             "category": "Tests, fuzzing, security audits",
             "artifact": "wave57/example.md",
             "reason": "specific falsifiable reason"}
    entry.update(over)
    return entry


def seal(rows):
    out, prev = [], "0" * 64
    for row in rows:
        entry = dict(row)
        entry["prev_hash"] = prev
        body = json.dumps(entry, sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False)
        entry["hash"] = hashlib.sha256(body.encode()).hexdigest()
        prev = entry["hash"]
        out.append(entry)
    return out


class L3WaveRegressionTest(unittest.TestCase):
    def test_wave_regression_refused_tools_and_board(self):
        rows = [ledger_entry(1, 9001, "ASSIGNED", wave=57),
                ledger_entry(2, 9001, "PASS", wave=1)]
        with self.assertRaisesRegex(ledger.LedgerError,
                                    "wave .* goes backwards"):
            ledger.fold(rows)
        with self.assertRaises(Exception):
            board_mod._fold_ledger(seal(rows))
        # Cross-task regression refused too (global rule).
        rows = [ledger_entry(1, 9001, "ASSIGNED", wave=57),
                ledger_entry(2, 9002, "ASSIGNED", wave=56)]
        with self.assertRaises(ledger.LedgerError):
            ledger.fold(rows)
        with self.assertRaises(Exception):
            board_mod._fold_ledger(seal(rows))

    def test_wave_regression_refused_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            base = {"task_id": 9001, "date_ist": "2026-12-28",
                    "attempt": 1, "boss": "Muse"}
            ledger.append_entry(path, {
                **base, "event": "ASSIGNED", "wave": 57,
                "role": "Tester", "brief": "checkable thing",
                "category": "Tests, fuzzing, security audits"})
            with self.assertRaisesRegex(ledger.LedgerError,
                                        "wave .* goes backwards"):
                ledger.append_entry(path, {
                    **base, "event": "PASS", "wave": 1,
                    "artifact": "wave57/example.md"})
            self.assertEqual(len(ledger.read_entries(path)), 1)

    def test_shipped_ledger_waves_non_decreasing_and_folds(self):
        entries = ledger.read_entries(
            str(ROOT / "public" / "ledger.jsonl"))
        waves = [e["wave"] for e in entries]
        self.assertEqual(waves, sorted(waves))
        tasks = ledger.validate_ledger(entries)
        self.assertEqual(ledger.counts(tasks)["passed"],
                         board_mod._fold_ledger(entries)["passed"])


class L4HookZombieTest(unittest.TestCase):
    def test_same_hook_never_runs_beside_its_zombie(self):
        release = threading.Event()
        starts = []
        lock = threading.Lock()
        concurrent = [0]
        peak = [0]

        def slow(event):
            with lock:
                starts.append(event["row"]["id"])
                concurrent[0] += 1
                peak[0] = max(peak[0], concurrent[0])
            if event["row"]["id"] == 1:
                release.wait(30)
            with lock:
                concurrent[0] -= 1

        reg = HookRegistry(max_concurrent=4)
        reg.register("slow", slow, timeout=0.15)
        reg.dispatch("notes", "row.created", {"id": 1})
        # Audit18 platform L8: flush() reports False while the
        # timed-out zombie is still alive.
        self.assertFalse(reg.flush(1))
        self.assertEqual(reg.recent_results()[-1]["status"], "timeout")
        # Next event for the same hook: skip-recorded, not run
        # concurrently with the zombie.
        reg.dispatch("notes", "row.created", {"id": 2})
        self.assertFalse(reg.flush(1))
        self.assertEqual(reg.recent_results()[-1]["status"],
                         "skipped_busy")
        self.assertEqual(starts, [1])
        self.assertEqual(peak[0], 1)
        release.set()
        deadline = time.monotonic() + 5
        while reg.stats()["zombie_threads"] and \
                time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(reg.stats()["zombie_threads"], 0)
        # After the zombie returns, later events run normally.
        reg.dispatch("notes", "row.created", {"id": 3})
        self.assertTrue(reg.flush())
        self.assertEqual(reg.recent_results()[-1]["status"], "ok")
        self.assertEqual(starts, [1, 3])


class L5SdkBaseUrlTest(unittest.TestCase):
    def test_python_refuses_nonsense_shapes(self):
        for bad in ("https://example.com:0",
                    "https://exa_mple.com",
                    "https://example.com..",
                    "https:///example.com"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    GharBaseClient(bad)

    def test_python_idn_punycoded_like_js(self):
        client = GharBaseClient("https://münchen.de")
        self.assertEqual(client.base_url,
                         "https://xn--mnchen-3ya.de")
        # Single trailing dot stays accepted in both SDKs.
        self.assertEqual(
            GharBaseClient("https://example.com.").base_url,
            "https://example.com.")


class L6WebhookProxyUrlTest(unittest.TestCase):
    def test_webhook_empty_userinfo_and_ipvfuture_refused(self):
        for bad in ("https://@example.com/x",
                    "https://[v1.fe80::]/x"):
            with self.subTest(bad=bad):
                with self.assertRaises(WebhookError):
                    validate_webhook_url(bad)
        self.assertEqual(
            validate_webhook_url("https://example.com/x").host,
            "example.com")

    def test_proxy_double_dot_host_not_allowed(self):
        self.assertFalse(
            host_allowed("example.com..", ["example.com"]))
        self.assertFalse(
            host_allowed("example.com...", ["example.com"]))
        self.assertTrue(
            host_allowed("example.com.", ["example.com"]))
        self.assertTrue(
            host_allowed("example.com", ["example.com"]))


class L7BackupCopyRetentionTest(unittest.TestCase):
    def test_manual_name_copy_counted_and_pruned(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_dir, dest = Path(tmp) / "src", Path(tmp) / "dest"
            src_dir.mkdir()
            dest.mkdir()
            for i in range(3):
                (dest / f"gharbase-backup-2026122{i}T000000"
                        ".000000Z.zip").write_bytes(b"old")
            src = src_dir / "my-backup.zip"
            src.write_bytes(b"x" * 10)
            report = copy_backup(src, dest, keep=2)
            remaining = sorted(p.name for p in dest.iterdir())
            self.assertEqual(len(remaining), 2, remaining)
            self.assertEqual(len(report["pruned"]), 2)
            dest_name = Path(report["destination"]).name
            self.assertRegex(dest_name, _COPY_NAME_RE)
            self.assertIn(dest_name, remaining)
            self.assertEqual(
                Path(report["destination"]).read_bytes(), b"x" * 10)
            # Re-copy of the same unchanged source: already present.
            again = copy_backup(src, dest, keep=2)
            self.assertTrue(again["already_present"])
            self.assertEqual(again["destination"],
                             report["destination"])

    def test_repeated_manual_copies_stay_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_dir, dest = Path(tmp) / "src", Path(tmp) / "dest"
            src_dir.mkdir()
            for i in range(4):
                src = src_dir / f"manual-{i}.zip"
                src.write_bytes(b"data-%d" % i)
                stamp = 1767000000 + i * 100
                os.utime(src, (stamp, stamp))
                copy_backup(src, dest, keep=2)
            remaining = list(dest.iterdir())
            self.assertEqual(len(remaining), 2, remaining)
            for entry in remaining:
                self.assertRegex(entry.name, _COPY_NAME_RE)


if __name__ == "__main__":
    unittest.main()
