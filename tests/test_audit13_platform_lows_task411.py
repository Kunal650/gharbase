"""Audit13 platform Lows L1-L10 (Task 411, Wave 52, slice-platform).

L1 scanner/board base32, octal escape, quoted-printable,
PGP/ENCRYPTED key headers, age keys. L2 backup odd filenames
skip+record. L3 webhook resolver iteration under deadline,
jitter NaN guard, deadline/limit validation. L4 job exception
surrogate. L5 hooks never-raises hostile keys/events, truncated
row-id copy. L6 list_jobs/list_schedules poisoned text columns.
L7 NaN/zero timing typed refusal, max_done_rows bound. L8 JS SDK
header validation typed, Python clamp_sse_retry NaN/inf clamp.
L9 md_escape www. autolink (both copies). L10 encrypted-backup
patterned-password rejection.

Fake secret shapes are CONSTRUCTED at runtime so this file itself
stays clean when the scanner runs over the repo. No network: the
webhook resolver/transport are faked.
"""
import base64
import math
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import scanner  # noqa: E402
import chain  # noqa: E402
from gharbase import backup as backup_mod  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.encrypted_backup import (  # noqa: E402
    EncryptedBackupError, _check_password_strength)
from gharbase.hooks import HookRegistry  # noqa: E402
from gharbase.jobs import JobError, PersistentJobQueue  # noqa: E402
from gharbase.realtime import EventBus, RealtimeError  # noqa: E402
from gharbase.scheduler import (  # noqa: E402
    PersistentScheduler, SchedulerError)
from gharbase.webhooks import (  # noqa: E402
    WebhookError, WebhookResponse, WebhookService)
from gharbase_sdk.client import clamp_sse_retry  # noqa: E402

KEY = "sk-" + "A1b2C3d4" * 3
KEY_SUFFIX = "A1b2C3d4" * 3
B32 = base64.b32encode(KEY.encode()).decode()
PGP_HEADER = "".join(("-----BEGIN ", "PGP PRIVATE KEY",
                      " BLOCK-----"))
ENC_HEADER = "".join(("-----BEGIN ", "ENCRYPTED PRIVATE KEY",
                      "-----"))
AGE_KEY = "AGE-SECRET-" + "KEY-1" + "Q" * 58


def patterns(text):
    return {f.pattern for f in scanner.scan_text(
        text, allow_exemptions=False)}


def board_blocked(text):
    try:
        board_mod._scan_entry_text(
            {"brief": text}, "ledger.jsonl", "entry 1")
    except Exception:
        return True
    return False


class L1ScannerBoardTest(unittest.TestCase):
    def test_headers_and_age(self):
        self.assertIn("private-key-block", patterns(PGP_HEADER))
        self.assertIn("private-key-block", patterns(ENC_HEADER))
        self.assertIn("age-secret-key", patterns(AGE_KEY))
        self.assertIn("age-secret-key", patterns(AGE_KEY.lower()))
        # Public age recipient is not a secret.
        self.assertEqual(patterns("age1" + "q" * 58), set())
        for text in (PGP_HEADER, ENC_HEADER, AGE_KEY):
            self.assertTrue(board_blocked(text), text[:30])

    def test_base32_plain_grouped_lower(self):
        grouped = " ".join(
            B32[i:i + 8] for i in range(0, len(B32), 8))
        for text in (B32, grouped, B32.lower()):
            self.assertIn("base32-openai-style-key", patterns(text))
            self.assertTrue(board_blocked(text))

    def test_octal_and_quoted_printable(self):
        octal = "\\163k-" + KEY_SUFFIX
        qp = "=73=6B-" + KEY_SUFFIX
        for text in (octal, qp):
            self.assertIn("openai-style-key", patterns(text))
            self.assertTrue(board_blocked(text))

    def test_prose_controls_clean(self):
        for text in (
                "the quick brown fox jumps over the lazy dog again",
                "THIS IS A LONG UPPERCASE SENTENCE WITH MANY WORDS",
                "DEFAULT_MAX_PAYLOAD_BYTES_LIMIT_VALUE = 16777216",
                "x=3D and y=73 and a=b",
                "normal ledger brief about backup work"):
            self.assertEqual(patterns(text), set(), text)
            self.assertFalse(board_blocked(text), text)


class L2BackupOddFilenameTest(unittest.TestCase):
    def _backup(self, td, name, setup):
        data = td / name
        data.mkdir()
        setup(data)
        out = td / (name + ".zip")
        manifest = backup_mod.create_backup(data, None, out)
        # Self-verification already ran; verify again explicitly.
        self.assertEqual(
            backup_mod.verify_backup(out)["file_count"],
            manifest["file_count"])
        return manifest

    def test_case_and_nfc_collisions_skip_record(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            man = self._backup(td, "case", lambda d: (
                (d / "A.txt").write_text("a"),
                (d / "a.txt").write_text("b"),
                (d / "ok.txt").write_text("ok")))
            self.assertEqual(man["file_count"], 2)
            self.assertEqual(man["skipped_unsafe_paths"], ["a.txt"])

            def nfc(d):
                (d / "caf\u00e9.txt").write_text("a")
                (d / "cafe\u0301.txt").write_text("b")
            man = self._backup(td, "nfc", nfc)
            self.assertEqual(man["file_count"], 1)
            self.assertEqual(len(man["skipped_unsafe_paths"]), 1)

            def fvdir(d):
                (d / "Foo").mkdir()
                (d / "Foo" / "x.txt").write_text("x")
                (d / "foo").write_text("f")
            man = self._backup(td, "fvdir", fvdir)
            self.assertEqual(
                [f["path"] for f in man["files"]], ["data/Foo/x.txt"])
            self.assertEqual(man["skipped_unsafe_paths"], ["foo"])

    def test_non_utf8_names_skip_record_not_crash(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)

            def nonutf8(d):
                (d / "ok.txt").write_text("ok")
                fd = os.open(os.fsencode(d) + b"/\xff\xfe.txt",
                             os.O_WRONLY | os.O_CREAT, 0o600)
                os.write(fd, b"hi")
                os.close(fd)
            man = self._backup(td, "nonutf8", nonutf8)
            self.assertEqual(man["file_count"], 1)
            self.assertEqual(
                man["skipped_unsafe_paths"], ["\\xff\\xfe.txt"])

            def fifo(d):
                (d / "ok.txt").write_text("ok")
                os.mkfifo(os.fsencode(d) + b"/\xffpipe")
            man = self._backup(td, "fifo", fifo)
            self.assertEqual(man["file_count"], 1)
            self.assertEqual(
                man["skipped_unsafe_paths"], ["\\xffpipe"])

            def nonutf8dir(d):
                (d / "ok.txt").write_text("ok")
                os.mkdir(os.fsencode(d) + b"/\xffdir")
                fd = os.open(os.fsencode(d) + b"/\xffdir/in.txt",
                             os.O_WRONLY | os.O_CREAT, 0o600)
                os.write(fd, b"hi")
                os.close(fd)
            man = self._backup(td, "nudir", nonutf8dir)
            self.assertEqual(man["file_count"], 1)
            self.assertEqual(
                man["skipped_unsafe_paths"], ["\\xffdir"])


class L3WebhookTest(unittest.TestCase):
    def _service(self, td, name="wh.db", **kw):
        kw.setdefault("server_secret", "s" * 40)
        kw.setdefault("resolver", lambda host: ["8.8.8.8"])
        kw.setdefault(
            "transport", lambda req: WebhookResponse(500, {}))
        return WebhookService(str(Path(td) / name), **kw)

    def test_generator_resolver_iteration_under_deadline(self):
        with tempfile.TemporaryDirectory() as td:
            def gen_resolver(host):
                yield "8.8.8.8"
                time.sleep(3)
                yield "8.8.4.4"
            svc = self._service(
                td, resolver=gen_resolver,
                transport=lambda req: (_ for _ in ()).throw(
                    AssertionError("must not send")),
                attempt_deadline_seconds=0.5,
                deliver_budget_seconds=1.0)
            ep, _secret = svc.create_endpoint(
                "t", "https://hooks.example.com/x")
            svc.enqueue_test(ep["id"])
            started = time.monotonic()
            result = svc.deliver_due(1)
            elapsed = time.monotonic() - started
            svc.close()
            self.assertLess(elapsed, 2.0)
            self.assertEqual(result["attempted"], 1)

    def test_jitter_nan_does_not_wedge(self):
        with tempfile.TemporaryDirectory() as td:
            for label, jitter in (
                    ("nan", lambda d: float("nan")),
                    ("inf", lambda d: float("inf")),
                    ("raise", lambda d: (_ for _ in ()).throw(
                        RuntimeError("boom"))),
                    ("negative", lambda d: -100.0)):
                svc = self._service(
                    td, name=f"wh-{label}.db", jitter=jitter)
                ep, _secret = svc.create_endpoint(
                    "t", "https://hooks.example.com/x")
                svc.enqueue_test(ep["id"])
                result = svc.deliver_due(1)
                deliveries = svc.list_deliveries(ep["id"])
                svc.close()
                self.assertEqual(result["attempted"], 1, label)
                self.assertEqual(
                    deliveries[0]["status"], "pending", label)
                self.assertEqual(deliveries[0]["attempts"], 1, label)
                self.assertIsNotNone(
                    deliveries[0]["next_attempt_at"], label)

    def test_deadline_and_limit_validation(self):
        with tempfile.TemporaryDirectory() as td:
            for kw in ({"attempt_deadline_seconds": float("nan")},
                       {"attempt_deadline_seconds": float("inf")},
                       {"attempt_deadline_seconds": 0},
                       {"attempt_deadline_seconds": "x"},
                       {"deliver_budget_seconds": float("nan")},
                       {"deliver_budget_seconds": -1}):
                with self.assertRaises(WebhookError, msg=str(kw)):
                    self._service(td, name="bad.db", **kw)
            svc = self._service(td)
            for limit in (float("nan"), float("inf"), "1", True):
                with self.assertRaises(WebhookError, msg=repr(limit)):
                    svc.deliver_due(limit)
            svc.close()


class L4L6L7JobsTest(unittest.TestCase):
    def test_surrogate_exception_does_not_wedge_batch(self):
        with tempfile.TemporaryDirectory() as td:
            q = PersistentJobQueue(str(Path(td) / "jobs.db"))
            def boom(payload):
                raise RuntimeError("bad\ud800error")
            q.register("err.surrogate", boom,
                       timeout_seconds=5, max_retries=0)
            q.register("ok.plain", lambda p: {"x": 1},
                       timeout_seconds=5, max_retries=0)
            bad_id = q.enqueue("err.surrogate", {})
            ok_id = q.enqueue("ok.plain", {})
            self.assertEqual(q.process_due(), 2)
            self.assertEqual(q.get(bad_id)["status"], "dead")
            self.assertIn("RuntimeError", q.get(bad_id)["last_error"])
            q.get(bad_id)["last_error"].encode("utf-8")
            self.assertEqual(q.get(ok_id)["status"], "done")
            q.close()

    def test_list_jobs_truncates_poisoned_text(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "jobs.db")
            q = PersistentJobQueue(path)
            q.register("ok.plain", lambda p: 1,
                       timeout_seconds=5, max_retries=0)
            jid = q.enqueue("ok.plain", {})
            q.close()
            conn = sqlite3.connect(path)
            conn.execute(
                "UPDATE jobs SET last_error=?, name=?, status='dead' "
                "WHERE id=?", ("E" * 200000, "N" * 200000, jid))
            conn.commit()
            conn.close()
            q = PersistentJobQueue(path)
            rows = q.list_jobs(1)
            self.assertLessEqual(len(rows[0]["name"]), 128)
            self.assertLessEqual(len(rows[0]["last_error"]), 500)
            dead = q.dead_letter(1)
            self.assertLessEqual(len(dead[0]["name"]), 128)
            self.assertLessEqual(len(dead[0]["last_error"]), 500)
            q.close()

    def test_timing_and_retention_bounds(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(JobError):
                PersistentJobQueue(
                    str(Path(td) / "a.db"), max_done_rows=10 ** 30)
            q = PersistentJobQueue(str(Path(td) / "jobs.db"))
            for poll in (float("nan"), float("inf"), 0, -1, "x",
                         True):
                with self.assertRaises(JobError, msg=repr(poll)):
                    q.start_worker(poll_seconds=poll)
            self.assertIsNone(q._worker)
            for timeout in (float("nan"), float("inf"), -1, "x"):
                with self.assertRaises(JobError, msg=repr(timeout)):
                    q.stop_worker(timeout=timeout)
            q.start_worker(poll_seconds=0.01)
            q.stop_worker(timeout=2)
            q.close()


class L5HooksTest(unittest.TestCase):
    def test_hostile_key_and_event_never_raise(self):
        reg = HookRegistry()
        seen = []
        reg.register("h1", lambda ev: seen.append(ev), timeout=1)

        class BadKey:
            def __str__(self):
                raise RuntimeError("boom-str")
            def __hash__(self):
                return 1

        class BadEq:
            def __eq__(self, other):
                raise RuntimeError("boom-eq")
            def __hash__(self):
                return 2

        result = reg.dispatch(
            "items", "row.created", {BadKey(): "v", "id": 1})
        self.assertIsInstance(result, list)
        self.assertEqual(
            reg.dispatch("items", BadEq(), {"id": 1}), [])
        self.assertTrue(reg.flush(2))

    def test_truncated_row_id_is_copied(self):
        reg = HookRegistry()
        seen = []
        reg.register("h1", lambda ev: seen.append(ev), timeout=1)
        row = {"id": [1, 2], "v": "x" * 70000}
        reg.dispatch("items", "row.created", row)
        row["id"].append(99)
        self.assertTrue(reg.flush(2))
        self.assertEqual(seen[0]["row"], {"id": [1, 2]})
        self.assertTrue(seen[0]["row_truncated"])


class L6L7SchedulerRealtimeTest(unittest.TestCase):
    def test_list_schedules_truncates_poisoned_text(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "jobs.db")
            q = PersistentJobQueue(path)
            q.register("ok.plain", lambda p: 1,
                       timeout_seconds=5, max_retries=0)
            sched = PersistentScheduler(q)
            sched.add_interval("s1", "ok.plain", 60)
            conn = sqlite3.connect(path)
            conn.execute(
                "UPDATE schedules SET next_run=?, last_fired=? "
                "WHERE name='s1'", ("9" * 200000, "L" * 200000))
            conn.commit()
            conn.close()
            rows = sched.list_schedules()
            self.assertLessEqual(len(rows[0]["next_run"]), 64)
            self.assertLessEqual(len(rows[0]["last_fired"]), 64)
            self.assertTrue(rows[0]["invalid"])
            q.close()

    def test_scheduler_timing_validation(self):
        with tempfile.TemporaryDirectory() as td:
            q = PersistentJobQueue(str(Path(td) / "jobs.db"))
            sched = PersistentScheduler(q)
            for tick in (float("nan"), float("inf"), 0, -1, "x"):
                with self.assertRaises(
                        SchedulerError, msg=repr(tick)):
                    sched.start(tick_seconds=tick)
            self.assertIsNone(sched._thread)
            for timeout in (float("nan"), float("inf"), -1):
                with self.assertRaises(
                        SchedulerError, msg=repr(timeout)):
                    sched.stop(timeout=timeout)
            sched.start(tick_seconds=0.01)
            sched.stop(timeout=2)
            q.close()

    def test_realtime_timing_validation(self):
        bus = EventBus()
        sub = bus.subscribe("items")
        for timeout in (float("nan"), float("inf"), -1, "x", True):
            with self.assertRaises(RealtimeError, msg=repr(timeout)):
                sub.get(timeout=timeout)
        for heartbeat in (float("nan"), float("inf"), 0, -1, "x"):
            # Eager refusal at call time, not first next().
            with self.assertRaises(
                    RealtimeError, msg=repr(heartbeat)):
                sub.stream(heartbeat_seconds=heartbeat)
        with self.assertRaises(RealtimeError):
            sub.stream(heartbeat_seconds=1,
                       reauthorize=lambda: True,
                       reauthorize_seconds=float("nan"))
        sub.close()


class L8SdkTest(unittest.TestCase):
    def test_python_clamp_sse_retry_never_raw(self):
        self.assertEqual(clamp_sse_retry(float("nan")), 250)
        self.assertEqual(clamp_sse_retry(float("inf")), 250)
        self.assertEqual(clamp_sse_retry(float("-inf")), 250)
        self.assertEqual(clamp_sse_retry("x"), 250)
        self.assertEqual(clamp_sse_retry(None), 250)
        self.assertEqual(clamp_sse_retry(10 ** 30), 30000)
        self.assertEqual(clamp_sse_retry(1000), 1000)
        self.assertTrue(math.isfinite(clamp_sse_retry(float("nan"))))

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_js_header_validation_typed(self):
        script = """
import { GharBaseClient, ValidationError } from %r;
const bad = [
  { " authorization": "x" }, { "authorization ": "x" },
  { "x-csrf-token ": "x" }, { "Bad Header": "x" },
  { "X-Test": "a\\r\\nInjected: 1" }, { "X-Test": 42 },
  { "": "x" }, { "X-Test": "snowman \\u2603" },
];
for (const headers of bad) {
  try {
    new GharBaseClient({ baseUrl: "https://example.com", headers });
    console.log("ACCEPTED", JSON.stringify(headers));
    process.exit(1);
  } catch (e) {
    if (!(e instanceof ValidationError)) {
      console.log("RAW", e.name, e.message); process.exit(1);
    }
    console.log("typed", e.code);
  }
}
const ok = new GharBaseClient({
  baseUrl: "https://example.com",
  headers: { "X-Trace": "t-1", "X-App": "dukaan" } });
console.log("ok");
""" % (str(ROOT / "sdk" / "js" / "src" / "index.js"),)
        with tempfile.TemporaryDirectory() as td:
            script_path = Path(td) / "check.mjs"
            script_path.write_text(script)
            proc = subprocess.run(
                ["node", str(script_path)],
                capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("ok", proc.stdout)
        self.assertIn("forbidden_header", proc.stdout)
        self.assertIn("invalid_headers", proc.stdout)


class L9MdEscapeTest(unittest.TestCase):
    def test_www_autolink_broken_both_copies(self):
        for text in ("see www.evil-example.com/x and example.com",
                     "WWW.Example.COM/x",
                     "awww.example.com"):
            for escape in (chain.md_escape, board_mod._md_escape):
                out = escape(text)
                self.assertIn("www\\.", out.lower())
                self.assertNotIn("www.", out.lower().replace(
                    "www\\.", ""))
        # Copies stay byte-identical in behaviour.
        for text in ("a|b", "https://example.com", "www.x.co",
                     "line1\nline2", None):
            self.assertEqual(
                chain.md_escape(text), board_mod._md_escape(text))


class L10PatternedPasswordTest(unittest.TestCase):
    def test_patterned_rejected(self):
        for pw in ("abcdabcdabcd", "1234567890123", "abcdefghijkl",
                   "".join(str(d) for d in range(9, -1, -1)) + "98", "asdfghjkl123", "abc123abc123",
                   "passwordpassword", "abcd abcd abcd",
                   "zxcvbnm12345", "acegikmoqsuw"):
            with self.assertRaises(
                    EncryptedBackupError, msg=pw):
                _check_password_strength(pw)

    def test_passphrases_still_accepted(self):
        for pw in ("sahi-password-123",
                   "correct horse battery staple",
                   "mera-lamba-passphrase-42",
                   "correct-password-1"):
            _check_password_strength(pw)  # no raise


if __name__ == "__main__":
    unittest.main()
