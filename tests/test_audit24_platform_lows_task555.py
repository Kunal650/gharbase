"""Audit24 platform Lows L1-L6 (Task 555, platform slice).

Fake data/temp dirs only. Mediums are the parallel Task 551
branch, not covered here. Go/Dart/PHP/Ruby runtimes are not
available on this machine, so L6 is code-evidence + the
vectors added to each SDK's own suite (CI runs them).
"""

import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import chain  # noqa: E402
import ledger  # noqa: E402
from gharbase.backup import (  # noqa: E402
    create_backup, is_runtime_restore_path,
    is_secret_restore_path, restore_backup, verify_backup)
from gharbase.board import _md_escape  # noqa: E402
from gharbase.jobs import PersistentJobQueue  # noqa: E402
from gharbase.scheduler import PersistentScheduler  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookError, validate_webhook_url)

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)


class L1BackupSecretFilesTest(unittest.TestCase):
    SECRET_FILES = [
        ".pypirc",
        ".config/gcloud/application_default_credentials.json",
        ".azure/accessTokens.json", ".kube/config",
        "sub/.kube/config", ".gnupg/secring.gpg",
        ".vault-token", ".composer/auth.json",
        ".gem/credentials", ".cargo/credentials.toml",
        ".m2/settings.xml", ".config/gh/hosts.yml",
        "wallet.dat", "seed.txt", "recovery-codes.txt",
        ".authinfo", "logins.json", "key4.db", "Login Data",
        "wg0.conf", "id_xmss", "private_key", "key.der",
        "AuthKey_ABC123.p8", "krb5.keytab", "secrets.yaml",
        "credentials.yaml", "production.env",
        "sub/production.env",
        # Editor copies classify by core.
        "config.json.old", "config.json.swp", "key.pem.old",
        "id_rsa.old", "id_rsa.txt", "sub/.kube/config.bak",
        ".kube.bak/config", "production.env.old",
    ]
    RUNTIME_FILES = [
        "email.db.bak", "webhooks.db.bak", "rate.db.bak",
        "outbox.bak/x.eml", "reports.bak/report.txt",
        "sub/email.db.old",
    ]
    # Audit30 L1 supersedes: .aws/config is secret now.
    LEGIT_FILES = [
        "notes.txt", "id_rsa.pub", 
        "config.example.json",  # Audit33 L1: credentials.txt now secret
        "keep/notes.txt.bak", "other/config",
        "other/settings.xml", "other/hosts.yml",
        "app.example.env", "notes.old", "cert.der",
    ]

    def test_classifiers_both_sides(self):
        for path in self.SECRET_FILES:
            self.assertTrue(is_secret_restore_path(path), path)
        for path in self.RUNTIME_FILES:
            self.assertTrue(is_runtime_restore_path(path), path)
        for path in self.LEGIT_FILES:
            self.assertFalse(is_secret_restore_path(path), path)
            self.assertFalse(is_runtime_restore_path(path), path)

    def test_backup_excludes_secret_and_runtime_legit_kept(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            data = td / "data"
            data.mkdir()
            db = data / "gharbase.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE users(id INTEGER)")
            conn.commit()
            conn.close()
            everything = (self.SECRET_FILES + self.RUNTIME_FILES
                          + self.LEGIT_FILES)
            for i, rel in enumerate(everything):
                path = data / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"MARKER{i:02d}PLACEHOLDER")
            out = td / "b.zip"
            manifest = create_backup(data, db, out)
            paths = {f["restore_path"] for f in manifest["files"]}
            with zipfile.ZipFile(out) as zf:
                blob = b"".join(zf.read(n) for n in zf.namelist())
            held = self.SECRET_FILES + self.RUNTIME_FILES
            for i, rel in enumerate(held):
                self.assertNotIn(rel, paths, rel)
                self.assertNotIn(
                    f"MARKER{i:02d}PLACEHOLDER".encode(), blob, rel)
            offset = len(held)
            for i, rel in enumerate(self.LEGIT_FILES):
                self.assertIn(rel, paths, rel)
                self.assertIn(
                    f"MARKER{offset + i:02d}PLACEHOLDER".encode(),
                    blob, rel)
            verify_backup(out)
            dest = td / "dest"
            restore_backup(out, dest)
            for rel in held:
                self.assertFalse((dest / rel).exists(), rel)
            for rel in self.LEGIT_FILES:
                self.assertTrue((dest / rel).exists(), rel)
            # include_secrets=True is the explicit opt-in for
            # secrets, but runtime copies never ship.
            out2 = td / "b2.zip"
            manifest2 = create_backup(
                data, db, out2, include_secrets=True)
            paths2 = {f["restore_path"]
                      for f in manifest2["files"]}
            self.assertIn("wallet.dat", paths2)
            for rel in self.RUNTIME_FILES:
                self.assertNotIn(rel, paths2, rel)


class L2SchedulerEnabledTest(unittest.TestCase):
    def test_poisoned_enabled_lists_honest_and_never_fires(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            queue = PersistentJobQueue(str(root / "jobs.db"))
            self.addCleanup(queue.close)
            ran = []
            queue.register("noop", lambda payload: ran.append(payload))
            sched = PersistentScheduler(queue)
            past = datetime.now(timezone.utc) - timedelta(hours=1)
            for name in ("two", "minus", "text", "healthy"):
                sched.add_interval(name, "noop", 60, {"x": 1},
                                   start_at=past)
            conn = sqlite3.connect(str(root / "jobs.db"))
            conn.execute("UPDATE schedules SET enabled=2 "
                         "WHERE name='two'")
            conn.execute("UPDATE schedules SET enabled=-1 "
                         "WHERE name='minus'")
            conn.execute("UPDATE schedules SET enabled='yes' "
                         "WHERE name='text'")
            conn.commit()
            conn.close()
            rows = {r["name"]: r for r in sched.list_schedules()}
            for name in ("two", "minus", "text"):
                self.assertFalse(rows[name]["enabled"], name)
                self.assertTrue(rows[name]["invalid"], name)
            self.assertTrue(rows["healthy"]["enabled"])
            self.assertFalse(rows["healthy"]["invalid"])
            fired = sched.tick(datetime.now(timezone.utc))
            self.assertEqual(len(fired), 1)  # healthy only


def _tracker_data(days, events):
    return {"kind": "gharbase-pilot-tracker",
            "pilot_code": "PILOT-1", "started_on": "2026-12-01",
            "days": days, "events": events}


def _day(date, **over):
    day = {"date": date, "used": True,
           "parallel_register": True, "help_needed": False}
    day.update(over)
    return day


class L3PilotTrackerTest(unittest.TestCase):
    def test_duplicate_days_and_string_false_refuse(self):
        dup = _tracker_data([_day("2026-12-02")] * 14, [
            {"date": "2026-12-02", "kind": "restore-demo",
             "ok": "false"}])
        with self.assertRaises(tracker.TrackerError):
            tracker.verdict(dup)
        string_ok = _tracker_data(
            [_day(f"2026-12-{d:02d}") for d in range(2, 16)],
            [{"date": "2026-12-02", "kind": "restore-demo",
              "ok": "false"}])
        with self.assertRaises(tracker.TrackerError):
            tracker.verdict(string_ok)

    def test_poisoned_schema_typed_refusal(self):
        bad_shapes = [
            _tracker_data("x", []),
            _tracker_data([], "x"),
            _tracker_data([{"date": "2026-12-02"}], []),
            _tracker_data([], [{"date": "2026-12-02",
                                "kind": "restore-demo"}]),
            _tracker_data([], [{"date": "2026-12-02",
                                "kind": "naam-phone", "ok": True}]),
            _tracker_data([_day("2026-12-02", used=1)], []),
            _tracker_data([_day("2026-13-02")], []),
            _tracker_data([_day("02-12-2026")], []),
            {**_tracker_data([], []), "phone": "x"},
            "not-a-dict",
            None,
        ]
        for shape in bad_shapes:
            with self.assertRaises(tracker.TrackerError, msg=repr(shape)):
                tracker.verdict(shape)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "tracker.json"
            path.write_text(json.dumps(
                _tracker_data("x", [])), "utf-8")
            with self.assertRaises(tracker.TrackerError):
                tracker._load(path)

    def test_legit_tracker_still_safal_and_strict_writes(self):
        days = [_day(f"2026-12-{d:02d}") for d in range(2, 16)]
        events = [{"date": "2026-12-15", "kind": kind, "ok": True}
                  for kind in ("restore-demo", "export-demo",
                               "feedback")]
        verdict = tracker.verdict(_tracker_data(days, events))
        self.assertEqual(verdict["verdict"], "safal")
        self.assertEqual(verdict["days"], 14)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "tracker.json"
            tracker.init_tracker(path, "PILOT-1")
            # Audit26 L4: started_on before the logged day.
            import json as _json
            _data = _json.loads(path.read_text("utf-8"))
            _data["started_on"] = "2026-12-01"
            path.write_text(_json.dumps(_data), "utf-8")
            with self.assertRaises(tracker.TrackerError):
                tracker.add_day(path, "false", True, False,
                                "2026-12-02")
            with self.assertRaises(tracker.TrackerError):
                tracker.add_event(path, "feedback", "false")
            tracker.add_day(path, True, True, False, "2026-12-02")
            tracker.add_event(path, "feedback", True)


class L4MarkdownEscapeTest(unittest.TestCase):
    SAMPLES = [
        "a\x1b[31mRED\x1b[0m",
        "x\u061cy",
        "a\U000e0041\U000e0042b",
        "a\u00adb", "a\ufe0fb", "a\u3164b",
        "a\x00\x07\x08\x0b\x0c\x7f\x85b",
        "a\u034fb", "a\U000e0100b",
    ]

    def test_controls_invisibles_stripped_both_escapers(self):
        for sample in self.SAMPLES:
            for out in (chain.md_escape(sample),
                        chain.md_code_escape(sample),
                        _md_escape(sample)):
                for ch in sample:
                    if ord(ch) < 0x20 or ord(ch) > 0x7E:
                        self.assertNotIn(ch, out, repr(sample))
            self.assertEqual(chain.md_escape(sample),
                             _md_escape(sample))

    def test_math_delimiters_escaped(self):
        self.assertEqual(chain.md_escape("$$x$$ $y$"),
                         "\\$\\$x\\$\\$ \\$y\\$")
        self.assertEqual(chain.md_code_escape("$$x$$ $y$"),
                         "\\$\\$x\\$\\$ \\$y\\$")
        self.assertEqual(_md_escape("$$x$$"), "\\$\\$x\\$\\$")
        self.assertEqual(chain.md_escape("a|b"), "a\\|b")

    def test_ledger_refuses_ansi_tag_control_brief(self):
        def fields(brief):
            return {"task_id": 1, "event": "ASSIGNED",
                    "date_ist": "2026-12-27", "wave": 2,
                    "attempt": 1, "boss": "Muse",
                    "role": "Tester", "brief": brief,
                    "category": "Tests, fuzzing, security audits"}
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "ledger.jsonl")
            for brief in ("a\x1b[31mRED", "a\U000e0041b",
                          "a\x00b", "a\u061cb"):
                with self.assertRaises(ledger.LedgerError,
                                       msg=repr(brief)):
                    ledger.append_entry(path, fields(brief))
            entry = ledger.append_entry(
                path, fields("math $$x$$ stays literal"))
            self.assertEqual(
                chain.md_escape(entry["brief"]),
                "math \\$\\$x\\$\\$ stays literal")


class L5WebhookSuffixTest(unittest.TestCase):
    def test_special_use_suffixes_refused_at_config(self):
        for host in ("host.home.arpa", "host.alt",
                     "host.localdomain", "x.consul", "x.docker",
                     "home.arpa", "a.b.home.arpa"):
            with self.assertRaises(WebhookError, msg=host) as ctx:
                validate_webhook_url(f"https://{host}/hook")
            self.assertEqual(ctx.exception.code,
                             "webhook_blocked_address", host)

    def test_legit_hosts_still_accepted(self):
        for host in ("hooks.example.com", "example.com",
                     "alt.example.com", "consul.example.com",
                     "home.arpa.example.com"):
            parsed = validate_webhook_url(f"https://{host}/hook")
            self.assertEqual(parsed.host, host)


class L6SdkParityCodeEvidenceTest(unittest.TestCase):
    """Runtimes unavailable here; code + suite vectors only."""

    def _read(self, rel):
        return (ROOT / rel).read_text("utf-8")

    def test_underscore_host_refused_all_four(self):
        self.assertIn('strings.Contains(label, "_")',
                      self._read("sdk/go/client.go"))
        self.assertIn("label.contains('_')",
                      self._read("sdk/dart/lib/src/client.dart"))
        self.assertIn("strpos($label, '_')",
                      self._read("sdk/php/src/GharBaseClient.php"))
        self.assertIn('label.include?("_")',
                      self._read("sdk/ruby/lib/gharbase/client.rb"))

    def test_empty_userinfo_and_ruby_port_zero(self):
        self.assertIn("authority.contains('@')",
                      self._read("sdk/dart/lib/src/client.dart"))
        ruby = self._read("sdk/ruby/lib/gharbase/client.rb")
        self.assertIn("unless uri.userinfo.nil?", ruby)
        self.assertIn("(1..65_535).cover?(port)", ruby)

    def test_parity_vectors_in_each_sdk_suite(self):
        for rel in ("sdk/go/gharbase_test.go",
                    "sdk/dart/test/gharbase_test.dart",
                    "sdk/php/tests/gharbase_test.php",
                    "sdk/ruby/test/gharbase_test.rb"):
            src = self._read(rel)
            for vector in ("https://bad_host.example.com",
                           "https://@example.com",
                           "https://example.com:0"):
                self.assertIn(vector, src, f"{rel} {vector}")


if __name__ == "__main__":
    unittest.main()
