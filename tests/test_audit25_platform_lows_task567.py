"""Audit25 platform Lows L1-L8 (Task 567, platform slice).

Fake data/temp dirs only. Mediums are the parallel Task 563
branch, not covered here. L3 (webhook unknown keys) was
already fixed by fuzz round 39 (Task 556) in canonical --
verified here, not double-fixed. Go/Dart/PHP/Ruby runtimes
are not available on this machine, so L7 for those SDKs is
code-evidence + vectors in each SDK's own suite (CI runs
them); JS/Python run live here.
"""

import base64
import hashlib
import importlib.util
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import chain  # noqa: E402
import scanner  # noqa: E402
from gharbase.backup import (  # noqa: E402
    create_backup, is_secret_restore_path, restore_backup,
    verify_backup)
from gharbase.board import _md_escape  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookError, validate_webhook_url)
from gharbase_sdk.client import _parse_base_url  # noqa: E402
from gharbase_sdk.errors import ValidationError as PyValidationError  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker567", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)


class L1BackupSecretFilesTest(unittest.TestCase):
    SECRET_FILES = [
        ".bash_history", ".zsh_history", ".mysql_history",
        ".psql_history", ".python_history", ".curlrc",
        ".yarnrc.yml", ".terraformrc",
        ".config/fish/fish_variables",
        ".password-store/email.gpg",
        ".local/share/keyrings/login.keyring",
        "login.keychain-db", "export.1pux",
        "bitwarden_export_20240101.json", "signify.sec",
        "secret.gpg", "Cookies", "Web Data", "History",
        ".aws/sso/cache/token.json",
        ".azure/msal_token_cache.json",
        ".config/gcloud/access_tokens.db",
        ".electrum/wallets/default_wallet",
        "UTC--2024-01-01T00-00-00.0Z--abc123",
        "mnemonic.txt", "seed_phrase.txt", "my.wallet",
        ".age/keys.txt", "krb5cc_1000",
        # Nested + editor copies classify by core.
        "sub/.bash_history", ".bash_history.bak",
        "sub/secret.gpg.old",
    ]
    # Audit30 L1 supersedes: .aws/config is secret now.
    LEGIT_FILES = [
        "notes.txt", "id_rsa.pub", 
        "token.json", "config.example.json",  # Audit33 L1: keys.txt now secret
    ]

    def test_classifiers_both_sides(self):
        for path in self.SECRET_FILES:
            self.assertTrue(is_secret_restore_path(path), path)
        for path in self.LEGIT_FILES:
            self.assertFalse(is_secret_restore_path(path), path)

    def test_backup_excludes_secret_legit_kept(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            data = td / "data"
            data.mkdir()
            db = data / "gharbase.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE users(id INTEGER)")
            conn.commit()
            conn.close()
            everything = self.SECRET_FILES + self.LEGIT_FILES
            for i, rel in enumerate(everything):
                path = data / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"MARKER{i:02d}PLACEHOLDER")
            out = td / "b.zip"
            manifest = create_backup(data, db, out)
            paths = {f["restore_path"] for f in manifest["files"]}
            with zipfile.ZipFile(out) as zf:
                blob = b"".join(zf.read(n) for n in zf.namelist())
            for i, rel in enumerate(self.SECRET_FILES):
                self.assertNotIn(rel, paths, rel)
                self.assertNotIn(
                    f"MARKER{i:02d}PLACEHOLDER".encode(), blob, rel)
            offset = len(self.SECRET_FILES)
            for i, rel in enumerate(self.LEGIT_FILES):
                self.assertIn(rel, paths, rel)
                self.assertIn(
                    f"MARKER{offset + i:02d}PLACEHOLDER".encode(),
                    blob, rel)
            verify_backup(out)
            dest = td / "dest"
            restore_backup(out, dest)
            for rel in self.SECRET_FILES:
                self.assertFalse((dest / rel).exists(), rel)
            for rel in self.LEGIT_FILES:
                self.assertTrue((dest / rel).exists(), rel)


class L2WebhookSuffixTest(unittest.TestCase):
    def test_special_use_suffixes_and_numeric_tld_refuse(self):
        for host in ("host.private", "host.arpa",
                     "host.in-addr.arpa", "host.exit", "host.i2p",
                     "host.bit", "host.eth", "host.crypto",
                     "host.wallet", "host.zil", "host.dyn",
                     "host.free", "example.123"):
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url(f"https://{host}/hook")

    def test_legit_hosts_still_accepted(self):
        for host in ("hooks.example.com", "123.example.com",
                     "example.co.in"):
            parsed = validate_webhook_url(f"https://{host}/hook")
            self.assertEqual(parsed.host, host)


class L3WebhookUnknownKeysAlreadyFixedTest(unittest.TestCase):
    def test_fuzz39_refusal_present_in_canonical(self):
        # Task 556 already landed: create + PATCH both refuse
        # unknown keys. Guard against regression/double-fix.
        app_src = (ROOT / "gharbase" / "app.py").read_text("utf-8")
        self.assertGreaterEqual(
            app_src.count("Fuzz round 39 (Task 556)"), 2)
        self.assertIn(
            '{"name", "url", "events", "tables", "fields",\n'
            '                     "enabled", "admin_password"}',
            app_src)


@unittest.skipUnless(shutil.which("node"), "node not available")
class L4JsSdkOptionsTest(unittest.TestCase):
    def _run_js(self, script):
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_unknown_options_and_secret_cap_refuse(self):
        out = self._run_js("""
import { GharBaseClient } from "./sdk/js/src/index.js";
const cases = [
  { baseURL: "https://example.com" },
  { baseUrl: "https://example.com", api_key: "fake" },
  { baseUrl: "https://example.com", timeout: 1 },
  { baseUrl: "https://example.com",
    apiKey: "x".repeat(100000) },
  { baseUrl: "https://example.com",
    token: "x".repeat(4097) },
  null, [],
];
const refused = cases.map((opts) => {
  try { new GharBaseClient(opts); return null; }
  catch (e) { return e.code; }
});
const ok = new GharBaseClient({
  baseUrl: "https://example.com", apiKey: "fake-key" });
console.log(JSON.stringify(
  { refused, okBase: ok.baseUrl, hasApiKey: ok.hasApiKey }));
""")
        self.assertEqual(out["refused"], ["invalid_option"] * 7)
        self.assertEqual(out["okBase"], "https://example.com")
        self.assertTrue(out["hasApiKey"])


def _tracker_data(days, events=None, started="2026-12-01"):
    if events is None:
        events = [{"date": days[-1], "kind": kind, "ok": True}
                  for kind in ("restore-demo", "export-demo",
                               "feedback")]
    return {"kind": "gharbase-pilot-tracker",
            "pilot_code": "PILOT-1", "started_on": started,
            "days": [{"date": d, "used": True,
                      "parallel_register": True,
                      "help_needed": False} for d in days],
            "events": events}


class L5PilotTrackerSpanTest(unittest.TestCase):
    def test_year_spread_and_future_never_safal(self):
        spread = _tracker_data(
            [f"{2016 + i}-01-01" for i in range(14)],
            started="2016-01-01")
        v = tracker.verdict(spread, today="2029-06-01")
        self.assertNotEqual(v["verdict"], "safal")
        self.assertFalse(v["checks"]["din_14_se_30"])
        future = _tracker_data(
            [f"2999-01-{i + 1:02d}" for i in range(14)],
            started="2999-01-01")
        v = tracker.verdict(future, today="2026-12-30")
        self.assertNotEqual(v["verdict"], "safal")
        self.assertFalse(v["checks"]["restore_dikhaya"])

    def test_span_boundary_and_legit_safal(self):
        legit = _tracker_data(
            [f"2026-12-{i + 2:02d}" for i in range(14)])
        self.assertEqual(
            tracker.verdict(legit, today="2026-12-30")["verdict"],
            "safal")
        # 14 days inside exactly 30 calendar days but sparse
        # (16-day early gap): beech-ka since Task 699 density.
        span30 = _tracker_data(
            ["2026-12-01"]
            + [f"2026-12-{i:02d}" for i in range(18, 31)])
        self.assertEqual(
            tracker.verdict(span30, today="2026-12-30")["verdict"],
            "beech-ka")
        # 31 calendar days: not safal.
        span31 = _tracker_data(
            ["2026-11-30"]
            + [f"2026-12-{i:02d}" for i in range(18, 31)],
            started="2026-11-30")
        self.assertNotEqual(
            tracker.verdict(span31, today="2026-12-30")["verdict"],
            "safal")

    def test_add_day_future_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "tracker.json"
            tracker.init_tracker(path, "PILOT-1")
            tomorrow = (date.today()
                        + timedelta(days=1)).isoformat()
            with self.assertRaises(tracker.TrackerError):
                tracker.add_day(path, True, True, False, tomorrow)
            tracker.add_day(path, True, True, False,
                            date.today().isoformat())


class L6MarkdownInvisibleTest(unittest.TestCase):
    def test_next_invisible_and_separators_gone(self):
        for cp in (0x2061, 0x2063, 0x180E, 0x115F, 0xFFA0,
                   0x2028, 0x2029):
            ch = chr(cp)
            for out in (chain.md_escape(f"a{ch}---"),
                        chain.md_code_escape(f"a{ch}b"),
                        _md_escape(f"a{ch}---")):
                self.assertNotIn(ch, out, hex(cp))
        # Separator + heading cannot inject a heading line.
        self.assertIn("\\#", chain.md_escape("a\u2028# heading"))
        self.assertIn("\\#", _md_escape("a\u2029# heading"))


class L7SdkParityTest(unittest.TestCase):
    def test_python_numeric_tld(self):
        for bad in ("https://example.123",
                    "https://999.999.999.999",
                    "https://example.com.."):
            with self.assertRaises(PyValidationError, msg=bad):
                _parse_base_url(bad)
        for good in ("https://123.example.com",
                     "http://127.0.0.1:8765",
                     "https://example.com."):
            _parse_base_url(good)

    def test_other_sdks_code_evidence(self):
        # No Go/Dart/PHP/Ruby runtimes here: assert the refusal
        # shapes exist in code + vectors in each SDK suite.
        go = (ROOT / "sdk/go/client.go").read_text("utf-8")
        self.assertIn('strings.ContainsAny(raw, "?#\\\\")', go)
        self.assertIn("Audit25 platform L7", go)
        dart = (ROOT / "sdk/dart/lib/src/client.dart").read_text(
            "utf-8")
        self.assertIn(r"raw.contains(r'\')", dart)
        self.assertIn("Audit25 platform L7", dart)
        php = (ROOT / "sdk/php/src/GharBaseClient.php").read_text(
            "utf-8")
        self.assertIn("strpos($raw, '\\\\')", php)
        self.assertNotIn("$dns = rtrim($host", php)
        self.assertIn("Audit25 platform L7", php)
        ruby = (ROOT / "sdk/ruby/lib/gharbase/client.rb").read_text(
            "utf-8")
        self.assertIn("Audit25 platform L7", ruby)
        for suite in ("sdk/go/gharbase_test.go",
                      "sdk/dart/test/gharbase_test.dart",
                      "sdk/php/tests/gharbase_test.php",
                      "sdk/ruby/test/gharbase_test.rb"):
            text = (ROOT / suite).read_text("utf-8")
            self.assertIn("example.123", text, suite)
            self.assertIn("example.com..", text, suite)


class L8ScannerBudgetTest(unittest.TestCase):
    def test_grouped_bulk_budget_fails_closed_fast(self):
        for unit in ("QUJD ", "a1b2 "):
            text = (unit * 16 + "\n") * 16000
            started = time.monotonic()
            findings = scanner.scan_text(text)
            elapsed = time.monotonic() - started
            self.assertIn("encoded-scan-budget",
                          [f.pattern for f in findings], unit)
            # Was ~10-12.5s on the probe VM; generous bound.
            self.assertLess(elapsed, 5.0, unit)

    def test_distinct_grouped_bulk_budget_finding(self):
        lines = []
        for i in range(4000):
            blob = base64.b64encode(
                hashlib.sha256(str(i).encode()).digest()
                * 3).decode()
            lines.append(" ".join(
                blob[j:j + 4] for j in range(0, 64, 4)))
        findings = scanner.scan_text("\n".join(lines))
        self.assertIn("encoded-scan-budget",
                      [f.pattern for f in findings])

    def test_small_grouped_secret_still_detected_no_budget(self):
        secret = base64.b64encode(
            b"pass" + b"word=Sentinel9xQ7zK2mP extra padding"
        ).decode()
        grouped = " ".join(
            secret[i:i + 4] for i in range(0, len(secret), 4))
        patterns = [f.pattern for f in scanner.scan_text(grouped)]
        self.assertIn("base64-credential-assignment", patterns)
        self.assertNotIn("encoded-scan-budget", patterns)

    def test_small_clean_text_no_budget_finding(self):
        text = "hello world, a normal document\n" * 20
        self.assertEqual(scanner.scan_text(text), [])

    def test_encoded_pass_alone_bounded(self):
        text = ("QUJD " * 16 + "\n") * 16000
        overflow = []
        started = time.monotonic()
        list(scanner._encoded_plain_segments(
            scanner._normalize(text),
            budget_chars=scanner._ENCODED_BUDGET_CHARS,
            overflow=overflow))
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertTrue(overflow)


if __name__ == "__main__":
    unittest.main()
