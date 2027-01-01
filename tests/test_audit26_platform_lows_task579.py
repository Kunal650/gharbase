"""Audit26 platform Lows L1-L6 (Task 579, platform slice).

Fake data/temp dirs only. Mediums are the parallel Task 575
branch, not covered here. Go/Dart/PHP/Ruby runtimes are not
available on this machine, so L3 for those SDKs is
code-evidence + vectors in each SDK's own suite (CI runs
them); JS/Python run live here. L6 differential corpus:
expected scanner pattern names and jobs scrub outputs were
captured from the untouched v89 tree before the prefilter
changes (probe in the task report); the corpus must produce
identical verdicts/redactions after.
"""

import base64
import copy
import importlib.util
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import date, datetime, timedelta, timezone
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
from gharbase.jobs import (  # noqa: E402
    _RESULT_PATTERN_TRIGGERS, _RESULT_STRING_PATTERNS,
    _scrub_result_string)
from gharbase.reports import (  # noqa: E402
    build_report, render_report_hi, validate_report)
from gharbase.webhooks import (  # noqa: E402
    WebhookError, validate_webhook_url)
from gharbase_sdk.client import _parse_base_url  # noqa: E402
from gharbase_sdk.errors import ValidationError as PyValidationError  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker579", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)

V = "Zx9Qw" + "ErTy123456"
R = "[REDACTED]"


class L1BackupSecretFilesTest(unittest.TestCase):
    # Audit26 L1 credential-bearing shipped set + history
    # tail (18 Task567 overlaps already canonical are not
    # repeated here except where the shape is the point).
    SECRET_FILES = [
        ".pgpass", ".my.cnf", ".config/glab-cli/config.yml",
        ".terraform.d/credentials.tfrc.json",
        "credentials.tfrc.json", ".config/rclone/rclone.conf",
        "rclone.conf", ".streamlit/secrets.toml",
        ".dbt/profiles.yml", ".databrickscfg",
        ".snowflake/config.toml",
        ".config/snowflake/config.toml", ".boto", ".s3cfg",
        ".oci/config", ".android/adbkey",
        "app.mobileprovision", ".subversion/auth/svn.simple/x",
        ".viminfo", ".rediscli_history", "key.pgp", "key.asc",
        "backup.age", "app.secret", "app.token", "app.cred",
        "app.passwd", "keystore.jceks", "keystore.bks",
        "cert.pkcs12", "login.keychain", "wallet.json",
        "keyfile.json", ".solana/id.json",
        ".config/solana/id.json", ".bitcoin/bitcoin.conf",
        "bitcoin.conf", ".idea/dataSources.local.xml",
        ".config/Code/User/globalStorage/state.vscdb",
        "state.vscdb", ".gradle/gradle.properties",
        ".m2/settings-security.xml", ".nuget/NuGet.Config",
        ".bundle/config", ".config/bundle/config",
        ".config/pip/pip.conf", "pip.conf", ".condarc",
        ".config/conda/.condarc", ".Renviron",
        ".erlang.cookie", ".Xauthority", ".ICEauthority",
        ".local/share/kwalletd/kdewallet.kwl", "kdewallet.kwl",
        "tdata/key_datas", "Telegram Desktop/tdata/key_datas",
        ".config/Signal/config.json", "Local State",
        "Chrome/Local State", "Chromium/Local State",
        "Brave/Local State", "Edge/Local State",
        "cert9.db", "profile/cert9.db",
        ".lesshst", ".wget-hsts", ".node_repl_history",
        ".sqlite_history", ".Rhistory", ".irb_history",
        ".pry_history", ".erlang_history", ".julia_history",
        # History basename shape, not an enumeration.
        "bash_history", "sub/zsh_history", ".fish_history",
        # Nested + editor copies classify by core.
        "sub/.pgpass", ".pgpass.bak", "sub/wallet.json.old",
        "sub/Local State.bak",
    ]
    # Audit30 L1 supersedes: .aws/config is secret now.
    LEGIT_FILES = [
        "notes.txt", ".vscode/settings.json",  # Audit35 L1: .gitconfig now secret
        "profiles.yml", "config.toml",  # Audit30 L1: bare id.json now secret
        # Audit27 L1 supersedes: bare gradle.properties /
        # NuGet.Config carry cleartext credentials and now
        # exclude (see test_audit27_platform_lows_task591).
        "settings.xml",
        "id_rsa.pub",  # Audit33 L1: history.txt now secret
        "sales.txt",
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
                path.write_text(f"MARKER{i:03d}PLACEHOLDER")
            out = td / "b.zip"
            manifest = create_backup(data, db, out)
            paths = {f["restore_path"] for f in manifest["files"]}
            with zipfile.ZipFile(out) as zf:
                blob = b"".join(zf.read(n) for n in zf.namelist())
            for i, rel in enumerate(self.SECRET_FILES):
                self.assertNotIn(rel, paths, rel)
                self.assertNotIn(
                    f"MARKER{i:03d}PLACEHOLDER".encode(), blob, rel)
            offset = len(self.SECRET_FILES)
            for i, rel in enumerate(self.LEGIT_FILES):
                self.assertIn(rel, paths, rel)
                self.assertIn(
                    f"MARKER{offset + i:03d}PLACEHOLDER".encode(),
                    blob, rel)
            verify_backup(out)
            dest = td / "dest"
            restore_backup(out, dest)
            for rel in self.SECRET_FILES:
                self.assertFalse((dest / rel).exists(), rel)
            for rel in self.LEGIT_FILES:
                self.assertTrue((dest / rel).exists(), rel)


class L2MarkdownInvisibleTest(unittest.TestCase):
    def test_next_invisible_set_gone_both_twins(self):
        cps = [0xFFF9, 0xFFFA, 0xFFFB, 0xFFFC, 0x2065,
               0x1D165, 0x13430, 0xE0000, 0xE0001, 0xE0020,
               0xE007F]
        cps += list(range(0xFFF0, 0xFFF9))
        cps += list(range(0x1BCA0, 0x1BCA4))
        cps += list(range(0x1D173, 0x1D17B))
        for cp in cps:
            ch = chr(cp)
            for out in (chain.md_escape(f"a{ch}b"),
                        chain.md_code_escape(f"a{ch}b"),
                        _md_escape(f"a{ch}b")):
                self.assertNotIn(ch, out, hex(cp))
            self.assertEqual(chain.md_escape(f"a{ch}b"),
                             _md_escape(f"a{ch}b"), hex(cp))

    def test_visible_width_spaces_stay(self):
        # Decision (documented in both twins): visible-width
        # spaces render as space in legit Hindi/typography;
        # only format/invisible chars strip.
        for cp in (0x00A0, 0x1680, 0x2000, 0x2007, 0x202F,
                   0x205F, 0x3000):
            ch = chr(cp)
            self.assertIn(ch, chain.md_escape(f"a{ch}b"), hex(cp))
            self.assertIn(ch, _md_escape(f"a{ch}b"), hex(cp))


class L3AltRootSuffixTest(unittest.TestCase):
    SUFFIXES = ("gnu", "zkey", "bazar", "coin", "emc",
                "lib", "ncp", "root")

    def test_webhook_suffixes_and_hex_tld_refuse(self):
        for suffix in self.SUFFIXES:
            with self.assertRaises(WebhookError, msg=suffix):
                validate_webhook_url(f"https://x.{suffix}/hook")
        with self.assertRaises(WebhookError):
            validate_webhook_url("https://x.0x7f/hook")
        with self.assertRaises(WebhookError):
            validate_webhook_url("https://x.0X7F/hook")

    def test_webhook_legit_hosts_accepted(self):
        for host in ("hooks.example.com", "123.example.com",
                     "example.co.in", "x0x7f.example.com",
                     "gnu.example.com"):
            parsed = validate_webhook_url(f"https://{host}/hook")
            self.assertEqual(parsed.host, host)

    def test_python_sdk_parity(self):
        for suffix in self.SUFFIXES:
            with self.assertRaises(PyValidationError, msg=suffix):
                _parse_base_url(f"https://x.{suffix}")
        with self.assertRaises(PyValidationError):
            _parse_base_url("https://x.0x7f")
        for good in ("https://example.com",
                     "https://gnu.example.com",
                     "http://127.0.0.1:8765",
                     "https://example.com."):
            _parse_base_url(good)

    @unittest.skipUnless(shutil.which("node"),
                         "node not available")
    def test_js_sdk_parity(self):
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", """
import { GharBaseClient } from "./sdk/js/src/index.js";
const bad = ["https://x.gnu", "https://x.zkey",
  "https://x.bazar", "https://x.coin", "https://x.emc",
  "https://x.lib", "https://x.ncp", "https://x.root",
  "https://x.0x7f"];
const refused = bad.map((u) => {
  try { new GharBaseClient({ baseUrl: u }); return null; }
  catch (e) { return e.code; }
});
const ok = new GharBaseClient({
  baseUrl: "https://gnu.example.com" });
console.log(JSON.stringify(
  { refused, okBase: ok.baseUrl }));
"""], cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(out["refused"],
                         ["invalid_base_url"] * 9)
        self.assertEqual(out["okBase"],
                         "https://gnu.example.com")

    def test_other_sdks_code_evidence(self):
        # No Go/Dart/PHP/Ruby runtimes here: refusal shapes in
        # code + vectors in each SDK suite (CI runs them).
        for rel, test_rel in (
                ("sdk/go/client.go", "sdk/go/gharbase_test.go"),
                ("sdk/dart/lib/src/client.dart",
                 "sdk/dart/test/gharbase_test.dart"),
                ("sdk/php/src/GharBaseClient.php",
                 "sdk/php/tests/gharbase_test.php"),
                ("sdk/ruby/lib/gharbase/client.rb",
                 "sdk/ruby/test/gharbase_test.rb")):
            src = (ROOT / rel).read_text("utf-8")
            self.assertIn("Audit26 platform L3", src, rel)
            for suffix in self.SUFFIXES:
                self.assertIn(suffix, src, (rel, suffix))
            suite = (ROOT / test_rel).read_text("utf-8")
            self.assertIn("https://example.0x7f", suite, test_rel)
            self.assertIn("https://x.gnu", suite, test_rel)


def _tracker_data(days, events=None, started="2026-01-01"):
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


class L4PilotBeforeStartTest(unittest.TestCase):
    def test_pre_start_days_never_safal(self):
        data = _tracker_data(
            [f"2020-01-{i + 1:02d}" for i in range(14)],
            started="2026-01-01")
        v = tracker.verdict(data, today="2026-02-01")
        self.assertNotEqual(v["verdict"], "safal")
        self.assertFalse(v["checks"]["din_14_se_30"])

    def test_pre_start_events_never_safal(self):
        days = [f"2026-01-{i + 1:02d}" for i in range(14)]
        events = [{"date": "2019-01-01", "kind": kind,
                   "ok": True}
                  for kind in ("restore-demo", "export-demo",
                               "feedback")]
        v = tracker.verdict(
            _tracker_data(days, events=events),
            today="2026-02-01")
        self.assertNotEqual(v["verdict"], "safal")
        self.assertFalse(v["checks"]["restore_dikhaya"])
        self.assertFalse(v["checks"]["export_dikhaya"])
        self.assertFalse(v["checks"]["feedback_mila"])

    def test_legit_in_window_still_safal(self):
        days = [f"2026-01-{i + 1:02d}" for i in range(14)]
        v = tracker.verdict(_tracker_data(days),
                            today="2026-02-01")
        self.assertEqual(v["verdict"], "safal")

    def test_add_day_before_start_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "tracker.json"
            tracker.init_tracker(path, "PILOT-1")
            yesterday = (date.today()
                         - timedelta(days=1)).isoformat()
            with self.assertRaises(tracker.TrackerError):
                tracker.add_day(path, True, True, False,
                                yesterday)
            tracker.add_day(path, True, True, False,
                            date.today().isoformat())
            tracker.add_event(path, "feedback", True)


class L5ReportFreshnessTest(unittest.TestCase):
    def _legit(self, td, cadence="daily", status=None):
        return build_report(
            data_dir=Path(td), db_path=Path(td) / "none.db",
            cadence=cadence, backup_status=status or {})

    def test_own_report_round_trips(self):
        with tempfile.TemporaryDirectory() as td:
            for cadence in ("daily", "weekly"):
                report = self._legit(td, cadence)
                self.assertEqual(validate_report(report), report)

    def test_future_and_overspan_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            report = self._legit(td)
            now = datetime.now(timezone.utc)
            future = copy.deepcopy(report)
            future["generated_at"] = (
                now + timedelta(days=30)).isoformat(
                    timespec="seconds")
            future["period_start"] = (
                now + timedelta(days=29)).isoformat(
                    timespec="seconds")
            self.assertIsNone(validate_report(future))
            planted2099 = copy.deepcopy(report)
            planted2099["generated_at"] = \
                "2099-01-01T00:00:00+00:00"
            planted2099["period_start"] = \
                "2098-12-31T00:00:00+00:00"
            self.assertIsNone(validate_report(planted2099))
            overspan = copy.deepcopy(report)
            overspan["period_start"] = (
                now - timedelta(days=3650)).isoformat(
                    timespec="seconds")
            self.assertIsNone(validate_report(overspan))
            underspan = copy.deepcopy(report)
            underspan["period_start"] = now.isoformat(
                timespec="seconds")
            self.assertIsNone(validate_report(underspan))

    def test_next_run_and_age_bounds(self):
        with tempfile.TemporaryDirectory() as td:
            report = self._legit(td)
            for mutate in (
                    lambda b: b["backup"].update(
                        next_run="2020-01-01T00:00:00+00:00"),
                    lambda b: b["backup"].update(
                        next_run="2099-01-01T00:00:00+00:00"),
                    lambda b: b["backup"].update(
                        last_backup_age_hours=10 ** 7),
                    lambda b: b["backup"].update(
                        last_backup_age_hours=-1)):
                bad = copy.deepcopy(report)
                mutate(bad)
                self.assertIsNone(validate_report(bad))
            # Audit28 L5 supersedes: age without size (and
            # scheduled_count 0) is a planted one-sided
            # shape now; age+size+count together validate.
            ok = copy.deepcopy(report)
            ok["backup"]["last_backup_age_hours"] = 24.0
            self.assertIsNone(validate_report(ok))
            ok["backup"].update(last_backup_size_bytes=500,
                                scheduled_count=1)
            # Audit30 L4 supersedes: trio beside a
            # disabled schedule refuses; enable it.
            self.assertIsNone(validate_report(ok))
            ok["backup"].update(schedule_enabled=True,
                                schedule_cadence="daily")
            self.assertIsNotNone(validate_report(ok))

    def test_poisoned_status_normalises_and_round_trips(self):
        with tempfile.TemporaryDirectory() as td:
            report = self._legit(td, status={
                "enabled": True, "cadence": "daily",
                "next_run": "2020-01-01T00:00:00+00:00",
                "last_backup": {
                    "created_at": "2999-01-01T00:00:00+00:00"}})
            self.assertIsNone(report["backup"]["next_run"])
            self.assertIsNone(
                report["backup"]["last_backup_age_hours"])
            self.assertEqual(validate_report(report), report)

    def test_render_strips_bidi_invisible(self):
        text = render_report_hi({
            "cadence": "daily", "generated_at": "x",
            "tables": [{"name": "a\u202eb\u2061c\ufff9d",
                        "total_rows": 1, "new_rows": 0,
                        "updated_rows": 0}]})
        for ch in ("\u202e", "\u2061", "\ufff9"):
            self.assertNotIn(ch, text)
        self.assertIn("abcd", text)


# L6 differential corpus (expected values captured from v89).
SCAN_CASES = [
    "pass" + "word=" + V,
    "passwd: " + V,
    "api_key=" + V,
    "sk-" + "A" * 24,
    "ghp_" + "B" * 36,
    "Bearer " + V + V,
    "https://user:" + V + "@example.com/x",
    "mera otp " + "731" + "905 hai",
    "otp" + chr(61) + "731" + "905",
    "=73=6B-" + "A" * 24,
    "pass=\nword=" + V,
    "sk-\n" + "C" * 24,
    base64.b64encode(("pass" + "word=" + V).encode()).decode(),
    base64.b64encode(base64.b64encode(
        ("pass" + "word=" + V).encode())).decode(),
    ".".join(["QUJD"] * 20),
    ":".join(["4142"] * 20),
    " ".join(["hello"] * 50),
    "a." * 100 + "@example.com",
    '<a b="c"> ' * 50,
    "notes about password policy and token rotation",
    "password is required",
    "the meeting is at noon, bring the register",
    "4111 " + "1111 " + "1111 " + "1111",
    "user@example.com",
    "a" * 64,
    "deadbeef" * 8,
    "-" * 2 + "password " + V,
    "mysql -p" + V,
    '{"pass' + 'word": "' + V + '"}',
    "Authorization: Bearer " + V + V,
    "Cookie: session=" + V,
    "x" * 5000,
    "=73" * 500,
    "hello\u00a0world \u0939\u093f\u0928\u094d\u0926\u0940",
]
SCAN_EXPECTED = [
    ["credential-assignment"], ["credential-assignment"],
    ["credential-assignment"], ["openai-style-key"],
    ["github-token"], ["bearer-token"],
    ["connection-string-password"],
    ["credential-assignment"],
    # Merge v91: Audit26 Mediums (Task 575) widened the
    # credential-assignment arm, so otp=<digits> now flags
    # both patterns (v90 behaviour, pinned here).
    ["credential-assignment", "credential-code-assignment"],
    ["openai-style-key"],
    # Merge v96: Audit28 (Task 599) widening flags the
    # split pass=/word= shape twice.
    ["credential-assignment", "credential-assignment"],
    ["openai-style-key"],
    ["base64-credential-assignment"],
    ["base64-base64-credential-assignment"],
    [], [], [], [], [], [], [], [],
    ["india-aadhaar", "payment-card-number"],
    # Merge v91: --password <value> flags bearer-token in
    # v90 (Audit26 Mediums CLI arm), not credential-assignment.
    [], [], [], ["bearer-token"], ["bearer-token"],
    ["credential-assignment"], ["bearer-token"],
    # Merge v91: Cookie header also flags cookie-header in v90.
    ["credential-assignment", "cookie-header"], [], [], [],
]
JOB_CASES = [
    "pass" + "word=" + V,
    "passwd: " + V,
    '{"pass' + 'word": "' + V + '"}',
    "Bearer " + V + V,
    "Authorization: Token " + V,
    "Cookie: session=" + V + "; theme=dark",
    "https://user:" + V + "@example.com/x",
    "-" * 2 + "password " + V,
    "-p" + V,
    "mysql -p" + V,
    "mera otp " + "731" + "905 hai",
    "otp hai " + "731" + "905",
    "\u092a\u093e\u0938\u0935\u0930\u094d\u0921 " + V,
    "ghp_" + "B" * 36,
    "sk-" + "A" * 24,
    "password is " + V,
    "mnemonic is " + "alpha bravo charlie delta",
    "db[password]=" + V,
    "https://example.com/?code=" + V,
    "https://example.com/?sig=" + "A" * 32,
    '<input name=' + chr(34) + 'pass' + 'word' + chr(34)
     + ' value=' + chr(34) + V + chr(34) + '>',
    "pass" + "word" + chr(58) + " | " + V,
    "pass" + "word" + chr(58) + " " + chr(39) * 3 + V + chr(39) * 3,
    "password: &anchor " + V,
    "password: {" + V + "}",
    "12345678:" + "A" * 35,
    "a" * 24 + "." + "b" * 6 + "." + "c" * 27,
    "$2b$12$" + "A" * 53,
    "AKIA" + "A" * 16,
    "notes about password policy",
    "password is required",
    "hello world, register khata ready hai",
    ".".join(["abcd"] * 100),
    "a." * 100 + "@example.com",
    '<a b="c"> ' * 50,
    " ".join(["hello"] * 100),
    "\u017fecret=" + V,
    "p\u0130n=731905",
    "\u212aey=" + V,
    base64.b64encode(("pass" + "word=" + V).encode()).decode(),
    "password%3D" + V,
    "pass" + "\u200bword=" + V,
]
JOB_EXPECTED = [
    "pass" + "word=" + R, "passwd: " + R,
    '{"pass' + 'word": ' + R + "}",
    "Bearer " + R, "Authorization: " + R, "Cookie: " + R,
    "https://user:" + R + "@example.com/x",
    "-" * 2 + "password " + R, "-p" + R, "mysql -p" + R,
    "mera otp " + R + " hai", "otp hai " + R,
    "\u092a\u093e\u0938\u0935\u0930\u094d\u0921 " + R,
    R, R, "password is " + R, "mnemonic is " + R, R,
    "https://example.com/?code=" + R,
    "https://example.com/" + R,
    '<input name="password" value="' + R + '">',
    "password: " + R + " " + R, "password: " + R,
    "password: " + R + " " + R, "password: " + R,
    R, R, R, R,
    None, None, None, None, None, None, None,
    "\u017fecret=" + R, "p\u0130n=" + R,
    "\u212aey=" + R, R,
    "pass" + "word=" + R,
    # Task 671: pass joined the core names, so the
    # ZWSP-split spelling redacts from pass itself.
    "pass" + "\u200b" + R,
]


class L6CpuPrefilterDifferentialTest(unittest.TestCase):
    def test_trigger_table_shape(self):
        self.assertEqual(len(_RESULT_PATTERN_TRIGGERS),
                         len(_RESULT_STRING_PATTERNS))
        for entry in _RESULT_PATTERN_TRIGGERS:
            self.assertIsInstance(entry, tuple)
            for group in entry:
                self.assertIsInstance(group, tuple)

    def test_scanner_corpus_unchanged(self):
        self.assertEqual(len(SCAN_CASES), len(SCAN_EXPECTED))
        for case, expected in zip(SCAN_CASES, SCAN_EXPECTED):
            got = [f.pattern for f in scanner.scan_text(case)]
            self.assertEqual(got, expected, case[:60])

    def test_jobs_corpus_unchanged(self):
        self.assertEqual(len(JOB_CASES), len(JOB_EXPECTED))
        for case, expected in zip(JOB_CASES, JOB_EXPECTED):
            if expected is None:
                expected = case  # innocent: verbatim
            self.assertEqual(_scrub_result_string(case),
                             expected, case[:60])
            # Bare-token mode redacts the value in place
            # before the folded-copy pass, so the invisible
            # name spelling survives (v89 behaviour, pinned).
            bare_expected = expected
            if case.startswith("pass" + "\u200b"):
                bare_expected = "pass" + "\u200b" + R
            self.assertEqual(
                _scrub_result_string(case, bare_tokens=True),
                bare_expected, case[:60])


if __name__ == "__main__":
    unittest.main()
