"""Audit27 platform Lows L1-L6 (Task 591, platform slice).

Fake data/temp dirs only. Mediums are the parallel Task 587
branch, not covered here (leak-shape and IDNA fixes are
theirs; L6 gates are exact necessary conditions so their
new shapes still run). Go/Dart/PHP/Ruby runtimes are not
available on this machine, so L2 for those SDKs is
code-evidence + vectors in each SDK's own suite (CI runs
them); JS/Python run live here. L6 differential: scanner
findings and jobs scrub outputs with gates on must equal
gates-off (prefilters disabled / triggers emptied) on the
corpus below, captured behaviour included.
"""

import copy
import importlib.util
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unicodedata
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import chain  # noqa: E402
import scanner  # noqa: E402
from gharbase import jobs  # noqa: E402
from gharbase.backup import (  # noqa: E402
    create_backup, is_secret_restore_path, restore_backup,
    verify_backup)
from gharbase.board import _md_escape  # noqa: E402
from gharbase.jobs import _scrub_result_string  # noqa: E402
from gharbase.reports import (  # noqa: E402
    build_report, validate_report)
from gharbase.webhooks import (  # noqa: E402
    WebhookError, validate_webhook_url)
from gharbase_sdk.client import _parse_base_url  # noqa: E402
from gharbase_sdk.errors import ValidationError as PyValidationError  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker591", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)

V = "Zx9Qw" + "ErTy123456"
R = "[REDACTED]"


class L1BackupSecretFilesTest(unittest.TestCase):
    # Audit27 L1 credential/PII-bearing shipped set.
    SECRET_FILES = [
        ".aws/sso/cache/abc123.json", ".config/kube/config",
        "kubeconfig.yaml", "kubeconfig.json",
        ".helm/registry.json", "credentials.tfrc.json.bak",
        ".consul-token", ".nomad-token", ".boundary-token",
        ".config/vault/token", ".config/op/config",
        "1password.sqlite", "keepass.kdb", "keepass.xml",
        "bitwarden.json", "bitwarden.csv",
        ".config/Bitwarden/data.json",
        ".config/bitwarden/data.json", "lastpass.csv",
        "dashlane.csv", "nordpass.csv", "protonpass.json",
        ".mozilla/firefox/p.default/sessionstore.jsonlz4",
        ".mozilla/firefox/p.default/places.sqlite",
        ".mozilla/firefox/p.default/formhistory.sqlite",
        ".config/google-chrome/Default/Current Session",
        ".config/google-chrome/Default/Last Session",
        ".config/google-chrome/Default/Sessions/Session_1",
        ".config/chromium/Default/Local Storage/leveldb/000003.log",
        ".config/discord/Local Storage/leveldb/000003.log",
        ".config/Signal/sql/db.sqlite",
        ".config/TelegramDesktop/tdata/user_data",
        ".config/Code/User/workspaceStorage/abc/state.vscdb",
        ".idea/dataSources.xml", "sitemanager.xml",
        ".config/filezilla/recentservers.xml",
        ".remmina/work.remmina", "confCons.xml",
        ".putty/sessions/work", ".vnc/passwd",
        ".config/tigervnc/passwd", ".config/anydesk/service.conf",
        ".config/rustdesk/RustDesk.toml", "ngrok.yml",
        ".config/ngrok/ngrok.yml",
        "cloudflared-credentials.json", "tailscaled.state",
        "wireguard-client.conf", "openvpn-client.conf",
        "home.nmconnection", "wpa_supplicant.conf",
        "hostapd.conf", "home.psk", ".mylogin.cnf",
        "redis.conf", "my.cnf", "postgresql.conf",
        ".pg_service.conf", ".odbc.ini", "airflow.cfg",
        ".cache/huggingface/token",
        ".cache/huggingface/stored_tokens", "kaggle.json",
        ".kaggle/kaggle.json", "jupyter_server_config.py",
        ".bunfig.toml", ".pnpmrc", "gradle.properties",
        "gradle.properties.bak", ".ivy2/.credentials",
        ".sbt/.credentials", "credentials.properties",
        "NuGet.Config", "NuGet.Config.bak",
        ".bundle/config.bak", "pip.ini", ".condarc.bak",
        ".bashrc", ".zshrc", ".profile",
        ".config/fish/config.fish",
        ".config/nushell/config.nu",
        ".config/powershell/Microsoft.PowerShell_profile.ps1",
        "authorized_keys", "known_hosts", "pubring.kbx",
        "cert9.db", "key.pkcs8", "key.jwk", "signing.jwk",
        "secret.txt", "secrets.txt", "password.txt",
        "passwd.txt", "pass.txt", "pwd.txt",
        "api-key.txt", "api_key.txt", "apikey.txt",
        "access-token.txt", "refresh-token.txt",
        "session.txt", "cookie.txt", "cookies.json",
        "otp.txt", "backup-codes.txt", "recovery.txt",
        "master-key.txt", "admin-password.txt",
        "root-password.txt", "wallet-seed.txt",
        "secret-key.txt", "signing-key.txt",
        "encryption-key.txt", "database-url.txt",
        "connection-string.txt", "dsn.txt",
        "wifi-password.txt", "aadhaar.txt", "pan.txt",
        "passport.txt", "voter-id.txt", "ration-card.txt",
        "bank-account.txt", "account-number.txt",
        "salary.txt", "payslip.pdf", "bank-statement.pdf",
        "itr.pdf", "form16.pdf", "id-card.pdf",
        "aadhaar-card.pdf", "pan-card.pdf", "passport.pdf",
        "driving-licence.pdf", "voter-card.pdf",
        "ration-card.pdf", "signature.png",
        "fingerprint.png", ".npmrc.bak2",
        "sub/password.txt", "sub/.bashrc",
    ]
    # Audit30 L1 supersedes: .aws/config is secret now.
    LEGIT_FILES = [
        "notes.txt", ".gitconfig",  # Audit33 L1: credentials.txt now secret
        ".vscode/settings.json", "profiles.yml",
        "config.toml", "settings.xml",  # Audit30 L1: bare id.json now secret
        "id_rsa.pub",  # Audit33 L1: history.txt now secret
        "sales.txt",
        # Audit29 L1 supersedes the Audit27 Bookmarks
        # legit neighbour: Chrome profile stores ship
        # no longer (see test_audit29_platform_lows).
        "client.crt", "jwks.json", "photo.jpg",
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


class L2AltRootNumericTest(unittest.TestCase):
    SUFFIXES = (
        "tor freenet ipfs p2p web3 nft x dao blockchain "
        "bitcoin sol hns kred luxe bbs chan cyb epic fur "
        "geek gopher indy libre micro neo null o oss oz "
        "parody pirate ti uu ku te velo dns glue").split()
    NUMERIC = ("0b111", "0o177", "1e3", "+123", "0x",
               "00x7f", "0x7f", "123")

    def test_webhook_suffixes_numeric_refuse(self):
        for suffix in self.SUFFIXES:
            with self.assertRaises(WebhookError, msg=suffix):
                validate_webhook_url(f"https://x.{suffix}/hook")
        for label in self.NUMERIC:
            with self.assertRaises(WebhookError, msg=label):
                validate_webhook_url(f"https://x.{label}/hook")

    def test_webhook_resolver_and_service_hosts_refuse(self):
        for host in ("127.0.0.1.nip.io",
                     "169.254.169.254.nip.io",
                     "127-0-0-1.sslip.io", "lvh.me",
                     "x.lvh.me", "localtest.me", "vcap.me",
                     "fritz.box", "x.fritz.box",
                     "speedport.ip", "x.mshome.net", "x.svc",
                     "x.k8s", "x.kubernetes", "x.mesos",
                     "x.nomad", "x.vault", "x.etcd"):
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url(f"https://{host}/hook")
        # Public embedded IP and legit hosts still accept.
        for host in ("hooks.example.com", "8.8.8.8.nip.io",
                     "tor.example.com", "example.co.in"):
            parsed = validate_webhook_url(f"https://{host}/hook")
            self.assertEqual(parsed.host, host)

    def test_python_sdk_parity(self):
        for suffix in self.SUFFIXES:
            with self.assertRaises(PyValidationError, msg=suffix):
                _parse_base_url(f"https://x.{suffix}")
        for label in self.NUMERIC:
            with self.assertRaises(PyValidationError, msg=label):
                _parse_base_url(f"https://x.{label}")
        for bad in ("https://0177.0.0.1", "https://0b1111111",
                    "https://0o177", "https://1e3",
                    "https://0x7f000001"):
            with self.assertRaises(PyValidationError, msg=bad):
                _parse_base_url(bad)
        for good in ("https://example.com",
                     "https://tor.example.com",
                     "http://127.0.0.1:8765",
                     "https://example.com."):
            _parse_base_url(good)

    @unittest.skipUnless(shutil.which("node"),
                         "node not available")
    def test_js_sdk_parity(self):
        bad = [f"https://x.{s}" for s in self.SUFFIXES]
        bad += [f"https://x.{label}" for label in self.NUMERIC]
        bad += ["https://0x7f.0.0.1", "http://0177.0.0.1",
                "http://2130706433", "http://127.1",
                "http://0177.1", "https://0x7f.1",
                "https://0x7f000001", "https://0b1111111"]
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", """
import { GharBaseClient } from "./sdk/js/src/index.js";
const bad = JSON.parse(process.argv[1]);
const refused = bad.map((u) => {
  try { new GharBaseClient({ baseUrl: u }); return null; }
  catch (e) { return e.code; }
});
const ok = new GharBaseClient({
  baseUrl: "https://tor.example.com" });
const loop = new GharBaseClient({
  baseUrl: "http://127.0.0.1:8765" });
console.log(JSON.stringify(
  { refused, okBase: ok.baseUrl, loop: loop.baseUrl }));
""", json.dumps(bad)], cwd=ROOT, capture_output=True,
            text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(out["refused"],
                         ["invalid_base_url"] * len(bad))
        self.assertEqual(out["okBase"],
                         "https://tor.example.com")
        self.assertEqual(out["loop"], "http://127.0.0.1:8765")

    def test_other_sdks_code_evidence(self):
        for rel, test_rel in (
                ("sdk/go/client.go", "sdk/go/gharbase_test.go"),
                ("sdk/dart/lib/src/client.dart",
                 "sdk/dart/test/gharbase_test.dart"),
                ("sdk/php/src/GharBaseClient.php",
                 "sdk/php/tests/gharbase_test.php"),
                ("sdk/ruby/lib/gharbase/client.rb",
                 "sdk/ruby/test/gharbase_test.rb")):
            src = (ROOT / rel).read_text("utf-8")
            self.assertIn("Audit27 platform L2", src, rel)
            for suffix in ("tor", "ipfs", "dao", "glue"):
                self.assertIn(suffix, src, (rel, suffix))
            suite = (ROOT / test_rel).read_text("utf-8")
            self.assertIn("https://x.tor", suite, test_rel)
            self.assertIn("https://x.0b111", suite, test_rel)


class L3MarkdownCfTest(unittest.TestCase):
    def test_every_cf_char_stripped_both_twins(self):
        cfs = [cp for cp in range(0x110000)
               if unicodedata.category(chr(cp)) == "Cf"]
        self.assertGreater(len(cfs), 100)
        for cp in cfs:
            ch = chr(cp)
            for out in (chain.md_escape(f"a{ch}b"),
                        chain.md_code_escape(f"a{ch}b"),
                        _md_escape(f"a{ch}b")):
                self.assertNotIn(ch, out, hex(cp))
            self.assertEqual(chain.md_escape(f"a{ch}b"),
                             _md_escape(f"a{ch}b"), hex(cp))

    def test_tag_plane_and_visible_spaces(self):
        for cp in list(range(0xE0000, 0xE0080)):
            ch = chr(cp)
            self.assertNotIn(ch, chain.md_escape(f"a{ch}b"),
                             hex(cp))
        for cp in (0x00A0, 0x2007, 0x3000):
            ch = chr(cp)
            self.assertIn(ch, chain.md_escape(f"a{ch}b"), hex(cp))
            self.assertIn(ch, _md_escape(f"a{ch}b"), hex(cp))


def _tracker_data(days, events, started="2026-01-01"):
    return {"kind": "gharbase-pilot-tracker",
            "pilot_code": "PILOT-1", "started_on": started,
            "days": [{"date": d, "used": True,
                      "parallel_register": True,
                      "help_needed": False} for d in days],
            "events": events}


class L4PilotLateEventTest(unittest.TestCase):
    DAYS = [f"2026-01-{i + 1:02d}" for i in range(14)]

    def _events(self, when):
        return [{"date": when, "kind": kind, "ok": True}
                for kind in ("restore-demo", "export-demo",
                             "feedback")]

    def test_late_events_never_safal(self):
        v = tracker.verdict(
            _tracker_data(self.DAYS,
                          self._events("2026-03-01")),
            today="2026-03-20")
        self.assertNotEqual(v["verdict"], "safal")
        self.assertFalse(v["checks"]["restore_dikhaya"])
        self.assertFalse(v["checks"]["export_dikhaya"])
        self.assertFalse(v["checks"]["feedback_mila"])

    def test_grace_week_still_safal(self):
        # Last day Jan 14; feedback within 7 din counts.
        # Audit30 L3 supersedes: restore/export demos in
        # the grace week no longer count (grace is for
        # feedback only), so all-events-at-grace+7 is
        # beech-ka; restore/export on the last day with
        # feedback in grace still reads safal.
        v = tracker.verdict(
            _tracker_data(self.DAYS,
                          self._events("2026-01-21")),
            today="2026-01-25")
        self.assertNotEqual(v["verdict"], "safal")
        events = self._events("2026-01-14")
        events[-1] = {"date": "2026-01-21",
                      "kind": "feedback", "ok": True}
        v = tracker.verdict(
            _tracker_data(self.DAYS, events),
            today="2026-01-25")
        self.assertEqual(v["verdict"], "safal")
        v = tracker.verdict(
            _tracker_data(self.DAYS,
                          self._events("2026-01-22")),
            today="2026-01-25")
        self.assertNotEqual(v["verdict"], "safal")

    def test_late_hard_fail_still_fails(self):
        events = self._events("2026-01-14") + [
            {"date": "2026-03-01",
             "kind": "data-loss-unrecovered", "ok": True}]
        v = tracker.verdict(
            _tracker_data(self.DAYS, events),
            today="2026-03-20")
        self.assertEqual(v["verdict"], "asafal")


class L5ReportPeriodEdgesTest(unittest.TestCase):
    def _legit(self, td, cadence="daily", status=None,
               now=None):
        return build_report(
            data_dir=Path(td), db_path=Path(td) / "none.db",
            cadence=cadence, backup_status=status or {},
            now=now)

    def test_own_report_round_trips(self):
        with tempfile.TemporaryDirectory() as td:
            for cadence in ("daily", "weekly"):
                report = self._legit(td, cadence)
                self.assertEqual(validate_report(report), report)
            # Enabled schedule with a real next_run.
            now = datetime.now(timezone.utc)
            report = self._legit(td, status={
                "enabled": True, "cadence": "daily",
                "next_run": (now + timedelta(hours=5))
                .isoformat(timespec="seconds")}, now=now)
            self.assertEqual(validate_report(report), report)
            # Poisoned status still normalises + round-trips
            # (enabled-but-unknown next_run stays valid).
            report = self._legit(td, status={
                "enabled": True, "cadence": "daily",
                "next_run": "2020-01-01T00:00:00+00:00"})
            self.assertIsNone(report["backup"]["next_run"])
            self.assertEqual(validate_report(report), report)

    def test_period_and_tz_edges_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            report = self._legit(td)
            now = datetime.now(timezone.utc)

            def mutated(**kw):
                bad = copy.deepcopy(report)
                bad.update(kw)
                return bad

            cases = [
                # Cadence-mismatched periods.
                mutated(period_start=(
                    now - timedelta(minutes=1))
                    .isoformat(timespec="seconds")),
                mutated(period_start=report["generated_at"]),
                mutated(cadence="weekly"),
                # Epoch / pre-2020 generated_at, span ok.
                mutated(
                    generated_at="1970-01-02T00:00:00+00:00",
                    period_start="1970-01-01T00:00:00+00:00"),
                mutated(
                    generated_at="2019-01-02T00:00:00+00:00",
                    period_start="2019-01-01T00:00:00+00:00"),
                # Absurd tz offset, span ok.
                mutated(
                    generated_at="2026-01-02T00:00:00+23:59",
                    period_start="2026-01-01T00:00:00+23:59"),
                mutated(
                    generated_at="2026-01-02T00:00:00-13:00",
                    period_start="2026-01-01T00:00:00-13:00"),
            ]
            for bad in cases:
                # Keep backup fields schedule-consistent so
                # only the period/tz edge is judged.
                bad["backup"].update(
                    schedule_enabled=False,
                    schedule_cadence=None, next_run=None)
                self.assertIsNone(validate_report(bad), bad)
            # Real tz extremes still validate.
            ok = mutated(
                generated_at="2026-01-02T00:00:00+14:00",
                period_start="2026-01-01T00:00:00+14:00")
            ok["backup"].update(schedule_enabled=False,
                                schedule_cadence=None,
                                next_run=None)
            self.assertIsNotNone(validate_report(ok))

    def test_schedule_consistency_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            now = datetime.now(timezone.utc)
            report = self._legit(td, status={
                "enabled": True, "cadence": "daily",
                "next_run": (now + timedelta(hours=5))
                .isoformat(timespec="seconds")}, now=now)
            for mutate in (
                    lambda b: b["backup"].update(
                        schedule_enabled=False),
                    lambda b: b["backup"].update(
                        next_run=(now - timedelta(hours=12))
                        .isoformat(timespec="seconds")),
                    lambda b: b["backup"].update(
                        schedule_enabled="false"),
                    lambda b: b["backup"].update(
                        schedule_enabled=False, next_run=None)):
                bad = copy.deepcopy(report)
                mutate(bad)
                self.assertIsNone(validate_report(bad), bad)
            # Producer: disabled status drops cadence/next.
            report = self._legit(td, status={
                "enabled": False, "cadence": "daily",
                "next_run": (now + timedelta(hours=5))
                .isoformat(timespec="seconds")}, now=now)
            self.assertIsNone(report["backup"]["next_run"])
            self.assertIsNone(
                report["backup"]["schedule_cadence"])
            self.assertEqual(validate_report(report), report)
            # Producer: absurd-offset clock converts to UTC.
            weird = now.astimezone(
                timezone(timedelta(hours=23, minutes=59)))
            report = self._legit(td, now=weird)
            self.assertTrue(
                report["generated_at"].endswith("+00:00"))
            self.assertEqual(validate_report(report), report)


# L6 differential corpus: leak shapes (digit/quoted values),
# near-miss shapes (the Audit27 CPU shapes), innocent text.
SCAN_CASES = [
    "password=" + V, "pass"+"word"+chr(61)+chr(39)+"abcd"+"efgh"+chr(39),
    "pass"+'word="abcdefgh"', "password: " + V,
    "pass" + "word is " + V,
    chr(45) * 2 + "pass" + "word " + V,
    "api_key=" + V, "token: " + V, "otp"+chr(61)+"123"+"456",
    "password: |\n  " + V, "secret: >\n  " + V,
    "abcdefgh=drow"+"ssap", "db[password]=" + V,
    "?password=" + V,
    '<input type="password" value="' + V + '">',
    "maiden_"+"name='abcdefgh'", "aad"+"haar='abcdefgh'",
    "salary='abcdefgh'", "pass"+"word"+chr(61)+"abcd"+"efgh",
    "password equal to " + V, "x.0b111 password",
    "ｐａｓｓｗｏｒｄ=" + V, "contraseña=" + V,
    "https://example.invalid/token/" + V,
    "?oauth_verifier=" + V, "user,password\nadmin," + V,
    "word " * 40, "a\u0301" * 40, "\u202eabc" * 40,
    "contraseña=" * 40, "ｐａｓｓｗｏｒｄ=" * 40,
    "https://example.invalid/token/" * 40,
    '<input type="password" value="x">' * 40,
    "?oauth_verifier=x&" * 40, "password equal to " * 40,
    "a." * 80, "a.b@c.d " * 40, "namaste dukaan khuli hai",
]
SCRUB_CASES = SCAN_CASES + [
    "pass"+"word ["+V+"]",
    "pass"+"word **"+V+"**",
    "pass"+"word: | "+V,
    "tok"+"en: !!str "+V,
    "mera password hai " + V,
    "password batao " + V,
    "X-Api-Key: " + V, "?api_key=" + V,
    "my_key=" + V, "p@ssw0rd=" + V,
    "sntryu_" + "A1" * 12, "sk_" + "A1" * 20,
    "0123456789abcdef0123456789abcdef01234567",
    "a\u0301" * 80, "\u202eabc" * 80,
    "👨\u200d👩\u200d👧\u200d👦" * 20,
]


class L6CpuGatesDifferentialTest(unittest.TestCase):
    def test_scanner_gates_identical(self):
        def scan(text):
            return [(f.pattern, f.line_no, f.redacted)
                    for f in scanner.scan_text(
                        text, allow_exemptions=False,
                        allow_fixtures=False)]

        gated = [scan(c) for c in SCAN_CASES]
        saved = scanner._PATTERN_PREFILTERS
        try:
            scanner._PATTERN_PREFILTERS = [None] * len(saved)
            ungated = [scan(c) for c in SCAN_CASES]
        finally:
            scanner._PATTERN_PREFILTERS = saved
        self.assertEqual(gated, ungated)

    def test_jobs_gates_identical(self):
        gated = [_scrub_result_string(c) for c in SCRUB_CASES]
        saved = jobs._RESULT_PATTERN_TRIGGERS
        try:
            # Ungate only the patterns this slice gated;
            # other triggers are Audit26's, already pinned.
            jobs._RESULT_PATTERN_TRIGGERS = tuple(
                () if i in (5, 25, 31, 32, 33, 34, 35, 36,
                            37, 40, 43) else groups
                for i, groups in enumerate(saved))
            ungated = [_scrub_result_string(c)
                       for c in SCRUB_CASES]
        finally:
            jobs._RESULT_PATTERN_TRIGGERS = saved
        self.assertEqual(gated, ungated)
        # Spot-check the gated patterns still redact.
        self.assertIn(R, _scrub_result_string(
            "password=" + V))
        self.assertIn(R, _scrub_result_string(
            "pass"+"word"+chr(61)+chr(39)+"abcd"+"efgh"+chr(39)))

    def test_invisible_table_parity(self):
        for cp in range(0x2000, 0x2100):
            ch = chr(cp)
            self.assertEqual(
                bool(jobs._INVISIBLE_RE.match(ch)),
                cp in jobs._INVISIBLE_TABLE, hex(cp))
        for cp in (0x00AD, 0x034F, 0x061C, 0x115F, 0x17B4,
                   0x180B, 0x2800, 0x3164, 0xFE00, 0xFEFF,
                   0xFFA0, 0xFFF9, 0x13430, 0x1BCA0,
                   0x1D173, 0xE0001, 0xE0020, 0xE0100):
            ch = chr(cp)
            self.assertEqual(
                bool(jobs._INVISIBLE_RE.match(ch)),
                cp in jobs._INVISIBLE_TABLE, hex(cp))


if __name__ == "__main__":
    unittest.main()
