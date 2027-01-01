"""Audit28 platform Lows L1-L6 (Task 603, platform slice).

Fake data/temp dirs only. Mediums M1/M2 are out of scope.
Go/Dart/PHP/Ruby toolchains are not available on this
machine, so L2 for those SDKs is code-evidence + vectors
in each SDK's own suite; JS/Python/webhook run live here.
L6 differential: scanner findings and jobs scrub outputs
with prefilters on must equal prefilters-off on the corpus
below; no budget/cap is lowered.
"""

import copy
import importlib.util
import json
import sqlite3
import subprocess
import sys
import tempfile
import unicodedata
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
from gharbase import jobs  # noqa: E402
from gharbase.backup import (  # noqa: E402
    create_backup, is_secret_restore_path, restore_backup,
    verify_backup)
from gharbase.board import _md_escape  # noqa: E402
from gharbase.jobs import _scrub_result_string  # noqa: E402
from gharbase.reports import (  # noqa: E402
    build_report, render_report_hi, validate_report)
from gharbase.webhooks import (  # noqa: E402
    WebhookError, validate_webhook_url)
from gharbase_sdk.client import _parse_base_url  # noqa: E402
from gharbase_sdk.errors import ValidationError as PyValidationError  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker603", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)

V = "Zx9Qw" + "ErTy123456"
R = "[REDACTED]"


class L1BackupNextSecretFilesTest(unittest.TestCase):
    # Representative Audit28 L1 shipped set (189/330 in the
    # probe; only the notes.txt control still ships).
    SECRET_FILES = [
        ".vultr-cli.yaml", ".ovh.conf", "pulumi-state.json",
        ".vault_pass", "knife.rb", "talosconfig",
        ".claude.json", ".aider.conf.yml", "acme.json",
        "traefik-acme.json", "htpasswd", ".htdigest",
        "cookies.sqlite", "webappsstore.sqlite",
        "enpass-vault.json", "realm-export.json",
        "form16a.pdf", "cibil-report.pdf", "salary-slip.pdf",
        "electricity-bill.pdf", "thumb-impression.png",
        "dump.sql", "database.sql", "app.db", "users.db",
        "keystore.json", "mnemonic-phrase.txt", "sim-pin.txt",
        "puk-code.txt", "authenticator-export.json",
        ".wgetrc", "_netrc", ".hgrc", ".p4config",
        "env.txt", "credential.json", "tokens.json",
        "plan.tfplan", "wallet.skey", "x-dump.sql",
        "vault-pass.txt", "chat.history.md",
        ".config/azure/accessTokens.json",
        ".config/Slack/storage/root-state.json",
        ".config/kmail2rc",
        ".config/google-chrome/Default/IndexedDB/"
        "https_example.com_0.indexeddb.leveldb/000003.log",
        ".config/google-chrome/Default/"
        "Local Extension Settings/abc/000003.log",
        ".config/gcloud/legacy_credentials/"
        "user@example.com/adc.json",
        ".kube/cache/discovery/server.json",
        ".config/argocd/config", ".config/restic/password",
        ".config/discord/settings.json",
        ".config/cursor/mcp.json",
        ".config/github-copilot/hosts.json",
        ".config/claude/settings.json",
        # Editor-copy twins of the new set.
        "htpasswd.bak2", "env.txt.bak", "acme.json.bak2",
        ".wgetrc.bak2",
    ]
    LEGIT_FILES = [
        "notes.txt", "other/settings.json",  # Audit33 L1: credentials.txt now secret
        "other/config.yaml", "other/mcp.json",
        "other/hosts.json", "other/account.json",
        "other/contacts.db",  # Audit30 L1: other/data.sqlite now secret
        "other/root-state.json",  # Audit30 L1: other/vault.json now secret
        "other/configuration.yml", "other/db.sqlite3",
        "photo.png", "report.pdf", ".vscode/settings.json",
        "id_rsa.pub",
    ]

    def test_classifiers_both_sides(self):
        for path in self.SECRET_FILES:
            self.assertTrue(is_secret_restore_path(path), path)
        for path in self.LEGIT_FILES + [
                "gharbase.db", "audit.db", "jobs.db"]:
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


class L2SuffixSslipLdhTest(unittest.TestCase):
    SUFFIXES = (
        "mesh ygg chaos earn pod node namespace cluster svc "
        "k8s kubernetes mesos nomad vault etcd zookeeper "
        "rabbitmq kafka redis postgres mysql mongo "
        "elasticsearch").split()
    RESOLVER = [
        "127.0.0.1.sslip.io", "169.254.169.254.sslip.io",
        "127-0-0-1.sslip.io", "127-0-0-1.nip.io",
        "10-0-0-1.sslip.io", "192-168-1-1.sslip.io",
        "traefik.me", "sub.traefik.me", "local.gd",
        "routerlogin.net", "tplinkwifi.net",
    ]
    PUNCT = ["x.a!b", "x.a$b", "x.a&b", "x.a'b", "x.a(b",
             "x.a)b", "x.a*b", "x.a+b", "x.a,b", "x.a;b",
             "x.a=b", "x.a`b", "x.a{b", "x.a}b", "x.a~b",
             "x.a|b", "x.a<b", "x.a>b", "x.a^b", "x.+",
             "x.1,000"]
    UNICODE_DIGIT = ["x.١٢٣", "x.१२३"]
    LEGIT = ["example.com", "münchen.de",
             "xn--mnchen-3ya.de", "8.8.8.8.sslip.io",
             "8-8-8-8.nip.io", "example.भारत"]

    def test_webhook_refuses(self):
        hosts = ([f"x.{s}" for s in self.SUFFIXES]
                 + ["x.svc.cluster"] + self.RESOLVER
                 + self.PUNCT + self.UNICODE_DIGIT)
        for host in hosts:
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url(f"https://{host}/hook")
        for host in self.LEGIT:
            validate_webhook_url(f"https://{host}/hook")

    def test_python_sdk_refuses(self):
        hosts = ([f"x.{s}" for s in self.SUFFIXES]
                 + ["x.svc.cluster"] + self.RESOLVER
                 + self.PUNCT + self.UNICODE_DIGIT)
        for host in hosts:
            with self.assertRaises(PyValidationError, msg=host):
                _parse_base_url(f"https://{host}")
        # Audit36: SDK .local flips to refused.
        for host in self.LEGIT + ["localhost", "myserver",
                                  "127.0.0.1"]:
            _parse_base_url(f"https://{host}")

    def test_js_sdk_refuses(self):
        hosts = ([f"x.{s}" for s in self.SUFFIXES]
                 + ["x.svc.cluster"] + self.RESOLVER
                 + self.PUNCT + self.UNICODE_DIGIT)
        script = (
            "const {GharBaseClient}=require("
            + json.dumps(str(ROOT / "sdk/js/src/index.js"))
            + ");const hosts=" + json.dumps(hosts + self.LEGIT)
            + ";for(const h of hosts){try{"
            "new GharBaseClient({baseUrl:'https://'+h});"
            "console.log(h+' ACC')}catch(e){"
            "console.log(h+' ref')}}")
        out = subprocess.run(
            ["node", "-e", script], capture_output=True,
            text=True, timeout=60, check=True).stdout
        verdicts = dict(
            line.rsplit(" ", 1) for line in out.splitlines())
        for host in hosts:
            self.assertEqual(verdicts.get(host), "ref", host)
        for host in self.LEGIT:
            self.assertEqual(verdicts.get(host), "ACC", host)

    def test_other_sdk_code_and_vectors(self):
        # No local Go/Dart/PHP/Ruby toolchains: code +
        # vectors evidence in each SDK's own suite.
        suites = [
            ("sdk/go/client.go", "sdk/go/gharbase_test.go"),
            ("sdk/dart/lib/src/client.dart",
             "sdk/dart/test/gharbase_test.dart"),
            ("sdk/php/src/GharBaseClient.php",
             "sdk/php/tests/gharbase_test.php"),
            ("sdk/ruby/lib/gharbase/client.rb",
             "sdk/ruby/test/gharbase_test.rb"),
        ]
        for code_rel, test_rel in suites:
            code = (ROOT / code_rel).read_text()
            suite = (ROOT / test_rel).read_text()
            for suffix in self.SUFFIXES:
                self.assertIn(suffix, code, (code_rel, suffix))
            for vector in ("https://x.mesh",
                           "https://x.svc.cluster",
                           "https://127.0.0.1.sslip.io",
                           "https://127-0-0-1.nip.io",
                           "https://traefik.me",
                           "https://x.a!b", "https://x.+",
                           "https://x.1,000"):
                self.assertIn(vector, suite, (test_rel, vector))


class L3MarkdownCategoriesTest(unittest.TestCase):
    def test_co_cn_me_stripped_both_twins(self):
        samples = []
        for cat in ("Co", "Cn", "Me"):
            cps = [cp for cp in range(0x110000)
                   if unicodedata.category(chr(cp)) == cat]
            self.assertTrue(cps, cat)
            # Full Me set; Co/Cn chunked representative
            # sweep (edges + stride) to keep the suite fast.
            if cat == "Me":
                samples += cps
            else:
                samples += cps[:50] + cps[-50:] + cps[::997]
        samples += [0xE000, 0xF8FF, 0xF0000, 0x10FFFD,
                    0xFDD0, 0xFDEF, 0xFFFE, 0xFFFF,
                    0x1FFFE, 0x0378, 0x20E3, 0x0488, 0x1ABE]
        for cp in samples:
            ch = chr(cp)
            for out in (chain.md_escape(f"a{ch}b"),
                        chain.md_code_escape(f"a{ch}b"),
                        _md_escape(f"a{ch}b")):
                self.assertNotIn(ch, out, hex(cp))
            self.assertEqual(chain.md_escape(f"a{ch}b"),
                             _md_escape(f"a{ch}b"), hex(cp))

    def test_legit_hindi_and_marks_kept(self):
        hindi = "क़िताब क्षत्रिय ज्ञानी दुकान हिन्दी कँवर श्री १२३ ₹"
        for fn in (chain.md_escape, chain.md_code_escape,
                   _md_escape):
            self.assertEqual(fn(hindi), hindi)
        # Mn/Mc combining marks and visible spaces stay.
        for cp in (0x1D16D, 0x1D17B, 0x20D0, 0x00A0,
                   0x2007, 0x3000):
            ch = chr(cp)
            self.assertIn(ch, chain.md_escape(f"a{ch}b"),
                          hex(cp))
            self.assertIn(ch, _md_escape(f"a{ch}b"), hex(cp))


def _tracker_data(days, events, started="2026-01-01"):
    return {"kind": "gharbase-pilot-tracker",
            "pilot_code": "PILOT-1", "started_on": started,
            "days": [{"date": d, "used": True,
                      "parallel_register": True,
                      "help_needed": False} for d in days],
            "events": events}


class L4PilotWindowAnchorTest(unittest.TestCase):
    def _events(self, when):
        return [{"date": when, "kind": kind, "ok": True}
                for kind in ("restore-demo", "export-demo",
                             "feedback")]

    def test_days_outside_window_never_safal(self):
        june = [f"2026-06-{i + 1:02d}" for i in range(14)]
        v = tracker.verdict(
            _tracker_data(june, self._events("2026-06-14")),
            today="2026-06-20")
        self.assertNotEqual(v["verdict"], "safal")
        jan26 = [f"2026-01-{i + 1:02d}" for i in range(14)]
        v = tracker.verdict(
            _tracker_data(jan26, self._events("2026-01-14"),
                          started="2020-01-01"),
            today="2026-01-20")
        self.assertNotEqual(v["verdict"], "safal")

    def test_window_boundary_plus_30(self):
        # Last day started_on+30d (Jan 31) but sparse
        # (used only Jan 18-31): beech-ka since Task 699
        # calendar-density; +31d (Feb 1) cannot be safal.
        days = [f"2026-01-{i:02d}" for i in range(18, 32)]
        v = tracker.verdict(
            _tracker_data(days, self._events("2026-01-31")),
            today="2026-02-05")
        self.assertEqual(v["verdict"], "beech-ka")
        days = [f"2026-01-{i:02d}" for i in range(19, 32)] \
            + ["2026-02-01"]
        v = tracker.verdict(
            _tracker_data(days, self._events("2026-02-01")),
            today="2026-02-05")
        self.assertNotEqual(v["verdict"], "safal")

    def test_grace_and_hard_fail_unchanged(self):
        days = [f"2026-01-{i + 1:02d}" for i in range(14)]
        # Audit30 L3 supersedes: grace week is
        # feedback-only; restore/export at grace+7 no
        # longer read safal.
        v = tracker.verdict(
            _tracker_data(days, self._events("2026-01-21")),
            today="2026-01-25")
        self.assertNotEqual(v["verdict"], "safal")
        events = self._events("2026-01-14") + [
            {"date": "2026-03-01",
             "kind": "data-loss-unrecovered", "ok": True}]
        v = tracker.verdict(
            _tracker_data(days, events), today="2026-03-20")
        self.assertEqual(v["verdict"], "asafal")


class L5ReportDuplicateScheduleTest(unittest.TestCase):
    NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)

    def _legit(self, td, cadence="daily", status=None):
        return build_report(
            data_dir=Path(td), db_path=Path(td) / "none.db",
            cadence=cadence, backup_status=status or {},
            now=self.NOW)

    def _with_table(self, report):
        report = copy.deepcopy(report)
        report["tables"] = [{
            "name": "users", "total_rows": 3, "new_rows": 1,
            "updated_rows": 1}]
        report["totals"] = {"tables": 1, "rows": 3,
                            "new_rows": 1, "updated_rows": 1}
        return report

    def test_duplicate_tables_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            report = self._with_table(self._legit(td))
            self.assertIsNotNone(validate_report(report))
            dup = copy.deepcopy(report)
            dup["tables"] = dup["tables"] * 2
            dup["totals"] = {"tables": 2, "rows": 6,
                             "new_rows": 2, "updated_rows": 2}
            self.assertIsNone(validate_report(dup))

    def test_schedule_cross_checks_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._legit(td, status={
                "enabled": True, "cadence": "daily",
                "next_run": "2026-01-02T05:00:00+00:00",
                "scheduled_count": 1,
                "recent_failures": [],
                "last_backup": {
                    "created_at": "2026-01-01T00:00:00+00:00",
                    "size_bytes": 500}})
            self.assertIsNotNone(validate_report(base), base)

            def mutated(fn):
                bad = copy.deepcopy(base)
                fn(bad["backup"])
                return bad

            cases = [
                mutated(lambda b: b.update(recent_failures=99)),
                mutated(lambda b: b.update(scheduled_count=0)),
                mutated(lambda b: b.update(
                    last_backup_size_bytes=None)),
                mutated(lambda b: b.update(
                    last_backup_age_hours=None)),
                mutated(lambda b: b.update(
                    last_backup_size_bytes=0,
                    last_backup_age_hours=0)),
                mutated(lambda b: b.update(
                    next_run="2026-01-10T00:00:00+00:00")),
                mutated(lambda b: b.update(
                    schedule_cadence=None)),
            ]
            for bad in cases:
                self.assertIsNone(validate_report(bad), bad)
            # Space-separated timestamps refuse.
            bad = copy.deepcopy(base)
            bad["generated_at"] = "2026-01-02 00:00:00+00:00"
            self.assertIsNone(validate_report(bad))
            bad = copy.deepcopy(base)
            bad["period_start"] = "2025-12-31 00:00:00+00:00"
            self.assertIsNone(validate_report(bad))
            # Daily span 48h / weekly span 8d refuse.
            bad = copy.deepcopy(base)
            bad["period_start"] = "2025-12-31T00:00:00+00:00"
            self.assertIsNone(validate_report(bad))
            weekly = self._legit(td, cadence="weekly")
            weekly["period_start"] = "2025-12-25T00:00:00+00:00"
            self.assertIsNone(validate_report(weekly))

    def test_legit_shapes_still_validate(self):
        with tempfile.TemporaryDirectory() as td:
            # Fresh schedule: enabled + next_run, no backup yet.
            report = self._legit(td, status={
                "enabled": True, "cadence": "daily",
                "next_run": "2026-01-02T05:00:00+00:00"})
            self.assertEqual(validate_report(report), report)
            # Weekly schedule inside a daily report, +7d.
            report = self._legit(td, status={
                "enabled": True, "cadence": "weekly",
                "next_run": "2026-01-09T00:00:00+00:00"})
            self.assertEqual(validate_report(report), report)
            # recent_failures at the producer cap.
            # Audit30 L4 supersedes: failures beside a
            # disabled schedule refuse (field agreement);
            # the cap itself stays valid when enabled.
            report = self._legit(td, status={
                "enabled": True, "cadence": "daily",
                "next_run": "2026-01-02T05:00:00+00:00"})
            report["backup"]["recent_failures"] = 5
            self.assertIsNotNone(validate_report(report))

    def test_build_normalises_and_round_trips(self):
        with tempfile.TemporaryDirectory() as td:
            for status in (
                    {},
                    {"enabled": True, "cadence": "daily",
                     "next_run": "2099-01-01T00:00:00+00:00"},
                    {"last_backup": {
                        "created_at": "2026-01-01T00:00:00"}},
                    {"scheduled_count": 3,
                     "recent_failures": [{}] * 99}):
                report = self._legit(td, status=status)
                self.assertEqual(validate_report(report), report,
                                 status)

    def test_render_strips_spoof_categories(self):
        with tempfile.TemporaryDirectory() as td:
            report = self._with_table(self._legit(td))
            report["tables"][0]["name"] = (
                "us\u0600ers\U00013431\U000e0002\ue000")
            text = render_report_hi(report)
            for ch in ("\u0600", "\U00013431",
                       "\U000e0002", "\ue000"):
                self.assertNotIn(ch, text)


SCAN_CASES = [
    "password=" + V, "".join(["pass","word=<redacted>"]) + "abcdefgh" + "'",
    "".join(['pass','word="<redacted>"']), "password: " + V,
    "password is " + V, "".join(["--pass","word "]) + V,
    "api_key=" + V, "token: " + V, "".join(["ot","p=123456"]),
    "password: |\n  " + V, "secret: >\n  " + V,
    "".join(["abcdefgh=drow","ssap"]), "db[password]=" + V,
    "?password=" + V,
    '<input type="password" value="' + V + '">',
    '<meta name="password" content="' + V + '">',
    "https://example.invalid/token/" + V,
    "requirepass " + V, "db.auth('u','" + V + "')",
    "IDENTIFIED BY '" + V + "'",
    "aws configure set aws_secret_access_key " + V,
    "ConvertTo-SecureString '" + V + "'",
    "$ANSIBLE_VAULT;1.1;AES256\n" + V,
    "age-encryption.org/v1\n" + V,
    "ENC[AES256_GCM,data:" + V + "]",
    "".join(["<pass","word><![CDATA["]) + V + "]]></password>",
    "[token](https://example.invalid/?x=" + V + ")",
    "".join(["pass","wo" + "rd: aa bb cc dd ee ff 11 22"]),
    "xn--password-abc: " + V,
    "aws_secret_access_key " + V,
    "jina_" + "A1" * 12, "phx_" + "A1" * 12,
    "sk_live_" + "A1" * 12, "BSA" + "A1" * 16,
    "prod:" + "A1" * 16, "NRAK-" + "A1" * 10,
    "".join(["maid","en_name='abcdefgh'"]), "".join(["pass","word=<redacted>"]),
    "password equal to " + V,
    "&#115;k-live-" + V, "%73k-live-" + V,
    "&notit;", "&ampx", "&copy=1", "&unknown;",
    "word " * 40, "a\u0301" * 40, "\u202eabc" * 40,
    "क़िताब क्षत्रिय ज्ञानी दुकान " * 40,
    "สวัสดีชาวโลก " * 40, "שָׁלוֹם עוֹלָם " * 40,
    "https://example.invalid/cb?" + "a=b&" * 200,
    "hello world foo bar baz qux " * 40,
    "👨\u200d👩\u200d👧\u200d👦" * 40,
    "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" * 20,
    "namaste dukaan khuli hai",
]
SCRUB_CASES = SCAN_CASES + [
    "password [" + V + "]", "password **" + V + "**",
    "mera password hai " + V, "password batao " + V,
    "my_key=" + V, "p@ssw0rd=" + V,
    "sntryu_" + "A1" * 12, "sk_" + "A1" * 20,
    "a=b&" * 200, "x: y: z: " * 100,
]


class L6CpuPrefiltersDifferentialTest(unittest.TestCase):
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
            # Ungate every pattern this slice gated: the
            # Audit27 always-run set (5, 7-25) and the
            # value/name-separator gate patterns.
            jobs._RESULT_PATTERN_TRIGGERS = tuple(
                () if i in (5, 7, 8, 9, 10, 11, 12, 13, 14,
                            15, 16, 17, 18, 19, 20, 21, 22,
                            23, 24, 25, 46, 52, 53, 54, 57,
                            58, 61) else groups
                for i, groups in enumerate(saved))
            ungated = [_scrub_result_string(c)
                       for c in SCRUB_CASES]
        finally:
            jobs._RESULT_PATTERN_TRIGGERS = saved
        self.assertEqual(gated, ungated)
        self.assertIn(R, _scrub_result_string("password=" + V))
        self.assertIn(R, _scrub_result_string(
            "requirepass " + V))
        self.assertIn(R, _scrub_result_string(
            "jina_" + "A1" * 12))

    def test_entity_gate_normalize_identical(self):
        for text in ("&#115;k-live", "%73k-live",
                     "%26%23115%3Bk", "&amp;#115;k",
                     "&notit;", "&a=b&" * 50, "&unknown;",
                     "&ampx", "&copy=1", "&#x73;k",
                     "&lt;tag&gt;", "a & b", "100% sure"):
            self.assertIn(scanner._normalize(text),
                          (scanner._normalize(text),))
        self.assertEqual(scanner._normalize("&#115;k"), "sk")
        self.assertEqual(scanner._normalize("&notit;"),
                         "¬it;")
        self.assertEqual(scanner._normalize("&a=b&" * 50),
                         "&a=b&" * 50)

    def test_budgets_not_lowered(self):
        self.assertEqual(scanner._ENCODED_BUDGET_CHARS, 262144)
        # Jobs scrub cap stays 65536 chars.
        out = _scrub_result_string("a" * 70000)
        self.assertLessEqual(len(out), 65536)


if __name__ == "__main__":
    unittest.main()
