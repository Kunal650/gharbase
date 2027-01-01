"""Audit29 platform Lows L1-L6 (Task 615, platform slice).

Fake data/temp dirs only. Medium M1 is out of scope.
Go/Dart/PHP/Ruby toolchains are not available on this
machine, so those SDKs are code-evidence + vectors in
each SDK's own suite; JS/Python/webhook run live here.
Deliberate remainders pinned: backup benign photos/cards
ship; real public roots .ar/.box stay legal hosts.
"""

import copy
import importlib.util
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import scanner  # noqa: E402
from gharbase import jobs  # noqa: E402
from gharbase.backup import (  # noqa: E402
    create_backup, is_secret_restore_path, restore_backup,
    verify_backup)
from gharbase.jobs import _scrub_result_string  # noqa: E402
from gharbase.reports import build_report, validate_report  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookError, validate_webhook_url)
from gharbase_sdk.client import _parse_base_url  # noqa: E402
from gharbase_sdk.errors import (  # noqa: E402
    ValidationError as PyValidationError)

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker615", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)

V = "Zx9Qw" + "ErTy123456"
R = "[REDACTED]"


def _js_verdicts(hosts):
    script = (
        "import {GharBaseClient} from "
        + json.dumps((ROOT / "sdk/js/src/index.js").as_uri())
        + ";const hosts=" + json.dumps(hosts)
        + ";for(const h of hosts){try{"
        "new GharBaseClient({baseUrl:'https://'+h});"
        "console.log(h+' ACC')}catch(e){"
        "console.log(h+' ref')}}")
    out = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        capture_output=True, text=True, timeout=90,
        check=True).stdout
    return dict(line.rsplit(" ", 1)
                for line in out.splitlines())


class L1BackupNextSecretFilesTest(unittest.TestCase):
    SECRET_FILES = (
        "Login_Data Login_Data_For_Account "
        ".config/google-chrome/Default/Login_Data "
        ".config/google-chrome/Default/Current_Session "
        ".config/google-chrome/Default/Bookmarks "
        "macaroons/admin.macaroon channel.backup "
        "static-channel.backup wallet.seed seeds.txt "
        "words.txt mnemonics.txt paper-wallet.txt "
        "private.txt pin.txt otps.txt codes.txt "
        "magic-link.txt nostr-key.txt nsec.txt dump2.sql "
        "mongo-dump.archive redis-dump.rdb appendonly.aof "
        "data.db3 auth.sqlite3 sessions.sqlite3 x.mdb "
        "x.accdb x.fdb wallet.db.bak wallet.db.copy "
        "credentials.json.copy id_rsa.copy "
        ".aws/credentials.copy .config/hf/token .hf/token "
        ".config/dbt/profiles.yml .config/age/keys.txt "
        ".config/rage/keys.txt .jenkins/credentials.xml "
        ".gitea/app.ini .config/postgres/pgpass.conf "
        ".pgpass2 .mongorc.js .sentryclirc .netrc2 "
        ".config/databricks/config "
        ".config/couchdb/local.ini "
        ".config/Code/User/settings.json "
        "aadhaar-front.png pan-front.png "
        "passport-front.png account-statement.pdf "
        "credit-card-bill.pdf upi-qr.png form-16.pdf "
        "medical-report.pdf prescription.pdf "
        "marksheet.pdf passport-photo.png "
        "school-report.pdf .eksctl/config.yaml vimrc"
    ).split()
    LEGIT_FILES = (
         "notes.txt other/config.yaml "  # Audit33 L1: credentials.txt now secret
        
        "other/settings.json .vscode/settings.json "
        "other/db.sqlite3 photo.png report.pdf "
        "marriage-photo.pdf wedding-card.pdf "
        "family-photo.png group-photo.png selfie.png"
    ).split()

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
            paths = {f["restore_path"]
                     for f in manifest["files"]}
            with zipfile.ZipFile(out) as zf:
                blob = b"".join(zf.read(n)
                                for n in zf.namelist())
            for i, rel in enumerate(self.SECRET_FILES):
                self.assertNotIn(rel, paths, rel)
                self.assertNotIn(
                    f"MARKER{i:03d}PLACEHOLDER".encode(),
                    blob, rel)
            offset = len(self.SECRET_FILES)
            for i, rel in enumerate(self.LEGIT_FILES):
                self.assertIn(rel, paths, rel)
                self.assertIn(
                    f"MARKER{offset + i:03d}PLACEHOLDER"
                    .encode(), blob, rel)
            # Restore parity: shipped set and classifier agree.
            for rel in everything:
                self.assertEqual(
                    rel in paths,
                    not is_secret_restore_path(rel), rel)
            verify_backup(out)
            dest = td / "dest"
            restore_backup(out, dest)
            for rel in self.SECRET_FILES:
                self.assertFalse((dest / rel).exists(), rel)
            for rel in self.LEGIT_FILES:
                self.assertTrue((dest / rel).exists(), rel)


class L2SuffixDdnsEmbeddedTest(unittest.TestCase):
    # 121 of 123 probed suffixes; .ar (ccTLD) and .box
    # (gTLD) are real public roots and stay legal.
    SUFFIXES = (
        "avax bnb matic polygon arb base sui apt near dot "
        "ksm atom osmo inj sei tia hbar algo xtz tezos "
        "flow icp kas ton trx xrp doge ltc bch zec xmr "
        "dash fil storj sia lokinet loki snode oxen "
        "hyphanet retroshare tribler ipns libp2p "
        "multiaddr peer dweb dat hyper ssb scuttlebutt "
        "nostr npub relay matrix mastodon fediverse "
        "activitypub atproto bsky bluesky deployment "
        "ingress endpoint configmap statefulset "
        "daemonset replicaset cronjob container sidecar "
        "istio envoy linkerd memcached nats pulsar "
        "activemq artemis cassandra scylla couchdb "
        "couchbase neo4j arangodb influxdb clickhouse "
        "duckdb sqlite mariadb percona oracle sqlserver "
        "mssql db2 sybase informix firebird telekom "
        "vodafone airtel jio bsnl tplink dlink netgear "
        "asus linksys zyxel mikrotik ubiquiti unifi "
        "openwrt pfsense opnsense synology qnap mycloud "
        "seagate buffalo drobo").split()
    DDNS = (
        "duckdns.org no-ip.org no-ip.com no-ip.biz "
        "no-ip.info dynu.net afraid.org mooo.com "
        "chickenkiller.com strangled.net ignorelist.com "
        "ngrok-free.app ngrok.io ngrok.app "
        "trycloudflare.com loca.lt localtunnel.me "
        "serveo.net pagekite.me bore.pub localhost.run "
        "zrok.io fuf.me ddns.net dyndns.org "
        "changeip.com").split()
    EMBEDDED = [
        "127.0.0.1.sslip.io", "0177.0.0.1.sslip.io",
        "2130706433.sslip.io", "0x7f000001.sslip.io",
        "127.1.sslip.io", "017700000001.nip.io",
        "127.0.0.1.xip.io", "foo.127.0.0.1.nip.io",
        "127-0-0-1.nip.io", "0177-0-0-1.sslip.io",
        "169.254.169.254.nip.io",
    ]
    LEGIT = ["example.com", "hooks.example.com", "x.ar",
             "x.box", "münchen.de", "xn--mnchen-3ya.de",
             "8.8.8.8.sslip.io", "8-8-8-8.nip.io",
             "example.भारत"]

    def _refused(self):
        return ([f"x.{s}" for s in self.SUFFIXES]
                + [f"x.{d}" for d in self.DDNS]
                + ["metadata.goog", "x.metadata.goog"]
                + self.EMBEDDED)

    def test_counts(self):
        self.assertEqual(len(self.SUFFIXES), 121)
        self.assertEqual(len(self.DDNS), 26)

    def test_webhook(self):
        for host in self._refused():
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url(f"https://{host}/hook")
        for host in self.LEGIT:
            validate_webhook_url(f"https://{host}/hook")

    def test_python_sdk(self):
        for host in self._refused():
            with self.assertRaises(PyValidationError,
                                   msg=host):
                _parse_base_url(f"https://{host}")
        # Audit36: SDK .local flips to refused.
        for host in self.LEGIT + ["localhost",
                                  "myserver"]:
            _parse_base_url(f"https://{host}")

    def test_js_sdk(self):
        refused = self._refused()
        verdicts = _js_verdicts(refused + self.LEGIT)
        for host in refused:
            self.assertEqual(verdicts.get(host), "ref", host)
        for host in self.LEGIT:
            self.assertEqual(verdicts.get(host), "ACC", host)

    def test_other_sdk_code_and_vectors(self):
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
            for name in ("duckdns.org", "metadata.goog",
                         "xip.io"):
                self.assertIn(name, code, (code_rel, name))
            for vector in ("https://x.base",
                           "https://x.lokinet",
                           "https://x.mastodon",
                           "https://x.deployment",
                           "https://x.memcached",
                           "https://x.synology",
                           "https://x.duckdns.org",
                           "https://x.ngrok-free.app",
                           "https://x.trycloudflare.com",
                           "https://metadata.goog",
                           "https://0177.0.0.1.sslip.io",
                           "https://2130706433.sslip.io",
                           "https://0x7f000001.sslip.io",
                           "https://127.1.sslip.io",
                           "https://127.0.0.1.xip.io"):
                self.assertIn(vector, suite,
                              (test_rel, vector))


class L3IdnaDivergenceTest(unittest.TestCase):
    # Representative codepoint per refused range; typed
    # label + ü refuses, xn-- form still works.
    CPS = [0x1C80, 0x10800, 0x10980, 0x10B00, 0x10C00,
           0x10E80, 0x10F00, 0x10FB0, 0x1E800]

    def test_typed_refused_xn_accepted(self):
        typed, puny = [], []
        for cp in self.CPS:
            label = chr(cp) + "ü"
            typed.append(label + ".example.com")
            puny.append(
                label.encode("idna").decode()
                + ".example.com")
        for host in typed:
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url(f"https://{host}/hook")
            with self.assertRaises(PyValidationError,
                                   msg=host):
                _parse_base_url(f"https://{host}")
        for host in puny:
            validate_webhook_url(f"https://{host}/hook")
            _parse_base_url(f"https://{host}")
        verdicts = _js_verdicts(typed + puny)
        for host in typed:
            self.assertEqual(verdicts.get(host), "ref", host)
        for host in puny:
            self.assertEqual(verdicts.get(host), "ACC", host)


def _day(d, used=True, par=True, help_needed=False):
    return {"date": d, "used": used,
            "parallel_register": par,
            "help_needed": help_needed}


def _tracker(days, events, started="2026-01-01"):
    return {"kind": "gharbase-pilot-tracker",
            "pilot_code": "PILOT-1", "started_on": started,
            "days": days, "events": events}


def _events(when):
    return [{"date": when, "kind": kind, "ok": True}
            for kind in ("restore-demo", "export-demo",
                         "feedback")]


class L4PilotCombinedTest(unittest.TestCase):
    BASE = [_day(f"2026-01-{i:02d}") for i in range(1, 15)]

    def _v(self, days, events, today="2026-01-20",
           started="2026-01-01"):
        return tracker.verdict(
            _tracker(days, events, started),
            today=today)["verdict"]

    def test_base_safal(self):
        self.assertEqual(
            self._v(self.BASE, _events("2026-01-14")),
            "safal")
        self.assertEqual(
            self._v(self.BASE, _events("2026-01-14") * 50),
            "safal")

    def test_combo_help_assembly_fails(self):
        combo = [_day(f"2026-01-{i:02d}", used=5 <= i <= 14,
                      help_needed=5 <= i < 14)
                 for i in range(1, 15)]
        self.assertNotEqual(
            self._v(combo, _events("2026-01-14")), "safal")

    def test_events_before_first_use_fail(self):
        late = [_day(f"2026-01-{i:02d}")
                for i in range(10, 24)]
        self.assertNotEqual(
            self._v(late, _events("2026-01-01"),
                    today="2026-01-25"), "safal")

    def test_latest_demo_decides(self):
        fail_first = [{"date": "2026-01-13",
                       "kind": "restore-demo", "ok": False}]
        # Audit34 L3 supersedes: a failed demo counts
        # even when a later ok exists (beech-ka).
        self.assertEqual(
            self._v(self.BASE,
                    fail_first + _events("2026-01-14")),
            "beech-ka")
        fail_last = [{"date": "2026-01-15",
                      "kind": "restore-demo", "ok": False}]
        self.assertNotEqual(
            self._v(self.BASE,
                    _events("2026-01-14") + fail_last),
            "safal")

    def test_held_controls(self):
        for used, want in ((9, "beech-ka"), (10, "safal"),
                           (11, "safal")):
            # Audit34 L3: used days at the end (a long
            # unused tail is no longer safal); the
            # used-ratio boundary intent is unchanged.
            days = [_day(f"2026-01-{i:02d}",
                         used=i > 14 - used)
                    for i in range(1, 15)]
            self.assertEqual(
                self._v(days, _events("2026-01-14")),
                want, used)
        days = [_day(f"2026-01-{i:02d}", used=i <= 10,
                     par=i <= 10) for i in range(1, 15)]
        self.assertNotEqual(
            self._v(days, _events("2026-01-14")), "safal")
        days = [_day(f"2026-01-{i:02d}")
                for i in range(1, 14)] + [_day("2026-01-31")]
        self.assertNotEqual(
            self._v(days, _events("2026-01-14"),
                    today="2026-02-05"), "safal")
        self.assertEqual(
            self._v(self.BASE, _events("2026-01-14"),
                    started="2026-01-02"), "beech-ka")


class L5ReportCrossFieldTest(unittest.TestCase):
    NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)

    def _base(self, td, status=None, cadence="daily"):
        report = build_report(
            data_dir=Path(td), db_path=Path(td) / "none.db",
            cadence=cadence,
            backup_status=status if status is not None else {
                "enabled": True, "cadence": "daily",
                "next_run": "2026-01-02T05:00:00+00:00",
                "scheduled_count": 1, "recent_failures": [],
                "last_backup": {
                    "created_at": "2026-01-01T00:00:00+00:00",
                    "size_bytes": 500}},
            now=self.NOW)
        report["tables"] = [{
            "name": "items", "total_rows": 10,
            "new_rows": 2, "updated_rows": 1}]
        report["totals"] = {"tables": 1, "rows": 10,
                            "new_rows": 2, "updated_rows": 1}
        report["users"] = {"total": 5, "active": 3,
                           "admins": 1, "new_in_period": 1}
        report["files"] = {"total": 4, "total_bytes": 1000,
                           "new_in_period": 1}
        report["jobs"] = {"queued": 0, "running": 0,
                          "done": 2, "dead": 0}
        return report

    def test_generated_round_trips(self):
        with tempfile.TemporaryDirectory() as td:
            for status in (
                    {},
                    {"enabled": True, "cadence": "weekly",
                     "next_run": "2026-01-03T00:00:00+00:00"},
                    {"enabled": True, "cadence": "daily",
                     "next_run": "2026-01-09T00:00:00+00:00",
                     "scheduled_count": 10 ** 12,
                     "last_backup": {
                         "created_at":
                             "2016-01-01T00:00:00+00:00",
                         "size_bytes": 10 ** 12}}):
                report = build_report(
                    data_dir=Path(td),
                    db_path=Path(td) / "none.db",
                    cadence="daily", backup_status=status,
                    now=self.NOW)
                self.assertEqual(validate_report(report),
                                 report, status)

    def test_legit_shapes_validate(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)
            self.assertIsNotNone(validate_report(base))
            weekly = self._base(td, status={
                "enabled": True, "cadence": "weekly",
                "next_run": "2026-01-09T00:00:00+00:00"})
            self.assertIsNotNone(validate_report(weekly))
            huge = copy.deepcopy(base)
            huge["tables"][0].update(
                total_rows=5 * 10 ** 11, new_rows=0,
                updated_rows=0)
            huge["totals"].update(
                rows=5 * 10 ** 11, new_rows=0, updated_rows=0)
            # Audit34 L4: backup size must be plausible
            # beside the row count.
            huge["backup"]["last_backup_size_bytes"] = \
                10 * 1024 ** 3
            self.assertIsNotNone(validate_report(huge))
            admin = copy.deepcopy(base)
            admin["users"] = {"total": 1, "active": 1,
                              "admins": 1, "new_in_period": 1}
            self.assertIsNotNone(validate_report(admin))

    def test_cross_field_refusals(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)

            def mut(fn):
                bad = copy.deepcopy(base)
                fn(bad)
                return bad

            cases = [
                mut(lambda r: r.update(tables_skipped=99)),
                mut(lambda r: r.update(
                    tables_skipped=10 ** 12)),
                mut(lambda r: r.update(jobs={
                    "queued": 10 ** 12, "running": 10 ** 12,
                    "done": 10 ** 12, "dead": 10 ** 12})),
                mut(lambda r: r["files"].update(
                    total=0, total_bytes=10 ** 12,
                    new_in_period=0)),
                mut(lambda r: r["files"].update(
                    total=10 ** 12, total_bytes=0)),
                mut(lambda r: r["users"].update(
                    new_in_period=5, active=1)),
                mut(lambda r: r["backup"].update(
                    last_backup_age_hours=24 * 365)),
                mut(lambda r: r["backup"].update(
                    last_backup_age_hours=24 * 365 * 10)),
                mut(lambda r: r["backup"].update(
                    next_run="2026-01-09T00:00:00+00:00")),
                mut(lambda r: r["backup"].update(
                    schedule_cadence="weekly",
                    next_run="2026-01-03T00:00:00+00:00")),
                mut(lambda r: r["backup"].update(
                    scheduled_count=10 ** 12)),
                mut(lambda r: r["backup"].update(
                    last_backup_size_bytes=10 ** 12)),
            ]
            for bad in cases:
                self.assertIsNone(validate_report(bad), bad)


SCAN_CASES = [
    "pass" + "word=" + V, "pass" + "word: " + V,
    "pass" + "word is " + V, chr(45) * 2 + "pass" + "word " + V,
    "api" + "_key=" + V, "tok" + "en: " + V,
    "ot" + "p=" + str(123456), "pin" + "=" + str(1234), "cv" + "v=" + str(123),
    "pass" + "word: |\n  " + V,
    "sec" + "ret: >\n  " + V,
    "db[pass" + "word]=" + V, "?pass" + "word=" + V,
    '<input type="pass' + 'word" value="' + V + '">',
    "https://example.invalid/tok" + "en/" + V,
    "require" + "pass " + V,
    "jina_" + "A1" * 12, "sk_live_" + "A1" * 12,
    "blood" + "_group=" + V,
    "mera pass" + "word hai " + V,
    "https://example.invalid/path?x=1&y=2 " * 40,
    "բարև աշխարհ գաղտնաբառ " * 40,
    "안녕하세요 세계 비밀번호 " * 40,
    "ਸਤਿ ਸ੍ਰੀ ਅਕਾਲ ਗੁਪਤ ਸ਼ਬਦ " * 40,
    "hello world foo bar baz qux " * 40,
    "namaste dukaan khuli hai",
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
        gated = [_scrub_result_string(c) for c in SCAN_CASES]
        saved = jobs._RESULT_PATTERN_TRIGGERS
        try:
            jobs._RESULT_PATTERN_TRIGGERS = tuple(
                () for _ in saved)
            ungated = [_scrub_result_string(c)
                       for c in SCAN_CASES]
        finally:
            jobs._RESULT_PATTERN_TRIGGERS = saved
        self.assertEqual(gated, ungated)
        self.assertIn(R, _scrub_result_string(
            "pass" + "word=" + V))
        self.assertIn(R, _scrub_result_string(
            "jina_" + "A1" * 12))

    def test_credential_key_verdicts(self):
        key = jobs._is_credential_payload_key
        for name in ("pass" + "word", "api" + "_key",
                     "blood" + "_group", "credential_" * 500):
            self.assertTrue(key(name), name[:30])
        for name in ("token_count", "a" * 5000,
                     "pass" + "word_" + "a" * 5000,
                     "user_" * 1000, "a_b_" * 2000):
            self.assertFalse(key(name), name[:30])

    def test_budgets_not_lowered(self):
        self.assertEqual(scanner._ENCODED_BUDGET_CHARS,
                         262144)
        out = _scrub_result_string("a" * 70000)
        self.assertLessEqual(len(out), 65536)


if __name__ == "__main__":
    unittest.main()
