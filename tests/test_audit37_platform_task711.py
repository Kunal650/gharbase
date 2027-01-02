"""Audit37 platform Lows L1-L5 (Task 711).

Fake data only. L1 next secret files held with
restore parity zero on the probe shapes, notes.txt
and generic exports ship. L2 registrable-label
TLD-variant matching in webhooks + SDKs, legit
public hosts accept. L3 density-exact / started-gap
pilot assemblies beech-ka, genuine dense/weekday
safal. L4 combined-next report + weekly twin
refused, individual boundaries validate. L5
anchored dense scrub + scanner sequence prefilter:
differential verdicts identical, dense shapes fast
vs control. Superseded Audit36 deliberate
remainders, now stronger: pilot 2/3 recording
density, report boundary stacking, backup
numbered twins, webhook/SDK next-TLD twins.
"""

import copy
import fnmatch
import importlib.util
import sys
import time
import unittest
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import scanner  # noqa: E402
from gharbase import backup, jobs  # noqa: E402
from gharbase.backup import is_secret_restore_path  # noqa: E402
from gharbase.reports import validate_report  # noqa: E402
from gharbase.webhooks import validate_webhook_url  # noqa: E402
from gharbase_sdk.client import _parse_base_url  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker711", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)

PW = "pass" + "word"
START = date(2026, 1, 1)


def _dstr(i):
    return (START + timedelta(days=i - 1)).isoformat()


class L1BackupNextTest(unittest.TestCase):
    SECRET = [
        # Next app data.json parents, any root.
        ".config/switchbot/data.json",
        "Library/Application Support/intel/data.json",
        "AppData/Roaming/nvidia/data.json",
        ".local/share/helio/data.json",
        # Doc stems.
        "elastography-report.pdf", "ration-card.json",
        "form26as.csv", "experian.xlsx",
        "affidavit.docx", "location-history.json",
        # Bare stems x next extensions.
        "security-key.p12", "yubikey.vault",
        "duress-code.lock", "mac-address.state",
        "android-id.tfstate", "marksheet.sql",
        "session-history.pid", "bootloader.luks",
        # Numbered archives.
        "backup2.tar.lz4", "data2.zip2",
        "photos2.tgz", "payroll2.tar.xz2",
        "users2.7z2", "archive2.br2",
        # Path stores / numbered twins.
        ".config/chromium/Default/Web_Data2",
        ".config/chromium/Default/Top_Sites2",
        ".mozilla/firefox/p.default/cert10.db",
        ".mozilla/firefox/p.default/logins3.json",
        "Library/Safari/History3.db",
        "Library/Messages/chat3.db",
        "Library/Wallet/wallet3.db",
        "Library/Keychains/login3.keychain-db",
        "Library/Cookies/Cookies4.binarycookies",
        ".terraform.d/credentials2.tfrc.json",
        ".azure/accessTokens2.json",
        ".config/gcloud/access_tokens2.db",
        ".docker/buildx/config2.json",
        ".gem/credentials3", ".cargo/credentials3.toml",
        ".pypirc3", ".condarc3", ".Renviron3",
        ".android/adbkey3",
        ".config/Bitwarden/data2.json",
        ".local/share/keyrings/login2.keyring",
        # Parity: lock files classify secret.
        "anything.lock", "sub/dir/x.lock",
    ]
    LEGIT = [
        "notes.txt", "users.csv", "customers.csv",
        "payroll.xlsx", "users.json", "other/data.json",
        "other/account.json", "other/wallet2.db",
        "other/profile.json", "other/sms.db",
        "token.json", "id_rsa.pub", "client.crt",
        "composer.json", ".vscode/settings.json",
    ]

    def test_next_secret_files_held(self):
        for name in self.SECRET:
            self.assertTrue(
                is_secret_restore_path(name), name)

    def test_legit_files_ship(self):
        for name in self.LEGIT:
            self.assertFalse(
                is_secret_restore_path(name), name)

    def test_exclude_matcher_differential(self):
        patterns = tuple(
            backup.fold_restore_path(p) for p in
            backup.DEFAULT_RUNTIME_EXCLUDES
            + backup.DEFAULT_SECRET_EXCLUDES)
        for name in self.SECRET + self.LEGIT + [
                "x/y.txt", "a/b/c.json", "config.json",
                "sub/config.json", "foo/bar.lock"]:
            folded = backup.fold_restore_path(name)
            self.assertEqual(
                backup._exclude_matcher_match(
                    patterns, folded),
                any(fnmatch.fnmatchcase(folded, p)
                    for p in patterns),
                name)


class L2WebhookSdkNextTest(unittest.TestCase):
    BAD = [
        "x.sharp", "sharp", "x.intel", "x.helio",
        "x.no-ip.io", "x.no-ip.co.uk", "x.ngrok.xyz",
        "x.duckdns.dev", "127.0.0.1.ddns.io",
        "169.254.169.254.no-ip.co",
        "metadata.heroku.io", "x.metadata.heroku.xyz",
        "metadata.hostinger.dev", "token.io",
        "iam.dev", "credentials.xyz", "x.siemens.io",
    ]
    LEGIT = [
        "example.com", "intel.com", "hostinger.com",
        "x.hostinger.com", "heroku.com", "x.vercel.app",
        "x.run.app", "siemens.example.com",
        "8.8.8.8.sslip.io",
    ]

    def test_webhook_bad_refused_legit_accept(self):
        for host in self.BAD:
            with self.assertRaises(Exception, msg=host):
                validate_webhook_url(
                    f"https://{host}/hook")
        for host in self.LEGIT:
            validate_webhook_url(f"https://{host}/hook")

    def test_python_sdk_bad_refused_legit_accept(self):
        for host in self.BAD:
            with self.assertRaises(Exception, msg=host):
                _parse_base_url(f"https://{host}")
        for host in self.LEGIT + [
                "x.localhost", "x.docker", "myserver",
                "169.254.169.254"]:
            _parse_base_url(f"https://{host}")

    def test_sdk_literal_parity(self):
        needles = ["sharp", "intel", "helio", "no-ip",
                   "ngrok", "heroku", "metadata"]
        sources = [
            "sdk/js/src/index.js", "sdk/go/client.go",
            "sdk/php/src/GharBaseClient.php",
            "sdk/dart/lib/src/client.dart",
            "sdk/ruby/lib/gharbase/client.rb",
            "gharbase/webhooks.py",
            "sdk/python/gharbase_sdk/client.py",
        ]
        for rel in sources:
            text = (ROOT / rel).read_text()
            for needle in needles:
                self.assertIn(needle, text, (rel, needle))
            self.assertIn("audit37", text.lower(), rel)


def _day(i, used=True, help_needed=False):
    return {"date": _dstr(i), "used": used,
            "parallel_register": True,
            "help_needed": help_needed}


def _events(i, kinds=("restore-demo", "export-demo",
                      "feedback")):
    return [{"date": _dstr(i), "kind": k, "ok": True}
            for k in kinds]


class L3PilotNextTest(unittest.TestCase):
    def _v(self, days, events, today):
        return tracker.verdict(
            {"kind": "gharbase-pilot-tracker",
             "pilot_code": "PILOT-1",
             "started_on": "2026-01-01",
             "days": days, "events": events},
            today=today)["verdict"]

    def test_density_exact_and_gap_beech_ka(self):
        cases = []
        rec = [i for i in range(1, 25) if i % 3 != 0]
        cases.append((
            [_day(i, help_needed=i in (1, 2, 4, 5))
             for i in rec],
            _events(23, ("restore-demo", "export-demo"))
            + _events(30, ("feedback",)), _dstr(53)))
        rec = [i for i in range(1, 31) if i % 3 != 0]
        cases.append((
            [_day(i, help_needed=i in (1, 2, 4, 5, 7))
             for i in rec],
            _events(29, ("restore-demo", "export-demo"))
            + _events(36, ("feedback",)), _dstr(59)))
        cases.append((
            [_day(i, help_needed=i in (8, 9, 10))
             for i in range(8, 22)],
            _events(21, ("restore-demo", "export-demo"))
            + _events(28, ("feedback",)), _dstr(51)))
        for days, events, today in cases:
            self.assertEqual(
                self._v(days, events, today), "beech-ka")

    def test_genuine_dense_weekday_safal(self):
        days = [_day(i) for i in range(1, 15)]
        self.assertEqual(
            self._v(days, _events(14), _dstr(20)),
            "safal")
        days = [_day(i) for i in range(1, 29)
                if i % 7 not in (0, 6)]
        self.assertEqual(len(days), 20)
        self.assertEqual(
            self._v(days, _events(26), _dstr(40)),
            "safal")


def _base_report():
    return {
        "kind": "summary", "cadence": "daily",
        "generated_at": "2026-01-02T00:00:00+00:00",
        "period_start": "2026-01-01T00:00:00+00:00",
        "period_hours": 24,
        "tables": [{"name": "items", "total_rows": 10,
                    "new_rows": 2, "updated_rows": 1}],
        "tables_skipped": 0,
        "totals": {"tables": 1, "rows": 10,
                   "new_rows": 2, "updated_rows": 1},
        "users": {"total": 5, "active": 3, "admins": 1,
                  "new_in_period": 1},
        "files": {"total": 4, "total_bytes": 1000,
                  "new_in_period": 1},
        "jobs": {"queued": 0, "running": 0, "done": 2,
                 "dead": 0},
        "backup": {
            "schedule_enabled": True,
            "schedule_cadence": "daily",
            "next_run": "2026-01-03T00:00:00+00:00",
            "scheduled_count": 1,
            "last_backup_age_hours": 5,
            "last_backup_size_bytes": 500,
            "recent_failures": 0},
        "aggregates_only": True, "text_hi": "x"}


def _combined_next(r):
    r.update(
        tables=[{"name": f"t{i}", "total_rows": 10 ** 9,
                 "new_rows": 1250, "updated_rows": 1250}
                for i in range(200)],
        totals={"tables": 200, "rows": 2 * 10 ** 11,
                "new_rows": 250_000,
                "updated_rows": 250_000},
        tables_skipped=2, text_hi="x" * 22528,
        jobs={"queued": 126_000, "running": 0,
              "done": 25_000, "dead": 0})
    r["users"].update(total=10050, active=1005,
                      admins=55, new_in_period=251)
    r["files"].update(total=400, total_bytes=10 ** 8,
                      new_in_period=40)
    r["backup"].update(
        last_backup_age_hours=96,
        last_backup_size_bytes=4 * 10 ** 9,
        recent_failures=2, scheduled_count=50)


class L4ReportNextTest(unittest.TestCase):
    def test_combined_next_and_weekly_refused(self):
        self.assertIsNotNone(
            validate_report(_base_report()))
        report = copy.deepcopy(_base_report())
        _combined_next(report)
        self.assertIsNone(validate_report(report))
        weekly = copy.deepcopy(report)
        weekly.update(
            cadence="weekly", period_hours=168,
            generated_at="2026-01-08T00:00:00+00:00")
        weekly["backup"].update(
            schedule_cadence="weekly",
            next_run="2026-01-15T00:00:00+00:00",
            last_backup_age_hours=168)
        self.assertIsNone(validate_report(weekly))

    def test_individual_boundaries_validate(self):
        def mutated(fn):
            report = copy.deepcopy(_base_report())
            fn(report)
            return report
        cases = [
            lambda r: r.update(text_hi="x" * 22528),
            lambda r: r.update(jobs={
                "queued": 126_000, "running": 0,
                "done": 25_000, "dead": 0}),
            lambda r: r.update(jobs={
                "queued": 0, "running": 0,
                "done": 25_000, "dead": 0}),
            lambda r: r["users"].update(
                total=10050, active=1005, admins=55,
                new_in_period=251),
        ]
        for fn in cases:
            self.assertIsNotNone(
                validate_report(mutated(fn)))


class L5DenseCpuTest(unittest.TestCase):
    SHAPES = {
        "control":
            "the quick brown fox jumps over the lazy "
            "dog near river bank " * 200,
        "credential":
            "security_key_id=abc hardware_token_id=def "
            "duress_code=ghi decoy_" + PW + "=jkl " * 1,
        "provider":
            ("AI" + "zaSy" + "a" * 16 + " "
             + "AK" + "IA" + "a" * 12 + " "
             + "np" + "m_" + "a" * 12 + " ") * 200,
    }
    SHAPES["credential"] = SHAPES["credential"] * 400

    def test_anchored_sub_differential(self):
        for index in (7, 46, 50):
            pattern, replacement = \
                jobs._RESULT_STRING_PATTERNS[index]
            for name, text in self.SHAPES.items():
                anchored = jobs._audit37_dense_sub(
                    index, pattern, replacement, text)
                self.assertIsNotNone(anchored, (index, name))
                self.assertEqual(
                    anchored,
                    pattern.sub(replacement, text),
                    (index, name))

    def test_scanner_prefilter_differential(self):
        def old(text):
            total, prev = 0, None
            for m in scanner._B64_CHUNK_RE.finditer(text):
                length = m.end() - m.start()
                if prev is None:
                    total = length
                else:
                    gap = text[prev:m.start()]
                    if gap in (" ", "\t", "\n", "-", ".",
                               ",", "|", ":", ";", "_"):
                        total += length
                    elif len(gap) == 1 or \
                            scanner._encoded_gap_kind(
                                gap) is None:
                        total = length
                    else:
                        total += length
                if total >= 24:
                    return True
                prev = m.end()
            return False
        corpus = list(self.SHAPES.values()) + [
            "abcd " * 10, "abcd     efgh ijkl mnop",
            "abcd - efgh - ijkl - mnop - qrst",
            "abcd=\nefgh ijkl mnop qrst uvwx",
            "key=value other=thing " * 50,
            " ".join(["abcd"] * 6),
        ]
        for text in corpus:
            self.assertEqual(
                scanner._encoded_prefilter34_may_yield(
                    text),
                old(text), text[:40])

    def test_dense_shapes_fast_enough(self):
        for name, text in self.SHAPES.items():
            for fn in (jobs._scrub_result_string,
                       scanner.scan_text):
                best = min(
                    self._time(fn, text) for _ in range(3))
                self.assertLess(
                    best / len(text) * 1e6, 6.0,
                    (name, fn.__name__, best))

    @staticmethod
    def _time(fn, text):
        start = time.process_time()
        fn(text)
        return time.process_time() - start


if __name__ == "__main__":
    unittest.main()
