"""Audit38 platform Lows L1-L5 (Task 723).

Fake data only. L1 next-next secret files held with
restore parity zero on the probe shapes, notes.txt
and generic exports ship. L2 next fake-TLD / DDNS /
metadata registrable labels refused in webhooks +
SDKs, legit public hosts and deliberate SDK LAN /
private-IP accepts kept, IDNA remainder unchanged.
L3 three-weakness pilot assemblies beech-ka, genuine
dense/weekday and two-weakness assemblies safal.
L4 three-extremes-plus-near-extremes reports refused,
individual boundaries validate. L5 dense provider
pattern-54 anchored spans: differential findings
identical, provider-dense fast vs control.
Superseded Audit37 deliberate remainders, now
stronger: pilot three-weakness stacking, report
near-extreme stacking, backup copy/dated JSON
spellings, webhook/SDK next label sets.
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
from gharbase import backup  # noqa: E402
from gharbase.backup import is_secret_restore_path  # noqa: E402
from gharbase.reports import validate_report  # noqa: E402
from gharbase.webhooks import validate_webhook_url  # noqa: E402
from gharbase_sdk.client import _parse_base_url  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker723", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)

PW = "pass" + "word"
START = date(2026, 1, 1)


def _dstr(i):
    return (START + timedelta(days=i - 1)).isoformat()


class L1BackupNextTest(unittest.TestCase):
    SECRET = [
        # Next app data.json parents, any root.
        ".config/KNX/data.json",
        "Library/Application Support/Elan/data.json",
        "AppData/Roaming/URC/data.json",
        ".local/share/RTI/data.json",
        ".var/app/Uniview/data.json",
        "snap/Exacq/current/data.json",
        ".config/Emerson/data.json",
        ".config/JBL/data.json",
        ".config/Auralic/data.json",
        ".config/Lumin/data.json",
        ".config/Untangle/data.json",
        ".config/PaloAlto/data.json",
        ".config/CheckPoint/data.json",
        # Doc stems, every spelling.
        "amnioscopy-report.pdf", "qsofa.json",
        "news2.csv", "nihss.xlsx", "rankin.docx",
        "barthel.json", "moca.json", "phq9.json",
        "gad7.json", "supar.json", "copeptin.json",
        "apaar.json", "eshram.json", "pm-kisan.json",
        "mgnrega.json", "nfsa.json", "digilocker.json",
        "browsing-history.json", "incognito.json",
        "autofill.json", "exif-gps.json",
        "healthkit.json", "widevine.json",
        "magic-link.json", "trusted-device.json",
        "captcha-answer.json", "nominee.json",
        "specimen-signature.json",
        "thumb-impression.json",
        "fingerprint-card.json", "face-template.json",
        "amnioscopy.copy", "amnioscopy.Json",
        "amnioscopy.JSON", "amnioscopy.json.bak",
        "amnioscopy.json.old", "amnioscopy.json~",
        "amnioscopy (1).json", "copy of amnioscopy.json",
        "amnioscopy-2026-01-01.json", ".amnioscopy.json",
        "amnioscopy.json.txt", "amnioscopy.txt.json",
        # Bare stems x next extensions.
        "qsofa.bak", "qsofa.old", "qsofa.orig",
        "qsofa.save", "qsofa.swp", "qsofa.tmp",
        "qsofa.copy", "qsofa.key", "qsofa.pem",
        "qsofa.crt", "qsofa.cer", "qsofa.der",
        "qsofa.p8", "qsofa.pkcs12", "qsofa.asc",
        "qsofa.gpg", "qsofa.pgp", "qsofa.sig",
        "qsofa.minisig", "qsofa.age", "qsofa.rage",
        "qsofa.agekey", "qsofa.sshkey",
        "face-template.truststore", "apaar.vault",
        # Browser / OS / cloud next files.
        ".config/chromium/Default/Web_Data3",
        ".config/google-chrome/Default/Login_Data",
        ".config/brave/Default/Cookies",
        ".config/microsoft-edge/Default/Login_Data",
        ".config/vivaldi/Default/Login_Data",
        ".config/opera/Default/Login_Data",
        ".mozilla/firefox/profile.default/cert11.db",
        ".mozilla/firefox/profile.default/logins4.json",
        ".mozilla/firefox/profiles.ini",
        ".thunderbird/profiles.ini",
        "Library/Safari/History4.db",
        "Library/Messages/chat4.db",
        "Library/Health/healthdb4.sqlite",
        "Library/Wallet/wallet4.db",
        "Library/Keychains/login4.keychain-db",
        "Library/Cookies/Cookies5.binarycookies",
        "Library/Mail/V13/MailData/Envelope_Index",
        ".env.production", "service-account.json",
        "firebase-adminsdk.json",
        "google-credentials.json", "aws-credentials",
        "azure-credentials", "gcp-key.json",
        "credentials.json2", "private-key.pem2",
        "id_rsa2", "id_ed25519_2", "authorized_keys2",
        ".ssh2/id_rsa", ".gnupg2/secring.gpg",
        ".password-store" + "2/entry.gpg",
        "vault.hcl", "consul.hcl", "nomad.hcl",
        "terraform.tfstate2", ".terraformrc2",
        ".dockercfg2", ".boto2", ".s3cfg2",
        ".git-credentials", ".config/gh/hosts.yml",
        ".composer/auth.json", ".stripe/config.toml",
        ".cache/huggingface/token", ".huggingface/token",
        ".kaggle/kaggle.json", ".clearml.conf",
        ".snyk/config", ".circleci/cli.yml",
        ".rancher/cli2.json", ".ultralytics/settings.json",
        # Archives.
        "backup3.bz3", "data3.tar.xz3", "files3.zip3",
        "documents3.7z3", "photos3.gz3", "users3.br3",
        "payroll3.tar.bz3",
    ]
    LEGIT = [
        "notes.txt", "users.csv", "customers.csv",
        "payroll.xlsx", "users.json", "other/data.json",
        "other/account.json", "other/wallet2.db",
        "other/profile.json", "other/sms.db",
        "token.json", "id_rsa.pub", "client.crt",
        "composer.json", ".vscode/settings.json",
        "report.pdf", "photo.png",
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
        # Representative subset: the fnmatch scan is
        # per-pattern, so every name would make this
        # test minutes long; shape classes are covered.
        for name in [
                ".config/KNX/data.json", "qsofa.json",
                "qsofa.bak", "amnioscopy (1).json",
                "amnioscopy-2026-01-01.json",
                "copy of qsofa.json", ".ssh2/id_rsa",
                "backup3.bz3", ".snyk/config",
                "notes.txt", "other/data.json",
                "token.json", "x/y.txt", "config.json",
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
        "x.dji", "dji", "x.autel", "x.skydio",
        "x.parrot", "x.ehang", "x.joby", "x.archer",
        "x.lilium", "x.volocopter", "x.airbus",
        "x.boeing", "x.lockheed", "x.raytheon",
        "x.eaton", "x.legrand", "x.vertiv", "x.apc",
        "x.belkin", "x.linksys", "x.netgear",
        "x.dlink", "x.asus", "x.acer", "x.foxconn",
        "x.flex", "x.jabil", "x.shell", "x.exxon",
        "x.duke", "x.xcel", "x.brookfield",
        "x.afraid.co", "x.freedns.io", "x.dynu.com",
        "x.changeip.org", "x.dnsdynamic.org",
        "x.entrydns.org", "x.sitelutions.com",
        "x.zoneedit.com", "x.easydns.com",
        "x.dnsexit.com", "x.pinggy.io", "x.zrok.io",
        "x.bore.pub", "x.localhostrun.dev",
        "x.serveo.net", "x.tunnelmole.com",
        "x.localxpose.io", "x.openziti.io", "x.ziti.io",
        "x.xray.org", "x.trojan.org", "x.hysteria.org",
        "x.tuic.org", "x.naiveproxy.org", "x.brook.org",
        "x.gost.org", "127.0.0.1.freedns.io",
        "169.254.169.254.entrydns.org",
        "127.0.0.1.localxpose.io",
        "imds.io", "ec2-metadata.dev",
        "gce-metadata.app", "azure-metadata.xyz",
        "oci-metadata.top", "alibaba-metadata.site",
        "openstack-metadata.online",
        "proxmox-metadata.tech", "xen-metadata.store",
        "kvm-metadata.org", "vmware-metadata.net",
        "digitalocean-metadata.com",
        "latitude-metadata.cloud",
        "metadata.io", "metadata-server.dev",
        "instance-identity.app",
        "security-credentials.xyz", "meta-data.top",
        "userdata.site", "cloud-init.online",
        "configdrive.tech", "metadata.google.internal",
        "instance-data", "metadata.local",
        "metadata.lan", "metadata.home",
        "metadata.corp", "metadata.intranet",
        "metadata", "imds",
    ]
    LEGIT = [
        "example.com", "intel.com", "dji.com",
        "x.dji.com", "shell.com", "afraid.example.com",
        "hostinger.com", "x.hostinger.com",
        "heroku.com", "x.vercel.app", "x.run.app",
        "siemens.example.com", "8.8.8.8.sslip.io",
        "metadata.example.com",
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
                "169.254.169.254", "169.254.169.253",
                "100.100.100.200"]:
            _parse_base_url(f"https://{host}")

    def test_sdk_literal_parity(self):
        needles = ["dji", "volocopter", "afraid",
                   "freedns", "localhostrun", "openziti",
                   "naiveproxy", "ec2-metadata", "imds",
                   "instance-data"]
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
            self.assertIn("audit38", text.lower(), rel)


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

    def test_three_weakness_assemblies_beech_ka(self):
        # 21/30 recorded (7/10 floor), help quarter,
        # feedback grace +7, verdict +14: weak = 3.
        rec = [i for i in range(1, 31)
               if i % 10 not in (3, 6, 9)]
        self.assertEqual(len(rec), 21)
        self.assertEqual(
            self._v(
                [_day(i, help_needed=i in rec[:5])
                 for i in rec],
                _events(rec[-1],
                        ("restore-demo", "export-demo"))
                + _events(rec[-1] + 7, ("feedback",)),
                _dstr(rec[-1] + 14)),
            "beech-ka")
        # 14/20 twin: density floor, help 3, grace.
        rec = [i for i in range(1, 21)
               if i % 10 not in (3, 6, 9)]
        self.assertEqual(len(rec), 14)
        self.assertEqual(
            self._v(
                [_day(i, help_needed=i in rec[:3])
                 for i in rec],
                _events(rec[-1],
                        ("restore-demo", "export-demo"))
                + _events(rec[-1] + 7, ("feedback",)),
                _dstr(rec[-1] + 14)),
            "beech-ka")

    def test_two_weakness_and_genuine_safal(self):
        # Gap 3 + verdict +30: weak = 2, stays safal.
        rec = list(range(4, 25))
        self.assertEqual(
            self._v(
                [_day(i, help_needed=i in (4, 5, 6, 7))
                 for i in rec],
                _events(24), _dstr(54)),
            "safal")
        # Density + grace: weak = 2, stays safal.
        rec = [i for i in range(3, 28) if i % 5 != 0]
        self.assertEqual(
            self._v(
                [_day(i, help_needed=i in rec[:4])
                 for i in rec],
                _events(rec[-1],
                        ("restore-demo", "export-demo"))
                + _events(rec[-1] + 7, ("feedback",)),
                _dstr(rec[-1] + 14)),
            "safal")
        # Used exactly 15/21, grace feedback: weak = 1.
        self.assertEqual(
            self._v(
                [_day(i, used=i <= 14 or i == 19,
                      help_needed=i in (1, 2, 3))
                 for i in range(1, 22)],
                _events(19,
                        ("restore-demo", "export-demo"))
                + _events(26, ("feedback",)),
                _dstr(35)),
            "safal")
        # Genuine dense + weekday-only stay safal.
        self.assertEqual(
            self._v([_day(i) for i in range(1, 15)],
                    _events(14), _dstr(20)),
            "safal")
        days = [_day(i, help_needed=i <= 2)
                for i in range(1, 29)
                if (START + timedelta(days=i - 1))
                .weekday() < 5]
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


def _combined_next7(r):
    r.update(
        tables=[{"name": f"t{i}", "total_rows": 10 ** 9,
                 "new_rows": 1250, "updated_rows": 1250}
                for i in range(200)],
        totals={"tables": 200, "rows": 2 * 10 ** 11,
                "new_rows": 250_000,
                "updated_rows": 250_000},
        tables_skipped=2, text_hi="x" * 19999,
        jobs={"queued": 49_999, "running": 0,
              "done": 19_999, "dead": 0})
    r["users"].update(total=4999, active=1005,
                      admins=55, new_in_period=251)
    r["files"].update(total=399,
                      total_bytes=99_999_999,
                      new_in_period=40)
    r["backup"].update(
        last_backup_age_hours=96,
        last_backup_size_bytes=8 * 10 ** 9,
        recent_failures=2, scheduled_count=50)


def _combined_next7c(r):
    r.update(
        tables=[{"name": f"t{i}",
                 "total_rows": 499_999_999,
                 "new_rows": 624, "updated_rows": 624}
                for i in range(200)],
        totals={"tables": 200, "rows": 99_999_999_800,
                "new_rows": 124_800,
                "updated_rows": 124_800},
        tables_skipped=1, text_hi="x" * 22528,
        jobs={"queued": 126_000, "running": 0,
              "done": 25_000, "dead": 0})
    r["users"].update(total=10050, active=1005,
                      admins=55, new_in_period=251)
    r["files"].update(total=399,
                      total_bytes=99_999_999,
                      new_in_period=40)
    r["backup"].update(
        last_backup_age_hours=96,
        last_backup_size_bytes=4 * 10 ** 9,
        recent_failures=2, scheduled_count=50)


class L4ReportNextTest(unittest.TestCase):
    def test_combined_next_weekly_alt_refused(self):
        self.assertIsNotNone(
            validate_report(_base_report()))
        report = copy.deepcopy(_base_report())
        _combined_next7(report)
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
        alt = copy.deepcopy(_base_report())
        _combined_next7c(alt)
        self.assertIsNone(validate_report(alt))

    def test_individual_boundaries_validate(self):
        def mutated(fn):
            report = copy.deepcopy(_base_report())
            fn(report)
            return report
        cases = [
            lambda r: r.update(text_hi="x" * 19999),
            lambda r: r.update(text_hi="x" * 22528),
            lambda r: r.update(jobs={
                "queued": 49_999, "running": 0,
                "done": 19_999, "dead": 0}),
            lambda r: r["users"].update(
                total=4999, active=1005, admins=55,
                new_in_period=251),
            lambda r: r["users"].update(
                total=10050, active=1005, admins=55,
                new_in_period=251),
            lambda r: (
                r.update(
                    tables=[{"name": "t",
                             "total_rows": 99_999_999_999,
                             "new_rows": 0,
                             "updated_rows": 0}],
                    totals={"tables": 1,
                            "rows": 99_999_999_999,
                            "new_rows": 0,
                            "updated_rows": 0}),
                r["backup"].update(
                    last_backup_size_bytes=4 * 10 ** 9)),
            lambda r: (
                r.update(
                    tables=[{"name": "t",
                             "total_rows": 10 ** 9,
                             "new_rows": 124_999,
                             "updated_rows": 125_000}],
                    totals={"tables": 1,
                            "rows": 10 ** 9,
                            "new_rows": 124_999,
                            "updated_rows": 125_000}),
                r["backup"].update(
                    last_backup_size_bytes=2 * 10 ** 7)),
        ]
        for fn in cases:
            self.assertIsNotNone(
                validate_report(mutated(fn)))


class L5DenseCpuTest(unittest.TestCase):
    SHAPES = {
        "control":
            "hello world this is a normal note about "
            "lunch and weather " * 400,
        "provider":
            ("sk" + "_live_" + "a" * 16 + " "
             + "SG" + "." + "a" * 12 + " "
             + "shpat" + "_" + "a" * 12 + " ") * 400,
        "provider-varied":
            " ".join("sk" + "_live_" + f"{i:016d}"
                     for i in range(200)),
        "sb-secret":
            ("sb" + "_secret_" + "b" * 24 + " ") * 200,
        "quoted-provider":
            ('"' + "sk" + "_live_" + "a" * 16
             + '" ') * 200,
        "assign-provider":
            (PW + "=" + "sk" + "_live_" + "a" * 16
             + " ") * 200,
        "credential":
            ("security_key_id=abc "
             "hardware_token_id=def duress_code=ghi "
             "decoy_" + PW + "=jkl ") * 400,
        "benign-code":
            "def compute_total(items):\n"
            "    return sum(item.price "
            "for item in items)\n" * 100,
    }

    def test_dense54_spans_differential(self):
        for name, text in self.SHAPES.items():
            line = scanner._normalize(text)
            lowered = line.lower() \
                if len(line) >= 128 else None
            spans = scanner._audit38_dense54_spans(
                line, lowered)
            if spans is None:
                continue  # fallback: finditer whole
            expect = [(m.start(), m.end()) for m in
                      scanner._PATTERNS[54][1]
                      .finditer(line)]
            self.assertEqual(spans, expect, name)

    def test_scan_findings_stable(self):
        findings = scanner.scan_text(
            self.SHAPES["provider"],
            allow_exemptions=False,
            allow_fixtures=False)
        self.assertEqual(len(findings), 800)
        self.assertEqual(
            scanner.scan_text(
                self.SHAPES["control"],
                allow_exemptions=False,
                allow_fixtures=False), [])

    def test_provider_dense_fast_vs_control(self):
        def best(text):
            return min(
                self._time(text) for _ in range(5))
        control = best(self.SHAPES["control"])
        provider = best(self.SHAPES["provider"])
        # Same-run ratio is the evidence (shared VM):
        # provider-dense was ~12x control, now <6x,
        # and under an absolute ceiling per char.
        self.assertLess(provider, control * 6 + 0.02)
        self.assertLess(
            provider / len(self.SHAPES["provider"])
            * 1e6, 3.0)

    @staticmethod
    def _time(text):
        start = time.process_time()
        scanner.scan_text(
            text, allow_exemptions=False,
            allow_fixtures=False)
        return time.process_time() - start


if __name__ == "__main__":
    unittest.main()
