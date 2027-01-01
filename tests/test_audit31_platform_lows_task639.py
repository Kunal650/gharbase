"""Audit31 platform Lows L1-L6 (Task 639, platform slice).

Fake data/temp dirs only. Audit31 Medium M1 is Task 635
(parallel branch) and out of scope: M1 name shapes are
pinned only for gate verdict-identity, not redaction.
Go/Dart/PHP/Ruby toolchains are not available on this
machine, so those SDKs are code-evidence + vectors in
each SDK's own suite; JS/Python/webhook run live here.
Deliberate remainders pinned: notes.txt and generic data
exports ship; gaming/brand final labels stay legal;
SDK LAN names (.localdomain, home.arpa, .example,
private metadata IPs) stay legal for self-hosting while
webhooks refuse them; public embedded IPs stay legal;
report new=active and 199 empty tables stay valid.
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
    "pilot_tracker639", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)

V = "Zx9Qw" + "ErTy123456"
PW = "pass" + "word"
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


def _day(date, used=True, help_needed=False,
         parallel=True):
    return {"date": date, "used": used,
            "help_needed": help_needed,
            "parallel_register": parallel}


def _events(date):
    return [{"date": date, "kind": kind, "ok": True}
            for kind in ("restore-demo", "export-demo",
                         "feedback")]


def _tracker(days, events, started="2026-01-01"):
    return {"kind": "gharbase-pilot-tracker",
            "pilot_code": "PILOT-1", "started_on": started,
            "days": days, "events": events}


class L1BackupNextSecretFilesTest(unittest.TestCase):
    SECRET_FILES = (
        "twofas-backup.json winauth.xml freeotp-backup.json "
        "kwallet.salt seafile-data.json paper-wallet.pdf "
        "xpub.txt xprv.txt extended-key.txt "
        "derivation-path.txt hsm_secret router.keys "
        "mongo.archive snapshot.db snapshot.sqlite "
        "backup.db backup.sqlite search.json.mozlz4 "
        "quotamanager firebase-adminsdk.json "
        "firebase-adminsdk-abc123.json "
        "app-credentials.json app_credentials.json "
        "my-wallet.json my_wallet.json my-wallet.db "
        "solana-keypair.json config.production.json "
        "settings.staging.json secrets.live.json "
        "private-config.json internal_config.json "
        "admin-config.json master-config.json "
        "vault.psafe3 profile.mozlz4 data.backup "
        "dump.sql.7z dump.sql.zip full-backup.zip "
        "logs.zip snapshot.7z ypub.txt zpub.txt "
        "dna-report.pdf genome-report.pdf "
        "allergy-report.pdf diagnosis-report.pdf "
        "mental-health-report.pdf kundli.pdf horoscope.pdf "
        "divorce-order.pdf court-case.pdf fir.pdf "
        "chargesheet-copy.pdf bail-bond.pdf summons-copy.pdf "
        "legal-heir.pdf probate-order.pdf khata.pdf "
        "mutation-record.pdf sale-agreement.pdf "
        "rent-receipt.pdf loan-sanction.pdf bank-mandate.pdf "
        "nach-mandate.pdf emandate.pdf premium-receipt.pdf "
        "drug-licence.pdf chassis-report.pdf "
        "1password8/data.json bitwardendesktop/data.json "
        "enpass/data.json keeper/data.json roboform/data.json "
        "stickypassword/data.json authy/data.json "
        "2fas/data.json nordvpn/data.json protonvpn/data.json "
        "mullvad/data.json expressvpn/data.json "
        "surfshark/data.json pia/data.json zoom/data.json "
        "metamask/data.json phantom/data.json "
        "obs/service.json streamlabs/service.json "
        "xsplit/service.json consul/token nomad/token "
        "boundary/token doppler/token bitwarden/token "
        "lastpass/token syncthing/config.xml ipfs/config "
        "ipfs/datastore_spec sui/aliases.json "
        "profile/web_storage/store.db "
        "profile/session_storage/store.db "
        "profile/local_storage/store.db "
        "profile/sync_storage/store.db"
    ).split()
    LEGIT_FILES = (
         "notes.txt archive-notes.txt users.csv users.json "  # Audit33 L1: data.tar.gz now secret
        
        "customers.csv orders.csv payments.csv invoices.csv "
        "payroll.csv salary.csv employees.csv patients.csv "
        "students.csv contacts.vcf address-book.vcf "
        "calendar.ics other/data.json other/service.json"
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
            # Restore parity: secret paths never come back,
            # legit paths do, and verify agrees.
            restored = td / "restored"
            restore_backup(out, restored)
            for rel in self.SECRET_FILES:
                self.assertFalse(
                    (restored / rel).exists(), rel)
            for rel in self.LEGIT_FILES:
                self.assertTrue(
                    (restored / rel).exists(), rel)
            self.assertTrue(verify_backup(out))


class L2SuffixDdnsMetadataTest(unittest.TestCase):
    SUFFIXES = (
        "wpad isatap broadcasthost teredo 6to4 nat64 dns64 "
        "dhcp bootp pxe tftp nfs smb cifs afp webdav caldav "
        "carddav ldap ldaps kerberos radius tacacs snmp "
        "syslog ntp mdns llmnr netbios wins samba cups ipp "
        "airprint chromecast airplay dlna upnp ssdp zigbee "
        "zwave matter homekit alexa smartthings hubitat "
        "homeassistant hass openhab domoticz pihole adguard "
        "unbound powerdns adhoc dht bittorrent hypercore "
        "element signal telegram whatsapp threema briar "
        "session simplex tox jami bigbluebutton fidonet "
        "gemini spartan nex finger whois daytime chargen "
        "echo discard quote systat netstat systat2 time2"
    ).split()
    DDNS = (
        "cloudflareaccess.com ngrok-free.dev telebit.io "
        "telebit.cloud ts.net netbird.io zerotier.com "
        "husarnet.com outray.dev no-ip.net dyndns-home.com "
        "dyndns-office.com dyndns-remote.com "
        "dyndns-server.com dyndns-web.com dyndns-wiki.com "
        "dyndns-blog.com dyndns-at-home.com "
        "dyndns-at-work.com dyndns-pics.com dyndns-ip.com "
        "dyndns.info dyndns.tv dyndns.ws dyndns.name "
        "dyndns.mobi dyndns.cc dyndns.pro dyndns.biz "
        "dyndns.us homeip.net homelinux.com homelinux.net "
        "homelinux.org dnsalias.com dnsalias.net "
        "dnsalias.org dnsdojo.com dontexist.com "
        "dontexist.net doomdns.com getmyip.com gotdns.com "
        "hobby-site.com homeftp.net homeunix.com "
        "is-a-geek.com is-a-chef.com is-an-engineer.com "
        "is-a-linux-user.org kicks-ass.net mine.nu "
        "selfip.com selfip.net servebbs.com serveftp.net "
        "servegame.org servehttp.com serveirc.com "
        "servemp3.com servep2p.com servepics.com "
        "servequake.com serveusers.com simple-url.com "
        "thruhere.net freeddns.org ddns.me dynu.org "
        "changeip.net changeip.org dnsdynamic.net "
        "zoneedit.net cloudns.org"
    ).split()
    METADATA = (
        "metadata.azure.com imds.azure.com instance-metadata "
        "instance-metadata.internal cloud-metadata "
        "cloud-metadata.internal openstack-metadata "
        "metadata-service metadata-service.internal "
        "instance-data-compute metadata-compute "
        "compute-metadata.internal metadata.ec2.internal "
        "metadata.aws.internal metadata.gcp.internal "
        "metadata.openstack.internal "
        "metadata.alibaba.internal metadata.oracle.internal "
        "metadata.oci.internal metadata.compute.internal "
        "imds.local imds.internal imds.corp imds.lan "
        "metadata2.google.internal"
    ).split()
    # Gaming/brand final labels: deliberate legal.
    LEGAL = (
        "zoom teams webex whereby gather spatial vrchat "
        "roblox minecraft steam battle blizzard riot "
        "valorant"
    ).split()

    def _bad_hosts(self):
        return (["x." + s for s in self.SUFFIXES]
                + ["x." + s for s in self.DDNS]
                + self.METADATA)

    def test_counts(self):
        self.assertEqual(len(self.SUFFIXES), 84)
        self.assertEqual(len(self.DDNS), 74)
        self.assertEqual(len(self.METADATA), 25)
        self.assertEqual(len(self.LEGAL), 14)

    def test_webhook(self):
        for host in self._bad_hosts():
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url("https://" + host)
        for label in self.LEGAL:
            validate_webhook_url("https://x." + label)
        validate_webhook_url("https://example.com")
        validate_webhook_url(
            "https://8.8.8.8.app.sslip.io")
        # SDK LAN names stay refused for webhooks.
        for host in ("x.localdomain", "x.home.arpa",
                     "100.100.100.200", "169.254.170.23"):
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url("https://" + host)

    def test_python_sdk(self):
        for host in self._bad_hosts():
            with self.assertRaises(PyValidationError,
                                   msg=host):
                _parse_base_url("https://" + host)
        for label in self.LEGAL:
            _parse_base_url("https://x." + label)
        _parse_base_url("https://example.com")
        _parse_base_url("https://8.8.8.8.app.sslip.io")
        # Deliberate SDK LAN (self-hosting).
        for host in ("x.localdomain", "x.home.arpa",
                     "x.he.net.evil.example",
                     "100.100.100.200", "169.254.170.23"):
            _parse_base_url("https://" + host)

    def test_js_sdk(self):
        hosts = self._bad_hosts() + ["x." + s
                                     for s in self.LEGAL]
        verdicts = _js_verdicts(hosts)
        for host in self._bad_hosts():
            self.assertEqual(verdicts[host], "ref", host)
        for label in self.LEGAL:
            self.assertEqual(
                verdicts["x." + label], "ACC", label)

    def test_other_sdk_code_and_vectors(self):
        needles = ("wpad", "homeassistant",
                   "cloudflareaccess.com", "ts.net",
                   "dyndns-home.com", "metadata.azure.com",
                   "imds.azure.com", "instance-metadata")
        for rel in ("sdk/go/client.go",
                    "sdk/dart/lib/src/client.dart",
                    "sdk/php/src/GharBaseClient.php",
                    "sdk/ruby/lib/gharbase/client.rb"):
            text = (ROOT / rel).read_text()
            for needle in needles:
                self.assertIn(needle, text, (rel, needle))
        for rel in ("sdk/go/gharbase_test.go",
                    "sdk/dart/test/gharbase_test.dart",
                    "sdk/php/tests/gharbase_test.php",
                    "sdk/ruby/test/gharbase_test.rb",
                    "sdk/python/tests/test_sdk.py",
                    "sdk/js/test/gharbase.test.js"):
            text = (ROOT / rel).read_text()
            self.assertIn("https://x.wpad", text, rel)
            self.assertIn("https://metadata.azure.com",
                          text, rel)


class L3PilotEventFloorTest(unittest.TestCase):
    def _v(self, days, events, today="2026-01-25"):
        return tracker.verdict(
            _tracker(days, events), today=today)

    def test_events_first_day_only_not_safal(self):
        days = [_day(f"2026-01-{i:02d}")
                for i in range(1, 15)]
        v = self._v(days, _events("2026-01-01"))
        self.assertEqual(v["verdict"], "beech-ka")
        self.assertFalse(v["checks"]["restore_dikhaya"])
        self.assertFalse(v["checks"]["export_dikhaya"])
        self.assertFalse(v["checks"]["feedback_mila"])

    def test_combined_next4_not_safal(self):
        # 10/14 used, help 3/10, events day 1.
        days = [_day(f"2026-01-{i:02d}", used=i <= 10,
                     help_needed=i <= 3)
                for i in range(1, 15)]
        v = self._v(days, _events("2026-01-01"))
        self.assertEqual(v["verdict"], "beech-ka")

    def test_genuine_late_demo_stays_safal(self):
        days = [_day(f"2026-01-{i:02d}")
                for i in range(1, 15)]
        self.assertEqual(
            self._v(days, _events("2026-01-14"))["verdict"],
            "safal")
        # Events on the 7th used day count.
        self.assertEqual(
            self._v(days, _events("2026-01-07"))["verdict"],
            "safal")
        # Feedback in grace, demos last day: safal (627).
        events = _events("2026-01-14")
        events[-1] = {"date": "2026-01-21",
                      "kind": "feedback", "ok": True}
        self.assertEqual(
            self._v(days, events)["verdict"], "safal")

    def test_latest_decides_around_floor(self):
        days = [_day(f"2026-01-{i:02d}")
                for i in range(1, 15)]
        # Early ok + late fail still fails.
        events = _events("2026-01-01") + [
            {"date": "2026-01-14", "kind": "restore-demo",
             "ok": False},
            {"date": "2026-01-14", "kind": "export-demo",
             "ok": True},
            {"date": "2026-01-14", "kind": "feedback",
             "ok": True}]
        self.assertNotEqual(
            self._v(days, events)["verdict"], "safal")
        # Audit34 L3 supersedes: early fail + late ok
        # is beech-ka (failed demo counts).
        events = [{"date": "2026-01-01", "kind": kind,
                   "ok": False}
                  for kind in ("restore-demo", "export-demo",
                               "feedback")]
        events += _events("2026-01-14")
        self.assertEqual(
            self._v(days, events)["verdict"], "beech-ka")

    def test_627_controls_hold(self):
        # Help over a third of used days fails; grace
        # demos fail; 9 used days is beech-ka.
        days = [_day(f"2026-01-{i:02d}",
                     help_needed=i <= 5)
                for i in range(1, 15)]
        self.assertEqual(
            self._v(days, _events("2026-01-14"))["verdict"],
            "beech-ka")
        days = [_day(f"2026-01-{i:02d}")
                for i in range(1, 15)]
        self.assertNotEqual(
            self._v(days, _events("2026-01-21"))["verdict"],
            "safal")
        days = [_day(f"2026-01-{i:02d}", used=i <= 9)
                for i in range(1, 15)]
        self.assertEqual(
            self._v(days, _events("2026-01-14"))["verdict"],
            "beech-ka")


class L4ReportCrossCheckTest(unittest.TestCase):
    NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)

    def _base(self, td, status=None):
        report = build_report(
            data_dir=Path(td), db_path=Path(td) / "none.db",
            cadence="daily",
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

    def test_combined_inconsistency_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)
            self.assertIsNotNone(validate_report(base))
            bad = copy.deepcopy(base)
            bad["users"] = {"total": 1_000_000, "active": 1,
                            "admins": 1, "new_in_period": 1}
            bad["backup"]["last_backup_age_hours"] = 24 * 7
            bad["backup"]["recent_failures"] = 5
            self.assertIsNone(validate_report(bad))

    def test_each_cross_check_refuses_alone(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)
            bad = copy.deepcopy(base)
            bad["users"] = {"total": 1_000_000, "active": 1,
                            "admins": 1, "new_in_period": 1}
            self.assertIsNone(validate_report(bad))
            bad = copy.deepcopy(base)
            bad["backup"]["last_backup_age_hours"] = 24 * 7
            bad["backup"]["recent_failures"] = 5
            self.assertIsNone(validate_report(bad))

    def test_plausible_shapes_still_validate(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)
            # new == active, 199 empty tables: deliberate.
            ok = copy.deepcopy(base)
            ok["users"] = {"total": 5, "active": 3,
                           "admins": 1, "new_in_period": 3}
            self.assertIsNotNone(validate_report(ok))
            ok = copy.deepcopy(base)
            ok["tables"] = [{
                "name": f"t{i}", "total_rows": 0,
                "new_rows": 0, "updated_rows": 0}
                for i in range(199)]
            ok["totals"] = {"tables": 199, "rows": 0,
                            "new_rows": 0, "updated_rows": 0}
            self.assertIsNotNone(validate_report(ok))
            # failures=5 alone and age 8d/failures=0 (627).
            ok = copy.deepcopy(base)
            ok["backup"]["recent_failures"] = 5
            self.assertIsNotNone(validate_report(ok))
            ok = copy.deepcopy(base)
            ok["backup"]["last_backup_age_hours"] = 24 * 8
            self.assertIsNotNone(validate_report(ok))
            # Age at the failures bound (6d daily) is ok.
            ok = copy.deepcopy(base)
            ok["backup"]["last_backup_age_hours"] = 24 * 6
            ok["backup"]["recent_failures"] = 5
            self.assertIsNotNone(validate_report(ok))

    def test_generated_round_trips(self):
        with tempfile.TemporaryDirectory() as td:
            for status in (
                    {},
                    {"enabled": True, "cadence": "daily",
                     "next_run": "2026-01-02T05:00:00+00:00",
                     "scheduled_count": 1,
                     "recent_failures": [{}] * 5,
                     "last_backup": {
                         "created_at":
                             "2025-12-26T00:00:00+00:00",
                         "size_bytes": 500}},
                    {"enabled": True, "cadence": "daily",
                     "next_run": "2026-01-02T05:00:00+00:00",
                     "scheduled_count": 10 ** 12,
                     "recent_failures": [{}] * 99,
                     "last_backup": {
                         "created_at":
                             "2025-01-01T00:00:00+00:00",
                         "size_bytes": 10 ** 12}}):
                report = build_report(
                    data_dir=Path(td),
                    db_path=Path(td) / "none.db",
                    cadence="daily", backup_status=status,
                    now=self.NOW)
                self.assertEqual(validate_report(report),
                                 report, status)


class L5ScrubScannerCpuGateTest(unittest.TestCase):
    SHAPES = {
        "control": "hello world foo bar baz qux " * 200,
        "xml-next": ('<a xpub="<redacted>" ecg="<redacted>" '
                     'kundli="<redacted>" '
                     'ecg_trace="<redacted>" '
                     'genome="<redacted>"/> ') * 90,
        "quoted-next": ('{"xpub":"<redacted>",'
                        '"ecg":"<redacted>",'
                        '"kundli_chart":"<redacted>"} ') * 90,
        "i18n-underscore": ("mot de passe_abc faire_abc "
                            "kata sandi_abc ") * 150,
        "key-emoji": (PW + "\U0001f511abc12345 ") * 200,
        "path-next": ("https://example.invalid/genome/abc "
                      "https://example.invalid/xpub/def "
                      ) * 100,
    }

    def _corpus(self):
        names = [PW, "secret", "token", "api_key", "otp",
                 "blood_group", "kata kunci", "senha",
                 "residential address", "my_" + PW,
                 "xpub", "ecg_trace", "kundli_chart",
                 "ecg_profile", "genome_sequence",
                 "seed phrase", "db_salt", "aadhaar_number",
                 "mot_de_passe", "faire_abc"]
        values = ["abc", "abcd", V, "1234", "123456",
                  "a" * 16, "correct-horse-battery",
                  "a1=b2=c3=d4", "ab12.cd34",
                  "aa:bb:cc:dd:ee:ff", '"abcd efgh"',
                  '"abcdefgh"', '"abc"']
        seps = ["=", ":", " ", " hai ", " batao ", " is ",
                ",", ";", "|", "->", " [", " **", " ~ "]
        corpus = [n + s + v for n in names for s in seps
                  for v in values]
        corpus += [
            '<input type="' + PW + '" value="abcd">',
            '<meta name="' + PW + '" content="abcd">',
            "host:5432:db:user:abcd",
            "https://example.invalid/token/abcd",
            "?token=" + V, "X-Api-Key: " + V,
            "--" + PW + " " + V,
            PW + " [" + V + "]", PW + " **" + V + "**",
            PW + ":!!binary aGVsbG8=",
            "drowssap=" + V, "db[" + PW + "]=" + V,
            "jina_" + "a" * 16, "$2b$12$" + "a" * 53,
            "re_" + "a" * 24, "hf_" + "a" * 24,
            "dp.st." + V, "organizations/" + "a" * 8
            + "/apikeys/" + "b" * 8,
            PW + "\U0001f511" + V,
            PW + "\u200d" + V,
            "https://example.invalid/genome/" + V,
            "hello world foo bar",
        ]
        return corpus

    def test_jobs_differential(self):
        corpus = self._corpus()[::3]
        saved = jobs._RESULT_PATTERN_TRIGGERS
        gated = [_scrub_result_string(t) for t in corpus]
        jobs._RESULT_PATTERN_TRIGGERS = tuple(
            () for _ in saved)
        try:
            ungated = [_scrub_result_string(t)
                       for t in corpus]
        finally:
            jobs._RESULT_PATTERN_TRIGGERS = saved
        self.assertEqual(gated, ungated)

    def test_scanner_differential(self):
        pad = (" filler words here to make the line long "
               "enough for gates") * 3
        corpus = [t + pad for t in self._corpus()[::7]]
        saved = scanner._PATTERN_PREFILTERS
        gated = [[f.pattern for f in scanner.scan_text(
            t, allow_exemptions=False,
            allow_fixtures=False)] for t in corpus]
        scanner._PATTERN_PREFILTERS = [None] * len(saved)
        try:
            ungated = [[f.pattern for f in scanner.scan_text(
                t, allow_exemptions=False,
                allow_fixtures=False)] for t in corpus]
        finally:
            scanner._PATTERN_PREFILTERS = saved
        self.assertEqual(gated, ungated)

    def test_dense_shapes_no_findings(self):
        for name, text in self.SHAPES.items():
            if name == "key-emoji":
                continue  # name+emoji+value may flag
            self.assertEqual(
                [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False)], [], name)

    def test_caps_unchanged(self):
        self.assertEqual(scanner._ENCODED_BUDGET_CHARS,
                         262144)
        source = (ROOT / "gharbase/jobs.py").read_text()
        self.assertIn("[:65536]", source)


class L6HanifiIdnaTest(unittest.TestCase):
    HOSTS = ["\U00010d00\u00fc.example.com",
             "\U00010d01\u00fc.example.com",
             "\U00010d02\u00fc.example.com"]

    def test_python_and_webhook_refuse(self):
        for host in self.HOSTS:
            with self.assertRaises(PyValidationError,
                                   msg=host):
                _parse_base_url("https://" + host)
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url(
                    "https://" + host + "/hook")

    def test_js_refuses(self):
        verdicts = _js_verdicts(self.HOSTS)
        for host in self.HOSTS:
            self.assertEqual(verdicts[host], "ref", host)

    def test_punycode_and_legit_idn_accepted(self):
        _parse_base_url("https://xn--tda7338k.example.com")
        validate_webhook_url(
            "https://xn--tda7338k.example.com/hook")
        _parse_base_url("https://m\u00fcnchen.de")
        validate_webhook_url("https://m\u00fcnchen.de/hook")

    def test_other_sdk_code_and_vectors(self):
        for rel in ("sdk/go/gharbase_test.go",
                    "sdk/dart/test/gharbase_test.dart",
                    "sdk/php/tests/gharbase_test.php",
                    "sdk/ruby/test/gharbase_test.rb",
                    "sdk/python/tests/test_sdk.py",
                    "sdk/js/test/gharbase.test.js"):
            text = (ROOT / rel).read_text()
            self.assertIn("10d00", text.lower(), rel)


if __name__ == "__main__":
    unittest.main()
