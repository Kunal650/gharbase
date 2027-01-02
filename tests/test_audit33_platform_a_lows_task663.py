"""Audit33 platform Lows L1/L2/L6 (Task 663, slice platform-a).

Fake data/temp dirs only; webhooks never delivered.
Go/Dart/PHP/Ruby toolchains are not available on this
machine, so those SDKs are code-evidence + vectors in
each SDK's own suite (Task 639 pattern); JS/Python/
webhook run live here. Dart/Go/PHP/Ruby refuse every
typed IDN host, so the L6 range pin lives in Python/
webhook/JS plus vectors in all six SDK suites.

Deliberate remainders pinned: notes.txt and generic
data exports (users/customers/payroll/... .csv) ship
in backups; CMS/brand final labels (ghost..hisense,
zoom/webex/whereby) stay legal like the Task 651
CMS/brand set; SDK LAN names (.example lookalikes,
private metadata IPs) stay legal for self-hosting
while webhooks refuse them; example.com stays legal.
Before/after (Audit33 probes on v110 -> this slice):
backup shipped 272/416 -> 25/416 (notes + 24 generic
exports), restore parity 2 disagreements -> 0;
suffix accept-either 203/292 -> 44/292 (CMS/brand),
DDNS/tunnel accept-either 30/84 -> 5/84 (.example SDK
LAN), metadata accept-either 28/79 -> 9/79 (private-IP
SDK LAN), embedded-IP 4/22 -> 0/22 (plex.direct);
IDNA divergent 20/714 -> 0/714.
"""

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from gharbase.backup import (  # noqa: E402
    create_backup, is_secret_restore_path, restore_backup,
    verify_backup)
from gharbase.webhooks import (  # noqa: E402
    WebhookError, validate_webhook_url)
from gharbase_sdk.client import _parse_base_url  # noqa: E402
from gharbase_sdk.errors import (  # noqa: E402
    ValidationError as PyValidationError)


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
    # Every Audit33-probed shipped file except the
    # deliberate remainders, plus the 2 restore-parity
    # disagreements (.age/key.txt, .kube/cache/...).
    SECRET_FILES = (
        ".config/PasswordSafe/data.json .config/Buttercup/data.json .config/Passbolt/data.json "
        ".config/Vaultwarden/data.json .config/GoogleAuthenticator/data.json "
        ".config/MicrosoftAuthenticator/data.json .config/FreeOTP/data.json "
        ".config/andOTP/data.json .config/Aegis/data.json .config/RaivoOTP/data.json "
        ".config/EnteAuth/data.json .config/ProtonAuthenticator/data.json "
        ".config/Anytype/data.json .config/Capacities/data.json .config/Mem/data.json "
        ".config/Reflect/data.json .config/Tana/data.json .config/Roam/data.json "
        ".config/Ulysses/data.json .config/Scrivener/data.json .config/iAWriter/data.json "
        ".config/Typora/data.json .config/MarkText/data.json .config/Zettlr/data.json "
        ".config/Foam/data.json .config/Dendron/data.json .config/Trilium/data.json "
        ".config/SiYuan/data.json .config/AppFlowy/data.json .config/AFFiNE/data.json "
        ".config/Notesnook/data.json .config/Cryptee/data.json .config/Skiff/data.json "
        ".config/Tutanota/data.json .config/ProtonMail/data.json .config/Fastmail/data.json "
        ".config/Thunderbird/data.json .config/Mailspring/data.json .config/BlueMail/data.json "
        ".config/Spike/data.json .config/Superhuman/data.json .config/Shortwave/data.json "
        ".config/Loop/data.json .config/DeltaChat/data.json .config/Beeper/data.json "
        ".config/Ferdium/data.json .config/Franz/data.json .config/Rambox/data.json "
        ".config/Station/data.json .config/Wavebox/data.json .config/Chatterino/data.json "
        ".config/HexChat/data.json .config/WeeChat/data.json .config/Irssi/data.json "
        ".config/Quassel/data.json .config/Konversation/data.json .config/Polari/data.json "
        ".config/Fractal/data.json .config/Nheko/data.json .config/Cinny/data.json "
        ".config/SchildiChat/data.json .config/FluffyChat/data.json .config/Tox/data.json "
        ".config/qTox/data.json .config/Jami/data.json .config/Ring/data.json "
        ".config/Linphone/data.json .config/Zoiper/data.json .config/MicroSIP/data.json "
        ".config/Bria/data.json .config/Blink/data.json .config/Jitsi/data.json "
        ".config/BigBlueButton/data.json .config/NextcloudTalk/data.json "
        ".config/RocketChat/data.json .config/Mattermost/data.json .config/Zulip/data.json "
        ".config/Guilded/data.json .config/Revolt/data.json .config/Stoat/data.json "
        ".config/Fluxer/data.json .config/Spacebar/data.json .config/Lemmy/data.json "
        ".config/Mastodon/data.json .config/Pleroma/data.json .config/Akkoma/data.json "
        ".config/Misskey/data.json .config/Calckey/data.json .config/Firefish/data.json "
        ".config/Sharkey/data.json .config/Bluesky/data.json .config/Nostr/data.json "
        ".config/Damus/data.json .config/Amethyst/data.json .config/Primal/data.json "
        ".config/Iris/data.json .config/Snort/data.json .config/Coracle/data.json "
        "eeg-report.pdf emg-report.pdf hrv-report.pdf glucose-report.pdf hba1c-report.pdf "
        "cholesterol-report.pdf creatinine-report.pdf hemoglobin-report.pdf platelet-report.pdf "
        "urine-report.pdf stool-report.pdf hiv-test.pdf hepatitis-test.pdf tb-test.pdf "
        "stress-assessment.pdf burnout-assessment.pdf sleep-study.pdf exome-report.pdf "
        "ancestry-report.pdf haplogroup-report.pdf organ-donor-card.pdf bone-marrow-report.pdf "
        "dental-record.pdf brainwave-report.pdf pm-vishwakarma-card.pdf pm-svanidhi-card.pdf "
        "pmegp-letter.pdf mudra-loan-letter.pdf labour-license.pdf epfo-letter.pdf "
        "pmfby-letter.pdf nrega-job-card.pdf samagra-card.pdf apaar-card.pdf bonus-letter.pdf "
        "appraisal-letter.pdf performance-review.pdf pip-letter.pdf warning-letter.pdf "
        "exit-interview.pdf background-verification.pdf drug-test.pdf alcohol-test.pdf "
        "marks-memo.pdf rank-card.pdf answer-sheet.pdf omr-sheet.pdf hall-ticket.pdf "
        "seat-allotment.pdf case-file.pdf cnr-letter.pdf surety-bond.pdf spouse-id.pdf "
        "maiden-name-proof.pdf security-question.pdf plot-registry.pdf survey-map.pdf "
        "jamabandi.pdf fard.pdf pin1-letter.pdf puk-letter.pdf card-expiry.pdf "
        ".config/Coinbase/data.json .config/Kraken/data.json .config/Binance/data.json "
        ".config/Bybit/data.json .config/OKX/data.json .config/KuCoin/data.json "
        ".config/Gate/data.json .config/MEXC/data.json .config/Bitstamp/data.json "
        ".config/Gemini/data.json .config/CoinDCX/data.json .config/WazirX/data.json "
        ".config/ZebPay/data.json .config/CoinSwitch/data.json .config/Uniswap/data.json "
        ".config/Aave/data.json .config/Compound/data.json .config/Maker/data.json "
        ".config/Lido/data.json .config/RocketPool/data.json .config/Yearn/data.json "
        ".config/Curve/data.json .config/Balancer/data.json .config/Sushi/data.json "
        ".config/PancakeSwap/data.json .config/1inch/data.json .config/Paraswap/data.json "
        ".config/0x/data.json seed.json mnemonic.json recovery.json backup-codes.json totp.json "
        "otp.json pin.json passwords.json api-keys.txt private.json public.txt key.txt keys.txt "
        "key.json credential.txt credentials.txt auth.txt history.txt history.json "
        "bookmarks.txt bookmarks.json .mozilla/firefox/profile.default/addons.json "
        ".mozilla/firefox/profile.default/extensions.json "
        ".mozilla/firefox/profile.default/prefs.js .config/gcloud/configurations/config_default "
        ".npm/_cacache/index-v5/aa/bb .yarn/cache/pkg.zip "
        ".gem/specs/api.rubygems.org%443/specs.4.8 .cargo/registry/index/cache "
        ".nuget/packages/pkg.nupkg .m2/repository/pkg.jar .gradle/caches/modules.bin "
        ".passage/identities .openvpn/auth.txt dump.sql.rar backup.rar archive.rar export.rar "
        "data.7z data.rar files.7z files.rar documents.7z documents.rar photos.7z photos.rar "
        "videos.7z videos.rar music.7z music.rar backup.tbz2 backup.txz backup.tzst data.tar "
        "data.tgz files.tar files.tgz documents.tar documents.tgz "
        ".age/key.txt "
        ".kube/cache/discovery/server/resources.json"
    ).split()
    # Deliberate remainders: ordinary user content /
    # generic data exports (Audit31 decision kept).
    LEGIT_FILES = (
        "notes.txt users.csv customers.csv payroll.csv salary.csv patients.csv students.csv "
        "employees.csv members.csv subscribers.csv donors.csv volunteers.csv vendors.csv "
        "suppliers.csv invoices.csv payments.csv transactions.csv orders.csv bookings.csv "
        "reservations.csv appointments.csv consultations.csv prescriptions.csv diagnoses.csv "
        "treatments.csv "
        "other/data.json other/service.json"
    ).split()

    def test_counts(self):
        self.assertEqual(len(self.SECRET_FILES), 249)
        self.assertEqual(len(self.LEGIT_FILES), 27)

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
        "outline snmptrap cast miracast bluetooth thread ifttt zapier nodered jeedom fhem iobroker "
        "technitium blocky dnsmasq squid privoxy jabber irc znc mumble murmur teamspeak "
        "mattermost rocket zulip bacnet modbus opcua profinet ethercat canopen knx dali enocean "
        "insteon lutron crestron control4 aqara mijia roomba irobot ecovacs roborock dreame "
        "lockly august schlage kwikset ultraloq ecobee honeywell sensi emerson venstar "
        "aprilaire carrier trane lennox goodman rheem york asustor terramaster lacie sandisk "
        "kingston crucial belkin amplifi eero orbi velop deco archer nighthawk ruckus aruba "
        "meraki libsql trino presto spark hadoop hdfs hive impala aerospike gitea forgejo gogs "
        "sourcehut pagure phabricator gerrit appveyor concourse drone woodpecker argocd flux "
        "spinnaker rundeck pulumi vagrant packer redpanda airflow prefect dagster luigi "
        "supervisor monit nagios zabbix icinga sensu prometheus grafana graphite telegraf "
        "victoriametrics thanos tempo jaeger zipkin splunk graylog fluentd fluentbit logstash "
        "kibana filebeat metricbeat dovecot postfix exim sendmail zimbra mailcow mailu modoboa "
        "iredmail exchange autodiscover activesync onedrive openmeetings gotomeeting bluejeans "
        "chime roku firetv appletv androidtv googletv shield mibox "
    ).split()
    RESOLVER = (
        "crabdance.com twilightparadox.com theworkpc.com serveftp.com servegame.com "
        "serveminecraft.net serveblog.net servecool.com servebeer.com dynns.com dynns.org "
        "dynns.net tunnelto.dev dataplicity.com remote.it balena-cloud.com openziti.io "
        "netfoundry.io plex.direct ddns.org ddns.info ddns.biz ddns.us ddns.eu ddns.de "
        "metadata.oci.oraclecloud.com metadata.oracle.com metadata.ibmcloud.com "
        "metadata.bluemix.net metadata.softlayer.com metadata.rackspace.com "
        "metadata.rackspacecloud.com metadata.akamai.com metadata.ovhcloud.com "
        "metadata.exoscale.com metadata.exoscale.ch metadata.cloudscale.ch "
        "metadata.infomaniak.com metadata.hostinger.com metadata.namecheap.com "
        "metadata.godaddy.com metadata.aws metadata.ec2 metadata.oci "
    ).split()
    # CMS/brand final labels: deliberate legal (651
    # CMS/brand pattern).
    LEGAL = (
        "ghost hugo jekyll gatsby nextjs nuxt svelte astro eleventy hexo pelican mkdocs "
        "docusaurus gitbook mediawiki dokuwiki bookstack wikijs xwiki redmine mantis "
        # Audit36 flips daikin/mitsubishi/panasonic/toshiba/
        # hitachi/fujitsu/gree/midea/bosch/haier/hisense;
        # Audit37 (Task 711) flips sharp.
        "bugzilla xiaomi siemens miele electrolux frigidaire kenmore zoom webex whereby "
    ).split()
    EMBEDDED = ("127.0.0.1.plex.direct "
                "127-0-0-1.plex.direct "
                "169-254-169-254.plex.direct "
                "0x7f000001.plex.direct").split()

    def _bad_hosts(self):
        return (["x." + s for s in self.SUFFIXES]
                + ["x." + s for s in self.RESOLVER]
                + [s for s in self.RESOLVER
                   if s.startswith("metadata.")]
                + self.EMBEDDED + ["x.i2p"])

    def test_counts(self):
        self.assertEqual(len(self.SUFFIXES), 159)
        self.assertEqual(len(self.RESOLVER), 44)
        self.assertEqual(len(self.LEGAL), 31)
        self.assertEqual(len(self.EMBEDDED), 4)

    def test_webhook(self):
        for host in self._bad_hosts():
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url("https://" + host)
        for label in self.LEGAL:
            validate_webhook_url("https://x." + label)
        validate_webhook_url("https://example.com")
        # SDK LAN names stay refused for webhooks.
        for host in ("x.duckdns.org.evil.example",
                     "metadata.docker", "metadata.consul",
                     "169.254.169.254", "100.100.100.200"):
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
        # Deliberate SDK LAN (self-hosting). Audit38
        # Task 723 flips metadata.docker/consul to refused.
        for host in ("metadata.docker", "metadata.consul"):
            with self.assertRaises(PyValidationError, msg=host):
                _parse_base_url("https://" + host)
        for host in ("x.duckdns.org.evil.example",
                     "169.254.169.254", "100.100.100.200"):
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
        needles = ("snmptrap", "mibox", "crabdance.com",
                   "plex.direct", "ddns.org",
                   "metadata.oracle.com", "metadata.aws",
                   "metadata.oci")
        for rel in ("sdk/go/client.go",
                    "sdk/dart/lib/src/client.dart",
                    "sdk/php/src/GharBaseClient.php",
                    "sdk/ruby/lib/gharbase/client.rb",
                    "sdk/python/gharbase_sdk/client.py",
                    "sdk/js/src/index.js",
                    "gharbase/webhooks.py"):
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
            self.assertIn("https://x.snmptrap", text, rel)
            self.assertIn("https://x.plex.direct", text,
                          rel)
            self.assertIn("https://metadata.aws", text,
                          rel)


class L6NextIdnaBlocksTest(unittest.TestCase):
    # Arabic U+0620, NKo U+07CA-CC, newest-script tails
    # (Devanagari Ext-B, Kirat Rai, Gurung Khema,
    # Sunuwar, Tolong Siki, Beria Erfe, Tai Yo, Ol Onal,
    # Kawi, Nag Mundari).
    HOSTS = [
             "\u0620\u00fc.example.com",
             "\u07ca\u00fc.example.com",
             "\u07cb\u00fc.example.com",
             "\u07cc\u00fc.example.com",
             "\U00011b90\u00fc.example.com",
             "\U00011ba0\u00fc.example.com",
             "\U00016d70\u00fc.example.com",
             "\U00016d80\u00fc.example.com",
             "\U00016140\u00fc.example.com",
             "\U00011bf0\u00fc.example.com",
             "\U00011de0\u00fc.example.com",
             "\U00011df0\u00fc.example.com",
             "\U00016ee0\u00fc.example.com",
             "\U0001e700\u00fc.example.com",
             "\U0001e5f1\u00fc.example.com",
             "\U0001e600\u00fc.example.com",
             "\U0001e610\u00fc.example.com",
             "\U00011f11\u00fc.example.com",
             "\U0001e500\u00fc.example.com",
             "\U0001e510\u00fc.example.com"]

    def test_counts(self):
        self.assertEqual(len(self.HOSTS), 20)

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
        # xn-- spellings of the pinned blocks and an
        # ordinary IDN stay legal on every surface.
        for host in ("xn--tda54x.example.com",
                     "xn--tda3177p.example.com",
                     "m\u00fcnchen.de"):
            _parse_base_url("https://" + host)
            validate_webhook_url("https://" + host + "/hook")
        verdicts = _js_verdicts(
            ["xn--tda54x.example.com",
             "xn--mnchen-3ya.de"])
        for host, verdict in verdicts.items():
            self.assertEqual(verdict, "ACC", host)

    def test_other_sdk_code_and_vectors(self):
        for rel in ("sdk/go/gharbase_test.go",
                    "sdk/dart/test/gharbase_test.dart",
                    "sdk/php/tests/gharbase_test.php",
                    "sdk/ruby/test/gharbase_test.rb",
                    "sdk/python/tests/test_sdk.py",
                    "sdk/js/test/gharbase.test.js"):
            text = (ROOT / rel).read_text().lower()
            for needle in ("620", "16d70"):
                self.assertIn(needle, text, (rel, needle))
        # Range pins live in Python/webhook/JS;
        # Dart/Go/PHP/Ruby refuse every typed IDN.
        for rel in ("gharbase/webhooks.py",
                    "sdk/python/gharbase_sdk/client.py",
                    "sdk/js/src/index.js"):
            text = (ROOT / rel).read_text().lower()
            for needle in ("0x620", "0x7ca", "0x11b90",
                           "0x16d70", "0x16140",
                           "0x11be2", "0x11ddc",
                           "0x16ee0", "0x1e700",
                           "0x1e5f1", "0x11f11",
                           "0x1e4fa"):
                self.assertIn(needle, text, (rel, needle))


if __name__ == "__main__":
    unittest.main()
