"""Audit32 platform Lows L1/L2/L6 (Task 651, slice platform-a).

Fake data/temp dirs only; webhooks never delivered.
Go/Dart/PHP/Ruby toolchains are not available on this
machine, so those SDKs are code-evidence + vectors in
each SDK's own suite (Task 639 pattern); JS/Python/
webhook run live here. Dart/Go/PHP/Ruby refuse every
typed IDN host, so the L6 range pin lives in Python/
webhook/JS plus vectors in all six SDK suites.

Deliberate remainders pinned: notes.txt and generic
data exports ship in backups; CMS/brand final labels
(appwrite..opencart) stay legal like the Task 639
gaming/brand set; SDK LAN names (.example lookalikes,
private metadata IPs, .localdomain/home.arpa) stay
legal for self-hosting while webhooks refuse them;
public embedded wildcard IPs and a lone short number
before a word (2026-report.sslip.io) stay legal.
Before/after (Audit32 probes on v107 -> this slice):
backup shipped 116/276 -> 10/276, restore parity
0 disagreements both; suffix accept-both 85/119 ->
15/119 (CMS/brand), DDNS/tunnel accept-either
30/50 -> 4/50 (.example SDK LAN), metadata
accept-either 41/44 -> 13/44 (private-IP SDK LAN),
embedded-IP 3/22 -> 2/22 (public deliberate);
IDNA divergent 12/184 -> 0/184.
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
    SECRET_FILES = (
        ".config/KeePass/data.json "
        ".config/StandardNotes/data.json "
        ".config/Joplin/data.json .config/Obsidian/data.json "
        ".config/Logseq/data.json .config/Notion/data.json "
        ".config/Evernote/data.json .config/OneNote/data.json "
        ".config/Bear/data.json .config/DayOne/data.json "
        "diary.pdf journal.pdf personal-diary.pdf "
        "therapy-notes.pdf counselling-notes.pdf "
        "health-record.pdf patient-record.pdf "
        "biopsy-report.pdf endoscopy-report.pdf "
        "colonoscopy-report.pdf mammogram.pdf pap-smear.pdf "
        "hiv-report.pdf std-report.pdf fertility-report.pdf "
        "semen-analysis.pdf pregnancy-report.pdf "
        "abortion-record.pdf iq-test.pdf "
        "personality-test.pdf epic-card.pdf pmjay-card.pdf "
        "eshram-card.pdf scholarship-letter.pdf "
        "admit-card.pdf transcript.pdf emi-schedule.pdf "
        "gold-loan-receipt.pdf demand-draft.pdf "
        "neft-receipt.pdf upi-transaction.pdf "
        "lpg-receipt.pdf property-tax.pdf water-tax.pdf "
        "stamp-paper.pdf vakalatnama.pdf judgement-copy.pdf "
        "decree.pdf injunction.pdf stay-order.pdf "
        "arrest-warrant.pdf search-warrant.pdf "
        "remand-order.pdf custody-order.pdf "
        "maintenance-order.pdf alimony-order.pdf "
        "child-custody.pdf board-resolution.pdf "
        "fixed-deposit-receipt.pdf recurring-deposit.pdf "
        "senior-citizen-savings.pdf pmvvy-policy.pdf "
        ".config/Exodus/data.json .config/Electrum/data.json "
        ".config/Sparrow/data.json .config/Wasabi/data.json "
        ".config/BlueWallet/data.json .config/Green/data.json "
        ".config/Nunchuk/data.json .config/Specter/data.json "
        ".config/Coldcard/data.json "
        ".config/LedgerLive/data.json "
        ".config/TrezorSuite/data.json .config/Keplr/data.json "
        ".config/Leap/data.json .config/Cosmostation/data.json "
        ".config/Solflare/data.json .config/Rabby/data.json "
        ".config/Frame/data.json .config/BraveWallet/data.json "
        ".config/TrustWallet/data.json .config/Atomic/data.json "
        ".config/Guarda/data.json wallet.mnemonic keys.json "
        ".config/Teams/data.json .config/Slack/data.json "
        ".config/Discord/data.json .config/Telegram/data.json "
        ".config/WhatsApp/data.json .config/Signal/data.json "
        ".config/Element/data.json .config/Matrix/data.json "
        ".config/Briar/data.json .config/Session/data.json "
        ".config/Threema/data.json .config/Wire/data.json "
        ".config/SimpleX/data.json backup.tar.bz2 "
        "backup.tar.xz backup.tar.zst archive.tar.gz "
        "export.tar.gz data-export.zip notes-export.zip "
        "diary-export.zip"
    ).split()
    # Deliberate remainders: ordinary user content /
    # generic data exports (Audit31 decision kept).
    LEGIT_FILES = (
        "notes.txt users.xlsx customers.xlsx payroll.xlsx "
        "salary.xlsx patients.xlsx students.xlsx "
        "contacts.csv address-book.csv calendar.csv "
        "archive-notes.txt other/data.json other/service.json"  # Audit33 L1: data.tar.gz now secret
    ).split()

    def test_counts(self):
        self.assertEqual(len(self.SECRET_FILES), 106)
        self.assertEqual(len(self.LEGIT_FILES), 13)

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
        "lpd printer scanner fax voip sips h323 mgcp rtp "
        "srtp turn stun ice dtls quic capnp msgpack bson "
        "cbor soap websocket socketio postgresql mongodb "
        "duplicati restic borg rsync rclone minio ceph "
        "gluster iscsi esphome tasmota shelly sonoff tuya "
        "smartlife yeelight lifx nanoleaf govee wiz hue "
        "tradfri ring nest arlo wyze blink eufy reolink "
        "hikvision dahua axis frigate blueiris zoneminder "
        "motioneye shinobi scrypted homebridge hoobs "
        "hyperion wled ledfx xlights falcon kulp"
    ).split()
    DDNS = (
        "ddnss.de hopto.org zapto.org sytes.net myftp.org "
        "myvnc.com dlinkddns.com tplinkdns.com asuscomm.com "
        "mynetgear.com synology.me quickconnect.to "
        "myqnapcloud.com qnapcloud.com wd2go.com "
        "mycloud.com ngrok.dev netbird.cloud zerotier.one "
        "twingate.com tailscale.com tailscale.net "
        "headscale.net sslip.io nip.io xip.io"
    ).split()
    METADATA = (
        ["metadata.google"]
        + ["metadata." + c + ".com" for c in (
            "aliyun alibabacloud tencent baidu huawei "
            "digitalocean linode vultr hetzner ovh "
            "scaleway upcloud oraclecloud ibm sap vmware "
            "nutanix").split()]
        + ("metadata.openstack.org ec2-metadata "
           "ecs-metadata task-metadata container-metadata "
           "metadata.ecs.internal metadata.aks.internal "
           "metadata.gke.internal metadata.eks.internal "
           "imds.azure.internal").split())
    # CMS/brand final labels: deliberate legal (639
    # gaming/brand pattern).
    LEGAL = (
        "appwrite pocketbase directus strapi keystone "
        "sanity contentful wordpress drupal joomla magento "
        "shopify woocommerce prestashop opencart"
    ).split()

    def _bad_hosts(self):
        return (["x." + s for s in self.SUFFIXES]
                + ["x." + s for s in self.DDNS]
                + self.METADATA
                + ["fe80-a9fe-a9fe.sslip.io"])

    def test_counts(self):
        self.assertEqual(len(self.SUFFIXES), 70)
        self.assertEqual(len(self.DDNS), 26)
        self.assertEqual(len(self.METADATA), 28)
        self.assertEqual(len(self.LEGAL), 15)

    def test_webhook(self):
        for host in self._bad_hosts():
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url("https://" + host)
        for label in self.LEGAL:
            validate_webhook_url("https://x." + label)
        validate_webhook_url("https://example.com")
        validate_webhook_url("https://8.8.8.8.sslip.io")
        validate_webhook_url(
            "https://2026-report.sslip.io")
        # SDK LAN names stay refused for webhooks.
        for host in ("x.localdomain", "x.home.arpa",
                     "x.duckdns.org.evil.example",
                     "169.254.170.2", "10.0.2.2"):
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
        _parse_base_url("https://8.8.8.8.sslip.io")
        _parse_base_url("https://2026-report.sslip.io")
        # Deliberate SDK LAN (self-hosting).
        for host in ("x.localdomain", "x.home.arpa",
                     "x.duckdns.org.evil.example",
                     "169.254.170.2", "10.0.2.2"):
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
        needles = ("lpd", "hikvision", "homebridge",
                   "ddnss.de", "hopto.org", "tplinkdns.com",
                   "synology.me", "ngrok.dev",
                   "netbird.cloud", "tailscale.net",
                   "metadata.google", "metadata.aliyun.com",
                   "metadata.openstack.org", "ec2-metadata",
                   "metadata.ecs.internal")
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
            self.assertIn("https://x.lpd", text, rel)
            self.assertIn("https://metadata.google", text,
                          rel)
            self.assertIn("https://x.sslip.io", text, rel)


class L6NextIdnaBlocksTest(unittest.TestCase):
    # Devanagari Ext-B, Gurung Khema, Sidetic, Beria
    # Erfe (different-domain case-fold), Khitan Small.
    HOSTS = ["\U00011b60\u00fc.example.com",
             "\U00011b61\u00fc.example.com",
             "\U00011b62\u00fc.example.com",
             "\U00011b70\u00fc.example.com",
             "\U00011b80\u00fc.example.com",
             "\U00016120\u00fc.example.com",
             "\U00010960\u00fc.example.com",
             "\U00016ea0\u00fc.example.com",
             "\U00016ea1\u00fc.example.com",
             "\U00016ea2\u00fc.example.com",
             "\U00016eb0\u00fc.example.com",
             "\U00018d20\u00fc.example.com"]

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
        for host in ("xn--tda1238p.example.com",
                     "xn--tda7965l.example.com",
                     "m\u00fcnchen.de"):
            _parse_base_url("https://" + host)
            validate_webhook_url("https://" + host + "/hook")
        verdicts = _js_verdicts(
            ["xn--tda1238p.example.com",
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
            for needle in ("11b60", "16120", "10960",
                           "16ea0", "18d20"):
                self.assertIn(needle, text, (rel, needle))
        # Range pins live in Python/webhook/JS;
        # Dart/Go/PHP/Ruby refuse every typed IDN.
        for rel in ("gharbase/webhooks.py",
                    "sdk/python/gharbase_sdk/client.py",
                    "sdk/js/src/index.js"):
            text = (ROOT / rel).read_text().lower()
            for needle in ("0x11b60", "0x16100", "0x10940",
                           "0x16ea0", "0x18b00"):
                self.assertIn(needle, text, (rel, needle))


if __name__ == "__main__":
    unittest.main()
