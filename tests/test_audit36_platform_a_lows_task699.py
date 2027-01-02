"""Audit36 platform Lows L1/L2 (Task 699, slice platform-a).

Fake data/temp dirs only; webhooks never delivered.
Go/Dart/PHP/Ruby toolchains are not available on this
machine, so those SDKs are code-evidence + vectors in
each SDK's own suite (Task 663 pattern); JS/Python/
webhook run live here.

Deliberate remainders pinned: notes.txt and generic
data exports (users/customers/vendors/suppliers
.csv/.xlsx/.json), other/data.json,
other/account.json, other/wallet2.db,
other/profile.json, other/sms.db, token.json,
id_rsa.pub, client.crt, bare composer.json and
.vscode/settings.json ship in backups; deliberate-
legal public hosting (run.app, vercel.app class),
example.com, hostinger.com/x.hostinger.com and
heroku.com (only metadata.<cloud>.* refuses) stay
legal; SDK localhost/bare-host/private-IP/x.docker
names stay legal for the Python/JS SDKs while
webhooks refuse them. Audit36 flips the Audit33/35
appliance remainders (bosch/panasonic/toshiba/
hitachi/daikin-class) and the SDK LAN/alt-root
final labels (fritz.box/home/lan/local/internal/
intranet/corp/arpa/onion/bit/eth/crypto/zil/wallet/
private/localdomain/priv), superseding the
Audit28-35 deliberate pins for those names.
Before/after (Audit36 probes on canonical v119 ->
this slice): backup shipped 4000/5090 -> 1/5090
(notes.txt only), restore parity 1 disagreement
(Library/Wallet/wallet2.db) -> 0; suffix accept-both
57/131 -> 0/131, bare-host accept-either 32/80 ->
0/80, DDNS/tunnel accept-either 61/97 (46 both +
15 SDK-only) -> 0/97, metadata accept-both 191/565
-> 0/565 (accept-either 562 -> 7, all Python-SDK
private-IP literals), embedded-IP 10/42 -> 0/42.
URL-shape/IP/IPv6/IDNA remainders unchanged
(deliberate SDK private-IP/IPv6, reverse IDNA).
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
        capture_output=True, text=True, timeout=120,
        check=True).stdout
    return dict(line.rsplit(" ", 1)
                for line in out.splitlines())


class L1BackupNextSecretFilesTest(unittest.TestCase):
    APPS = (
        "Yeelight Govee Nanoleaf LIFX WiZ Sengled Tuya SmartLife eWeLink Sonoff Shelly "
        "Loxone Control4 Crestron Savant Ring Nest Arlo Eufy Reolink Dahua Axis Wyze Blink "
        "Ecobee Resideo Sonos Bose Denon Marantz Yamaha Onkyo Pioneer Roku Vizio TCL "
        "Hisense Haier Midea Gree Daikin Mitsubishi Fujitsu LG Carrier Trane Lennox "
        "Honeywell ADT Vivint SimpliSafe AlarmDotCom NightOwl Zmodo Wisenet Vivotek Mobotix "
        "Pelco Avigilon Genetec Milestone Asustor MyCloud MikroTik OpenWrt pfSense OPNsense "
        "Sophos WatchGuard Barracuda Aruba Ruckus Juniper Meraki Arista Dell HPE Lenovo "
        "Supermicro Gigabyte ASRock MSI EVGA Zotac Sapphire XFX PowerColor"
    ).split()
    DOC_STEMS = (
        "spect-scan pet-ct cone-beam fluoroscopy manometry enteroscopy gleason tnm ki67 "
        "her2 egfr braf kras brca eeg emg mmse moca iq adhd ptsd gad phq epworth fall-risk "
        "pain-score glasgow nihss barthel apgar bishop meld child-pugh sofa apache news2 "
        "curb65 wells chadsvasc framingham ferritin transferrin reticulocyte ldh lipase "
        "amylase ggt albumin fibrinogen platelet hematocrit ana-titer anti-ccp complement "
        "immunoglobulin cea ca125 ca199 afp psa beta-hcg prolactin testosterone estradiol "
        "progesterone amh cortisol aldosterone renin pth vitamin-d vitamin-b12 folate ivf "
        "embryo blastocyst follicle lining dating-scan anomaly-scan nt-scan triple-marker "
        "quad-screen harmony abha pmjay ayushman cghs echs jan-aadhaar samagra kisan-credit "
        "pmkisan soil-health fasal-bima khasra khatauni jamabandi mutation sale-deed "
        "gift-deed partition-deed rent-agreement lease-deed encumbrance khata survey-number "
        "patta chitta adangal rtc pahani saat-bara cibil credit-score credit-report "
        "loan-account emi foreclosure npa sarfaesi drt insolvency debenture esop vesting "
        "cap-table valuation due-diligence term-sheet shareholder fir chargesheet remand "
        "bail summons warrant attachment decree injunction stay contempt defamation divorce "
        "custody maintenance alimony dowry consumer-complaint rera labour-dispute "
        "offer-letter appointment relieving experience-letter payslip salary-slip form16 "
        "form12bb pf-passbook esi-card notice-period bond background-verification "
        "police-verification character-certificate domicile caste income-certificate ews "
        "disability birth-certificate death-certificate marriage-certificate legal-heir "
        "succession probate search-history watch-history call-history chat-history "
        "message-history keystroke screen-time app-usage totp-seed recovery-code "
        "backup-code scratch-code unlock-code master-password seed-phrase mnemonic "
        "wallet-seed keytab host-key iccid imsi imei meid eid sim-serial"
    ).split()
    BARE_STEMS = (
        "totp-seed hotp-counter recovery-code backup-code scratch-code one-time-code "
        "verification-code confirmation-code activation-code unlock-code master-password "
        "vault-password keystore-password truststore-password signing-key encryption-key "
        "decryption-key seed-phrase mnemonic-phrase recovery-phrase wallet-seed keyfile "
        "keytab ssh-certificate host-key fingerprint platform-authenticator attestation "
        "assertion credential-public-key user-handle cose-key aaguid iccid imsi imei meid "
        "esn eid euicc sim-serial pin1 pin2 gleason cibil abha khasra fir payslip form16 "
        "credit-report search-history call-history chat-history"
    ).split()
    BARE_EXTS = (
        "asc gpg pgp age minisign sig sign sha256 md5 sum bak backup old orig save swp tmp "
        "temp cache log journal wal shm sqlite sqlite3 db3 mdb accdb dbf frm myi ibd bson "
        "parquet avro arrow feather h5 hdf5 mat rds rdata sav dta sas7bdat npy npz pkl "
        "pickle joblib onnx pt pth ckpt safetensors gguf"
    ).split()
    ARCHIVE_BASES = (
        "backup data files documents photos videos music archive export dump db database "
        "users customers payroll salary patients students employees"
    ).split()
    ARCHIVE_EXTS = (
        "tar.zst tar.xz tzst txz tbz2 cbz cbr cb7 epub mobi azw3 fb2 lit chm hlp msi pkg "
        "deb rpm apk ipa dmg img vmdk vdi vhd vhdx qcow2 ova ovf wim esd cab"
    ).split()
    EXTRA = (
        ".config/Aqara/data.json", "Library/Application Support/SmartThings/data.json",
        "pet-scan-report.pdf", "passkey.properties", "backup.tar.lz4",
        "Library/Cookies/Cookies2.binarycookies", ".config/chromium/Default/Web_Data",
        ".config/chromium/Default/Top_Sites", ".config/chromium/Default/Shortcuts",
        ".config/chromium/Default/Favicons", ".config/chromium/Default/Media_History",
        ".config/chromium/Default/Network_Action_Predictor",
        ".config/chromium/Default/QuotaManager", ".config/chromium/Default/Local_State",
        ".config/chromium/Default/Secure_Preferences",
        ".config/chromium/Default/Extension_State", ".config/chromium/Default/Sync_Data",
        ".config/chromium/Default/Autofill_States",
        ".config/chromium/Default/Feature_Engagement_Tracker",
        ".config/chromium/Default/Site_Engagement",
        ".mozilla/firefox/profile.default/cert9.db",
        ".mozilla/firefox/profile.default/pkcs11.txt",
        ".mozilla/firefox/profile.default/formhistory.sqlite",
        ".mozilla/firefox/profile.default/permissions2.sqlite",
        ".mozilla/firefox/profile.default/content-prefs2.sqlite",
        ".mozilla/firefox/profile.default/webappsstore2.sqlite",
        ".mozilla/firefox/profile.default/storage2.sqlite",
        ".mozilla/firefox/profile.default/protections2.sqlite",
        ".mozilla/firefox/profile.default/credentialstate2.sqlite",
        ".mozilla/firefox/profile.default/identity2.sqlite",
        ".mozilla/firefox/profile.default/logins2.json",
        ".mozilla/firefox/profile.default/key5.db", "Library/Safari/History2.db",
        "Library/Safari/Downloads2.plist", "Library/Safari/LastSession2.plist",
        "Library/Safari/TopSites2.plist", "Library/Safari/Bookmarks2.plist",
        "Library/Safari/CloudTabs2.db", "Library/Messages/chat2.db",
        "Library/Messages/sms.db", "Library/Messages/call_history.db",
        "Library/AddressBook/AddressBook.sqlitedb", "Library/Calendars/Calendar2.sqlitedb",
        "Library/Notes/NotesV7.storedata", "Library/Photos/Photos2.sqlite",
        "Library/Health/healthdb2.sqlite", "Library/Wallet/wallet2.db",
        "Library/Keychains/login2.keychain-db", "Library/Keychains/metadata2.keychain",
        "Library/Cookies/Cookies3.binarycookies",
        "Library/Mail/V11/MailData/Envelope_Index", ".aws/sso/cache/token.json",
        ".azure/accessTokens.json", ".config/gcloud/access_tokens.db",
        ".kube/cache/discovery.json", ".docker/buildx/config.json",
        ".terraform.d/credentials.tfrc.json", ".config/glab-cli/config.yml", ".pypirc2",
        ".gem/credentials2", ".cargo/credentials2.toml", ".m2/settings2.xml",
        ".gradle/gradle2.properties", ".ivy2/credentials", ".sbt/credentials",
        ".config/pip/pip2.conf", ".condarc2", ".jupyter/jupyter_config.json",
        ".ipython/profile.json", ".Renviron2", ".android/adbkey2",
        ".android/debug2.keystore", ".fastlane/Appfile2",
        ".thunderbird/profile.default/logins.json", ".thunderbird/profile.default/key4.db",
        ".thunderbird/profile.default/cert9.db", ".config/keepassxc/keepassxc.ini",
        ".config/Bitwarden/data.json",
        ".local/share/keyrings/login.keyring",
        ".config/1Password/settings.json",
    )
    LEGIT_FILES = (
        "notes.txt users.csv customers.csv vendors.csv suppliers.csv payroll.xlsx "
        "users.json other/data.json other/account.json other/times.json other/user.js "
        "other/report.db other/service.json other/wallet2.db other/profile.json "
        "other/sms.db token.json id_rsa.pub client.crt composer.json "
        ".vscode/settings.json"
    ).split()

    @classmethod
    def secret_files(cls):
        files = []
        for app in cls.APPS:
            files += [f".config/{app}/data.json",
                      f"Library/Application Support/{app}/data.json",
                      f"AppData/Roaming/{app}/data.json",
                      f".local/share/{app}/data.json"]
        for stem in cls.DOC_STEMS:
            files += [f"{stem}-report.pdf", f"{stem}.json",
                      f"{stem}.csv", f"{stem}.xlsx",
                      f"{stem}.docx"]
        for stem in cls.BARE_STEMS:
            files += [f"{stem}.{ext}"
                      for ext in cls.BARE_EXTS]
        for base in cls.ARCHIVE_BASES:
            files += [f"{base}.{ext}"
                      for ext in cls.ARCHIVE_EXTS]
        files += cls.EXTRA
        return list(dict.fromkeys(files))

    def test_counts(self):
        self.assertEqual(len(self.APPS), 87)
        self.assertEqual(len(self.DOC_STEMS), 202)
        self.assertEqual(len(self.BARE_STEMS), 54)
        self.assertEqual(len(self.BARE_EXTS), 56)
        self.assertEqual(len(self.ARCHIVE_EXTS), 33)
        self.assertEqual(len(self.EXTRA), 80)
        self.assertEqual(len(self.LEGIT_FILES), 21)
        # Probe set: secret + notes.txt = 5090 candidates
        # (EXTRA carries the 6 Audit35 controls).
        self.assertEqual(len(self.secret_files()), 5089)

    def test_classifiers_both_sides(self):
        for path in self.secret_files():
            self.assertTrue(is_secret_restore_path(path), path)
        for path in self.LEGIT_FILES:
            self.assertFalse(is_secret_restore_path(path), path)
        self.assertTrue(is_secret_restore_path(
            "Library/Wallet/wallet2.db"))

    def test_backup_excludes_secret_legit_kept(self):
        secret = self.secret_files()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            data = td / "data"
            data.mkdir()
            db = data / "gharbase.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE users(id INTEGER)")
            conn.commit()
            conn.close()
            for i, rel in enumerate(secret + self.LEGIT_FILES):
                path = data / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                if rel.endswith((".db", ".sqlite", ".sqlitedb",
                                 ".sqlite3")):
                    c = sqlite3.connect(path)
                    c.execute("CREATE TABLE t(x)")
                    c.commit()
                    c.close()
                else:
                    path.write_text(f"MARKER{i:04d}PLACEHOLDER")
            out = td / "b.zip"
            manifest = create_backup(data, db, out)
            paths = {f["restore_path"]
                     for f in manifest["files"]}
            with zipfile.ZipFile(out) as zf:
                blob = b"".join(zf.read(n)
                                for n in zf.namelist())
            for rel in secret:
                self.assertNotIn(rel, paths, rel)
            self.assertNotIn(b"MARKER0000PLACEHOLDER", blob)
            offset = len(secret)
            for i, rel in enumerate(self.LEGIT_FILES):
                self.assertIn(rel, paths, rel)
                if not rel.endswith((".db", ".sqlite")):
                    self.assertIn(
                        f"MARKER{offset + i:04d}PLACEHOLDER"
                        .encode(), blob, rel)
            restored = td / "restored"
            restore_backup(out, restored)
            for rel in secret:
                self.assertFalse(
                    (restored / rel).exists(), rel)
            for rel in self.LEGIT_FILES:
                self.assertTrue(
                    (restored / rel).exists(), rel)
            self.assertTrue(verify_backup(out))


class L2SuffixDdnsMetadataTest(unittest.TestCase):
    LABELS = (
        "sengled ewelink loxone savant elan urc rti alarmdotcom adt vivint simplisafe "
        "wisenet idis exacq nightowl zmodo resideo daikin mitsubishi fujitsu haier midea "
        "gree aux hisense tcl vizio harman devialet naim linn bluesound wiim auralic lumin "
        "ddwrt untangle barracuda extreme brocade dell hpe lenovo supermicro gigabyte "
        "asrock msi evga zotac sapphire xfx powercolor lg bosch panasonic toshiba hitachi"
    ).split()
    RESOLVER = (
        "no-ip.us no-ip.eu no-ip.de no-ip.ca no-ip.me no-ip.tv feste-ip.net spdns.de "
        "goip.de selfhost.de twodns.de ddns-home.de myfritz.net banyan.com perimeter81.com "
        "catonetworks.com aryaka.com cradlepoint.com peplink.com teltonika.com digi.com "
        "lantronix.com moxa.com advantech.com siemens.com rockwell.com schneider.com "
        "abb.com duckdns.net localtunnel.net pagekite.net inlets.net frp.io nps.io "
        "devtunnels.dev lhr.life netmaker.io nebula.io defined.net firezone.dev "
        "wireguard.io openvpn.io pritunl.io outline.io shadowsocks.io v2ray.io"
    ).split()
    CLOUDS = (
        "hostinger bluehost godaddy namecheap dreamhost siteground a2hosting inmotion "
        "greengeeks hostgator liquidweb wpengine kinsta pantheon platformsh acquia heroku "
        "render railway flyio deno netlify vercel surge firebase supabase planetscale neon "
        "turso upstash cockroach yugabyte tidb singlestore snowflake databricks confluent "
        "aiven instaclustr atlas cosmos dynamodb firestore spanner bigtable aurora rds "
        "elasticache memorystore valkey dragonfly keydb garnet memcached hazelcast ignite "
        "gridgain coherence infinispan"
    ).split()
    SDK_ONLY = (
        "fritz.box home lan local internal intranet corp "
        "home.arpa arpa onion bit eth crypto zil wallet "
        "private localdomain priv"
    ).split()
    META_PRE = (
        "metadata-server metadata-api instance-identity "
        "identity-credentials credentials token oauth-token "
        "access-token iam security-credentials meta-data "
        "userdata user-data cloud-init configdrive "
        "latest-metadata instance-token"
    ).split()
    PUBLIC_HOSTING = (
        "run.app web.app firebaseapp.com vercel.app netlify.app "
        "pages.dev workers.dev fly.dev fly.io railway.app "
        "onrender.com herokuapp.com azurewebsites.net "
        "amazonaws.com s3.amazonaws.com digitaloceanspaces.com "
        "linodeobjects.com hetzner.cloud wpengine.com platform.sh"
    ).split()

    def _bad_hosts(self):
        meta = [f"metadata.{c}.{t}" for c in self.CLOUDS
                for t in ("com", "cloud", "server",
                          "local", "internal", "private")]
        meta += [f"{p}.{t}" for p in self.META_PRE
                 for t in ("priv", "local", "internal",
                           "intranet", "corp", "home",
                           "lan", "private", "localdomain",
                           "home.arpa", "arpa", "onion")]
        embedded = []
        for suf in ("feste-ip.net", "spdns.de",
                    "myfritz.net", "duckdns.net",
                    "localtunnel.net"):
            embedded += [f"127.0.0.1.{suf}",
                         f"169.254.169.254.{suf}"]
        return (["x." + s for s in self.LABELS]
                + list(self.LABELS)
                + ["x." + s for s in self.RESOLVER]
                + list(self.RESOLVER)
                + ["x." + s for s in self.SDK_ONLY]
                + meta + embedded)

    def test_counts(self):
        self.assertEqual(len(self.LABELS), 57)
        self.assertEqual(len(self.RESOLVER), 46)
        self.assertEqual(len(self.CLOUDS), 59)
        self.assertEqual(len(self.SDK_ONLY), 18)

    def test_webhook(self):
        for host in self._bad_hosts():
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url("https://" + host)
        for host in self.PUBLIC_HOSTING:
            validate_webhook_url("https://x." + host)
        for host in ("example.com", "hostinger.com",
                     "x.hostinger.com", "heroku.com",
                     "8.8.8.8.sslip.io"):
            validate_webhook_url("https://" + host)

    def test_python_sdk(self):
        for host in self._bad_hosts():
            with self.assertRaises(PyValidationError,
                                   msg=host):
                _parse_base_url("https://" + host)
        for host in self.PUBLIC_HOSTING:
            _parse_base_url("https://x." + host)
        for host in ("example.com", "hostinger.com",
                     "x.hostinger.com", "heroku.com",
                     "8.8.8.8.sslip.io"):
            _parse_base_url("https://" + host)
        # Deliberate SDK LAN/private-IP (self-hosting).
        # Audit38 Task 723 flips metadata.docker to refused.
        with self.assertRaises(PyValidationError):
            _parse_base_url("https://metadata.docker")
        for host in ("x.localhost", "x.docker",
                     "169.254.169.254", "myserver"):
            _parse_base_url("https://" + host)

    def test_js_sdk(self):
        hosts = self._bad_hosts() + ["example.com",
                                     "x.run.app",
                                     "x.localhost"]
        verdicts = _js_verdicts(hosts)
        for host in self._bad_hosts():
            self.assertEqual(verdicts[host], "ref", host)
        for host in ("example.com", "x.run.app",
                     "x.localhost"):
            self.assertEqual(verdicts[host], "ACC", host)

    def test_other_sdk_code_and_vectors(self):
        needles = ("sengled", "bosch", "feste-ip.net",
                   "no-ip.us", "fritz.box",
                   "metadata.heroku.com",
                   "metadata.vercel.cloud",
                   "metadata.infinispan.server")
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
            self.assertIn("https://x.sengled", text, rel)
            self.assertIn("https://x.local", text, rel)
            self.assertIn(
                "https://metadata.heroku.com", text, rel)
            self.assertIn(
                "https://127.0.0.1.feste-ip.net",
                text, rel)


if __name__ == "__main__":
    unittest.main()
