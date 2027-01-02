"""Audit35 platform Lows L1/L2 (Task 687, slice platform-a).

Fake data/temp dirs only; webhooks never delivered.
Go/Dart/PHP/Ruby toolchains are not available on this
machine, so those SDKs are code-evidence + vectors in
each SDK's own suite (Task 663 pattern); JS/Python/
webhook run live here.

Deliberate remainders pinned: notes.txt and generic
data exports (users/customers/vendors/suppliers
.csv/.xlsx/.json), other/data.json,
other/account.json, other/times.json,
other/user.js, other/report.db,
other/service.json, token.json, id_rsa.pub, client.crt,
bare composer.json and .vscode/settings.json ship in
backups (.gitconfig flips to secret, superseding the
Audit26/27 legit pin); appliance final labels
bosch/panasonic/toshiba/hitachi (Audit33 deliberate
class) plus CMS/productivity labels,
deliberate-legal public hosting (run.app,
vercel.app class) and example.com stay legal; SDK
LAN/private-IP names stay legal for the Python SDK
while webhooks refuse them. SDK invalid-xn-- labels
still accept (webhook refuses; SDK punycode decode
is not trivially portable, documented remainder).
Before/after (Audit35 probes re-baselined on
canonical v116 -> this slice): backup shipped
3114/3635 -> 1/3635 (notes.txt only), restore parity
1 disagreement -> 0; suffix accept-both 121/157 ->
4/157 (appliance remainders), bare-host
accept-either 56/80 -> 4/80, DDNS/tunnel
accept-both 77/108 -> 0/108, metadata accept-both
418/635 -> 0/635 (accept-either 460 -> 7, all
Python-SDK LAN/private-IP), embedded-IP 1/24 -> 0,
URL shapes accept-either 7/24 -> 0/24.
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
        "Aqara SmartThings Hubitat Homey Vera Fibaro "
        "Aeotec Zooz Inovelli Lutron Caseta Leviton "
        "Geeni Feit Cync Hikvision Bosch Panasonic "
        "Sony JVC Kenwood Integra Anthem Arcam "
        "NAD Cambridge Rotel Parasound Emotiva SVS "
        "Klipsch Polk Paradigm Focal KEF Elac "
        "Dali Wharfedale Tannoy Harbeth Spendor ProAc "
        "ATC PMC Genelec KRK Mackie Presonus "
        "Behringer Focusrite MOTU RME Antelope Audient "
        "SSL Neve HomeAssistant Hassio ESPHome Tasmota "
        "Frigate Shinobi ZoneMinder BlueIris Synology QNAP "
        "TerraMaster Drobo Netgear Buffalo LaCie Seagate "
        "Toshiba Hitachi Crucial Kingston SanDisk Lexar "
        "ADATA Corsair Ubiquiti UniFi EdgeRouter EdgeSwitch "
        "AirMax AirFiber NanoStation RouterOS MikroTik TPLink "
        "Archer Deco Omada Vigi Orbi Nighthawk "
        "ReadyNAS ASUS ROG ZenWiFi Lyra Linksys "
        "Velop DLink Covr Zyxel Nebula Multy "
        "EnGenius Cambium cnMaestro cnWave ePMP Radwin "
        "Siklu EtherHaul WireGuard Pritunl Outline Shadowsocks "
        "V2Ray Xray Trojan Hysteria TUIC NaiveProxy "
        "SingBox Clash Mihomo Surge Quantumult Loon "
        "Stash Shadowrocket Fortimanager FortiAnalyzer Panorama PrismaAccess "
        "GSkill TeamGroup PNY WesternDigital Bowers Wilkins "
        "QAcoustics MonitorAudio AdamAudio UniversalAudio Apollo Distressor "
        "Pultec Fairchild HanwhaTechwin Samsung "
    ).split()
    DOC_STEMS = (
        "accused admission-fee advisor affidavit airway-bill allergen-panel "
        "allergy-history alzheimer amfi ancestry angiogram appeal "
        "apprentice arbitration arn arthroscopy assignee attendant "
        "attestation authenticator ballistic bank-guarantee beneficiary bill-of-entry "
        "bill-of-lading blood-bank bnp bone-density brain-mapping brokerage "
        "bronchoscopy browser-history brucella call-transcript card-expiry card-limit "
        "caregiver cash-limit caution-deposit cd4 cd8 cgst "
        "challan chat-transcript cheque cif circle-rate claim-amount "
        "clinic-registration clipboard-history coldcard colonoscopy commission complainant "
        "confession constituency consultant convict copyright counsellor "
        "credit-card crp csr customs-duty cystogram cystoscopy "
        "d-dimer dealer debit-card demand-draft dementia dengue "
        "dental-history depression-score dexa diet-history discharge-summary distributor "
        "doppler download-history duty-drawback dying-declaration e-shram earnest-money "
        "electoral-roll encashment epf esi esr euin "
        "exome export-incentive eye-history factory-license fastag fcra "
        "fellowship fetal-weight fido fitness-certificate fixed-asset fleet-card "
        "forensic frailty franchise-fee franchisor fssai fuel-card "
        "gait-speed gastroscopy genome goodwill gratuity grip-strength "
        "gst-notice guarantor handwriting haplogroup hardware-token hbsag "
        "hbv hcv hiv-viral-load homocysteine honorarium hospital-registration "
        "hostel-fee household hra hysteroscopy iban ifsc "
        "igst insomnia-score insurance-claim intangible intern inventory "
        "job-card karyotype lab-history lactate laparoscopy ledger-device "
        "letter-of-credit licensee licensor liquor-license location-history lpg "
        "lta malaria mandate mania-score meal-voucher medication-history "
        "meeting-transcript mentor mess-fee metabolomics mgnrega micr "
        "microbiome migraine model-weights mood-history muscle-mass myelogram "
        "nach narco nominee notice-pay nps ocd-score "
        "ovarian-reserve overdraft passkey patent pay-order payable "
        "pension pet-scan physiotherapist pmay polling-station polygraph "
        "postmortem pran prepaid-card prescription prompt-history property-tax "
        "proteomics psychiatrist psychologist psychosis-score ration-card receivable "
        "referral remittance retailer ria routing royalty "
        "sale-consideration scholarship sebi security-deposit security-key seizure "
        "severance sgst shipping-bill sleep-history smart-card sort-code "
        "source-code sperm-morphology stamp-duty stipend stock-statement subcontractor "
        "sum-assured supplier surety surgery-history swift symptom-history "
        "tax-notice tb-culture telomere trade-license trade-secret trademark "
        "trainee training-data transport-fee tremor trezor tribunal "
        "troponin tuition-fee uan udyam ujjwala urogram "
        "vaccination-history vakalatnama vdrl vendor venogram virtual-card "
        "viscera vo2-max voice-transcript voter-serial ward webauthn "
        "wholesaler widal witness workout-history yubikey "
    ).split()
    BARE_STEMS = (
        "access-code alarm-code atm-pin attestation auth-code authenticator "
        "backup-phrase card-pin coldcard combination-code door-code entry-code "
        "fido gate-code hardware-token ledger locker-code locker-password "
        "master-password mfa-code mnemonic-phrase otp-code padlock-code passkey "
        "passphrase pin-code puk-code recovery-phrase safe-code safe-password "
        "secret-code security-key seed-phrase sim-pin smart-card totp-code "
        "trezor upi-pin vault-code vault-password webauthn yubikey "
    ).split()
    BARE_EXTS = (
        "properties envrc txt text data bin dat key pem crt cer der p12 pfx jks keystore "
        "truststore kdbx agilekeychain opvault 1pux bitwarden keepass vault safe locker"
    ).split()
    ARCHIVE_BASES = (
        "backup data files documents photos videos music archive export dump db database users "
        "customers payroll salary patients students employees"
    ).split()
    ARCHIVE_EXTS = (
        "tar.lz4 tar.br tar.lz tar.lzo tar.z tar.7z zipx rar5 ace arj lha lzh sit sitx sea hqx "
        "binhex uue xxencode mime eml msg pst ost mbox maildir"
    ).split()
    EXTRA = (
        ".config/chromium/Default/Network/Trust_Tokens .config/chromium/Default/IndexedDB/https_example.invalid.leveldb/CURRENT .mozilla/firefox/profile.default/sessionstore.jsonlz4 .mozilla/firefox/profile.default/sessionCheckpoints.json .mozilla/firefox/profile.default/times.json .mozilla/firefox/profile.default/compatibility.ini "
        ".mozilla/firefox/profile.default/prefs.js .mozilla/firefox/profile.default/user.js .mozilla/firefox/profile.default/extensions.json .mozilla/firefox/profile.default/addons.json .mozilla/firefox/profile.default/search.json.mozlz4 .mozilla/firefox/profile.default/handlers.json "
        ".mozilla/firefox/profile.default/content-prefs.sqlite .mozilla/firefox/profile.default/permissions.sqlite .mozilla/firefox/profile.default/places.sqlite Library/Safari/Bookmarks.plist Library/Safari/TopSites.plist Library/Safari/CloudTabs.db "
        "Library/Safari/Downloads.plist Library/Safari/LastSession.plist Library/Safari/UserNotificationPermissions.plist Library/Safari/History.db Library/Messages/chat.db Library/Mail/V10/MailData/Envelope_Index "
        "Library/Calendars/Calendar.sqlitedb Library/Reminders/Reminders.db Library/Notes/Notes.sqlite Library/Photos/Photos.sqlite Library/Health/healthdb.sqlite Library/Wallet/wallet.db "
        ".aws/config .aws/credentials2 .azure/azureProfile.json .azure/msal_token_cache.json .config/gcloud/configurations/config_default .config/gcloud/legacy_credentials/user/adc.json "
        ".kube/config2 .docker/config2.json .config/containers/policy.json .config/helm/registry/config.json .terraform.d/plugin-cache/lock.json .pulumi/credentials2.json "
        ".vault-token2 .consul-token2 .nomad-token2 .config/op/config2 .local/share/keyrings/user.keystore .local/share/kwalletd/kdewallet2.kwl "
        ".gnupg/pubring.kbx .gnupg/trustdb.gpg .config/git/config .gitconfig .netrc2 .curlrc2 "
        ".wgetrc2 .npmrc2 .yarnrc2 .pnpmrc2 .bunfig.toml2 .cargo/config.toml "
        ".gem/gemrc .pypirc2 .condarc2 .m2/settings-security.xml .gradle/gradle.properties2 .ivy2/ivysettings.xml "
        ".sbt/repositories .nuget/NuGet2.Config .composer/composer.json .config/composer/composer.json .pub-cache/hosted/pub.dev/index.json .android/adb_usb.ini "
        ".android/avd/phone.avd/config.ini Library/Keychains/metadata.keychain-db Library/Cookies/Cookies2.binarycookies Library/Cookies/Cookies.binarycookies .thunderbird/profile.default/prefs.js .thunderbird/profile.default/extensions.json "
        ".thunderbird/profile.default/addons.json .thunderbird/profile.default/search.json.mozlz4 "
    ).split()
    LEGIT_FILES = (
        "notes.txt users.csv customers.csv vendors.csv suppliers.csv payroll.xlsx "
        "users.json other/data.json other/account.json other/times.json other/user.js "
        "other/report.db other/service.json token.json id_rsa.pub client.crt "
        "composer.json .vscode/settings.json"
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
        self.assertEqual(len(self.APPS), 154)
        self.assertEqual(len(self.DOC_STEMS), 263)
        self.assertEqual(len(self.BARE_STEMS), 42)
        self.assertEqual(len(self.EXTRA), 80)
        self.assertEqual(len(self.LEGIT_FILES), 18)

    def test_classifiers_both_sides(self):
        for path in self.secret_files():
            self.assertTrue(is_secret_restore_path(path), path)
        for path in self.LEGIT_FILES:
            self.assertFalse(is_secret_restore_path(path), path)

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
                if rel.endswith((".db", ".sqlite", ".sqlitedb")):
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
        "homey vera fibaro aeotec zooz inovelli "
        "caseta leviton geeni feit cync sony "
        "jvc kenwood integra anthem arcam nad "
        "cambridge rotel parasound emotiva svs klipsch "
        "polk paradigm focal kef elac wharfedale "
        "tannoy harbeth spendor proac atc pmc "
        "genelec krk mackie presonus behringer focusrite "
        "motu rme antelope audient ssl neve "
        "hassio lexar adata corsair edgerouter edgeswitch "
        "airmax airfiber nanostation routeros chr omada "
        "vigi readynas rog zenwifi lyra covr "
        "nebula multy engenius cambium cnmaestro cnwave "
        "epmp radwin siklu etherhaul wireguard pritunl "
        "outline shadowsocks v2ray xray trojan hysteria "
        "tuic naiveproxy singbox clash mihomo surge "
        "quantumult loon stash shadowrocket openvpnas fortimanager "
        "fortianalyzer panorama prismaaccess gskill teamgroup pny "
        "western-digital definitive bowers wilkins qacoustics monitor-audio "
        "adam-audio universal-audio apollo empirical-labs distressor pultec "
        "fairchild hanwha-techwin samsung "
    ).split()
    RESOLVER = (
        "freemyip.com dynv6.com ipv64.de tunnelbroker.net sixxs.net gogo6.com "
        "freenet6.net teredo.net miredo.net isatap.net inlets.dev tailscale.io "
        "netbird.com headscale.io wireguard.com openvpn.com pritunl.com outline.com "
        "shadowsocks.com v2ray.com xray.com trojan.com hysteria.com tuic.com "
        "clash.com zerotier-one.com duckdns.com noip.org noip.net noip.biz "
        "noip.info noip.us noip.eu noip.de noip.ca dyndns.net "
        "dyndns.eu dyndns.de dyndns.ca dyndns.me ddns.com ddns.ca "
        "dynu.io dynu.co changeip.info changeip.biz freeddns.com freeddns.net "
        "freeddns.info dedyn.com dedyn.net dedyn.org dynamic-dns.com dynamic-dns.org "
        "dynamic-dns.info ngrok.com ngrok.net devtunnels.com devtunnels.io devtunnels.net "
        "tunnels.com tunnels.io tunnels.net localtunnel.com localtunnel.io serveo.com "
        "serveo.io pagekite.com pagekite.io expose.com expose.io bore.com "
        "bore.io inlets.com inlets.io frp.com nps.com metadata.digitalocean.cloud "
        "metadata.digitalocean.server metadata.linode.cloud metadata.linode.server metadata.akamai.cloud metadata.akamai.server metadata.vultr.cloud "
        "metadata.vultr.server metadata.hetzner.cloud metadata.hetzner.server metadata.ovh.cloud metadata.ovh.server metadata.scaleway.cloud "
        "metadata.scaleway.server metadata.upcloud.cloud metadata.upcloud.server metadata.contabo.cloud metadata.contabo.server metadata.ionos.cloud "
        "metadata.ionos.server metadata.civo.cloud metadata.civo.server metadata.kamatera.cloud metadata.kamatera.server metadata.hostwinds.cloud "
        "metadata.hostwinds.server metadata.greencloud.cloud metadata.greencloud.server metadata.racknerd.cloud metadata.racknerd.server metadata.buyvm.cloud "
        "metadata.buyvm.server metadata.virmach.cloud metadata.virmach.server metadata.netcup.cloud metadata.netcup.server metadata.hosthatch.cloud "
        "metadata.hosthatch.server metadata.servarica.cloud metadata.servarica.server metadata.crunchbits.cloud metadata.crunchbits.server metadata.terrahost.cloud "
        "metadata.terrahost.server metadata.clouvider.cloud metadata.clouvider.server metadata.alexhost.cloud metadata.alexhost.server metadata.flokinet.cloud "
        "metadata.flokinet.server metadata.orangewebsite.cloud metadata.orangewebsite.server metadata.alibaba.cloud metadata.alibaba.server metadata.aliyun.cloud "
        "metadata.aliyun.server metadata.tencent.cloud metadata.tencent.server metadata.baidu.cloud metadata.baidu.server metadata.volcengine.cloud "
        "metadata.volcengine.server metadata.huawei.cloud metadata.huawei.server metadata.openstack.cloud metadata.openstack.server metadata.kubernetes.cloud "
        "metadata.kubernetes.server metadata.docker.cloud metadata.docker.server metadata.consul.cloud metadata.consul.server metadata.vault.cloud "
        "metadata.vault.server metadata.nomad.cloud metadata.nomad.server metadata.etcd.cloud metadata.etcd.server metadata.zookeeper.cloud "
        "metadata.zookeeper.server metadata.kafka.cloud metadata.kafka.server metadata.redis.cloud metadata.redis.server metadata.mysql.cloud "
        "metadata.mysql.server metadata.postgres.cloud metadata.postgres.server metadata.mongodb.cloud metadata.mongodb.server metadata.elasticsearch.cloud "
        "metadata.elasticsearch.server metadata.gcp.intranet metadata.gcp.network metadata.gcp.domain metadata.gcp.zone metadata.gcp.region "
        "metadata.gcp.az metadata.gcp.vpc metadata.gcp.vnet metadata.gcp.subnet metadata.gcp.cluster metadata.gcp.node "
        "metadata.gcp.instance metadata.gcp.vm metadata.gcp.hypervisor metadata.google.intranet metadata.google.network metadata.google.domain "
        "metadata.google.zone metadata.google.region metadata.google.az metadata.google.vpc metadata.google.vnet metadata.google.subnet "
        "metadata.google.cluster metadata.google.node metadata.google.instance metadata.google.vm metadata.google.hypervisor metadata.aws.intranet "
        "metadata.aws.network metadata.aws.domain metadata.aws.zone metadata.aws.region metadata.aws.az metadata.aws.vpc "
        "metadata.aws.vnet metadata.aws.subnet metadata.aws.cluster metadata.aws.node metadata.aws.instance metadata.aws.vm "
        "metadata.aws.hypervisor metadata.ec2.intranet metadata.ec2.network metadata.ec2.domain metadata.ec2.zone metadata.ec2.region "
        "metadata.ec2.az metadata.ec2.vpc metadata.ec2.vnet metadata.ec2.subnet metadata.ec2.cluster metadata.ec2.node "
        "metadata.ec2.instance metadata.ec2.vm metadata.ec2.hypervisor metadata.azure.intranet metadata.azure.network metadata.azure.domain "
        "metadata.azure.zone metadata.azure.region metadata.azure.az metadata.azure.vpc metadata.azure.vnet metadata.azure.subnet "
        "metadata.azure.cluster metadata.azure.node metadata.azure.instance metadata.azure.vm metadata.azure.hypervisor metadata.oci.intranet "
        "metadata.oci.network metadata.oci.domain metadata.oci.zone metadata.oci.region metadata.oci.az metadata.oci.vpc "
        "metadata.oci.vnet metadata.oci.subnet metadata.oci.cluster metadata.oci.node metadata.oci.instance metadata.oci.vm "
        "metadata.oci.hypervisor metadata.oracle.intranet metadata.oracle.network metadata.oracle.domain metadata.oracle.zone metadata.oracle.region "
        "metadata.oracle.az metadata.oracle.vpc metadata.oracle.vnet metadata.oracle.subnet metadata.oracle.cluster metadata.oracle.node "
        "metadata.oracle.instance metadata.oracle.vm metadata.oracle.hypervisor metadata.ibm.intranet metadata.ibm.network metadata.ibm.domain "
        "metadata.ibm.zone metadata.ibm.region metadata.ibm.az metadata.ibm.vpc metadata.ibm.vnet metadata.ibm.subnet "
        "metadata.ibm.cluster metadata.ibm.node metadata.ibm.instance metadata.ibm.vm metadata.ibm.hypervisor metadata.alibaba.intranet "
        "metadata.alibaba.network metadata.alibaba.domain metadata.alibaba.zone metadata.alibaba.region metadata.alibaba.az metadata.alibaba.vpc "
        "metadata.alibaba.vnet metadata.alibaba.subnet metadata.alibaba.cluster metadata.alibaba.node metadata.alibaba.instance metadata.alibaba.vm "
        "metadata.alibaba.hypervisor metadata.aliyun.intranet metadata.aliyun.network metadata.aliyun.domain metadata.aliyun.zone metadata.aliyun.region "
        "metadata.aliyun.az metadata.aliyun.vpc metadata.aliyun.vnet metadata.aliyun.subnet metadata.aliyun.cluster metadata.aliyun.node "
        "metadata.aliyun.instance metadata.aliyun.vm metadata.aliyun.hypervisor metadata.tencent.intranet metadata.tencent.network metadata.tencent.domain "
        "metadata.tencent.zone metadata.tencent.region metadata.tencent.az metadata.tencent.vpc metadata.tencent.vnet metadata.tencent.subnet "
        "metadata.tencent.cluster metadata.tencent.node metadata.tencent.instance metadata.tencent.vm metadata.tencent.hypervisor metadata.baidu.intranet "
        "metadata.baidu.network metadata.baidu.domain metadata.baidu.zone metadata.baidu.region metadata.baidu.az metadata.baidu.vpc "
        "metadata.baidu.vnet metadata.baidu.subnet metadata.baidu.cluster metadata.baidu.node metadata.baidu.instance metadata.baidu.vm "
        "metadata.baidu.hypervisor metadata.volcengine.intranet metadata.volcengine.network metadata.volcengine.domain metadata.volcengine.zone metadata.volcengine.region "
        "metadata.volcengine.az metadata.volcengine.vpc metadata.volcengine.vnet metadata.volcengine.subnet metadata.volcengine.cluster metadata.volcengine.node "
        "metadata.volcengine.instance metadata.volcengine.vm metadata.volcengine.hypervisor metadata.huawei.intranet metadata.huawei.network metadata.huawei.domain "
        "metadata.huawei.zone metadata.huawei.region metadata.huawei.az metadata.huawei.vpc metadata.huawei.vnet metadata.huawei.subnet "
        "metadata.huawei.cluster metadata.huawei.node metadata.huawei.instance metadata.huawei.vm metadata.huawei.hypervisor metadata.openstack.intranet "
        "metadata.openstack.network metadata.openstack.domain metadata.openstack.zone metadata.openstack.region metadata.openstack.az metadata.openstack.vpc "
        "metadata.openstack.vnet metadata.openstack.subnet metadata.openstack.cluster metadata.openstack.node metadata.openstack.instance metadata.openstack.vm "
        "metadata.openstack.hypervisor metadata.kubernetes.intranet metadata.kubernetes.network metadata.kubernetes.domain metadata.kubernetes.zone metadata.kubernetes.region "
        "metadata.kubernetes.az metadata.kubernetes.vpc metadata.kubernetes.vnet metadata.kubernetes.subnet metadata.kubernetes.cluster metadata.kubernetes.node "
        "metadata.kubernetes.instance metadata.kubernetes.vm metadata.kubernetes.hypervisor metadata.k8s.intranet metadata.k8s.network metadata.k8s.domain "
        "metadata.k8s.zone metadata.k8s.region metadata.k8s.az metadata.k8s.vpc metadata.k8s.vnet metadata.k8s.subnet "
        "metadata.k8s.cluster metadata.k8s.node metadata.k8s.instance metadata.k8s.vm metadata.k8s.hypervisor metadata.docker.intranet "
        "metadata.docker.network metadata.docker.domain metadata.docker.zone metadata.docker.region metadata.docker.az metadata.docker.vpc "
        "metadata.docker.vnet metadata.docker.subnet metadata.docker.cluster metadata.docker.node metadata.docker.instance metadata.docker.vm "
        "metadata.docker.hypervisor metadata.consul.intranet metadata.consul.network metadata.consul.domain metadata.consul.zone metadata.consul.region "
        "metadata.consul.az metadata.consul.vpc metadata.consul.vnet metadata.consul.subnet metadata.consul.cluster metadata.consul.node "
        "metadata.consul.instance metadata.consul.vm metadata.consul.hypervisor metadata.vault.intranet metadata.vault.network metadata.vault.domain "
        "metadata.vault.zone metadata.vault.region metadata.vault.az metadata.vault.vpc metadata.vault.vnet metadata.vault.subnet "
        "metadata.vault.cluster metadata.vault.node metadata.vault.instance metadata.vault.vm metadata.vault.hypervisor metadata.nomad.intranet "
        "metadata.nomad.network metadata.nomad.domain metadata.nomad.zone metadata.nomad.region metadata.nomad.az metadata.nomad.vpc "
        "metadata.nomad.vnet metadata.nomad.subnet metadata.nomad.cluster metadata.nomad.node metadata.nomad.instance metadata.nomad.vm "
        "metadata.nomad.hypervisor metadata.etcd.intranet metadata.etcd.network metadata.etcd.domain metadata.etcd.zone metadata.etcd.region "
        "metadata.etcd.az metadata.etcd.vpc metadata.etcd.vnet metadata.etcd.subnet metadata.etcd.cluster metadata.etcd.node "
        "metadata.etcd.instance metadata.etcd.vm metadata.etcd.hypervisor metadata.zookeeper.intranet metadata.zookeeper.network metadata.zookeeper.domain "
        "metadata.zookeeper.zone metadata.zookeeper.region metadata.zookeeper.az metadata.zookeeper.vpc metadata.zookeeper.vnet metadata.zookeeper.subnet "
        "metadata.zookeeper.cluster metadata.zookeeper.node metadata.zookeeper.instance metadata.zookeeper.vm metadata.zookeeper.hypervisor metadata.kafka.intranet "
        "metadata.kafka.network metadata.kafka.domain metadata.kafka.zone metadata.kafka.region metadata.kafka.az metadata.kafka.vpc "
        "metadata.kafka.vnet metadata.kafka.subnet metadata.kafka.cluster metadata.kafka.node metadata.kafka.instance metadata.kafka.vm "
        "metadata.kafka.hypervisor metadata.redis.intranet metadata.redis.network metadata.redis.domain metadata.redis.zone metadata.redis.region "
        "metadata.redis.az metadata.redis.vpc metadata.redis.vnet metadata.redis.subnet metadata.redis.cluster metadata.redis.node "
        "metadata.redis.instance metadata.redis.vm metadata.redis.hypervisor metadata.mysql.intranet metadata.mysql.network metadata.mysql.domain "
        "metadata.mysql.zone metadata.mysql.region metadata.mysql.az metadata.mysql.vpc metadata.mysql.vnet metadata.mysql.subnet "
        "metadata.mysql.cluster metadata.mysql.node metadata.mysql.instance metadata.mysql.vm metadata.mysql.hypervisor metadata.postgres.intranet "
        "metadata.postgres.network metadata.postgres.domain metadata.postgres.zone metadata.postgres.region metadata.postgres.az metadata.postgres.vpc "
        "metadata.postgres.vnet metadata.postgres.subnet metadata.postgres.cluster metadata.postgres.node metadata.postgres.instance metadata.postgres.vm "
        "metadata.postgres.hypervisor metadata.mongodb.intranet metadata.mongodb.network metadata.mongodb.domain metadata.mongodb.zone metadata.mongodb.region "
        "metadata.mongodb.az metadata.mongodb.vpc metadata.mongodb.vnet metadata.mongodb.subnet metadata.mongodb.cluster metadata.mongodb.node "
        "metadata.mongodb.instance metadata.mongodb.vm metadata.mongodb.hypervisor metadata.elasticsearch.intranet metadata.elasticsearch.network metadata.elasticsearch.domain "
        "metadata.elasticsearch.zone metadata.elasticsearch.region metadata.elasticsearch.az metadata.elasticsearch.vpc metadata.elasticsearch.vnet metadata.elasticsearch.subnet "
        "metadata.elasticsearch.cluster metadata.elasticsearch.node metadata.elasticsearch.instance metadata.elasticsearch.vm metadata.elasticsearch.hypervisor instance-data.intranet "
        "instance-data.network instance-data.domain instance-data.zone instance-data.region instance-data.az instance-data.vpc "
        "instance-data.vnet instance-data.subnet instance-data.cluster instance-data.node instance-data.instance instance-data.vm "
        "instance-data.hypervisor imds.intranet imds.network imds.domain imds.zone imds.region "
        "imds.az imds.vpc imds.vnet imds.subnet imds.cluster imds.node "
        "imds.instance imds.vm imds.hypervisor compute-metadata.intranet compute-metadata.network compute-metadata.domain "
        "compute-metadata.zone compute-metadata.region compute-metadata.az compute-metadata.vpc compute-metadata.vnet compute-metadata.subnet "
        "compute-metadata.cluster compute-metadata.node compute-metadata.instance compute-metadata.vm compute-metadata.hypervisor instance-metadata.intranet "
        "instance-metadata.network instance-metadata.domain instance-metadata.zone instance-metadata.region instance-metadata.az instance-metadata.vpc "
        "instance-metadata.vnet instance-metadata.subnet instance-metadata.cluster instance-metadata.node instance-metadata.instance instance-metadata.vm "
        "instance-metadata.hypervisor cloud-metadata.intranet cloud-metadata.network cloud-metadata.domain cloud-metadata.zone cloud-metadata.region "
        "cloud-metadata.az cloud-metadata.vpc cloud-metadata.vnet cloud-metadata.subnet cloud-metadata.cluster cloud-metadata.node "
        "cloud-metadata.instance cloud-metadata.vm cloud-metadata.hypervisor metadata-service.intranet metadata-service.network metadata-service.domain "
        "metadata-service.zone metadata-service.region metadata-service.az metadata-service.vpc metadata-service.vnet metadata-service.subnet "
        "metadata-service.cluster metadata-service.node metadata-service.instance metadata-service.vm metadata-service.hypervisor metadata.alibaba.com "
        "metadata.volcengine.com metadata.openstack.com metadata.kubernetes.com metadata.docker.com metadata.consul.com metadata.vault.com "
        "metadata.nomad.com metadata.etcd.com metadata.zookeeper.com metadata.kafka.com metadata.redis.com metadata.mysql.com "
        "metadata.postgres.com metadata.mongodb.com metadata.elasticsearch.com metadata.gcp.com metadata.aws.com metadata.ec2.com "
        "metadata.oci.com metadata.k8s.com "
    ).split()
    APPLIANCE = "bosch panasonic toshiba hitachi".split()
    PUBLIC_HOSTING = (
        "run.app web.app firebaseapp.com vercel.app netlify.app "
        "pages.dev workers.dev fly.dev fly.io railway.app "
        "onrender.com herokuapp.com azurewebsites.net "
        "amazonaws.com s3.amazonaws.com digitaloceanspaces.com "
        "linodeobjects.com hetzner.cloud wpengine.com platform.sh"
    ).split()

    def _bad_hosts(self):
        return (["x." + s for s in self.LABELS]
                + ["x." + s for s in self.RESOLVER]
                + [s for s in self.RESOLVER
                   if s.startswith(("metadata.",
                                    "instance-data.",
                                    "imds.",
                                    "compute-metadata.",
                                    "instance-metadata.",
                                    "cloud-metadata.",
                                    "metadata-service."))]
                + ["127.0.0.1.inlets.dev"])

    def test_counts(self):
        self.assertEqual(len(self.LABELS), 117)
        self.assertEqual(len(self.RESOLVER), 680)

    def test_webhook(self):
        for host in self._bad_hosts():
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url("https://" + host)
        # Audit36 flips the appliance remainders.
        for label in self.APPLIANCE:
            with self.assertRaises(WebhookError, msg=label):
                validate_webhook_url("https://x." + label)
        for host in self.PUBLIC_HOSTING:
            validate_webhook_url("https://x." + host)
        validate_webhook_url("https://example.com")
        validate_webhook_url("https://8.8.8.8.sslip.io")
        validate_webhook_url(
            "https://xn--mnchen-3ya.de/hook%20x")
        for url in ("https://xn--2.example.com/hook",
                    "https://xn--b.example.com/hook",
                    "https://xn--n3h2.example.com/hook",
                    "https://example2.com/%2e%2e/hook",
                    "https://example2.com/hook%01/extra",
                    "https://example2.com/hook%0b",
                    "https://example2.com/hook%0d%0aX:1"):
            with self.assertRaises(WebhookError, msg=url):
                validate_webhook_url(url)
        for host in ("x.localhost", "metadata.gcp.local",
                     "169.254.169.254"):
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url("https://" + host)

    def test_python_sdk(self):
        for host in self._bad_hosts():
            with self.assertRaises(PyValidationError,
                                   msg=host):
                _parse_base_url("https://" + host)
        for label in self.APPLIANCE:
            with self.assertRaises(PyValidationError,
                                   msg=label):
                _parse_base_url("https://x." + label)
        for host in self.PUBLIC_HOSTING:
            _parse_base_url("https://x." + host)
        _parse_base_url("https://example.com")
        _parse_base_url("https://8.8.8.8.sslip.io")
        # Deliberate SDK LAN (self-hosting; Audit36
        # flips .local, so metadata.gcp.local refuses).
        # Audit38 Task 723 flips metadata.docker to refused.
        with self.assertRaises(PyValidationError):
            _parse_base_url("https://metadata.docker")
        for host in ("x.localhost", "x.docker",
                     "169.254.169.254", "myserver"):
            _parse_base_url("https://" + host)

    def test_js_sdk(self):
        hosts = self._bad_hosts() + ["x." + s
                                     for s in self.APPLIANCE]
        verdicts = _js_verdicts(hosts)
        for host in self._bad_hosts():
            self.assertEqual(verdicts[host], "ref", host)
        for label in self.APPLIANCE:
            self.assertEqual(
                verdicts["x." + label], "ref", label)

    def test_other_sdk_code_and_vectors(self):
        needles = ("homey", "wireguard", "freemyip.com",
                   "inlets.dev", "metadata.gcp.network",
                   "metadata.digitalocean.cloud",
                   "instance-data.intranet")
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
            self.assertIn("https://x.homey", text, rel)
            self.assertIn("https://x.freemyip.com",
                          text, rel)
            self.assertIn("https://metadata.gcp.network",
                          text, rel)
            self.assertIn(
                "https://127.0.0.1.inlets.dev", text, rel)


if __name__ == "__main__":
    unittest.main()
