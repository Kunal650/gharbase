"""Audit34 platform Lows L1/L2 (Task 675, slice platform-a).

Fake data/temp dirs only; webhooks never delivered.
Go/Dart/PHP/Ruby toolchains are not available on this
machine, so those SDKs are code-evidence + vectors in
each SDK's own suite (Task 663 pattern); JS/Python/
webhook run live here.

Deliberate remainders pinned: notes.txt and generic
data exports (users/customers/... .csv/.xlsx/.json)
ship in backups, token.json / other/account.json /
other/data.json / other/report.db / id_rsa.pub stay
legal; CMS/productivity + appliance final labels
(wordpress..smartsheet, whirlpool..youview),
deliberate-legal public hosting (run.app, vercel.app
class) and example.com stay legal; SDK LAN names
(x.localhost, metadata.<svc>.local, private metadata
IPs, public embedded IPs) stay legal for the Python
SDK while webhooks refuse the LAN names.
Before/after (Audit34 probes on canonical v113 ->
this slice): backup shipped 2177/2718 -> 1/2718
(notes.txt only), restore parity 1 disagreement -> 0;
suffix accept-either 194/263 -> 56/263 (55 deliberate
CMS/appliance + x.docker SDK LAN, webhook refuses),
bare-host accept-either 50/80 -> 0/80,
DDNS/tunnel accept-either 86/143 -> 50/143 (36 public
hosting + 14 SDK LAN), metadata accept-either
410/434 -> 200/434 (all Python-SDK LAN/private-IP,
accept-both 210 -> 0), embedded-IP accept-either
5/21 -> 4/21 (2 public + 2 SDK LAN, localho.st held).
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
    APPS = (
        "Hue Shelly Sonoff Tuya Ring Nest Arlo Wyze Eufy Reolink MikroTik Fortinet Cisco Juniper "
        "Slack Discord Telegram WhatsApp Signal Element Plex Jellyfin Emby Kodi Sonos Bose "
        "Whirlpool Maytag KitchenAid Thermador Smeg Viking Subzero Liebherr Beko Candy Hoover "
        "Hotpoint Indesit Zanussi Vestel Telefunken Blaupunkt Loewe Technisat Humax Dreambox "
        "Formuler Octagon Postgres MySQL MongoDB Redis Elasticsearch OpenSearch Solr Algolia "
        "Meilisearch Typesense Snowflake BigQuery Redshift Databricks Kafka RabbitMQ Kubernetes "
        "Docker Podman Rancher Portainer Helm Datadog NewRelic Dynatrace Sentry Rollbar Bugsnag "
        "Mixpanel Amplitude Segment WordPress Drupal Joomla Magento Shopify Squarespace Wix "
        "Webflow Notion Coda ClickUp Monday Asana Trello Airtable Obsidian Logseq Joplin "
        "StandardNotes Simplenote Evernote OneNote Dropbox GoogleDrive OneDrive iCloudDrive Box "
        "Sync Mega pCloud Internxt Filen ProtonDrive "
    ).split()
    DOC_STEMS = (
        "mri ct-scan xray biopsy mammogram pregnancy fertility menstrual std syphilis addiction "
        "rehab suicide-risk iq bmi blood-pressure tsh ferritin psa dna brca hla fingerprint face "
        "pm-kisan ayushman abha jan-dhan atal-pension sukanya kisan-credit tan cin din iec "
        "drug-license bar-council visa oci portfolio holdings capital-gains tds eway-bill "
        "search-history watch-history call-history chat-history deleted-messages diary journal "
        "therapy payslip form16 employee leave roll-number marksheet transcript victim prisoner "
        "parole will poa gift-deed lease alimony custody caste domicile transfer permit iccid "
        "imsi mac-address ip-address license-key gift-card recovery-code "
    ).split()
    BARE_STEMS = (
        "seed mnemonic recovery totp otp pin passwords api-keys private key keys credential "
        "credentials auth session cookie cookies history bookmarks wallet secret secrets token "
        "tokens access-token refresh-token backup-codes seed-phrase private-key ssh-key gpg-key "
        "signing-key encryption-key master-key recovery-code license-key product-key gift-card "
        "vault keystore truststore certificate cert identity identities account accounts login "
        "logins "
    ).split()
    BARE_EXTS = ("yaml yml toml ini cfg conf env bak old orig save swp "
                 "tmp log md docx xlsx csv xml plist db sqlite").split()
    ARCHIVE_BASES = (
        "backup data files documents photos videos music archive export dump db database users "
        "customers payroll salary patients students employees "
    ).split()
    ARCHIVE_EXTS = (
        "rar 7z tar tgz tbz2 txz tzst zip gz bz2 xz zst lz4 br cab iso img dmg vhd vhdx vmdk "
        "qcow2 ova ovf tar.gz tar.bz2 tar.xz tar.zst sql.gz sql.bz2 sql.xz dump bak backup "
        "snapshot clone mirror "
    ).split()
    EXTRA = (
        ".mozilla/firefox/profile.default/sessionstore-backups/recovery.jsonlz4 "
        ".mozilla/firefox/profile.default/datareporting/session-state.json "
        ".mozilla/firefox/profile.default/addonStartup.json.lz4 "
        ".mozilla/firefox/profile.default/SiteSecurityServiceState.txt "
        ".mozilla/firefox/profile.default/favicons.sqlite "
        ".mozilla/firefox/profile.default/credentialstate.sqlite "
        ".mozilla/firefox/profile.default/identity.sqlite "
        "Library/Safari/History.db Library/Messages/chat.db "
        ".android/adbkey.pub Library/Cookies/Cookies.binarycookies "
        "chat.db"
    ).split()
    LEGIT_FILES = (
        "notes.txt users.csv customers.csv payroll.xlsx salary.csv "
        "patients.xlsx students.csv employees.csv users.json "
        "other/data.json other/report.db other/account.json "
        "token.json id_rsa.pub other/service.json"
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
            files += [f"{stem}.{ext}" for ext in cls.BARE_EXTS]
        for base in cls.ARCHIVE_BASES:
            files += [f"{base}.{ext}"
                      for ext in cls.ARCHIVE_EXTS]
        files += cls.EXTRA
        return files

    def test_counts(self):
        self.assertEqual(len(self.APPS), 113)
        self.assertEqual(len(self.DOC_STEMS), 79)
        self.assertEqual(len(self.BARE_STEMS), 49)
        self.assertEqual(len(self.secret_files()), 2640)
        self.assertEqual(len(self.LEGIT_FILES), 15)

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
        "hue tradfri shelly sonoff tuya smartlife yeelight govee nanoleaf lifx wemo kasa tapo "
        "meross switchbot ring nest arlo blink wyze eufy reolink amcrest lorex swann dahua axis "
        "hanwha uniview tiandy geovision vivotek mobotix pelco avigilon milestone genetec "
        "mikrotik fortinet fortigate paloalto sonicwall watchguard sophos checkpoint juniper "
        "cisco arista canon epson brother lexmark ricoh xerox kyocera konica zebra datalogic "
        "cognex keyence wago beckhoff abb schneider rockwell omron fanuc kuka yaskawa dobot "
        "postgres postgresql mysql mariadb mongodb redis elasticsearch opensearch solr algolia "
        "meilisearch typesense vespa milvus qdrant weaviate chroma pinecone supabase firebase "
        "firestore dynamodb cassandra accumulo riak leveldb rocksdb sqlite snowflake bigquery "
        "redshift databricks kafka kinesis pubsub eventhub servicebus sqs sns rabbitmq zeromq "
        "mqtt coap amqp websocket grpc kubernetes k8s podman containerd openshift rancher "
        "portainer helm kustomize skaffold gitpod buildkite earthly dagger bazel gradle maven "
        "nuget npm yarn pnpm bun deno datadog newrelic dynatrace appdynamics sumologic loggly "
        "papertrail vector sentry rollbar bugsnag honeybadger logrocket fullstory hotjar mixpanel "
        "amplitude segment heap pendo slack discord telegram whatsapp signal element guilded "
        "revolt lemmy mastodon misskey bluesky nostr simplex briar threema wire viber wechat "
        "kakao zalo plex jellyfin emby kodi vlc ffmpeg obs twitch youtube vimeo bilibili kick "
        "rumble peertube navidrome airsonic subsonic mopidy volumio sonos bose denon marantz "
        "yamaha onkyo pioneer jbl "
    ).split()
    RESOLVER = (
        "dyndns-free.com dyndns-mail.com noip.me dedyn.io dynamic-dns.net ddns.mobi ddns.name "
        "ddns.cc ddns.tv ddns.ws dynu.biz dynu.info dynu.us dynu.eu dynu.de dynu.ca dynu.me "
        "dynu.tv dynu.ws dynu.mobi dynu.name dynu.cc devtunnels.ms tunnels.dev openvpn.net "
        "openvpn.cloud twingate.io zscaler.net zscaler.com netskope.com cloudflare-gateway.com "
        "warp.plus lndo.site ddev.site localho.st metadata.contabo.com metadata.ionos.com "
        "metadata.civo.com metadata.kamatera.com metadata.hostwinds.com metadata.greencloud.com "
        "metadata.racknerd.com metadata.buyvm.com metadata.virmach.com metadata.netcup.com "
        "metadata.hosthatch.com metadata.servarica.com metadata.crunchbits.com "
        "metadata.terrahost.com metadata.clouvider.com metadata.alexhost.com "
        "metadata.flokinet.com metadata.orangewebsite.com metadata.gcp.cloud metadata.gcp.server "
        "metadata.gcp.host metadata.gcp.ad metadata.gcp.dc metadata.gcp.site "
        "metadata.google.cloud metadata.google.server metadata.google.host metadata.google.ad "
        "metadata.google.dc metadata.google.site metadata.aws.cloud metadata.aws.server "
        "metadata.aws.host metadata.aws.ad metadata.aws.dc metadata.aws.site metadata.ec2.cloud "
        "metadata.ec2.server metadata.ec2.host metadata.ec2.ad metadata.ec2.dc metadata.ec2.site "
        "metadata.azure.cloud metadata.azure.server metadata.azure.host metadata.azure.ad "
        "metadata.azure.dc metadata.azure.site metadata.oci.cloud metadata.oci.server "
        "metadata.oci.host metadata.oci.ad metadata.oci.dc metadata.oci.site "
        "metadata.oracle.cloud metadata.oracle.server metadata.oracle.host metadata.oracle.ad "
        "metadata.oracle.dc metadata.oracle.site metadata.ibm.cloud metadata.ibm.server "
        "metadata.ibm.host metadata.ibm.ad metadata.ibm.dc metadata.ibm.site "
        "metadata.alibaba.cloud metadata.alibaba.server metadata.alibaba.host metadata.alibaba.ad "
        "metadata.alibaba.dc metadata.alibaba.site metadata.aliyun.cloud metadata.aliyun.server "
        "metadata.aliyun.host metadata.aliyun.ad metadata.aliyun.dc metadata.aliyun.site "
        "metadata.tencent.cloud metadata.tencent.server metadata.tencent.host metadata.tencent.ad "
        "metadata.tencent.dc metadata.tencent.site metadata.baidu.cloud metadata.baidu.server "
        "metadata.baidu.host metadata.baidu.ad metadata.baidu.dc metadata.baidu.site "
        "metadata.volcengine.cloud metadata.volcengine.server metadata.volcengine.host "
        "metadata.volcengine.ad metadata.volcengine.dc metadata.volcengine.site "
        "metadata.huawei.cloud metadata.huawei.server metadata.huawei.host metadata.huawei.ad "
        "metadata.huawei.dc metadata.huawei.site metadata.openstack.cloud "
        "metadata.openstack.server metadata.openstack.host metadata.openstack.ad "
        "metadata.openstack.dc metadata.openstack.site metadata.kubernetes.cloud "
        "metadata.kubernetes.server metadata.kubernetes.host metadata.kubernetes.ad "
        "metadata.kubernetes.dc metadata.kubernetes.site metadata.k8s.cloud metadata.k8s.server "
        "metadata.k8s.host metadata.k8s.ad metadata.k8s.dc metadata.k8s.site "
        "metadata.docker.cloud metadata.docker.server metadata.docker.host metadata.docker.ad "
        "metadata.docker.dc metadata.docker.site metadata.consul.cloud metadata.consul.server "
        "metadata.consul.host metadata.consul.ad metadata.consul.dc metadata.consul.site "
        "metadata.vault.cloud metadata.vault.server metadata.vault.host metadata.vault.ad "
        "metadata.vault.dc metadata.vault.site metadata.nomad.cloud metadata.nomad.server "
        "metadata.nomad.host metadata.nomad.ad metadata.nomad.dc metadata.nomad.site "
        "metadata.etcd.cloud metadata.etcd.server metadata.etcd.host metadata.etcd.ad "
        "metadata.etcd.dc metadata.etcd.site metadata.zookeeper.cloud metadata.zookeeper.server "
        "metadata.zookeeper.host metadata.zookeeper.ad metadata.zookeeper.dc "
        "metadata.zookeeper.site metadata.kafka.cloud metadata.kafka.server metadata.kafka.host "
        "metadata.kafka.ad metadata.kafka.dc metadata.kafka.site metadata.redis.cloud "
        "metadata.redis.server metadata.redis.host metadata.redis.ad metadata.redis.dc "
        "metadata.redis.site metadata.mysql.cloud metadata.mysql.server metadata.mysql.host "
        "metadata.mysql.ad metadata.mysql.dc metadata.mysql.site metadata.postgres.cloud "
        "metadata.postgres.server metadata.postgres.host metadata.postgres.ad "
        "metadata.postgres.dc metadata.postgres.site metadata.mongodb.cloud "
        "metadata.mongodb.server metadata.mongodb.host metadata.mongodb.ad metadata.mongodb.dc "
        "metadata.mongodb.site metadata.elasticsearch.cloud metadata.elasticsearch.server "
        "metadata.elasticsearch.host metadata.elasticsearch.ad metadata.elasticsearch.dc "
        "metadata.elasticsearch.site instance-data.cloud instance-data.server instance-data.host "
        "instance-data.ad instance-data.dc instance-data.site imds.cloud imds.server imds.host "
        "imds.ad imds.dc imds.site compute-metadata.cloud compute-metadata.server "
        "compute-metadata.host compute-metadata.ad compute-metadata.dc compute-metadata.site "
        "instance-metadata.cloud instance-metadata.server instance-metadata.host "
        "instance-metadata.ad instance-metadata.dc instance-metadata.site cloud-metadata.cloud "
        "cloud-metadata.server cloud-metadata.host cloud-metadata.ad cloud-metadata.dc "
        "cloud-metadata.site metadata-service.cloud metadata-service.server metadata-service.host "
        "metadata-service.ad metadata-service.dc metadata-service.site "
    ).split()
    LEGAL = (
        "adalo aeg airtable asana beko blaupunkt bubble candy clickup coda dacor dreambox drupal "
        "formuler framer freesat freeview gaggenau glide hoover hotpoint humax indesit joomla "
        "kitchenaid liebherr loewe magento maytag monday notion octagon opencart prestashop "
        "shopify smartsheet smeg softr squarespace subzero technisat telefunken thermador trello "
        "vestel viking webflow whirlpool wix wolf woocommerce wordpress youview zanussi zgemma "
    ).split()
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
                + ["127.0.0.1.localho.st"])

    def test_counts(self):
        self.assertEqual(len(self.LABELS), 207)
        self.assertEqual(len(self.RESOLVER), 263)
        self.assertEqual(len(self.LEGAL), 55)

    def test_webhook(self):
        for host in self._bad_hosts():
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url("https://" + host)
        for label in self.LEGAL:
            validate_webhook_url("https://x." + label)
        for host in self.PUBLIC_HOSTING:
            validate_webhook_url("https://x." + host)
        validate_webhook_url("https://example.com")
        validate_webhook_url("https://8.8.8.8.sslip.io")
        for host in ("x.localhost", "metadata.gcp.local",
                     "169.254.169.254"):
            with self.assertRaises(WebhookError, msg=host):
                validate_webhook_url("https://" + host)

    def test_python_sdk(self):
        for host in self._bad_hosts():
            with self.assertRaises(PyValidationError,
                                   msg=host):
                _parse_base_url("https://" + host)
        for label in self.LEGAL:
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
                                     for s in self.LEGAL]
        verdicts = _js_verdicts(hosts)
        for host in self._bad_hosts():
            self.assertEqual(verdicts[host], "ref", host)
        for label in self.LEGAL:
            self.assertEqual(
                verdicts["x." + label], "ACC", label)

    def test_other_sdk_code_and_vectors(self):
        needles = ("wemo", "fortinet", "devtunnels.ms",
                   "dyndns-free.com", "localho.st",
                   "metadata.contabo.com",
                   "metadata.gcp.cloud",
                   "instance-data.cloud")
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
            self.assertIn("https://x.wemo", text, rel)
            self.assertIn("https://x.devtunnels.ms",
                          text, rel)
            self.assertIn("https://metadata.gcp.cloud",
                          text, rel)
            self.assertIn(
                "https://127.0.0.1.localho.st", text, rel)


if __name__ == "__main__":
    unittest.main()
