"""Audit30 platform Lows L1-L5 (Task 627, platform slice).

Fake data/temp dirs only. Audit30 Mediums are a parallel
branch and out of scope. Go/Dart/PHP/Ruby toolchains are
not available on this machine, so those SDKs are
code-evidence + vectors in each SDK's own suite;
JS/Python/webhook run live here.
Deliberate remainders pinned: notes.txt ships; real
gTLDs/ccTLDs and plausible public host names stay legal;
public embedded IPs stay legal; SDK LAN names stay legal
for self-hosting; report failures=5 / admins=total /
huge consistent row totals stay valid.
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
    "pilot_tracker627", ROOT / "pilot" / "tracker.py")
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


class L1BackupNextSecretFilesTest(unittest.TestCase):
    SECRET_FILES = (
        ".bitwarden/data.json .config/LastPass/data.json "
        ".config/Dashlane/data.json .config/NordPass/data.json "
        ".config/ProtonPass/data.json keychain.db cert.cer "
        "WinSCP.ini winscp.ini MobaXterm.ini SecureCRT.ini "
        "connection.vnc server.vnc TeamViewer.ini AnyDesk.ini "
        "obs-studio/basic/profiles/Untitled/service.json "
        ".config/obs-studio/service.json "
        ".config/discord/token.json msgstore.db wa.db "
        "signal.db .config/Element/element.json "
        "metamask-vault.json phantom-wallet.json "
        "bluewallet.json trustwallet.json ledger-live.json "
        "trezor.json coldcard.json seedqr.png seed-qr.png "
        "unsigned.psbt signed.psbt wallet.psbt "
        "hs_ed25519_secret_key hs_ed25519_public_key torrc "
        "openvpn.conf arweave-keyfile.json id.json "
        "keypair.json priv_validator_key.json "
        "priv_validator_state.json node_key.json "
        "validator_key.json payment.vkey stake.vkey "
        "sui_config.yaml near/validator_key.json "
        "tezos/secret_keys tezos/public_keys "
        "monero/wallet.keys wallet.keys chia/plot-keys.json "
        "briar/profile.json simplex/profile.json "
        "session/profile.json threema/backup.zip "
        "wire/profile.json tox/profile.tox profile.tox "
        "ricochet/profile.json cwtch/profile.json "
        "abha-card.png kisan-card.pdf pm-kisan.pdf "
        "senior-citizen-card.pdf udid-card.pdf "
        "disability-certificate.pdf death-certificate.pdf "
        "divorce-decree.pdf adoption-deed.pdf will.pdf "
        "registered-will.pdf property-deed.pdf gift-deed.pdf "
        "lease-deed.pdf loan-agreement.pdf mortgage-deed.pdf "
        "power-of-attorney.pdf affidavit.pdf court-order.pdf "
        "fir-copy.pdf chargesheet.pdf bail-order.pdf "
        "summons.pdf legal-notice.pdf lab-report.pdf "
        "pathology-report.pdf radiology-report.pdf "
        "cowin-certificate.pdf rc-book.pdf dl-copy.pdf "
        "visa-copy.pdf oci-card.pdf pio-card.pdf frro.pdf "
        "police-verification.pdf employment-letter.pdf "
        "experience-certificate.pdf 26as.pdf gstr3b.pdf "
        "balance-sheet.pdf profit-loss.pdf audit-report.pdf "
        "home-loan.pdf car-loan.pdf education-loan.pdf "
        "gold-loan.pdf kcc.pdf crop-loan.pdf "
        ".config/chrome/Default/Web_Data "
        ".config/chrome/Default/Current_Tabs "
        ".config/chrome/Default/Last_Tabs "
        ".config/chrome/Default/Favicons "
        ".config/chrome/Default/Visited_Links "
        ".mozilla/firefox/profile.default/storage.sqlite "
        ".mozilla/firefox/profile.default/permissions.sqlite "
        ".mozilla/firefox/profile.default/content-prefs.sqlite "
        ".mozilla/firefox/profile.default/protections.sqlite "
        ".cache/thumbnails/password.png "
        ".local/share/kwalletd/kdewallet.salt "
        ".config/age/identity.txt age-identity.txt "
        "rage-identity.txt ssh_host_rsa_key "
        "ssh_host_ed25519_key dump.sql.gz dump.sql.bz2 "
        "dump.sql.xz dump.sql.zst backup.sql.gz db.sql.gz "
        "data.sql.gz full.sql.gz schema.sql.gz "
        "postgres.sql.gz mysql.sql.gz mongo.archive.gz "
        "redis.rdb.gz kafka-logs/00000000000000000000.log "
        "elastic/data/nodes/0/indices/x/0/index/_0.cfs "
        "solr/data/index/segments_1 "
        "cassandra/data/keyspace/table/snapshots/snap/manifest.json "
        "couchdb/data/shard.couch "
        "neo4j/data/databases/neo4j/neostore.db "
        "arango/data/engine-rocksdb/CURRENT "
        "influx/data/engine/data/x/000000001.tsm "
        "clickhouse/data/default/table/data.bin "
        "duckdb.duckdb app.duckdb data.duckdb main.duckdb "
        "users.duckdb app.sqlite prod.sqlite data.sqlite "
        "main.sqlite users.sqlite auth.sqlite sessions.sqlite "
        "app.db-wal app.db-shm data.db-wal data.db-shm "
        "main.db-journal settings.json.bak secrets.ini "
        "vault.json ansible-vault.yaml stack-state.json "
        "cdk.context.json samconfig.toml serverless.yml "
        ".aws/config .config/npm/npmrc .config/bazel/bazelrc "
        ".bazelrc"
    ).split()
    LEGIT_FILES = (
         "notes.txt other/config.yaml "  # Audit33 L1: credentials.txt now secret
        
        "other/settings.json .vscode/settings.json "
        "other/db.sqlite3 photo.png report.pdf id_rsa.pub "
        "other/data.json other/manifest.json other/CURRENT "
        "other/data.bin other/config other/hosts.yml"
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


class L2SuffixDdnsMetadataEmbeddedTest(unittest.TestCase):
    SUFFIXES = (
        "anon darknet deepweb gnunet handshake ens "
        "unstoppable ada xlm op lens farcaster warpcast "
        "lemmy kbin misskey pleroma akkoma pixelfed "
        "peertube writefreely bookwyrm funkwhale owncast "
        "jitsi nextcloud owncloud seafile syncthing resilio "
        "opensearch solr sphinx manticore typesense "
        "meilisearch algolia pinecone weaviate qdrant "
        "milvus chroma lancedb cockroach cockroachdb "
        "yugabyte tidb vitess planetscale neon supabase "
        "firebase firestore dynamodb cosmosdb spanner "
        "bigtable timescale questdb druid pinot kudu hbase "
        "accumulo janusgraph tigergraph memgraph falkordb "
        "surrealdb edgedb gel prisma drizzle hasura "
        "postgraphile graphql grpc thrift avro protobuf "
        "zeromq zmq mqtt amqp stomp xmpp sip webrtc rtsp "
        "rtmp hls fritz fritzbox speedport easybox "
        "connectbox homehub superhub virginmedia talktalk "
        "plusnet freebox livebox bbox sfr movistar windtre "
        "fastweb hathway excitel tikona gtpl spectra "
        "airtelxstream jiogigafiber bsnlftth mtnl railwire "
        "alliance wishnet meghbela siti fastway intra "
        "office workgroup domain forest sharepoint owa vpn "
        "remote gateway router modem firewall proxy cache "
        "smtp imap pop3 ftp sftp ssh telnet rdp vnc citrix "
        "vmware esxi vsphere hyperv proxmox xenserver "
        "openstack swarm marathon rancher openshift "
        "terraform ansible puppet chef salt jenkins gitlab "
        "github bitbucket jira confluence bamboo teamcity "
        "circleci travis azure gcp googlecloud amazonaws "
        "cloudfront azurewebsites herokuapp netlify vercel "
        "firebaseapp appspot cloudfunctions workers r2 deta "
        "railway koyeb cyclic glitch repl replit codepen "
        "jsfiddle stackblitz codesandbox gitpod turso "
        "upstash elastic").split()
    DDNS = (
        "ddnsfree.com dynu.com dyn.com dyndns.com noip.com "
        "dnsdynamic.org zoneedit.com dnsmadeeasy.com "
        "cloudns.net he.net dynv6.net ipv64.net desec.io "
        "cfargotunnel.com tunnel.pyjam.as pyjam.as "
        "expose.dev sharedwithexpose.com instatunnel.my "
        "tunnelmole.net tunnelmole.com pinggy.link "
        "pinggy.io ssh-j.com localhost.direct localtest.me "
        "lvh.me vcap.me").split()
    META = (
        "metadata.server metadata.host metadata.ad "
        "metadata.dc metadata.site metadata.google.com "
        "metadata.azure.internal metadata.local "
        "metadata.internal metadata.corp metadata.lan "
        "metadata.home metadata.private instance-data "
        "instance-data.ec2.internal compute-metadata "
        "computemetadata metadata.google.internal "
        "metadata.exchange").split()
    EMBEDDED = [
        "127.0.0.1.app.sslip.io", "127-0-0-1-app.sslip.io",
        "127.1.app.sslip.io", "2130706433.app.sslip.io",
        "0x7f000001.app.sslip.io", "0177.0.0.1.app.nip.io",
        "10.0.0.1.web.xip.io", "192-168-1-1-app.nip.io",
    ]
    # Deliberate legal/public names stay allowed.
    LEGIT = ["example.com", "hooks.example.com", "x.ar",
             "x.box", "x.sky", "x.ee", "x.orange", "x.site",
             "x.vet", "x.sc", "x.aws", "x.sites", "x.etc",
             "x.ad", "x.three", "x.o2", "x.tim", "x.act",
             "x.den", "x.dc", "x.mail", "x.fly",  # Audit33 L2: x.exchange now blocked
             "x.render", "x.pages", "8.8.8.8.sslip.io",
             "1.1.1.1.nip.io", "8.8.8.8.app.sslip.io",
             "8-8-8-8-app.sslip.io",
             "2026-report.sslip.io"]

    def _refused(self):
        return ([f"x.{s}" for s in self.SUFFIXES]
                + [f"x.{d}" for d in self.DDNS]
                + self.META + self.EMBEDDED)

    def test_counts(self):
        self.assertEqual(len(self.SUFFIXES), 203)
        self.assertEqual(len(self.DDNS), 28)
        self.assertEqual(len(self.META), 19)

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
        # SDK LAN names stay deliberate for self-hosting.
        for host in self.LEGIT + ["localhost",
                                  "myserver.local",
                                  "x.dev.local", "x.test",
                                  "x.example", "x.invalid"]:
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
            for name in self.DDNS + self.META:
                self.assertIn(name, code, (code_rel, name))
            for vector in (
                    "https://x.anon", "https://x.nextcloud",
                    "https://x.supabase",
                    "https://x.fritzbox", "https://x.intra",
                    "https://x.vpn", "https://x.github",
                    "https://x.azurewebsites",
                    "https://x.ddnsfree.com",
                    "https://x.pinggy.link",
                    "https://x.cfargotunnel.com",
                    "https://metadata.server",
                    "https://metadata.google.com",
                    "https://instance-data",
                    "https://127.0.0.1.app.sslip.io",
                    "https://127-0-0-1-app.sslip.io",
                    "https://2130706433.app.sslip.io",
                    "https://0x7f000001.app.sslip.io"):
                self.assertIn(vector, suite,
                              (test_rel, vector))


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


class L3PilotCombinedTest(unittest.TestCase):
    def _v(self, days, events, today="2026-01-25"):
        return tracker.verdict(
            _tracker(days, events), today=today)

    def test_combined_assembly_not_safal(self):
        # 10/14 used, help 4/10 used days, events grace+7.
        days = [_day(f"2026-01-{i:02d}", used=i <= 10,
                     help_needed=i <= 4)
                for i in range(1, 15)]
        v = self._v(days, _events("2026-01-21"))
        self.assertNotEqual(v["verdict"], "safal")

    def test_help_over_third_fails(self):
        base = [_day(f"2026-01-{i:02d}") for i in range(1, 15)]
        # Audit35 L3 quarter bound: 14 used allows
        # 3 help days (was third: 4).
        for help_days, want in ((3, "safal"), (4, "beech-ka"),
                                (5, "beech-ka"),
                                (6, "beech-ka")):
            days = [_day(f"2026-01-{i:02d}",
                         help_needed=i <= help_days)
                    for i in range(1, 15)]
            self.assertEqual(
                self._v(days, _events("2026-01-14"))["verdict"],
                want, help_days)
        # Audit34 L3 supersedes: help only on unused
        # days counts toward the ratio (beech-ka).
        days = [_day(f"2026-01-{i:02d}", used=i <= 10,
                     help_needed=i > 10)
                for i in range(1, 15)]
        # Merge v112: Audit33 L3 demos near a used day --
        # events on the last used day (Jan 10), intent kept.
        self.assertEqual(
            self._v(days, _events("2026-01-10"))["verdict"],
            "beech-ka")
        self.assertEqual(
            self._v(base, _events("2026-01-14"))["verdict"],
            "safal")

    def test_grace_feedback_only(self):
        base = [_day(f"2026-01-{i:02d}") for i in range(1, 15)]
        # All events at grace+7: not safal.
        self.assertNotEqual(
            self._v(base, _events("2026-01-21"))["verdict"],
            "safal")
        # Restore/export last day, feedback grace+7: safal.
        events = _events("2026-01-14")
        events[-1] = {"date": "2026-01-21",
                      "kind": "feedback", "ok": True}
        self.assertEqual(
            self._v(base, events)["verdict"], "safal")
        # Feedback grace+8: not safal.
        events[-1] = {"date": "2026-01-22",
                      "kind": "feedback", "ok": True}
        self.assertNotEqual(
            self._v(base, events)["verdict"], "safal")
        # Ok-then-fail inside grace still decides.
        events = _events("2026-01-14") + [
            {"date": "2026-01-15", "kind": "restore-demo",
             "ok": False}]
        self.assertNotEqual(
            self._v(base, events)["verdict"], "safal")

    def test_held_controls(self):
        for used, want in ((9, "beech-ka"), (10, "safal"),
                           (11, "safal")):
            # Audit34 L3: used days at the end (unused
            # tail no longer safal), boundary intent kept.
            days = [_day(f"2026-01-{i:02d}",
                         used=i > 14 - used)
                    for i in range(1, 15)]
            self.assertEqual(
                self._v(days,
                        _events("2026-01-14"))["verdict"],
                want, used)
        base = [_day(f"2026-01-{i:02d}") for i in range(1, 15)]
        hard = _events("2026-01-14") + [
            {"date": "2026-01-14",
             "kind": "data-loss-unrecovered", "ok": True}]
        self.assertEqual(
            self._v(base, hard)["verdict"], "asafal")


class L4ReportBoundaryTest(unittest.TestCase):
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

    def test_combined_boundary_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            report = self._base(td)
            self.assertIsNotNone(validate_report(report))
            bad = copy.deepcopy(report)
            bad["tables_skipped"] = 5
            bad["jobs"] = {k: 1_000_000 for k in
                           ("queued", "running", "done",
                            "dead")}
            bad["files"] = {"total": 10_000_000,
                            "total_bytes": 1,
                            "new_in_period": 0}
            bad["backup"]["last_backup_age_hours"] = 24 * 31
            bad["backup"]["last_backup_size_bytes"] = \
                16 * 1024 ** 3
            bad["backup"]["scheduled_count"] = 10_000
            bad["backup"]["recent_failures"] = 5
            self.assertIsNone(validate_report(bad))

    def test_each_bound_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)

            def mutated(fn):
                bad = copy.deepcopy(base)
                fn(bad)
                return bad

            cases = [
                mutated(lambda r: r.update(tables_skipped=5)),
                mutated(lambda r: r.update(tables_skipped=2)),
                mutated(lambda r: r.update(jobs={
                    k: 1_000_000 for k in
                    ("queued", "running", "done", "dead")})),
                mutated(lambda r: r.update(files={
                    "total": 10_000_000, "total_bytes": 1,
                    "new_in_period": 0})),
                mutated(lambda r: r.update(files={
                    "total": 4, "total_bytes": 10 ** 12,
                    "new_in_period": 0})),
                mutated(lambda r: r["backup"].update(
                    last_backup_age_hours=24 * 31)),
                mutated(lambda r: r["backup"].update(
                    last_backup_age_hours=24 * 9)),
                mutated(lambda r: r["backup"].update(
                    last_backup_size_bytes=16 * 1024 ** 3)),
                mutated(lambda r: r["backup"].update(
                    scheduled_count=10_000)),
                mutated(lambda r: r["backup"].update(
                    scheduled_count=101)),
                mutated(lambda r: r["backup"].update(
                    schedule_enabled=False,
                    schedule_cadence=None, next_run=None)),
            ]
            for bad in cases:
                self.assertIsNone(validate_report(bad), bad)

    def test_legit_shapes_still_validate(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)
            # failures=5 alone, admins=total, huge rows.
            ok = copy.deepcopy(base)
            ok["backup"]["recent_failures"] = 5
            self.assertIsNotNone(validate_report(ok))
            ok = copy.deepcopy(base)
            ok["users"] = {"total": 5, "active": 5,
                           "admins": 5, "new_in_period": 1}
            self.assertIsNotNone(validate_report(ok))
            ok = copy.deepcopy(base)
            ok["tables"] = [{
                "name": "items", "total_rows": 10 ** 12,
                "new_rows": 2, "updated_rows": 1}]
            ok["totals"] = {"tables": 1, "rows": 10 ** 12,
                            "new_rows": 2, "updated_rows": 1}
            # Audit34 L4: plausible backup size.
            ok["backup"]["last_backup_size_bytes"] = \
                10 * 1024 ** 3
            self.assertIsNotNone(validate_report(ok))
            # Single job status at ceiling, age 8d daily,
            # scheduled 100, size 10 GiB stay valid.
            ok = copy.deepcopy(base)
            # Audit35 L4: pending floor (queued
            # 1,000,000 alone now refuses).
            ok["jobs"] = {"queued": 1000, "running": 0,
                          "done": 0, "dead": 0}
            ok["backup"]["last_backup_age_hours"] = 24 * 8
            ok["backup"]["scheduled_count"] = 100
            ok["backup"]["last_backup_size_bytes"] = \
                10 * 1024 ** 3
            self.assertIsNotNone(validate_report(ok))

    def test_generated_round_trips(self):
        with tempfile.TemporaryDirectory() as td:
            for status in (
                    {},
                    {"enabled": False, "scheduled_count": 5,
                     "recent_failures": [{}] * 3,
                     "last_backup": {
                         "created_at":
                             "2026-01-01T00:00:00+00:00",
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
        "name-sep": (PW + "x=abc passw0rd=abc api_keyx=abc "
                     "secretx=abc tokenx=abc ") * 120,
        "i18n": ("kata sandi=abc mot de passe=abc "
                 "kata kunci=abc ") * 150,
        "keycap": "1️⃣2️⃣3️⃣ 🇮🇳🇺🇸🇬🇧 " * 500,
        "quoted": ('{"' + PW + '":"abc","api_key":"def",'
                   '"secret":"ghi"},') * 150,
        "xml": ('<a ' + PW + '="abc" api_key="def" '
                'secret="ghi">text</a>') * 120,
    }

    def _corpus(self):
        names = [PW, "secret", "token", "api_key", "otp",
                 "blood_group", "kata kunci", "senha",
                 "residential address", "my_" + PW]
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
            PW + "x=abc passw0rd=abc",
            "kata sandi=abc mot de passe=abc",
            '{"' + PW + '":"abc"}',
            '<a ' + PW + '="abc">text</a>',
            "hello world foo bar",
        ]
        return corpus

    def test_jobs_differential(self):
        # Subset corpus (see scanner differential note);
        # full 28k-case differential in slice report.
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
        # Subset corpus: ungated credential-assignment
        # on every padded line is the slow path this
        # gate exists to skip; the full 28k-case
        # differential was run in the slice report.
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
            self.assertEqual(
                [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False)], [], name)

    def test_caps_unchanged(self):
        self.assertEqual(scanner._ENCODED_BUDGET_CHARS,
                         262144)
        source = (ROOT / "gharbase/jobs.py").read_text()
        self.assertIn("[:65536]", source)


if __name__ == "__main__":
    unittest.main()
