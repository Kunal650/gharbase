"""Task 80 regression tests: Audit2 Low findings 1-19.

Each test names its Low. Run from repo root:
    python3 -m unittest tests.test_low_hardening_task80
"""
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from gharbase import auth as auth_mod
from gharbase.api_keys import Actor, ApiKeyService, InvalidApiKey
from gharbase.auth import AuthConfig, AuthError, AuthService
from gharbase.jobs import JobError, PersistentJobQueue as JobQueue
from gharbase.rate_limit import client_ip
from gharbase.realtime import EventBus
from gharbase.scheduler import PersistentScheduler as Scheduler

STRONG = "Ghar!Dukaan#2027x"


def make_auth(tmp):
    cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
    return AuthService(str(Path(tmp) / "auth.db"), cfg)


class Low1CookieTest(unittest.TestCase):
    def test_secure_mode_ignores_plain_cookie_and_dupes(self):
        import http.client
        from gharbase.app import GharBaseApp
        with tempfile.TemporaryDirectory() as tmp:
            app = GharBaseApp(tmp, host="127.0.0.1", port=0)
            app.start()
            try:
                token = app.issue_setup_token_if_needed()
                conn = http.client.HTTPConnection(
                    "127.0.0.1", app.port, timeout=5)
                body = json.dumps({"email": "a@example.com",
                                   "password": STRONG,
                                   "setup_token": token})
                conn.request("POST", "/api/v1/setup", body,
                             {"Content-Type": "application/json"})
                resp = conn.getresponse(); resp.read()
                self.assertEqual(resp.status, 201)
                cookie = resp.getheader("Set-Cookie").split(";")[0]
                name, _, value = cookie.partition("=")
                self.assertEqual(name, "gb_session")

                def me(cookie_header):
                    c = http.client.HTTPConnection(
                        "127.0.0.1", app.port, timeout=5)
                    c.request("GET", "/api/v1/auth/me",
                              headers={"Cookie": cookie_header})
                    r = c.getresponse(); r.read(); c.close()
                    return r.status

                self.assertEqual(me(cookie), 200)
                # duplicate session cookie: refused, not last-wins
                self.assertEqual(me(cookie + "; " + cookie), 401)
                # __Host- name not honoured in plain mode
                self.assertEqual(me("__Host-" + cookie), 401)
            finally:
                app.stop()


class Low2PasswordTest(unittest.TestCase):
    def test_low_entropy_rejected(self):
        for pw in ("Password1234", "aaaaaaaaa1", "gharbаse12345",
                   " " * 20 + "a", "ababababab1", "Qwertyuiop1!"):
            self.assertTrue(
                auth_mod.check_strong_password(pw),
                f"{pw!r} should be rejected as strong")
        self.assertEqual(auth_mod.check_strong_password(STRONG), [])


class Low3ScryptTest(unittest.TestCase):
    def test_tampered_params_refused(self):
        stored = auth_mod.hash_password("x" * 12, n=2 ** 12)
        head, salt, digest = stored.rsplit("$", 2)[0], None, None
        parts = stored.split("$")
        # p=16 product over cap
        bad = "$".join([parts[0], "n=4096,r=8,p=16", parts[2], parts[3]])
        self.assertFalse(auth_mod.verify_password(
            "x" * 12, bad, allow_weak_params=True))
        # weak n refused by default
        self.assertFalse(auth_mod.verify_password("x" * 12, stored))
        self.assertTrue(auth_mod.verify_password(
            "x" * 12, stored, allow_weak_params=True))
        # oversized salt refused
        import base64
        big_salt = base64.b64encode(b"s" * 200).decode()
        bad2 = "$".join([parts[0], parts[1], big_salt, parts[3]])
        self.assertFalse(auth_mod.verify_password(
            "x" * 12, bad2, allow_weak_params=True))


class Low4MultiInstanceTest(unittest.TestCase):
    def test_one_setup_token_one_admin_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            a, b = make_auth(tmp), make_auth(tmp)
            token = a.issue_first_admin_setup_token()
            a.create_first_admin("a@example.com", STRONG, token)
            with self.assertRaises(AuthError):
                b.create_first_admin("b@example.com", STRONG, token)
            a.close(); b.close()


class Low5FootgunsTest(unittest.TestCase):
    def test_client_ip_xff_rules(self):
        self.assertEqual(client_ip("1.2.3.4", "9.9.9.9, 8.8.8.8",
                                   trusted_proxy=True), "1.2.3.4")
        self.assertEqual(client_ip("127.0.0.1", "9.9.9.9, 8.8.8.8",
                                   trusted_proxy=True), "8.8.8.8")
        self.assertEqual(client_ip("127.0.0.1", "junk, 8.8.8.8",
                                   trusted_proxy=True), "127.0.0.1")
        self.assertEqual(client_ip("127.0.0.1", "8.8.8.8",
                                   trusted_proxy=False), "127.0.0.1")

    def test_test_key_refused_live_and_scope_no_echo(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = ApiKeyService(str(Path(tmp) / "k.db"))
            created = svc.create_key(Actor("owner-1"), "t",
                                     ["read:notes"], env="test")
            with self.assertRaises(InvalidApiKey):
                svc.verify(created.raw_key)
            self.assertTrue(svc.verify(created.raw_key, allow_test_keys=True))
            with self.assertRaises(Exception) as cm:
                svc.create_key(Actor("owner-1"), "t", ["read:<script>"])
            self.assertNotIn("<script>", str(cm.exception))
            svc.close()

    def test_setup_policy_oracle_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = make_auth(tmp)
            token = a.issue_first_admin_setup_token()
            with self.assertRaises(AuthError) as cm:
                a.create_first_admin("a@example.com", "weak", "galat")
            self.assertNotIn("password", str(cm.exception).lower()
                             .replace("setup token", ""))
            self.assertFalse(a.setup_token_valid("galat"))
            self.assertTrue(a.setup_token_valid(token))
            a.close()


class Low6And9RealtimeTest(unittest.TestCase):
    def test_payload_snapshot_and_per_topic_ids(self):
        bus = EventBus()
        sub_a = bus.subscribe("topic-a")
        sub_b = bus.subscribe("topic-b")
        payload = {"row": {"qty": 1}}
        bus.publish("topic-a", payload, "insert")
        payload["row"]["qty"] = 999
        event = sub_a.get(timeout=1)
        self.assertEqual(event.data["row"]["qty"], 1)
        self.assertEqual(event.id, 1)
        bus.publish("topic-b", {"x": 1}, "insert")
        # topic-b ids start at 1: no cross-topic volume leak
        self.assertEqual(sub_b.get(timeout=1).id, 1)
        bus.publish("topic-a", {"x": 2}, "insert")
        self.assertEqual(sub_a.get(timeout=1).id, 2)


class Low7JobsTest(unittest.TestCase):
    def test_delay_and_nan_payload(self):
        q = JobQueue(":memory:")
        q.register("noop", lambda payload: {})
        for bad in (float("inf"), float("nan"), -1, True, "5"):
            with self.assertRaises(JobError):
                q.enqueue("noop", {}, delay_seconds=bad)
        with self.assertRaises((JobError, ValueError)):
            q.enqueue("noop", {"x": float("nan")})
        q.close()


class Low8SchedulerTest(unittest.TestCase):
    def test_payload_redacted_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = JobQueue(str(Path(tmp) / "j.db"))
            q.register("noop", lambda payload: {})
            sched = Scheduler(q)
            sched.add_interval("s1", "noop", 3600, {"secret-ish": 1})
            listed = sched.list_schedules()
            self.assertIsNone(listed[0]["payload"])
            shown = sched.list_schedules(include_payload=True)
            self.assertEqual(shown[0]["payload"], {"secret-ish": 1})
            q.close()


class Low10StrictJsonTest(unittest.TestCase):
    def test_duplicate_keys_and_nan_and_float_seq(self):
        import chain
        with self.assertRaises(ValueError):
            chain.strict_loads('{"event":"REJECT","event":"PASS"}')
        with self.assertRaises(ValueError):
            chain.strict_loads('{"x":NaN}')
        with self.assertRaises(ValueError):
            chain.canonical({"x": float("nan")})
        entry = {"seq": 1.0, "prev_hash": chain.GENESIS_HASH}
        entry["hash"] = chain.entry_hash(entry)
        with self.assertRaises(Exception):
            chain.verify_chain([entry])


class Low17BoardTest(unittest.TestCase):
    def _board_with(self, tmp, ledger_lines, books_lines):
        from gharbase.board import build_board
        pub = Path(tmp)
        (pub / "ledger.jsonl").write_text("\n".join(ledger_lines) + "\n")
        (pub / "open-books.jsonl").write_text(
            "\n".join(books_lines) + "\n")
        return build_board(pub)

    def _seal(self, entries):
        import chain
        out, prev = [], chain.GENESIS_HASH
        for i, e in enumerate(entries, 1):
            e = dict(e, seq=i, prev_hash=prev)
            e["hash"] = chain.entry_hash(e)
            prev = e["hash"]
            out.append(json.dumps(e, ensure_ascii=False))
        return out

    def test_boss_and_scanner_and_books_field(self):
        opening = {"date": "2026-12-27", "type": "opening",
                   "amount_paise": 0, "category": "opening",
                   "counterparty": "none", "note": "shuruaat",
                   "corrects": None, "approved_by": None,
                   "entry_id": "B-000001"}
        books = self._seal([opening])
        base = {"entry_id": "L-000001", "date_ist": "2026-12-27",
                "task_id": 1, "wave": 1,
                "attempt": 1, "event": "ASSIGNED", "role": "worker",
                "brief": "kaam", "category": "Core platform",
                "boss": "Muse"}
        with tempfile.TemporaryDirectory() as tmp:
            board = self._board_with(tmp, self._seal([base]), books)
            self.assertEqual(board["status"], "ok")
            bad_boss = dict(base, boss="NotClaude")
            board = self._board_with(tmp, self._seal([bad_boss]), books)
            self.assertNotEqual(board["status"], "ok")
            self.assertIsNone(board["tasks_passed"])
            bad_brief = dict(base, brief="key ghp_" + "A" * 40)
            board = self._board_with(tmp, self._seal([bad_brief]), books)
            self.assertNotEqual(board["status"], "ok")
            bad_books = self._seal([dict(opening, surprise=1)])
            board = self._board_with(tmp, self._seal([base]), bad_books)
            self.assertNotEqual(board["status"], "ok")


class Low18ScannerTest(unittest.TestCase):
    def test_one_marker_one_exemption_and_binary_files(self):
        import scanner
        key = "ghp_" + "A" * 40
        line = f"{key} {key} scan-allow: github-token fake demo fixture"
        findings = scanner.scan_text(line, "x.md")
        self.assertEqual(len(findings), 1)
        with tempfile.TemporaryDirectory() as tmp:
            png = Path(tmp) / "x.png"
            png.write_bytes(b"\x89PNG\r\n\x1a\n" + key.encode())
            txt = Path(tmp) / "x.txt"
            txt.write_bytes(b"\x00prefix " + key.encode())
            git = Path(tmp) / ".git"
            git.mkdir()
            (git / "config").write_text(f"token = {key}\n")
            findings = scanner.scan_paths([tmp])
            paths = {f.source for f in findings}
            self.assertTrue(any(p.endswith("x.png") for p in paths))
            self.assertTrue(any(p.endswith("x.txt") for p in paths))
            self.assertTrue(any(p.endswith("config") for p in paths))


class Low19CapsTest(unittest.TestCase):
    def test_manifest_directories_counted(self):
        from gharbase.backup import TamperedBackupError, verify_backup
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "b.zip"
            manifest = {"format": "gharbase-backup", "version": 1,
                        "encrypted": False, "file_count": 0,
                        "total_bytes": 0,
                        "directories": [f"d{i}" for i in range(50)],
                        "files": [], "database": None}
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("manifest.json", json.dumps(manifest))
            with self.assertRaises(TamperedBackupError):
                verify_backup(zpath, max_entries=10)

    def test_expected_size_underdeclare_aborts(self):
        from gharbase.storage import UploadJail, ValidationError
        with tempfile.TemporaryDirectory() as tmp:
            with UploadJail(Path(tmp) / "j") as jail:
                with self.assertRaises(ValidationError):
                    jail.store("owner-a", "a.txt",
                               io.BytesIO(b"hello world"),
                               expected_size=2)

    def test_extract_directories_charged(self):
        from gharbase.storage import QuotaExceededError, UploadJail
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a/b/c.txt", b"1")
        with tempfile.TemporaryDirectory() as tmp:
            # 1 stored + 1 file + 2 dirs = 4 > quota 3
            with UploadJail(Path(tmp) / "j", max_owner_files=3) as jail:
                record = jail.store("owner-a", "x.zip", buf.getvalue())
                with self.assertRaises(QuotaExceededError):
                    jail.extract_zip("owner-a", record.id)


if __name__ == "__main__":
    unittest.main()


class LowHttpTest(unittest.TestCase):
    """Lows 11-16 + 19 retention over a real socket."""

    def setUp(self):
        import http.client
        from gharbase.app import GharBaseApp
        self.tmp = tempfile.TemporaryDirectory()
        self.app = GharBaseApp(self.tmp.name, host="127.0.0.1", port=0)
        self.app.start()
        token = self.app.issue_setup_token_if_needed()
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port,
                                          timeout=5)
        conn.request("POST", "/api/v1/setup",
                     json.dumps({"email": "a@example.com",
                                 "password": STRONG,
                                 "setup_token": token}),
                     {"Content-Type": "application/json"})
        resp = conn.getresponse()
        self.cookie = resp.getheader("Set-Cookie").split(";")[0]
        resp.read(); conn.close()

    def tearDown(self):
        self.app.stop()
        self.tmp.cleanup()

    def raw(self, request: bytes) -> int:
        import socket
        with socket.create_connection(("127.0.0.1", self.app.port),
                                      timeout=5) as sock:
            sock.sendall(request)
            data = sock.recv(4096)
        return int(data.split(b" ")[1])

    def test_low11_dashboard_no_dead_cookie(self):
        js = (Path(__file__).parent.parent / "gharbase" / "dashboard"
              / "app.js").read_text()
        self.assertNotIn("csrfFromCookie", js)
        self.assertIn("catch (e)", js)

    def test_low12_evil_origin_export_refused(self):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port,
                                          timeout=5)
        conn.request("GET", "/api/v1/audit/export",
                     headers={"Cookie": self.cookie,
                              "Origin": "https://evil.example"})
        resp = conn.getresponse(); resp.read(); conn.close()
        self.assertEqual(resp.status, 403)

    def test_low13_health_bare_and_banner(self):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port,
                                          timeout=5)
        conn.request("GET", "/api/v1/health")
        resp = conn.getresponse()
        body = json.loads(resp.read())
        self.assertEqual(body["data"],
                         {"status": "ok", "service": "gharbase"})
        self.assertEqual(resp.getheader("Server"), "GharBase")
        conn.close()

    def test_low15_16_header_and_path_shapes(self):
        host = f"Host: 127.0.0.1:{self.app.port}\r\n".encode()
        dup = (b"GET /api/v1/health HTTP/1.1\r\n" + host +
               b"Authorization: Bearer x\r\nAuthorization: Bearer y\r\n"
               b"Connection: close\r\n\r\n")
        self.assertEqual(self.raw(dup), 400)
        bad_cl = (b"POST /api/v1/auth/login HTTP/1.1\r\n" + host +
                  b"Content-Length: 1_0\r\nConnection: close\r\n\r\n{}")
        self.assertEqual(self.raw(bad_cl), 400)
        for path in (b"//api//v1//health", b"/api%2fv1%2fhealth",
                     b"http://evil.example/api/v1/health"):
            req = (b"GET " + path + b" HTTP/1.1\r\n" + host +
                   b"Connection: close\r\n\r\n")
            self.assertEqual(self.raw(req), 400, path)

    def test_low19_backup_retention(self):
        for i in range(21):
            (self.app.backups_dir
             / f"gharbase-backup-20260101T0000{i:02d}.000000Z.zip"
             ).write_bytes(b"old")
        self.app.create_backup_file(actor="test")
        made = list(self.app.backups_dir.glob("gharbase-backup-*.zip"))
        self.assertEqual(len(made), 20)
