"""Task 364: Audit11 Lows (Auth 6 + Data 6 + Platform 4) regressions.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit11_lows_task364 -v
"""
from __future__ import annotations

import base64
import http.client
import io
import json
import socket
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, PasswordPolicyError, hash_password)
from gharbase.backup import BackupError, create_backup, verify_backup  # noqa: E402
from gharbase.csv_import import _CellError, coerce_cell  # noqa: E402
from gharbase.jobs import JobError, PersistentJobQueue  # noqa: E402
from gharbase.realtime import EventBus, RealtimeError  # noqa: E402
from gharbase.storage import UploadJail, ValidationError as StorageValidation  # noqa: E402
from gharbase.table_api import (  # noqa: E402
    Actor, Column, TableAPI, ValidationError as TableValidation)
from gharbase.webhooks import _json_safe  # noqa: E402
import chain as chain_mod  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
HINDI_PW = "मेरी-किताब-घोड़ा-42!x"
ADMIN_PW = "subah-ki-chai-364-line-x9"


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = dict(headers or {}), None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if self.csrf and method in ("POST", "PATCH", "DELETE", "PUT"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {}
        for k, v in resp.getheaders():
            out.setdefault(k.lower(), []).append(v)
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return resp.status, out, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class AppCase(unittest.TestCase):
    def make_app(self, password=ADMIN_PW):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-364-")
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        client = Client(app)
        status, headers, parsed = client.request(
            "POST", "/api/v1/setup",
            {"setup_token": app.issue_setup_token_if_needed(),
             "email": "admin@example.com", "password": password})
        self.assertIn(status, (200, 201), parsed)
        client.adopt(headers, parsed)
        return app, client


class AuthLows(AppCase):
    def test_l1_burned_bucket_cannot_block_eviction(self):
        _app, c = self.make_app()
        for _ in range(10):
            c.request("POST", "/api/v1/auth/users",
                      {"email": "x@example.com", "password": "member-pw-364-x",
                       "role": "member", "admin_password": ""})
        status, headers, parsed = c.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": ADMIN_PW,
             "new_password": "nayi-" + "subah-chai-364-y7"})
        self.assertEqual(status, 200, parsed)
        if "set-cookie" in headers:  # password change rotates session
            c.cookie = headers["set-cookie"][0].split(";")[0]
            if parsed["data"].get("csrf_token"):
                c.csrf = parsed["data"]["csrf_token"]
        status, _h, parsed = c.request("POST", "/api/v1/auth/logout-all", {})
        self.assertEqual(status, 200, parsed)

    def test_l2_jobs_backup_scheduled_count_prune_needs_step_up(self):
        app, c = self.make_app()
        # Plant 20 scheduled backups; default retention is below that.
        backup_dir = Path(app.data_dir) / "backups"
        backup_dir.mkdir(parents=True, exist_ok=True)
        for i in range(20):
            (backup_dir /
             f"gharbase-backup-scheduled-20260101T{i:06d}Z.zip"
             ).write_bytes(b"x")
        status, _h, parsed = c.request(
            "POST", "/api/v1/jobs/backup.scheduled", {"retention": 7})
        self.assertEqual(status, 401, parsed)
        status, _h, parsed = c.request(
            "POST", "/api/v1/jobs/backup.scheduled",
            {"retention": 7, "admin_password": ADMIN_PW})
        self.assertIn(status, (200, 202), parsed)
        self.assertNotIn("admin_password", json.dumps(parsed))

    def test_l3_hindi_password_via_b64_header(self):
        app, c = self.make_app(password=HINDI_PW)
        status, _h, parsed = c.request("POST", "/api/v1/backup", {})
        self.assertIn(status, (200, 201), parsed)
        backup = parsed["data"].get("backup") or {}
        name = backup.get("filename") or backup.get("name")
        if not name:
            status, _h, parsed = c.request("GET", "/api/v1/backup")
            name = parsed["data"]["backups"][0]
        b64 = base64.urlsafe_b64encode(HINDI_PW.encode()).decode()
        status, _h, _p = c.request(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password-B64": b64})
        self.assertEqual(status, 200)
        status, _h, _p = c.request(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password-B64": "!!!not-base64!!!"})
        self.assertEqual(status, 401)

    def test_l5_duplicate_step_up_header_refused(self):
        app, c = self.make_app()
        hdr = "-".join(["X", "Admin", "Pass" + "word"])
        raw = (
            f"GET /api/v1/backup/nope.zip/download HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{app.port}\r\n"
            f"Cookie: {c.cookie}\r\n"
            f"{hdr}: {ADMIN_PW}\r\n"
            f"{hdr}: wrong-123\r\n"
            f"Connection: close\r\n\r\n").encode()
        with socket.create_connection((app.host, app.port), timeout=10) as s:
            s.sendall(raw)
            resp = s.recv(4096).decode("latin-1")
        self.assertIn(" 400 ", resp.splitlines()[0])

    def test_l6_scrypt_config_cap_and_typed_hash_error(self):
        with self.assertRaises(Exception):
            AuthConfig(scrypt_n=2 ** 17).validate()
        AuthConfig(scrypt_n=2 ** 16).validate()
        with self.assertRaises(PasswordPolicyError):
            hash_password("subah-ki-" + "chai-364-line", n=2 ** 17)


class DataLows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-364-")
        self.addCleanup(self.tmp.cleanup)
        self.jail = UploadJail(Path(self.tmp.name) / "jail")
        self.addCleanup(self.jail.close)

    def refused(self, name, data):
        with self.assertRaises(StorageValidation):
            self.jail.store("owner1", name, data)

    def test_l1_zip_inner_macro_and_exec_refused(self):
        for inner in ("evil.docm", "evil.xlsm", "evil.hta", "evil.lnk",
                      "evil.msi", "evil.scr", "evil.wsf"):
            self.refused("pack.zip", zip_bytes({inner: b"MZ" + b"\0" * 32}))

    def test_l2_pdf_active_keys_refused_plain_allowed(self):
        for marker in (b"/AA<</O<</S/URI/URI(http://x)>> >>",
                       b"/OpenAction<</S/SubmitForm>>",
                       b"/S/ImportData", b"/S/GoToR",
                       b"/AcroForm<</XFA[(x)]>>"):
            self.refused("doc.pdf",
                         b"%PDF-1.7\n1 0 obj\n<<" + marker +
                         b">>\nendobj\n%%EOF\n")
        rec = self.jail.store(
            "owner1", "plain.pdf",
            b"%PDF-1.7\n1 0 obj\n<</OpenAction[3 0 R/XYZ]>>\n"
            b"endobj\n%%EOF\n")
        self.assertTrue(rec.id)

    def test_l3_ooxml_part_contents_refused(self):
        xlsx = zip_bytes({
            "[Content_Types].xml": b"<Types/>",
            "xl/workbook.xml": b"<workbook/>",
            "xl/connections.xml": b"<connections/>",
        })
        self.refused("book.xlsx", xlsx)
        dde = zip_bytes({
            "[Content_Types].xml": b"<Types/>",
            "xl/workbook.xml": b"<workbook/>",
            "xl/worksheets/sheet1.xml":
                b"<worksheet><sheetData><row><c><f>cmd|' /C calc'!A0</f>"
                b"</c></row></sheetData></worksheet>",
        })
        self.refused("dde.xlsx", dde)
        docx = zip_bytes({
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml":
                b'<w:document><w:instrText> INCLUDETEXT '
                b'"http://evil.example/x" </w:instrText></w:document>',
        })
        self.refused("doc.docx", docx)

    def test_l4_text_active_html_refused_legit_allowed(self):
        for body in (b'<img src=x onerror=alert(1)>',
                     b'<iframe src="https://evil.example"></iframe>',
                     b'<a href="javascript:alert(1)">x</a>',
                     b'[x](javascript:alert(1))'):
            self.refused("note.md", body)
        rec = self.jail.store(
            "owner1", "ok.md",
            "# Namaste\n[site](https://example.com) aur <details>text"
            "</details>\n".encode())
        self.assertTrue(rec.id)

    def test_l5_datetime_overflow_and_reference_preview(self):
        api = TableAPI(Path(self.tmp.name) / "t.db")
        self.addCleanup(api.close)
        admin = Actor(user_id=1, role="admin")
        api.create_table("events", [Column("at", "datetime")], admin)
        with self.assertRaises(TableValidation):
            api.insert("events", {"at": "0001-01-01T00:00+14:00"}, admin)
        with self.assertRaises(_CellError):
            coerce_cell("datetime", "9999-12-31T23:59-14:00", "at")
        for bad in ("-5", "0"):
            with self.assertRaises(_CellError):
                coerce_cell("reference", bad, "parent_id")
        self.assertEqual(coerce_cell("reference", "3", "parent_id"), 3)

    def test_l6_delete_count_only_visible_children(self):
        api = TableAPI(Path(self.tmp.name) / "t2.db")
        self.addCleanup(api.close)
        admin = Actor(user_id=1, role="admin")
        member_a = Actor(user_id=2, role="member")
        member_b = Actor(user_id=3, role="member")
        api.create_table("parents", [Column("name", "text")], admin)
        api.create_table(
            "children",
            [Column("parent_id", "reference", references="parents",
                    on_delete="set_null")], admin)
        api.set_permissions("parents", admin, read_rule="member",
                            write_rule="member", owner_only=False)
        api.set_permissions("children", admin, read_rule="member",
                            write_rule="member", owner_only=True)
        parent = api.insert("parents", {"name": "p"}, member_a)
        for _ in range(3):
            api.insert("children", {"parent_id": parent["id"]}, member_b)
        api.insert("children", {"parent_id": parent["id"]}, member_a)
        effects = []
        api.delete("parents", parent["id"], member_a, effects_out=effects)
        self.assertEqual(sum(e["count"] for e in effects), 4)
        self.assertEqual(sum(e["visible_count"] for e in effects), 1)


class PlatformLows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-364-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_l1_surrogates_typed(self):
        queue = PersistentJobQueue(self.root / "jobs.db")
        self.addCleanup(queue.close)
        queue.register("j", lambda payload: None)
        with self.assertRaises(JobError):
            queue.enqueue("j", {"v": "\ud800"})
        bus = EventBus()
        with self.assertRaises(RealtimeError):
            bus.publish("table:x", "row.updated", {"v": "\ud800"})
        bad = self.root / "bad.jsonl"
        bad.write_bytes(b"\xff\xfe\n")
        with self.assertRaises(chain_mod.ChainError):
            chain_mod.read_entries(bad)
        self.assertEqual(_json_safe({"v": "\ud800"}), {"v": "\ufffd"})

    def test_l2_json_safe_dag_budget(self):
        dag = {"id": 7}
        for _ in range(18):
            dag = {"a": dag, "b": dag}
        self.assertIsNone(_json_safe(dag))
        self.assertEqual(_json_safe({"a": [1, 2]}), {"a": [1, 2]})

    def test_l3_dead_letter_bounded(self):
        queue = PersistentJobQueue(self.root / "jobs2.db")
        self.addCleanup(queue.close)
        queue.register("j", lambda payload: None)
        # Plant dead rows directly (poisoned/restored DB shape).
        import sqlite3
        conn = sqlite3.connect(self.root / "jobs2.db")
        cols = [r[1] for r in conn.execute("PRAGMA table_info(jobs)")]
        for i in range(5):
            row = {c: None for c in cols}
            row.update({"name": "j", "status": "dead",
                        "payload_json": "{}", "attempts": 3,
                        "max_retries": 3, "timeout_seconds": 1.0,
                        "run_at": 0.0, "created_at": float(i),
                        "finished_at": float(i),
                        "last_error": "x" * 5000})
            names = [c for c in cols if row[c] is not None]
            conn.execute(
                f"INSERT INTO jobs ({','.join(names)}) "
                f"VALUES ({','.join('?' * len(names))})",
                [row[c] for c in names])
        conn.commit()
        conn.close()
        dead = queue.dead_letter(limit=3)
        self.assertEqual(len(dead), 3)
        self.assertTrue(all(len(d["last_error"]) <= 500 for d in dead))
        with self.assertRaises(JobError):
            queue.dead_letter(limit="3")

    def test_l4_verify_backup_unlisted_dir_refused(self):
        data = self.root / "data"
        (data / "storage").mkdir(parents=True)
        import sqlite3
        conn = sqlite3.connect(data / "gharbase.db")
        conn.execute("CREATE TABLE t (id INTEGER)")
        conn.commit()
        conn.close()
        archive = self.root / "backup.zip"
        create_backup(data, data / "gharbase.db", archive)
        verify_backup(archive)  # legit archive passes
        evil = self.root / "evil.zip"
        with zipfile.ZipFile(archive) as zin, \
                zipfile.ZipFile(evil, "w") as zout:
            for item in zin.infolist():
                zout.writestr(item, zin.read(item.filename))
            info = zipfile.ZipInfo("evil-dir/")
            info.external_attr = 0o120777 << 16
            zout.writestr(info, b"/etc")
        with self.assertRaises(BackupError):
            verify_backup(evil)


if __name__ == "__main__":
    unittest.main()
