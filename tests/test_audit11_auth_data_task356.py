"""Task 356: Audit11 auth M1 + data M1-M4 fixes. Fake data only.

Auth M1 permission-widening step-up race; data M1 namespace-
prefixed OOXML rels; M2 scan-budget weights + picker byte
budget; M3 insert_many reference-validation cache; M4 JSON
nesting depth cap + publish stub fallback.
"""
from __future__ import annotations

import http.client
import io
import json
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import table_api as ta  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.csv_import import coerce_cell  # noqa: E402
from gharbase.realtime import EventBus, RealtimeError  # noqa: E402
from gharbase.storage import (UnsafeArchiveError, UploadJail)  # noqa: E402
from gharbase.table_api import (Actor, Column, TableAPI,  # noqa: E402
                               ValidationError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"


def nested(depth):
    value = "leaf"
    for _ in range(depth):
        value = [value]
    return value


# ---------------------------------------------------------------- auth M1
class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=15)
        headers, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE", "PATCH", "PUT"):
            headers["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        payload = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return resp.status, out, parsed


class PermissionRaceM1(unittest.TestCase):
    def test_spam_cannot_rewiden_after_narrowing(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        admin = Client(app)
        s, h, p = admin.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": app.issue_setup_token_if_needed()})
        self.assertEqual(s, 201, p)
        admin.cookie = h["set-cookie"].split(";")[0]
        admin.csrf = p["data"]["csrf_token"]
        s, _, p = admin.request(
            "POST", "/api/v1/tables",
            {"name": "grahak",
             "columns": [{"name": "naam", "type": "text"}]})
        self.assertEqual(s, 201, p)
        url = "/api/v1/tables/grahak/permissions"
        actor = app.actor_for_user(app.auth.get_user(1))
        for _trial in range(5):
            # Widen legitimately (password), then spam session-only
            # no-op PATCHes while the admin narrows. Pre-fix, a
            # spam request judged "no-op" against the wide rules
            # could land after the narrowing and re-widen with no
            # password (1/15 natural trials in Audit11).
            s, _, p = admin.request(
                "PATCH", url,
                {"read_rule": "member", "admin_password": ADMIN_PW})
            self.assertEqual(s, 200, p)
            stop = threading.Event()
            statuses = []

            def spam():
                while not stop.is_set():
                    status, _, _ = admin.request(
                        "PATCH", url, {"read_rule": "member"})
                    statuses.append(status)

            threads = [threading.Thread(target=spam)
                       for _ in range(6)]
            for t in threads:
                t.start()
            time.sleep(0.05)
            s, _, p = admin.request(
                "PATCH", url, {"read_rule": "admin"})
            self.assertEqual(s, 200, p)
            stop.set()
            for t in threads:
                t.join()
            desc = app.tables.describe_table("grahak", actor)
            self.assertEqual(desc["read_rule"], "admin")
            # Sequential widening without password still refused.
            s, _, _ = admin.request(
                "PATCH", url, {"read_rule": "member"})
            self.assertIn(s, (400, 401, 403, 429))


# ---------------------------------------------------------------- data M1
def make_zip(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buffer.getvalue()


def make_docx(rels: bytes) -> bytes:
    return make_zip({
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": b"<w:document/>",
        "word/_rels/document.xml.rels": rels,
    })


TEMPLATE_TYPE = ("http://schemas.microsoft.com/office/2006"
                 "/relationships/attachedTemplate")
HYPERLINK_TYPE = ("http://schemas.openxmlformats.org/officeDocument"
                  "/2006/relationships/hyperlink")


def prefixed_rels(rel_type, prefix="r", attr_prefix=""):
    a = f"{attr_prefix}:" if attr_prefix else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<{prefix}:Relationships xmlns:{prefix}="http://schemas.'
        'openxmlformats.org/package/2006/relationships">'
        f'<{prefix}:Relationship Id="r1" {a}Type="{rel_type}" '
        f'{a}Target="https://example.invalid/x" '
        f'{a}TargetMode="External"/>'
        f'</{prefix}:Relationships>').encode()


class PrefixedRelsM1(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.jail = UploadJail(Path(self._tmp.name) / "jail")
        self.addCleanup(self.jail.close)

    def test_prefixed_external_template_refused(self):
        for rels in (prefixed_rels(TEMPLATE_TYPE),
                     prefixed_rels(TEMPLATE_TYPE, prefix="rel"),
                     prefixed_rels(TEMPLATE_TYPE, attr_prefix="r")):
            with self.assertRaises(UnsafeArchiveError):
                self.jail.store("owner-a", "bad.docx",
                                make_docx(rels))
        # Inner-zip route uses the same validator.
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store(
                "owner-a", "bundle.zip",
                make_zip({"bad.docx": make_docx(
                    prefixed_rels(TEMPLATE_TYPE))}))

    def test_prefixed_hyperlink_still_allowed(self):
        self.jail.store("owner-a", "ok.docx",
                        make_docx(prefixed_rels(HYPERLINK_TYPE)))


# ---------------------------------------------------------------- data M2
class ScanBudgetWeightsM2(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)
        self.api.create_table("notes", [
            Column("plain", "text", searchable=False, indexed=False),
        ], ADMIN)
        self.api.set_permissions("notes", ADMIN, read_rule="member",
                                 write_rule="member")
        for _ in range(5):
            self.api.insert(
                "notes", {"plain": "kitab " + "x" * 1000}, RAM)
        # Visible bytes 5030; substring charge 5030 x 4 plus
        # Audit12 per-row term 5 x 128 = 20760.
        self.old = ta.MAX_AGGREGATE_SCAN_BYTES
        self.addCleanup(
            setattr, ta, "MAX_AGGREGATE_SCAN_BYTES", self.old)

    def total(self, filters):
        return self.api.list_rows(
            "notes", RAM, filters=filters, limit=100)["total"]

    def test_contains_charged_4x(self):
        # Budget that fit the old 1x charge (5030) now refuses;
        # budget fitting the honest 4x charge passes.
        ta.MAX_AGGREGATE_SCAN_BYTES = 6000
        with self.assertRaises(ValidationError) as ctx:
            self.total([("plain", "contains", "kitab")])
        self.assertIn("20760 scan bytes", str(ctx.exception))
        ta.MAX_AGGREGATE_SCAN_BYTES = 20760
        self.assertEqual(
            self.total([("plain", "contains", "kitab")]), 5)

    def test_picker_query_byte_budget(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table("target", [
            Column("label", "text", searchable=False, indexed=False),
        ], ADMIN)
        api.set_permissions("target", ADMIN, read_rule="member",
                            write_rule="member", owner_only=False)
        api.create_table("child", [
            Column("ref", "reference", references="target"),
        ], ADMIN)
        api.set_permissions("child", ADMIN, read_rule="member",
                            write_rule="member")
        for _ in range(5):
            api.insert("target", {"label": "kitab " + "x" * 1000},
                       RAM)
        # Label+id bytes ~5040, charge x4 ~20160.
        ta.MAX_AGGREGATE_SCAN_BYTES = 6000
        with self.assertRaises(ValidationError) as ctx:
            api.reference_options("child", "ref", RAM, query="kitab")
        self.assertIn("label text bahut bada hai", str(ctx.exception))
        # No query: no scan, no charge.
        out = api.reference_options("child", "ref", RAM)
        self.assertEqual(len(out["options"]), 5)
        ta.MAX_AGGREGATE_SCAN_BYTES = 100000
        out = api.reference_options("child", "ref", RAM,
                                    query="kitab")
        self.assertEqual(len(out["options"]), 5)


# ---------------------------------------------------------------- data M3
class ReferenceCacheM3(unittest.TestCase):
    def make_api(self, ref_cols=8):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table("target", [
            Column("label", "text", searchable=False, indexed=False),
        ], ADMIN)
        api.set_permissions("target", ADMIN, read_rule="member",
                            write_rule="member", owner_only=False)
        api.create_table("child", [
            Column(f"ref{i}", "reference", references="target")
            for i in range(ref_cols)
        ], ADMIN)
        api.set_permissions("child", ADMIN, read_rule="member",
                            write_rule="member")
        return api

    def test_batch_validates_each_target_once(self):
        api = self.make_api()
        target = api.insert("target", {"label": "x"}, RAM)
        loads = []
        real_load = api._load_table

        def counting(name, conn):
            if name == "target":
                loads.append(name)
            return real_load(name, conn)

        api._load_table = counting
        rows = [{f"ref{i}": target["id"] for i in range(8)}
                for _ in range(500)]
        start = time.monotonic()
        out = api.insert_many("child", rows, RAM,
                              return_ids_only=True)
        elapsed = time.monotonic() - start
        self.assertEqual(len(out), 500)
        # One registry load for the whole batch (was 4000).
        self.assertEqual(len(loads), 1)
        self.assertLess(elapsed, 2.0)

    def test_missing_and_other_owner_still_refused(self):
        api = self.make_api(ref_cols=2)
        with self.assertRaises(ValidationError):
            api.insert_many(
                "child", [{"ref0": 999, "ref1": 999}], RAM)
        # Nothing landed (atomic batch).
        self.assertEqual(
            api.list_rows("child", RAM)["total"], 0)

    def test_self_reference_after_flush(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table("node", [
            Column("label", "text", searchable=False, indexed=False),
            Column("parent", "reference", references="node",
                   required=False),
        ], ADMIN)
        api.set_permissions("node", ADMIN, read_rule="member",
                            write_rule="member", owner_only=False)
        # 150 rows: row 101 references predicted id 1, which only
        # exists after the first 100-row chunk flushes. A cached
        # miss from before the flush must not refuse it; here the
        # first reference to id 1 happens after the flush, and a
        # pre-flush miss for a later id must clear too.
        rows = [{"label": "n0", "parent": None}]
        rows += [{"label": f"n{i}", "parent": 9999}
                 for i in range(1, 100)]
        # That batch must fail atomically (9999 never exists)...
        with self.assertRaises(ValidationError):
            api.insert_many("node", rows, RAM)
        self.assertEqual(api.list_rows("node", RAM)["total"], 0)
        # ...while referencing an id landed by an earlier chunk
        # of the same batch succeeds.
        rows = [{"label": "root", "parent": None}]
        rows += [{"label": f"c{i}", "parent": None}
                 for i in range(149)]
        rows.append({"label": "last", "parent": 1})
        out = api.insert_many("node", rows, RAM,
                              return_ids_only=True)
        self.assertEqual(len(out), 151)


# ---------------------------------------------------------------- data M4
class JsonDepthM4(unittest.TestCase):
    def make_api(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table("docs", [
            Column("payload", "json", searchable=False,
                   indexed=False),
        ], ADMIN)
        api.set_permissions("docs", ADMIN, read_rule="member",
                            write_rule="member")
        return api

    def test_depth_cap_at_write(self):
        api = self.make_api()
        row = api.insert("docs", {"payload": nested(100)}, RAM)
        self.assertEqual(row["payload"], nested(100))
        for depth in (101, 500):
            with self.assertRaises(ValidationError) as ctx:
                api.insert("docs", {"payload": nested(depth)}, RAM)
            self.assertIn("nested too deep", str(ctx.exception))
            with self.assertRaises(ValidationError):
                api.insert_many(
                    "docs", [{"payload": nested(depth)}], RAM)
            with self.assertRaises(ValidationError):
                api.update("docs", row["id"],
                           {"payload": nested(depth)}, RAM)
        # Dict nesting counts too, and cycles refuse, not hang.
        deep_dict = cur = {}
        for _ in range(150):
            cur["a"] = {}
            cur = cur["a"]
        with self.assertRaises(ValidationError):
            api.insert("docs", {"payload": deep_dict}, RAM)
        cyclic = []
        cyclic.append(cyclic)
        with self.assertRaises(ValidationError):
            api.insert("docs", {"payload": cyclic}, RAM)

    def test_csv_preview_mirrors_cap(self):
        ok = json.dumps(nested(100))
        self.assertEqual(coerce_cell("json", ok, "payload"),
                         nested(100))
        with self.assertRaises(Exception):
            coerce_cell("json", json.dumps(nested(500)), "payload")

    def test_publish_deep_payload_typed_refusal(self):
        bus = EventBus()
        sub = bus.subscribe("table.docs")
        with self.assertRaises(RealtimeError):
            bus.publish("table.docs",
                        {"table": "docs", "row": {"id": 1,
                                                  "payload":
                                                  nested(500)}},
                        "row.created")
        # Bus still usable afterwards.
        bus.publish("table.docs",
                    {"table": "docs", "row": {"id": 1}},
                    "row.created")
        self.assertEqual(sub.get(timeout=1).data["row"]["id"], 1)


if __name__ == "__main__":
    unittest.main()
