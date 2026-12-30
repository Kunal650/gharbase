"""Fuzz round 36 (Task 520): reachable-surface only -- crafted
backup manifest, admin webhook create, admin job enqueue, admin
permission rules, CSV import mapping, member filter list.
Finding: crafted manifest shapes echoed whole into refusal
messages (50k entry / duplicate key -> 50k error)."""
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from gharbase.backup import (FORMAT_NAME, FORMAT_VERSION, BackupError,
                             verify_backup)
from gharbase.csv_import import CsvImportError, preview_csv
from gharbase.jobs import JobError, PersistentJobQueue
from gharbase.table_api import Actor, TableAPI, ValidationError
from gharbase.webhooks import WebhookError, WebhookService

HUGE = "x" * 50000


class BackupManifestEchoTest(unittest.TestCase):
    def _verify(self, raw_manifest):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "crafted.zip"
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("manifest.json", raw_manifest)
            with self.assertRaises(BackupError) as ctx:
                verify_backup(path)
            self.assertLessEqual(len(str(ctx.exception)), 512)

    def test_huge_entry_and_duplicate_key_bounded(self):
        base = {"format": FORMAT_NAME, "version": FORMAT_VERSION,
                "files": [HUGE], "file_count": 1, "total_bytes": 0}
        self._verify(json.dumps(base))
        self._verify('{"' + HUGE + '":1,"' + HUGE + '":2}')
        base["files"] = []
        base["file_count"] = HUGE
        self._verify(json.dumps(base))


class WebhookCreateShapesTest(unittest.TestCase):
    def test_absurd_create_refused_bounded(self):
        service = WebhookService(":memory:", server_secret="s" * 32)
        try:
            created, _secret = service.create_endpoint(
                "ok", "https://example.com/hook",
                events=["row.created"])
            self.assertTrue(created["id"])
            for name, url, kw in [
                    (HUGE, "https://example.com/h", {}),
                    ("ok", "https://example.com/" + HUGE, {}),
                    ("ok", "https://example.com/h",
                     {"events": [HUGE]})]:
                with self.assertRaises(WebhookError) as ctx:
                    service.create_endpoint(name, url, **kw)
                self.assertLessEqual(len(str(ctx.exception)), 512)
        finally:
            service.close()


class JobEnqueueShapesTest(unittest.TestCase):
    def test_absurd_enqueue_refused_bounded(self):
        queue = PersistentJobQueue(":memory:")
        try:
            queue.register("noop", lambda payload: None)
            self.assertTrue(queue.enqueue("noop", {"a": 1}))
            for name, payload in [(HUGE, {}),
                                  ("noop", {"a": HUGE * 2}),
                                  ("noop", {"admin_password": "x"}),
                                  ("noop", {f"k{i}": i
                                            for i in range(10000)})]:
                with self.assertRaises(JobError) as ctx:
                    queue.enqueue(name, payload)
                self.assertLessEqual(len(str(ctx.exception)), 512)
        finally:
            queue.close()


class PermissionAndFilterShapesTest(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.admin = Actor(1, "admin")
        self.member = Actor(7, "member")
        self.api.create_table("notes", [
            {"name": "title", "type": "text", "searchable": True},
            {"name": "qty", "type": "int"}], self.admin)
        self.api.set_permissions(
            "notes", self.admin, read_rule="member",
            write_rule="member", owner_only=True)
        self.api.insert("notes", {"title": "kitab", "qty": 1},
                        self.member)

    def tearDown(self):
        self.api.close()

    def test_absurd_rules_and_filters_bounded(self):
        with self.assertRaises(ValidationError) as ctx:
            self.api.set_permissions("notes", self.admin,
                                     read_rule=HUGE)
        self.assertLessEqual(len(str(ctx.exception)), 512)
        rows = self.api.list_rows(
            "notes", self.member,
            filters=[["title", "contains", "kit"]])["rows"]
        self.assertEqual(len(rows), 1)
        for filters in ([[HUGE, "eq", 1]],
                        [["title", "contains", HUGE]],
                        [["qty", "in", list(range(100000))]]):
            with self.assertRaises(ValidationError) as ctx:
                self.api.list_rows("notes", self.member,
                                   filters=filters)
            self.assertLessEqual(len(str(ctx.exception)), 512)


class CsvMappingShapesTest(unittest.TestCase):
    def test_absurd_mapping_refused_bounded(self):
        cols = [{"name": "title", "type": "text", "writable": True},
                {"name": "qty", "type": "int", "writable": True}]
        raw = b"title,qty\nkitab,2\n"
        preview_csv(raw, cols, mapping={"title": "title",
                                        "qty": "qty"})
        for mapping in ({HUGE: "title"}, {"title": HUGE},
                        ["title"]):
            with self.assertRaises(CsvImportError) as ctx:
                preview_csv(raw, cols, mapping=mapping)
            self.assertLessEqual(len(str(ctx.exception)), 512)


if __name__ == "__main__":
    unittest.main()
