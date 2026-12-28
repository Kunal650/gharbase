"""Task 276: Audit8 data Mediums M1-M7 fixes. Fake data only."""
from __future__ import annotations

import json
import sys
import tempfile
import time
import tracemalloc
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.realtime import Event
from gharbase.table_api import (Actor, Column, QuotaExceededError,  # noqa: E402
                               TableAPI)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")


def make_api(**kw):
    api = TableAPI(":memory:", **kw)
    api.create_table("samaan", [
        Column("name", "text", required=True),
        Column("note", "text", searchable=False, indexed=False),
    ], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member", owner_only=False)
    return api


class ContainsLinearM1(unittest.TestCase):
    def test_long_needle_fast_and_ascii_fold(self):
        api = make_api()
        try:
            for _ in range(200):
                api.insert("samaan", {"name": "x", "note": "a" * 10000},
                           RAM)
            api.insert("samaan", {"name": "y", "note": "Hello %_ World"},
                       RAM)
            start = time.monotonic()
            out = api.list_rows(
                "samaan", RAM,
                filters=[("note", "contains", "a" * 999 + "b")])
            self.assertLess(time.monotonic() - start, 5)
            self.assertEqual(out["total"], 0)
            out = api.list_rows(
                "samaan", RAM,
                filters=[("note", "contains", "hello %_ world")])
            self.assertEqual(out["total"], 1)
        finally:
            api.close()


class InsertManyChunkedM2(unittest.TestCase):
    def test_huge_default_refused_without_materialising_batch(self):
        api = TableAPI(":memory:", max_owner_bytes=256 * 1024 * 1024)
        try:
            api.create_table("t", [
                Column("name", "text", required=True),
                Column("data", "json", default={"x": "y" * 60000}),
            ], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member")
            tracemalloc.start()
            try:
                with self.assertRaises(QuotaExceededError):
                    api.insert_many(
                        "t", [{"name": f"r{i}"} for i in range(5000)],
                        RAM, return_ids_only=True)
                _cur, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 60 * 1024 * 1024)
            self.assertEqual(
                api.list_rows("t", RAM)["total"], 0)  # atomic rollback
        finally:
            api.close()


class QuotaFixedChargeM3(unittest.TestCase):
    def test_small_searchable_indexed_and_scalar_charges(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("t", [
                Column("name", "text"),
                Column("num", "int", indexed=True),
            ], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member")
            api.insert("t", {"name": "x", "num": 7}, RAM)
            _r, used, _tr, _tb = api._usage_totals("2", "t")
            # name 1*16+96, num 16+48, overhead 128, +9 owner
            # entries +130 contributor (Audit10 data-L2)
            self.assertEqual(used, 112 + 64 + 128 + 9 + 130)
        finally:
            api.close()


class CursorWideM5(unittest.TestCase):
    def test_wide_sort_cursor_usable(self):
        api = make_api()
        try:
            for i in range(3):
                api.insert("samaan",
                           {"name": "x", "note": f"{i}" + "z" * 5000}, RAM)
            page1 = api.list_rows("samaan", RAM, sort="note", limit=2)
            self.assertIsNotNone(page1["next_cursor"])
            page2 = api.list_rows("samaan", RAM, sort="note", limit=2,
                                  cursor=page1["next_cursor"])
            self.assertEqual(len(page2["rows"]), 1)
        finally:
            api.close()


class PageBytesEscapeM6(unittest.TestCase):
    def test_control_chars_charged_escaped(self):
        value = "\x01" * 1000
        charged = TableAPI._raw_value_bytes(value)
        actual = len(json.dumps(value, ensure_ascii=False).encode())
        self.assertEqual(charged, actual)
        self.assertGreater(charged, 5000)


class ShrinkCreditM7(unittest.TestCase):
    def test_shrink_credits_grower_first(self):
        api = make_api()
        try:
            row = api.insert("samaan", {"name": "x" * 1000}, RAM)
            api.update("samaan", row["id"], {"name": "x" * 3000}, SITA)
            api.update("samaan", row["id"], {"name": "x" * 1000}, RAM)
            _r, ram_used, _tr, _tb = api._usage_totals("2", "samaan")
            _r, sita_used, _tr, _tb = api._usage_totals("3", "samaan")
            self.assertEqual(sita_used, 0)
            self.assertGreater(ram_used, 0)
        finally:
            api.close()


class HiddenTruncatedM4(unittest.TestCase):
    def test_hidden_truncated_column_not_in_sse(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg = AuthConfig(scrypt_n=2 ** 12,
                         allow_test_scrypt_params=True)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=cfg)
        self.addCleanup(app.close)
        admin = app.auth.create_user("a@example.com", "subah-chai-276-x9",
                                     role="admin")
        member = app.auth.create_user("m@example.com", "subah-chai-276")
        adm = Actor(str(admin["id"]), "admin")
        app.tables.create_table("t", [
            Column("name", "text"),
            Column("truncated", "text", hidden=True)], adm)
        app.tables.set_permissions("t", adm, read_rule="member",
                                   write_rule="member", owner_only=False)
        event = Event(id=1, topic="table.t", type="row.created",
                      data={"table": "t", "row": {
                          "id": 1, "name": "hi",
                          "truncated": "DEFAULT-SECRET",
                          "owner_id": str(member["id"])}},
                      published_at=0.0)
        result = app.sse_event_filter("t", member["id"])(event)
        self.assertNotIn("truncated", result.data["row"])
        # Real stub still passes.
        stub = Event(id=2, topic="table.t", type="row.created",
                     data={"table": "t", "row": {
                         "id": 1, "truncated": True,
                         "owner_id": str(member["id"])}},
                     published_at=0.0)
        result = app.sse_event_filter("t", member["id"])(stub)
        self.assertTrue(result.data["row"]["truncated"])


if __name__ == "__main__":
    unittest.main()
