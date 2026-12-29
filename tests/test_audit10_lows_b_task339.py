"""Audit10 data Lows L1-L5 (Task 339, Wave 43 slice B).

L1 non-substring filters / unindexed sort charge the aggregate
   scan budget (weighted; indexed seeks exempt, ne charged).
L2 quota charges owner_id length per index entry and a fixed
   charge per gb_charge contributor row (credited on removal).
L3 SSE publish shares one immutable payload; no per-subscriber
   deepcopy in realtime.py (app.py transform untouched).
L4 parent delete skips the updated_at touch past a child-count
   threshold (FK/force nullify + effects summary still happen).
L5 coerced column defaults serialise (datetime object default).
"""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import gharbase.table_api as ta
from gharbase.realtime import EventBus, format_sse
from gharbase.table_api import (Actor, Column, QuotaExceededError,
                               TableAPI, ValidationError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")


class L1ComparisonAndSortBudget(unittest.TestCase):
    """Visible body/title bytes for RAM: 5 rows x 1006 = 5030.
    One unindexed comparison charges ceil((5030 + 5*64)/16) = 335
    scan bytes; an unindexed sort ceil((5030 + 5*64)/4) = 1338."""

    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("notes", [
            Column("title", "text", indexed=True, searchable=False),
            Column("body", "text", indexed=False, searchable=False),
            Column("code", "text", unique=True, indexed=False,
                   searchable=False),
            Column("amount", "int", indexed=False),
        ], ADMIN)
        self.api.set_permissions("notes", ADMIN, read_rule="member",
                                 write_rule="member")
        self.ids = []
        for i in range(5):
            row = self.api.insert("notes", {
                "title": "t" * 1000 + f"{i:06d}",
                "body": "b" * 1000 + f"{i:06d}",
                "code": f"c{i}",
                "amount": i,
            }, RAM)
            self.ids.append(row["id"])
        self.old_budget = ta.MAX_AGGREGATE_SCAN_BYTES

    def tearDown(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = self.old_budget
        self.api.close()

    def total(self, actor=RAM, **kw):
        return self.api.list_rows("notes", actor, limit=100, **kw)["total"]

    def test_single_legit_filter_passes_multiplied_refused(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = 400
        self.assertEqual(
            self.total(filters=[("body", "gt", "b" * 1000)]), 5)
        self.assertEqual(
            self.total(filters=[("body", "eq", "b" * 1000 + "000001")]), 1)
        # Identical repeats dedupe: charged (and scanned) once.
        self.assertEqual(
            self.total(filters=[("body", "gt", "b" * 1000)] * 20), 5)
        # Distinct comparison filters each re-scan: 2 x 335 > 400.
        with self.assertRaises(ValidationError) as ctx:
            self.total(filters=[("body", "gt", "b" * 999 + "a"),
                                ("body", "lt", "b" * 999 + "z")])
        self.assertIn("search budget khatam", str(ctx.exception))

    def test_indexed_and_unique_seeks_exempt_ne_charged(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = 10
        self.assertEqual(
            self.total(filters=[("title", "eq", "t" * 1000 + "000001")]), 1)
        self.assertEqual(
            self.total(filters=[("title", "gt", "t" * 1000)]), 5)
        self.assertEqual(
            self.total(filters=[("code", "eq", "c1")]), 1)
        self.assertEqual(self.total(sort="title"), 5)
        # Audit12 data-L1: unique-but-not-indexed sort/range scan
        # under owner filtering and now charge (eq above stays
        # exempt); see test_audit12_data_lows_task389.py.
        with self.assertRaises(ValidationError):
            self.total(sort="-code")
        with self.assertRaises(ValidationError):
            self.total(filters=[("code", "gt", "c0")])
        self.assertEqual(self.total(sort="-id"), 5)
        # Owner-scoped timestamp sort rides (owner, created, id).
        self.assertEqual(self.total(sort="created_at"), 5)
        # ne cannot seek even on an indexed column: charged 335.
        with self.assertRaises(ValidationError):
            self.total(filters=[("title", "ne", "x")])
        # Global timestamp sort has no leading-owner index: charged.
        with self.assertRaises(ValidationError):
            self.total(actor=ADMIN, sort="created_at")
        # Unindexed scalar filter still pays the per-row visit.
        with self.assertRaises(ValidationError):
            self.total(filters=[("amount", "gt", 1)])

    def test_unindexed_sort_charged_and_combines_with_filters(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = 1000
        with self.assertRaises(ValidationError):
            self.total(sort="-body")
        ta.MAX_AGGREGATE_SCAN_BYTES = 1400
        rows = self.api.list_rows("notes", RAM, sort="-body",
                                  limit=100)["rows"]
        self.assertEqual([r["code"] for r in rows],
                         ["c4", "c3", "c2", "c1", "c0"])
        # Sort (1338) + one comparison filter (335) > 1400.
        with self.assertRaises(ValidationError):
            self.total(sort="-body",
                       filters=[("body", "gt", "b" * 1000)])
        # Contains (5030 x 4 substring weight + 5 x 128 row
        # term, Audit11/12 data-M2) + comparison (335) share
        # one budget: 20760 fits, 20760 + 335 does not.
        ta.MAX_AGGREGATE_SCAN_BYTES = 20900
        self.assertEqual(
            self.total(filters=[("body", "contains", "bbb")]), 5)
        with self.assertRaises(ValidationError):
            self.total(filters=[("body", "contains", "bbb"),
                                ("body", "gt", "b" * 1000)])

    def test_in_factor_and_is_null_row_charge(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = 1000
        self.assertEqual(
            self.total(filters=[("body", "in", ["x", "y"])]), 0)
        # 100 values: mult 7, charge ceil(5350*7/16) = 2341.
        with self.assertRaises(ValidationError):
            self.total(filters=[("body", "in",
                                 [f"v{i}" for i in range(100)])])
        # is_null visits rows only: ceil(5*64/16) = 20.
        ta.MAX_AGGREGATE_SCAN_BYTES = 15
        with self.assertRaises(ValidationError):
            self.total(filters=[("body", "is_null", True)])
        self.assertEqual(
            self.total(filters=[("title", "is_null", True)]), 0)
        # IS NOT NULL cannot seek even when indexed.
        with self.assertRaises(ValidationError):
            self.total(filters=[("title", "is_null", False)])

    def test_id_eq_narrows_and_other_owner_not_charged(self):
        for _ in range(5):
            self.api.insert("notes", {
                "title": "z" * 5000, "body": "z" * 5000,
                "code": f"s{_}", "amount": 0}, SITA)
        ta.MAX_AGGREGATE_SCAN_BYTES = 400
        # SITA's bytes are not charged to RAM.
        self.assertEqual(
            self.total(filters=[("body", "gt", "b" * 1000)]), 5)
        ta.MAX_AGGREGATE_SCAN_BYTES = 100
        with self.assertRaises(ValidationError):
            self.total(filters=[("body", "gt", "b" * 1000)])
        # id equality narrows the comparison scan to one row.
        self.assertEqual(
            self.total(filters=[("id", "eq", self.ids[0]),
                                ("body", "gt", "b" * 1000)]), 1)


class L2QuotaIdentityCharges(unittest.TestCase):
    def make_shared(self, **kw):
        api = TableAPI(":memory:", **kw)
        api.create_table("t", [
            Column("body", "text", indexed=False, searchable=False),
        ], ADMIN)
        api.set_permissions("t", ADMIN, read_rule="member",
                            write_rule="member", owner_only=False)
        return api

    def test_long_owner_id_charged_per_index_entry(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("t", [
                Column(f"c{i}", "text", indexed=True, searchable=False)
                for i in range(32)], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member")
            row = {f"c{i}": "x" for i in range(32)}
            short, long = Actor("u", "member"), Actor("u" * 128, "member")
            api.insert("t", row, short)
            api.insert("t", row, long)
            _r, short_used, _tr, _tb = api._usage_totals("u", "t")
            _r, long_used, _tr, _tb = api._usage_totals("u" * 128, "t")
            # 67 owner-carrying entries (3 system + 32x2 indexed)
            # x 127 extra chars, plus contributor id stored twice
            # (charge row + PK): 127 x 69.
            self.assertEqual(long_used - short_used, 127 * 69)
        finally:
            api.close()

    def test_contributor_fixed_charge_and_credit_back(self):
        api = self.make_shared()
        try:
            row = api.insert("t", {"body": "x" * 100}, RAM)
            _r, ram_used, _tr, _tb = api._usage_totals("2", "t")
            # Row 128 + 3 owner entries + 141 body (Audit19
            # data-L6 plain charge ceil(100*5/4)+16) = 272
            # split, + 130 contributor charge (128 + 2x1-char).
            self.assertEqual(ram_used, 272 + 130)
            # Each new contributor growing by 1 char pays the
            # accounted delta + fixed 130, not just the char.
            api.update("t", row["id"], {"body": "x" * 101}, SITA)
            api.update("t", row["id"], {"body": "x" * 102},
                       Actor("4", "member"))
            # 100->101 chars is +2 accounted (141->143),
            # 101->102 is +1 (143->144).
            _r, used, _tr, _tb = api._usage_totals("3", "t")
            self.assertEqual(used, 2 + 130)
            _r, used, _tr, _tb = api._usage_totals("4", "t")
            self.assertEqual(used, 1 + 130)
            # Existing contributor growing again pays no second fixed.
            api.update("t", row["id"], {"body": "x" * 103}, SITA)
            _r, sita_used, _tr, _tb = api._usage_totals("3", "t")
            self.assertEqual(sita_used, 3 + 130)
            # Shrinking back removes both charge rows and credits
            # their fixed charges: nothing strands.
            api.update("t", row["id"], {"body": "x" * 100}, RAM)
            for who in ("3", "4"):
                _r, used, _tr, _tb = api._usage_totals(who, "t")
                self.assertEqual(used, 0)
            _r, ram_used, _tr, table_bytes = api._usage_totals("2", "t")
            self.assertEqual(ram_used, 272 + 130)
            self.assertEqual(table_bytes, 272 + 130)
            # Delete frees split + fixed: table accounting to zero.
            api.update("t", row["id"], {"body": "x" * 101}, SITA)
            api.delete("t", row["id"], RAM)
            _r, _o, _tr, table_bytes = api._usage_totals("2", "t")
            self.assertEqual(table_bytes, 0)
        finally:
            api.close()

    def test_long_contributor_and_insert_many_and_quota(self):
        api = self.make_shared(max_owner_bytes=1000)
        try:
            row = api.insert("t", {"body": "x" * 100}, RAM)
            # Growing to 1000 chars (accounted delta 1125 under
            # Audit19 data-L6) plus the 130 contributor charge
            # does not fit SITA's 1000 cap; 700 chars does.
            with self.assertRaises(QuotaExceededError):
                api.update("t", row["id"], {"body": "x" * 1000}, SITA)
            api.update("t", row["id"], {"body": "x" * 700}, SITA)
            # Long contributor id: fixed scales with id length.
            api2 = self.make_shared()
            try:
                row2 = api2.insert("t", {"body": "x" * 100}, RAM)
                api2.update("t", row2["id"], {"body": "x" * 101},
                            Actor("v" * 128, "member"))
                _r, used, _tr, _tb = api2._usage_totals("v" * 128, "t")
                self.assertEqual(used, 2 + 128 + 2 * 128)
                # insert_many: one contributor charge per row.
                api2.insert_many("t", [{"body": "x" * 100}] * 3, RAM,
                                 return_ids_only=True)
                _r, ram_used, _tr, _tb = api2._usage_totals("2", "t")
                self.assertEqual(ram_used, 4 * (272 + 130))
            finally:
                api2.close()
        finally:
            api.close()

    def test_contributor_charge_survives_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "db.sqlite")
            api = TableAPI(path)
            api.create_table("t", [
                Column("body", "text", indexed=False, searchable=False),
            ], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member", owner_only=False)
            row = api.insert("t", {"body": "x" * 100}, RAM)
            api.update("t", row["id"], {"body": "x" * 101}, SITA)
            api.close()
            api = TableAPI(path)
            try:
                _r, ram_used, _tr, _tb = api._usage_totals("2", "t")
                _r, sita_used, _tr, _tb = api._usage_totals("3", "t")
                self.assertEqual(ram_used, 272 + 130)
                self.assertEqual(sita_used, 2 + 130)
            finally:
                api.close()


class L3SharedImmutablePayload(unittest.TestCase):
    def test_subscribers_share_one_frozen_snapshot(self):
        bus = EventBus()
        subs = [bus.subscribe("table.t", owner_key=str(i))
                for i in range(50)]
        payload = {"table": "t",
                   "row": {"id": 1, "tags": ["a"], "body": "x" * 1000}}
        result = bus.publish("table.t", payload, "row.created")
        self.assertEqual(result.delivered, 50)
        payload["row"]["body"] = "publisher mutated"
        events = [sub.get(timeout=1) for sub in subs]
        self.assertTrue(all(e is events[0] for e in events))
        self.assertTrue(all(e.data is events[0].data for e in events))
        self.assertEqual(events[0].data["row"]["body"], "x" * 1000)
        self.assertEqual(events[0].data,
                         {"table": "t", "row": {
                             "id": 1, "tags": ["a"], "body": "x" * 1000}})
        self.assertIn('"body":"' + "x" * 1000 + '"',
                      format_sse(events[0]))
        with self.assertRaises(TypeError):
            events[0].data["row"]["body"] = "y"
        with self.assertRaises(TypeError):
            events[0].data["row"]["tags"].append("b")
        with self.assertRaises(TypeError):
            del events[0].data["table"]
        for sub in subs:
            sub.close()

    def test_transform_redacts_by_new_event_mutation_fails_closed(self):
        bus = EventBus()
        whole = bus.subscribe("table.t")
        redacted = bus.subscribe(
            "table.t",
            transform=lambda e: type(e)(
                e.id, e.topic, e.type,
                {"row": {"id": e.data["row"]["id"]}}, e.published_at))

        def mutate(event):
            event.data["row"]["secret"] = "gone"
            return event

        broken = bus.subscribe("table.t", transform=mutate)
        result = bus.publish(
            "table.t", {"row": {"id": 7, "secret": "s3cret"}},
            "row.updated")
        self.assertEqual(result.delivered, 2)
        self.assertTrue(broken.closed)  # fail closed, dropped
        self.assertEqual(whole.get(timeout=1).data["row"]["secret"],
                         "s3cret")
        self.assertNotIn("secret", redacted.get(timeout=1).data["row"])

    def test_top_level_list_payload_frozen(self):
        bus = EventBus()
        sub = bus.subscribe("table.t")
        bus.publish("table.t", [{"a": 1}], "row.created")
        event = sub.get(timeout=1)
        self.assertEqual(event.data, [{"a": 1}])
        with self.assertRaises(TypeError):
            event.data.append({"b": 2})
        with self.assertRaises(TypeError):
            event.data[0]["a"] = 2
        sub.close()


class L4DeleteTouchThreshold(unittest.TestCase):
    OLD = "2000-01-01T00:00:00.000000+00:00"

    def setUp(self):
        self.old_threshold = ta.MAX_UPDATED_AT_TOUCH_CHILDREN
        self.api = TableAPI(":memory:")
        self.api.create_table("parent", [Column("name", "text")], ADMIN)
        self.api.set_permissions("parent", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=False)

    def tearDown(self):
        ta.MAX_UPDATED_AT_TOUCH_CHILDREN = self.old_threshold
        self.api.close()

    def add_child_table(self, name, on_delete):
        self.api.create_table(name, [
            Column("pid", "reference", references="parent",
                   on_delete=on_delete, indexed=False),
        ], ADMIN)
        self.api.set_permissions(name, ADMIN, read_rule="member",
                                 write_rule="member", owner_only=False)

    def seed_children(self, table, parent_id, count):
        self.api.insert_many(table, [{"pid": parent_id}] * count, RAM,
                             return_ids_only=True)
        self.api._conn.execute(
            f'UPDATE "{table}" SET "updated_at" = ?', (self.OLD,))
        self.api._conn.commit()

    def child_state(self, table):
        rows = self.api._conn.execute(
            f'SELECT "pid", "updated_at" FROM "{table}"').fetchall()
        return ([r[0] for r in rows], [r[1] for r in rows])

    def test_small_set_null_still_touches(self):
        self.add_child_table("child", "set_null")
        parent = self.api.insert("parent", {"name": "p"}, RAM)
        self.seed_children("child", parent["id"], 3)
        effects = []
        self.api.delete("parent", parent["id"], RAM, effects_out=effects)
        pids, updated = self.child_state("child")
        self.assertEqual(pids, [None] * 3)
        self.assertTrue(all(u > self.OLD for u in updated))
        self.assertEqual(sum(e["count"] for e in effects), 3)

    def test_large_set_null_skips_touch_fk_and_summary_still_fire(self):
        ta.MAX_UPDATED_AT_TOUCH_CHILDREN = 5
        self.add_child_table("child", "set_null")
        parent = self.api.insert("parent", {"name": "p"}, RAM)
        self.seed_children("child", parent["id"], 25)
        effects = []
        self.api.delete("parent", parent["id"], RAM, effects_out=effects)
        pids, updated = self.child_state("child")
        self.assertEqual(pids, [None] * 25)       # FK set-null fired
        self.assertEqual(updated, [self.OLD] * 25)  # touch skipped
        self.assertEqual(sum(e["count"] for e in effects), 25)
        self.assertTrue(any(e.get("truncated") for e in effects))

    def test_large_force_nullify_skips_touch_small_touches(self):
        ta.MAX_UPDATED_AT_TOUCH_CHILDREN = 5
        self.add_child_table("child", "restrict")
        parent = self.api.insert("parent", {"name": "p"}, RAM)
        self.seed_children("child", parent["id"], 25)
        effects = []
        self.api.delete("parent", parent["id"], ADMIN,
                        effects_out=effects, force=True)
        pids, updated = self.child_state("child")
        self.assertEqual(pids, [None] * 25)
        self.assertEqual(updated, [self.OLD] * 25)
        self.assertEqual(sum(e["count"] for e in effects), 25)
        # Small force group still touches updated_at.
        parent2 = self.api.insert("parent", {"name": "q"}, RAM)
        self.seed_children("child", parent2["id"], 2)
        self.api.delete("parent", parent2["id"], ADMIN, force=True)
        _pids, updated = self.child_state("child")
        self.assertEqual(updated[:25], [self.OLD] * 25)
        self.assertTrue(all(u > self.OLD for u in updated[25:]))

    def test_touch_budget_is_cumulative_across_groups(self):
        ta.MAX_UPDATED_AT_TOUCH_CHILDREN = 5
        self.add_child_table("child_a", "set_null")
        self.add_child_table("child_b", "set_null")
        parent = self.api.insert("parent", {"name": "p"}, RAM)
        self.seed_children("child_a", parent["id"], 4)
        self.seed_children("child_b", parent["id"], 4)
        self.api.delete("parent", parent["id"], RAM)
        _p, updated_a = self.child_state("child_a")
        pids_b, updated_b = self.child_state("child_b")
        self.assertTrue(all(u > self.OLD for u in updated_a))
        self.assertEqual(pids_b, [None] * 4)
        self.assertEqual(updated_b, [self.OLD] * 4)


class L5CoercedDefaultSerialisation(unittest.TestCase):
    def test_datetime_object_default_round_trips(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "db.sqlite")
            api = TableAPI(path)
            ist = timezone(timedelta(hours=5, minutes=30))
            api.create_table("t", [
                Column("at", "datetime",
                       default=datetime(2026, 1, 1, 5, 30, tzinfo=ist)),
                Column("naive", "datetime",
                       default=datetime(2026, 6, 1, 12, 0)),
                Column("flag", "bool", default=True),
                Column("price", "real", default=2),
                Column("data", "json", default={"x": [1, 2]}),
                Column("name", "text", default="dukaan"),
                Column("qty", "int", default=3),
            ], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member")
            row = api.insert("t", {}, RAM)
            self.assertEqual(row["at"], "2026-01-01T00:00:00.000000+00:00")
            self.assertEqual(row["naive"],
                             "2026-06-01T12:00:00.000000+00:00")
            self.assertIs(row["flag"], True)
            self.assertEqual(row["price"], 2.0)
            self.assertIsInstance(row["price"], float)
            self.assertEqual(row["data"], {"x": [1, 2]})
            self.assertEqual(row["name"], "dukaan")
            self.assertEqual(row["qty"], 3)
            api.close()
            # Registry form survives reopen and still inserts.
            api = TableAPI(path)
            try:
                row = api.insert("t", {}, RAM)
                self.assertEqual(row["at"],
                                 "2026-01-01T00:00:00.000000+00:00")
                self.assertIs(row["flag"], True)
                self.assertEqual(row["data"], {"x": [1, 2]})
            finally:
                api.close()

    def test_dict_column_datetime_default_and_invalid_default(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("t", [{
                "name": "at", "type": "datetime",
                "default": datetime(2026, 1, 1, tzinfo=timezone.utc),
            }], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member")
            self.assertEqual(
                api.insert("t", {}, RAM)["at"],
                "2026-01-01T00:00:00.000000+00:00")
            # Invalid defaults are a clean ValidationError, never
            # a raw TypeError from serialisation.
            for bad in ("not-a-date", 123, object()):
                with self.assertRaises(ValidationError):
                    api.create_table("bad", [
                        Column("at", "datetime", default=bad)], ADMIN)
        finally:
            api.close()


if __name__ == "__main__":
    unittest.main()
