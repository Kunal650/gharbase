"""Task 543 (data slice): Audit23 data Lows L1-L3 regression pins.

L1 Zip inner denylist, next shapes: .pif, systemd units
   (.service/.timer/.socket/.mount/.path), credential stores
   (.jks/.keystore/.kdbx), .ovf, dumps/backups
   (.sql/.dump/.bak), env suffixes (prod.env, .env.local) and
   secret-carrier basenames (id_rsa*, credentials.json*)
   refuse; legit neighbours (notes.txt) still ship.
   (id_rsa.pub was already refused via the .pub segment and
   stays refused -- checked, no exception carved out.)
L2 search_hi anusvara <-> homorganic nasal-conjunct fold:
   संगीत/सङ्गीत, अंक/अङ्क, मुंबई/मुम्बई, कंप्यूटर/कम्प्यूटर,
   पंजाब/पञ्जाब meet both ways (fold + live table query);
   geminate/non-homorganic nasals and exact contains unchanged.
   Limit: folded shadows written before the fold keep the old
   form until the row is rewritten or the shadow rebuilt.
L3 Hidden-column default bytes charge the reserved sentinel
   contributor, not the inserting member: member usage is
   invariant to the hidden default length (no quota burn, no
   length oracle), visible data still charges the member, the
   per-table cap still counts hidden bytes, and pre-fix rows
   are re-split on open.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit23_data_lows_task543 -v
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.hindi_search import expand_term, fold_text
from gharbase.storage import UnsafeArchiveError, UploadJail
from gharbase.table_api import (
    Actor, Column, QuotaExceededError, TableAPI)

ADMIN = Actor("1", "admin")
MEMBER = Actor("2", "member")
ANON = Actor(None, "anonymous")


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


class TestL1ZipInnerNextShapes(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(os.path.join(self.td.name, "jail"))

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def assertStored(self, data):
        record = self.jail.store("owner1", "a.zip", io.BytesIO(data))
        self.assertEqual(record.size, len(data))

    def assertRefused(self, name):
        with self.assertRaises(UnsafeArchiveError) as ctx:
            self.jail.store(
                "owner1", "a.zip",
                io.BytesIO(zip_of([(name, b"hello")])))
        self.assertIn("dangerous file inside archive",
                      str(ctx.exception))

    def test_next_extensions_refused(self):
        for ext in ("pif", "service", "timer", "socket", "mount",
                    "path", "jks", "keystore", "kdbx", "ovf",
                    "sql", "dump", "bak", "env"):
            with self.subTest(ext=ext):
                self.assertRefused(f"x.{ext}")
                self.assertRefused(f"folder/X.{ext.upper()}")
                # Every dotted suffix is judged (Audit21 L4).
                self.assertRefused(f"x.{ext}.txt")

    def test_secret_carrier_basenames_refused(self):
        for name in ("id_rsa", "folder/id_rsa", "ID_RSA",
                     "id_rsa.txt", "id_rsa_old", "id_rsa2",
                     "id_rsa.pub", "folder/ID_RSA.PUB",
                     "id_rsa.pub.txt", "credentials.json",
                     "sub/Credentials.JSON",
                     "credentials.json.txt", "prod.env",
                     ".env.local", "sub/.env.production",
                     "x.env.txt"):
            with self.subTest(name=name):
                self.assertRefused(name)

    def test_legit_neighbours_still_ship(self):
        self.assertStored(zip_of([
            ("notes.txt", b"hello"),
            ("notes.v2.txt", b"hello"),
            ("data.backup.csv", b"a,b\n1,2\n"),
            ("service.txt", b"hello"),
            ("timer.md", b"hello"),
            ("path-notes.txt", b"hello"),
            ("mycredentials.json", b'{"a": 1}'),
            ("my_id_rsa.txt", b"hello"),
            ("key.pubkey", b"ssh-rsa AAAAB3 fake"),
            ("README", b"hello"),
        ]))


class TestL2AnusvaraNasalFold(unittest.TestCase):
    PAIRS = (("संगीत", "सङ्गीत"), ("अंक", "अङ्क"),
             ("मुंबई", "मुम्बई"), ("कंप्यूटर", "कम्प्यूटर"),
             ("पंजाब", "पञ्जाब"), ("हिंदी", "हिन्दी"),
             ("संत", "सन्त"), ("कुंभ", "कुम्भ"),
             ("गंगा", "गङ्गा"), ("चंचल", "चञ्चल"),
             ("ठंडा", "ठण्डा"), ("संशय", "सञ्शय"))

    def test_fold_equivalence_both_ways(self):
        for anusvara, conjunct in self.PAIRS:
            with self.subTest(pair=(anusvara, conjunct)):
                self.assertEqual(fold_text(anusvara),
                                 fold_text(conjunct))
                self.assertEqual(fold_text(conjunct), anusvara)
                self.assertIn(anusvara, expand_term(conjunct))
                self.assertIn(anusvara, expand_term(anusvara))

    def test_non_homorganic_and_geminate_unchanged(self):
        # Geminate nasal (following consonant IS the nasal) and
        # non-homorganic conjuncts are distinct spellings, not
        # anusvara variants; halant at word end never folds.
        for word in ("अन्न", "सम्मान", "पन्ना", "सन्मान",
                     "राम्", "अहं", "मैं", "किला"):
            with self.subTest(word=word):
                self.assertEqual(fold_text(word), word)
        self.assertNotEqual(fold_text("किला"), fold_text("कीला"))

    def test_live_table_query_both_ways_exact_unchanged(self):
        api = TableAPI(":memory:")
        try:
            api.create_table(
                "samaan", [Column("name", "text", required=True)],
                ADMIN)
            api.set_permissions(
                "samaan", ADMIN, read_rule="member",
                write_rule="member")
            for name in ("सङ्गीत कार्यक्रम", "अङ्क सूची",
                         "मुम्बई यात्रा", "कम्प्यूटर दुकान",
                         "पञ्जाब गाँव", "संगीत मेला"):
                api.insert("samaan", {"name": name}, MEMBER)

            def total(op, value):
                return api.list_rows(
                    "samaan", MEMBER,
                    filters=[("name", op, value)],
                    limit=100)["total"]

            # Anusvara query finds conjunct rows and vice versa.
            self.assertEqual(total("search_hi", "संगीत"), 2)
            self.assertEqual(total("search_hi", "सङ्गीत"), 2)
            for anusvara, conjunct in self.PAIRS[1:5]:
                self.assertEqual(total("search_hi", anusvara), 1,
                                 anusvara)
                self.assertEqual(total("search_hi", conjunct), 1,
                                 conjunct)
            # Exact contains keeps the distinction.
            self.assertEqual(total("contains", "संगीत"), 1)
            self.assertEqual(total("contains", "सङ्गीत"), 1)
            self.assertEqual(total("contains", "मुंबई"), 0)
            self.assertEqual(total("contains", "मुम्बई"), 1)
        finally:
            api.close()


def hidden_api(dlen, **caps):
    api = TableAPI(":memory:", **caps)
    api.create_table(
        "hd", [Column("pub", "text"),
               Column("secret", "text", hidden=True,
                      default="s" * dlen)], ADMIN)
    api.set_permissions("hd", ADMIN, read_rule="member",
                        write_rule="member", owner_only=False)
    return api


class TestL3HiddenDefaultQuota(unittest.TestCase):
    def test_member_usage_invariant_to_hidden_length(self):
        usages = []
        totals = []
        for dlen in (0, 100, 9900):
            api = hidden_api(dlen)
            try:
                api.insert("hd", {"pub": "x"}, MEMBER)
                usages.append(
                    api.usage_summary(MEMBER)["own"]["bytes"])
                totals.append(api.usage_summary(ADMIN)
                              ["table_totals"][0]["bytes"])
            finally:
                api.close()
        # No quota burn, no length oracle for the member...
        self.assertEqual(usages[0], usages[1])
        self.assertEqual(usages[1], usages[2])
        # ...while the accounted table total still grows with
        # the hidden default (disk stays accounted).
        self.assertLess(totals[0], totals[1])
        self.assertLess(totals[1], totals[2])

    def test_admin_and_anon_insert_also_invariant(self):
        for actor, rule in ((ADMIN, "member"), (ANON, "public")):
            usages = []
            for dlen in (0, 9900):
                api = hidden_api(dlen)
                try:
                    if rule == "public":
                        api.set_permissions(
                            "hd", ADMIN, read_rule="public",
                            write_rule="public", owner_only=False)
                    api.insert("hd", {"pub": "x"}, actor)
                    usages.append(
                        api.usage_summary(actor)["own"]["bytes"])
                finally:
                    api.close()
            self.assertEqual(usages[0], usages[1], actor)

    def test_visible_data_still_charges_member_no_bypass(self):
        # pub is searchable+indexed (x16 accounted), so the cap
        # is sized for visible data only; the 9900-char hidden
        # default alone would blow it if charged to the member.
        api = hidden_api(9900, max_owner_bytes=10000)
        try:
            # Wide hidden default does not exhaust member quota.
            api.insert("hd", {"pub": "x"}, MEMBER)
            before = api.usage_summary(MEMBER)["own"]["bytes"]
            api.insert("hd", {"pub": "y" * 100}, MEMBER)
            after = api.usage_summary(MEMBER)["own"]["bytes"]
            self.assertGreater(after, before)
            # Visible growth past the owner cap still refuses.
            with self.assertRaises(QuotaExceededError):
                api.insert("hd", {"pub": "y" * 5000}, MEMBER)
        finally:
            api.close()

    def test_table_cap_still_counts_hidden_bytes(self):
        api = hidden_api(9900, max_table_bytes=5000)
        try:
            with self.assertRaises(QuotaExceededError):
                api.insert("hd", {"pub": "x"}, MEMBER)
            self.assertEqual(
                api.list_rows("hd", MEMBER)["total"], 0)
        finally:
            api.close()

    def test_insert_many_update_shrink_and_delete(self):
        api = hidden_api(9900)
        try:
            ids = [r["id"] for r in api.insert_many(
                "hd", [{"pub": "x"}] * 3, MEMBER,
                return_ids_only=True)]
            one = hidden_api(0)
            try:
                one.insert_many("hd", [{"pub": "x"}] * 3, MEMBER,
                                return_ids_only=True)
                self.assertEqual(
                    api.usage_summary(MEMBER)["own"]["bytes"],
                    one.usage_summary(MEMBER)["own"]["bytes"])
            finally:
                one.close()
            # Grow then shrink visible data: the shrink credits
            # the member (never the hidden sentinel), landing
            # back on the pre-grow usage.
            before = api.usage_summary(MEMBER)["own"]["bytes"]
            api.update("hd", ids[0], {"pub": "y" * 500}, MEMBER)
            self.assertGreater(
                api.usage_summary(MEMBER)["own"]["bytes"], before)
            api.update("hd", ids[0], {"pub": "x"}, MEMBER)
            self.assertEqual(
                api.usage_summary(MEMBER)["own"]["bytes"], before)
            # Delete frees member + sentinel slices: totals zero.
            for rid in ids:
                api.delete("hd", rid, MEMBER)
            self.assertEqual(
                api.usage_summary(MEMBER)["own"],
                {"rows": 0, "bytes": 0})
            self.assertEqual(
                api.usage_summary(ADMIN)["all"]["bytes"], 0)
        finally:
            api.close()

    def test_existing_rows_resplit_on_open(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as td:
            path = os.path.join(td, "hd.db")
            api = TableAPI(path)
            api.create_table(
                "hd", [Column("pub", "text"),
                       Column("secret", "text", hidden=True,
                              default="s" * 9900)], ADMIN)
            api.set_permissions("hd", ADMIN, read_rule="member",
                                write_rule="member",
                                owner_only=False)
            api.insert("hd", {"pub": "x"}, MEMBER)
            invariant = api.usage_summary(MEMBER)["own"]["bytes"]
            # Simulate the pre-fix split: the member paid the
            # whole row, hidden default included.
            total = api._conn.execute(
                'SELECT SUM("bytes") FROM "gb_charge"').fetchone()[0]
            api._conn.execute('DELETE FROM "gb_charge"')
            api._conn.execute(
                'INSERT INTO "gb_charge" VALUES (?, ?, ?, ?, 0)',
                ("hd", 1, MEMBER.user_id, total))
            api._conn.commit()
            api.close()
            api = TableAPI(path)
            try:
                self.assertEqual(
                    api.usage_summary(MEMBER)["own"]["bytes"],
                    invariant)
            finally:
                api.close()


if __name__ == "__main__":
    unittest.main()
