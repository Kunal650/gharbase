"""Task 111: Hindi-aware search (search_hi operator).

Exact contains/search semantics must be unchanged (किला != क़िला);
search_hi is the opt-in forgiving mode: synonyms, nukta fold,
Hinglish dictionary, stemming lite. Owner isolation unchanged.
"""

import os
import tempfile
import unittest

from gharbase.hindi_search import expand_term, fold_text
from gharbase.table_api import (
    Actor, Column, PermissionDenied, TableAPI, ValidationError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")


def make_api(path=":memory:"):
    api = TableAPI(path)
    api.create_table("samaan", [
        Column("name", "text", required=True),
        Column("secret", "text", hidden=True, writable=False,
               default="chhupa-shabd"),
    ], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member")
    return api


def seed(api):
    rows = [
        ("क़िला मैदान", RAM),
        ("पुस्तक घर", RAM),
        ("पुस्तक घर", SITA),
        ("Ram ki dukaan", RAM),
        ("१०० रुपये उधार", RAM),
        ("लड़के खेल रहे हैं", RAM),
        ("गाँव की पाठशाला", RAM),
        ("100% pakka_aata", RAM),
    ]
    for name, actor in rows:
        api.insert("samaan", {"name": name}, actor)


def total(api, actor, op, value, col="name"):
    return api.list_rows("samaan", actor,
                         filters=[(col, op, value)], limit=100)["total"]


class FoldAndExpand(unittest.TestCase):
    def test_fold_nukta_all_spellings(self):
        self.assertEqual(fold_text("क़िला"), "किला")
        self.assertEqual(fold_text("क़िला"), "किला")  # precomposed U+0958
        self.assertEqual(fold_text("किला"), "किला")
        self.assertEqual(fold_text("ज़रूरी फ़ाइल"), "जरूरी फाइल")
        self.assertEqual(fold_text("गाँव"), fold_text("गांव"))
        self.assertEqual(fold_text("१००"), "100")
        self.assertEqual(fold_text("RAM"), "ram")
        self.assertIsNone(fold_text(None))
        # Matras are not folded.
        self.assertNotEqual(fold_text("किला"), fold_text("कीला"))

    def test_expand_synonyms_and_cap(self):
        needles = expand_term("kitab")
        self.assertIn("किताब", needles)
        self.assertIn("पुस्तक", needles)
        self.assertLessEqual(len(needles), 24)
        self.assertEqual(expand_term("  "), [])
        # Unknown word expands only to itself (+ stem), never invents.
        self.assertEqual(expand_term("xyzzy"), ["xyzzy"])


class ExactModesUnchanged(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_kila_qila_distinction_kept_exact(self):
        self.assertEqual(total(self.api, RAM, "contains", "किला"), 0)
        self.assertEqual(total(self.api, RAM, "contains", "क़िला"), 1)
        self.assertEqual(total(self.api, RAM, "search", "किला"), 0)
        self.assertEqual(total(self.api, RAM, "contains", "kitab"), 0)
        self.assertEqual(total(self.api, RAM, "contains", "पुस्तक"), 1)


class SearchHi(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_nukta_fold_optional(self):
        for spelling in ("किला", "क़िला", "क़िला", "kila", "qila"):
            self.assertEqual(
                total(self.api, RAM, "search_hi", spelling), 1, spelling)

    def test_synonyms_both_directions(self):
        self.assertEqual(total(self.api, RAM, "search_hi", "किताब"), 1)
        self.assertEqual(total(self.api, RAM, "search_hi", "kitab"), 1)
        self.assertEqual(total(self.api, RAM, "search_hi", "book"), 1)
        self.assertEqual(total(self.api, RAM, "search_hi", "दुकान"), 1)
        self.assertEqual(total(self.api, RAM, "search_hi", "shop"), 1)
        self.assertEqual(total(self.api, RAM, "search_hi", "गांव"), 1)

    def test_hinglish_and_digits_and_stemming(self):
        self.assertEqual(total(self.api, RAM, "search_hi", "100"), 2)
        self.assertEqual(total(self.api, RAM, "search_hi", "१००"), 2)
        self.assertEqual(total(self.api, RAM, "search_hi", "udhaar"), 1)
        self.assertEqual(total(self.api, RAM, "search_hi", "लड़का"), 1)
        self.assertEqual(total(self.api, RAM, "search_hi", "ladka"), 1)

    def test_multi_term_and_semantics(self):
        self.assertEqual(
            total(self.api, RAM, "search_hi", "qila maidan"), 1)
        self.assertEqual(
            total(self.api, RAM, "search_hi", "kitab dukaan"), 0)

    def test_wildcards_literal(self):
        self.assertEqual(total(self.api, RAM, "search_hi", "100%"), 1)
        self.assertEqual(total(self.api, RAM, "search_hi", "pakka_aata"), 1)
        self.assertEqual(total(self.api, RAM, "search_hi", "pakkaXaata"), 0)

    def test_validation(self):
        for bad in ("", "   ", " ".join(["shabd"] * 11), "x" * 1001):
            with self.assertRaises(ValidationError):
                total(self.api, RAM, "search_hi", bad)
        with self.assertRaises(ValidationError):
            total(self.api, RAM, "search_hi", 42)


class OwnerIsolation(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_member_never_sees_other_owner(self):
        for actor, owner in ((RAM, "2"), (SITA, "3")):
            res = self.api.list_rows(
                "samaan", actor,
                filters=[("name", "search_hi", "kitab")], limit=100)
            self.assertEqual(res["total"], 1)
            self.assertTrue(
                all(r["owner_id"] == owner for r in res["rows"]))
        self.assertEqual(total(self.api, ADMIN, "search_hi", "kitab"), 2)

    def test_hidden_column_still_unfilterable(self):
        with self.assertRaises(ValidationError):
            total(self.api, RAM, "search_hi", "chhupa", col="secret")
        self.assertEqual(
            total(self.api, ADMIN, "search_hi", "chhupa", col="secret"), 8)

    def test_private_table_denied(self):
        self.api.create_table("band", [Column("name", "text")], ADMIN)
        self.api.insert("band", {"name": "gupt kitab"}, ADMIN)
        with self.assertRaises(PermissionDenied):
            self.api.list_rows("band", RAM,
                               filters=[("name", "search_hi", "kitab")])

    def test_file_backed_reader_connections(self):
        # search_hi must work on pooled WAL readers too, not only
        # the writer connection (:memory: path above).
        with tempfile.TemporaryDirectory() as tmp:
            api = make_api(os.path.join(tmp, "x.db"))
            try:
                seed(api)
                self.assertEqual(
                    total(api, RAM, "search_hi", "किला"), 1)
                self.assertEqual(
                    total(api, RAM, "search_hi", "kitab"), 1)
            finally:
                api.close()


if __name__ == "__main__":
    unittest.main()
