"""Task 519: Audit21 data Lows (L1-L4) regression pins.

L1 CSV preview JSON cell walk refuses the table API's forbidden
   Cc controls (escaped, in keys/values, nested), so preview
   blesses exactly what import accepts. Tab/CR/LF/FF and a
   literal backslash-u0001 string stay allowed.
L2 CSV datetime coercion keeps fractional seconds at
   microseconds precision; whole-second shapes are unchanged.
L3 search_hi nukta fold covers precomposed U+0929/U+0931/
   U+0934, both directions; exact search is unchanged.
L4 Zip inner dangerous extensions, next set (installers,
   config/credential carriers, themepack), and every dotted
   suffix is judged (x.so.1 / x.php.123 / x.html.bak refuse);
   ordinary dotted names stay stored.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit21_data_lows_task519 -v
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

from gharbase.csv_import import _CellError, coerce_cell, preview_csv
from gharbase.hindi_search import fold_text
from gharbase.storage import UnsafeArchiveError, UploadJail
from gharbase.table_api import (
    Actor, Column, TableAPI, ValidationError as TableValidationError)

ADMIN = Actor("1", "admin")
MEMBER = Actor("2", "member")


def columns(col_type):
    return [{"name": "data", "type": col_type, "required": True,
             "unique": False, "writable": True, "hidden": False,
             "has_default": False}]


def csv_of(cell):
    return ('data\n"' + cell.replace('"', '""') + '"\n').encode()


class TestL1CsvJsonControls(unittest.TestCase):
    def test_forbidden_controls_refused_in_keys_and_values(self):
        for escape in ("0000", "0001", "0008", "000b", "000e",
                       "001f", "007f", "0085", "009f"):
            for cell in ('{"x":"\\u%s"}' % escape,
                         '{"\\u%s":1}' % escape,
                         '[{"a":["\\u%s"]}]' % escape,
                         '"\\u%s"' % escape):
                with self.subTest(cell=cell):
                    with self.assertRaises(_CellError):
                        coerce_cell("json", cell, "data")

    def test_preview_reports_row_error_not_valid(self):
        for escape in ("0000", "0001", "007f"):
            with self.subTest(escape=escape):
                plan = preview_csv(
                    csv_of('{"x":"\\u%s"}' % escape),
                    columns("json"))
                self.assertEqual(plan["valid_count"], 0)
                self.assertEqual(plan["error_count"], 1)

    def test_allowed_controls_and_literal_escape_stay_valid(self):
        # Tab/CR/LF/FF are the table API's allowed Cc controls.
        self.assertEqual(
            coerce_cell("json", r'{"x":"a\tb\rc\nd\fe"}', "data"),
            {"x": "a\tb\rc\nd\fe"})
        # A literal backslash-u0001 six-character string is data.
        self.assertEqual(
            coerce_cell("json", r'{"x":"\\u0001"}', "data"),
            {"x": r"\u0001"})
        self.assertEqual(
            coerce_cell("json", '{"x":[1,{"y":"ok"}]}', "data"),
            {"x": [1, {"y": "ok"}]})
        plan = preview_csv(csv_of(r'{"x":"a\tb"}'), columns("json"))
        self.assertEqual(plan["valid_count"], 1)
        self.assertEqual(plan["error_count"], 0)

    def test_table_insert_parity(self):
        api = TableAPI(":memory:")
        try:
            api.create_table(
                "t", [Column("data", "json", required=True)], ADMIN)
            with self.assertRaises(TableValidationError):
                api.insert("t", {"data": {"x": "\x01"}}, ADMIN)
            api.insert("t", {"data": {"x": "a\tb"}}, ADMIN)
            rows = api.list_rows("t", ADMIN, limit=10)["rows"]
            self.assertEqual(rows[0]["data"], {"x": "a\tb"})
        finally:
            api.close()


class TestL2CsvDatetimeFraction(unittest.TestCase):
    def test_fraction_kept_at_microseconds_precision(self):
        self.assertEqual(
            coerce_cell(
                "datetime", "2026-01-01T10:00:00.123456+05:30",
                "data"),
            "2026-01-01T04:30:00.123456")
        self.assertEqual(
            coerce_cell(
                "datetime", "2026-01-01T10:00:00.123+05:30",
                "data"),
            "2026-01-01T04:30:00.123000")
        self.assertEqual(
            coerce_cell(
                "datetime", "2026-01-01T10:00:00.000001Z", "data"),
            "2026-01-01T10:00:00.000001")

    def test_whole_second_shapes_unchanged(self):
        self.assertEqual(
            coerce_cell("datetime", "2026-01-01T10:00:00", "data"),
            "2026-01-01T10:00:00")
        self.assertEqual(
            coerce_cell("datetime", "27/12/2026", "data"),
            "2026-12-27T00:00:00")

    def test_preview_and_import_keep_the_fraction(self):
        plan = preview_csv(
            csv_of("2026-01-01T10:00:00.123456+05:30"),
            columns("datetime"))
        self.assertEqual(plan["valid_count"], 1)
        self.assertEqual(plan["error_count"], 0)
        coerced = plan["valid_rows"][0][1]["data"]
        self.assertEqual(coerced, "2026-01-01T04:30:00.123456")
        api = TableAPI(":memory:")
        try:
            api.create_table(
                "t", [Column("data", "datetime", required=True)],
                ADMIN)
            api.insert("t", {"data": coerced}, ADMIN)
            rows = api.list_rows("t", ADMIN, limit=10)["rows"]
            self.assertEqual(
                rows[0]["data"],
                "2026-01-01T04:30:00.123456+00:00")
        finally:
            api.close()


class TestL3NuktaFoldPrecomposed(unittest.TestCase):
    def test_fold_covers_0929_0931_0934(self):
        self.assertEqual(fold_text("ऩगर"), "नगर")   # U+0929
        self.assertEqual(fold_text("नगर"), "नगर")
        self.assertEqual(fold_text("न\u093cगर"), "नगर")
        self.assertEqual(fold_text("ऱाम"), "राम")   # U+0931
        self.assertEqual(fold_text("राम"), "राम")
        self.assertEqual(fold_text("र\u093cाम"), "राम")
        self.assertEqual(fold_text("ऴ"), "ळ")       # U+0934
        self.assertEqual(fold_text("ळ"), "ळ")
        self.assertEqual(fold_text("ळ\u093c"), "ळ")
        # Previously covered letters still fold.
        self.assertEqual(fold_text("क़िला"), "किला")

    def test_search_hi_both_ways_exact_unchanged(self):
        api = TableAPI(":memory:")
        try:
            api.create_table(
                "samaan", [Column("name", "text", required=True)],
                ADMIN)
            api.set_permissions(
                "samaan", ADMIN, read_rule="member",
                write_rule="member")
            for name in ("ऩगर", "नगर", "ऱाम", "राम", "ऴ", "ळ"):
                api.insert("samaan", {"name": name}, MEMBER)

            def total(op, value):
                return api.list_rows(
                    "samaan", MEMBER,
                    filters=[("name", op, value)],
                    limit=100)["total"]

            for term in ("नगर", "ऩगर", "न\u093cगर"):
                self.assertEqual(total("search_hi", term), 2, term)
            for term in ("राम", "ऱाम", "र\u093cाम"):
                self.assertEqual(total("search_hi", term), 2, term)
            for term in ("ळ", "ऴ"):
                self.assertEqual(total("search_hi", term), 2, term)
            # Exact operators keep the nukta distinction.
            self.assertEqual(total("contains", "नगर"), 1)
            self.assertEqual(total("contains", "ऩगर"), 1)
            self.assertEqual(total("contains", "राम"), 1)
            self.assertEqual(total("contains", "ऱाम"), 1)
        finally:
            api.close()


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


class TestL4ZipInnerExtensions(unittest.TestCase):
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

    def test_next_set_refused(self):
        for ext in ("vsix", "whl", "gem", "nupkg", "egg", "snap",
                    "flatpak", "msixbundle", "ovpn", "pfx",
                    "themepack"):
            with self.subTest(ext=ext):
                self.assertRefused(f"x.{ext}")
                self.assertRefused(f"folder/X.{ext.upper()}")

    def test_double_extension_and_versioned_shapes_refused(self):
        for name in ("x.so.1", "x.php.123", "x.html.bak",
                     "x.so.1.2", "folder/X.PHP.123", "x.dll.bak",
                     "x.vsix.bak", "x.zip.txt", "x.html.txt",
                     # Already refused before this fix (last
                     # suffix); pinned so it stays refused.
                     "archive.tar.gz", "x.tar.bz2"):
            with self.subTest(name=name):
                self.assertRefused(name)

    def test_legit_dotted_entries_stored(self):
        self.assertStored(zip_of([
            ("notes.txt", b"hello"),
            ("notes.v2.txt", b"hello"),
            ("data.backup.csv", b"a,b\n1,2\n"),
            ("report.2026.json", b'{"a": 1}'),
            ("folder/my.photo.notes.txt", b"hello"),
            ("version.1.2.txt", b"hello"),
            # Audit23 data-L1: .bak is now a refused dump/backup
            # suffix, so the legit dotted neighbour is .backup.txt.
            ("file.backup.txt", b"hello"),
            ("README", b"hello"),
            (".gitignore", b"hello"),
        ]))


if __name__ == "__main__":
    unittest.main()
