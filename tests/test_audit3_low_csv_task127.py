"""Task 127 tests: Audit3 Low L1-L7 (CSV / backup / docs).

L1 5,000-digit int crashed preview (HTTP 500) -> row error.
L2 encrypted restore left MFA challenges (+ OTP/config) -> scrubbed.
L3 ambiguous coercion (1,00 / 1 0 / + 5 / ISO week date) -> row error;
   documented Indian/western grouping + day-first dates still coerce.
L4 error rows are physical spreadsheet lines (blank/multiline counted).
L5 header/cell caps bound echo size, incl. unmapped cells.
L6 export formula neutralisation: form-feed / NBSP / pipe prefixes.
L7 stale CSV-export doc paragraph gone; MFA rollback stated in docs.

Fake data only.
    python3 -m unittest tests.test_audit3_low_csv_task127 -v
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import encrypted_backup as eb  # noqa: E402
from gharbase.backup import create_backup  # noqa: E402
from gharbase.csv_export import render_csv  # noqa: E402
from gharbase.csv_import import (  # noqa: E402
    MAX_HEADER_CHARS, CsvImportError, _CellError, coerce_cell,
    formula_safe_cell, parse_csv_bytes, preview_csv)

REPO = Path(__file__).resolve().parent.parent
COLUMNS = [
    {"name": "naam", "type": "text", "required": True, "unique": False,
     "writable": True, "hidden": False, "has_default": False},
    {"name": "rakam", "type": "int", "required": False, "unique": False,
     "writable": True, "hidden": False, "has_default": False},
]


class DigitCrashTest(unittest.TestCase):
    """L1: huge digit cells are row errors, never a crash."""

    def test_5000_digit_int_preview_row_error(self):
        data = ("naam,rakam\nbig," + "9" * 5000 + "\nchhota,50\n").encode()
        plan = preview_csv(data, COLUMNS)  # must not raise
        self.assertEqual(plan["valid_count"], 1)
        self.assertEqual(plan["error_count"], 1)
        self.assertEqual(plan["errors"][0]["row"], 2)
        # Echo is truncated, not the whole 5,000 digits (L5 too).
        self.assertLess(len(plan["errors"][0]["message_en"]), 200)
        self.assertLessEqual(len(plan["errors"][0]["value"]), 50)

    def test_huge_numbers_coerce_as_cell_error(self):
        for col_type, raw in (("int", "9" * 5000),
                              ("int", "-" + "9" * 5000),
                              ("int", "9" * 20),  # > int64
                              ("real", "9" * 5000),
                              ("real", "1e" + "9" * 100)):
            with self.assertRaises(_CellError, msg=(col_type, raw[:20])):
                coerce_cell(col_type, raw, "rakam")
        # Leading zeros do not count as significant digits.
        self.assertEqual(coerce_cell("int", "0" * 5000 + "7", "r"), 7)
        self.assertEqual(
            coerce_cell("int", "9223372036854775807", "r"),
            9223372036854775807)


class CoercionAmbiguityTest(unittest.TestCase):
    """L3: ambiguous shapes refused; documented shapes still work."""

    def test_ambiguous_numbers_refused(self):
        for col_type, raw in (("int", "1,00"), ("real", "1,00"),
                              ("int", "12,34"), ("int", "1 0"),
                              ("int", "1 00"), ("int", "+ 5"),
                              ("int", "- 5"), ("real", "1,00.50"),
                              ("int", "1,0000"), ("int", "1234,567"),
                              ("int", "1,00,00"), ("real", "1 0.5")):
            with self.assertRaises(_CellError, msg=(col_type, raw)):
                coerce_cell(col_type, raw, "rakam")

    def test_valid_grouping_still_coerces(self):
        cases = (("int", "१,००,०००", 100000),   # Indian, Devanagari
                 ("int", "1,00,000", 100000),      # Indian
                 ("int", "10,00,000", 1000000),
                 ("int", "100,000", 100000),       # western
                 ("int", "1,000,000", 1000000),
                 ("int", "1 00 000", 100000),      # space Indian
                 ("int", "1 000 000", 1000000),    # space western
                 ("int", "-1,00,000", -100000),
                 ("int", "1,000", 1000),
                 ("real", "1,000.50", 1000.50),
                 ("real", "1,00,000.50", 100000.50),
                 ("real", "१२.५", 12.5),
                 ("int", "-50", -50))
        for col_type, raw, expected in cases:
            self.assertEqual(coerce_cell(col_type, raw, "rakam"),
                             expected, msg=(col_type, raw))

    def test_datetime_whitelist(self):
        for raw in ("2026-W01-1", "20261227", "2026-13-01",
                    "2026-02-30", "12/27/2026"):
            with self.assertRaises(_CellError, msg=raw):
                coerce_cell("datetime", raw, "d")
        self.assertEqual(coerce_cell("datetime", "01/02/2026", "d"),
                         "2026-02-01T00:00:00")  # day-first, documented
        self.assertEqual(coerce_cell("datetime", "2026-12-27", "d"),
                         "2026-12-27T00:00:00")
        self.assertEqual(
            coerce_cell("datetime", "2026-12-27T10:30:00", "d"),
            "2026-12-27T10:30:00")
        self.assertEqual(
            coerce_cell("datetime", "2026-12-27 10:30", "d"),
            "2026-12-27T10:30:00")
        self.assertEqual(
            coerce_cell("datetime", "2026-12-27T10:30:00+05:30", "d"),
            "2026-12-27T05:00:00")  # offset normalised to UTC


class PhysicalRowNumberTest(unittest.TestCase):
    """L4: blank lines and multiline cells count as lines."""

    def test_leading_blanks_and_multiline(self):
        data = ('\n\nnaam,rakam\n"do\nline",5\nbad,galat\n'
                ).encode("utf-8")
        plan = preview_csv(data, COLUMNS)
        self.assertEqual(plan["valid_count"], 1)
        # Header line 3, multiline row lines 4-5, bad row line 6.
        self.assertEqual([e["row"] for e in plan["errors"]], [6])

    def test_shape_error_physical_line(self):
        parsed = parse_csv_bytes(b"\nnaam,rakam\nsirf-ek\n")
        self.assertEqual(parsed["shape_errors"][0]["row"], 3)

    def test_normal_file_unchanged(self):
        parsed = parse_csv_bytes("naam,rakam\nकिताब,100\n\nचाय,50\n"
                                 .encode("utf-8"))
        self.assertEqual([ln for ln, _ in parsed["rows"]], [2, 4])
        self.assertEqual(parsed["skipped_empty_rows"], 1)


class EchoCapTest(unittest.TestCase):
    """L5: header/cell caps bound the preview response."""

    def test_huge_header_refused_without_echo(self):
        data = ("x" * 100_000 + ",rakam\na,1\n").encode()
        with self.assertRaises(CsvImportError) as ctx:
            preview_csv(data, COLUMNS)
        self.assertEqual(ctx.exception.code, "csv_bad_header")
        self.assertLess(len(ctx.exception.message_en), 300)
        self.assertNotIn("x" * 100, ctx.exception.message_en)

    def test_header_at_cap_ok_over_cap_refused(self):
        ok = ("h" * MAX_HEADER_CHARS + "\nx\n").encode()
        self.assertEqual(len(parse_csv_bytes(ok)["headers"][0]),
                         MAX_HEADER_CHARS)
        over = ("h" * (MAX_HEADER_CHARS + 1) + "\nx\n").encode()
        with self.assertRaises(CsvImportError):
            parse_csv_bytes(over)

    def test_unmapped_huge_cell_is_row_error_bounded_echo(self):
        data = ("naam,extra\nok," + "y" * 20_000 + "\n").encode()
        plan = preview_csv(data, COLUMNS)
        self.assertEqual(plan["valid_count"], 0)
        self.assertEqual(plan["error_count"], 1)
        error = plan["errors"][0]
        self.assertEqual(error["row"], 2)
        self.assertLessEqual(len(error["value"]), 50)
        self.assertLess(len(json.dumps(plan, default=str)), 5000)

    def test_warning_message_truncates_header(self):
        header = "z" * MAX_HEADER_CHARS
        plan = preview_csv(f"naam,{header}\nx,y\n".encode(), COLUMNS)
        warning = plan["warnings"][0]
        self.assertLess(len(warning["message_en"]), 300)
        self.assertNotIn(header, warning["message_en"])


class FormulaPrefixTest(unittest.TestCase):
    """L6: form-feed / NBSP / pipe prefixes neutralised on export."""

    def test_prefixes(self):
        for raw in ("\x0c=cmd", "\u00a0=cmd", "|cmd", "\x0b" + "@cmd",
                    "\ufeff" + "=cmd", "\x01=cmd", "\r\n=cmd",
                    "\u00a0+cmd", "\x0c-cmd"):
            self.assertEqual(formula_safe_cell(raw), "'" + raw,
                             msg=repr(raw))
        # Audit35 data-L4 superseded pin: a tab in the
        # lead junk is a delimiter under tab-separator
        # parsing, so the marker now sits after the tab
        # (" \t'=cmd") -- the old cell-lead marker left
        # the tab-split segment live.
        self.assertEqual(formula_safe_cell(" \t=cmd"),
                         " \t'=cmd")
        self.assertEqual(formula_safe_cell("|=cmd"),
                         "'|'=cmd")

    def test_real_numbers_stay_numbers(self):
        self.assertEqual(formula_safe_cell(-50), "-50")
        self.assertEqual(formula_safe_cell("-50"), "-50")
        self.assertEqual(formula_safe_cell("+50"), "+50")
        self.assertEqual(formula_safe_cell("मोहल्ला चाय"), "मोहल्ला चाय")
        self.assertEqual(formula_safe_cell("a|b"), "a|b")

    def test_render_csv_body_neutralised(self):
        body = render_csv(["naam"], [{"naam": "\x0c=cmd"},
                                     {"naam": "|cmd"}])["body"]
        self.assertIn(b"'\x0c=cmd", body)
        self.assertIn(b"'|cmd", body)


@unittest.skipUnless(eb.libsodium_status()["available"],
                     "libsodium not present on this machine")
class EncryptedRestoreScrubTest(unittest.TestCase):
    """L2: encrypted restore clears MFA challenges + OTP/config."""

    def test_secrets_archive_scrubbed_on_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            (data / "outbox").mkdir(parents=True)
            (data / "outbox" / "123-abc.eml").write_text(
                "code 123456", encoding="utf-8")
            (data / "email.db").write_bytes(b"fake-otp-db")
            (data / "config.json").write_text(
                '{"secret": "purana"}', encoding="utf-8")
            db = data / "gharbase.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
            conn.execute("INSERT INTO items VALUES (1)")
            for table in ("sessions", "setup_tokens", "mfa_challenges"):
                conn.execute(f"CREATE TABLE {table} (id INTEGER)")
                conn.execute(f"INSERT INTO {table} VALUES (1)")
            conn.commit()
            conn.close()

            plain = root / "plain.zip"
            # include_secrets: the dangerous archive L2 is about.
            create_backup(data, db, plain, include_secrets=True)
            enc = root / "backup.gbenc"
            eb.encrypt_backup_file(plain, enc, "sahi-password-123")
            dest = root / "restored"
            report = eb.restore_encrypted_backup(
                enc, dest, "sahi-password-123")

            conn = sqlite3.connect(dest / "gharbase.db")
            try:
                for table in ("sessions", "setup_tokens",
                              "mfa_challenges"):
                    count = conn.execute(
                        f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                    self.assertEqual(count, 0, msg=table)
                self.assertEqual(
                    conn.execute("SELECT COUNT(*) FROM items")
                    .fetchone()[0], 1)
            finally:
                conn.close()
            for gone in ("email.db", "outbox", "config.json"):
                self.assertFalse((dest / gone).exists(), msg=gone)
            self.assertTrue(report["mfa_challenges_cleared"])
            # Merge v13 (Audit3 H1): outbox/email.db never enter
            # the archive at all now. Audit6 M2 (Task 229):
            # config.json is ignored at restore, never written,
            # so the post-restore scrub has nothing to remove.
            self.assertNotIn("config.json",
                             report["secret_entries_removed"])


class DocsTest(unittest.TestCase):
    """L7: no stale export paragraph; MFA rollback stated."""

    def test_csv_doc_not_stale(self):
        text = (REPO / "docs/hi/20-csv-import.md").read_text("utf-8")
        self.assertNotIn("CSV download जब आएगा", text)
        self.assertNotIn("अभी table export JSON देता है", text)
        self.assertIn("export.csv", text)

    def test_backup_doc_states_mfa_rollback(self):
        text = (REPO / "docs/hi/06-backup-restore.md").read_text("utf-8")
        # Task 123/144 truth: enrolment rolls back, codes do not
        # survive -- the old "used code works again" claim is gone.
        self.assertIn("MFA enrolment backup के समय का हो जाता है", text)
        self.assertIn("सारे recovery codes restore पर बंद", text)
        self.assertNotIn("फिर काम कर सकता है", text)
        self.assertIn("recovery code", text)
        self.assertIn("TOTP", text)


if __name__ == "__main__":
    unittest.main()
