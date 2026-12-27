"""Audit3 Mediums: CSV jail tab/pipe + retention scope (Task 125)."""
import tempfile, unittest
from pathlib import Path
from gharbase.app import GharBaseApp
from gharbase.storage import UploadJail

class CsvJailDelimiters(unittest.TestCase):
    def test_tab_pipe_formula_refused(self):
        for text in ("a\tb\nx\t=cmd\n", "a|b\nx|=cmd\n",
                     "a\tb\nx\t@cmd\n", "a|b\nx|+cmd\n"):
            self.assertTrue(UploadJail._csv_has_formula(text), text)
    def test_plain_numbers_allowed_all_delims(self):
        for text in ("a\tb\nx\t-5\n", "a|b\nx|+3.14\n"):
            self.assertFalse(UploadJail._csv_has_formula(text), text)

class RetentionScope(unittest.TestCase):
    def test_scheduled_run_never_prunes_manual_or_safety(self):
        with tempfile.TemporaryDirectory() as td:
            app = GharBaseApp(Path(td) / "data", host="127.0.0.1", port=0)
            try:
                for i in range(22):
                    (app.backups_dir /
                     f"gharbase-backup-20260101T0000{i:02d}.000000Z.zip"
                     ).write_bytes(b"x")
                (app.backups_dir /
                 "gharbase-backup-safety-20260101T000000.000000Z.zip"
                 ).write_bytes(b"x")
                app.run_scheduled_backup({"retention": 7})
                names = {p.name for p in app.backups_dir.glob("*.zip")}
                manual = [n for n in names if "scheduled" not in n
                          and "safety" not in n]
                self.assertEqual(len(manual), 22)
                self.assertTrue(any("safety" in n for n in names))
            finally:
                app.close()
    def test_safety_backup_prefix_and_manual_cap_excludes_it(self):
        with tempfile.TemporaryDirectory() as td:
            app = GharBaseApp(Path(td) / "data", host="127.0.0.1", port=0)
            try:
                info = app.create_backup_file(actor="test", safety=True)
                self.assertTrue(info["filename"].startswith(
                    "gharbase-backup-safety-"))
                for i in range(21):
                    (app.backups_dir /
                     f"gharbase-backup-20260102T0000{i:02d}.000000Z.zip"
                     ).write_bytes(b"x")
                app.create_backup_file(actor="test")
                self.assertTrue(
                    (app.backups_dir / info["filename"]).exists())
            finally:
                app.close()

if __name__ == "__main__":
    unittest.main()
