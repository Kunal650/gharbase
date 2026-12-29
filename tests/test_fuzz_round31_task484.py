"""Fuzz round 31 (Task 484): encrypted-backup absurd paths,
preview PDF object helpers, app dict sanitise cap, jobs result
screen depth, realtime expansion cap, storage style/srcset scan."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from gharbase.app import _dict_int, _dict_text, _key_info_dict  # noqa: E402
from gharbase.encrypted_backup import (  # noqa: E402
    EncryptedBackupError, create_encrypted_backup,
    restore_encrypted_backup, verify_encrypted_backup)
from gharbase.jobs import (  # noqa: E402
    _screen_job_result, _scrub_result_string)
from gharbase.preview import (  # noqa: E402
    PDF_SCAN_CAP, _pdf_info_string, _pdf_object_body,
    _pdf_objects_scope, _pdf_trailer_ref)
from gharbase.realtime import _payload_expansion_exceeds  # noqa: E402
from gharbase.storage import (  # noqa: E402
    _css_unescape_for_scan, _srcset_value_has_active,
    _style_value_has_active)

ABSURD = [None, 123, True, 1.5, b"x", [], {}, "\ud800",
          "x" * 100000, ""]


class EncBackupAbsurdPathsTest(unittest.TestCase):
    def test_absurd_paths_typed_bounded(self):
        for path in ABSURD:
            for call in (
                    lambda p=path: verify_encrypted_backup(
                        p, "MeriKitab#2026x"),
                    lambda p=path: restore_encrypted_backup(
                        p, "/tmp/gb-fuzz-dest", "MeriKitab#2026x"),
                    lambda p=path: restore_encrypted_backup(
                        "/nonexistent/x.ghb", p, "MeriKitab#2026x"),
                    lambda p=path: create_encrypted_backup(
                        p, p, p, "MeriKitab#2026x")):
                with self.assertRaises(EncryptedBackupError) as ctx:
                    call()
                str(ctx.exception).encode("utf-8")
                self.assertLessEqual(len(str(ctx.exception)), 512)

    def test_absurd_password_typed_before_temp(self):
        for pw in (None, 123, b"x" * 20, "\ud800" * 20,
                   "x" * 100000, "short"):
            with self.assertRaises(EncryptedBackupError) as ctx:
                verify_encrypted_backup("/nonexistent/x.ghb", pw)
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 512)


class PreviewPdfObjectHelpersTest(unittest.TestCase):
    DOC = (b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj "
           b"2 0 obj << /Count 3 >> endobj "
           b"trailer << /Root 1 0 R /Info 3 0 R >> "
           b"3 0 obj << /Title (Kitab) /Author (A) >> endobj")

    def test_legit(self):
        self.assertEqual(_pdf_trailer_ref(self.DOC, b"Root"),
                         (b"1", b"0"))
        self.assertEqual(_pdf_info_string(self.DOC, b"Title"),
                         "Kitab")
        self.assertIn(b"/Count 3",
                      _pdf_object_body(self.DOC, b"2", b"0"))

    def test_absurd_and_regex_keys(self):
        for value in (None, 123, True, "x", [], {}, b".*",
                      b"9" * 100000):
            self.assertIsNone(_pdf_trailer_ref(value, b"Root"))
            self.assertIsNone(_pdf_trailer_ref(self.DOC, value))
            self.assertIsNone(_pdf_info_string(value, b"Title"))
            self.assertIsNone(_pdf_info_string(self.DOC, value))
            self.assertIsNone(_pdf_object_body(value, b"1", b"0"))
            self.assertIsNone(_pdf_object_body(self.DOC, value, b"0"))
            self.assertEqual(_pdf_objects_scope(value), b"")

    def test_scope_bounded(self):
        big = _pdf_objects_scope(b"1 0 obj " + b"x" * 1000000)
        self.assertLessEqual(len(big), PDF_SCAN_CAP + 1024)


class AppDictSanitiseCapTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_dict_text("kitab"), "kitab")
        self.assertEqual(_dict_int("42"), "42")
        self.assertEqual(_dict_int(42), 42)

    def test_absurd_cap_refused(self):
        for cap in (None, "x", b"x", [], {}, "\ud800",
                    float("nan"), True, -1, 10 ** 400):
            self.assertIsNone(_dict_text("kitab", cap))
            self.assertIsNone(_dict_int("42", cap))
            self.assertIsNone(_dict_int(42, cap))

    def test_evil_scopes_sanitised(self):
        class EvilList(list):
            def __getitem__(self, item):
                raise RuntimeError("boom")

        class Info:
            id = "a" * 32
            owner_id = 2
            name = "k"
            prefix = "gb"
            scopes = EvilList(["read"])

        info = _key_info_dict(Info())
        self.assertEqual(info["scopes"], [])
        self.assertEqual(info["id"], "a" * 32)


class JobsResultScreenDepthTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(
            _screen_job_result({"pass" + "word": "hunter2", "ok": 1}),
            {"pass" + "word": "[REDACTED]", "ok": 1})

    def test_absurd_depth_redacts(self):
        deep = 1
        for _ in range(300):
            deep = [deep]
        for depth in (None, "x", b"x", [], {}, "\ud800",
                      float("nan"), True, -10000, 10 ** 400):
            self.assertLessEqual(
                len(repr(_screen_job_result(deep, depth))), 4096)

    def test_poisoned_keys_dropped(self):
        poisoned = _screen_job_result(
            {"\ud800": 1, 123: 2, (1, 2): 3, "ok": 4})
        self.assertEqual(poisoned, {"ok": 4})

    def test_absurd_scrub(self):
        for value in (None, 123, True, b"x", [], {}):
            out = _scrub_result_string(value)
            self.assertIsInstance(out, str)
            out.encode("utf-8")


class RealtimeExpansionCapTest(unittest.TestCase):
    def test_legit(self):
        self.assertFalse(_payload_expansion_exceeds({"a": 1}, 65536))
        self.assertTrue(
            _payload_expansion_exceeds("x" * 70000, 65536))

    def test_absurd_cap_fails_closed(self):
        for cap in (None, "x", b"x", [], {}, "\ud800",
                    float("nan"), True, -1, 0):
            self.assertTrue(_payload_expansion_exceeds({"a": 1}, cap))


class StorageStyleSrcsetScanTest(unittest.TestCase):
    def test_legit(self):
        self.assertTrue(_style_value_has_active(r"url(\6a avascript:x)"))
        self.assertFalse(_style_value_has_active(
            "url(https://example.com/x.png)"))
        self.assertTrue(_srcset_value_has_active("javascript:x 1x"))
        self.assertFalse(_srcset_value_has_active(
            "data:image/png;base64,AAAA 1x"))

    def test_absurd_fail_closed(self):
        for value in (None, 123, True, 1.5, b"x", [], {}):
            self.assertTrue(_style_value_has_active(value))
            self.assertTrue(_srcset_value_has_active(value))
            out = _css_unescape_for_scan(value)
            self.assertIsInstance(out, str)
            out.encode("utf-8")


if __name__ == "__main__":
    unittest.main()
