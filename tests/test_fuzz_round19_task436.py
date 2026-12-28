"""Fuzz round 19 (Wave 58, Task 436): totp code normalize,
preview archive/text, webhook retry-after, api-key scope/hash,
app disk-full chain, realtime cap/name. Absurd shapes refuse
typed or fail closed; legit shapes keep working."""
import errno
import io
import sqlite3
import unittest
import zipfile

from gharbase.api_keys import (Actor, ApiKeyService,
                              InvalidApiKey, _has_admin_scope,
                              _hash_key)
from gharbase.app import is_disk_full_error
from gharbase.preview import (_archive_preview, _csv_preview,
                              _jpeg_orientation, _text_preview)
from gharbase.realtime import RealtimeError, _validate_cap
from gharbase.totp import _normalize_code
from gharbase.webhooks import _parse_retry_after, _valid_cap


class TestTotpCodeNormalize(unittest.TestCase):
    def test_legit_and_absurd_digits(self):
        self.assertEqual(_normalize_code("123 456", 6), "123456")
        self.assertEqual(_normalize_code("123-456", 6), "123456")
        for code, digits in (("1", True), ("123456", 6.0),
                             ("123456", "6"), ("123456", None),
                             ("1" * 100000, 100000), (None, 6),
                             (123456, 6), ("१२३४५६", 6)):
            self.assertIsNone(_normalize_code(code, digits))


class TestPreviewArchiveText(unittest.TestCase):
    def test_orientation_absurd(self):
        for head in (None, 123, "Exif", b"junk"):
            self.assertIsNone(_jpeg_orientation(head))

    def test_archive_absurd_and_legit(self):
        for ext in (None, 123, b".zip", "\ud800", "." * 10000):
            out = _archive_preview(io.BytesIO(b"junk"), ext)
            self.assertIsNone(out["entry_count"])
            out["format"].encode("utf-8")
            self.assertLessEqual(len(out["format"]), 32)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("kitab.txt", "namaste")
        buf.seek(0)
        out = _archive_preview(buf, ".zip")
        self.assertEqual(out["format"], "zip")
        self.assertEqual(out["entry_count"], 1)

    def test_text_absurd_and_legit(self):
        self.assertEqual(
            _text_preview(io.BytesIO(b"kitab"), 5)["text"], "kitab")
        for handle, size in ((None, 1), (io.StringIO("hi"), 2),
                             (io.BytesIO(b"hi"), "x"),
                             (io.BytesIO(b"hi"), float("nan")),
                             (io.BytesIO(b"hi"), True)):
            for fn in (_text_preview, _csv_preview):
                h = io.BytesIO(b"hi") if isinstance(
                    handle, io.BytesIO) else handle
                out = fn(h, size)
                self.assertIsInstance(out["text"], str)
                out["text"].encode("utf-8")


class TestWebhookRetryAfter(unittest.TestCase):
    def test_clamp_and_absurd(self):
        self.assertEqual(_parse_retry_after("30", 0), 30.0)
        self.assertEqual(_parse_retry_after(10 ** 400, 0), 3600.0)
        self.assertEqual(_parse_retry_after(-(10 ** 400), 0), 0.0)
        for raw, now in ((float("inf"), 0), (float("nan"), 0),
                         (None, 0), (True, 0), ([], 0),
                         ("Wed, 01 Jan 2031 00:00:00 GMT", "x"),
                         ("Wed, 01 Jan 2031 00:00:00 GMT",
                          float("nan"))):
            self.assertIsNone(_parse_retry_after(raw, now))
        self.assertTrue(_valid_cap(10000))
        self.assertFalse(_valid_cap(10001))
        self.assertFalse(_valid_cap(True))


class TestApiKeyScopeHash(unittest.TestCase):
    def test_scope_absurd_not_admin(self):
        self.assertTrue(_has_admin_scope(("admin:users",)))
        self.assertFalse(_has_admin_scope(("read:notes",)))
        for scopes in (None, "admin:users", [123], [b"admin:x"],
                       123, ("read:x", None), ["x"] * 10000):
            self.assertFalse(_has_admin_scope(scopes))

    def test_verify_overlong_key_generic_refusal(self):
        service = ApiKeyService(":memory:")
        try:
            created = service.create_key(
                Actor("1", is_admin=True), "fuzz", ["read:notes"])
            self.assertEqual(
                service.verify(created.raw_key).id, created.info.id)
            with self.assertRaises(InvalidApiKey):
                service.verify("x" * 100000)
        finally:
            service.close()

    def test_hash_absurd_refuses(self):
        self.assertEqual(len(_hash_key("gb_live_abc.secret")), 64)
        for raw in (None, 123, b"x", "x" * 100000):
            with self.assertRaises(ValueError):
                _hash_key(raw)


class TestAppDiskFullChain(unittest.TestCase):
    def test_verdicts(self):
        self.assertTrue(is_disk_full_error(
            OSError(errno.ENOSPC, "full")))
        self.assertTrue(is_disk_full_error(
            sqlite3.OperationalError("database or disk is full")))
        wrapped = RuntimeError("wrap")
        wrapped.__cause__ = OSError(errno.EDQUOT, "quota")
        self.assertTrue(is_disk_full_error(wrapped))
        self.assertFalse(is_disk_full_error(ValueError("plain")))
        self.assertFalse(is_disk_full_error(None))
        self.assertFalse(is_disk_full_error("disk is full"))

    def test_cycle_and_deep_chain(self):
        a, b = ValueError("a"), ValueError("b")
        a.__cause__ = b
        b.__cause__ = a
        self.assertFalse(is_disk_full_error(a))
        head = cur = ValueError("0")
        for i in range(3000):
            nxt = ValueError(str(i))
            cur.__cause__ = nxt
            cur = nxt
        self.assertFalse(is_disk_full_error(head))


class TestRealtimeCapName(unittest.TestCase):
    def test_cap_bounds_and_error_shape(self):
        self.assertEqual(_validate_cap("max_queue", 100), 100)
        for name, value in (("max_queue", 0), ("max_queue", 10 ** 30),
                            (None, 0), ("\ud800", 0),
                            ("x" * 100000, 0), ("max_queue", True),
                            ("max_queue", float("nan"))):
            with self.assertRaises(RealtimeError) as ctx:
                _validate_cap(name, value)
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 512)


if __name__ == "__main__":
    unittest.main()
