"""Tests for the GharBase upload jail (Task 30: M2/M3 fixes).

The original Task 13 suite is kept intact; TestConcurrentUploadsM2 and
TestExtractQuotaM3 cover the audit fixes (lock not held across upload
streaming with exact quota under races; extraction quota'd, capped,
TTL-cleaned, repeat extraction bounded).

Run from this directory:  python3 -m unittest test_storage -v
"""

import io
import os
import re
import stat
import struct
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

from gharbase.storage import (
    NotFoundError,
    QuotaExceededError,
    StorageError,
    UnsafeArchiveError,
    UploadJail,
    ValidationError,
)

# Minimal magic-valid samples (signature + filler). The jail verifies
# magic bytes, it does not fully decode images -- see README limits.
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 64
GIF = b"GIF89a" + b"\x00" * 64
WEBP = b"RIFF" + b"\x40\x00\x00\x00" + b"WEBP" + b"\x00" * 32
PDF = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
TEXT = "नमस्ते दुनिया\nyeh ek test file hai\n".encode("utf-8")
HTML = b"<!DOCTYPE html><html><script>alert(1)</script></html>"
SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
SCRIPT = b"#!/bin/sh\nrm -rf /\n"


def make_zip(entries: dict[str, bytes], **kwargs) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _wait_reservation(jail, predicate, timeout=30):
    """Task 163: poll reservation state until ``predicate`` holds.

    Replaces fixed sleeps that guessed an upload had reserved /
    queued; scheduling on loaded CI decides that, not the clock.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with jail._lock:
            if predicate(list(jail._reservations.values())):
                return True
        time.sleep(0.01)
    return False


class JailTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.jail = UploadJail(self.root / "jail")

    def tearDown(self):
        self.jail.close()
        self._tmp.cleanup()


class TestValidUploads(JailTestCase):
    def test_png_upload_passes_with_server_generated_name(self):
        record = self.jail.store("owner-a", "meri photo.png", PNG)
        self.assertRegex(record.id, r"^[0-9a-f]{32}$")
        self.assertEqual(record.content_type, "image/png")
        self.assertEqual(record.size, len(PNG))
        self.assertEqual(self.jail.read_bytes("owner-a", record.id), PNG)
        info = self.jail.serving_info("owner-a", record.id)
        # Stored under a server-generated name inside the jail, never
        # under the user's filename.
        self.assertEqual(info.path.name, record.id + ".png")
        self.assertTrue(info.path.is_relative_to((self.root / "jail").resolve()))
        self.assertNotIn("meri", str(info.path))

    def test_text_upload_passes_hindi_utf8(self):
        record = self.jail.store("owner-a", "notes.txt", TEXT)
        self.assertEqual(self.jail.read_bytes("owner-a", record.id), TEXT)

    def test_other_image_and_pdf_types_pass(self):
        for name, data in (
            ("a.jpg", JPEG), ("a.jpeg", JPEG), ("a.gif", GIF),
            ("a.webp", WEBP), ("bill.pdf", PDF),
        ):
            with self.subTest(name=name):
                record = self.jail.store("owner-a", name, data)
                self.assertEqual(self.jail.read_bytes("owner-a", record.id), data)

    def test_stream_upload_passes(self):
        record = self.jail.store("owner-a", "stream.png", io.BytesIO(PNG))
        self.assertEqual(record.size, len(PNG))

    def test_uppercase_extension_and_double_extension_neutralised(self):
        record = self.jail.store("owner-a", "shell.php.PNG", PNG)
        info = self.jail.serving_info("owner-a", record.id)
        self.assertEqual(info.path.suffix, ".png")
        self.assertEqual(info.headers["Content-Type"], "image/png")

    def test_minimal_docx_passes(self):
        docx = make_zip({
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<w:document/>",
        })
        record = self.jail.store("owner-a", "letter.docx", docx)
        self.assertIn("wordprocessingml", record.content_type)


class TestRejectedUploads(JailTestCase):
    def test_renamed_script_rejected(self):
        for name in ("evil.png", "evil.txt", "evil.pdf"):
            with self.subTest(name=name):
                with self.assertRaises(ValidationError):
                    self.jail.store("owner-a", name, SCRIPT)

    def test_html_rejected_by_extension_and_when_renamed(self):
        for name in ("evil.html", "evil.htm", "evil.txt", "evil.png", "evil.csv"):
            with self.subTest(name=name):
                with self.assertRaises(ValidationError):
                    self.jail.store("owner-a", name, HTML)

    def test_svg_rejected_by_extension_and_when_renamed(self):
        for name in ("evil.svg", "evil.png", "evil.txt"):
            with self.subTest(name=name):
                with self.assertRaises(ValidationError):
                    self.jail.store("owner-a", name, SVG)

    def test_executable_and_script_extensions_rejected(self):
        for name in ("x.py", "x.php", "x.js", "x.sh", "x.exe",
                     "photo.png.exe", "photo.png ", "x.html."):
            with self.subTest(name=name):
                # "photo.png " is a valid PNG name after Windows-style
                # trailing-space stripping, so it is the one exception.
                if name == "photo.png ":
                    self.jail.store("owner-a", name, PNG)
                else:
                    with self.assertRaises(ValidationError):
                        self.jail.store("owner-a", name, PNG)

    def test_magic_mismatch_rejected(self):
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "fake.png", JPEG)
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "fake.jpg", PNG)
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "fake.pdf", b"%PDF-1.7 no eof here")

    def test_fake_docx_rejected(self):
        plain_zip = make_zip({"hello.txt": b"hi"})
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner-a", "fake.docx", plain_zip)

    def test_binary_renamed_to_text_rejected(self):
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "x.txt", b"\x00\x01\x02binary")

    def test_empty_and_nameless_rejected(self):
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "x.txt", b"")
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", ".png", PNG)
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "noextension", TEXT)
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "x\x00.png", PNG)

    def test_rejected_upload_leaves_nothing_behind(self):
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "evil.png", HTML)
        self.assertEqual(self.jail.usage("owner-a"), (0, 0))
        self.assertEqual(list((self.root / "jail" / "tmp").iterdir()), [])


class TestTraversal(JailTestCase):
    def test_traversal_names_neutralised(self):
        for name in (
            "../../etc/passwd.png",
            "..\\..\\windows\\evil.png",
            "/absolute/path/photo.png",
            "a/b/c/photo.png",
        ):
            with self.subTest(name=name):
                record = self.jail.store("owner-a", name, PNG)
                self.assertNotIn("/", record.original_name)
                self.assertNotIn("\\", record.original_name)
                self.assertNotIn("..", record.original_name)
                info = self.jail.serving_info("owner-a", record.id)
                self.assertTrue(
                    info.path.is_relative_to((self.root / "jail").resolve())
                )
        # Nothing was written outside the jail.
        outside = [
            p for p in self.root.rglob("*")
            if p.is_file() and not p.is_relative_to(self.root / "jail")
        ]
        self.assertEqual(outside, [])

    def test_traversal_file_id_is_not_found(self):
        self.jail.store("owner-a", "a.png", PNG)
        for bad_id in ("../metadata", "..%2f..%2fetc", "a" * 32, ""):
            with self.subTest(bad_id=bad_id):
                with self.assertRaises(NotFoundError):
                    self.jail.get("owner-a", bad_id)

    def test_jail_must_not_overlap_served_dir(self):
        served = self.root / "static"
        served.mkdir()
        with self.assertRaises(ValueError):
            UploadJail(served / "uploads", served_dirs=[served])
        with self.assertRaises(ValueError):
            UploadJail(self.root / "jail2", served_dirs=[self.root / "jail2" / "files"])
        with self.assertRaises(ValueError):
            UploadJail(served, served_dirs=[served])

    def test_symlink_escape_refused_on_serve(self):
        record = self.jail.store("owner-a", "a.png", PNG)
        info = self.jail.serving_info("owner-a", record.id)
        secret = self.root / "secret.txt"
        secret.write_text("secret")
        info.path.unlink()
        try:
            info.path.symlink_to(secret)
        except OSError:
            self.skipTest("symlinks not available")
        with self.assertRaises(StorageError):
            self.jail.serving_info("owner-a", record.id)
        with self.assertRaises(StorageError):
            self.jail.read_bytes("owner-a", record.id)


class TestQuotas(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_per_file_quota_enforced(self):
        with UploadJail(self.root / "j", max_file_bytes=100) as jail:
            with self.assertRaises(QuotaExceededError):
                jail.store("owner-a", "big.txt", b"x" * 101)
            self.assertEqual(jail.usage("owner-a"), (0, 0))

    def test_per_file_quota_enforced_for_streams(self):
        with UploadJail(self.root / "j", max_file_bytes=100) as jail:
            with self.assertRaises(QuotaExceededError):
                jail.store("owner-a", "big.txt", io.BytesIO(b"x" * 5000))
            self.assertEqual(jail.usage("owner-a"), (0, 0))
            self.assertEqual(list((self.root / "j" / "tmp").iterdir()), [])

    def test_per_owner_quota_enforced_and_boundary_passes(self):
        with UploadJail(
            self.root / "j", max_file_bytes=1000, max_owner_bytes=150
        ) as jail:
            jail.store("owner-a", "a.txt", b"x" * 100)
            with self.assertRaises(QuotaExceededError):
                jail.store("owner-a", "b.txt", b"x" * 51)
            # Exactly filling the quota is allowed.
            jail.store("owner-a", "b.txt", b"x" * 50)
            self.assertEqual(jail.usage("owner-a"), (2, 150))
            # Another owner has a separate quota.
            jail.store("owner-b", "c.txt", b"x" * 150)

    def test_per_owner_file_count_quota(self):
        with UploadJail(self.root / "j", max_owner_files=2) as jail:
            jail.store("owner-a", "a.txt", b"hi")
            jail.store("owner-a", "b.txt", b"hi")
            with self.assertRaises(QuotaExceededError):
                jail.store("owner-a", "c.txt", b"hi")

    def test_delete_frees_quota(self):
        with UploadJail(
            self.root / "j", max_file_bytes=1000, max_owner_bytes=100
        ) as jail:
            record = jail.store("owner-a", "a.txt", b"x" * 100)
            jail.delete("owner-a", record.id)
            jail.store("owner-a", "b.txt", b"x" * 100)
            self.assertEqual(jail.usage("owner-a"), (1, 100))


class TestOwnerIsolation(JailTestCase):
    def test_other_owner_cannot_access(self):
        record = self.jail.store("owner-a", "private.png", PNG)
        for action in (
            lambda: self.jail.get("owner-b", record.id),
            lambda: self.jail.read_bytes("owner-b", record.id),
            lambda: self.jail.serving_info("owner-b", record.id),
            lambda: self.jail.delete("owner-b", record.id),
            lambda: self.jail.extract_zip("owner-b", record.id),
        ):
            with self.assertRaises(NotFoundError):
                action()
        # File is untouched and invisible in the other owner's list.
        self.assertEqual(self.jail.read_bytes("owner-a", record.id), PNG)
        self.assertEqual(self.jail.list_files("owner-b"), [])
        self.assertEqual(len(self.jail.list_files("owner-a")), 1)

    def test_invalid_owner_rejected(self):
        for bad in ("", "../etc", "a/b", "a b", "x" * 200):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    self.jail.store(bad, "a.png", PNG)

    def test_delete_own_file(self):
        record = self.jail.store("owner-a", "a.png", PNG)
        path = self.jail.serving_info("owner-a", record.id).path
        self.jail.delete("owner-a", record.id)
        self.assertFalse(path.exists())
        with self.assertRaises(NotFoundError):
            self.jail.get("owner-a", record.id)
        self.assertEqual(self.jail.usage("owner-a"), (0, 0))

    def test_list_pagination_clamped(self):
        for i in range(3):
            self.jail.store("owner-a", f"f{i}.txt", b"hi")
        self.assertEqual(len(self.jail.list_files("owner-a", limit=2)), 2)
        self.assertEqual(
            len(self.jail.list_files("owner-a", limit=2, offset=2)), 1
        )
        self.assertEqual(len(self.jail.list_files("owner-a", limit=99999)), 3)


class TestServingMetadata(JailTestCase):
    def test_image_headers(self):
        record = self.jail.store("owner-a", "photo.png", PNG)
        headers = self.jail.serving_info("owner-a", record.id).headers
        self.assertEqual(headers["Content-Type"], "image/png")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["Content-Security-Policy"], "sandbox")
        self.assertTrue(headers["Content-Disposition"].startswith("inline;"))
        self.assertEqual(headers["Content-Length"], str(len(PNG)))

    def test_non_image_is_attachment(self):
        for name, data in (("notes.txt", TEXT), ("bill.pdf", PDF)):
            with self.subTest(name=name):
                record = self.jail.store("owner-a", name, data)
                headers = self.jail.serving_info("owner-a", record.id).headers
                self.assertTrue(
                    headers["Content-Disposition"].startswith("attachment;")
                )
                self.assertEqual(headers["X-Content-Type-Options"], "nosniff")

    def test_disposition_filename_sanitised(self):
        record = self.jail.store(
            "owner-a", 'evil"\r\nSet-Cookie: x.png', PNG
        )
        headers = self.jail.serving_info("owner-a", record.id).headers
        disposition = headers["Content-Disposition"]
        self.assertNotIn("\r", disposition)
        self.assertNotIn("\n", disposition)
        self.assertNotIn("Set-Cookie:", disposition.split("filename*=")[0]
                         .replace('filename="', "").rstrip('"; '))
        # Exactly one quoted filename, quotes balanced.
        self.assertEqual(disposition.count('"'), 2)


class TestArchives(JailTestCase):
    def test_valid_zip_upload_and_safe_extract(self):
        archive = make_zip({
            "docs/readme.txt": b"hello",
            "photo.png": PNG,
        })
        record = self.jail.store("owner-a", "backup.zip", archive)
        dest, extracted = self.jail.extract_zip("owner-a", record.id)
        self.assertEqual(extracted, ["docs/readme.txt", "photo.png"])
        self.assertTrue(dest.is_relative_to((self.root / "jail").resolve()))
        self.assertEqual((dest / "docs" / "readme.txt").read_bytes(), b"hello")

    def test_zip_slip_entries_rejected(self):
        for evil_name in (
            "../evil.txt", "a/../../evil.txt", "/abs/evil.txt",
            "..\\evil.txt", "C:/evil.txt",
        ):
            with self.subTest(evil_name=evil_name):
                archive = make_zip({evil_name: b"pwned"})
                with self.assertRaises(UnsafeArchiveError):
                    self.jail.store("owner-a", "evil.zip", archive)
        self.assertEqual(self.jail.usage("owner-a"), (0, 0))

    def test_zip_with_dangerous_inner_file_rejected(self):
        for inner in ("shell.php", "page.html", "icon.svg", "run.sh"):
            with self.subTest(inner=inner):
                archive = make_zip({inner: b"x"})
                with self.assertRaises(UnsafeArchiveError):
                    self.jail.store("owner-a", "evil.zip", archive)

    def test_zip_symlink_entry_rejected(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            info = zipfile.ZipInfo("link.txt")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "/etc/passwd")
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner-a", "evil.zip", buffer.getvalue())

    def test_zip_bomb_ratio_rejected(self):
        archive = make_zip({"big.txt": b"\x00" * (2 * 1024 * 1024)})
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner-a", "bomb.zip", archive)

    def test_zip_entry_count_and_size_caps(self):
        many = make_zip({f"f{i}.txt": b"x" for i in range(20)})
        with UploadJail(
            self.root / "small", max_zip_entries=5
        ) as small_jail:
            with self.assertRaises(UnsafeArchiveError):
                small_jail.store("owner-a", "many.zip", many)
        big = make_zip({"a.txt": os.urandom(5000)})
        with UploadJail(
            self.root / "small2", max_zip_uncompressed_bytes=1000
        ) as small_jail:
            with self.assertRaises(UnsafeArchiveError):
                small_jail.store("owner-a", "big.zip", big)

    def test_extract_non_zip_rejected(self):
        record = self.jail.store("owner-a", "a.png", PNG)
        with self.assertRaises(ValidationError):
            self.jail.extract_zip("owner-a", record.id)



# -- Task 30 (M2): lock not held across streaming, quota exact --------

class BlockingStream:
    """Stream whose first read blocks until released (slow upload)."""

    def __init__(self, data: bytes):
        self._data = data
        self.started = threading.Event()
        self.release = threading.Event()
        self._sent = False

    def read(self, _size=-1):
        if not self._sent:
            self.started.set()
            if not self.release.wait(timeout=10):
                raise TimeoutError("test stream never released")
            self._sent = True
            return self._data
        return b""


class TwoPhaseStream:
    """First read returns data (reserving quota), second blocks."""

    def __init__(self, data: bytes):
        self._data = data
        self.started = threading.Event()
        self.release = threading.Event()
        self._phase = 0

    def read(self, _size=-1):
        self._phase += 1
        if self._phase == 1:
            self.started.set()
            return self._data
        if self._phase == 2:
            if not self.release.wait(timeout=10):
                raise TimeoutError("test stream never released")
        return b""


class TrickleStream:
    """Stream yielding small chunks slowly, to interleave uploads."""

    def __init__(self, data: bytes, chunk=10, delay=0.005):
        self._data = data
        self._chunk = chunk
        self._delay = delay
        self._pos = 0

    def read(self, _size=-1):
        if self._pos >= len(self._data):
            return b""
        time.sleep(self._delay)
        piece = self._data[self._pos:self._pos + self._chunk]
        self._pos += len(piece)
        return piece


def run_concurrently(workers):
    """Run callables from a common barrier; return (results, errors)."""
    barrier = threading.Barrier(len(workers))
    results, errors = [], []
    lock = threading.Lock()

    def run(worker):
        barrier.wait(timeout=10)
        try:
            outcome = worker()
        except BaseException as exc:  # collected for assertions
            with lock:
                errors.append(exc)
        else:
            with lock:
                results.append(outcome)

    threads = [threading.Thread(target=run, args=(w,)) for w in workers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(t.is_alive() for t in threads), "worker thread hung"
    return results, errors


class TestConcurrentUploadsM2(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_slow_upload_does_not_block_other_operations(self):
        with UploadJail(self.root / "j") as jail:
            existing = jail.store("owner-a", "a.txt", b"hello")
            slow = BlockingStream(b"x" * 100)
            outcome = {}

            def slow_store():
                try:
                    outcome["record"] = jail.store(
                        "owner-a", "slow.txt", slow
                    )
                except BaseException as exc:
                    outcome["error"] = exc

            thread = threading.Thread(target=slow_store)
            thread.start()
            self.assertTrue(slow.started.wait(timeout=10))
            # While the slow upload is mid-stream, unrelated work --
            # another owner's upload, reads, list, usage, delete --
            # must complete without waiting for it (M2). Run it in a
            # thread so a regression fails instead of hanging.
            done = threading.Event()
            op_errors = []

            def other_ops():
                try:
                    jail.store("owner-b", "b.txt", b"world")
                    jail.get("owner-a", existing.id)
                    jail.list_files("owner-a")
                    jail.usage("owner-a")
                    jail.delete("owner-a", existing.id)
                except BaseException as exc:
                    op_errors.append(exc)
                finally:
                    done.set()

            ops = threading.Thread(target=other_ops)
            ops.start()
            finished_before_release = done.wait(timeout=5)
            slow.release.set()
            thread.join(timeout=10)
            ops.join(timeout=10)
            self.assertTrue(
                finished_before_release,
                "operations blocked behind a slow upload (M2 regression)",
            )
            self.assertEqual(op_errors, [])
            self.assertNotIn("error", outcome)
            self.assertEqual(outcome["record"].size, 100)
            self.assertEqual(jail.usage("owner-b"), (1, 5))

    def test_concurrent_uploads_both_succeed_with_exact_quota(self):
        # Bytes (known size, reserved up front) filling quota exactly.
        with UploadJail(
            self.root / "j", max_file_bytes=1000, max_owner_bytes=200
        ) as jail:
            results, errors = run_concurrently([
                lambda: jail.store("owner-a", "a.txt", b"x" * 100),
                lambda: jail.store("owner-a", "b.txt", b"y" * 100),
            ])
            self.assertEqual(errors, [])
            self.assertEqual(len(results), 2)
            self.assertEqual(jail.usage("owner-a"), (2, 200))
        # Streams (unknown size, reservation grown per chunk).
        with UploadJail(
            self.root / "j2", max_file_bytes=1000, max_owner_bytes=200
        ) as jail:
            results, errors = run_concurrently([
                lambda: jail.store(
                    "owner-a", "a.txt", io.BytesIO(b"x" * 100)),
                lambda: jail.store(
                    "owner-a", "b.txt", io.BytesIO(b"y" * 100)),
            ])
            self.assertEqual(errors, [])
            self.assertEqual(len(results), 2)
            self.assertEqual(jail.usage("owner-a"), (2, 200))

    def test_quota_race_cannot_over_admit_bytes(self):
        with UploadJail(
            self.root / "j", max_file_bytes=1000, max_owner_bytes=100
        ) as jail:
            results, errors = run_concurrently([
                (lambda i=i: jail.store("owner-a", f"f{i}.txt", b"x" * 60))
                for i in range(8)
            ])
            self.assertEqual(len(results), 1)
            self.assertEqual(len(errors), 7)
            self.assertTrue(
                all(isinstance(e, QuotaExceededError) for e in errors)
            )
            self.assertEqual(jail.usage("owner-a"), (1, 60))
            self.assertEqual(list((self.root / "j" / "tmp").iterdir()), [])

    def test_quota_race_cannot_over_admit_trickling_streams(self):
        # Both streams interleave small chunks; exactly one may win
        # and quota must never be exceeded (no both-fail deadlock).
        with UploadJail(
            self.root / "j", max_file_bytes=1000, max_owner_bytes=100
        ) as jail:
            results, errors = run_concurrently([
                lambda: jail.store(
                    "owner-a", "a.txt", TrickleStream(b"x" * 60)),
                lambda: jail.store(
                    "owner-a", "b.txt", TrickleStream(b"y" * 60)),
            ])
            self.assertEqual(len(results), 1)
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], QuotaExceededError)
            self.assertEqual(jail.usage("owner-a"), (1, 60))
            self.assertEqual(list((self.root / "j" / "tmp").iterdir()), [])

    def test_file_count_race_cannot_over_admit(self):
        with UploadJail(self.root / "j", max_owner_files=1) as jail:
            results, errors = run_concurrently([
                (lambda i=i: jail.store("owner-a", f"f{i}.txt", b"hi"))
                for i in range(4)
            ])
            self.assertEqual(len(results), 1)
            self.assertEqual(len(errors), 3)
            self.assertTrue(
                all(isinstance(e, QuotaExceededError) for e in errors)
            )
            self.assertEqual(jail.usage("owner-a"), (1, 2))

    def test_concurrent_uploads_different_owners_both_succeed(self):
        with UploadJail(
            self.root / "j", max_file_bytes=1000, max_owner_bytes=100
        ) as jail:
            results, errors = run_concurrently([
                lambda: jail.store("owner-a", "a.txt", b"x" * 90),
                lambda: jail.store("owner-b", "b.txt", b"y" * 90),
            ])
            self.assertEqual(errors, [])
            self.assertEqual(len(results), 2)
            self.assertEqual(jail.usage("owner-a"), (1, 90))
            self.assertEqual(jail.usage("owner-b"), (1, 90))

    def test_waiter_succeeds_after_inflight_upload_fails(self):
        # B queues behind A's reservation; A fails validation, so B
        # must then succeed instead of having been rejected outright.
        with UploadJail(
            self.root / "j", max_file_bytes=1000, max_owner_bytes=100
        ) as jail:
            bad = TwoPhaseStream(b"<html>" + b"x" * 54)  # 60 bytes
            outcome = {}

            def store_a():
                try:
                    jail.store("owner-a", "a.txt", bad)
                except BaseException as exc:
                    outcome["a_error"] = exc

            def store_b():
                try:
                    outcome["b"] = jail.store("owner-a", "b.txt", b"y" * 60)
                except BaseException as exc:
                    outcome["b_error"] = exc

            thread_a = threading.Thread(target=store_a)
            thread_a.start()
            self.assertTrue(bad.started.wait(timeout=30))
            # Task 163: poll the reservation itself -- fixed sleeps
            # guessed A had grown to 60 and B had queued behind it,
            # both scheduling-dependent on loaded CI.
            self.assertTrue(_wait_reservation(
                jail, lambda rs: any(
                    not r.waiting and r.reserved_bytes >= 60
                    for r in rs)), "A never reserved 60 bytes")
            thread_b = threading.Thread(target=store_b)
            thread_b.start()
            self.assertTrue(_wait_reservation(
                jail, lambda rs: any(r.waiting for r in rs)),
                "B never queued behind A's reservation")
            bad.release.set()
            thread_a.join(timeout=10)
            thread_b.join(timeout=10)
            self.assertIsInstance(outcome.get("a_error"), ValidationError)
            self.assertNotIn("b_error", outcome)
            self.assertEqual(jail.usage("owner-a"), (1, 60))

    def test_zero_quota_wait_rejects_instead_of_queueing(self):
        with UploadJail(
            self.root / "j", max_file_bytes=1000, max_owner_bytes=100,
            quota_wait_seconds=0,
        ) as jail:
            slow = TwoPhaseStream(b"x" * 60)
            outcome = {}

            def store_a():
                try:
                    outcome["a"] = jail.store("owner-a", "a.txt", slow)
                except BaseException as exc:
                    outcome["a_error"] = exc

            thread_a = threading.Thread(target=store_a)
            thread_a.start()
            self.assertTrue(slow.started.wait(timeout=30))
            self.assertTrue(_wait_reservation(
                jail, lambda rs: any(
                    not r.waiting and r.reserved_bytes >= 60
                    for r in rs)), "A never reserved 60 bytes")
            with self.assertRaises(QuotaExceededError):
                jail.store("owner-a", "b.txt", b"y" * 60)
            slow.release.set()
            thread_a.join(timeout=10)
            self.assertNotIn("a_error", outcome)
            self.assertEqual(jail.usage("owner-a"), (1, 60))


# -- Task 30 (M3): extraction quota'd, capped, TTL-cleaned ------------

class TestExtractQuotaM3(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_extract_charged_and_repeat_extraction_rejected(self):
        archive = make_zip({"a.txt": b"x" * 5000})
        quota = len(archive) + 5000  # zip + exactly one extract
        with UploadJail(
            self.root / "j", max_file_bytes=100_000,
            max_owner_bytes=quota,
        ) as jail:
            record = jail.store("owner-a", "backup.zip", archive)
            dest, names = jail.extract_zip("owner-a", record.id)
            self.assertEqual(names, ["a.txt"])
            self.assertEqual(jail.usage("owner-a"), (1, quota))
            self.assertEqual(jail.extract_usage("owner-a"), (1, 5000, 1))
            # The M3 disk-fill loop: extracting again must be charged
            # again, so it is rejected until the first extract goes.
            with self.assertRaises(QuotaExceededError):
                jail.extract_zip("owner-a", record.id)
            # Extract bytes also block ordinary uploads.
            with self.assertRaises(QuotaExceededError):
                jail.store("owner-a", "more.txt", b"z")
            self.assertEqual(
                len(list((self.root / "j" / "extracts").iterdir())), 1
            )
            # Freeing the extract frees quota; extraction works again.
            jail.delete_extract("owner-a", dest)
            self.assertFalse(dest.exists())
            self.assertEqual(jail.usage("owner-a"), (1, len(archive)))
            self.assertEqual(jail.extract_usage("owner-a"), (0, 0, 0))
            dest2, _ = jail.extract_zip("owner-a", record.id)
            self.assertTrue((dest2 / "a.txt").exists())
            self.assertEqual(jail.usage("owner-a"), (1, quota))

    def test_repeat_extract_loop_is_bounded_by_quota(self):
        archive = make_zip({"a.txt": b"x" * 1000})
        quota = len(archive) + 2000  # room for exactly two extracts
        with UploadJail(
            self.root / "j", max_file_bytes=100_000,
            max_owner_bytes=quota,
        ) as jail:
            record = jail.store("owner-a", "backup.zip", archive)
            successes = 0
            for _ in range(10):
                try:
                    jail.extract_zip("owner-a", record.id)
                    successes += 1
                except QuotaExceededError:
                    break
            self.assertEqual(successes, 2)
            self.assertLessEqual(jail.usage("owner-a")[1], quota)
            self.assertEqual(
                len(list((self.root / "j" / "extracts").iterdir())), 2
            )

    def test_live_extract_count_cap_and_ttl_cleanup_frees(self):
        archive = make_zip({"a.txt": b"x" * 100})
        with UploadJail(
            self.root / "j", max_owner_extracts=2,
            extract_ttl_seconds=60,
        ) as jail:
            record = jail.store("owner-a", "backup.zip", archive)
            dest1, _ = jail.extract_zip("owner-a", record.id)
            dest2, _ = jail.extract_zip("owner-a", record.id)
            with self.assertRaises(QuotaExceededError):
                jail.extract_zip("owner-a", record.id)
            self.assertEqual(len(jail.list_extracts("owner-a")), 2)
            removed = jail.cleanup_expired_extracts(now=time.time() + 61)
            self.assertEqual(removed, 2)
            self.assertFalse(dest1.exists())
            self.assertFalse(dest2.exists())
            self.assertEqual(jail.extract_usage("owner-a"), (0, 0, 0))
            self.assertEqual(jail.usage("owner-a"), (1, len(archive)))
            dest3, _ = jail.extract_zip("owner-a", record.id)
            self.assertTrue(dest3.exists())

    def test_expired_extract_swept_opportunistically(self):
        archive = make_zip({"a.txt": b"x" * 100})
        with UploadJail(
            self.root / "j", extract_ttl_seconds=0,
        ) as jail:
            record = jail.store("owner-a", "backup.zip", archive)
            dest, _ = jail.extract_zip("owner-a", record.id)
            self.assertEqual(jail.extract_usage("owner-a"), (1, 100, 1))
            # Next store sweeps the expired extract before judging
            # quota; its bytes are freed and the tree is gone.
            jail.store("owner-a", "note.txt", b"hi")
            self.assertFalse(dest.exists())
            self.assertEqual(jail.extract_usage("owner-a"), (0, 0, 0))
            self.assertEqual(
                jail.usage("owner-a"), (2, len(archive) + 2)
            )
            # Repeat extraction after expiry also works (sweep first).
            dest2, _ = jail.extract_zip("owner-a", record.id)
            dest3, _ = jail.extract_zip("owner-a", record.id)
            self.assertFalse(dest2.exists())
            self.assertTrue(dest3.exists())
            self.assertEqual(jail.extract_usage("owner-a"), (1, 100, 1))

    def test_extracted_file_count_charged_to_count_quota(self):
        archive = make_zip({"a.txt": b"1", "b.txt": b"2"})
        with UploadJail(self.root / "j", max_owner_files=3) as jail:
            record = jail.store("owner-a", "backup.zip", archive)
            dest, _ = jail.extract_zip("owner-a", record.id)
            # 1 stored file + 2 extracted files = count quota full.
            with self.assertRaises(QuotaExceededError):
                jail.store("owner-a", "more.txt", b"hi")
            jail.delete_extract("owner-a", dest.name)
            jail.store("owner-a", "more.txt", b"hi")
        # An extract whose file count alone busts the quota is
        # rejected before anything is written.
        big = make_zip({"a.txt": b"1", "b.txt": b"2", "c.txt": b"3"})
        with UploadJail(self.root / "j2", max_owner_files=3) as jail:
            record = jail.store("owner-a", "backup.zip", big)
            with self.assertRaises(QuotaExceededError):
                jail.extract_zip("owner-a", record.id)
            self.assertEqual(jail.extract_usage("owner-a"), (0, 0, 0))
            self.assertEqual(
                list((self.root / "j2" / "extracts").iterdir()), []
            )

    def test_delete_source_cascades_to_extracts(self):
        archive = make_zip({"a.txt": b"x" * 100})
        with UploadJail(self.root / "j") as jail:
            record = jail.store("owner-a", "backup.zip", archive)
            dest, _ = jail.extract_zip("owner-a", record.id)
            jail.delete("owner-a", record.id)
            self.assertFalse(dest.exists())
            self.assertEqual(jail.list_extracts("owner-a"), [])
            self.assertEqual(jail.extract_usage("owner-a"), (0, 0, 0))
            self.assertEqual(jail.usage("owner-a"), (0, 0))

    def test_delete_extract_owner_isolation(self):
        archive = make_zip({"a.txt": b"x" * 100})
        with UploadJail(self.root / "j") as jail:
            record = jail.store("owner-a", "backup.zip", archive)
            dest, _ = jail.extract_zip("owner-a", record.id)
            with self.assertRaises(NotFoundError):
                jail.delete_extract("owner-b", dest)
            with self.assertRaises(NotFoundError):
                jail.delete_extract("owner-a", "../metadata")
            self.assertTrue(dest.exists())
            self.assertEqual(jail.list_extracts("owner-b"), [])
            self.assertEqual(jail.extract_usage("owner-a"), (1, 100, 1))

    def test_concurrent_extracts_cannot_over_admit(self):
        archive = make_zip({"a.txt": b"x" * 5000})
        quota = len(archive) + 5000  # only one extract fits
        with UploadJail(
            self.root / "j", max_file_bytes=100_000,
            max_owner_bytes=quota,
        ) as jail:
            record = jail.store("owner-a", "backup.zip", archive)
            results, errors = run_concurrently([
                lambda: jail.extract_zip("owner-a", record.id),
                lambda: jail.extract_zip("owner-a", record.id),
            ])
            self.assertEqual(len(results), 1)
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], QuotaExceededError)
            self.assertEqual(jail.extract_usage("owner-a"), (1, 5000, 1))
            self.assertEqual(jail.usage("owner-a"), (1, quota))
            self.assertEqual(
                len(list((self.root / "j" / "extracts").iterdir())), 1
            )

    def test_extract_lying_header_fails_closed_uncharged(self):
        # Craft an archive whose headers declare 10 uncompressed
        # bytes for a 5000-byte stored entry. It passes declared-size
        # validation, but extraction must fail closed (zipfile
        # CRC-checks actual bytes; the reservation-grow path is
        # defence in depth) with no partial tree and no quota charge.
        # (.bin entry: inner .txt/.pdf/.docx are content-scanned at
        # upload since Audit6 L3, so a lying header there is now
        # refused even earlier, at store time.)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("a.bin", b"x" * 5000)
        data = bytearray(buffer.getvalue())
        struct.pack_into("<I", data, 22, 10)  # local uncompressed size
        central = data.find(b"PK\x01\x02")
        struct.pack_into("<I", data, central + 24, 10)  # central size
        with UploadJail(self.root / "j") as jail:
            record = jail.store("owner-a", "backup.zip", bytes(data))
            with self.assertRaises(UnsafeArchiveError):
                jail.extract_zip("owner-a", record.id)
            self.assertEqual(jail.extract_usage("owner-a"), (0, 0, 0))
            self.assertEqual(jail.usage("owner-a"), (1, len(data)))
            self.assertEqual(
                list((self.root / "j" / "extracts").iterdir()), []
            )

    def test_startup_sweeps_expired_and_orphan_extracts(self):
        archive = make_zip({"a.txt": b"x" * 100})
        jail_dir = self.root / "j"
        with UploadJail(jail_dir, extract_ttl_seconds=0) as jail:
            record = jail.store("owner-a", "backup.zip", archive)
            dest, _ = jail.extract_zip("owner-a", record.id)
        # Orphan dir from a "crashed" process, older than the TTL.
        orphan = jail_dir / "extracts" / "orphan-from-crash"
        orphan.mkdir()
        (orphan / "a.txt").write_bytes(b"x" * 100)
        old = time.time() - 3600
        os.utime(orphan, (old, old))
        with UploadJail(jail_dir, extract_ttl_seconds=0) as jail:
            self.assertFalse(dest.exists())
            self.assertFalse(orphan.exists())
            self.assertEqual(jail.extract_usage("owner-a"), (0, 0, 0))
            self.assertEqual(jail.usage("owner-a"), (1, len(archive)))
            # Source zip survived and can be extracted again.
            dest2, _ = jail.extract_zip("owner-a", record.id)
            self.assertTrue((dest2 / "a.txt").exists())


if __name__ == "__main__":
    unittest.main()
