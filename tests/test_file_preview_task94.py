"""Task 94: safe file-preview metadata (header-only, stdlib).

Unit tests craft minimal valid headers; HTTP tests prove owner-only
access through the real app. Fake data only, offline.
"""

from __future__ import annotations

import http.client
import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.preview import TEXT_PREVIEW_CHARS, preview_metadata
from gharbase.storage import FileRecord

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)


def record(ext, size=100):
    return FileRecord(id="a" * 32, owner_id="1",
                      original_name="x" + ext, extension=ext,
                      content_type="application/octet-stream",
                      size=size, sha256="0" * 64,
                      created_at="2026-12-27T00:00:00+00:00")


def preview(ext, data):
    return preview_metadata(record(ext, len(data)), io.BytesIO(data))


def png(width=640, height=480):
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    chunk = (struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr
             + struct.pack(">I", zlib.crc32(b"IHDR" + ihdr)))
    return b"\x89PNG\r\n\x1a\n" + chunk


def jpeg(width=320, height=240, orientation=None):
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00" + b"\x00" * 9
    exif = b""
    if orientation:
        tiff = (b"II*\x00" + struct.pack("<I", 8)
                + struct.pack("<H", 1)
                + struct.pack("<HHI", 0x0112, 3, 1)
                + struct.pack("<H", orientation) + b"\x00\x00"
                + struct.pack("<I", 0))
        payload = b"Exif\x00\x00" + tiff
        exif = b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload
    sof = (b"\xff\xc0" + struct.pack(">H", 17) + bytes([8])
           + struct.pack(">HH", height, width) + bytes([3])
           + b"\x01\x22\x00\x02\x11\x01\x03\x11\x01")
    return b"\xff\xd8" + app0 + exif + sof + b"\xff\xd9"


def gif(width=100, height=50):
    return b"GIF89a" + struct.pack("<HH", width, height) + b"\x00\x00\x00;"


def webp_vp8x(width=800, height=600, animated=True):
    flags = 0x02 if animated else 0
    body = (bytes([flags]) + b"\x00\x00\x00"
            + (width - 1).to_bytes(3, "little")
            + (height - 1).to_bytes(3, "little"))
    riff = b"WEBP" + b"VP8X" + struct.pack("<I", len(body)) + body
    return b"RIFF" + struct.pack("<I", len(riff)) + riff


def webp_vp8l(width=17, height=9):
    bits = (width - 1) | ((height - 1) << 14)
    body = b"\x2f" + bits.to_bytes(4, "little")
    riff = b"WEBP" + b"VP8L" + struct.pack("<I", len(body)) + body
    return b"RIFF" + struct.pack("<I", len(riff)) + riff


def pdf(pages=2, title="Dukaan Report"):
    objs = [b"%PDF-1.4\n",
            b"1 0 obj << /Type /Pages /Count %d >> endobj\n" % pages]
    for i in range(pages):
        objs.append(
            b"%d 0 obj << /Type /Page /MediaBox [0 0 595 842] >> "
            b"endobj\n" % (i + 2))
    objs.append(b"9 0 obj << /Title (%s) /Author (Kunal) >> endobj\n"
                % title.encode())
    objs.append(b"trailer << >>\n%%EOF\n")
    return b"".join(objs)


class ParserTest(unittest.TestCase):
    def test_png_dimensions(self):
        p = preview(".png", png())
        self.assertTrue(p["preview_available"])
        self.assertEqual((p["width"], p["height"]), (640, 480))
        self.assertEqual(p["color"], "rgba")

    def test_jpeg_dimensions_and_orientation(self):
        p = preview(".jpg", jpeg(orientation=6))
        self.assertEqual((p["width"], p["height"]), (320, 240))
        self.assertEqual(p["exif_orientation"], 6)
        self.assertNotIn("gps", json.dumps(p).lower())

    def test_gif_and_webp(self):
        self.assertEqual(preview(".gif", gif())["width"], 100)
        p = preview(".webp", webp_vp8x())
        self.assertEqual((p["width"], p["height"], p["animated"]),
                         (800, 600, True))
        p = preview(".webp", webp_vp8l())
        self.assertEqual((p["width"], p["height"], p["kind"]),
                         (17, 9, "lossless"))

    def test_truncated_image_honest_unavailable(self):
        p = preview(".png", b"\x89PNG\r\n\x1a\nshort")
        self.assertFalse(p["preview_available"])
        self.assertNotIn("width", p)

    def test_absurd_dimensions_refused(self):
        p = preview(".png", png(999_999, 10))
        self.assertFalse(p["preview_available"])

    def test_text_capped_and_escaped(self):
        data = ("<b>नमस्ते</b> " * 2000).encode("utf-8")
        p = preview(".txt", data)
        self.assertTrue(p["truncated"])
        self.assertLessEqual(p["preview_chars"], TEXT_PREVIEW_CHARS)
        self.assertIn("&lt;b&gt;", p["text_html_escaped"])
        self.assertNotIn("<b>", p["text_html_escaped"])

    def test_csv_rows_capped(self):
        data = ("\n".join(f"item{i},{i}" for i in range(100))).encode()
        p = preview(".csv", data)
        self.assertEqual(p["format"], "csv")
        self.assertEqual(p["rows_shown"], 20)
        self.assertEqual(p["rows"][0], ["item0", "0"])

    def test_pdf_metadata(self):
        p = preview(".pdf", pdf())
        self.assertEqual(p["pdf_version"], "1.4")
        self.assertEqual(p["page_count"], 2)
        self.assertEqual(p["title"], "Dukaan Report")
        self.assertAlmostEqual(p["first_page"]["width_mm"], 209.9,
                               delta=0.2)
        self.assertFalse(p["encrypted"])

    def test_pdf_compressed_pages_not_guessed(self):
        p = preview(".pdf", b"%PDF-1.7\nstream\nxyz\n%%EOF\n")
        self.assertIsNone(p["page_count"])
        self.assertIn("not guessed", p["page_count_note"])

    def test_archive_listing(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", "hello")
            zf.writestr("b.txt", "world!")
        p = preview(".zip", buf.getvalue())
        self.assertEqual(p["entry_count"], 2)
        self.assertEqual(p["uncompressed_bytes"], 11)


class HttpPreviewTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = GharBaseApp(Path(self.tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH)
        self.app.start()
        self.addCleanup(self._shutdown)

    def _shutdown(self):
        try:
            self.app.stop(); self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def req(self, method, path, body=None, cookie=None, csrf=None,
            raw=False):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        headers = {}
        data = None
        if body is not None:
            data = body if raw else json.dumps(body).encode()
            if not raw:
                headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        if csrf and method in ("POST", "PATCH", "DELETE"):
            headers["X-CSRF-Token"] = csrf
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = json.loads(payload) if payload and \
            "json" in hdrs.get("content-type", "") else None
        return resp.status, hdrs, parsed

    def session(self, headers, parsed):
        return (headers["set-cookie"].split(";")[0],
                parsed["data"]["csrf_token"])

    def test_preview_owner_only(self):
        token = self.app.issue_setup_token_if_needed()
        status, hdrs, parsed = self.req(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com",
             "password": "Kesar-Baadal-77!Mango",
             "setup_token": token})
        self.assertEqual(status, 201, parsed)
        cookie, csrf = self.session(hdrs, parsed)
        status, _, parsed = self.req(
            "POST", "/api/v1/files?filename=photo.png", png(),
            cookie, csrf, raw=True)
        self.assertEqual(status, 201, parsed)
        file_id = parsed["data"]["file"]["id"]

        status, _, parsed = self.req(
            "GET", f"/api/v1/files/{file_id}/preview", cookie=cookie)
        self.assertEqual(status, 200, parsed)
        p = parsed["data"]["preview"]
        self.assertEqual((p["width"], p["height"]), (640, 480))

        # Member cannot preview admin's file: same 404 as missing.
        status, _, parsed = self.req(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com",
             "password": "Neem-Paani-88!Chai",
             "admin_password": "Kesar-Baadal-77!Mango"}, cookie, csrf)
        self.assertEqual(status, 201, parsed)
        status, hdrs, parsed = self.req(
            "POST", "/api/v1/auth/login",
            {"email": "member@example.com",
             "password": "Neem-Paani-88!Chai",
             "admin_password": "Kesar-Baadal-77!Mango"})
        self.assertEqual(status, 200, parsed)
        mcookie, _ = self.session(hdrs, parsed)
        status, _, _ = self.req(
            "GET", f"/api/v1/files/{file_id}/preview", cookie=mcookie)
        self.assertEqual(status, 404)
        # Unauthenticated too.
        status, _, _ = self.req(
            "GET", f"/api/v1/files/{file_id}/preview")
        self.assertIn(status, (401, 403))


if __name__ == "__main__":
    unittest.main()
