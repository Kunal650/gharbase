"""Task 527: Audit22 data Medium M1 regression pins.

M1: inner-image geometry validation burned seconds of CPU
on unit-dense images inside a zip (a 211 KB zip of
segment-dense inner JPEGs took ~19 s): the walk issued
tiny reads per JPEG segment / GIF sub-block / WebP chunk
through the bounded zip entry reader, and inner images
charged only their 512-byte magic head against the
scanned-inner-bytes cap while the walk read them whole.

The fix, pinned here: buffered chunk parsing, C run-skips
for small no-geometry units (JPEG segments, GIF
sub-blocks, WebP chunks), inline WebP/GIF unit loops, the
full inner-image size charged against the 4x per-file
scanned-inner cap, and the pass path draining the bounded
reader to verified EOF instead of decompressing twice.
Verdicts are unchanged: dangerous geometry after a dense
run still refuses, legitimate images still store, and a
lying (CRC-mismatched) inner image still refuses.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit22_data_task527 -v
"""

from __future__ import annotations

import io
import os
import random
import struct
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.storage import UploadJail, ValidationError


def zip_of(entries, pad_bytes=0):
    """Deflated zip of ``entries`` [(name, bytes)], plus an
    optional incompressible .bin pad entry that keeps the
    total compression ratio under the zip-bomb cap for the
    large dense shapes (the pad is not content-scanned)."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        if pad_bytes:
            z.writestr(
                "pad.bin",
                random.Random(1234).randbytes(pad_bytes))
    return bio.getvalue()


def jpeg_run(length, count, sof=None):
    """JPEG of ``count`` ordinary APP0 segments of the given
    length field, then an optional SOF0 (width, height) or
    SOS (no SOF: no geometry declared)."""
    segment = (b"\xff\xe0" + struct.pack(">H", length)
               + b"A" * (length - 2))
    out = b"\xff\xd8" + segment * count
    if sof is not None:
        width, height = sof
        out += (b"\xff\xc0" + struct.pack(">H", 17) + bytes([8])
                + struct.pack(">HH", height, width)
                + bytes([3, 1, 0x22, 0, 2, 0x11, 1,
                         3, 0x11, 1])
                + b"\xff\xd9")
    else:
        out += b"\xff\xda"
    return out


def gif_run(size, count, frame=None, canvas=(100, 100)):
    """GIF with an extension block of ``count`` data
    sub-blocks of ``size`` payload bytes, then an optional
    image descriptor frame (width, height)."""
    out = (b"GIF89a" + struct.pack("<HH", *canvas) + bytes(3)
           + b"\x21\xfe" + (bytes([size]) + b"A" * size) * count
           + b"\x00")
    if frame is not None:
        out += (b"," + struct.pack("<HHHH", 0, 0, *frame)
                + bytes([0, 2, 2, 0x44, 0x01, 0]))
    return out + b";"


def webp_chunks(chunks):
    body = b"WEBP" + b"".join(
        name + struct.pack("<I", len(payload)) + payload
        + (b"\x00" if len(payload) & 1 else b"")
        for name, payload in chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def vp8x(width, height):
    return (bytes(4) + (width - 1).to_bytes(3, "little")
            + (height - 1).to_bytes(3, "little"))


def vp8l(width, height):
    return b"\x2f" + (((height - 1) << 14)
                      | (width - 1)).to_bytes(4, "little")


def anmf(width, height, sub=None):
    payload = (bytes(6) + (width - 1).to_bytes(3, "little")
               + (height - 1).to_bytes(3, "little") + bytes(4))
    if sub is not None:
        name, sub_payload = sub
        payload += (name + struct.pack("<I", len(sub_payload))
                    + sub_payload)
    return payload


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(os.path.join(self.td.name, "jail"))

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def assertStored(self, name, data):
        record = self.jail.store("owner1", name, io.BytesIO(data))
        self.assertEqual(record.size, len(data))

    def assertRefused(self, name, data):
        with self.assertRaises(ValidationError):
            self.jail.store("owner1", name, io.BytesIO(data))


class TestAuditShapeFast(JailCase):
    def test_segment_dense_inner_jpegs_stored_under_2s(self):
        # Audit shape reconstruction: ~272 KB deflated zip
        # (ratio pad included) carrying 20 inner JPEGs of
        # 250,000 length-2 segments each (~20 MB charged).
        # This shape burned ~19 s before the fix.
        data = zip_of(
            [(f"p{i}.jpg", jpeg_run(2, 250_000))
             for i in range(20)],
            pad_bytes=250_000)
        start = time.perf_counter()
        self.assertStored("audit.zip", data)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 2.0,
                        f"audit shape took {elapsed:.3f}s")


class TestLegitStored(JailCase):
    def test_legit_zip_stored(self):
        png = (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13)
               + b"IHDR" + struct.pack(">II", 100, 100)
               + bytes(20))
        data = zip_of([
            ("notes.txt", "hello dukaan\n".encode()),
            ("photo.png", png),
            ("photo.jpg", jpeg_run(16, 4, sof=(100, 80))),
            ("anim.gif", gif_run(2, 4, frame=(50, 50))),
            ("pic.webp", webp_chunks([
                (b"VP8X", vp8x(100, 100)),
                (b"VP8L", vp8l(50, 50)),
            ])),
        ])
        self.assertStored("legit.zip", data)

    def test_run_heavy_safe_inner_images_stored(self):
        # Dense no-geometry runs in every format, safe
        # geometry after each run: still stored.
        data = zip_of([
            ("a.jpg", jpeg_run(6, 20_000, sof=(100, 100))),
            ("b.jpg", jpeg_run(33, 5_000, sof=(640, 480))),
            ("c.gif", gif_run(1, 50_000, frame=(50, 50))),
            ("d.gif", gif_run(63, 2_000, frame=(100, 100))),
            ("e.webp", webp_chunks(
                [(b"XXXX", b"")] * 20_000
                + [(b"VP8X", vp8x(100, 100)),
                   (b"VP8L", vp8l(50, 50))])),
            ("f.webp", webp_chunks(
                [(b"VP8L", b"\x00AAAA")] * 5_000
                + [(b"ANMF", b"A" * 5)] * 5_000
                + [(b"VP8 ", b"A" * 20)] * 2_000
                + [(b"VP8X", vp8x(100, 100)),
                   (b"ANMF", anmf(50, 50))])),
        ])
        self.assertStored("dense-safe.zip", data)

    def test_direct_dense_jpeg_stored(self):
        self.assertStored("a.jpg",
                          jpeg_run(6, 20_000, sof=(100, 100)))


class TestDangerousGeometryRefused(JailCase):
    def test_jpeg_huge_sof_after_segment_runs(self):
        for length in (2, 6, 17, 33, 34):
            with self.subTest(length=length):
                self.assertRefused(
                    "a.zip",
                    zip_of([("a.jpg", jpeg_run(
                        length, 5_000, sof=(40_000, 40_000)))]))

    def test_jpeg_pixel_cap_sof_after_run(self):
        # Sides under the per-side cap, pixels over the cap.
        self.assertRefused(
            "a.zip",
            zip_of([("a.jpg", jpeg_run(
                6, 5_000, sof=(20_000, 20_000)))]))

    def test_direct_jpeg_huge_sof_after_run(self):
        self.assertRefused(
            "a.jpg", jpeg_run(6, 20_000, sof=(40_000, 40_000)))

    def test_gif_frame_over_canvas_after_subblock_runs(self):
        for size in (1, 31, 63, 64):
            with self.subTest(size=size):
                self.assertRefused(
                    "a.zip",
                    zip_of([("a.gif", gif_run(
                        size, 5_000, frame=(200, 50)))]))

    def test_webp_huge_canvas_after_chunk_runs(self):
        # Empty chunks crossing several walk buffers, then a
        # canvas over the caps.
        self.assertRefused(
            "a.zip",
            zip_of([("a.webp", webp_chunks(
                [(b"XXXX", b"")] * 40_000
                + [(b"VP8X", vp8x(40_000, 40_000))]))]))

    def test_webp_frame_over_canvas_after_chunk_runs(self):
        self.assertRefused(
            "a.zip",
            zip_of([("a.webp", webp_chunks(
                [(b"XXXX", b"A" * 16)] * 5_000
                + [(b"VP8X", vp8x(100, 100)),
                   (b"VP8L", vp8l(200, 50))]))]))

    def test_webp_mixed_no_geometry_run_then_dangerous(self):
        mixed = ([(b"XXXX", b""),
                  (b"VP8L", b"\x00AAAA"),
                  (b"ANMF", b"A" * 5),
                  (b"VP8 ", b"A" * 20),
                  (b"VP8X", b"A" * 9)] * 2_000)
        self.assertRefused(
            "a.zip",
            zip_of([("a.webp", webp_chunks(
                mixed + [(b"VP8L", vp8l(16_000, 16_000))]))]))

    def test_webp_anmf_frame_and_subframe_over_canvas(self):
        self.assertRefused(
            "a.zip",
            zip_of([("a.webp", webp_chunks([
                (b"VP8X", vp8x(100, 100)),
                (b"ANMF", anmf(200, 50)),
            ]))]))
        self.assertRefused(
            "a.zip",
            zip_of([("a.webp", webp_chunks([
                (b"VP8X", vp8x(100, 100)),
                (b"ANMF", anmf(50, 50,
                               sub=(b"VP8L", vp8l(200, 50)))),
            ]))]))


class TestChargeCap(JailCase):
    def test_inner_images_charge_full_size(self):
        # Scanned-inner cap is 4x the per-file cap. With a
        # 1 MiB per-file cap the charge cap is 4 MiB: four
        # ~900 KB inner JPEGs store, the fifth crosses the
        # cap and the archive refuses before its scan --
        # inner images no longer charge a 512-byte head.
        jail = UploadJail(os.path.join(self.td.name, "small"),
                          max_file_bytes=1024 * 1024)
        try:
            entry = jpeg_run(6, 112_500, sof=(100, 100))
            self.assertGreater(len(entry), 900_000)
            four = zip_of(
                [(f"p{i}.jpg", entry) for i in range(4)],
                pad_bytes=50_000)
            record = jail.store("owner1", "four.zip",
                                io.BytesIO(four))
            self.assertEqual(record.size, len(four))
            five = zip_of(
                [(f"p{i}.jpg", entry) for i in range(5)],
                pad_bytes=50_000)
            with self.assertRaises(ValidationError) as caught:
                jail.store("owner1", "five.zip",
                           io.BytesIO(five))
            self.assertIn("too much content inside archive",
                          str(caught.exception))
        finally:
            jail.close()


class TestLyingInnerImageRefused(JailCase):
    def test_crc_mismatch_inner_jpeg_refused(self):
        # Stored (uncompressed) inner JPEG with one payload
        # byte flipped after the zip was written: headers
        # and CRC no longer match the content. The pass-path
        # drain must refuse it, as the old second verify
        # pass did.
        marker = b"UNIQUEPAYLOADMARKER"
        jpeg = (b"\xff\xd8\xff\xe0"
                + struct.pack(">H", len(marker) + 2) + marker
                + b"\xff\xda")
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w",
                             zipfile.ZIP_STORED) as z:
            z.writestr("a.jpg", jpeg)
        data = bytearray(bio.getvalue())
        at = data.index(marker)
        data[at] ^= 0xFF
        self.assertRefused("lying.zip", bytes(data))


if __name__ == "__main__":
    unittest.main()
