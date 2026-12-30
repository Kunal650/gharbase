"""Task 539: Audit23 data Mediums M1/M2 regression pins.

M1: shortest-tag ("<p>") / entity-dense inner text burned
10.5-31.1 s CPU validating a 128,776 B zip (extract re-paid
it) and 17.8-18.7 s on a direct 9.9 MB .txt: the active-text
scan judged every tag in Python, decoded the whole window
per entity for the markdown-link rule, and re-scanned the
newline-free pending tail after streaming it. The fix skips
provably inert tag/text runs in C, gates the markdown-link
regex and the entity decode on their necessary ingredients,
decodes bulk entity windows by distinct reference, drops the
pending-tail re-scan (keeping a gated link-rule re-run for a
pending line longer than one streaming window), and proves
a slow-tag-dense remainder inert adaptively.

M2: GIF comment-extension-dense files (5 bytes/unit) were
not covered by Task 527's sub-block run-skip: a 132,760 B
zip took 3.2-3.6 s, a direct 8 MB GIF 4.4-4.7 s. The fix
skips whole inert GIF blocks (extensions and canvas-fitting
descriptors) and header-only canvas-fitting WebP ANMF
chunks in C.

Verdicts are unchanged: active shapes after a dense run
still refuse, legitimate dense shapes still store. Timing
bounds are generous for the shared VM; they pin the order
of magnitude against the pre-fix seconds, not a race.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit23_data_task539 -v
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

from gharbase import storage as S
from gharbase.storage import UploadJail, ValidationError


def zip_of(entries, pad_bytes=0):
    """Deflated zip of ``entries`` [(name, bytes)], plus an
    optional incompressible .bin pad entry that keeps the
    total compression ratio under the zip-bomb cap."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        if pad_bytes:
            z.writestr(
                "pad.bin",
                random.Random(1234).randbytes(pad_bytes))
    return bio.getvalue()


def gif(canvas=(1, 1), body=b""):
    return (b"GIF89a"
            + struct.pack("<HHBBB", canvas[0], canvas[1], 0, 0, 0)
            + body + b"\x3b")


def gif_desc(width, height, packed=0, table=b""):
    return (b"\x2c" + struct.pack("<HHHH", 0, 0, width, height)
            + bytes([packed]) + table + b"\x02\x01a\x00")


def webp(chunks):
    body = b"WEBP" + b"".join(chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def webp_chunk(name, payload):
    return (name + struct.pack("<I", len(payload)) + payload
            + (b"\x00" if len(payload) & 1 else b""))


def vp8x(width, height):
    return webp_chunk(
        b"VP8X",
        bytes(4) + (width - 1).to_bytes(3, "little")
        + (height - 1).to_bytes(3, "little"))


def anmf(width, height):
    return webp_chunk(
        b"ANMF",
        bytes(6) + (width - 1).to_bytes(3, "little")
        + (height - 1).to_bytes(3, "little") + bytes(4))


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(
            os.path.join(self.td.name, "jail"),
            max_owner_bytes=500 * 1024 * 1024)

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def assertStored(self, name, data):
        record = self.jail.store("owner1", name, io.BytesIO(data))
        self.assertEqual(record.size, len(data))
        return record

    def assertRefused(self, name, data):
        with self.assertRaises(ValidationError):
            self.jail.store("owner1", name, io.BytesIO(data))

    def assertStoredUnder(self, name, data, bound):
        start = time.perf_counter()
        record = self.assertStored(name, data)
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, bound,
            f"{name} ({len(data)} B) took {elapsed:.3f}s")
        return record


class TestM1AuditShapesFast(JailCase):
    def test_shortest_tag_inner_zip_and_extract(self):
        # Audit shape: 8 inner .txt entries of "<p>" repeated
        # (~1 MB each) plus a ratio pad; 128,776 B zip that
        # took 10.5-31.1 s to store and re-paid on extract.
        txt = b"<p>" * 333334
        data = zip_of(
            [(f"x{i}.txt", txt) for i in range(8)],
            pad_bytes=120000)
        record = self.assertStoredUnder("audit.zip", data, 4.0)
        start = time.perf_counter()
        _record, names = self.jail.extract_zip(
            "owner1", record.id)
        elapsed = time.perf_counter() - start
        self.assertIn("x0.txt", names)
        self.assertLess(elapsed, 4.0,
                        f"extract took {elapsed:.3f}s")

    def test_entity_inner_zip(self):
        ent = b"&#97;" * 200000
        data = zip_of(
            [(f"e{i}.txt", ent) for i in range(8)],
            pad_bytes=120000)
        self.assertStoredUnder("audit.zip", data, 4.0)

    def test_direct_shortest_tag_txt(self):
        data = (b"<p>" * 3400000)[:9900000]
        self.assertStoredUnder("audit.txt", data, 4.0)


class TestM1DenseLegitStored(JailCase):
    def test_dense_inert_shapes_store(self):
        shapes = [
            b"<button>ok</button> " * 50000,
            b'<a href="x">y</a> ' * 50000,
            b'<img srcset="a.png 1x, b.png 2x">' * 30000,
            b'<div style="color:red">x</div> ' * 30000,
            b'<p title="a&amp;b">x</p> ' * 30000,
            b'<p data="a&amp;b">x</p> ' * 30000,
            b'<p title="caption">x</p> ' * 30000,
            b"[x](https://example.com) " * 30000,
            b"hello &amp; world " * 30000,
            b"<details open><summary>s</summary>d</details> "
            * 20000,
        ]
        for data in shapes:
            with self.subTest(shape=data[:30]):
                self.assertStoredUnder("dense.txt", data, 4.0)


class TestM1ActiveStillRefused(JailCase):
    def test_active_after_dense_run_refused(self):
        run = b"<p>" * 50000
        actives = [
            b"<script>alert(1)</script>",
            b"<p onclick=alert(1)>",
            b'<a href="javascript:alert(1)">x</a>',
            b'<a href="&#106;avascript:alert(1)">x</a>',
            b"[x](javascript:alert(1))",
            b"[x](&#106;avascript:alert(1))",
            b'<div style="width:expression(alert(1))">',
            b'<img srcset="a.png, javascript:alert(1)">',
            b'<iframe src="https://example.invalid"></iframe>',
            b'<a ping="https://example.invalid">x</a>',
            b"<p " + b" " * 20000 + b'onmouseover="alert(1)">',
        ]
        for active in actives:
            with self.subTest(active=active[:30]):
                self.assertRefused("dense.txt", run + active)

    def test_active_inner_text_refused(self):
        data = zip_of(
            [("x.txt", b"<p>" * 50000
              + b'<a href="javascript:alert(1)">x</a>')],
            pad_bytes=20000)
        self.assertRefused("audit.zip", data)

    def test_long_lead_markdown_link_inner_refused(self):
        # Anchor and scheme split by a lead run longer than
        # the streaming overlap tail: the pending-line link
        # re-run must still refuse it inside a zip.
        entry = (b"[x](" + b" " * 300000
                 + b"javascript:alert(1))")
        data = zip_of([("x.txt", entry)], pad_bytes=120000)
        self.assertRefused("audit.zip", data)

    def test_long_lead_legit_link_inner_stored(self):
        entry = (b"[x](" + b" " * 300000
                 + b"https://example.com)")
        data = zip_of([("x.txt", entry)], pad_bytes=120000)
        self.assertStored("audit.zip", data)


class TestM1VerdictTable(unittest.TestCase):
    def test_benign_and_active(self):
        benign = [
            "<p>hello</p>",
            "<button>ok</button>",
            '<a href="https://example.com">x</a>',
            '<p title="onerror=x caption">x</p>',
            "<p <iframe>",
            '<p title="<iframe>">x</p>',
            "plain text javascript: mention",
            "[x](https://example.com)",
            "x]:javascript:x",
            '<p data="a&amp;b">x</p>',
            "<details open>ok</details>",
            '<img src="photo.png" alt="caption">',
        ]
        active = [
            "<script>alert(1)</script>",
            "<p onclick=alert(1)>",
            "<p onion=alert(1)>",
            '<a href="javascript:alert(1)">x</a>',
            '<a href="java\tscript:alert(1)">x</a>',
            '<a href="javaſcript:alert(1)">x</a>',
            "[x](javascript:alert(1))",
            "[x](&#106;avascript:alert(1))",
            "[x](java&tab;script:alert(1))",
            "[x](java&t&#97;b;script:alert(1))",
            "[x]: javascript:alert(1)",
            "<javascript:alert(1)>",
            '<iframe src="https://example.invalid"></iframe>',
            '<div style="width:expression(alert(1))">',
            '<img srcset="a.png, javascript:alert(1)">',
            '<a ping="https://example.invalid">x</a>',
            # Over-long tags refuse fail-closed however inert
            # (Audit17 data-L1); the inert run must not skip
            # them.
            '<img src="data:image/png;base64,' + "A" * 20000
            + '">',
            "<p " + "a " * 10000 + ">",
            "<" + "a" * 20000 + ">",
        ]
        for text in benign:
            with self.subTest(text=text):
                self.assertFalse(S._text_has_active(text.lower()))
        for text in active:
            with self.subTest(text=text):
                self.assertTrue(S._text_has_active(text.lower()))

    def test_bulk_entity_decode_exact(self):
        # Over the bulk-decoder threshold, including a named
        # reference formed by a decoded letter.
        value = ("&#97;" * 5000 + "&t&#97;b;"
                 + "&#106;avascript&colon;")
        self.assertEqual(
            S._html_decode_for_scan(value),
            "a" * 5000 + "\t" + "javascript:")


class TestM2AuditShapesFast(JailCase):
    def test_comment_extension_inner_zip(self):
        # Audit shape: 8 inner comment-extension GIFs plus a
        # ratio pad; 132,760 B zip that took 3.2-3.6 s.
        frame = gif(body=b"\x21\xfe\x01a\x00" * 200000)
        data = zip_of(
            [(f"x{i}.gif", frame) for i in range(8)],
            pad_bytes=120000)
        self.assertStoredUnder("audit.zip", data, 4.0)

    def test_direct_comment_extension_gif(self):
        data = gif(body=b"\x21\xfe\x01a\x00" * 1600000)
        self.assertStoredUnder("audit.gif", data, 4.0)


class TestM2DenseLegitStored(JailCase):
    def test_dense_gif_blocks_store(self):
        shapes = [
            gif(body=b"\x21\xfe\x00" * 300000),
            gif(body=b"\x21\xf9\x04\x00\x00\x00\x00\x00"
                * 125000),
            gif(body=gif_desc(1, 1) * 70000),
            gif(body=gif_desc(1, 1, 0x80, bytes(6)) * 50000),
            gif((100, 100), gif_desc(100, 100) * 10000),
            gif(body=(b"\x21\xfe\x01a\x00" + gif_desc(1, 1))
                * 50000),
        ]
        for data in shapes:
            with self.subTest(shape=data[13:20]):
                self.assertStoredUnder("dense.gif", data, 4.0)

    def test_dense_anmf_webp_stores(self):
        self.assertStoredUnder(
            "dense.webp", webp([anmf(1, 1)] * 40000), 4.0)
        self.assertStoredUnder(
            "dense.webp",
            webp([vp8x(100, 100)] + [anmf(100, 100)] * 40000),
            4.0)


class TestM2DangerousGeometryRefused(JailCase):
    def test_gif_frame_over_canvas_after_extension_run(self):
        data = gif(body=b"\x21\xfe\x01a\x00" * 50000
                   + gif_desc(2, 1))
        self.assertRefused("dense.gif", data)
        self.assertRefused(
            "audit.zip",
            zip_of([("x.gif", data)], pad_bytes=20000))

    def test_gif_huge_canvas_refused(self):
        self.assertRefused(
            "dense.gif", gif((40000, 10), gif_desc(1, 1)))

    def test_anmf_over_canvas_after_run_refused(self):
        data = webp([vp8x(100, 100)] + [anmf(100, 100)] * 1000
                    + [anmf(101, 100)])
        self.assertRefused("dense.webp", data)


if __name__ == "__main__":
    unittest.main()
