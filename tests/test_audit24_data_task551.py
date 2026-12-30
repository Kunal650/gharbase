"""Task 551: Audit24 data Mediums M1/M2 regression pins.

M1: distinct numeric entities defeated the Audit23
distinct-reference bulk decoder and its bare-digit gates:
a 1,227,112 B zip (4x ~1 MB inner distinct-entity text)
took 12.088 s to store and 11.578 s to extract, against
0.227 s for the same-entity control. The entity-decoded
markdown-link rule is now judged on the raw spelling in
anchor-anchored passes gated on exact ingredient
references, never by decoding the whole window.

M2: dense attribute-bearing tags paid the inert-run regex
at ~0.4 s/MB, zip-amplified (136,616 B <p a=b> zip:
3.520 s store, 4.302 s extract). A window with no
handler/ping/scheme/style-danger trigger shape, no
active-tag candidate, no over-long candidate and no long
quoted string is now proved inert as a whole. The proof
also spells trigger letters in both cases, closing the
Audit23 adaptive proof's blind spot for capital
references (&#79;nclick=, &#74;avascript:) after many
slow tags.

Verdicts are unchanged apart from that strengthening:
active shapes after dense runs still refuse, legitimate
dense shapes still store. Timing bounds are generous for
the shared VM; they pin the order of magnitude against
the pre-fix seconds, not a race.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit24_data_task551 -v
"""

from __future__ import annotations

import io
import os
import random
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S
from gharbase.storage import UploadJail, ValidationError


def zip_of(entries, pad_bytes=120000):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        if pad_bytes:
            z.writestr(
                "pad.bin",
                random.Random(1).randbytes(pad_bytes))
    return bio.getvalue()


DISTINCT = b"".join(b"&#%d;" % i for i in range(1000, 130000))


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(
            os.path.join(self.td.name, "jail"),
            max_owner_bytes=2_000_000_000,
            max_owner_files=100000)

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

    def assertStoredUnder(self, name, data, bound=4.0):
        start = time.perf_counter()
        record = self.assertStored(name, data)
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, bound,
            f"{name} ({len(data)} B) took {elapsed:.3f}s")
        return record

    def assertExtractUnder(self, record, bound=4.0):
        start = time.perf_counter()
        _record, names = self.jail.extract_zip(
            "owner1", record.id)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, bound,
                        f"extract took {elapsed:.3f}s")
        return names


class TestM1DistinctEntitiesFast(JailCase):
    def test_direct_distinct_entities(self):
        self.assertStoredUnder("audit.txt", DISTINCT)

    def test_zip_distinct_entities_store_and_extract(self):
        # Audit shape: 4x ~1 MB inner distinct-entity text
        # plus a ratio pad; 1,227,112 B zip.
        data = zip_of([(f"x{i}.txt", DISTINCT)
                       for i in range(4)])
        self.assertEqual(len(data), 1227112)
        record = self.assertStoredUnder("audit.zip", data)
        names = self.assertExtractUnder(record)
        self.assertIn("x0.txt", names)

    def test_zip_distinct_entities_sprinkled_ingredients(self):
        # Sprinkling the link ingredients (anchor, scheme
        # first letter, colon) into the soup must not bring
        # back a whole-window decode.
        entry = b"](j: " + DISTINCT
        data = zip_of([(f"x{i}.txt", entry)
                       for i in range(4)])
        record = self.assertStoredUnder("audit.zip", data)
        self.assertExtractUnder(record)

    def test_zip_same_entity_control(self):
        data = zip_of([(f"x{i}.txt", b"&#97;" * 200000)
                       for i in range(4)])
        self.assertStoredUnder("audit.zip", data)


class TestM2DenseAttrTagsFast(JailCase):
    def test_zip_p_attr_store_and_extract(self):
        # Audit shape: 8x ~1 MB inner <p a=b> text plus a
        # ratio pad; 136,616 B zip.
        inner = b"<p a=b>x</p>" * (1000000 // 12)
        data = zip_of([(f"x{i}.txt", inner)
                       for i in range(8)])
        self.assertEqual(len(data), 136616)
        record = self.assertStoredUnder("audit.zip", data)
        names = self.assertExtractUnder(record)
        self.assertIn("x0.txt", names)

    def test_zip_attr_shapes(self):
        shapes = [
            b'<p a="b">x</p>',
            b'<p style="color:red">x</p>',
            b'<img srcset="a 1x">',
            b'<a href="https://e.com">x</a>',
            b"<p>x</p>",
            b"<!--x-->",
        ]
        for unit in shapes:
            inner = unit * (1000000 // len(unit))
            data = zip_of([(f"x{i}.txt", inner)
                           for i in range(8)])
            with self.subTest(unit=unit):
                self.assertStoredUnder("audit.zip", data)

    def test_direct_attr_shapes(self):
        for unit in (b"<p a=b>x</p>", b'<p a="b">x</p>',
                     b'<p style="color:red">x</p>',
                     b'<img srcset="a 1x">',
                     b'<a href="https://e.com">x</a>'):
            data = unit * (2000000 // len(unit))
            with self.subTest(unit=unit):
                self.assertStoredUnder("audit.txt", data)


class TestRefusalsPreserved(JailCase):
    def test_active_after_dense_attr_run_refused(self):
        run = b"<p a=b>x</p>" * 50000
        actives = [
            b"<p onclick=alert(1)>",
            b"<p &#79;nclick=alert(1)>",
            b"<p o&#110;click=alert(1)>",
            b'<a href="javascript:alert(1)">x</a>',
            b'<a href="&#74;avascript:alert(1)">x</a>',
            b'<a href="java\xc5\xbfcript:alert(1)">x</a>',
            b'<p style="x:expression(alert(1))">',
            b'<p style="background:url(javascript:x)">',
            b'<img srcset="a 1x, javascript:alert(1)">',
            b'<a ping="https://example.invalid">x</a>',
            b'<iframe src="https://example.invalid"></iframe>',
            b"[x](&#106;avascript:alert(1))",
            b"[x](javascript&#58;alert(1))",
        ]
        for active in actives:
            with self.subTest(active=active[:40]):
                self.assertRefused("dense.txt", run + active)

    def test_active_after_slow_tag_run_refused(self):
        # Entity-bearing quoted values are slow tags; the
        # adaptive remainder proof must not skip a capital
        # reference trigger after them (Audit23 blind spot).
        slow = b'<p title="x&#58;y">x</p>' * 2000
        for active in (
                b"<p &#79;nclick=alert(1)>y</p>",
                b'<a href="&#74;avascript:alert(1)">y</a>',
                b"<p onclick=alert(1)>y</p>"):
            with self.subTest(active=active[:40]):
                self.assertRefused("dense.txt", slow + active)
        self.assertStored(
            "dense.txt", slow + b'<p style="color:red">y</p>')

    def test_active_inner_text_refused(self):
        inner = (b"<p a=b>x</p>" * 50000
                 + b'<a href="javascript:alert(1)">x</a>')
        data = zip_of([("x.txt", inner)], pad_bytes=20000)
        self.assertRefused("audit.zip", data)
        inner = DISTINCT + b"[x](&#106;avascript:alert(1))"
        data = zip_of([("x.txt", inner)], pad_bytes=20000)
        self.assertRefused("audit.zip", data)

    def test_dense_legit_shapes_store(self):
        shapes = [
            b"<p a=b>x</p>" * 50000,
            b'<p title="online">x</p>' * 30000,
            b'<div data-x="1">x</div>' * 30000,
            b'<p style="background:url(https://e.com)">x</p>'
            * 20000,
            b'<p title="data:text/html">x</p>' * 20000,
            b"hello &amp; world " * 30000,
            b"[x](https://example.com) " * 30000,
        ]
        for data in shapes:
            with self.subTest(shape=data[:30]):
                self.assertStoredUnder("dense.txt", data)


class TestEntityMdLinkVerdicts(unittest.TestCase):
    """The raw-spelling entity link check must agree with
    the decoded-window oracle it replaced."""

    CORPUS = [
        "[x](javascript:alert(1))",
        "[x](&#106;avascript:alert(1))",
        "[x](javascript&#58;alert)",
        "[x](java&#9;script:alert)",
        "[x](java&tab;script:alert)",
        "[x](java&t&#97;b;script:alert)",
        "[x](&#74;avascript:alert)",
        "[x](https://e.com)",
        "&#93;&#40;javascript:alert",
        "&#93;(&#106;avascript&#58;x)",
        "[x](data:text/html,<b>)",
        "[x](data&#58;text/html,x)",
        "[ref]: javascript:alert",
        "&#91;ref&#93;: javascript:alert",
        "&#10;[ref]: javascript:alert",
        "&newline;[ref]: javascript:alert",
        "<javascript:alert>",
        "<data:text/html>",
        "[x](&#32;javascript:alert)",
        "[x](javascript&#160;:alert)",
        "[x](javaſcript:alert)",
        "[x](&#x6a;avascript:alert)",
        "[x](&#x6aavascript:alert)",
        "[x](javascript&colon;alert)",
        "[x](javascript&c&#111;lon;alert)",
        "plain &#1000;&#1001; text",
        "[x](data :text/html)",
        "   [a]: javascript:x",
        "    [a]: javascript:x",
        "[a&#93;b]: javascript:x",
        "[a&newline;b]: javascript:x",
        "[x](&#60;javascript:alert)",
        "[" + "&#97;" * 200 + "]: javascript:x",
        "[" + "&#97;" * 201 + "]: javascript:x",
        "[" + "&t&#97;b;" * 200 + "]: javascript:x",
    ]

    def test_agrees_with_decoded_oracle(self):
        for text in self.CORPUS:
            window = text.lower()
            oracle = S._ACTIVE_MD_LINK_RE.search(
                S._html_decode_for_scan(window)) is not None
            with self.subTest(text=text[:40]):
                self.assertEqual(
                    S._entity_md_link_has_active(window),
                    oracle)

    def test_distinct_soup_gate_closed(self):
        window = DISTINCT.decode()
        self.assertFalse(S._entity_md_link_possible(window))
        self.assertFalse(S._entity_md_link_has_active(window))


class TestTagVerdicts(unittest.TestCase):
    def test_benign_and_active(self):
        benign = [
            "<p a=b>x</p>",
            '<p style="color:red">x</p>',
            '<img srcset="a 1x">',
            '<a href="https://e.com">x</a>',
            '<p title="online">x</p>',
            "<p xonclick=alert(1)>x</p>",
            '<p title="data:text/html">x</p>',
            '<p style="background:url(https://e.com)">x</p>',
            "<div data-x=\"1\">x</div>",
        ]
        active = [
            "<p onclick=alert(1)>x</p>",
            "<p &#79;nclick=alert(1)>x</p>",
            "<p o&#110;click=alert(1)>x</p>",
            '<a href="&#74;avascript:alert(1)">x</a>',
            '<a href="javaſcript:alert(1)">x</a>',
            '<p style="x:expression(y)">x</p>',
            '<p style="x:\\65xpression(y)">x</p>',
            '<p style="behavior:url(x)">x</p>',
            '<p style="-moz-binding:url(x)">x</p>',
            '<img srcset="a 1x, javascript:x">',
            '<a ping="https://example.invalid">x</a>',
            '<iframe src="https://example.invalid"></iframe>',
            "<p " + "a=b " * 5000 + ">x</p>",
        ]
        for text in benign:
            with self.subTest(text=text):
                self.assertFalse(
                    S._text_has_active(text.lower()))
        for text in active:
            with self.subTest(text=text):
                self.assertTrue(
                    S._text_has_active(text.lower()))


if __name__ == "__main__":
    unittest.main()
