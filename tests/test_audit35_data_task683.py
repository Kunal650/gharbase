#!/usr/bin/env python3
"""Task 683 (data slice): Audit35 data Medium M1.

The markdown ``data:image/svg+xml`` image-embed check
tokenised the full 8192-char label bound for every
embed, however short the label, so dense short embeds
cost ~15 us/B (8,000 embeds ~5 s, 64,000 ~46 s in the
audit probes) while plain-link and https-embed controls
were bulk-class. The scan now stops at the matching
"[" -- a C-speed clean-label path, then a backward
chunk scan that grows only while the verdict is not
provable inside the chunk -- and the 8192 fail-closed
bound is unchanged.

Verdicts must be identical to the pre-fix logic: this
file carries that logic as an oracle and differential-
tests embed density x label length x entity spelling
against it, plus store/refuse twins on .md/.txt and a
timing regression with a generous-but-meaningful
budget (the pre-fix shapes below took seconds to tens
of seconds; the fixed scan is bulk-class).

Fake data only, offline. Run:
python3 -m unittest tests.test_audit35_data_task683 -v
"""
from __future__ import annotations

import io
import os
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S  # noqa: E402
from gharbase.storage import UploadJail, ValidationError  # noqa: E402

DATA = "da" + "ta:"
SVG = "image/" + "svg+xml"
EMBED = "![a](" + DATA + SVG + ",x)"
LINK = "[a](" + DATA + SVG + ",x)"
ENTITY_BANG_EMBED = "&#33;[a](" + DATA + SVG + ",x)"


def old_md_image_embed(window, close_pos):
    """Pre-fix Audit33 logic, verbatim in shape: tokenise
    the whole 8192-char bound, then balance backwards."""
    start = max(0, close_pos - 8192)
    tokens = []
    for match in S._MD_LABEL_TOKEN_RE.finditer(
            window, start, close_pos):
        text = match.group(0)
        if text in ("\\", "!", "[", "]"):
            kind = text
        else:
            digits = text[2:].rstrip(";")
            code = int(digits[1:], 16) \
                if digits[:1] in ("x", "X") \
                else int(digits, 10)
            kind = chr(code)
        tokens.append((kind, match.start(), match.end()))

    def escaped(index):
        count = 0
        pos = tokens[index][1]
        index -= 1
        while index >= 0 and tokens[index][0] == "\\" \
                and tokens[index][2] == pos:
            count += 1
            pos = tokens[index][1]
            index -= 1
        return count % 2 == 1

    depth = 0
    for index in range(len(tokens) - 1, -1, -1):
        kind = tokens[index][0]
        if kind not in ("[", "]") or escaped(index):
            continue
        if kind == "]":
            depth += 1
        elif depth:
            depth -= 1
        else:
            return index > 0 \
                and tokens[index - 1][0] == "!" \
                and tokens[index - 1][2] == tokens[index][1] \
                and not escaped(index - 1)
    return False


def close_of(text):
    """Index of the closing bracket token of a shape:
    the last literal "]", or the entity spelling of it
    when the shape ends with that instead."""
    for entity in ("&#93;", "&#x5d;", "&#x5D;"):
        if text.endswith(entity):
            return len(text) - len(entity)
    return text.rindex("]")


class TestVerdictDifferential(unittest.TestCase):
    def assertSame(self, text, close_pos=None):
        if close_pos is None:
            close_pos = close_of(text)
        self.assertEqual(
            S._md_image_embed(text, close_pos),
            old_md_image_embed(text, close_pos),
            "text=%r close=%d" % (text[:80], close_pos))

    def test_bound_not_raised(self):
        self.assertEqual(S._MD_LABEL_SCAN_CHARS, 8192)

    def test_curated_shapes_x_label_lengths(self):
        templates = (
            "![{lab}]", "[{lab}]", "x![{lab}]", "1![{lab}]",
            ";![{lab}]", "\\![{lab}]", "\\\\![{lab}]",
            "\\\\\\![{lab}]", "![a [{lab}] b]",
            "![a [b [c]] {lab}]", "![{lab} \\] x]",
            "![{lab} \\[ x]", "[a ![{lab}] b]",
            "![{lab}] [x]", "]![{lab}]", "]]![{lab}]",
            "![{lab}]]", "&#33;[{lab}]", "&#x21;[{lab}]",
            "&#033;[{lab}]", "&#x0021;[{lab}]",
            "!&#91;{lab}]", "&#33;&#91;{lab}]",
            "&#x21;&#x5b;{lab}]", "![{lab}&#93; x]",
            "![{lab}&#x5d; x]", "&#92;![{lab}]",
            "&#x5c;![{lab}]", "&#92;&#92;![{lab}]",
            "\\&#33;[{lab}]", "![{lab}!]", "![{lab}&]",
            "![{lab}&#38;]", "![{lab}&#910;]",
            "![{lab}&#x5bb;]", "a" * 40 + "![{lab}]",
            "1" * 40 + "![{lab}]",
            EMBED + "![{lab}]",
            LINK.replace("[a]", "[{lab}]"),
        )
        for template in templates:
            for length in (0, 1, 2, 10, 28, 29, 30, 31, 32,
                           33, 60, 100, 500, 2000):
                text = template.format(lab="a" * length)
                with self.subTest(
                        template=template[:24], length=length):
                    self.assertSame(text)

    def test_entity_close_spellings(self):
        for text in ("![a&#93;", "[a&#93;", "&#33;[a&#93;",
                     "![a&#x5d;", "![a [b] c&#93;",
                     "\\![a&#93;", "![a\\]b&#93;"):
            with self.subTest(text=text):
                self.assertSame(text)

    def test_label_length_bound_boundary(self):
        # "!" + "[" + label + "]": the bound reaches the
        # "!" exactly at an 8190-char label; one char
        # more and the embed is not provable inside the
        # bound, so it refuses fail-closed, as before.
        for length, expected in ((8189, True), (8190, True),
                                 (8191, False),
                                 (8192, False),
                                 (9000, False)):
            text = "![" + "a" * length + "]"
            with self.subTest(length=length):
                self.assertEqual(
                    S._md_image_embed(text, len(text) - 1),
                    expected)
                self.assertSame(text)
        for length in (8190, 8191, 9000):
            # A link twin never becomes an embed, and a
            # long nested label balances the same way.
            self.assertSame("[" + "a" * length + "]")
            self.assertSame(
                "![a [" + "b" * length + "] c]")

    def test_seeded_random_differential(self):
        pieces = (
            "a", " ", "!", "[", "]", "\\", "\\\\",
            "&#33;", "&#91;", "&#93;", "&#92;",
            "&#x21;", "&#x5b", "&#x5d;", "&#x5c;",
            "&#033;", "&#00091", "&#x005B;", "&", "#",
            ";", "1", "9", "b", "x", "(", ")",
            "&#38;", "&#9;", "&#910;", "&#x5bb;",
            "0" * 40, "a" * 40)
        rng = random.Random(683)
        for _ in range(20000):
            text = "".join(
                rng.choice(pieces)
                for _ in range(rng.randint(0, 14)))
            positions = {len(text)}
            if text:
                positions.add(rng.randint(0, len(text)))
            for close_pos in positions:
                self.assertEqual(
                    S._md_image_embed(text, close_pos),
                    old_md_image_embed(text, close_pos),
                    "text=%r close=%d" % (text, close_pos))


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(
            os.path.join(self.td.name, "jail"),
            max_owner_bytes=10 ** 9, max_owner_files=100000)
        self.count = 0

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def _owner(self):
        self.count += 1
        return "owner%d" % self.count

    def assertStored(self, name, data):
        if isinstance(data, str):
            data = data.encode()
        record = self.jail.store(
            self._owner(), name, io.BytesIO(data))
        self.assertEqual(record.size, len(data))

    def assertRefused(self, name, data):
        if isinstance(data, str):
            data = data.encode()
        with self.assertRaises(ValidationError):
            self.jail.store(
                self._owner(), name, io.BytesIO(data))


class TestStoreRefuseTwins(JailCase):
    def test_embed_stores_link_refuses_md_and_txt(self):
        for name in ("a.md", "a.txt"):
            with self.subTest(name=name):
                self.assertStored(name, EMBED)
                self.assertStored(
                    name, "![a [nested] b]("
                    + DATA + SVG + ",x)")
                self.assertStored(name, ENTITY_BANG_EMBED)
                self.assertStored(
                    name, "!&#91;a](" + DATA + SVG + ",x)")
                self.assertStored(
                    name, "\\\\![a](" + DATA + SVG + ",x)")
                self.assertRefused(name, LINK)
                self.assertRefused(
                    name, "\\![a](" + DATA + SVG + ",x)")
                self.assertRefused(
                    name, "&#92;![a](" + DATA + SVG + ",x)")

    def test_label_bound_boundary_store_refuse(self):
        for length in (100, 8190):
            self.assertStored(
                "a.md",
                "![" + "a" * length + "]("
                + DATA + SVG + ",x)")
        for length in (8191, 9000):
            self.assertRefused(
                "a.md",
                "![" + "a" * length + "]("
                + DATA + SVG + ",x)")

    def test_dense_embeds_store_dense_links_refuse(self):
        self.assertStored("a.md", EMBED * 8000)
        self.assertStored("a.txt", EMBED * 8000)
        self.assertStored("a.md", ENTITY_BANG_EMBED * 2000)
        self.assertRefused("a.md", LINK * 8000)


class TestTimingRegression(unittest.TestCase):
    """Budgets are ~10x the fixed scan's measured time
    on the audit VM and well under the pre-fix cost of
    the same shapes (dense short embeds ~0.7 ms each,
    entity-bang embeds ~3 ms each), so a return to
    per-embed bound tokenisation fails them."""

    def assertBulk(self, text, budget):
        start = time.perf_counter()
        verdict = S._text_has_active(text.lower())
        elapsed = time.perf_counter() - start
        self.assertFalse(verdict)
        self.assertLess(
            elapsed, budget,
            "%d chars took %.3fs (budget %.1fs)"
            % (len(text), elapsed, budget))

    def test_dense_short_embeds_bulk(self):
        self.assertBulk(EMBED * 16000, 2.0)

    def test_dense_entity_spelled_embeds_bulk(self):
        self.assertBulk(ENTITY_BANG_EMBED * 8000, 2.0)
        self.assertBulk(
            ("!&#91;a](" + DATA + SVG + ",x)") * 8000, 2.0)

    def test_label_length_density_bulk(self):
        self.assertBulk(
            ("![" + "a" * 100 + "](" + DATA + SVG + ",x)")
            * 4000, 1.5)
        self.assertBulk(
            ("![a [b] c](" + DATA + SVG + ",x)") * 8000,
            2.0)


if __name__ == "__main__":
    unittest.main()
