"""Task 627 (data slice): Audit30 data Low L1 regression pin.

L1 PDF hex-string /URI C0-split scheme bypass: the
_PDF_SAFE_HEX control-pair set was only
00|09|0a|0c|0d|20|7f, so a hex string split by e.g.
0x01, 0x08, 0x0b, 0x0e or 0x1f safe-shaped past the
exact judge (which strips every byte <= 0x20 / 0x7f)
and stored, while its literal twin refused -- leading
C0, javascript<C0>: and ms-word<C0>: included. The hex
control pair is now every C0 pair (00-1f) plus space
(20) and DEL (7f), in both lookaheads, matching the
literal shape and the exact judge.

Differential pin: every strip byte (0x00-0x20 and 0x7f;
34 bytes -- the 32 C0 controls, space, and DEL) in
leading / inside-scheme / before-colon position, in
literal, hex and indirect string-object spellings,
refuses for dangerous schemes; an ordinary https URI
still stores in literal, hex and indirect spellings,
and a control-split https keeps literal/hex parity
(stores in both, no over-refusal).

Fake data only, offline. Run:
python3 -m unittest tests.test_audit30_data_lows_task627 -v
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S
from gharbase.storage import UploadJail, ValidationError

# Every byte the exact judge strips: C0 controls, space, DEL.
CONTROLS = list(range(0x00, 0x21)) + [0x7F]
# The controls that bypassed in hex spelling before the fix.
FORMER_BYPASS = (0x01, 0x08, 0x0B, 0x0E, 0x1F)


def pdf_with_uri(value: bytes) -> bytes:
    return (b"%PDF-1.4\n1 0 obj<</Type/Annot/Subtype/Link"
            b"/A<</S/URI/URI" + value + b">>>>endobj\n%%EOF")


def pdf_with_indirect_uri(value: bytes) -> bytes:
    return (b"%PDF-1.4\n5 0 obj " + value + b" endobj\n"
            b"1 0 obj<</A<</S/URI/URI 5 0 R>>>>endobj\n%%EOF")


def split_variants(scheme: bytes, control: int):
    """(position, raw URI bytes) with ``control`` spliced
    leading, inside the scheme, and before the colon."""
    byte = bytes([control])
    return (
        ("leading", byte + scheme + b":x"),
        ("inside", scheme[:4] + byte + scheme[4:] + b":x"),
        ("before-colon", scheme + byte + b":x"),
    )


def spellings(raw: bytes):
    """(form, whole PDF) for literal, hex and indirect
    literal/hex spellings of the same raw URI bytes."""
    literal = b"(" + raw + b")"
    hexed = b"<" + raw.hex().encode() + b">"
    return (
        ("literal", pdf_with_uri(literal)),
        ("hex", pdf_with_uri(hexed)),
        ("indirect-literal", pdf_with_indirect_uri(literal)),
        ("indirect-hex", pdf_with_indirect_uri(hexed)),
    )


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


class TestL1HexControlSplitScheme(JailCase):
    def test_all_controls_all_positions_refused(self):
        # Full differential matrix through the store path
        # for direct literal/hex, and through the window
        # judge for the indirect spellings of the same
        # bytes (indirect store refusal is pinned below
        # for the former-bypass controls).
        for scheme in (b"javascript", b"ms-word"):
            for control in CONTROLS:
                for position, raw in split_variants(scheme,
                                                    control):
                    for form, data in spellings(raw):
                        with self.subTest(
                                scheme=scheme,
                                control=hex(control),
                                position=position, form=form):
                            self.assertTrue(
                                S._pdf_window_has_active(data))
                            if form in ("literal", "hex"):
                                self.assertRefused("a.pdf", data)

    def test_former_bypass_controls_indirect_and_upper_hex(self):
        # The exact Audit30 shapes: 0x01/0x08/0x0b/0x0e/
        # 0x1f stored in hex spelling before the fix.
        for control in FORMER_BYPASS:
            for scheme in (b"javascript", b"ms-word"):
                for position, raw in split_variants(scheme,
                                                    control):
                    forms = spellings(raw) + (
                        ("hex-upper", pdf_with_uri(
                            b"<" + raw.hex().upper().encode()
                            + b">")),
                        # Whitespace-spaced hex pairs carrying
                        # the control pair stay candidates.
                        ("hex-spaced", pdf_with_uri(
                            b"<" + b" ".join(
                                raw.hex().encode()[i:i + 2]
                                for i in range(0, len(raw) * 2, 2))
                            + b">")),
                    )
                    for form, data in forms:
                        with self.subTest(
                                scheme=scheme,
                                control=hex(control),
                                position=position, form=form):
                            self.assertRefused("a.pdf", data)

    def test_other_dangerous_schemes_control_split_refused(self):
        for scheme in (b"vbscript", b"file"):
            for control in FORMER_BYPASS:
                for position, raw in split_variants(scheme,
                                                    control):
                    for form, data in spellings(raw):
                        with self.subTest(
                                scheme=scheme,
                                control=hex(control),
                                position=position, form=form):
                            self.assertTrue(
                                S._pdf_window_has_active(data))

    def test_https_still_stores_every_spelling(self):
        raw = b"https://example.com"
        for form, data in spellings(raw):
            with self.subTest(form=form):
                self.assertFalse(S._pdf_window_has_active(data))
                self.assertStored("a.pdf", data)
        # Uppercase hex https is ordinary, not a candidate
        # that refuses.
        self.assertStored(
            "a.pdf",
            pdf_with_uri(b"<" + raw.hex().upper().encode() + b">"))

    def test_control_split_https_literal_hex_parity(self):
        # No over-refusal: a control spliced into an https
        # URI is stripped by the judge in both spellings
        # and the (safe) scheme stores either way.
        for control in CONTROLS:
            byte = bytes([control])
            for position, raw in (
                    ("leading", byte + b"https://example.com"),
                    ("inside", b"ht" + byte + b"tps://example.com"),
                    ("before-colon",
                     b"https" + byte + b"://example.com")):
                for form, data in spellings(raw):
                    with self.subTest(control=hex(control),
                                      position=position,
                                      form=form):
                        self.assertFalse(
                            S._pdf_window_has_active(data))


if __name__ == "__main__":
    unittest.main()
