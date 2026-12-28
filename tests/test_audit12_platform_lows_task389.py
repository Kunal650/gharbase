"""Audit12 platform Low L1 (Task 389, Wave 49).

Scanner evaded by a comment-split secret: a key shape split by a
block comment scanned clean while plain / zero-width / quote-joined
variants were caught. The joined re-scan now also runs on
comment-stripped variants (block comments under first-close and
nested readings, plus // and # line comments in split-secret
position), in addition to -- never instead of -- the original text.

All fake secrets and comment markers are CONSTRUCTED at runtime so
this file itself stays clean when the scanner runs over the repo.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import scanner  # noqa: E402

# Fake shapes, split literals / repetition only.
KEY = "sk-" + "live-" + "A1b2C3d4" * 3
GH = "ghp_" + "aB3" * 12
AWS = "".join(("AKIA", "IOSFODNN7EXAMPLE"[:16]))
STRIPE = "sk_" + "live_" + "aB3dEf6h" * 2

BLOCK = "/" + "*" + "x" + "*" + "/"
HTML = "<" + "!--x--" + ">"
OCAML = "(" + "*x*" + ")"
HASKELL = "{" + "-x-" + "}"
LUA = "-" + "-[[x]]"
SLASH = "/" + "/x"
HASH = "#" + "x"


def patterns(text, **kw):
    kw.setdefault("allow_exemptions", False)
    return {f.pattern for f in scanner.scan_text(text, **kw)}


def split_by(secret, marker, at=10):
    return secret[:at] + marker + secret[at:]


class BlockCommentSplitTest(unittest.TestCase):
    def test_probe_shape_caught(self):
        # The exact Audit12 probe shape.
        self.assertIn("openai-style-key", patterns(split_by(KEY, BLOCK)))

    def test_block_comment_variants_caught(self):
        variants = {
            "long_comment": split_by(
                KEY, "/" + "* " + "padding " * 80 + "*" + "/"),
            "multiline_comment": split_by(
                KEY, "/" + "*\nnote\n*" + "/"),
            "empty_comment": split_by(KEY, "/" + "**" + "/"),
            "quoted_fragments": '"' + KEY[:10] + '"' + BLOCK
                + '"' + KEY[10:] + '"',
            "concat_comment_before_plus": '"' + KEY[:10] + '" '
                + BLOCK + ' + "' + KEY[10:] + '"',
            "concat_comment_after_plus": '"' + KEY[:10] + '" + '
                + BLOCK + ' "' + KEY[10:] + '"',
            "three_fragments": KEY[:8] + BLOCK + KEY[8:16]
                + BLOCK.replace("x", "y") + KEY[16:],
            "html_comment": split_by(KEY, HTML),
            "ocaml_comment": split_by(KEY, OCAML),
            "haskell_comment": split_by(KEY, HASKELL),
            "lua_block_comment": split_by(KEY, LUA),
        }
        for name, text in variants.items():
            with self.subTest(name=name):
                self.assertIn("openai-style-key", patterns(text))

    def test_nested_and_first_close_readings_both_caught(self):
        # Nested reading (Rust/Haskell): the whole nested comment
        # must go before the fragments join.
        nested = KEY[:10] + "/" + "*/*x*/*" + "/" + KEY[10:]
        self.assertIn("openai-style-key", patterns(nested))
        # First-close reading (C/JS): the comment ends at the first
        # closer even though a second opener sits inside it.
        first_close = KEY[:10] + "/" + "* /*x*" + "/" + KEY[10:]
        self.assertIn("openai-style-key", patterns(first_close))

    def test_other_key_shapes_split_by_block_comment(self):
        cases = {
            "github-token": split_by(GH, BLOCK),
            "aws-access-key-id": split_by(AWS, BLOCK, at=8),
            "stripe-live-key": split_by(STRIPE, BLOCK, at=11),
            "bearer-token": "Bearer " + BLOCK + " " + "aB3dEf6h" * 4,
            "private-key-block": "-----BEGIN " + BLOCK
                + "PRIVATE KEY-----",
        }
        for expected, text in cases.items():
            with self.subTest(expected=expected):
                self.assertIn(expected, patterns(text))

    def test_secret_inside_comment_still_blocks(self):
        # Stripping only adds variants; the original text is always
        # scanned, so a plain secret inside a comment still blocks.
        text = "/" + "* note: " + KEY + " *" + "/"
        self.assertIn("openai-style-key", patterns(text))

    def test_finding_is_redacted(self):
        findings = scanner.scan_text(
            split_by(KEY, BLOCK), allow_exemptions=False)
        self.assertTrue(findings)
        for finding in findings:
            self.assertNotIn(KEY, str(finding))

    def test_cli_no_exemptions_blocks_comment_split(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "note.txt")
            with open(path, "w") as fh:
                fh.write(split_by(KEY, BLOCK) + "\n")
            self.assertEqual(
                scanner.main(["--no-exemptions", path]), 1)


class LineCommentSplitTest(unittest.TestCase):
    def test_token_glued_line_comments_caught(self):
        for name, text in {
                "slash": KEY[:10] + SLASH + "\n" + KEY[10:],
                "hash": KEY[:10] + HASH + "\n" + KEY[10:],
                "slash_indented_continuation":
                    KEY[:10] + SLASH + "\n    " + KEY[10:],
                }.items():
            with self.subTest(name=name):
                self.assertIn("openai-style-key", patterns(text))

    def test_quoted_concat_with_line_comment_caught(self):
        variants = {
            "slash_before_plus": '"' + KEY[:10] + '" ' + SLASH
                + '\n+ "' + KEY[10:] + '"',
            "hash_implicit_concat": '"' + KEY[:10] + '" ' + HASH
                + '\n"' + KEY[10:] + '"',
            "slash_after_plus": '"' + KEY[:10] + '" + ' + SLASH
                + '\n"' + KEY[10:] + '"',
        }
        for name, text in variants.items():
            with self.subTest(name=name):
                self.assertIn("openai-style-key", patterns(text))


class NoFalsePositivesTest(unittest.TestCase):
    def test_legitimate_code_and_docs_stay_clean(self):
        clean = {
            "js_block_comment":
                "const total = price /* tax included */ * qty;\n"
                "const label = first + last;",
            "license_header":
                "/* Copyright the contributors. MIT licensed. */\n"
                "const value = compute_total();",
            "glob_patterns":
                "templates/*/seed.json and docs/**/*.md are scanned",
            "glob_after_prefix_mention":
                "the sk- prefix is documented; glob src/*/x and "
                "docs/**/y are paths, not secrets",
            "floor_division":
                "x = total//count  # average per item\n"
                "result = compute_something_long_here()",
            "url":
                "see https://example.invalid/some/long/path\n"
                "the next line of prose follows here",
            "markdown_heading":
                "some prose ending here\n# A Heading\n"
                "more prose follows on this line",
            "css":
                ".card { color: #fff; /* brand */ margin: 0; }",
            "python_trailing_comment":
                "value = compute_total()  # sum of line items\n"
                "print(value)",
            "comment_markers_in_string":
                'label = "a /* not a comment */ b"\nprint(label)',
            "shebang":
                "#!/usr/bin/env python3\nprint('hello world')",
            "anchor":
                "see page#section for details\n"
                "and the following paragraph of text",
            "html_comment_in_docs":
                "intro text <!-- editor note --> more text here\n"
                "a second ordinary line follows",
        }
        for name, text in clean.items():
            with self.subTest(name=name):
                self.assertEqual(
                    scanner.scan_text(text, allow_exemptions=False),
                    [])

    def test_documented_example_exemption_unchanged(self):
        # A plain documented fake example with a reasoned marker
        # still exempts in the default scan; a comment-split shape
        # is not exempted by a marker (same as quote-joined splits).
        allow = ("scan-allow: openai-style-key "
                 "documented fake example")
        self.assertEqual(
            scanner.scan_text(f"example {KEY} {allow}"), [])
        self.assertIn(
            "openai-style-key",
            {f.pattern for f in scanner.scan_text(
                f"example {split_by(KEY, BLOCK)} {allow}")})


class DocumentedLimitsTest(unittest.TestCase):
    """Shapes deliberately not stripped, recorded honestly."""

    def test_unterminated_block_comment_left_in_place(self):
        # In real code it comments out the rest of the file; the
        # fragments never rejoin. A plain secret after it would
        # still block via the original-text scan.
        text = KEY[:10] + "/" + "*x" + KEY[10:]
        self.assertNotIn("openai-style-key", patterns(text))
        self.assertIn("openai-style-key",
                      patterns("/" + "*x " + KEY))

    def test_semicolon_and_percent_not_stripped(self):
        # Statement terminators / format markers in ordinary code;
        # stripping them to end-of-line would manufacture joins
        # across unrelated lines.
        for marker in (";x", "%x"):
            with self.subTest(marker=marker):
                text = KEY[:10] + marker + "\n" + KEY[10:]
                self.assertNotIn("openai-style-key", patterns(text))

    def test_space_flanked_bare_fragments_not_joined(self):
        # Spaces themselves break the token; there is no code
        # reconstruction that rejoins bare space-separated pieces.
        text = KEY[:10] + " " + BLOCK + " " + KEY[10:]
        self.assertNotIn("openai-style-key", patterns(text))


if __name__ == "__main__":
    unittest.main()
