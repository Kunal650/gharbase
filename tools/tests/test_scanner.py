"""Scanner tests. All fake secrets are CONSTRUCTED at runtime so this file
itself stays clean when the scanner runs over the repo."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import scanner  # noqa: E402


def patterns(text):
    return {f.pattern for f in scanner.scan_text(text)}


class TestScannerCatches(unittest.TestCase):
    def test_fake_api_key_caught_and_redacted(self):
        fake = "".join(("sk-", "Ab3dEf6hIjKlMnOpQrStUvWx"))  # fake, constructed
        findings = scanner.scan_text(f"key for demo: {fake}")
        self.assertIn("openai-style-key", {f.pattern for f in findings})
        for f in findings:
            self.assertNotIn(fake, str(f))  # full value never reported

    def test_known_credential_shapes(self):
        cases = {
            "aws-access-key-id": "".join(("AKIA", "IOSFODNN7EXAMPLE"[:16])),
            "github-token": "ghp_" + "aB3" * 12,
            "google-api-key": "AIza" + "SyA" + "x" * 32,
            "slack-token": "".join(("xoxb-", "1234567890-abcdefghij")),
            "stripe-live-key": "".join(("sk_live_", "aB3dEf6hIjKlMnOp")),
            "private-key-block": "".join(("-----BEGIN ", "RSA PRIVATE KEY-----")),
            "bearer-token": "".join(["Auth", "oriz", "atio", "n: B", "eare", "r aB", "3dEf", "6haB", "3dEf", "6haB", "3dEf", "6haB", "3dEf", "6h"]),
            "credential-assignment": 'password = "' + "hunter2hunter2" + '"',
            "connection-string-password":
                "postgres://admin:" + "s3cretpw" + "@db.internal:5432/app",
        }
        for expected, text in cases.items():
            with self.subTest(expected=expected):
                self.assertIn(expected, patterns(text))

    def test_indian_pii_shapes(self):
        cases = {
            "india-pan": "PAN is " + "ABCDE" + "1234" + "F",
            "india-aadhaar": "id " + "2345" + " " + "6789" + " " + "0123",
            # 9876543210 is an exact allowlisted fixture (see below);
            # a neighbouring number must still be caught.
            "india-mobile": "call " + "98" + "7654" + "3211" + " now",
            "upi-id": "pay to " + "someone" + "@" + "okhdfcbank",
            "email-address": "mail " + "real.person" + "@" + "gmail.com",
        }
        for expected, text in cases.items():
            with self.subTest(expected=expected):
                self.assertIn(expected, patterns(text))

    def test_payment_card_luhn(self):
        fake_card = "4111" + "1111" + "1111" + "1111"  # classic test number
        self.assertIn("payment-card-number", patterns(f"card {fake_card}"))

    def test_high_entropy_token(self):
        tok = "aB3dEf6h" + "IjKlMnOp" + "QrStUvWx" + "Yz012345"
        self.assertIn("high-entropy-token", patterns(f"blob {tok} end"))


class TestScannerClean(unittest.TestCase):
    def test_plain_project_text_is_clean(self):
        text = ("GharBase: 8 / 10,000 tasks passed. Revenue ₹0, cost ₹0. "
                "Wave 2 builds the ledger tooling in Python stdlib.")
        self.assertEqual(scanner.scan_text(text), [])

    def test_sha256_and_git_hashes_not_flagged(self):
        text = ("artifact_sha256 107acf724b839aead78ed0845a85fc3cd9160686f"
                "22b439cb2e23030c3187bad head abc1234")
        self.assertEqual(scanner.scan_text(text), [])

    def test_fake_demo_email_allowed(self):
        self.assertEqual(
            scanner.scan_text("demo user: demo-shop@example.invalid"), [])

    def test_reasoned_allow_marker_exempts_named_pattern(self):
        fake = "".join(("sk-", "Ab3dEf6hIjKlMnOpQrStUvWx"))
        line = (f"example shape {fake}  "
                "scan-allow: openai-style-key documented fake example")
        self.assertEqual(scanner.scan_text(line), [])

    def test_bare_allow_marker_without_reason_does_not_exempt(self):
        fake = "".join(("sk-", "Ab3dEf6hIjKlMnOpQrStUvWx"))
        self.assertTrue(scanner.scan_text(f"{fake} scan-allow:"))

    def test_scan_paths_walks_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "clean.md"), "w") as fh:
                fh.write("nothing secret here\n")
            with open(os.path.join(tmp, "dirty.md"), "w") as fh:
                fh.write("token: " + "ghp_" + "aB3" * 12 + "\n")
            findings = scanner.scan_paths([tmp])
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].source.endswith("dirty.md"))

    def test_digit_run_inside_sha256_hash_is_not_a_mobile(self):
        # Task 43: seeded ledger hashes contained mobile-shaped digit
        # runs; scanning the raw ledger file must not flag its hashes,
        # while a real mobile in prose still blocks.
        fake_hash = "a" * 20 + "6951" + "234567" + "b" * 34
        self.assertEqual(len(fake_hash), 64)
        self.assertEqual(
            scanner.scan_text(f'"hash":"{fake_hash}"'), [])
        real = "call " + "98123" + "45670" + " now"  # not a fixture value
        self.assertTrue(scanner.scan_text(real))

    def test_luhn_run_inside_sha256_hash_is_not_a_card(self):
        # Task 48: a ledger entry hash contained a Luhn-valid digit run
        # and false-flagged as a payment card. Inside a >=32-char hex
        # token with a hex letter it is a hash; standalone it still blocks.
        fake_card = "4111" + "1111" + "1111" + "1111"  # Luhn-valid
        fake_hash = "c" * 24 + fake_card + "d" * 24
        self.assertEqual(len(fake_hash), 64)
        self.assertEqual(
            scanner.scan_text(f'"hash":"{fake_hash}"'), [])
        self.assertIn("payment-card-number",
                      patterns(f"card {fake_card}"))
        # A long all-digit token is never exempted by the hex rule, and
        # a spaced card still blocks.
        line = "9" * 20 + fake_card + "9" * 20
        self.assertFalse(scanner._inside_hex_token(line, 20, 36))
        spaced = "4111 " + "1111 " + "1111 " + "1111"
        self.assertIn("payment-card-number", patterns(f"card {spaced}"))

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = os.path.join(tmp, "clean.md")
            with open(clean, "w") as fh:
                fh.write("clean\n")
            self.assertEqual(scanner.main([clean]), 0)
            dirty = os.path.join(tmp, "dirty.md")
            with open(dirty, "w") as fh:
                fh.write("".join(("sk-", "Ab3dEf6hIjKlMnOpQrStUvWx")) + "\n")
            self.assertEqual(scanner.main([dirty]), 1)


FAKE_KEY = "".join(("sk-", "Ab3dEf6hIjKlMnOpQrStUvWx"))
FAKE_GH = "ghp_" + "aB3" * 12
ALLOW_KEY = "scan-allow: openai-style-key documented fake example"


class TestScanAllowNarrowing(unittest.TestCase):
    """Audit H3: an exemption is one named pattern, one line, reasoned."""

    def test_old_reason_only_form_no_longer_exempts(self):
        line = f"example {FAKE_KEY} scan-allow: documented fake example"
        self.assertIn("openai-style-key", patterns(line))

    def test_allow_exempts_only_named_pattern_on_line(self):
        line = f"{FAKE_KEY} and {FAKE_GH} {ALLOW_KEY}"
        found = patterns(line)
        self.assertNotIn("openai-style-key", found)
        self.assertIn("github-token", found)  # other pattern still blocks

    def test_allow_does_not_exempt_match_after_marker(self):
        line = f"shape {ALLOW_KEY} then {FAKE_KEY}"
        self.assertIn("openai-style-key", patterns(line))

    def test_unknown_pattern_and_short_reason_do_not_exempt(self):
        self.assertTrue(scanner.scan_text(
            f"{FAKE_KEY} scan-allow: made-up-pattern documented fake example"))
        self.assertTrue(scanner.scan_text(
            f"{FAKE_KEY} scan-allow: openai-style-key fake"))

    def test_two_markers_exempt_nothing(self):
        line = f"{FAKE_KEY} {ALLOW_KEY} {ALLOW_KEY}"
        self.assertIn("openai-style-key", patterns(line))

    def test_allow_exemptions_false_ignores_marker(self):
        line = f"example {FAKE_KEY} {ALLOW_KEY}"
        self.assertEqual(scanner.scan_text(line), [])
        self.assertIn("openai-style-key",
                      {f.pattern for f in scanner.scan_text(
                          line, allow_exemptions=False)})

    def test_marker_on_other_line_does_not_exempt(self):
        text = f"{ALLOW_KEY}\n{FAKE_KEY}\n"
        self.assertIn("openai-style-key", patterns(text))


class TestFixtureAllowlist(unittest.TestCase):
    """Audit M1: exact-value fixtures pass; neighbours and keys still block."""

    def test_example_in_fixture_emails_pass(self):
        for addr in ("owner@example.in", "staff@example.in",
                     "ramesh@example.in", "demo@example.net",
                     "shop@dukaan.example", "x@y.invalid"):
            with self.subTest(addr=addr):
                self.assertEqual(scanner.scan_text(f"user {addr}"), [])

    def test_email_lookalikes_still_block(self):
        for addr in ("owner@" + "fakeexample.in",
                     "owner@example.in" + ".evil.com",
                     "owner@sub.example" + ".in",
                     "real.person" + "@" + "gmail.com"):
            with self.subTest(addr=addr):
                self.assertIn("email-address", patterns(f"user {addr}"))

    def test_exact_fixture_mobiles_pass_neighbours_block(self):
        self.assertEqual(scanner.scan_text("deny-list 9876543210 entry"), [])
        self.assertEqual(scanner.scan_text("call +91 9876543210"), [])
        self.assertEqual(scanner.scan_text("phone 9000000001 fixture"), [])
        # Wave3 template demo seed phones (exact list in scanner.py).
        for num in ("9000000002", "9000000011", "9000000032"):
            self.assertEqual(scanner.scan_text(f"seed phone {num}"), [])
        for num in ("987654321" + "1", "900000000" + "3", "981234567" + "8"):
            with self.subTest(num=num):
                self.assertIn("india-mobile", patterns(f"call {num} now"))

    def test_exact_fixture_credential_value_passes_others_block(self):
        self.assertEqual(scanner.scan_text('secret = "do-not-ship"'), [])
        for value in ("do-not-ship" + "-now", "hunter2" + "hunter2"):
            with self.subTest(value=value):
                self.assertIn("credential-assignment",
                              patterns(f'secret = "{value}"'))

    def test_allowlist_cannot_hide_key_shapes(self):
        # Even if a key value were (mis)added to the allowlist, patterns
        # outside the allowlistable set are never exempted by it.
        for pattern in ("openai-style-key", "github-token", "aws-access-key-id",
                        "private-key-block", "jwt", "bearer-token",
                        "india-pan", "payment-card-number"):
            with self.subTest(pattern=pattern):
                self.assertFalse(scanner._is_allowlisted(pattern, FAKE_KEY))
        self.assertIn("openai-style-key",
                      patterns(f"owner@example.in key {FAKE_KEY}"))
        self.assertIn("openai-style-key",
                      patterns(f"phone 9000000001 key {FAKE_KEY}"))

    def test_real_fake_key_still_blocked_plain(self):
        self.assertIn("openai-style-key", patterns(f"key {FAKE_KEY}"))


class TestScanPathsExemptionScope(unittest.TestCase):
    """scan-allow is honoured in docs/tests only, never production/JSONL."""

    def _scan_one(self, name, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(f"example {FAKE_KEY} {ALLOW_KEY}\n")
            return scanner.scan_paths([path], **kw)

    def test_docs_and_test_files_may_exempt(self):
        for name in ("guide.md", "notes.txt", "test_demo.py",
                     os.path.join("tests", "demo.py")):
            with self.subTest(name=name):
                self.assertEqual(self._scan_one(name), [])

    def test_production_and_ledger_files_cannot_exempt(self):
        for name in ("app.py", "config.json", "ledger.jsonl", "data.csv"):
            with self.subTest(name=name):
                self.assertTrue(self._scan_one(name))

    def test_no_exemptions_flag_disables_everywhere(self):
        self.assertTrue(self._scan_one("guide.md", allow_exemptions=False))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "guide.md")
            with open(path, "w") as fh:
                fh.write(f"example {FAKE_KEY} {ALLOW_KEY}\n")
            self.assertEqual(scanner.main([path]), 0)
            self.assertEqual(scanner.main(["--no-exemptions", path]), 1)


if __name__ == "__main__":
    unittest.main()
