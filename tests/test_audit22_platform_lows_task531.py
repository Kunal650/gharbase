"""Audit22 platform Lows L1-L5 (Task 531).

Fake credential/PII shapes are built at runtime by
concatenation so this file itself stays scanner-clean.
Mediums M1-M3 are Task 527, not covered here.
"""

import hashlib
import os
import stat
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "pilot"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))
import scanner  # noqa: E402
import doctor  # noqa: E402
import load_demo  # noqa: E402
import start_pilot  # noqa: E402

from gharbase import encrypted_backup as eb  # noqa: E402
from gharbase.email_otp import (  # noqa: E402
    EmailConfigError, _validate_smtp_host)
from gharbase.proxy import (  # noqa: E402
    ProxyConfigError, host_allowed, normalise_allowed_hosts)
from gharbase.webhooks import (  # noqa: E402
    WebhookError, validate_webhook_url)
from gharbase_sdk import GharBaseClient  # noqa: E402
from gharbase_sdk.errors import ValidationError  # noqa: E402

FAKE = "FAKE" + "SECRETVALUE" + "1234567890"
SHAPES = [
    ("credential-assignment",
     "pass" + "word = \"" + FAKE + "\""),
    ("email-address",
     "mail " + "kunal.test" + "@" + "mail.example.org"),
    ("india-pan", "pan " + "ABCDE" + "1234" + "F"),
    ("india-mobile", "phone: " + "87654" + "32109"),
    ("upi-id", "upi " + "someone" + "@" + "okhdfcbank"),
]
WIDE_ENCODINGS = ["utf-16-le", "utf-16-be", "utf-32-le",
                  "utf-32-be", "utf-16", "utf-32"]
IGNORED = ["\u00ad", "\u034f", "\u1806", "\u200b",
           "\u2060", "\ufeff"]


class L1ScannerWideEncodingTest(unittest.TestCase):
    def _scan_bytes(self, raw, name="note.txt"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_bytes(raw)
            return scanner.scan_paths(
                [str(path)], allow_exemptions=False)

    def test_shapes_block_in_wide_encodings_like_utf8(self):
        for pattern, line in SHAPES:
            text = "pehli line\n" + line + "\n"
            utf8 = self._scan_bytes(text.encode("utf-8"))
            self.assertIn(pattern,
                          [f.pattern for f in utf8], line)
            for enc in WIDE_ENCODINGS:
                with self.subTest(pattern=pattern, enc=enc):
                    findings = self._scan_bytes(text.encode(enc))
                    hits = [f for f in findings
                            if f.pattern == pattern]
                    self.assertTrue(hits, (enc, findings))
                    self.assertEqual(hits[0].line_no, 2)

    def test_legit_wide_text_passes(self):
        clean = ("Namaste dukaan, sab theek hai.\n"
                 "Kal 12 item aayenge, bill baad me.\n")
        for enc in WIDE_ENCODINGS + ["utf-8"]:
            with self.subTest(enc=enc):
                self.assertEqual(
                    self._scan_bytes(clean.encode(enc)), [])

    def test_mostly_hindi_wide_text_still_blocks_ascii_shape(self):
        # NUL-lane sniff is inconclusive for Devanagari-heavy
        # UTF-16; the NUL-stripped reading must still catch
        # the ASCII assignment shape.
        text = ("नमस्ते दुकान कैसी है आज का हिसाब देखो\n" * 20
                + SHAPES[0][1] + "\n")
        findings = self._scan_bytes(text.encode("utf-16-le"))
        self.assertIn("credential-assignment",
                      [f.pattern for f in findings])

    def test_binaryish_files_do_not_crash_or_hang(self):
        for raw in (bytes(range(256)) * 64,
                    b"\x89PNG\r\n\x1a\n" + bytes(4096),
                    b"\xff\xfe" + b"\x00" * 999,
                    b"a\x00b\x00" * 5000):
            findings = self._scan_bytes(raw, name="blob.bin")
            self.assertIsInstance(findings, list)


class L2IdnaIgnoredCharTest(unittest.TestCase):
    def test_webhook_refuses_ignored_chars(self):
        for ch in IGNORED:
            url = f"https://münchen{ch}.example.com/hook"
            with self.subTest(ch=hex(ord(ch))):
                with self.assertRaises(WebhookError):
                    validate_webhook_url(url)
        # Legit IDN unchanged; deviation refusal unchanged.
        parsed = validate_webhook_url(
            "https://münchen.example.com/hook")
        self.assertEqual(parsed.host,
                         "xn--mnchen-3ya.example.com")
        with self.assertRaises(WebhookError):
            validate_webhook_url("https://faß.example.com/hook")

    def test_proxy_refuses_ignored_chars(self):
        for ch in IGNORED:
            host = f"münchen{ch}.example.com"
            with self.subTest(ch=hex(ord(ch))):
                with self.assertRaises(ProxyConfigError):
                    normalise_allowed_hosts([host])
                self.assertFalse(host_allowed(
                    host, ("xn--mnchen-3ya.example.com",)))
        self.assertEqual(
            normalise_allowed_hosts(["münchen.example.com"]),
            ("xn--mnchen-3ya.example.com",))
        with self.assertRaises(ProxyConfigError):
            normalise_allowed_hosts(["faß.example.com"])

    def test_python_sdk_refuses_ignored_chars(self):
        for ch in IGNORED:
            with self.subTest(ch=hex(ord(ch))):
                with self.assertRaises(ValidationError):
                    GharBaseClient(
                        f"https://münchen{ch}.example.com")
        client = GharBaseClient("https://münchen.example.com")
        self.assertEqual(client.base_url,
                         "https://xn--mnchen-3ya.example.com")
        with self.assertRaises(ValidationError):
            GharBaseClient("https://faß.example.com")

    def test_smtp_host_refuses_ignored_chars(self):
        # Same shape as L2, coordinator-added: SMTP host.
        for ch in IGNORED:
            with self.subTest(ch=hex(ord(ch))):
                with self.assertRaises(EmailConfigError):
                    _validate_smtp_host(
                        f"münchen{ch}.example.com")
        self.assertEqual(
            _validate_smtp_host("münchen.example.com"),
            "xn--mnchen-3ya.example.com")


@unittest.skipUnless(eb.libsodium_status()["available"],
                     "libsodium not present on this machine")
class L3EncryptedBackupNfcTest(unittest.TestCase):
    NFC_PW = unicodedata.normalize(
        "NFC", "café-lamba-passphrase-42")
    NFD_PW = unicodedata.normalize(
        "NFD", "café-lamba-passphrase-42")

    def setUp(self):
        self.assertNotEqual(self.NFC_PW, self.NFD_PW)
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.plain = self.root / "plain.zip"
        self.plain.write_bytes(b"fake-zip-payload" * 100)

    def tearDown(self):
        self.tmp.cleanup()

    def test_nfc_encrypt_nfd_decrypt(self):
        enc = self.root / "a.gbenc"
        eb.encrypt_backup_file(self.plain, enc, self.NFC_PW)
        out = self.root / "out.zip"
        eb.decrypt_backup_file(enc, out, self.NFD_PW)
        self.assertEqual(out.read_bytes(),
                         self.plain.read_bytes())

    def test_nfd_encrypt_nfc_decrypt(self):
        enc = self.root / "b.gbenc"
        eb.encrypt_backup_file(self.plain, enc, self.NFD_PW)
        out = self.root / "out.zip"
        eb.decrypt_backup_file(enc, out, self.NFC_PW)
        self.assertEqual(out.read_bytes(),
                         self.plain.read_bytes())

    def test_legacy_raw_nfd_file_still_decrypts(self):
        # Simulate a pre-fix .gbenc: key derived from the raw
        # (non-NFC) spelling exactly as the old code did.
        def legacy_derive(password, salt, n, r, p, **_kw):
            return hashlib.scrypt(
                password.encode("utf-8"), salt=bytes(salt),
                n=n, r=r, p=p, dklen=eb._KEY_BYTES,
                maxmem=256 * 1024 * 1024)

        enc = self.root / "legacy.gbenc"
        with mock.patch.object(eb, "_derive_key",
                               legacy_derive):
            eb.encrypt_backup_file(self.plain, enc, self.NFD_PW)
        out = self.root / "out.zip"
        eb.decrypt_backup_file(enc, out, self.NFD_PW)
        self.assertEqual(out.read_bytes(),
                         self.plain.read_bytes())

    def test_wrong_password_refused_no_output(self):
        enc = self.root / "c.gbenc"
        eb.encrypt_backup_file(self.plain, enc, self.NFC_PW)
        out = self.root / "out.zip"
        with self.assertRaises(eb.WrongPasswordError):
            eb.decrypt_backup_file(
                enc, out,
                unicodedata.normalize(
                    "NFD", "galat-lamba-passphrase-99"))
        self.assertFalse(out.exists())


class L4PilotSymlinkTest(unittest.TestCase):
    def _symlink_to_empty(self, tmp):
        target = Path(tmp) / "victim"
        target.mkdir()
        os.chmod(target, 0o755)
        link = Path(tmp) / "pilot-data"
        link.symlink_to(target, target_is_directory=True)
        return target, link

    def _assert_untouched(self, target):
        self.assertEqual(list(target.iterdir()), [])
        self.assertEqual(
            stat.S_IMODE(target.stat().st_mode), 0o755)

    def test_prepare_pilot_refuses_symlink_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, link = self._symlink_to_empty(tmp)
            with self.assertRaises(
                    start_pilot.PilotStartError):
                start_pilot.prepare_pilot(link)
            self._assert_untouched(target)

    def test_prepare_pilot_refuses_broken_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "pilot-data"
            link.symlink_to(Path(tmp) / "missing",
                            target_is_directory=True)
            with self.assertRaises(
                    start_pilot.PilotStartError):
                start_pilot.prepare_pilot(link)
            self.assertFalse((Path(tmp) / "missing").exists())

    def test_load_demo_and_doctor_refuse_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, link = self._symlink_to_empty(tmp)
            with self.assertRaises(load_demo.DemoLoadError):
                load_demo.load_demo(link)
            check = doctor.check_data_dir(link, create=True)
            self.assertEqual(check.status, "FAIL")
            self._assert_untouched(target)

    def test_normal_prepare_still_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "pilot-data"
            result = start_pilot.prepare_pilot(data)
            self.assertEqual(result["status"],
                             "prepared_not_started")
            self.assertTrue(
                (data / "pilot-manifest.json").is_file())


class L5ProxyNumericIpTest(unittest.TestCase):
    NUMERIC = ["2130706433", "127.1", "0x7f000001",
               "0177.0.0.1", "0x7f.0.0.1", "12345",
               "1.2.3", "2130706433."]

    def test_numeric_spellings_refused_in_allowlist(self):
        for host in self.NUMERIC:
            with self.subTest(host=host):
                with self.assertRaises(ProxyConfigError):
                    normalise_allowed_hosts([host])
                self.assertFalse(
                    host_allowed(host, (host,)))

    def test_numeric_spelling_never_matches_loopback(self):
        allowed = normalise_allowed_hosts(["meri.example.com"])
        for host in self.NUMERIC:
            self.assertFalse(host_allowed(host, allowed), host)

    def test_legit_domain_and_canonical_ip_preserved(self):
        # Plain dotted-quad / IPv6 literals stay allowed
        # (loopback names include 127.0.0.1 by design);
        # only non-canonical numeric spellings refuse.
        self.assertEqual(
            normalise_allowed_hosts(
                ["meri.example.com", "127.0.0.1",
                 "192.168.1.10", "[::1]",
                 "123.example.com"]),
            ("meri.example.com", "127.0.0.1",
             "192.168.1.10", "[::1]", "123.example.com"))
        self.assertTrue(host_allowed(
            "127.0.0.1", ("meri.example.com",)))


if __name__ == "__main__":
    unittest.main()
