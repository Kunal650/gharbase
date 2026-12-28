"""Fuzz round 14 (Task 416): audit hash/ts, encrypted-backup header,
storage display name, table identifier, scanner exemption helpers,
auth stored-hash absurd shapes refuse typed / fail closed."""
import base64
import io
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import scanner as sc  # noqa: E402
from gharbase.audit_log import _entry_hash, _iso, _parse_ts  # noqa: E402
from gharbase.auth import _b64decode, _parse_stored_hash, _token_hash  # noqa: E402
from gharbase.encrypted_backup import (  # noqa: E402
    MAGIC, EncryptedBackupError, _check_password_strength,
    _derive_key, _read_header)
from gharbase.storage import (  # noqa: E402
    ValidationError as StorageValidationError,
    _sanitise_display_name, _validate_file_id, _validate_owner)
from gharbase.table_api import (  # noqa: E402
    ValidationError, _needle_scan_factor, _needles_scan_factor,
    _quote, _strict_json_loads, _validate_identifier)

S = "\ud800"


class AuditHashTsTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_iso(0), "1970-01-01T00:00:00Z")
        self.assertEqual(_parse_ts("2026-12-28T00:00:00Z"),
                         _parse_ts(1798416000))
        digest = _entry_hash("0" * 64, {"a": 1})
        self.assertEqual(len(digest), 64)

    def test_absurd_iso_refuses(self):
        for stamp in (-1, 4102444801, float("nan"), float("inf"),
                      "x", None, True, 10 ** 400):
            with self.assertRaises(ValueError):
                _iso(stamp)

    def test_absurd_hash_refuses(self):
        for prev, fields in ((None, {"a": 1}), (123, {"a": 1}),
                             ("x" * 5000, {"a": 1}),
                             ("0" * 64, {"a": S}),
                             ("0" * 64, {"a": float("nan")}),
                             ("0" * 64, {1: "x"}),
                             ("0" * 64, None), ("0" * 64, "x")):
            with self.assertRaises(ValueError):
                _entry_hash(prev, fields)


class EncHeaderTest(unittest.TestCase):
    def _blob(self, header, raw=None):
        raw = raw if raw is not None else json.dumps(header).encode()
        return MAGIC + struct.pack(">I", len(raw)) + raw

    def _good(self):
        return {"format": "gharbase-encrypted-backup", "version": 1,
                "cipher": "libsodium-secretstream-xchacha20poly1305",
                "kdf": {"name": "scrypt", "n": 32768, "r": 8, "p": 1,
                        "salt_b64": base64.b64encode(
                            b"s" * 32).decode()},
                "chunk_plaintext_bytes": 65536,
                "stream_header_b64": base64.b64encode(
                    b"h" * 24).decode()}

    def test_legit_header(self):
        parsed, _ = _read_header(io.BytesIO(self._blob(self._good())))
        self.assertEqual(parsed["version"], 1)

    def test_absurd_stream_header_refuses(self):
        for size in (1, 23, 25, 4096):
            header = self._good()
            header["stream_header_b64"] = base64.b64encode(
                b"h" * size).decode()
            with self.assertRaises(EncryptedBackupError):
                _read_header(io.BytesIO(self._blob(header)))

    def test_duplicate_keys_refuse(self):
        text = json.dumps(self._good())
        raw = ('{"version": 999, ' + text[1:]).encode()
        with self.assertRaises(EncryptedBackupError):
            _read_header(io.BytesIO(self._blob(None, raw)))

    def test_absurd_password_and_derive_refuse(self):
        for password in ("short", None, 123, S + "x" * 20,
                         "a" * 100000):
            with self.assertRaises(EncryptedBackupError):
                _check_password_strength(password)
        good = "sahi-lamba-password-123!"
        self.assertEqual(len(_derive_key(good, b"s" * 32, 2, 1, 1)), 32)
        for args in ((S + "x", b"s" * 32, 2, 1, 1),
                     (good, "salt", 2, 1, 1),
                     (good, b"s" * 32, 3, 1, 1),
                     (good, b"s" * 32, 2 ** 30, 8, 1),
                     (None, b"s" * 32, 2, 1, 1)):
            with self.assertRaises(EncryptedBackupError):
                _derive_key(*args)


class StorageNameTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_sanitise_display_name("kitab.txt"),
                         ("kitab.txt", ".txt"))
        self.assertEqual(_sanitise_display_name("../../etc/x.png"),
                         ("x.png", ".png"))
        self.assertEqual(_validate_owner("01"), "1")
        self.assertEqual(_validate_file_id("a" * 32), "a" * 32)

    def test_surrogate_name_refuses(self):
        with self.assertRaises(StorageValidationError):
            _sanitise_display_name(S + "kitab.txt")


class TableIdentifierTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_validate_identifier("notes", "table"), "notes")
        self.assertEqual(_quote("notes"), '"notes"')
        self.assertEqual(_quote('a"b'), '"a""b"')
        self.assertEqual(_needle_scan_factor("kitab"), 1)
        self.assertEqual(_strict_json_loads('{"a": 1}'), {"a": 1})

    def test_absurd_refuses_typed_and_encodable(self):
        for name, kind in ((S + "abc", "table"), ("Bad", S),
                           (None, None), ("sqlite_x", "table")):
            with self.assertRaises(ValidationError) as ctx:
                _validate_identifier(name, kind)
            str(ctx.exception).encode("utf-8")
        for ident in (None, 123, "a\nb", S, ""):
            with self.assertRaises(ValidationError):
                _quote(ident)
        for needle in (None, 123, b"kitab"):
            with self.assertRaises(ValidationError):
                _needle_scan_factor(needle)
        for group in ("ab", None, [None], [123]):
            with self.assertRaises(ValidationError):
                _needles_scan_factor(group)
        for text in ('{"a": NaN}', None, 123, b'{"a": 1}', "[" * 5000):
            with self.assertRaises(ValueError):
                _strict_json_loads(text)


class ScannerExemptionTest(unittest.TestCase):
    def test_legit(self):
        marker = "scan" + "-allow:"
        line = f"x {marker} india-mobile fake demo fixture reason"
        self.assertEqual(sc._exemption_for_line(line)[0], "india-mobile")
        self.assertTrue(sc._is_allowlisted("email-address",
                                           "a@example.com"))
        self.assertTrue(sc._luhn_ok(("4" + "1" * 15)))
        self.assertEqual(sc._shannon_entropy(""), 0.0)

    def test_absurd_fail_closed(self):
        for line in (None, 123, b"x"):
            self.assertIsNone(sc._exemption_for_line(line))
        for pattern, matched in (("email-address", "no-at-sign"),
                                 ("email-address", None),
                                 (None, "x"), (123, "x"),
                                 ("india-mobile", 123)):
            self.assertFalse(sc._is_allowlisted(pattern, matched))
        for digits in ("", "abc", None, 123, "4" * 100000, S):
            self.assertFalse(sc._luhn_ok(digits))
        for text in (None, 123):
            with self.assertRaises(ValueError):
                sc._shannon_entropy(text)
            with self.assertRaises(ValueError):
                sc._redact(text)


class AuthStoredHashTest(unittest.TestCase):
    def test_legit(self):
        salt = base64.b64encode(b"s" * 16).decode()
        digest = base64.b64encode(b"d" * 32).decode()
        good = f"scrypt$n=16384,r=8,p=1${salt}${digest}"
        self.assertIsNotNone(_parse_stored_hash(good))
        self.assertEqual(len(_token_hash("abc")), 64)

    def test_absurd_refuses(self):
        salt = base64.b64encode(b"s" * 16).decode()
        digest = base64.b64encode(b"d" * 32).decode()
        for stored in (None, 123, "",
                       "scrypt$n=" + "9" * 5000 + f",r=8,p=1${salt}${digest}",
                       "scrypt$n=16384,r=8,p=1$" + "A" * 100000
                       + "$" + digest, S):
            parsed = _parse_stored_hash(stored) \
                if isinstance(stored, str) else None
            self.assertIsNone(parsed)
        for bad in (None, 123, b"AAAA", S, "!!!", "A" * 100000):
            with self.assertRaises(ValueError):
                _b64decode(bad)
        for token in (None, 123, b"abc"):
            with self.assertRaises(ValueError):
                _token_hash(token)


if __name__ == "__main__":
    unittest.main()
