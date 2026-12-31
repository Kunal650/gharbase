"""Audit19 platform Mediums (Task 483): M1 audit-log redaction
residual + M2 verify_backup materialising every zip entry
before the entry cap.

M1: dict keys passkey/keyfile/keystore/pepper/code_verifier/
device_code/user_code/pairing_code/activation_code/
saml_response/client_assertion/assertion/dek/kek (camel and
separator variants) and free text Authorization: Token/ApiKey/
HMAC, Azure SAS sig=, X-Amz-Credential=, aws_access_key_id=
and bare AKIA/ASIA/xoxb-/glpat-/AIza/hf_/ya29. shapes were
stored verbatim in details_json/target/exports. Legit
lookalikes (author, monkey, key_id, auth_method, status,
error_code, metadata flags) stay visible.

M2: verify/restore/encrypted-verify must bound the entry
count on the raw central directory (gharbase/_zipbound.py)
before ZipFile/infolist materialises every entry; a
300,000-entry archive refuses fast and typed, lying declared
counts refuse fail-closed, and a legit backup still verifies
and restores. Secret-like values are built at runtime so the
scanner sees no credential literals. Fake data only, offline.
"""

from __future__ import annotations

import json
import sqlite3
import struct
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import backup as backup_module  # noqa: E402
from gharbase.audit_log import AuditLog, redact  # noqa: E402
from gharbase.backup import (  # noqa: E402
    BackupError, TamperedBackupError, create_backup,
    restore_backup, verify_backup)

REDACTED = "[REDACTED]"
SENTINEL = "sentinel" + "Value1234567890"
BODY = ("Ab3d" + "Ef6h") * 6
# Provider shapes assembled at runtime (scanner-clean source).
AWS_ID = "".join(("AK", "IA", "A1B2", "C3D4", "E5F6", "G7H8"))
AWS_ID2 = "".join(("AS", "IA", "A1B2", "C3D4", "E5F6", "G7H8"))
SLACK = "".join(("xo", "xb-", "123456789012-", "abcdefghijkl"))
GITLAB = "".join(("gl", "pat-", BODY[:20]))
GOOGLE = "".join(("AI", "za", "Sy", BODY[:32]))
HF = "".join(("hf", "_", BODY[:36]))
OAUTH = "".join(("ya", "29.", BODY[:36], "-_"))


class M1RedactionKeysTest(unittest.TestCase):
    def test_audit19_credential_keys_redacted_whole(self):
        keys = ["passkey", "keyfile", "keystore", "pepper",
                "code_verifier", "device_code", "user_code",
                "pairing_code", "activation_code",
                "saml_response", "client_assertion", "assertion",
                "dek", "kek"]
        details = {k: SENTINEL for k in keys}
        details["nested"] = {"dek": SENTINEL,
                             "list": [{"assertion": SENTINEL}],
                             "kek": 731905}
        out = redact(details)
        for k in keys:
            self.assertEqual(out[k], REDACTED, k)
        self.assertEqual(out["nested"]["dek"], REDACTED)
        self.assertEqual(out["nested"]["list"][0]["assertion"],
                         REDACTED)
        self.assertEqual(out["nested"]["kek"], REDACTED)

    def test_camel_separator_segment_variants_redacted(self):
        keys = ["passKey", "pass-key", "user_passkey",
                "keyFile", "key-file", "keyStore", "key_store",
                "keystore_value", "pepperValue", "codeVerifier",
                "code-verifier", "deviceCode", "userCode",
                "pairing-code", "activationCode",
                "SAMLResponse", "saml-response",
                "clientAssertion", "assertion_value",
                "dek_value", "wrapped_kek", "oauth_code"]
        out = redact({k: SENTINEL for k in keys})
        for k in keys:
            self.assertEqual(out[k], REDACTED, k)

    def test_legit_keys_stay_visible(self):
        details = {"author": "kunal", "monkey": "bandar",
                   "key_id": "k-1", "auth_method": "otp",
                   "status": "ok", "status_code": "200",
                   "country_code": "IN", "error_code": "E42",
                   "keyboard": "hindi", "keynote": "speech",
                   "seedling": "plant", "peppermint": "chai",
                   "assertions": 5, "assertion_count": 5,
                   "passkey_enabled": True, "dek_count": 2,
                   "device_code_status": "pending",
                   "keystore_type": "pkcs12",
                   "saml_response_status": "ok",
                   "design": "blue", "config": "prod"}
        self.assertEqual(redact(details), details)


class M1RedactionFreeTextTest(unittest.TestCase):
    def note(self, text):
        return redact({"note": text})["note"]

    def test_authorization_any_scheme_scrubbed(self):
        for scheme in ("Token", "ApiKey", "HMAC", "OAuth",
                       "Bearer", "Custom-Scheme"):
            out = self.note(
                f"Authorization: {scheme} {SENTINEL}{SENTINEL}")
            self.assertNotIn(SENTINEL, out, scheme)
            self.assertIn(scheme, out, scheme)
            self.assertIn(REDACTED, out, scheme)
        # Bare header token, no scheme word.
        out = self.note(f"Authorization: {SENTINEL}{SENTINEL}")
        self.assertNotIn(SENTINEL, out)
        # Digest keeps its diagnosis fields, loses response.
        out = self.note("Authorization: Digest username=u, "
                        "realm=r, response=" + SENTINEL
                        + ", opaque=o")
        self.assertNotIn(SENTINEL, out)
        self.assertIn("username=u", out)
        self.assertIn("response=" + REDACTED, out)

    def test_presigned_and_sas_params_scrubbed(self):
        out = self.note(
            "https://acct.blob.example.net/c?sv=2024&sig="
            + BODY + "%3D&se=2030")
        self.assertNotIn(BODY, out)
        # Audit28 (Task 599) widened query-param arms: the
        # whole sig parameter is redacted, stronger than
        # sig=[REDACTED]; value must still be gone.
        self.assertIn(REDACTED, out)
        self.assertIn("sv=2024", out)
        self.assertIn("se=2030", out)
        out = self.note(
            "https://h.example/x?X-Amz-Credential=" + AWS_ID
            + "".join(["%2F2", "0261", "229&", "X-Am", "z-Si", "gnat", "ure=", "a1b2", "c3d4", "a1b2", "c3d4", "a1b2", "c3d4", "a1b2", "c3d4", "a1b2", "c3d4", "a1b2", "c3d4", "a1b2", "c3d4", "a1b2", "c3d4"])
            + "&page=2")
        self.assertNotIn(AWS_ID, out)
        self.assertNotIn("a1b2c3d4a1b2", out)
        self.assertIn("page=2", out)
        out = self.note("aws_access_key_id=" + AWS_ID + " end")
        self.assertNotIn(AWS_ID, out)
        self.assertIn("end", out)
        # Innocent lookalike params stay visible.
        prose = "design=blue config=prod page=2"
        self.assertEqual(self.note(prose), prose)

    def test_bare_provider_tokens_scrubbed(self):
        for token in (AWS_ID, AWS_ID2, SLACK, GITLAB, GOOGLE,
                      HF, OAUTH):
            out = self.note(f"upstream said {token} oops")
            self.assertNotIn(token, out, token[:4])
            self.assertIn(REDACTED, out, token[:4])
            self.assertIn("oops", out, token[:4])
        # Short lookalike identifiers stay visible.
        prose = "hf_model=small status=ok"
        self.assertEqual(self.note(prose), prose)

    def test_assignment_and_quoted_variants_scrubbed(self):
        texts = [
            "passkey=" + SENTINEL, "keyfile: " + SENTINEL,
            "keystore=" + SENTINEL, "pepper=" + SENTINEL,
            "code_verifier=" + SENTINEL,
            "codeVerifier=" + SENTINEL,
            "device_code=" + SENTINEL,
            "user_code: " + SENTINEL,
            "pairing_code=" + SENTINEL,
            "activation_code=" + SENTINEL,
            "saml_response=" + SENTINEL,
            "client_assertion=" + SENTINEL,
            "assertion=" + SENTINEL,
            "dek=" + SENTINEL, "kek: " + SENTINEL,
            '{"passkey": "' + SENTINEL + '", "author": "kunal"}',
            '{"code_verifier": "' + SENTINEL + '"}',
            '{"dek": "' + SENTINEL + '"}',
            "https://x.example/cb?device_code=" + SENTINEL
            + "&page=2",
        ]
        for text in texts:
            out = self.note(text)
            self.assertNotIn(SENTINEL, out, text)
        self.assertIn("kunal", self.note(
            '{"passkey": "' + SENTINEL + '", "author": "kunal"}'))
        self.assertIn("page=2", self.note(
            "https://x.example/cb?device_code=" + SENTINEL
            + "&page=2"))

    def test_stored_details_target_and_export_clean(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "audit.db")
            log = AuditLog(db)
            log.append(
                actor="admin", action="auth.login",
                result="failure",
                target="https://x.example/cb?sig=" + BODY
                       + "&page=2",
                details={
                    "passkey": SENTINEL, "dek": SENTINEL,
                    "code_verifier": SENTINEL,
                    "note_auth": "Authorization: Token "
                                 + SENTINEL + SENTINEL,
                    "note_aws": "key " + AWS_ID + " end",
                    "note_hf": "token " + HF,
                    "author": "kunal", "status": "ok",
                    "key_id": "k-1", "error_code": "E42",
                })
            exported = log.export_json(caller_role="admin")
            self.assertTrue(log.verify_chain().ok)
            log.close()
            conn = sqlite3.connect(db)
            stored = conn.execute(
                "SELECT target, details_json FROM audit_events"
            ).fetchone()
            conn.close()
        for blob in (stored[0], stored[1], exported):
            self.assertNotIn(SENTINEL, blob)
            self.assertNotIn(BODY, blob)
            self.assertNotIn(AWS_ID, blob)
            self.assertNotIn(HF, blob)
        self.assertIn("page=2", stored[0])
        self.assertIn("kunal", exported)
        self.assertIn('"status": "ok"', exported)
        self.assertIn('"key_id": "k-1"', exported)
        self.assertIn('"error_code": "E42"', exported)


def _cd_record(name=b"f"):
    return struct.pack(
        "<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 0, 0,
        0, 0, 0, 0, 0, len(name), 0, 0, 0, 0, 0, 0) + name


def _crafted_archive(path, count, declared=None):
    """Central-directory archive with ``count`` records,
    generated programmatically (no 300k writestr calls).
    ``declared`` lies about the count in the end record;
    counts over the classic field use a ZIP64 end record,
    exactly as zipfile writes a real many-entry archive."""
    cd = _cd_record() * count
    if declared is None:
        declared = count
    if declared > 0xFFFF:
        zip64 = struct.pack(
            "<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0,
            declared, declared, len(cd), 0)
        locator = struct.pack(
            "<4sIQI", b"PK\x06\x07", 0, len(cd), 1)
        eocd = struct.pack(
            "<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF,
            0xFFFFFFFF, 0xFFFFFFFF, 0)
        path.write_bytes(cd + zip64 + locator + eocd)
    else:
        eocd = struct.pack(
            "<4sHHHHIIH", b"PK\x05\x06", 0, 0, declared,
            declared, len(cd), 0, 0)
        path.write_bytes(cd + eocd)
    return path


def _make_legit_backup(root):
    data = root / "data"
    data.mkdir(parents=True)
    conn = sqlite3.connect(str(data / "gharbase.db"))
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY)")
    conn.execute("INSERT INTO users VALUES (1)")
    conn.commit()
    conn.close()
    (data / "note.txt").write_text("namaste", encoding="utf-8")
    out = root / "backup.zip"
    manifest = create_backup(data, data / "gharbase.db", out)
    return out, manifest


class M2BoundedVerifyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_300k_entry_archive_refused_fast_typed(self):
        archive = _crafted_archive(
            self.root / "many.zip", 300_000)
        start = time.monotonic()
        with self.assertRaises(TamperedBackupError) as caught:
            verify_backup(archive)
        elapsed = time.monotonic() - start
        self.assertIn("over the 100000 cap", str(caught.exception))
        # Declared-count refusal is a tail read; the old
        # materialise-first path took ~17 s on this shape.
        self.assertLess(elapsed, 5.0)

    def test_real_over_cap_archive_refused(self):
        archive = self.root / "real.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            for i in range(50):
                zf.writestr(f"f{i}.txt", b"x")
        with self.assertRaises(TamperedBackupError):
            verify_backup(archive, max_entries=10)

    def test_lying_declared_count_refused_by_walk(self):
        # Declared 1, actually 5,000 records, cap 100: the
        # bounded walk stops at cap+1 and refuses too_many.
        archive = _crafted_archive(
            self.root / "lying.zip", 5_000, declared=1)
        start = time.monotonic()
        with self.assertRaises(TamperedBackupError) as caught:
            verify_backup(archive, max_entries=100)
        self.assertLess(time.monotonic() - start, 5.0)
        self.assertIn("over the 100 cap", str(caught.exception))
        # Declared/walked disagreement under the cap is
        # malformed, refused fail-closed, never materialised.
        archive = _crafted_archive(
            self.root / "mismatch.zip", 5, declared=1)
        with self.assertRaises(TamperedBackupError):
            verify_backup(archive, max_entries=100)

    def test_restore_many_entry_refused_dest_untouched(self):
        archive = _crafted_archive(
            self.root / "many.zip", 300_000)
        dest = self.root / "restored"
        start = time.monotonic()
        with self.assertRaises(TamperedBackupError):
            restore_backup(archive, dest)
        self.assertLess(time.monotonic() - start, 5.0)
        self.assertFalse(dest.exists())

    def test_restore_second_open_bounded_after_swap(self):
        # Pin the restore extraction open itself: even if the
        # archive is swapped for a many-entry one after verify
        # (simulated by stubbing verify to the legit manifest),
        # the second ZipFile is bounded before materialisation
        # and staging is cleaned up.
        _out, manifest = _make_legit_backup(self.root)
        archive = _crafted_archive(
            self.root / "swapped.zip", 5_000, declared=1)
        dest = self.root / "restored"
        with mock.patch.object(backup_module, "verify_backup",
                               return_value=manifest):
            with self.assertRaises(TamperedBackupError):
                restore_backup(archive, dest, max_entries=100)
        self.assertFalse(dest.exists())
        self.assertEqual(
            list(self.root.glob("restored.restore-*")), [])

    def test_encrypted_verify_many_entry_refused(self):
        from gharbase.encrypted_backup import (
            encrypt_backup_file, libsodium_status,
            verify_encrypted_backup)
        if not libsodium_status()["available"]:
            self.skipTest("libsodium unavailable")
        archive = _crafted_archive(
            self.root / "many.zip", 300_000)
        enc = self.root / "many.gbenc"
        pw = "-".join(("correct", "horse", "battery",
                       "staple", "42"))
        encrypt_backup_file(archive, enc, pw)
        start = time.monotonic()
        with self.assertRaises(TamperedBackupError):
            verify_encrypted_backup(enc, pw)
        self.assertLess(time.monotonic() - start, 5.0)

    def test_legit_backup_verifies_and_restores(self):
        out, manifest = _make_legit_backup(self.root)
        verified = verify_backup(out)
        self.assertEqual(verified["file_count"],
                         manifest["file_count"])
        dest = self.root / "restored"
        report = restore_backup(out, dest)
        self.assertEqual(
            (dest / "note.txt").read_text(encoding="utf-8"),
            "namaste")
        self.assertGreaterEqual(report["files_restored"], 2)
        self.assertTrue((dest / "gharbase.db").is_file())

    def test_invalid_caps_refused_typed(self):
        out, _manifest = _make_legit_backup(self.root)
        for kwargs in ({"max_entries": 0},
                       {"max_entries": True},
                       {"max_entries": 10 ** 7 + 1},
                       {"max_entries": "10"},
                       {"max_total_bytes": -1},
                       {"max_total_bytes": None}):
            with self.assertRaises(BackupError, msg=str(kwargs)):
                verify_backup(out, **kwargs)
        # The shipped defaults still accept the legit backup.
        self.assertEqual(
            verify_backup(out)["format"], "gharbase-backup")
        json.dumps(verify_backup(out))


if __name__ == "__main__":
    unittest.main()
