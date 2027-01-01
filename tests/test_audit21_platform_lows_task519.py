"""Audit21 platform Lows L1-L4 (Task 519).

Fake credential shapes are built at runtime by concatenation so
this file itself stays scanner-clean. Mediums M1 (audit-log
redaction) and M2 (IDNA) are Task 515, not covered here; L3's
quoted-JSON scrub is the jobs-side half only.
"""

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent
                       / "tools"))
import scanner  # noqa: E402

from gharbase import board as board_mod  # noqa: E402
from gharbase.backup import (  # noqa: E402
    create_backup, is_secret_restore_path, restore_backup,
    verify_backup)
from gharbase.identity import canonical_ip  # noqa: E402
from gharbase.jobs import (  # noqa: E402
    JobError, PersistentJobQueue, _is_credential_payload_key,
    _screen_job_result, _scrub_result_string)

FAKE = "FAKE" + "SECRETVALUE" + "1234567890"


def rep(unit, n):
    return unit * n


def board_blocks(text):
    try:
        board_mod._scan_shapes(text, "probe", "brief")
    except Exception:
        return True
    return False


class L1BackupSecretFilesTest(unittest.TestCase):
    SECRET_FILES = [
        "config.json.bak", "config.json~", "sub/config.json.bak",
        ".config.json", "sub/.config.json~", "key.pem.bak",
        "sub/cert.key~", ".env", ".env.local",
        "sub/.env.production", "id_rsa", "sub/id_ed25519",
        "id_rsa.bak", ".ssh/config", "sub/.ssh/known_hosts",
        ".aws/credentials", "sub/.aws/credentials.bak",
        "credentials.json", "sub/service-account.json",
        "firebase-adminsdk-a1b2c3.json", ".netrc", "sub/.npmrc",
        "keystore.jks", "app.keystore", "key.ppk", "private.der",
        "id_rsa.orig", "config.json.bak~",
    ]
    # Audit30 L1 supersedes: .aws/config is secret now.
    LEGIT_FILES = [
        "keep/note.txt", "myconfig.json", "config.example.json",
        "id_rsa.pub", "notes.txt.bak", 
        "env.example.txt", "cert.der",  # Audit33 L1: credentials.txt now secret
        "storage/files/a.txt",
    ]

    def _tree(self, td):
        data = td / "data"
        data.mkdir(parents=True)
        db = data / "gharbase.db"
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE users(id INTEGER)")
        conn.commit()
        conn.close()
        for i, rel in enumerate(
                self.SECRET_FILES + self.LEGIT_FILES):
            path = data / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"MARKER{i:02d}PLACEHOLDER")
        return data, db

    def test_secret_files_excluded_legit_kept(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            data, db = self._tree(td)
            # Hardlink alias of an editor-backup secret under an
            # innocent name ships nothing either.
            try:
                os.link(data / "id_rsa.orig",
                        data / "keep" / "innocent.txt")
                alias = True
            except OSError:
                alias = False
            out = td / "b.zip"
            manifest = create_backup(data, db, out)
            paths = {f["restore_path"] for f in manifest["files"]}
            with zipfile.ZipFile(out) as zf:
                blob = b"".join(zf.read(n) for n in zf.namelist())
            for i, rel in enumerate(self.SECRET_FILES):
                self.assertNotIn(rel, paths, rel)
                self.assertNotIn(
                    f"MARKER{i:02d}PLACEHOLDER".encode(), blob, rel)
            offset = len(self.SECRET_FILES)
            for i, rel in enumerate(self.LEGIT_FILES):
                self.assertIn(rel, paths, rel)
                self.assertIn(
                    f"MARKER{offset + i:02d}PLACEHOLDER".encode(),
                    blob, rel)
            if alias:
                self.assertNotIn("keep/innocent.txt", paths)
            verify_backup(out)
            dest = td / "dest"
            restore_backup(out, dest)
            for rel in self.SECRET_FILES:
                self.assertFalse((dest / rel).exists(), rel)
            for rel in self.LEGIT_FILES:
                self.assertTrue((dest / rel).exists(), rel)
            # include_secrets is the explicit opt-in, unchanged.
            out2 = td / "b2.zip"
            manifest2 = create_backup(
                data, db, out2, include_secrets=True)
            paths2 = {f["restore_path"]
                      for f in manifest2["files"]}
            self.assertIn(".env", paths2)
            self.assertIn("id_rsa", paths2)

    def test_restore_classifier_bak_tilde_shapes(self):
        for path in self.SECRET_FILES + [
                "a/b/CONFIG.JSON.BAK", "x/.env.bak",
                "x/credentials.json~", "x/keystore.jks.bak"]:
            self.assertTrue(is_secret_restore_path(path), path)
        for path in self.LEGIT_FILES + [
                "sub/myconfig.json.bak", "a/b/notes.md~"]:
            self.assertFalse(is_secret_restore_path(path), path)

    def test_crafted_archive_secret_entries_skipped(self):
        # An old/hand-made archive carrying the new shapes:
        # hash-verified, then ignored on restore; legit files
        # in the same archive restore normally.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "src"
            src.mkdir()
            main_db = src / "gharbase.db"
            conn = sqlite3.connect(main_db)
            conn.execute("CREATE TABLE users(id INTEGER)")
            conn.commit()
            conn.close()
            entries = {"gharbase.db": main_db.read_bytes(),
                       ".env": b"PLACEHOLDERENV",
                       "sub/config.json.bak": b"PLACEHOLDERBAK",
                       ".ssh/id_rsa": b"PLACEHOLDERKEY",
                       "keep.txt": b"KEEPME"}
            archive = td / "crafted.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                files = []
                for rel, blob in entries.items():
                    zf.writestr("data/" + rel, blob)
                    files.append({
                        "path": "data/" + rel,
                        "restore_path": rel,
                        "kind": "database"
                        if rel == "gharbase.db" else "file",
                        "size": len(blob),
                        "sha256": hashlib.sha256(blob).hexdigest(),
                    })
                manifest = {
                    "format": "gharbase-backup", "version": 1,
                    "files": files, "file_count": len(files),
                    "total_bytes": sum(
                        f["size"] for f in files),
                    "database": {
                        "arcname": "data/gharbase.db",
                        "restore_path": "gharbase.db",
                        "row_counts": {"users": 0},
                        "total_rows": 0},
                }
                zf.writestr("manifest.json", json.dumps(manifest))
            verify_backup(archive)
            dest = td / "dest"
            restore_backup(archive, dest)
            self.assertEqual(
                (dest / "keep.txt").read_bytes(), b"KEEPME")
            for rel in (".env", "sub/config.json.bak",
                        ".ssh/id_rsa"):
                self.assertFalse((dest / rel).exists(), rel)


class L2ScannerBoardShapesTest(unittest.TestCase):
    def cases(self):
        body = rep("Ab3d", 12)          # 48 chars
        mid = rep("Ab3d", 8)            # 32 chars
        return {
            "cerebras": "csk" + "-" + body,
            "tavily": "tvly" + "-" + mid,
            "tavily-dev": "tvly" + "-dev-" + mid,
            "firecrawl": "fc" + "-" + mid,
            "langsmith": "lsv2" + "_pt_" + rep("a1b2", 8)
                + "_" + rep("c3d4", 3),
            "voyage": "pa" + "-" + mid,
            "jina": "jina" + "_" + rep("Ab3d", 15),
            "apify": "apify" + "_api_" + rep("Ab3d", 10),
            "pinecone": "pcsk" + "_" + mid + "_" + rep("Yz01", 4),
            "sentry": "sntrys" + "_" + rep("Ab3d", 20),
            "posthog": "phx" + "_" + rep("Ab3d", 11),
            "cfpat": "CFPAT" + "-" + rep("Ab3d", 10),
            "planetscale": "pscale" + "_tkn_" + rep("Ab3d", 11),
            "render": "rnd" + "_" + mid,
            "neon": "npg" + "_" + rep("Ab3d", 4),
        }

    def test_shapes_block_scanner_and_board(self):
        for name, text in self.cases().items():
            with self.subTest(name=name):
                self.assertTrue(scanner.scan_text(
                    text, "probe", allow_exemptions=False), name)
                self.assertTrue(board_blocks(text), name)

    def test_clean_controls_and_parity(self):
        # Short lookalike identifiers stay clean on both.
        for text in ("csk-123", "tvly-dev", "fc-2024",
                     "pa-12345678", "jina_model_v2",
                     "rnd_seed_42", "npg_short",
                     "the fc-2024 report and pa-1234 form"):
            self.assertEqual(scanner.scan_text(
                text, "probe", allow_exemptions=False), [], text)
            self.assertFalse(board_blocks(text), text)
        self.assertEqual(len(scanner._PATTERNS), 75)
        self.assertEqual(len(board_mod._SECRET_SHAPES), 77)
        self.assertEqual(len(board_mod._SECRET_SHAPES),
                         len(board_mod._SHAPE_PREFILTERS))
        self.assertEqual(board_mod._FIXTURE_PHONE_SHAPE_INDEXES,
                         frozenset({39, 40, 76}))
        self.assertEqual(board_mod._EXAMPLE_EMAIL_SHAPE_INDEX, 75)
        self.assertEqual(
            [s.pattern for s in board_mod._SECRET_SHAPES[:75]],
            [rx.pattern for _n, rx in scanner._PATTERNS])

    def test_board_idn_email_blocks(self):
        def from_codes(codes):
            return "".join(map(chr, codes))
        # user@<Devanagari>.<Devanagari>, a Devanagari local
        # part, user@<CJK>.<CJK>, user@m<uuml>nchen.de -- built
        # from codepoints so this file carries no email literal.
        at = chr(64)
        dev_domain = from_codes(
            [0x909, 0x926, 0x93e, 0x939, 0x930, 0x923])
        dev_tld = from_codes([0x92d, 0x93e, 0x930, 0x924])
        dev_local = from_codes(
            [0x909, 0x92a, 0x92f, 0x94b, 0x917, 0x915,
             0x94d, 0x924, 0x93e])
        cases = [
            "user" + at + dev_domain + "." + dev_tld,
            dev_local + at + "dukaan.in",
            "user" + at + from_codes([0x4f8b, 0x5b50])
                + "." + from_codes([0x4e2d, 0x56fd]),
            "user" + at + "m" + chr(0xfc) + "nchen.de",
        ]
        for text in cases:
            with self.subTest(text=text):
                self.assertTrue(board_blocks(text), text)
                self.assertTrue(board_blocks(
                    board_mod._board_normalize(text)), text)
        # @mentions / host-only handles stay clean.
        for text in ("@mention only",
                     from_codes([0x915, 0x940, 0x92e, 0x924])
                     + at + from_codes(
                         [0x926, 0x941, 0x915, 0x93e, 0x928])):
            self.assertFalse(board_blocks(text), text)


class L3JobsCredentialKeysTest(unittest.TestCase):
    KEYS = [
        "keyfile", "passcode", "keystore", "seed_words",
        "mnemonic_words", "recovery_words", "secret_key_bytes",
        "password_bytes", "token_bytes", "auth_header",
        "cookie_header", "password_file", "credentials_file",
        "token_file", "secret_path", "private_key_pem",
        "key_pem", "credential_json", "service_account_json",
        "keypair", "pin_number",
        # camelCase / prefixed / separator-free spellings
        "seedWords", "serviceAccountJson", "pinNumber",
        "my_keyfile", "adminPasscode", "seedwords",
    ]
    LEGIT = [
        "token_count", "password_policy", "seed_count",
        "keystore_type", "stop_words", "file_bytes",
        "header_count", "file_name", "json_count",
        "bank_account_json", "passcode_policy", "total_words",
    ]

    def test_keys_refused_at_enqueue(self):
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(
                os.path.join(td, "j.db"))
            queue.register("probe.job", lambda payload: {"ok": 1})
            for key in self.KEYS:
                with self.subTest(key=key):
                    self.assertTrue(
                        _is_credential_payload_key(key), key)
                    with self.assertRaises(JobError):
                        queue.enqueue("probe.job", {key: FAKE})
                    with self.assertRaises(JobError):
                        queue.enqueue(
                            "probe.job",
                            {"nested": [{key: FAKE}]})
            for key in self.LEGIT:
                with self.subTest(key=key):
                    self.assertFalse(
                        _is_credential_payload_key(key), key)
                    queue.enqueue("probe.job", {key: 1})
            queue.close()

    def test_result_scrub_quoted_json(self):
        quoted = json.dumps({"pass" + "word": FAKE})
        scrubbed = _scrub_result_string(quoted)
        self.assertNotIn(FAKE, scrubbed)
        self.assertIn("[REDACTED]", scrubbed)
        single = "{'pass" + "word': '" + FAKE + "'}"
        self.assertNotIn(FAKE, _scrub_result_string(single))
        for key in ("seed" + "_words", "pass" + "code",
                    "key" + "file", "pin" + "_number"):
            text = json.dumps({key: FAKE})
            self.assertNotIn(
                FAKE, _scrub_result_string(text), key)
        screened = _screen_job_result(
            {"note": quoted, "key" + "file": FAKE, "ok": 1})
        self.assertNotIn(FAKE, json.dumps(screened))
        self.assertEqual(screened["ok"], 1)
        # Ordinary prose / metadata stays untouched.
        for text in ("note: pass" + "word is required",
                     "token_count: 42",
                     json.dumps({"note": "hello world"})):
            self.assertEqual(_scrub_result_string(text), text)


class L4CanonicalIpTest(unittest.TestCase):
    def test_isatap_and_nat64_local_use_fold(self):
        for form in ("::5efe:808:808", "::5efe:8.8.8.8",
                     "fe80::5efe:8.8.8.8",
                     "64:ff9b:1:808:8:800::",
                     "64:ff9b:1::808:808", "8.8.8.8"):
            self.assertEqual(canonical_ip(form), "8.8.8.8", form)
        self.assertEqual(
            canonical_ip("64:ff9b:1:cb00:71:700::"),
            "203.0.113.7")
        self.assertEqual(
            canonical_ip("2001:db8::5efe:cb00:7107"),
            "203.0.113.7")

    def test_legit_ipv6_unchanged(self):
        for form in ("::1", "::", "2001:db8::1", "fe80::1",
                     "64:ff9b:1::", "unknown", "127.0.0.1"):
            self.assertEqual(canonical_ip(form), form, form)


if __name__ == "__main__":
    unittest.main()
