"""Audit23 platform Lows L1-L3 (Task 543, platform slice).

Fake data/temp dirs only. Mediums (redaction separators/names,
scanner timing, JS IDNA) are Task 539, not covered here; L3's
name additions mirror M1's names on the jobs side only.
Credential-shaped strings are built by concatenation so this
file itself stays scanner-clean.
"""

import hashlib
import json
import os
import sqlite3
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from gharbase.backup import (
    create_backup, is_secret_restore_path, restore_backup,
    verify_backup)
from gharbase.jobs import (
    JobError, PersistentJobQueue, _is_credential_payload_key,
    _screen_job_result, _scrub_result_string)
from gharbase.reports import (
    build_report, read_report, validate_report, write_report)

FAKE = "FAKE" + "PLACEHOLDER" + "VALUE123456"


class L1BackupSecretFilesTest(unittest.TestCase):
    # Audit23 L1 list plus the Audit21-known leftovers named
    # in the finding (secrets.yaml, token.txt, passwords.txt,
    # auth.json, .pypirc, wp-config.php, backup.sql, *.swp).
    SECRET_FILES = [
        ".git-credentials", "sub/.git-credentials",
        ".git/config", "sub/.git/config", ".git/config.bak",
        "kubeconfig", "sub/kubeconfig",
        "terraform.tfstate", "sub/terraform.tfstate.backup",
        "prod.tfvars", "sub/prod.tfvars.json",
        "wallet.kdbx", "sub/wallet.kdbx",
        "client.ovpn", "sub/client.ovpn",
        ".htpasswd", "sub/.htpasswd",
        "service-account-key.json", "sub/service-account-key.json",
        "private-key.json", "sub/private-key.json",
        "secret.json", "secrets.json", "sub/secrets.json",
        "credentials", "sub/credentials",
        "credentials.yaml", "sub/credentials.yaml",
        "deploy_key", "ssh_key", "sub/ssh_key",
        "cookies.txt", "session.json", "sub/session.json",
        "id_ed25519_sk", "id_ecdsa_sk", "sub/id_ed25519_sk",
        ".azure/accessTokens.json",
        "sub/.azure/accessTokens.json",
        ".config/gcloud/credentials.db",
        "sub/.config/gcloud/credentials.db",
        "api-keys.json", "vault.yml", "sub/vault.yml",
        # Audit21-known leftovers, fixed here too.
        "secrets.yaml", "token.txt", "passwords.txt",
        "auth.json", ".pypirc", "wp-config.php", "backup.sql",
        "config.json.swp", ".config.json.swp", "sub/notes.swp",
        # Editor-backup spellings classify by core name.
        "kubeconfig.bak", "secret.json~", "sub/credentials.orig",
        "other/credentials.db",  # Audit34 L1 Task 675
    ]
    # Audit30 L1 supersedes: .aws/config is secret now.
    # Audit34 L1 (Task 675) supersedes: bare credentials.db
    # anywhere is secret now, not only under gcloud.
    LEGIT_FILES = [
        "id_rsa.pub", "notes.txt", "keep/notes.txt.bak",
        "myconfig.json", "config.example.json",
        "other/config",  # Audit33 L1: credentials.txt now secret
        "other/accessTokens.json",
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
            verify_backup(out)
            dest = td / "dest"
            restore_backup(out, dest)
            for rel in self.SECRET_FILES:
                self.assertFalse((dest / rel).exists(), rel)
            for rel in self.LEGIT_FILES:
                self.assertTrue((dest / rel).exists(), rel)
            # include_secrets=True stays the explicit opt-in.
            out2 = td / "b2.zip"
            manifest2 = create_backup(
                data, db, out2, include_secrets=True)
            paths2 = {f["restore_path"]
                      for f in manifest2["files"]}
            self.assertIn("kubeconfig", paths2)
            self.assertIn(".git/config", paths2)

    def test_restore_classifier_both_sides(self):
        for path in self.SECRET_FILES + [
                "a/b/KUBECONFIG", "x/Secret.JSON",
                "x/.azure/ACCESSTOKENS.JSON.bak",
                "x/.git/config~"]:
            self.assertTrue(is_secret_restore_path(path), path)
        for path in self.LEGIT_FILES + ["sub/myconfig.json.bak"]:
            self.assertFalse(is_secret_restore_path(path), path)

    def test_crafted_archive_secret_entries_skipped(self):
        # Old/hand-made archive carrying the new shapes:
        # hash-verified, then ignored on restore.
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "src"
            src.mkdir()
            main_db = src / "gharbase.db"
            conn = sqlite3.connect(main_db)
            conn.execute("CREATE TABLE users(id INTEGER)")
            conn.commit()
            conn.close()
            entries = {
                "gharbase.db": main_db.read_bytes(),
                ".git/config": b"PLACEHOLDERGIT",
                "kubeconfig": b"PLACEHOLDERKUBE",
                "sub/prod.tfvars": b"PLACEHOLDERTFVARS",
                "sub/session.json": b"PLACEHOLDERSESSION",
                "keep.txt": b"KEEPME",
            }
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
            for rel in (".git/config", "kubeconfig",
                        "sub/prod.tfvars", "sub/session.json"):
                self.assertFalse((dest / rel).exists(), rel)


class L2WriteReportTest(unittest.TestCase):
    def _report(self, root):
        return build_report(
            data_dir=root, db_path=root / "none.db",
            cadence="daily", backup_status={})

    def test_legit_write_round_trips(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            report = self._report(root)
            written = write_report(
                root / "reports", report, retention=5)
            stored = json.loads(
                (root / "reports" / written["filename"])
                .read_text(encoding="utf-8"))
            self.assertEqual(stored, validate_report(report))
            self.assertEqual(
                read_report(root / "reports",
                            written["filename"]),
                validate_report(report))
            if os.name == "posix":
                self.assertEqual(
                    stat.S_IMODE(
                        (root / "reports").stat().st_mode), 0o700)
                self.assertEqual(
                    stat.S_IMODE(
                        (root / "reports" / written["filename"])
                        .stat().st_mode), 0o600)

    def test_extra_keys_dropped_text_regenerated(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            report = self._report(root)
            report["secret_note"] = FAKE
            report["text_hi"] = "planted " + FAKE
            written = write_report(
                root / "reports", report, retention=5)
            blob = (root / "reports" / written["filename"]) \
                .read_text(encoding="utf-8")
            text = (root / "reports" / written["text_filename"]) \
                .read_text(encoding="utf-8")
            self.assertNotIn(FAKE, blob)
            self.assertNotIn("secret_note", blob)
            self.assertNotIn(FAKE, text)
            self.assertEqual(json.loads(blob)["text_hi"], text)

    def test_invalid_report_refused_nothing_written(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for bad in ({"cadence": "daily", "text_hi": "x"},
                        {"cadence": "x/../../evil",
                         "text_hi": "x"},
                        "not-a-dict", None):
                with self.assertRaises(ValueError, msg=repr(bad)):
                    write_report(
                        root / "reports", bad, retention=5)
            self.assertFalse((root / "reports").exists())

    def test_parent_symlink_refused_victim_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            victim = root / "victim"
            victim.mkdir()
            if os.name == "posix":
                os.chmod(victim, 0o755)
            link = root / "link"
            link.symlink_to(victim, target_is_directory=True)
            report = self._report(root)
            # Symlinked parent, and a deeper path through it.
            for target in (link / "reports",
                           link / "deep" / "reports"):
                with self.assertRaises(ValueError, msg=str(target)):
                    write_report(target, report, retention=5)
            self.assertEqual(list(victim.iterdir()), [])
            if os.name == "posix":
                self.assertEqual(
                    stat.S_IMODE(victim.stat().st_mode), 0o755)
            # Final-component symlink still refuses (Audit6 L7).
            final = root / "reports-link"
            final.symlink_to(victim, target_is_directory=True)
            with self.assertRaises(ValueError):
                write_report(final, report, retention=5)
            self.assertEqual(list(victim.iterdir()), [])
            # A real nested path still writes.
            written = write_report(
                root / "real" / "reports", report, retention=5)
            self.assertTrue(
                (root / "real" / "reports"
                 / written["filename"]).is_file())


class L3JobsCredentialKeysTest(unittest.TestCase):
    KEYS = [
        # Audit23 L3 list.
        "nonce", "nonce_value", "password_hint", "security_q",
        "maiden_name", "vpa", "account_no", "mobile_no",
        # Prefixed / camelCase / separator-free spellings.
        "app_nonce", "payee_vpa", "mother_maiden", "hint",
        "nonceValue", "passwordHint", "securityQuestion",
        "maidenName", "accountNumber", "mobileNo",
        "account_number", "acct_no", "acct_number",
        "mobile_number",
        # Audit21-known db_pass class, fixed here too.
        "db_pass", "user_pass", "database_pass", "admin_pass",
        "dbPass",
        # Audit29 platform M1 (Task 611): vpa_id/upi_id are
        # the UPI address itself, not metadata neighbours;
        # vpa_id moved out of LEGIT at merge v99.
        "vpa_id", "upi_id",
        # Audit30 platform M1 (Task 623): gate_pass is a
        # physical access pass; moved out of LEGIT at
        # merge v102.
        "gate_pass",
    ]
    LEGIT = [
        "account_name", "mobile_name", "security_level",
        "nonce_count", "hint_count", "token_count",
        "password_policy", "status_code", "boarding_pass",
        "monkey", "keyboard",
        "account_type", "mobile_verified", "maiden_name_count",
    ]

    def test_keys_refused_at_enqueue(self):
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(os.path.join(td, "j.db"))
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

    def test_result_scrubbed(self):
        for key in ("nonce", "nonce_value", "password_hint",
                    "security_q", "maiden_name", "vpa",
                    "account_no", "mobile_no", "db_pass"):
            text = key + "=" + FAKE
            scrubbed = _scrub_result_string(text)
            self.assertNotIn(FAKE, scrubbed, key)
            self.assertIn("[REDACTED]", scrubbed, key)
            quoted = json.dumps({key: FAKE})
            self.assertNotIn(
                FAKE, _scrub_result_string(quoted), key)
        screened = _screen_job_result(
            {"vpa": FAKE, "account_no": FAKE, "ok": 1,
             "note": "vpa=" + FAKE})
        self.assertNotIn(FAKE, json.dumps(screened))
        self.assertEqual(screened["ok"], 1)
        # Metadata neighbours stay untouched in strings too.
        for text in ("account_name=dukaan", "nonce_count=42",
                     "hint_count=2", "status_code=200",
                     "boarding_pass=printed"):
            self.assertEqual(_scrub_result_string(text), text)


if __name__ == "__main__":
    unittest.main()
