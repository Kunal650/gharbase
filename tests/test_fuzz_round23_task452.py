"""Fuzz round 23 (Task 452): totp counter/generate, config
save/repr, stored session policy, backup manifest shape, verified
public doc dir, pdf preview size/handle."""
import io
import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from gharbase.backup import (FORMAT_NAME, FORMAT_VERSION, BackupError,
                             _load_manifest)
from gharbase.board import verified_public_doc
from gharbase.config import Config, ConfigError, save_config
from gharbase.preview import _pdf_preview
from gharbase.rate_limit import SessionPolicy, apply_session_policy
from gharbase.totp import (counter_at, decode_secret_b32,
                           generate_secret_b32, totp_at)

STRONG = "K7x9" + "Qm2Zp4Lw" + "8Rt5Yv3Nb6Hs1Jd0Fg3A"


class TotpCounterTest(unittest.TestCase):
    def test_huge_time_typed_refusal(self):
        for at_time in (10 ** 400, 10 ** 30, float("inf"), -1, True):
            with self.assertRaises(ValueError):
                counter_at(at_time)
            with self.assertRaises(ValueError):
                totp_at(b"12345678901234567890", at_time)

    def test_legit_counter_and_generate_roundtrip(self):
        self.assertEqual(counter_at(59.9), 1)
        self.assertEqual(len(totp_at(b"12345678901234567890", 59)), 6)
        self.assertEqual(len(decode_secret_b32(generate_secret_b32())), 20)


class ConfigSaveReprTest(unittest.TestCase):
    def test_repr_bounded_and_secret_hidden(self):
        shown = repr(Config(Path("/tmp"), host="x" * 100000,
                            secret=STRONG))
        self.assertLessEqual(len(shown), 512)
        self.assertNotIn(STRONG, shown)

    def test_absurd_save_refused_before_fs(self):
        with tempfile.TemporaryDirectory() as tmp:
            for cfg in (Config(123, secret=STRONG),
                        Config(Path(tmp) / "a", secret=b"x" * 40),
                        Config(Path(tmp) / "b", secret="\ud800" * 40),
                        Config(Path(tmp) / "c", host="x" * 100000,
                               secret=STRONG)):
                with self.assertRaises(ConfigError):
                    save_config(cfg)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_legit_save(self):
        with tempfile.TemporaryDirectory() as tmp:
            save_config(Config(Path(tmp) / "ok", secret=STRONG))
            self.assertTrue((Path(tmp) / "ok" / "config.json").is_file())


class RateSessionStoredTest(unittest.TestCase):
    def _apply(self, row, token="abc", clock=lambda: 1000.0):
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE sessions (token_hash TEXT,"
                     " user_id INT, created_at, expires_at,"
                     " last_seen_at)")
        conn.execute("INSERT INTO sessions VALUES (?,?,?,?,?)",
                     ("abc", 1, *row))
        conn.commit()
        decision = apply_session_policy(
            conn, token, SessionPolicy(3600, 86400), clock=clock)
        left = conn.execute(
            "SELECT COUNT(*) FROM sessions").fetchone()[0]
        conn.close()
        return decision, left

    def test_poisoned_expires_deleted_invalid(self):
        for row in ((900.0, "x", 950.0), (900.0, None, 950.0),
                    (900.0, float("nan"), 950.0)):
            decision, left = self._apply(row)
            self.assertFalse(decision.valid)
            self.assertEqual(left, 0)

    def test_absurd_token_and_clock(self):
        decision, _ = self._apply((900.0, 2000.0, 950.0),
                                  token="\ud800")
        self.assertIsNone(decision)
        decision, left = self._apply((900.0, 2000.0, 950.0),
                                     clock=lambda: "x")
        self.assertFalse(decision.valid)
        self.assertEqual(left, 0)

    def test_legit_session_valid(self):
        decision, left = self._apply((900.0, 2000.0, 950.0))
        self.assertTrue(decision.valid)
        self.assertEqual(left, 1)


class BackupManifestShapeTest(unittest.TestCase):
    def _load(self, manifest):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
        buf.seek(0)
        return _load_manifest(zipfile.ZipFile(buf))

    def test_bool_float_version_refused(self):
        for version in (True, 1.0, "1"):
            with self.assertRaises(BackupError):
                self._load({"format": FORMAT_NAME, "version": version})

    def test_echo_bounded_and_absurd_archive(self):
        with self.assertRaises(BackupError) as ctx:
            self._load({"format": "x" * 100000,
                        "version": FORMAT_VERSION})
        self.assertLessEqual(len(str(ctx.exception)), 512)
        with self.assertRaises(BackupError):
            _load_manifest(None)

    def test_legit_manifest_loads(self):
        loaded = self._load({"format": FORMAT_NAME,
                             "version": FORMAT_VERSION})
        self.assertEqual(loaded["version"], FORMAT_VERSION)


class BoardVerifiedDocDirTest(unittest.TestCase):
    def test_absurd_dir_never_raises(self):
        for public_dir in (123, b"/tmp", object(), "\ud800"):
            self.assertIsNone(
                verified_public_doc(public_dir, "BOARD.md"))
        self.assertIsNone(verified_public_doc("/tmp", ["BOARD.md"]))


class PreviewPdfSizeHandleTest(unittest.TestCase):
    def test_absurd_size_handle_typed(self):
        for size in ("x", None, True, -1, float("nan")):
            with self.assertRaises(ValueError):
                _pdf_preview(io.BytesIO(b"%PDF-1.7"), size)
        with self.assertRaises(ValueError):
            _pdf_preview(None, 8)

    def test_legit_pdf_and_bounded_version(self):
        meta = _pdf_preview(io.BytesIO(b"%PDF-1.7 /Type /Page"), 20)
        self.assertEqual(meta["pdf_version"], "1.7")
        meta = _pdf_preview(
            io.BytesIO(b"%PDF-" + b"9" * 100 + b"." + b"9" * 100), 205)
        self.assertIsNone(meta["pdf_version"])


if __name__ == "__main__":
    unittest.main()
