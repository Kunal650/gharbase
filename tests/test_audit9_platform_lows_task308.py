"""Audit9 platform Lows L1-L8 (Task 308, Wave 39 batch 2).

L1 (scanner symlinked dir) and L3 (proxy Unicode port) were
already fixed by Tasks 284/294 merged into v34 -- pinned here.
L2/L4/L5/L6(python)/L8 functional; L6 Dart/Ruby and L7
Dart/Go/PHP/Ruby static (no toolchains on this machine).
"""
import importlib.util
import os
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase import backup as backup_mod  # noqa: E402
from gharbase.proxy import split_host_port  # noqa: E402


def _load_scanner():
    spec = importlib.util.spec_from_file_location(
        "gharbase_scanner308", ROOT / "tools" / "scanner.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


scanner = _load_scanner()
FAKE_KEY = "sk-" + "A1" * 20  # fake shape, not a real key


class TestScannerLows(unittest.TestCase):
    def test_l1_symlinked_dir_scanned(self):
        with tempfile.TemporaryDirectory() as td:
            real = Path(td) / "real"
            real.mkdir()
            (real / "x.txt").write_text(FAKE_KEY)
            link = Path(td) / "linkdir"
            os.symlink(real, link)
            findings = scanner.scan_paths([str(Path(td))])
            self.assertTrue(findings)

    def test_l2_hex_of_key_blocked_hash_clean(self):
        findings = scanner.scan_text(FAKE_KEY.encode().hex(), "x")
        self.assertTrue(any(f.pattern.startswith("hex-")
                            for f in findings), findings)
        self.assertEqual(scanner.scan_text("a" * 64, "x"), [])
        self.assertEqual(
            scanner.scan_text("deadbeef" * 8, "x"), [])


class TestProxyLow(unittest.TestCase):
    def test_l3_malformed_ports_refused_not_raise(self):
        for host in ("127.0.0.1:²", "127.0.0.1:" + "9" * 5000,
                     "[::1]:²", "example.com:abc"):
            self.assertEqual(split_host_port(host), (None, None), host)
        self.assertEqual(split_host_port("example.com:8765"),
                         ("example.com", 8765))


class TestBackupLows(unittest.TestCase):
    def _tree(self, td):
        data = Path(td) / "data"
        (data / "storage").mkdir(parents=True)
        (data / "config.json").write_text('{"secret": "planted"}')
        (data / "storage" / "note.txt").write_text("hello")
        db = data / "gharbase.db"
        conn = sqlite3.connect(str(db))
        conn.execute("CREATE TABLE t (id INTEGER)")
        conn.commit()
        conn.close()
        return data, db

    def test_l4_hardlink_alias_of_config_excluded(self):
        with tempfile.TemporaryDirectory() as td:
            data, db = self._tree(td)
            os.link(data / "config.json",
                    data / "storage" / "innocent.txt")
            out = Path(td) / "b.zip"
            manifest = backup_mod.create_backup(data, db, out)
            self.assertIn("storage/innocent.txt",
                          manifest["skipped_excluded_aliases"])
            with zipfile.ZipFile(out) as zf:
                for name in zf.namelist():
                    self.assertNotIn(b"planted", zf.read(name), name)
            backup_mod.verify_backup(out)

    def test_l5_weird_and_colliding_dirs_do_not_fail_backup(self):
        with tempfile.TemporaryDirectory() as td:
            data, db = self._tree(td)
            (data / "a:b").mkdir()
            (data / "CON").mkdir()
            (data / "Foo").mkdir()
            (data / "foo").mkdir()
            (data / "Foo" / "keep.txt").write_text("keep")
            (data / "foo" / "drop.txt").write_text("drop")
            out = Path(td) / "b.zip"
            manifest = backup_mod.create_backup(data, db, out)
            skipped = manifest["skipped_unsafe_paths"]
            self.assertIn("a:b", skipped)
            self.assertIn("CON", skipped)
            self.assertIn("foo", skipped)
            paths = [e["restore_path"] for e in manifest["files"]]
            self.assertIn("Foo/keep.txt", paths)
            self.assertNotIn("foo/drop.txt", paths)
            backup_mod.verify_backup(out)

    def test_l5_corrupt_db_is_backup_error(self):
        with tempfile.TemporaryDirectory() as td:
            data, db = self._tree(td)
            db.write_bytes(b"not sqlite at all" * 100)
            with self.assertRaises(backup_mod.BackupError):
                backup_mod.create_backup(data, db, Path(td) / "b.zip")


class TestSdkLowsStatic(unittest.TestCase):
    def _src(self, rel):
        return (ROOT / rel).read_text()

    def test_l6_no_front_delete_sse(self):
        py = self._src("sdk/python/gharbase_sdk/client.py")
        self.assertNotIn("del buffer[:newline + 1]", py)
        dart = self._src("sdk/dart/lib/src/client.dart")
        self.assertNotIn("buffer = buffer.substring(newline + 1)", dart)
        ruby = self._src("sdk/ruby/lib/gharbase/client.rb")
        self.assertNotIn("buffer.slice!(0, index + 1)", ruby)

    def test_l7_upload_from_path_capped(self):
        for rel, marker in [
                ("sdk/dart/lib/src/client.dart", "maxUploadBytes"),
                ("sdk/go/client.go", "maxUploadBytes"),
                ("sdk/php/src/GharBaseClient.php", "$maxUploadBytes"),
                ("sdk/ruby/lib/gharbase/client.rb", "max_upload_bytes")]:
            self.assertIn(marker, self._src(rel), rel)
        self.assertNotIn("os.ReadFile(filePath)",
                         self._src("sdk/go/client.go"))
        self.assertNotIn("file_get_contents($path)",
                         self._src("sdk/php/src/GharBaseClient.php"))
        self.assertNotIn("File.binread(path.to_s)",
                         self._src("sdk/ruby/lib/gharbase/client.rb"))
        self.assertNotIn("file.readAsBytes()",
                         self._src("sdk/dart/lib/src/client.dart"))

    def test_l8_js_timeout_overflow_refused(self):
        js = self._src("sdk/js/src/index.js")
        self.assertIn("value > 2147483647", js)


class TestPythonSseLines(unittest.TestCase):
    def test_tiny_lines_and_cap(self):
        sys.path.insert(0, str(ROOT / "sdk" / "python"))
        from gharbase_sdk.client import _bounded_lines, ProtocolError

        class Resp:
            def __init__(self, data):
                self.data = data

            def read1(self, n):
                chunk, self.data = self.data[:n], self.data[n:]
                return chunk

        lines = list(_bounded_lines(Resp(b"\n" * 5000 + b"ab\ncd"), 1024))
        self.assertEqual(len(lines), 5002)
        self.assertEqual(lines[-1], b"cd")
        with self.assertRaises(ProtocolError):
            list(_bounded_lines(Resp(b"x" * 2000), 1024))


if __name__ == "__main__":
    unittest.main()
