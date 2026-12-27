"""Task 40 pilot-readiness tests — doctor failures + demo loader privacy."""
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import doctor  # noqa: E402
import load_demo  # noqa: E402


class DoctorTests(unittest.TestCase):
    def test_old_python_fails_with_hindi_guidance(self):
        c = doctor.check_python((3, 9))
        self.assertEqual(c.status, "FAIL")
        self.assertIn("3.11", c.guidance_hi)

    def test_new_python_passes(self):
        self.assertEqual(doctor.check_python((3, 12)).status, "PASS")

    def test_occupied_port_fails_with_hindi_guidance(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        try:
            c = doctor.check_port("127.0.0.1", sock.getsockname()[1])
        finally:
            sock.close()
        self.assertEqual(c.status, "FAIL")
        self.assertIn("port", c.guidance_hi.lower())

    def test_free_port_passes(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        self.assertEqual(doctor.check_port("127.0.0.1", port).status, "PASS")

    def test_data_dir_is_a_file_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "not-a-dir"
            f.write_text("x")
            c = doctor.check_data_dir(f)
            self.assertEqual(c.status, "FAIL")
            self.assertTrue(c.guidance_hi)

    def test_data_dir_create_makes_0700(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "data"
            c = doctor.check_data_dir(target, create=True)
            self.assertEqual(c.status, "PASS")
            self.assertEqual(target.stat().st_mode & 0o777, 0o700)

    def test_low_disk_fails_and_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                doctor.check_disk(tmp, free_bytes=50 * 1024 * 1024).status,
                "FAIL")
            self.assertEqual(
                doctor.check_disk(tmp, free_bytes=500 * 1024 * 1024).status,
                "WARN")
            self.assertEqual(
                doctor.check_disk(tmp, free_bytes=5 * 1024**3).status,
                "PASS")

    def test_public_host_warns(self):
        self.assertEqual(doctor.check_host("0.0.0.0").status, "WARN")
        self.assertEqual(doctor.check_host("127.0.0.1").status, "PASS")


class DemoLoaderTests(unittest.TestCase):
    def test_load_counts_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = load_demo.load_demo(Path(tmp) / "demo-data")
            self.assertEqual(result["status"], "loaded")
            self.assertEqual(result["counts"],
                             {"grahak": 2, "orders": 2, "products": 5,
                              "stock": 4, "udhaar_khata": 3})
            self.assertTrue(result["udhaar_private"])
            self.assertEqual(result["public_products"], 5)

    def test_second_load_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "demo-data"
            load_demo.load_demo(data)
            again = load_demo.load_demo(data)
            self.assertEqual(again["status"], "already_loaded")

    def test_refuses_to_touch_different_existing_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "demo-data"
            load_demo.load_demo(data)
            # Ek extra row = seed se alag; loader ko rukna chahiye.
            repo = load_demo.find_repo()
            sys.path.insert(0, str(repo))
            from gharbase.table_api import Actor, TableAPI
            api = TableAPI(str(data / "gharbase.db"))
            api.insert("products",
                       {"sku": "EXTRA-1", "name_hi": "extra",
                        "unit": "packet", "price_paise": 100},
                       Actor(user_id="demo-admin", role="admin"))
            api.close()
            with self.assertRaises(load_demo.DemoLoadError):
                load_demo.load_demo(data)


if __name__ == "__main__":
    unittest.main()
