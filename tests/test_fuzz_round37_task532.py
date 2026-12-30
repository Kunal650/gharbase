"""Fuzz round 37 (Task 532): reachable-surface only -- SDK
base_url, admin schedule settings, admin user create, member
row-id, admin audit query, raw HTTP headers.
Findings: (1) SDK base_url host unbounded -- 50k host accepted
over https, echoed twice into the plain-http refusal (100k
error); (2) schedule settings unknown keys silently ignored,
so a typo ("time" for "daily_at") saved at the default time."""
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "sdk" / "python"))

from gharbase.app import ApiError, GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase_sdk import GharBaseClient, ValidationError  # noqa: E402

HUGE = "x" * 50000


class SdkBaseUrlShapesTest(unittest.TestCase):
    def test_legit_origins_still_work(self):
        self.assertEqual(
            GharBaseClient("https://example.com").base_url,
            "https://example.com")
        self.assertEqual(
            GharBaseClient("http://127.0.0.1:8765").base_url,
            "http://127.0.0.1:8765")
        self.assertTrue(
            GharBaseClient("https://example.com.").base_url)

    def test_absurd_host_refused_bounded(self):
        for url in ("https://" + HUGE + ".example.com",
                    "http://" + HUGE + ".example.com",
                    "https://" + "x" * 100 + ".example.com",
                    "https://" + ".".join(["a" * 10] * 100) + ".com",
                    "https://a..example.com",
                    "https://-bad.example.com",
                    "https://bad-.example.com"):
            with self.assertRaises(ValidationError) as ctx:
                GharBaseClient(url)
            self.assertLessEqual(len(str(ctx.exception)), 512)


class ScheduleSettingsShapesTest(unittest.TestCase):
    def test_unknown_key_refused_legit_kept(self):
        with tempfile.TemporaryDirectory() as td:
            app = GharBaseApp(
                Path(td) / "data", host="127.0.0.1", port=0,
                auth_config=AuthConfig(
                    scrypt_n=2 ** 12,
                    allow_test_scrypt_params=True))
            try:
                status = app.set_backup_schedule(
                    {"enabled": True, "daily_at": "02:30",
                     "retention": 7})
                self.assertEqual(status["daily_at"], "02:30")
                status = app.set_report_schedule(
                    {"enabled": True, "daily_at": "08:00",
                     "retention": 30})
                self.assertEqual(status["daily_at"], "08:00")
                for fn, settings in (
                        (app.set_backup_schedule,
                         {"enabled": True, "time": "03:00"}),
                        (app.set_backup_schedule,
                         {"enabled": True, HUGE: 1}),
                        (app.set_report_schedule,
                         {"enabled": True, "time": "09:00"}),
                        (app.set_report_schedule,
                         {"enabled": True, HUGE: 1})):
                    with self.assertRaises(ApiError) as ctx:
                        fn(settings)
                    self.assertLessEqual(
                        len(str(ctx.exception)), 512)
                # The refused saves changed nothing.
                self.assertEqual(
                    app.backup_schedule_status()["daily_at"],
                    "02:30")
                self.assertEqual(
                    app.report_schedule_status()["daily_at"],
                    "08:00")
            finally:
                app.close()


if __name__ == "__main__":
    unittest.main()
