"""Task 503: pilot-start milestone — start_pilot, restore proof, tracker."""
import json
import sys
from datetime import date, timedelta
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import restore_proof  # noqa: E402
import start_pilot  # noqa: E402
import tracker  # noqa: E402


class StartPilotTests(unittest.TestCase):
    def test_prepare_empty_schema_no_seed_restore_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "pilot-data"
            result = start_pilot.prepare_pilot(data)
            self.assertEqual(result["status"], "prepared_not_started")
            self.assertEqual(result["rows"], 0)
            self.assertFalse(result["seed_data_loaded"])
            self.assertEqual(result["restore_proof"], "pass")
            self.assertIn("udhaar_khata", result["private_checked"])
            manifest = json.loads(
                (data / "pilot-manifest.json").read_text("utf-8"))
            self.assertEqual(manifest["template"], "kirana-dukaan")

    def test_nonempty_folder_refused_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "pilot-data"
            data.mkdir()
            keep = data / "asli.txt"
            keep.write_text("mat chhuo", "utf-8")
            with self.assertRaises(start_pilot.PilotStartError):
                start_pilot.prepare_pilot(data)
            self.assertEqual(keep.read_text("utf-8"), "mat chhuo")
            self.assertFalse((data / "gharbase.db").exists())

    def test_bad_template_name_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(start_pilot.PilotStartError):
                start_pilot.prepare_pilot(Path(tmp) / "d",
                                          template="../etc")
            with self.assertRaises(start_pilot.PilotStartError):
                start_pilot.prepare_pilot(Path(tmp) / "d2",
                                          template="no-such-template")


class RestoreProofTests(unittest.TestCase):
    def test_demo_restore_proof_passes_fake_only(self):
        result = restore_proof.run_proof()
        self.assertEqual(result["status"], "pass")
        self.assertTrue(result["udhaar_private"])
        self.assertTrue(result["fake_data_only"])
        self.assertGreater(result["counts"]["products"], 0)


class TrackerTests(unittest.TestCase):
    def _tracker(self, tmp):
        path = Path(tmp) / "tracker.json"
        tracker.init_tracker(path, "PILOT-1")
        # Audit26 L4: days before started_on refuse, so the
        # fixture pilot starts before the days it logs
        # (init stamps today; the logged days are past).
        # Relative to today: a hardcoded start fell out of
        # the started+30 window on 2027-01-01.
        data = json.loads(path.read_text("utf-8"))
        # Merge v111: relative start -- the fixed
        # 2026-12-01 fixture aged past the 30-day pilot
        # window on 2027-01-01 and the verdict went
        # stale (beech-ka) on canonical v110 too.
        data["started_on"] = (
            date.today() - timedelta(days=13)).isoformat()
        path.write_text(json.dumps(data), "utf-8")
        return path

    def test_incomplete_is_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._tracker(tmp)
            tracker.add_day(path, True, True, False, "2026-12-29")
            v = tracker.verdict(tracker._load(path))
            self.assertEqual(v["verdict"], "adhura")

    def test_full_success_and_middle_and_hard_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._tracker(tmp)
            # Audit25 L5: future days no longer count -- log
            # the past 14 days ending today.
            for i in range(14):
                tracker.add_day(
                    path, True, True, i < 3,
                    (date.today()
                     - timedelta(days=13 - i)).isoformat())
            for kind in ("restore-demo", "export-demo", "feedback"):
                tracker.add_event(path, kind, True)
            self.assertEqual(
                tracker.verdict(tracker._load(path))["verdict"], "safal")
            tracker.add_event(path, "privacy-incident", True)
            self.assertEqual(
                tracker.verdict(tracker._load(path))["verdict"], "asafal")

    def test_middle_when_criteria_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._tracker(tmp)
            for i in range(14):
                tracker.add_day(
                    path, i % 2 == 0, True, False,
                    (date.today()
                     - timedelta(days=13 - i)).isoformat())
            self.assertEqual(
                tracker.verdict(tracker._load(path))["verdict"], "beech-ka")

    def test_refusals(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._tracker(tmp)
            with self.assertRaises(tracker.TrackerError):
                tracker.init_tracker(path, "PILOT-2")  # overwrite nahi
            with self.assertRaises(tracker.TrackerError):
                tracker.init_tracker(Path(tmp) / "x.json", "Asli Naam")
            tracker.add_day(path, True, True, False, "2026-12-29")
            with self.assertRaises(tracker.TrackerError):
                tracker.add_day(path, True, True, False, "2026-12-29")
            with self.assertRaises(tracker.TrackerError):
                tracker.add_event(path, "naam-phone", True)


if __name__ == "__main__":
    unittest.main()
