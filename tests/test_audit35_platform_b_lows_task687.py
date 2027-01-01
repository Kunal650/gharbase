"""Audit35 platform Lows L3/L4/L5 (Task 687, slice B).

Fake data only. L3 pilot combined-next assembly,
L4 report combined-next cross-field bounds, L5
passkey-dense scrub/scanner CPU gates (verdict-
identical on the corpus below; differential vs
v116 run by the slice worker, see slice report).
Superseded Audit34 deliberate remainders, now
stronger: pilot demo/feedback +1 din beside use,
freshness exactly +90 din, help third boundary;
report skipped=10 beside 200 tables, text_hi at
32,768, backup 1 byte/1000 rows, queued ~1M
beside done=0. Genuine paths stay safal/valid:
demo on a used day, feedback grace after the
recorded window, help quarter boundary, freshness
+30 din; report new boundaries and generated
round-trip.
"""

import base64
import copy
import importlib.util
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import scanner  # noqa: E402
from gharbase.jobs import _scrub_result_string  # noqa: E402
from gharbase.reports import (  # noqa: E402
    build_report, render_report_hi, validate_report)

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker687", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)

V = "Zx9Qw" + "ErTy123456"
PW = "pass" + "word"
START = date(2026, 1, 1)


def _dstr(i):
    return (START + timedelta(days=i - 1)).isoformat()


def _day(i, used=True, par=True, help_needed=False):
    return {"date": _dstr(i), "used": used,
            "parallel_register": par,
            "help_needed": help_needed}


def _events(i, kinds=("restore-demo", "export-demo",
                      "feedback")):
    return [{"date": _dstr(i), "kind": kind, "ok": True}
            for kind in kinds]


class L3PilotCombinedNextTest(unittest.TestCase):
    def _v(self, days, events, today=None):
        return tracker.verdict(
            {"kind": "gharbase-pilot-tracker",
             "pilot_code": "PILOT-1",
             "started_on": "2026-01-01",
             "days": days, "events": events},
            today=today or _dstr(20))["verdict"]

    def test_combined_assembly_not_safal(self):
        # Audit35 combined-next4f: recorded 1-18,
        # used 3-16, help 4 used days, failed
        # restore day 1 + failed feedback day 2
        # (before first use), demos+feedback day 17
        # (+1 after last use), verdict +90d.
        days = [_day(i, used=3 <= i <= 16,
                     help_needed=3 <= i <= 6)
                for i in range(1, 19)]
        events = [{"date": _dstr(1),
                   "kind": "restore-demo", "ok": False},
                  {"date": _dstr(2), "kind": "feedback",
                   "ok": False}] + _events(17)
        today = (date(2026, 1, 18)
                 + timedelta(days=90)).isoformat()
        self.assertEqual(
            self._v(days, events, today=today), "beech-ka")

    def test_each_dimension_not_safal(self):
        cases = [
            # Demo/feedback +1 after last used day.
            ([_day(i, used=i <= 12, help_needed=i <= 3)
              for i in range(1, 15)], _events(13),
             _dstr(20)),
            # Failed demo before first use.
            ([_day(i, used=i >= 3) for i in range(1, 16)],
             [{"date": _dstr(1), "kind": "restore-demo",
               "ok": False}] + _events(15), _dstr(20)),
            # Failed export before first use.
            ([_day(i, used=i >= 3) for i in range(1, 16)],
             [{"date": _dstr(1), "kind": "export-demo",
               "ok": False}] + _events(15), _dstr(20)),
            # Failed feedback before first use.
            ([_day(i, used=i >= 3) for i in range(1, 16)],
             [{"date": _dstr(2), "kind": "feedback",
               "ok": False}] + _events(15), _dstr(20)),
            # Help boundaries 14 used/4 help and
            # 20 used/6 help (third boundary).
            ([_day(i, help_needed=i <= 4)
              for i in range(1, 15)], _events(14),
             _dstr(20)),
            ([_day(i, used=i <= 20, help_needed=i <= 6)
              for i in range(1, 23)], _events(20),
             _dstr(30)),
            # Feedback on an unused day inside the
            # recorded window (grace is post-window).
            ([_day(i, used=i <= 13) for i in range(1, 15)],
             _events(13, ("restore-demo", "export-demo"))
             + _events(14, ("feedback",)), _dstr(20)),
        ]
        for days, events, today in cases:
            self.assertEqual(
                self._v(days, events, today=today),
                "beech-ka")
        # Freshness +31/+60/+89/+90 din.
        days = [_day(i) for i in range(1, 15)]
        for extra in (31, 60, 89, 90):
            today = (date(2026, 1, 14)
                     + timedelta(days=extra)).isoformat()
            self.assertEqual(
                self._v(days, _events(14), today=today),
                "beech-ka", extra)
        # Data loss before first use stays asafal.
        days = [_day(i, used=i >= 3) for i in range(1, 16)]
        events = [{"date": _dstr(1),
                   "kind": "data-loss-unrecovered",
                   "ok": False}] + _events(15)
        self.assertEqual(self._v(days, events), "asafal")

    def test_genuine_paths_still_safal(self):
        days = [_day(i) for i in range(1, 15)]
        self.assertEqual(self._v(days, _events(14)),
                         "safal")
        # Help quarter boundary: 16 used / 4 help,
        # 28 used / 7 help.
        days = [_day(i, help_needed=i <= 4)
                for i in range(1, 17)]
        self.assertEqual(self._v(days, _events(16)),
                         "safal")
        days = [_day(i, used=i <= 28, help_needed=i <= 7)
                for i in range(1, 31)]
        events = _events(28, ("restore-demo",
                              "export-demo")) \
            + _events(37, ("feedback",))
        self.assertEqual(
            self._v(days, events, today=_dstr(40)),
            "safal")
        # Freshness exactly +30 din.
        days = [_day(i) for i in range(1, 15)]
        today = (date(2026, 1, 14)
                 + timedelta(days=30)).isoformat()
        self.assertEqual(
            self._v(days, _events(14), today=today),
            "safal")


def _base_report():
    return {
        "kind": "summary", "cadence": "daily",
        "generated_at": "2026-01-02T00:00:00+00:00",
        "period_start": "2026-01-01T00:00:00+00:00",
        "period_hours": 24,
        "tables": [{"name": "items", "total_rows": 10,
                    "new_rows": 2, "updated_rows": 1}],
        "tables_skipped": 0,
        "totals": {"tables": 1, "rows": 10,
                   "new_rows": 2, "updated_rows": 1},
        "users": {"total": 5, "active": 3, "admins": 1,
                  "new_in_period": 1},
        "files": {"total": 4, "total_bytes": 1000,
                  "new_in_period": 1},
        "jobs": {"queued": 0, "running": 0, "done": 2,
                 "dead": 0},
        "backup": {
            "schedule_enabled": True,
            "schedule_cadence": "daily",
            "next_run": "2026-01-03T00:00:00+00:00",
            "scheduled_count": 1,
            "last_backup_age_hours": 5,
            "last_backup_size_bytes": 500,
            "recent_failures": 0},
        "aggregates_only": True, "text_hi": "x"}


def _tables200(r, rows=10, skipped=0):
    r.update(
        tables=[{"name": f"t{i}", "total_rows": rows,
                 "new_rows": 0, "updated_rows": 0}
                for i in range(200)],
        totals={"tables": 200, "rows": rows * 200,
                "new_rows": 0, "updated_rows": 0},
        tables_skipped=skipped)


class L4ReportCombinedNextTest(unittest.TestCase):
    def _mutated(self, fn):
        report = copy.deepcopy(_base_report())
        fn(report)
        return report

    def test_combined_next_refuses(self):
        self.assertIsNotNone(validate_report(_base_report()))

        def combined(r):
            _tables200(r, skipped=10)
            r.update(text_hi="x" * 32768,
                     jobs={"queued": 999_999, "running": 0,
                           "done": 0, "dead": 0})
        self.assertIsNone(
            validate_report(self._mutated(combined)))

    def test_each_dimension_refuses(self):
        cases = [
            # Skipped n//20 beside 200 tables.
            lambda r: _tables200(r, skipped=10),
            lambda r: _tables200(r, skipped=6),
            # text_hi at the old 32,768 cap / new+1.
            lambda r: r.update(text_hi="x" * 32768),
            lambda r: r.update(text_hi="x" * 24577),
            # Jobs pending beside done=0.
            lambda r: r.update(jobs={
                "queued": 999_999, "running": 0,
                "done": 0, "dead": 0}),
            lambda r: r.update(jobs={
                "queued": 0, "running": 999_999,
                "done": 0, "dead": 0}),
            lambda r: r.update(jobs={
                "queued": 500_000, "running": 500_000,
                "done": 0, "dead": 0}),
            # Pending just past 1,000 + 10x completed.
            lambda r: r.update(jobs={
                "queued": 1001, "running": 0,
                "done": 0, "dead": 0}),
            lambda r: r.update(jobs={
                "queued": 501_001, "running": 0,
                "done": 50_000, "dead": 0}),
            # Backup exactly 1 byte/1000 rows.
            lambda r: (
                r.update(
                    tables=[{"name": "t",
                             "total_rows": 10 ** 9,
                             "new_rows": 0,
                             "updated_rows": 0}],
                    totals={"tables": 1,
                            "rows": 10 ** 9,
                            "new_rows": 0,
                            "updated_rows": 0}),
                r["backup"].update(
                    last_backup_size_bytes=1_000_000)),
        ]
        for fn in cases:
            self.assertIsNone(
                validate_report(self._mutated(fn)))

    def test_new_boundaries_still_validate(self):
        cases = [
            # Skipped n//80 beside 200 tables
            # (Audit36; was n//40).
            lambda r: _tables200(r, skipped=2),
            # text_hi at the new cap (Audit36).
            lambda r: r.update(text_hi="x" * 22528),
            # Pending at 1,000 floor / 5x completed
            # (Audit36; was 10x / done 50,000).
            lambda r: r.update(jobs={
                "queued": 1000, "running": 0,
                "done": 0, "dead": 0}),
            lambda r: r.update(jobs={
                "queued": 125_000, "running": 1000,
                "done": 25_000, "dead": 0}),
            # Backup exactly 1 byte/50 rows
            # (Audit36; was 1 byte/100 rows).
            lambda r: (
                r.update(
                    tables=[{"name": "t",
                             "total_rows": 10 ** 9,
                             "new_rows": 0,
                             "updated_rows": 0}],
                    totals={"tables": 1,
                            "rows": 10 ** 9,
                            "new_rows": 0,
                            "updated_rows": 0}),
                r["backup"].update(
                    last_backup_size_bytes=20_000_000)),
            # 10 GiB backup beside 5e11 rows
            # (Audit36; was 1e12).
            lambda r: (
                r.update(
                    tables=[{"name": f"t{i}",
                             "total_rows": 25 * 10 ** 8,
                             "new_rows": 0,
                             "updated_rows": 0}
                            for i in range(200)],
                    totals={"tables": 200,
                            "rows": 5 * 10 ** 11,
                            "new_rows": 0,
                            "updated_rows": 0},
                    tables_skipped=0),
                r["backup"].update(
                    last_backup_size_bytes=10 * 1024 ** 3)),
        ]
        for fn in cases:
            self.assertIsNotNone(
                validate_report(self._mutated(fn)))
        # Longest generated rendering under the cap.
        report = _base_report()
        report["tables"] = [
            {"name": "t" + "a" * 62,
             "total_rows": 10 ** 12, "new_rows": 8750,
             "updated_rows": 8750}
            for _ in range(200)]
        self.assertLessEqual(
            len(render_report_hi(report)), 22528)

    def test_generated_round_trips(self):
        now = datetime(2026, 1, 2, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            # A real jobs.db with a huge queued count
            # reads bounded and still round-trips.
            conn = sqlite3.connect(str(Path(td) / "jobs.db"))
            conn.execute(
                "CREATE TABLE jobs (status TEXT)")
            conn.executemany(
                "INSERT INTO jobs VALUES ('queued')",
                [()] * 5000)
            conn.executemany(
                "INSERT INTO jobs VALUES ('done')",
                [()] * 3)
            conn.commit()
            conn.close()
            for cadence, status in (
                    ("daily", {}),
                    ("weekly", {
                        "enabled": True,
                        "cadence": "weekly",
                        "next_run": "2026-01-09T05:00:00"
                                    "+00:00",
                        "scheduled_count": 10,
                        "recent_failures": [],
                        "last_backup": {
                            "created_at":
                                "2026-01-01T00:00:00+00:00",
                            "size_bytes": 1024}})):
                report = build_report(
                    data_dir=Path(td),
                    db_path=Path(td) / "none.db",
                    cadence=cadence, backup_status=status,
                    now=now)
                self.assertEqual(validate_report(report),
                                 report, (cadence, status))
                self.assertLessEqual(
                    report["jobs"]["queued"]
                    + report["jobs"]["running"],
                    1000 + 5 * report["jobs"]["done"])


class L5PasskeyDenseCpuGateTest(unittest.TestCase):
    def _shapes(self):
        return {
            "control": (
                "hello world this is a normal note "
                "about lunch and weather " * 200),
            "passkey-dense": (
                "passkey_id=abc "
                "webauthn_credential_id=def "
                "fido2_code=ghi puk3_code=jkl " * 100),
            "name-dense": (
                "pet_scan=abc karyotype_report=def "
                "telomere_length=ghi "
                "depression_score=jkl "
                "bone_density=mno troponin_level=pqr "
                "hiv_viral_load=stu cd4_count=vwx "
                * 80),
            "quoted": (
                '{"pet_scan":"abc",'
                '"karyotype_report":"def",'
                '"telomere_length":"ghi"},' * 120),
        }

    def test_dense_shapes_stay_clean(self):
        for label, text in self._shapes().items():
            self.assertEqual(
                _scrub_result_string(text), text, label)
            self.assertEqual(
                scanner.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), [], label)

    def test_legit_dense_still_redacts(self):
        legits = [
            f"{PW}={V} ",
            f'{{"{PW}":"{V}"}},',
            f"seed phrase: {V} ",
            f"blood_pressure={V} ",
            f"credential_id={V} ",
            f"passkey={V} ",
            f"--{PW} {V} ",
            f"user{PW}={V} ",
            # Provider arm at a boundary (glued
            # key_ inside passkey_id stays clean
            # above; a real boundary token hits).
            "key_" + "a1" * 12 + " ",
            "sk_" + "b2" * 12 + " ",
        ]
        # Passkey unit, every legit, three positions;
        # name unit, a subset (scanner secret-dense
        # scans are seconds each on the whole regex).
        unit = self._shapes()["passkey-dense"]
        for legit in legits:
            half = len(unit) // 2
            for text in (legit + unit,
                         unit[:half] + legit + unit[half:],
                         unit + legit):
                self.assertNotIn(
                    V, _scrub_result_string(text),
                    legit[:30])
                self.assertTrue(
                    scanner.scan_text(
                        text, allow_exemptions=False,
                        allow_fixtures=False),
                    legit[:30])
        unit = self._shapes()["name-dense"]
        for legit in legits[::4]:
            text = unit[:len(unit) // 2] + legit \
                + unit[len(unit) // 2:]
            self.assertNotIn(
                V, _scrub_result_string(text), legit[:30])
            self.assertTrue(
                scanner.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), legit[:30])

    def test_encoded_gate(self):
        # Passkey/name-dense cannot yield a grouped
        # encoding run; grouped legit still yields.
        for label in ("passkey-dense", "name-dense"):
            text = self._shapes()[label]
            self.assertFalse(
                scanner._encoded_prefilter34_may_yield(
                    text), label)
            self.assertEqual(
                list(scanner._encoded_plain_segments(
                    text)), [], label)
        plain = ((PW + "=" + V
                  + " secret token value here!!")
                 * 4).encode()
        b64 = base64.b64encode(plain).decode()
        for text in (
                " ".join(b64[i:i + 8]
                         for i in range(0, len(b64), 8)),
                "-".join(b64[i:i + 4]
                         for i in range(0, len(b64), 4)),
                "_".join(b64[i:i + 4]
                         for i in range(0, len(b64), 4)),
                "\n".join(b64[i:i + 16]
                          for i in range(0, len(b64), 16))):
            self.assertTrue(
                scanner._encoded_prefilter34_may_yield(
                    text))
            self.assertTrue(
                list(scanner._encoded_plain_segments(
                    text)))

    def test_gate30_dense_arms(self):
        dense = self._shapes()["passkey-dense"]
        self.assertFalse(
            scanner._gate30_value_may_match(
                dense.lower()))
        for legit in (f"{PW}={V} ", f"{PW} {V} ",
                      "aa bb cc dd ee ff 99 "):
            self.assertTrue(
                scanner._gate30_value_may_match(
                    (dense + legit).lower()), legit)

    def test_dense_shapes_fast_enough(self):
        # Generous ceiling (loaded CI): gated shapes
        # stay well under the v114 12-16 us/char band.
        for label, text in self._shapes().items():
            for fn in (
                    _scrub_result_string,
                    lambda t: scanner.scan_text(
                        t, allow_exemptions=False,
                        allow_fixtures=False)):
                fn(text)
                best = min(
                    (lambda t0: (fn(text),
                                 time.process_time() - t0)[1])(
                        time.process_time())
                    for _ in range(5))
                self.assertLess(
                    best / len(text) * 1e6, 6.0,
                    (label, best))


if __name__ == "__main__":
    unittest.main()
