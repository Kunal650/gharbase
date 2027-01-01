"""Audit34 platform Lows L3/L4/L5/L6 (Task 675, slice B).

Fake data only. L3 pilot combined next assembly, L4
report combined next cross-field inconsistency, L5
scrub/scanner dense-shape CPU gates (verdict-identical
on the corpus below), L6 IDNA next sweep alignment.
Deliberate remainders pinned: pilot demo/feedback
+1 din beside use, feedback grace while use ran to
near the recorded end, freshness exactly +90 din;
report empty tables with zero totals, skipped=10
beside 200 tables, 10 GiB backup beside 1e12 rows;
IDNA pure-RTL and xn-- hosts stay legal.
Audit35 (Task 687) superseded those remainders to
stronger bounds; pins below updated to match
(demo on a used day, freshness +30 din, help
quarter, skipped=5, text cap 24,576, backup
1 byte/100 rows). See test_audit35_platform_b.
"""

import base64
import copy
import importlib.util
import sys
import tempfile
import time
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

import scanner  # noqa: E402
from gharbase.jobs import _scrub_result_string  # noqa: E402
from gharbase.proxy import _normalise_hostname  # noqa: E402
from gharbase.reports import (  # noqa: E402
    build_report, render_report_hi, validate_report)
from gharbase.webhooks import validate_webhook_url  # noqa: E402
from gharbase_sdk.client import _parse_base_url  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker675", ROOT / "pilot" / "tracker.py")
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

    def test_combined_assemblies_not_safal(self):
        # 30d/20used clustered, help 6/20, failed demo
        # day 13 before ok, feedback day 21 before
        # demos day 22 (+2 after use), verdict +90d.
        days = [_day(i, used=i <= 20, help_needed=i <= 6)
                for i in range(1, 31)]
        events = [{"date": _dstr(13),
                   "kind": "restore-demo", "ok": False},
                  {"date": _dstr(21), "kind": "feedback",
                   "ok": True}] + _events(
                      22, ("restore-demo", "export-demo"))
        today = (date(2026, 1, 30)
                 + timedelta(days=90)).isoformat()
        self.assertEqual(
            self._v(days, events, today=today), "beech-ka")
        # 14d/10used, help only on unused days,
        # feedback day 11 before demos day 12 (+2).
        days = [_day(i, used=i <= 10, help_needed=i > 10)
                for i in range(1, 15)]
        events = [{"date": _dstr(11), "kind": "feedback",
                   "ok": True}] + _events(
                      12, ("restore-demo", "export-demo"))
        today = (date(2026, 1, 14)
                 + timedelta(days=90)).isoformat()
        self.assertEqual(
            self._v(days, events, today=today), "beech-ka")

    def test_individual_assemblies_not_safal(self):
        cases = [
            # Demo/feedback +2 after use ended.
            ([_day(i, used=i <= 12, help_needed=i <= 3)
              for i in range(1, 15)], _events(14),
             _dstr(20)),
            ([_day(i, used=i <= 20, help_needed=i <= 6)
              for i in range(1, 31)], _events(22),
             _dstr(35)),
            ([_day(i, used=i <= 15, help_needed=i <= 5)
              for i in range(1, 22)], _events(17),
             _dstr(30)),
            # Used-early, demos on last used day, long
            # unused tail.
            ([_day(i, used=i <= 10, help_needed=i <= 3)
              for i in range(1, 15)], _events(10),
             _dstr(20)),
            ([_day(i, used=i <= 20, help_needed=i <= 6)
              for i in range(1, 31)], _events(20),
             _dstr(35)),
            # Failed demo before later ok.
            ([_day(i) for i in range(1, 15)],
             [{"date": _dstr(13), "kind": "restore-demo",
               "ok": False}] + _events(14), _dstr(20)),
            # Failed feedback before later ok.
            ([_day(i) for i in range(1, 15)],
             [{"date": _dstr(13), "kind": "feedback",
               "ok": False}] + _events(14), _dstr(20)),
            # Feedback before demos.
            ([_day(i) for i in range(1, 15)],
             _events(7, ("feedback",)) + _events(
                 14, ("restore-demo", "export-demo")),
             _dstr(20)),
            # Help only on unused days.
            ([_day(i, used=i <= 12, help_needed=i > 12)
              for i in range(1, 15)], _events(12),
             _dstr(20)),
        ]
        for days, events, today in cases:
            self.assertEqual(
                self._v(days, events, today=today),
                "beech-ka")

    def test_genuine_paths_still_safal(self):
        # Base and out-of-order days.
        days = [_day(i) for i in range(1, 15)]
        self.assertEqual(self._v(days, _events(14)),
                         "safal")
        self.assertEqual(
            self._v(list(reversed(days)), _events(14)),
            "safal")
        # Help boundary 16 used / 4 help (Audit35
        # quarter bound; was 15 used / 5 help).
        days = [_day(i, used=i <= 16, help_needed=i <= 4)
                for i in range(1, 17)]
        self.assertEqual(self._v(days, _events(16)),
                         "safal")
        # Demo/feedback on a used day, use runs to
        # near recorded end (Audit35; +1 din beside
        # use was the Audit34 remainder, now beech-ka).
        days = [_day(i, used=i <= 13) for i in range(1, 15)]
        self.assertEqual(self._v(days, _events(13)),
                         "safal")
        self.assertEqual(self._v(days, _events(14)),
                         "beech-ka")
        # Feedback grace +7 while use ran to near the
        # recorded end, help boundary 28 used / 7 help
        # (Audit35 quarter bound; was 9 help).
        days = [_day(i, used=i <= 28, help_needed=i <= 7)
                for i in range(1, 31)]
        events = _events(28, ("restore-demo",
                              "export-demo")) \
            + _events(37, ("feedback",))
        self.assertEqual(
            self._v(days, events, today=_dstr(40)),
            "safal")
        # Freshness exactly +30 din (Audit35 bound;
        # was +90 din).
        days = [_day(i) for i in range(1, 15)]
        today = (date(2026, 1, 14)
                 + timedelta(days=30)).isoformat()
        self.assertEqual(
            self._v(days, _events(14), today=today),
            "safal")
        # Held shapes stay held.
        days = [_day(i, par=i != 7) for i in range(1, 15)]
        self.assertEqual(self._v(days, _events(14)),
                         "beech-ka")
        days = [_day(i) for i in range(1, 15)]
        events = _events(14) + [{
            "date": _dstr(14),
            "kind": "data-loss-unrecovered", "ok": True}]
        self.assertEqual(self._v(days, events), "asafal")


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


class L4ReportCombinedNextTest(unittest.TestCase):
    def _mutated(self, fn):
        report = copy.deepcopy(_base_report())
        fn(report)
        return report

    def test_combined_next_refuses(self):
        self.assertIsNotNone(validate_report(_base_report()))

        def combined(r):
            r.update(period_hours=168, tables_skipped=1,
                     aggregates_only=False,
                     text_hi="x" * 100000)
            r.update(
                tables=[{"name": "t",
                         "total_rows": 10 ** 9,
                         "new_rows": 0,
                         "updated_rows": 0}],
                totals={"tables": 1, "rows": 10 ** 9,
                        "new_rows": 0,
                        "updated_rows": 0})
            r["backup"].update(last_backup_size_bytes=1024)
        self.assertIsNone(
            validate_report(self._mutated(combined)))

    def test_individual_boundaries_refuse(self):
        cases = [
            lambda r: r.update(period_hours=168),
            lambda r: r.update(period_hours=23),
            lambda r: r.update(period_hours="24"),
            lambda r: r.update(period_hours=True),
            lambda r: (r.update(
                cadence="weekly", period_hours=24,
                generated_at="2026-01-08T00:00:00+00:00")),
            lambda r: r.update(tables_skipped=1),
            lambda r: r.update(aggregates_only=False),
            lambda r: r.update(aggregates_only=1),
            lambda r: r.update(aggregates_only=None),
            lambda r: r.update(text_hi="x" * 100000),
            lambda r: r.update(text_hi="x" * 32769),
            lambda r: r.update(text_hi=123),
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
                    last_backup_size_bytes=1024)),
            # Just under 1 byte per 1000 rows.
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
                    last_backup_size_bytes=999_999)),
        ]
        for fn in cases:
            self.assertIsNone(
                validate_report(self._mutated(fn)))

    def test_deliberate_remainders_still_validate(self):
        cases = [
            # Empty tables, zero totals (fresh install).
            lambda r: r.update(
                tables=[],
                totals={"tables": 0, "rows": 0,
                        "new_rows": 0,
                        "updated_rows": 0}),
            # Skipped 2 beside 200 tables (Audit36
            # eightieth bound; was 5).
            lambda r: r.update(
                tables=[{"name": f"t{i}", "total_rows": 10,
                         "new_rows": 0, "updated_rows": 0}
                        for i in range(200)],
                totals={"tables": 200, "rows": 2000,
                        "new_rows": 0, "updated_rows": 0},
                tables_skipped=2),
            # Exactly 1 byte per 50 rows (Audit36;
            # was 1 byte per 100 rows).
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
            # text_hi at the cap (Audit36: 22,528).
            lambda r: r.update(text_hi="x" * 22528),
        ]
        for fn in cases:
            self.assertIsNotNone(
                validate_report(self._mutated(fn)))
        # Generated rendering stays under the cap
        # (Audit36 churn caps: 8,750/table weekly).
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


class L5ScrubScannerCpuGateTest(unittest.TestCase):
    def _shapes(self):
        return {
            "control": "hello world foo bar baz qux " * 200,
            "name-dense": (
                "mri_scan=abc blood_pressure=def "
                "portfolio_value=ghi puk2_code=jkl " * 100),
            "camel": (
                "heartRate=abc oxygenSaturation=def "
                "portfolioValue=ghi puk2Code=jkl " * 100),
            "quoted": (
                '{"mri_scan":"abc",'
                '"blood_pressure":"def",'
                '"portfolio_value":"ghi"},' * 120),
            "provider": (
                "sq0idp-" + "a" * 16 + " shppa_" + "a" * 12
                + " prj_live_sk_" + "a" * 12 + " ") * 100,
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
        units = list(self._shapes().values())[1:]
        # pas sword / heart_rate are not v113 hits
        # (differential-identical; Medium owns names).
        legits = [
            f"blood_pressure={V} ",
            f"{PW}={V} ",
            f'{{"{PW}":"{V}"}},',
            f"seed phrase: {V} ",
            f"x-blood-pressure: {V} ",
            f"blood pressure is {V} ",
            f"nominee_dob={V} ",
            f"cb?nominee_dob={V} ",
            f"<{PW}>{V}</{PW}> ",
            f"--{PW} {V} ",
            f"user{PW}={V} ",
        ]
        for unit in units:
            for legit in legits:
                half = len(unit) // 2
                for text in (legit + unit,
                             unit[:half] + legit
                             + unit[half:],
                             unit + legit):
                    self.assertNotIn(
                        V, _scrub_result_string(text),
                        (legit, unit[:30]))
                    findings = scanner.scan_text(
                        text, allow_exemptions=False,
                        allow_fixtures=False)
                    self.assertTrue(findings,
                                    (legit, unit[:30]))

    def test_encoded_legit_still_found(self):
        plain = ((PW + "=" + V + " secret "
                  "token value here!!") * 4).encode()
        b64 = base64.b64encode(plain).decode()
        b32 = base64.b32encode(plain).decode().rstrip("=")
        shapes = [
            b64,
            "\n".join(b64[i:i + 16]
                      for i in range(0, len(b64), 16)),
            " ".join(b64[i:i + 8]
                     for i in range(0, len(b64), 8)),
            "-".join(b64[i:i + 4]
                     for i in range(0, len(b64), 4)),
            " ".join(b64[i:i + 2]
                     for i in range(0, len(b64), 2)),
            " ".join(b64[i:i + 3]
                     for i in range(0, len(b64), 3)),
            b64[:12] + " " + b64[12:24],
            "\n".join([b64[:20], b64[20:32],
                       b64[32:60]]),
            "\n".join(b32[i:i + 16]
                      for i in range(0, len(b32), 16)),
            ":".join(plain.hex()[i:i + 2]
                     for i in range(0, 80, 2)),
            " ".join(plain.hex()[i:i + 8]
                     for i in range(0, 80, 8)),
        ]
        for text in shapes:
            self.assertTrue(
                list(scanner._encoded_plain_segments(text)),
                text[:40])

    def test_dense_shapes_fast_enough(self):
        # Generous ceiling (loaded CI): the gated
        # shapes must stay well under the v113
        # 10-29 us/char band.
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
                    best / len(text) * 1e6, 8.0,
                    (label, best))


class L6IdnaAlignmentTest(unittest.TestCase):
    # 17 unique divergent codepoints from the
    # Audit34 sweep (18 entries; U+0807 twice).
    DIVERGENT = (
        0x0757, 0x0767, 0x0777, 0x0807, 0x0847,
        0x11C37, 0x11C47, 0x105F7, 0x10D97, 0x10DA7,
        0x10DB7, 0x10DC7, 0x10DD7, 0x10DE7, 0x119E7,
        0x119F7, 0x1E6F7)

    def test_divergent_refuse_python_and_webhook(self):
        for cp in self.DIVERGENT:
            host = chr(cp) + "ü.example.com"
            with self.assertRaises(Exception, msg=hex(cp)):
                _parse_base_url("https://" + host)
            with self.assertRaises(Exception, msg=hex(cp)):
                validate_webhook_url(
                    "https://" + host + "/hook")
            self.assertIsNone(
                _normalise_hostname(host), hex(cp))

    def test_legit_hosts_stay_legal(self):
        for host in ("example.com", "münchen.de",
                     "xn--mnchen-3ya.de",
                     chr(0x0757) + ".example.com",
                     chr(0x0807) + ".example.com"):
            _parse_base_url("https://" + host)
            validate_webhook_url(
                "https://" + host + "/hook")
        self.assertEqual(
            _normalise_hostname("münchen.de"),
            "xn--mnchen-3ya.de")
        self.assertEqual(
            _normalise_hostname("xn--mnchen-3ya.de"),
            "xn--mnchen-3ya.de")


if __name__ == "__main__":
    unittest.main()
