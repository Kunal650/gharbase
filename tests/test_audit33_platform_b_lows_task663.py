"""Audit33 platform Lows L3/L4/L5 (Task 663, slice B).

Fake data only. L3 pilot combined next assembly, L4
report combined next cross-field inconsistency, L5
scrub/scanner CPU gates (verdict-identical differential,
underscore-dense linear). Deliberate remainders pinned:
pilot help boundary and near-use demos read safal,
feedback grace while use ran into the final week;
report queued=1,000,000 alone, backup age 144h/
failures=5 alone, 10 GiB backup beside small files,
and huge consistent row totals stay valid.
"""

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

import scanner  # noqa: E402
from gharbase import jobs  # noqa: E402
from gharbase.jobs import _scrub_result_string  # noqa: E402
from gharbase.reports import (  # noqa: E402
    build_report, validate_report)

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker663", ROOT / "pilot" / "tracker.py")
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

    def test_combined_next_assembly_not_safal(self):
        days = [_day(i, used=i <= 20, help_needed=i <= 6)
                for i in range(1, 31)]
        events = _events(24, ("restore-demo",
                              "export-demo")) \
            + _events(37, ("feedback",))
        today = (date(2026, 1, 30)
                 + timedelta(days=180)).isoformat()
        self.assertEqual(
            self._v(days, events, today=today), "beech-ka")
        # Same assembly read fresh still refuses: demos
        # 4 din after use ended, feedback grace after a
        # long unused tail.
        self.assertEqual(
            self._v(days, events, today=_dstr(40)),
            "beech-ka")

    def test_individual_assemblies_not_safal(self):
        cases = [
            # Demos final week, 4 din after use ended.
            ([_day(i, used=i <= 20, help_needed=i <= 6)
              for i in range(1, 31)], _events(24), _dstr(35)),
            # 14d/10used, events day 14 after use day 10.
            ([_day(i, used=i <= 10, help_needed=i <= 3)
              for i in range(1, 15)], _events(14), _dstr(20)),
            # Sandwich events day 8, help days 9-12 after.
            ([_day(i, help_needed=i in (9, 10, 11, 12))
              for i in range(1, 15)], _events(8), _dstr(20)),
            # Events on an unused final-week help day.
            ([_day(i, used=i <= 20,
                   help_needed=i in (1, 2, 3, 4, 5, 24))
              for i in range(1, 31)], _events(24), _dstr(35)),
            # Feedback grace last+7, demos after use ended.
            ([_day(i, used=i <= 20, help_needed=i <= 6)
              for i in range(1, 31)],
             _events(30, ("restore-demo", "export-demo"))
             + _events(37, ("feedback",)), _dstr(40)),
            # Demos near use, feedback grace after a long
            # unused tail (use never reached final week).
            ([_day(i, used=i <= 20, help_needed=i <= 6)
              for i in range(1, 31)],
             _events(20, ("restore-demo", "export-demo"))
             + _events(37, ("feedback",)), _dstr(40)),
            # Demos 3 din after last used day (near bound
            # is 2).
            ([_day(i, used=i <= 10)
              for i in range(1, 15)], _events(13), _dstr(20)),
        ]
        for days, events, today in cases:
            self.assertEqual(
                self._v(days, events, today=today),
                "beech-ka")

    def test_late_failed_events_decide(self):
        days = [_day(i) for i in range(1, 15)]
        for kind in ("feedback", "restore-demo",
                     "export-demo"):
            # started+38 (day 39) and much later (day 60):
            # a failure is the latest word whenever dated.
            for fail_day, today in ((39, _dstr(45)),
                                    (60, _dstr(65))):
                events = _events(14) + [{
                    "date": _dstr(fail_day), "kind": kind,
                    "ok": False}]
                self.assertEqual(
                    self._v(days, events, today=today),
                    "beech-ka", (kind, fail_day))

    def test_freshness_90_days(self):
        # Audit35 L3 supersedes the 90-din bound:
        # freshness is +30 din now.
        days = [_day(i) for i in range(1, 15)]
        last = date(2026, 1, 14)
        self.assertEqual(
            self._v(days, _events(14),
                    today=(last + timedelta(
                        days=30)).isoformat()), "safal")
        for extra in (31, 90, 91, 180, 181):
            self.assertEqual(
                self._v(days, _events(14),
                        today=(last + timedelta(
                            days=extra)).isoformat()),
                "beech-ka", extra)

    def test_genuine_paths_still_safal(self):
        # Base.
        days = [_day(i) for i in range(1, 15)]
        self.assertEqual(self._v(days, _events(14)),
                         "safal")
        # Help boundary 16 used / 4 help (Audit35
        # quarter bound), events last used day.
        days = [_day(i, used=i <= 16, help_needed=i <= 4)
                for i in range(1, 17)]
        self.assertEqual(self._v(days, _events(16)),
                         "safal")
        # Audit34 L3 supersedes the used-ratio /
        # near-use pins here: used-early clustering
        # (10/14, events day 10 or +2 day 12) and
        # feedback grace after use ended day 24/30
        # now read beech-ka. Genuine forms: events
        # +1 din beside use running to near the
        # recorded end, feedback grace likewise.
        # Audit35 L3: demo on a used day now.
        days = [_day(i, used=i <= 13)
                for i in range(1, 15)]
        self.assertEqual(self._v(days, _events(13)),
                         "safal")
        days = [_day(i, used=i <= 28, help_needed=i <= 6)
                for i in range(1, 31)]
        events = _events(28, ("restore-demo",
                              "export-demo")) \
            + _events(37, ("feedback",))
        self.assertEqual(
            self._v(days, events, today=_dstr(40)),
            "safal")
        # Sandwich demo, help after does not outnumber
        # unaided use after.
        days = [_day(i, help_needed=i in (9, 10))
                for i in range(1, 15)]
        self.assertEqual(self._v(days, _events(8)),
                         "safal")
        # Held shapes stay held.
        days = [_day(i, used=i <= 10, par=i != 14)
                for i in range(1, 15)]
        self.assertEqual(self._v(days, _events(14)),
                         "beech-ka")
        days = [_day(i) for i in range(1, 15)]
        events = _events(14) + [{
            "date": _dstr(1),
            "kind": "data-loss-unrecovered", "ok": False}]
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


def _combined_next(r):
    r.update(
        tables=[{"name": f"t{i}",
                 "total_rows": 5 * 10 ** 9,
                 "new_rows": 5000, "updated_rows": 5000}
                for i in range(200)],
        totals={"tables": 200, "rows": 10 ** 12,
                "new_rows": 10 ** 6,
                "updated_rows": 10 ** 6},
        tables_skipped=20)
    r["users"].update(total=20100, active=1000,
                      admins=110, new_in_period=500)
    r["files"].update(total=1_000_000,
                      total_bytes=10 ** 12,
                      new_in_period=100_100)
    r.update(jobs={"queued": 900_000, "running": 0,
                   "done": 100_000, "dead": 0})
    r["backup"].update(last_backup_age_hours=192,
                       last_backup_size_bytes=10 * 1024 ** 3,
                       recent_failures=3,
                       scheduled_count=100)


class L4ReportCombinedNextTest(unittest.TestCase):
    def _mutated(self, fn):
        report = copy.deepcopy(_base_report())
        fn(report)
        return report

    def test_combined_next_refuses(self):
        self.assertIsNotNone(
            validate_report(_base_report()))
        variants = [
            _combined_next,
            lambda r: (_combined_next(r),
                       r["backup"].update(
                           last_backup_age_hours=168,
                           recent_failures=4)),
            lambda r: (_combined_next(r),
                       r["backup"].update(
                           last_backup_age_hours=144,
                           recent_failures=5)),
            # Disabled schedule carrying the huge counts.
            lambda r: (_combined_next(r),
                       r["backup"].update(
                           schedule_enabled=False,
                           schedule_cadence=None,
                           next_run=None,
                           scheduled_count=0,
                           last_backup_age_hours=None,
                           last_backup_size_bytes=None,
                           recent_failures=0)),
        ]
        for fn in variants:
            self.assertIsNone(
                validate_report(self._mutated(fn)))
        # Weekly-boundary combined.
        def weekly(r):
            r.update(
                cadence="weekly",
                generated_at="2026-01-08T00:00:00+00:00")
            r.update(
                tables=[{"name": f"t{i}",
                         "total_rows": 5 * 10 ** 9,
                         "new_rows": 35000,
                         "updated_rows": 35000}
                        for i in range(200)],
                totals={"tables": 200, "rows": 10 ** 12,
                        "new_rows": 7 * 10 ** 6,
                        "updated_rows": 7 * 10 ** 6},
                tables_skipped=20)
            r["users"].update(total=20100, active=1000,
                              admins=110,
                              new_in_period=500)
            r["files"].update(total=1_000_000,
                              total_bytes=10 ** 12,
                              new_in_period=100_700)
            r.update(jobs={"queued": 900_000, "running": 0,
                           "done": 0, "dead": 100_000})
            r["backup"].update(
                schedule_cadence="weekly",
                next_run="2026-01-15T00:00:00+00:00",
                last_backup_age_hours=336,
                last_backup_size_bytes=10 * 1024 ** 3,
                recent_failures=3, scheduled_count=100)
        self.assertIsNone(
            validate_report(self._mutated(weekly)))

    def test_individual_boundaries_refuse(self):
        cases = [
            # Users: total / admins / new, each isolated.
            lambda r: r["users"].update(
                total=20100, active=1000, admins=55,
                new_in_period=250),
            lambda r: r["users"].update(
                total=10000, active=1000, admins=110,
                new_in_period=250),
            lambda r: r["users"].update(
                total=10000, active=1000, admins=55,
                new_in_period=500),
            # Files new isolated (backup size plausible).
            lambda r: (
                r["files"].update(
                    total=1_000_000,
                    total_bytes=10_000_000,
                    new_in_period=100_100),
                r["backup"].update(
                    last_backup_size_bytes=1_000_000)),
            # Row churn new / updated.
            lambda r: r.update(
                tables=[{"name": "items",
                         "total_rows": 10 ** 9,
                         "new_rows": 10 ** 6,
                         "updated_rows": 0}],
                totals={"tables": 1, "rows": 10 ** 9,
                        "new_rows": 10 ** 6,
                        "updated_rows": 0}),
            lambda r: r.update(
                tables=[{"name": "items",
                         "total_rows": 10 ** 9,
                         "new_rows": 0,
                         "updated_rows": 10 ** 6}],
                totals={"tables": 1, "rows": 10 ** 9,
                        "new_rows": 0,
                        "updated_rows": 10 ** 6}),
            # Completed jobs done / dead / split.
            lambda r: r.update(jobs={
                "queued": 0, "running": 0,
                "done": 100_000, "dead": 0}),
            lambda r: r.update(jobs={
                "queued": 0, "running": 0,
                "done": 0, "dead": 100_000}),
            lambda r: r.update(jobs={
                "queued": 0, "running": 0,
                "done": 25_001, "dead": 25_000}),
            # Skipped 20 beside 200 tables.
            lambda r: r.update(
                tables=[{"name": f"t{i}", "total_rows": 10,
                         "new_rows": 0, "updated_rows": 0}
                        for i in range(200)],
                totals={"tables": 200, "rows": 2000,
                        "new_rows": 0, "updated_rows": 0},
                tables_skipped=20),
            # Backup size vs file bytes.
            lambda r: (
                r["files"].update(
                    total=1_000_000,
                    total_bytes=10 ** 12,
                    new_in_period=0),
                r["backup"].update(
                    last_backup_size_bytes=10 * 1024 ** 3)),
            lambda r: (
                r["files"].update(
                    total=256, total_bytes=256_000,
                    new_in_period=0),
                r["backup"].update(
                    last_backup_size_bytes=256)),
            # Backup age beside >=3 failures.
            lambda r: r["backup"].update(
                last_backup_age_hours=192,
                recent_failures=3, scheduled_count=100),
            lambda r: r["backup"].update(
                last_backup_age_hours=168,
                recent_failures=4, scheduled_count=100),
        ]
        for fn in cases:
            self.assertIsNone(
                validate_report(self._mutated(fn)))

    def test_deliberate_remainders_still_validate(self):
        cases = [
            # Queued at the pending floor (Audit35;
            # queued 1,000,000 alone now refuses).
            lambda r: r.update(jobs={
                "queued": 1_000, "running": 0,
                "done": 0, "dead": 0}),
            # Age 144h / failures=5 alone (Audit31
            # boundary); age boundaries beside 3/4 too.
            lambda r: r["backup"].update(
                last_backup_age_hours=144,
                recent_failures=5, scheduled_count=100),
            lambda r: r["backup"].update(
                last_backup_age_hours=120,
                recent_failures=3, scheduled_count=100),
            lambda r: r["backup"].update(
                last_backup_age_hours=144,
                recent_failures=4, scheduled_count=100),
            # 10 GiB backup beside small files.
            lambda r: r["backup"].update(
                last_backup_size_bytes=10 * 1024 ** 3),
            # Huge consistent row totals, no churn.
            # Audit34 L4: backup size must also be
            # plausible beside the rows (the old
            # 500-byte default beside 1e12 rows now
            # refuses; 10 GiB stays valid).
            # Audit36 L4: 1 byte/50 rows, so the
            # 10 GiB boundary is 5e11 rows now.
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
            # Exact new boundaries stay valid.
            lambda r: r["users"].update(
                total=10100, active=1000, admins=55,
                new_in_period=250),
            lambda r: (
                r["files"].update(
                    total=1_000_000,
                    total_bytes=10_000_000,
                    new_in_period=50_050),
                r["backup"].update(
                    last_backup_size_bytes=1_000_000)),
            # Audit34 L4: 1e9 rows needs a plausible
            # backup size beside it. Audit36 L4:
            # churn cap is 250,000/day each now.
            lambda r: (
                r.update(
                    tables=[{"name": "items",
                             "total_rows": 10 ** 9,
                             "new_rows": 250_000,
                             "updated_rows": 250_000}],
                    totals={"tables": 1, "rows": 10 ** 9,
                            "new_rows": 250_000,
                            "updated_rows": 250_000}),
                r["backup"].update(
                    last_backup_size_bytes=10 * 1024 ** 3)),
            # Audit36 L4: completed cap 25,000 now.
            lambda r: r.update(jobs={
                "queued": 0, "running": 0,
                "done": 25_000, "dead": 0}),
            lambda r: r.update(
                tables=[{"name": f"t{i}", "total_rows": 10,
                         "new_rows": 0, "updated_rows": 0}
                        for i in range(200)],
                totals={"tables": 200, "rows": 2000,
                        "new_rows": 0, "updated_rows": 0},
                tables_skipped=2),
            lambda r: (
                r["files"].update(
                    total=256, total_bytes=256_000,
                    new_in_period=0),
                r["backup"].update(
                    last_backup_size_bytes=25_600)),
        ]
        for fn in cases:
            self.assertIsNotNone(
                validate_report(self._mutated(fn)))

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
                        "scheduled_count": 10 ** 12,
                        "recent_failures": [{}] * 99,
                        "last_backup": {
                            "created_at":
                                "2025-01-01T00:00:00+00:00",
                            "size_bytes": 1}}),
                    ("daily", {
                        "enabled": True, "cadence": "daily",
                        "next_run": "2026-01-02T05:00:00"
                                    "+00:00",
                        "scheduled_count": 100,
                        "recent_failures": [{}] * 3,
                        "last_backup": {
                            "created_at":
                                "2025-12-24T00:00:00+00:00",
                            "size_bytes": 10 * 1024 ** 3}})):
                report = build_report(
                    data_dir=Path(td),
                    db_path=Path(td) / "none.db",
                    cadence=cadence, backup_status=status,
                    now=now)
                self.assertEqual(validate_report(report),
                                 report, (cadence, status))


class L5ScrubScannerCpuGateTest(unittest.TestCase):
    def _corpus(self):
        names = [
            PW, "secret", "token", "api_key", "api key",
            "api key value", "seed phrase", "seed_phrase",
            "seedphrase", "database connection " + PW,
            "supabase service role value",
            "verification code", "mot_de_passe",
            "parola_chiave", "gupt_shabd",
            "passport value", "pin", "cvv", "otp",
            "my_otp", "lip_pattern", "xpub", "ecg_trace",
            "notaname", "x" + PW, "my_" + PW,
            "header_name", "user" + PW.capitalize(),
        ]
        values = ["abc", V, "123456", "abcdefgh",
                  '"abcdefgh"', "<redacted>", "example"]
        seps = ["=", ":", " ", " is ", ",", "->", "/"]
        corpus = [n + s + v for n in names for s in seps
                  for v in values]
        corpus += [
            PW + "=<redacted>", PW + "=" + V,
            "seed" + " phrase" + "=" + "123456",
            "hello world foo bar",
            "X-Custom-Header: value X-Other: value2",
            "tool --flag value --other value2",
            "a=b=c=d=e=f=g=h=" * 20,
            "a_b_c_d_e_f_g_h_" * 50,
            PW * 50,
            ("x" + PW + "xsecretxtokenx") * 20,
            ("user" + PW.capitalize()
             + " admin" + PW.capitalize() + " ") * 20,
            ("ｐａｓｓｗｏｒｄ＝abc ") * 20,
            (PW + "\uff01abc sec" + "ret\uff03def ") * 20,
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" * 20,
            "0123456789abcdef" * 50,
            '{"lip_pattern":"abc","eshram_id":"def"},' * 20,
            # Name glued at the end of a huge token.
            "a" * 500 + PW + ' is "abcdefgh"',
        ]
        return corpus

    def test_seed_phrase_regression(self):
        # Pattern-5 candidate gate extraction once
        # swallowed the separator, so this leaked gated.
        text = "seed" + " phrase" + "=" + "123456"
        self.assertNotIn("123456",
                         _scrub_result_string(text))

    def test_jobs_differential(self):
        corpus = self._corpus()
        saved = jobs._RESULT_PATTERN_TRIGGERS
        gated = [_scrub_result_string(t) for t in corpus]
        jobs._RESULT_PATTERN_TRIGGERS = tuple(
            () for _ in saved)
        try:
            ungated = [_scrub_result_string(t)
                       for t in corpus]
        finally:
            jobs._RESULT_PATTERN_TRIGGERS = saved
        diffs = [(t, g, u) for t, g, u
                 in zip(corpus, gated, ungated) if g != u]
        self.assertEqual(diffs, [])

    def test_scanner_differential(self):
        pad = (" filler words here to make the line "
               "long enough for gates") * 3
        corpus = [t + pad for t in self._corpus()[::3]]
        saved = scanner._PATTERN_PREFILTERS
        gated = [[f.pattern for f in scanner.scan_text(
            t, allow_exemptions=False,
            allow_fixtures=False)] for t in corpus]
        scanner._PATTERN_PREFILTERS = [None] * len(saved)
        try:
            ungated = [[f.pattern for f in
                        scanner.scan_text(
                            t, allow_exemptions=False,
                            allow_fixtures=False)]
                       for t in corpus]
        finally:
            scanner._PATTERN_PREFILTERS = saved
        diffs = [(t, g, u) for t, g, u
                 in zip(corpus, gated, ungated) if g != u]
        self.assertEqual(diffs, [])

    def test_underscore_dense_linear(self):
        def best(fn, text):
            result = None
            elapsed = 9e9
            for _ in range(3):
                start = time.perf_counter()
                result = fn(text)
                elapsed = min(elapsed,
                              time.perf_counter() - start)
            return elapsed, result

        for label, fn in (
                ("jobs", _scrub_result_string),
                ("scanner", lambda t: scanner.scan_text(
                    t, allow_exemptions=False,
                    allow_fixtures=False))):
            small = ("a_b_c_d_e_f_g_h_" * 63)[:1000]
            large = ("a_b_c_d_e_f_g_h_" * 250)[:4000]
            # Beside a value shape, so candidate gates
            # are actually judged (scanner pattern 35).
            suffix = " " + PW + "=" + "123456"
            t_small, _ = best(fn, small + suffix)
            t_large, _ = best(fn, large + suffix)
            # Old superlinear shape: 2,000 chars ~36 s.
            # Generous bounds: linear is milliseconds.
            self.assertLess(t_large, 2.0, label)
            self.assertLess(
                t_large, max(0.5, t_small * 20), label)


if __name__ == "__main__":
    unittest.main()
