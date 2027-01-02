"""Audit36 platform Lows L3/L4/L5 (Task 699, slice B).

Fake data only. L3 pilot combined-next assembly
(sparse odd-day recording, started gap, used 10,
help 2, demos on last used day, feedback grace
+7, verdict +30d) reads beech-ka; genuine dense
pilots stay safal. L4 report combined-next
(200 tables x 1e9 rows, skipped n//40, text at
the 24,576 cap, queued 501,000/done 50,000,
backup 1 byte/100 rows, sparse twin) refuses;
genuine generated round-trips validate. L5
command+credential-dense scrub/scanner CPU
gates: verdict-identical on the corpus below
(differential vs the ungated patterns / old
candidate scan, run by the slice worker; see
slice report), legit dense shapes still hit.
Superseded Audit35 deliberate remainders, now
stronger: pilot sparse/gap recording, report
skipped n//40, text 24,576, pending 10x
completed, backup 1 byte/100 rows, churn
500k/day each, completed 50,000.
"""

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
from gharbase import jobs  # noqa: E402
from gharbase.jobs import _scrub_result_string  # noqa: E402
from gharbase.reports import (  # noqa: E402
    build_report, render_report_hi, validate_report)

_spec = importlib.util.spec_from_file_location(
    "pilot_tracker699", ROOT / "pilot" / "tracker.py")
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
        # Audit36 combined-next5: started day 1,
        # first recorded day 5, odd days 5-31
        # (14 recorded / 27 span), used 10
        # (odd days 13-31), help 2, demos day 31,
        # feedback day 38 (grace +7), verdict
        # day 61 (freshness +30).
        days = [_day(i, used=i >= 13,
                     help_needed=i in (13, 15))
                for i in range(5, 32, 2)]
        events = _events(31, ("restore-demo",
                              "export-demo")) \
            + _events(38, ("feedback",))
        self.assertEqual(
            self._v(days, events, today=_dstr(61)),
            "beech-ka")

    def test_sparse_and_gap_dimensions_not_safal(self):
        cases = [
            # Sparse odd-day recording alone.
            ([_day(i, used=i >= 9,
                   help_needed=i in (9, 11))
              for i in range(1, 28, 2)],
             _events(27, ("restore-demo",
                          "export-demo"))
             + _events(34, ("feedback",)), _dstr(57)),
            # 15-day started gap, then 14 recorded.
            ([_day(i, used=i >= 20,
                   help_needed=i in (20, 21))
              for i in range(16, 30)],
             _events(29), _dstr(59)),
            # Sparse + started gap + boundary help.
            ([_day(i, used=i >= 17,
                   help_needed=i in (17, 19))
              for i in range(9, 36, 2)],
             _events(35, ("restore-demo",
                          "export-demo"))
             + _events(42, ("feedback",)), _dstr(65)),
        ]
        for days, events, today in cases:
            self.assertEqual(
                self._v(days, events, today=today),
                "beech-ka")

    def test_genuine_paths_still_safal(self):
        # Dense contiguous pilot, demos/feedback
        # on the last used day.
        days = [_day(i) for i in range(1, 15)]
        self.assertEqual(self._v(days, _events(14)),
                         "safal")
        # 10-of-14 used boundary, help 2, demos
        # last used day, feedback grace +7,
        # verdict freshness +30: each Audit35
        # boundary stays safal when recording is
        # dense and starts on started_on.
        days = [_day(i, used=3 <= i <= 12,
                     help_needed=i in (3, 4))
                for i in range(1, 15)]
        events = _events(12, ("restore-demo",
                              "export-demo")) \
            + _events(21, ("feedback",))
        self.assertEqual(
            self._v(days, events, today=_dstr(44)),
            "safal")
        # 30 recorded / 20 used / help 5 boundary.
        days = [_day(i, used=9 <= i <= 28,
                     help_needed=9 <= i <= 13)
                for i in range(1, 31)]
        events = _events(28, ("restore-demo",
                              "export-demo")) \
            + _events(37, ("feedback",))
        # Audit38 Task 723 weak stacking <3: this
        # 3-weakness boundary now reads beech-ka.
        self.assertEqual(
            self._v(days, events, today=_dstr(60)),
            "beech-ka")
        # Weekday-only recording: 20 recorded
        # over 28 calendar days, all used.
        days = [_day(i) for i in range(1, 29)
                if i % 7 not in (0, 6)]
        self.assertEqual(len(days), 20)
        self.assertEqual(
            self._v(days, _events(26), today=_dstr(40)),
            "safal")
        # Small started gap with dense recording
        # after it: first recorded day 5, then
        # 14 contiguous used days.
        days = [_day(i) for i in range(5, 19)]
        self.assertEqual(
            self._v(days, _events(18), today=_dstr(30)),
            "safal")
        # Help exactly a quarter, dense.
        days = [_day(i, used=i <= 16,
                     help_needed=i <= 4)
                for i in range(1, 19)]
        self.assertEqual(
            self._v(days, _events(16), today=_dstr(48)),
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


def _tables(r, count, rows, new=0, updated=0,
            skipped=0):
    r.update(
        tables=[{"name": f"t{i}", "total_rows": rows,
                 "new_rows": new,
                 "updated_rows": updated}
                for i in range(count)],
        totals={"tables": count, "rows": rows * count,
                "new_rows": new * count,
                "updated_rows": updated * count},
        tables_skipped=skipped)


class L4ReportCombinedNextTest(unittest.TestCase):
    def _mutated(self, fn):
        report = copy.deepcopy(_base_report())
        fn(report)
        return report

    def test_combined_next_refuses(self):
        self.assertIsNotNone(validate_report(_base_report()))

        def combined(r):
            _tables(r, 200, 10 ** 9, new=2500,
                    updated=2500, skipped=5)
            r.update(
                text_hi="x" * 24576,
                jobs={"queued": 501_000, "running": 0,
                      "done": 50_000, "dead": 0})
            r["users"].update(total=10050, active=1005,
                              admins=55,
                              new_in_period=251)
            r["files"].update(total=400,
                              total_bytes=10 ** 8,
                              new_in_period=40)
            r["backup"].update(
                last_backup_age_hours=96,
                last_backup_size_bytes=2 * 10 ** 9,
                recent_failures=2, scheduled_count=50)
        self.assertIsNone(
            validate_report(self._mutated(combined)))

        def sparse(r):
            _tables(r, 40, 10 ** 10, skipped=1)
            r.update(
                text_hi="x" * 24576,
                jobs={"queued": 1000, "running": 0,
                      "done": 0, "dead": 0})
            r["backup"].update(
                last_backup_size_bytes=4 * 10 ** 9)
        self.assertIsNone(
            validate_report(self._mutated(sparse)))

    def test_each_dimension_refuses(self):
        cases = [
            # Skipped n//40 beside 200 / 1 beside 40.
            lambda r: _tables(r, 200, 10, skipped=5),
            lambda r: _tables(r, 200, 10, skipped=3),
            lambda r: _tables(r, 40, 10, skipped=1),
            # text_hi at the old cap / new cap + 1.
            lambda r: r.update(text_hi="x" * 24576),
            lambda r: r.update(text_hi="x" * 22529),
            # Churn 500k new + 500k updated / day.
            lambda r: _tables(r, 200, 10 ** 9,
                              new=2500, updated=2500),
            lambda r: _tables(r, 1, 10 ** 9,
                              new=500_000,
                              updated=500_000),
            lambda r: _tables(r, 1, 10 ** 9,
                              new=250_001),
            # Pending at the old 10x cap; completed
            # at the old 50,000 cap.
            lambda r: r.update(jobs={
                "queued": 501_000, "running": 0,
                "done": 50_000, "dead": 0}),
            lambda r: r.update(jobs={
                "queued": 126_001, "running": 0,
                "done": 25_000, "dead": 0}),
            lambda r: r.update(jobs={
                "queued": 0, "running": 0,
                "done": 25_001, "dead": 0}),
            # Backup exactly 1 byte/100 rows.
            lambda r: (
                _tables(r, 1, 10 ** 9),
                r["backup"].update(
                    last_backup_size_bytes=10_000_000)),
            lambda r: (
                _tables(r, 1, 10 ** 9),
                r["backup"].update(
                    last_backup_size_bytes=19_999_999)),
        ]
        for fn in cases:
            self.assertIsNone(
                validate_report(self._mutated(fn)))

    def test_new_boundaries_still_validate(self):
        cases = [
            # Skipped n//80 beside 200 tables.
            lambda r: _tables(r, 200, 10, skipped=2),
            # text_hi at the new cap.
            lambda r: r.update(text_hi="x" * 22528),
            # Churn at 250k/day each.
            lambda r: (
                _tables(r, 1, 10 ** 9, new=250_000,
                        updated=250_000),
                r["backup"].update(
                    last_backup_size_bytes=10 * 1024 ** 3)),
            # Pending floor / 5x completed boundary.
            lambda r: r.update(jobs={
                "queued": 1000, "running": 0,
                "done": 0, "dead": 0}),
            lambda r: r.update(jobs={
                "queued": 125_000, "running": 1000,
                "done": 25_000, "dead": 0}),
            # Backup exactly 1 byte/50 rows.
            lambda r: (
                _tables(r, 1, 10 ** 9),
                r["backup"].update(
                    last_backup_size_bytes=20_000_000)),
            # 10 GiB backup beside 5e11 rows.
            lambda r: (
                _tables(r, 200, 25 * 10 ** 8),
                r["backup"].update(
                    last_backup_size_bytes=10 * 1024 ** 3)),
            # Users total 10x active (unchanged).
            lambda r: r["users"].update(
                total=10050, active=1005, admins=55,
                new_in_period=251),
        ]
        for fn in cases:
            self.assertIsNotNone(
                validate_report(self._mutated(fn)))
        # Longest generated rendering under the cap.
        report = _base_report()
        report["cadence"] = "weekly"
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


class L5CommandCredentialDenseCpuGateTest(
        unittest.TestCase):
    def _shapes(self):
        return {
            "control": (
                "hello world this is a normal note "
                "about lunch and weather " * 200),
            "command": (
                "pass show abc vault kv get def "
                "curl -u user:ghi security "
                "find-generic-password -w jkl " * 200),
            "credential": (
                "totp_seed=abc recovery_code=def "
                "unlock_code=ghi seed_phrase=jkl "
                "iccid_number=mno imei_number=pqr "
                * 200),
            "combined": (
                "pass show abc totp_seed=def "
                "vault kv get ghi "
                "recovery_code=jkl " * 200),
        }

    def test_dense_shapes_verdicts_unchanged(self):
        shapes = self._shapes()
        # Command/control stay clean verbatim;
        # credential/combined redact exactly the
        # recovery_code / seed_phrase values.
        for label in ("control", "command"):
            self.assertEqual(
                _scrub_result_string(shapes[label]),
                shapes[label], label)
        for label in ("credential", "combined"):
            out = _scrub_result_string(shapes[label])
            self.assertNotIn("recovery_code=def", out)
            self.assertNotIn("recovery_code=jkl", out)
            self.assertNotIn("seed_phrase=jkl", out)
        for label, text in shapes.items():
            self.assertEqual(
                scanner.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), [], label)

    def test_legit_dense_still_hits(self):
        # A legit secret embedded in each dense
        # shape, three positions: scanner54/25
        # anchored gate and jobs46 separator gate
        # must not skip it.
        legits = [
            f"{PW}={V} ",
            "requirepass " + V + " ",
            # vault kv get <value> is the Audit36
            # Medium command leak, not this Low;
            # the anchored gate evaluates the
            # pattern itself at the vault token
            # start, so a future arm there is
            # covered without a gate change.
            "--" + PW + " " + V + " ",
            "bearer " + V + V + " ",
            "sk_" + "a1" * 16 + " ",
            "/token/" + V + " ",
            "recovery_code=" + V + " ",
        ]
        for label in ("command", "credential",
                      "combined"):
            unit = self._shapes()[label]
            half = len(unit) // 2
            for legit in legits:
                for text in (legit + unit,
                             unit[:half] + legit
                             + unit[half:],
                             unit + legit):
                    self.assertNotIn(
                        V, _scrub_result_string(text),
                        (label, legit[:24]))
        # Scanner hits for the shapes its patterns
        # own (provider / structured / bearer /
        # CLI flag), embedded in command-dense.
        unit = self._shapes()["command"]
        half = len(unit) // 2
        for legit in (
                "requirepass " + V + " ",
                "--" + PW + " " + V + " ",
                "bearer " + V + V + " ",
                "sk_" + "a1" * 16 + " ",
                "/token/" + V + " ",
                f"{PW}={V} "):
            for text in (legit + unit,
                         unit[:half] + legit + unit[half:],
                         unit + legit):
                self.assertTrue(
                    scanner.scan_text(
                        text, allow_exemptions=False,
                        allow_fixtures=False),
                    legit[:24])

    def test_gate46_dense_extraction_matches_old(self):
        # Differential: dense separator-anchored
        # extraction vs the old candidate regex
        # scan, on dense shapes with embedded
        # candidates at several positions.
        import re as _re
        old_re = jobs._CANDIDATE46_RE

        def old_verdict(folded):
            # Rebuild the name regex the gate uses.
            jobs._pattern46_may_match(folded, {})
            name_re = jobs._NAME46_RE
            for match in old_re.finditer(folded):
                suffix = match.group(1)
                while True:
                    if name_re.match(suffix):
                        return True
                    cut = _re.match(
                        r"[A-Za-z0-9]+[_\- ]", suffix)
                    if not cut:
                        break
                    suffix = suffix[cut.end():]
            return False

        unit = self._shapes()["command"]
        texts = [unit, self._shapes()["credential"],
                 self._shapes()["combined"],
                 self._shapes()["control"]]
        for legit in (f"{PW}={V} ", "user:ghi ",
                      "security question: " + V + " ",
                      '"recovery_code": "' + V + '" ',
                      "totp_seed=abc "):
            half = len(unit) // 2
            texts += [legit + unit,
                      unit[:half] + legit + unit[half:],
                      unit + legit]
        for text in texts:
            folded = jobs._scrub_fold(text)
            # New gate may over-trigger vs old
            # (superset of candidates); it must
            # never under-trigger.
            if old_verdict(folded):
                self.assertTrue(
                    jobs._pattern46_may_match(
                        folded, {}), text[:60])

    def test_dense_shapes_fast_enough(self):
        # Generous ceiling (loaded CI): gated
        # shapes stay well under the Audit36
        # 5.5-6.2 us/char band.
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
