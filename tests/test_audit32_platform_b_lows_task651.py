"""Audit32 platform Lows L3/L4/L5 (Task 651, slice B).

Fake data only. L3 pilot combined assembly, L4 report
cross-field inconsistency, L5 scrub/scanner CPU gates
(verdict-identical differential). Deliberate remainders
pinned: fail-then-ok recovery reads safal; report
queued=1,000,000, backup age 144h/failures=5 (Audit31
boundary) and 10 GiB backup beside small files stay
valid.
"""

import copy
import importlib.util
import sys
import tempfile
import unittest
from datetime import datetime, timezone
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
    "pilot_tracker651", ROOT / "pilot" / "tracker.py")
tracker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tracker)

V = "Zx9Qw" + "ErTy123456"
PW = "pass" + "word"


def _day(date, used=True, par=True, help_needed=False):
    return {"date": date, "used": used,
            "parallel_register": par,
            "help_needed": help_needed}


def _events(date):
    return [{"date": date, "kind": kind, "ok": True}
            for kind in ("restore-demo", "export-demo",
                         "feedback")]


def _tracker(days, events, started="2026-01-01"):
    return {"kind": "gharbase-pilot-tracker",
            "pilot_code": "PILOT-1", "started_on": started,
            "days": days, "events": events}


class L3PilotFinalPortionTest(unittest.TestCase):
    def _v(self, days, events, today="2026-01-20"):
        return tracker.verdict(
            _tracker(days, events), today=today)["verdict"]

    def test_combined_next_assembly_not_safal(self):
        days = [_day(f"2026-01-{i:02d}", used=i <= 20,
                     help_needed=i <= 6)
                for i in range(1, 31)]
        self.assertEqual(
            self._v(days, _events("2026-01-07"),
                    today="2027-02-05"), "beech-ka")
        self.assertEqual(
            self._v(days, _events("2026-01-07"),
                    today="2026-02-05"), "beech-ka")
        events = _events("2026-01-07")[:2] + [
            {"date": "2026-02-06", "kind": "feedback",
             "ok": True}]
        self.assertEqual(
            self._v(days, events, today="2026-02-10"),
            "beech-ka")

    def test_individual_assemblies_not_safal(self):
        cases = [
            # Events on 7th used day, help 3/10.
            ([_day(f"2026-01-{i:02d}", used=i <= 10,
                   help_needed=i <= 3)
              for i in range(1, 15)], "2026-01-07",
             "2026-01-20"),
            # Events on a help day.
            ([_day(f"2026-01-{i:02d}", used=i <= 10,
                   help_needed=i in (7, 8, 9))
              for i in range(1, 15)], "2026-01-07",
             "2026-01-20"),
            # Use clustered first 10, unused last 4.
            ([_day(f"2026-01-{i:02d}", used=i <= 10)
              for i in range(1, 15)], "2026-01-07",
             "2026-01-20"),
        ]
        for days, when, today in cases:
            self.assertEqual(
                self._v(days, _events(when), today=today),
                "beech-ka", when)

    def test_failed_feedback_after_grace_decides(self):
        days = [_day(f"2026-01-{i:02d}")
                for i in range(1, 15)]
        events = _events("2026-01-14") + [
            {"date": "2026-01-22", "kind": "feedback",
             "ok": False}]
        self.assertEqual(
            self._v(days, events, today="2026-01-25"),
            "beech-ka")

    def test_stale_verdict_not_safal(self):
        days = [_day(f"2026-01-{i:02d}")
                for i in range(1, 15)]
        for today in ("2027-01-20", "2031-01-20"):
            self.assertEqual(
                self._v(days, _events("2026-01-14"),
                        today=today), "beech-ka", today)

    def test_genuine_paths_still_safal(self):
        days = [_day(f"2026-01-{i:02d}")
                for i in range(1, 15)]
        # Late demo/feedback.
        self.assertEqual(
            self._v(days, _events("2026-01-14")), "safal")
        # Mid-pilot demo sandwiched by unaided use
        # (Audit31 genuine shape).
        self.assertEqual(
            self._v(days, _events("2026-01-07")), "safal")
        # Feedback in grace, demos last day.
        events = _events("2026-01-14")
        events[-1] = {"date": "2026-01-21",
                      "kind": "feedback", "ok": True}
        self.assertEqual(
            self._v(days, events, today="2026-01-25"),
            "safal")
        # Audit34 L3 supersedes: fail then ok is
        # beech-ka, not safal.
        events = [{"date": "2026-01-01", "kind": kind,
                   "ok": False}
                  for kind in ("restore-demo",
                               "export-demo", "feedback")]
        events += _events("2026-01-14")
        self.assertEqual(self._v(days, events), "beech-ka")
        # 30-day genuine: use runs into the final
        # days, events in final week (Audit34 L3: the
        # old used-first-20 cluster is beech-ka).
        days30 = [_day(f"2026-01-{i:02d}", used=i <= 28,
                       help_needed=i <= 6)
                  for i in range(1, 31)]
        self.assertEqual(
            self._v(days30, _events("2026-01-28"),
                    today="2026-02-05"), "safal")


class L4ReportCrossFieldTest(unittest.TestCase):
    NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)

    def _base(self, td):
        report = build_report(
            data_dir=Path(td), db_path=Path(td) / "none.db",
            cadence="daily",
            backup_status={
                "enabled": True, "cadence": "daily",
                "next_run": "2026-01-02T05:00:00+00:00",
                "scheduled_count": 1, "recent_failures": [],
                "last_backup": {
                    "created_at": "2026-01-01T00:00:00+00:00",
                    "size_bytes": 500}},
            now=self.NOW)
        report["tables"] = [{
            "name": "items", "total_rows": 10,
            "new_rows": 2, "updated_rows": 1}]
        report["totals"] = {"tables": 1, "rows": 10,
                            "new_rows": 2,
                            "updated_rows": 1}
        report["users"] = {"total": 5, "active": 3,
                           "admins": 1, "new_in_period": 1}
        report["files"] = {"total": 4, "total_bytes": 1000,
                           "new_in_period": 1}
        report["jobs"] = {"queued": 0, "running": 0,
                          "done": 2, "dead": 0}
        return report

    def test_combined_next_refuses(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)
            self.assertIsNotNone(validate_report(base))
            bad = copy.deepcopy(base)
            bad["tables"] = [{
                "name": f"t{i}", "total_rows": 10 ** 9,
                "new_rows": 10 ** 9, "updated_rows": 0}
                for i in range(200)]
            bad["totals"] = {"tables": 200,
                             "rows": 200 * 10 ** 9,
                             "new_rows": 200 * 10 ** 9,
                             "updated_rows": 0}
            bad["tables_skipped"] = 200
            bad["users"] = {"total": 10100, "active": 100,
                            "admins": 100,
                            "new_in_period": 100}
            bad["files"] = {"total": 1000,
                            "total_bytes": 10 ** 12,
                            "new_in_period": 1000}
            bad["jobs"] = {"queued": 0, "running": 0,
                           "done": 10 ** 6, "dead": 0}
            bad["backup"].update(
                last_backup_age_hours=191,
                last_backup_size_bytes=1,
                recent_failures=4, scheduled_count=100)
            self.assertIsNone(validate_report(bad))
            bad2 = copy.deepcopy(base)
            bad2["users"] = dict(bad["users"])
            bad2["files"] = dict(bad["files"])
            bad2["backup"].update(
                last_backup_age_hours=144,
                last_backup_size_bytes=1,
                recent_failures=5, scheduled_count=100)
            self.assertIsNone(validate_report(bad2))

    def test_individual_shapes_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)

            def mutated(fn):
                bad = copy.deepcopy(base)
                fn(bad)
                return bad

            cases = [
                mutated(lambda r: r["users"].update(
                    total=100, active=100, admins=100,
                    new_in_period=100)),
                mutated(lambda r: r["users"].update(
                    total=10100, active=100, admins=100,
                    new_in_period=100)),
                mutated(lambda r: r["files"].update(
                    total=1000, total_bytes=10 ** 12,
                    new_in_period=1000)),
                mutated(lambda r: (
                    r["files"].update(
                        total=1000, total_bytes=10 ** 12,
                        new_in_period=0),
                    r["backup"].update(
                        last_backup_size_bytes=1))),
                mutated(lambda r: r.update(
                    jobs={"queued": 0, "running": 0,
                          "done": 10 ** 6, "dead": 0})),
                mutated(lambda r: r["backup"].update(
                    last_backup_age_hours=191,
                    recent_failures=4,
                    scheduled_count=100)),
                mutated(lambda r: (
                    r.update(
                        cadence="weekly",
                        generated_at="2026-01-08T00:00:00"
                                     "+00:00"),
                    r["backup"].update(
                        schedule_cadence="weekly",
                        next_run="2026-01-15T00:00:00"
                                 "+00:00",
                        last_backup_age_hours=359,
                        recent_failures=5,
                        scheduled_count=100))),
            ]
            for bad in cases:
                self.assertIsNone(validate_report(bad), bad)

    def test_deliberate_remainders_still_validate(self):
        with tempfile.TemporaryDirectory() as td:
            base = self._base(td)
            ok = copy.deepcopy(base)
            # Audit35 L4: pending floor beside done=0
            # (queued 10**6 alone now refuses).
            ok["jobs"] = {"queued": 1000, "running": 0,
                          "done": 0, "dead": 0}
            self.assertIsNotNone(validate_report(ok))
            ok = copy.deepcopy(base)
            ok["backup"].update(last_backup_age_hours=144,
                                recent_failures=5,
                                scheduled_count=100)
            self.assertIsNotNone(validate_report(ok))
            ok = copy.deepcopy(base)
            ok["backup"].update(
                last_backup_size_bytes=10 * 1024 ** 3)
            self.assertIsNotNone(validate_report(ok))
            # Small-install floors (Audit30/31 shapes).
            ok = copy.deepcopy(base)
            ok["users"] = {"total": 5, "active": 5,
                           "admins": 5, "new_in_period": 1}
            self.assertIsNotNone(validate_report(ok))
            ok = copy.deepcopy(base)
            ok["tables"] = [{
                "name": "items",
                "total_rows": 5 * 10 ** 11,
                "new_rows": 2, "updated_rows": 1}]
            ok["totals"] = {"tables": 1,
                            "rows": 5 * 10 ** 11,
                            "new_rows": 2,
                            "updated_rows": 1}
            # Audit34 L4: plausible backup size.
            # Audit36 L4: 1 byte/50 rows boundary.
            ok["backup"]["last_backup_size_bytes"] = \
                10 * 1024 ** 3
            self.assertIsNotNone(validate_report(ok))

    def test_generated_round_trips(self):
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
                        "scheduled_count": 1,
                        "recent_failures": [{}] * 4,
                        "last_backup": {
                            "created_at":
                                "2025-12-20T00:00:00+00:00",
                            "size_bytes": 500}})):
                report = build_report(
                    data_dir=Path(td),
                    db_path=Path(td) / "none.db",
                    cadence=cadence, backup_status=status,
                    now=self.NOW)
                self.assertEqual(validate_report(report),
                                 report, (cadence, status))


class L5ScrubScannerCpuGateTest(unittest.TestCase):
    def _corpus(self):
        names = [PW, "secret", "token", "api_key", "otp",
                 "my_otp", "my_pin", "security_q",
                 "account_no", "client_id", "eshram_id",
                 "lip_pattern", "neft_utr", "blood_group",
                 "seed phrase", "db_salt",
                 "aadhaar_number", "mot_de_passe", "xpub",
                 "ecg_trace"]
        values = ["abc", "abcd", V, "1234", "123456",
                  "a" * 16, "correct-horse-battery",
                  "abcdefgh", '"abcdefgh"', '"abc"',
                  "redacted", "<redacted>", "example",
                  "placeholder"]
        seps = ["=", ":", " ", " hai ", " is ", ",", ";",
                "|", "->", " [", " **", " ~ ", ">", "<",
                "/", "=>", "::"]
        corpus = [n + s + v for n in names for s in seps
                  for v in values]
        corpus += [
            '{"lip_pattern":"abc","eshram_id":"def",'
            '"neft_utr":"ghi"}',
            '{"' + PW + '":"' + V + '"}',
            '{"' + PW + '":"abcdefgh"}',
            '{"' + PW + '":"<redacted>"}',
            PW + "=<redacted>", PW + "=redacted",
            PW + ": example", PW + "=" + V,
            "sntryu_" + "a" * 20,
            "x=sntryu_" + "a" * 20,
            "abc" + "sntryu_" + "a" * 20,
            "dp.st." + V,
            "st." + "a" * 16 + "." + "b" * 16
            + "." + "c" * 16,
            "sdk-" + "a1" * 20, "api-" + "a1" * 20,
            "secret-" + "a1" * 20, "ak-" + "a1" * 20,
            "sk_" + "a1" * 20, "sk_test_" + "a" * 20,
            "rk_test_" + "a" * 20,
            "xaat-" + "a1-" * 8,
            "00" + "a1" * 20,
            "1" + "a1" * 15 + "_" + "b2" * 15,
            "01234567-89ab-cdef-0123-456789abcdef:"
            + "a" * 32,
            "jina_" + "a" * 16, "hf_" + "a" * 12,
            "hf_" + "a" * 24, "re_" + "a" * 24,
            "sk-" + "a" * 20, "sk_live_" + "a" * 20,
            "xsk_live_" + "a" * 20,
            "=sk_live_" + "a" * 20,
            "organizations/" + "a" * 8
            + "/apikeys/" + "b" * 8,
            "AAAA" + "a" * 10 + ":APA91b" + "b" * 24,
            "BSA" + "a1" * 14, "SK" + "a1" * 14,
            "pat" + "a" * 10 + "." + "b" * 10,
            "prod:" + "a1" * 12,
            "https://discord.com/api/webhooks/123456/"
            + "a" * 20,
            "host:5432:db:user:abcd",
            "--" + PW + " " + V,
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" * 3,
            PW * 10, "x" + PW + "xsecretxtokenx" * 5,
            "ｐａｓｓｗｏｒｄ＝abc ",
            "p\u0301a\u0301s\u0301s\u0301w\u0301o\u0301"
            "r\u0301d\u0301=abc ",
            PW + "\u2027abc",
            "nenosiri nywila okwuntughe kalmar sirri",
            "X-Custom-Header: value",
            "hello world foo bar",
        ]
        return corpus

    def test_jobs_differential(self):
        corpus = self._corpus()[::3]
        saved = jobs._RESULT_PATTERN_TRIGGERS
        gated = [_scrub_result_string(t) for t in corpus]
        jobs._RESULT_PATTERN_TRIGGERS = tuple(
            () for _ in saved)
        try:
            ungated = [_scrub_result_string(t)
                       for t in corpus]
        finally:
            jobs._RESULT_PATTERN_TRIGGERS = saved
        self.assertEqual(gated, ungated)

    def test_scanner_differential(self):
        pad = (" filler words here to make the line "
               "long enough for gates") * 3
        corpus = [t + pad for t in self._corpus()[::7]]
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
        self.assertEqual(gated, ungated)

    def test_dense_shapes_verdicts_unchanged(self):
        shapes = [
            ('{"lip_pattern":"abc","eshram_id":"def",'
             '"neft_utr":"ghi"},') * 20,
            (PW + "=<redacted>") * 20,
            PW * 100,
            ("x" + PW + "xsecretxtokenx") * 20,
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=" * 20,
            "nenosiri nywila okwuntughe kalmar sirri " * 20,
        ]
        for text in shapes:
            self.assertEqual(
                [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False)], [], text[:40])
            if "<redacted>" not in text:
                self.assertEqual(
                    _scrub_result_string(text), text,
                    text[:40])

    def test_caps_unchanged(self):
        self.assertEqual(scanner._ENCODED_BUDGET_CHARS,
                         262144)
        source = (ROOT / "gharbase/jobs.py").read_text()
        self.assertIn("[:65536]", source)


if __name__ == "__main__":
    unittest.main()
