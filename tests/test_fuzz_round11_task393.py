"""Fuzz round 11 (Task 393): http-parse / schedule-summary /
api-key-lifecycle / auth-config / task-ledger-fold / sdk-parse
absurd-input regressions."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent
                       / "sdk" / "python"))

from gharbase.api_keys import (Actor, ApiKeyInfo, ApiKeyService,
                               ValidationError as KeyValidationError)
from gharbase.app import (ApiError, GharBaseApp, _if_none_match_matches,
                          _int_query, _public_doc_etag, _row_id,
                          _strict_content_length)
from gharbase.auth import AuthConfig
from gharbase_sdk.client import (_check_id, _check_timeout,
                                 _cookie_path_matches, _safe_filename,
                                 clamp_sse_retry)
from gharbase_sdk.errors import ValidationError as SdkValidationError
import task_ledger
from task_ledger import TaskLedgerError, TaskState


class HttpParseTest(unittest.TestCase):
    def test_content_length_absurd(self):
        self.assertEqual(_strict_content_length("10"), 10)
        self.assertEqual(_strict_content_length(None), 0)
        for raw in ("9" * 5000, 123, b"10", "1_0", "+10", "-1"):
            self.assertIsNone(_strict_content_length(raw))

    def test_int_query_and_row_id_plain_digits_only(self):
        self.assertEqual(_int_query({"a": ["5"]}, "a", 7), 5)
        self.assertEqual(_int_query({}, "a", 7), 7)
        for query in ({"a": ["1_0"]}, {"a": ["+5"]}, {"a": ["-3"]},
                      {"a": [123]}, {"a": "5"}, None,
                      {"a": ["9" * 5000]}):
            with self.assertRaises(ApiError):
                _int_query(query, "a", 7)
        self.assertEqual(_row_id("1"), 1)
        for raw in ("x", None, 123, "1_0", "+5", "-3", " 5 ",
                    "9" * 5000, True):
            with self.assertRaises(ApiError):
                _row_id(raw)

    def test_if_none_match_absurd(self):
        etag = _public_doc_etag(b"kitab")
        self.assertTrue(_if_none_match_matches([etag], etag))
        self.assertTrue(_if_none_match_matches("*", etag))
        for value in (None, 123, [123], [None], ["\ud800"], "x"):
            self.assertFalse(_if_none_match_matches(value, etag))


class ScheduleSummaryTest(unittest.TestCase):
    def test_report_settings_daily_at_type(self):
        cleaned = GharBaseApp._validate_report_settings(
            {"enabled": True, "daily_at": "08:00"})
        self.assertEqual(cleaned["daily_at"], "08:00")
        for settings in ({"enabled": True, "daily_at": 123},
                         {"enabled": True, "daily_at": None}):
            with self.assertRaises(ApiError):
                GharBaseApp._validate_report_settings(settings)

    def test_backup_summary_poisoned_manifest(self):
        good = {"file_count": 2, "total_bytes": 100,
                "created_at": "2026-12-28",
                "database": {"row_counts": {"notes": 3}}}
        self.assertEqual(
            GharBaseApp._backup_summary(good)["file_count"], 2)
        for manifest in ({}, None,
                         {"file_count": "x", "total_bytes": None,
                          "created_at": 123, "database": "x"},
                         {"file_count": 10 ** 400, "total_bytes": -1,
                          "created_at": "\ud800",
                          "database": {"row_counts": {"t": "x"}}}):
            with self.assertRaises(ApiError):
                GharBaseApp._backup_summary(manifest)


class ApiKeyLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.service = ApiKeyService(":memory:")
        self.admin = Actor("1", is_admin=True)

    def tearDown(self):
        self.service.close()

    def test_absurd_expiry_and_actor_typed(self):
        made = self.service.create_key(
            self.admin, "k", ["read:notes"], expires_at=1893456000.0)
        self.assertTrue(made.raw_key)
        for expiry in ("x", float("nan"), float("inf"), 10 ** 400,
                       -1, True):
            with self.assertRaises(KeyValidationError):
                self.service.create_key(
                    self.admin, "k", ["read:notes"], expires_at=expiry)
        with self.assertRaises(KeyValidationError):
            self.service.create_key(None, "k", ["read:notes"])
        with self.assertRaises(KeyValidationError):
            self.service.create_key(
                self.admin, "k", ["read:notes"], ttl_seconds=10 ** 400)

    def test_prune_and_list_absurd(self):
        self.assertEqual(self.service.prune_revoked_keys(), 0)
        for now in ("x", 10 ** 400, float("nan"), True):
            with self.assertRaises(KeyValidationError):
                self.service.prune_revoked_keys(now=now)
        with self.assertRaises(KeyValidationError):
            self.service.list_keys(self.admin, offset=10 ** 400)

    def test_poisoned_expiry_fail_closed(self):
        info = ApiKeyInfo(id="k", owner_id="1", name="n", prefix="p",
                          scopes=(), created_at=0.0, expires_at="x",
                          revoked_at=None, last_used_at=None,
                          rate_limit_per_minute=10)
        for now in (None, "x", float("nan"), 10 ** 400, True):
            self.assertTrue(info.is_expired(now=now))


class AuthConfigPolicyTest(unittest.TestCase):
    def test_absurd_tunables_typed_value_error(self):
        AuthConfig().validate()
        for field, value in (
                ("session_ttl_seconds", 10 ** 400),
                ("scrypt_max_concurrent", "x"),
                ("scrypt_max_concurrent", True),
                ("scrypt_queue_timeout_seconds", None),
                ("mfa_max_attempts", "x"),
                ("mfa_recovery_code_count", True),
                ("allow_test_scrypt_params", "yes")):
            with self.assertRaises(ValueError, msg=f"{field}={value!r}"):
                AuthConfig(**{field: value}).validate()


class TaskLedgerFoldTest(unittest.TestCase):
    def test_absurd_containers_typed(self):
        self.assertEqual(task_ledger.fold([]), {})
        for entries in (None, "x", [None], [{}],
                        [{"task_id": 1, "event": "ASSIGNED",
                          "date_ist": "2026-12-28", "boss": "Muse",
                          "category": "Core platform", "wave": 1,
                          "attempt": 1, "role": "r", "brief": "b"}]):
            with self.assertRaises(TaskLedgerError):
                task_ledger.fold(entries)

    def test_counts_absurd(self):
        self.assertEqual(task_ledger.counts({})["passed"], 0)
        for tasks in (None, "x", [], {1: "nope"},
                      {1: TaskState(1, state="BOGUS")},
                      {1: TaskState(1, wave="x")}):
            with self.assertRaises(TaskLedgerError):
                task_ledger.counts(tasks)


class SdkClientParseTest(unittest.TestCase):
    def test_retry_clamp_absurd(self):
        self.assertEqual(clamp_sse_retry(1000), 1000)
        for value in (None, "x", float("nan"), float("inf"), True):
            self.assertEqual(clamp_sse_retry(value), 250)
        self.assertEqual(clamp_sse_retry(10 ** 400), 30000)

    def test_timeout_and_id_absurd(self):
        self.assertEqual(_check_timeout(15.0), 15.0)
        for value in ("x", float("nan"), 10 ** 400, -1, True, None):
            with self.assertRaises(SdkValidationError):
                _check_timeout(value)
        self.assertEqual(_check_id("1"), "1")
        self.assertEqual(_check_id(123), "123")
        for value in (None, "\ud800", "x" * 5000, "", True, 1.5):
            with self.assertRaises(SdkValidationError):
                _check_id(value)

    def test_filename_and_cookie_path_absurd(self):
        self.assertEqual(_safe_filename("kitab.txt"), "kitab.txt")
        self.assertEqual(_safe_filename("../etc/passwd"), "passwd")
        self.assertIsNone(_safe_filename(None))
        self.assertIsNone(_safe_filename(123))
        safe = _safe_filename("\ud800.txt")
        safe.encode("utf-8")
        self.assertLessEqual(len(_safe_filename("x" * 5000)), 255)
        self.assertTrue(_cookie_path_matches("/api", "/api/x"))
        self.assertFalse(_cookie_path_matches(None, None))
        self.assertFalse(_cookie_path_matches(123, "/x"))


if __name__ == "__main__":
    unittest.main()
