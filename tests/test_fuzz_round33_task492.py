"""Fuzz round 33 (Task 492): app header/query evil text, API-key
scopes evil iterable, hooks materialise evil iterable, SDK
cookie/bounded-lines absurd, task-ledger absurd entries/path,
identity/config evil text."""
import base64
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from gharbase.api_keys import (  # noqa: E402
    ValidationError, _parse_key, has_scope, normalize_scopes)
from gharbase.app import (  # noqa: E402
    ApiError, _decode_b64_password_header, _int_query,
    _plain_non_negative_int, _row_id, _strict_content_length)
from gharbase.config import (  # noqa: E402
    _is_patterned_secret, _secret_is_weak, normalise_loopback_host)
from gharbase.hooks import HookError, HookRegistry  # noqa: E402
from gharbase.identity import canonical_ip, canonical_owner_id  # noqa: E402
from gharbase_sdk.client import (  # noqa: E402
    _bounded_lines, _cookie_path_matches, _safe_filename)
from gharbase_sdk.errors import ProtocolError  # noqa: E402
import task_ledger  # noqa: E402


class EvilStr(str):
    def __len__(self):
        raise RuntimeError("len boom")

    def strip(self, *a, **k):
        raise RuntimeError("strip boom")

    def startswith(self, *a, **k):
        raise RuntimeError("startswith boom")

    def __repr__(self):
        raise RuntimeError("repr boom")


class EvilList(list):
    def __iter__(self):
        raise RuntimeError("iter boom")

    def __len__(self):
        raise RuntimeError("len boom")


class EvilDict(dict):
    def get(self, *a, **k):
        raise RuntimeError("get boom")

    def items(self):
        raise RuntimeError("items boom")


class AppHeaderQueryEvilTest(unittest.TestCase):
    def test_legit(self):
        legit = base64.urlsafe_b64encode(b"kitab").decode()
        self.assertEqual(_decode_b64_password_header(legit), "kitab")
        self.assertEqual(_strict_content_length("42"), 42)
        self.assertEqual(_plain_non_negative_int("42"), 42)
        self.assertEqual(_int_query({"limit": ["5"]}, "limit", 10), 5)
        self.assertEqual(_row_id("7"), 7)

    def test_evil_fails_closed(self):
        evil = EvilStr("42")
        self.assertEqual(_decode_b64_password_header(evil), "")
        self.assertIsNone(_strict_content_length(evil))
        self.assertIsNone(_plain_non_negative_int(evil))
        for call in (lambda: _int_query(EvilDict(), "limit", 10),
                     lambda: _int_query(
                         {"limit": EvilList(["5"])}, "limit", 10),
                     lambda: _int_query({"limit": ["5"]}, evil, 10),
                     lambda: _row_id(evil)):
            with self.assertRaises(ApiError):
                call()


class ApiKeyScopesEvilTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(normalize_scopes(["read", "write:notes"]),
                         ("read:*", "write:notes"))
        self.assertTrue(has_scope(["read:*"], "read", "notes"))
        self.assertEqual(
            _parse_key("gb_live_" + "a" * 16 + "." + "b" * 43),
            "gb_live_" + "a" * 16)

    def test_evil_iterable_typed(self):
        def gen_raise():
            yield "read"
            raise RuntimeError("gen boom")

        for call in (lambda: normalize_scopes(EvilList(["read"])),
                     lambda: normalize_scopes(gen_raise()),
                     lambda: normalize_scopes([EvilStr("read")]),
                     lambda: has_scope(["read:*"], "read",
                                       EvilStr("notes"))):
            with self.assertRaises(ValidationError):
                call()

    def test_evil_and_overlong_key_malformed(self):
        self.assertIsNone(_parse_key(
            EvilStr("gb_live_" + "a" * 16 + "." + "b" * 43)))
        self.assertIsNone(_parse_key(
            "gb_live_" + "a" * 16 + "." + "b" * 100000))


class HooksMaterialiseEvilTest(unittest.TestCase):
    def test_legit_and_evil(self):
        registry = HookRegistry()
        registry.register("ok_hook", lambda e: None,
                          events=["row.created"], tables=["notes"])
        self.assertEqual(registry.registered_names(), ["ok_hook"])

        def gen_raise():
            yield "row.created"
            raise RuntimeError("gen boom")

        for call in (
                lambda: registry.register(
                    "h_gen", lambda e: None, events=gen_raise()),
                lambda: registry.register(
                    "h_evil", lambda e: None,
                    events=EvilList(["row.created"])),
                lambda: registry.register(
                    EvilStr("h_name"), lambda e: None),
                lambda: registry.register(
                    "h_table", lambda e: None,
                    tables=[EvilStr("notes")]),
                lambda: registry.register(
                    "h_event", lambda e: None,
                    events=[EvilStr("row.created")])):
            with self.assertRaises(HookError) as ctx:
                call()
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 512)
        self.assertEqual(registry.registered_names(), ["ok_hook"])
        self.assertFalse(registry.unregister(EvilStr("ok_hook")))


class SdkCookieBoundedLinesTest(unittest.TestCase):
    def test_legit(self):
        self.assertTrue(_cookie_path_matches("/api", "/api/x"))
        self.assertFalse(_cookie_path_matches("/api", "/apiary"))
        self.assertEqual(_safe_filename("../../x.csv"), "x.csv")
        self.assertEqual(_safe_filename("..", "fb.csv"), "fb.csv")

    def test_absurd_cookie_path_never_matches(self):
        self.assertFalse(_cookie_path_matches(EvilStr("/api"), "/api"))
        self.assertFalse(_cookie_path_matches("/api", EvilStr("/api")))
        self.assertFalse(_cookie_path_matches("", "/anything"))
        self.assertFalse(_cookie_path_matches("api", "/api"))
        self.assertFalse(_cookie_path_matches("/api", "x" * 100000))

    def test_absurd_fallback_cleaned(self):
        for fallback in ("x" * 100000, "\ud800", "../evil.txt", 123):
            out = _safe_filename(None, fallback)
            if out is not None:
                self.assertLessEqual(len(out), 255)
                self.assertNotIn("/", out)
                out.encode("utf-8")

    def test_bounded_lines_absurd(self):
        class Resp:
            def __init__(self, chunks):
                self._chunks = list(chunks)

            def read(self, _n=-1):
                return self._chunks.pop(0) if self._chunks else b""

        self.assertEqual(list(_bounded_lines(Resp([b"ab\ncd"]), 1024)),
                         [b"ab\n", b"cd"])
        for cap in (None, "x", True, -1, 0, 10 ** 30, float("nan")):
            with self.assertRaises(ProtocolError):
                list(_bounded_lines(Resp([b"ab\n"]), cap))
        for chunks in (["ab\n"], [b"x" * 200000], [123]):
            with self.assertRaises(ProtocolError):
                list(_bounded_lines(Resp(chunks), 1024))


class TaskLedgerAbsurdTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(task_ledger.fold([]), {})
        self.assertEqual(task_ledger.counts({})["passed"], 0)

    def test_absurd_typed(self):
        for call in (lambda: task_ledger.fold([EvilDict()]),
                     lambda: task_ledger.fold(EvilList([])),
                     lambda: task_ledger.counts(EvilDict()),
                     lambda: task_ledger.read_and_validate(None),
                     lambda: task_ledger.read_and_validate(123),
                     lambda: task_ledger.read_and_validate("\ud800"),
                     lambda: task_ledger.read_and_validate(
                         "x" * 100000)):
            with self.assertRaises(task_ledger.TaskLedgerError) as ctx:
                call()
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 512)


class IdentityConfigEvilTest(unittest.TestCase):
    STRONG = "Xk9mQ2vLp7" + "Rz4Nb8Ws3Y" + "t6Hj5Fd1Gc0A"

    def test_legit(self):
        self.assertEqual(canonical_owner_id(" 01 "), "1")
        self.assertEqual(canonical_ip("::ffff:198.51.100.7"),
                         "198.51.100.7")
        self.assertEqual(normalise_loopback_host("[::1]"), "::1")
        self.assertFalse(_secret_is_weak(self.STRONG))

    def test_evil_fails_closed(self):
        with self.assertRaises(ValueError):
            canonical_owner_id(EvilStr("42"))
        self.assertEqual(canonical_ip(EvilStr("42")), "")
        self.assertIsNone(normalise_loopback_host(EvilStr("localhost")))
        self.assertTrue(_secret_is_weak(EvilStr(self.STRONG)))
        self.assertTrue(_is_patterned_secret(EvilStr(self.STRONG)))


if __name__ == "__main__":
    unittest.main()
