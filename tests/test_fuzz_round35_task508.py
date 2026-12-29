"""Fuzz round 35 (Task 508): reachable-surface only -- admin table
schema, member row write, member cursor token, unauthenticated auth
codes, admin API-key create, unauthenticated HTTP path/query.
Finding: huge client names echoed whole into refusal messages."""
import base64
import json
import time
import unittest

from gharbase.api_keys import Actor as KeyActor, ApiKeyService
from gharbase.api_keys import ValidationError as KeyValidationError
from gharbase.table_api import Actor, TableAPI, ValidationError
from gharbase.totp import (decode_secret_b32, generate_secret_b32,
                           match_totp_counter, normalize_recovery_code,
                           totp_at)

HUGE = "x" * 50000


class SchemaEchoTest(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.admin = Actor(1, "admin")

    def tearDown(self):
        self.api.close()

    def test_legit(self):
        self.api.create_table("kitab",
                              [{"name": "title", "type": "text"}],
                              self.admin)

    def test_huge_names_bounded_error(self):
        for name, cols in [
                (HUGE, [{"name": "a", "type": "text"}]),
                ("ok1", [{"name": HUGE, "type": "text"}]),
                ("ok2", [{"name": "a", "type": "text", HUGE: 1}])]:
            with self.assertRaises(ValidationError) as ctx:
                self.api.create_table(name, cols, self.admin)
            self.assertLessEqual(len(str(ctx.exception)), 512)


class RowWriteEchoTest(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.admin = Actor(1, "admin")
        self.member = Actor(7, "member")
        self.api.create_table("notes", [
            {"name": "title", "type": "text", "required": True},
            {"name": "qty", "type": "int"}], self.admin)
        self.api.set_permissions("notes", self.admin,
                                 read_rule="member",
                                 write_rule="member", owner_only=True)

    def tearDown(self):
        self.api.close()

    def test_huge_key_and_sort_bounded(self):
        with self.assertRaises(ValidationError) as ctx:
            self.api.insert("notes", {"title": "a", HUGE: 1},
                            self.member)
        self.assertLessEqual(len(str(ctx.exception)), 512)
        with self.assertRaises(ValidationError) as ctx:
            self.api.list_rows("notes", self.member, sort=HUGE)
        self.assertLessEqual(len(str(ctx.exception)), 512)
        self.assertEqual(
            self.api.list_rows("notes", self.member)["rows"], [])


class CursorShapesTest(unittest.TestCase):
    def test_absurd_cursor_refused_legit_pages(self):
        api = TableAPI(":memory:")
        admin, member = Actor(1, "admin"), Actor(7, "member")
        try:
            api.create_table("notes", [
                {"name": "title", "type": "text", "required": True},
                {"name": "qty", "type": "int"}], admin)
            api.set_permissions("notes", admin, read_rule="member",
                                write_rule="member", owner_only=True)
            api.insert("notes", {"title": "a", "qty": 1}, member)
            api.insert("notes", {"title": "b", "qty": 2}, member)
            page = api.list_rows("notes", member, sort="qty", limit=1)
            rest = api.list_rows("notes", member, sort="qty", limit=1,
                                 cursor=page["next_cursor"])
            self.assertEqual(len(rest["rows"]), 1)
            bad = base64.urlsafe_b64encode(json.dumps(
                {"v": 1, "t": "notes", "c": "qty", "d": "ASC",
                 "x": "1", "i": 1}).encode()).decode().rstrip("=")
            with self.assertRaises(ValidationError):
                api.list_rows("notes", member, sort="qty", cursor=bad)
        finally:
            api.close()


class AuthCodeShapesTest(unittest.TestCase):
    def test_absurd_codes_never_match(self):
        secret = decode_secret_b32(generate_secret_b32())
        now = time.time()
        self.assertIsNotNone(
            match_totp_counter(secret, totp_at(secret, now), now))
        for code in [HUGE, "12345", None, 123456, ["123456"], True]:
            self.assertIsNone(match_totp_counter(secret, code, now))
            if not isinstance(code, str):
                self.assertIsNone(normalize_recovery_code(code))


class ApiKeyCreateShapesTest(unittest.TestCase):
    def test_absurd_create_refused_bounded(self):
        service = ApiKeyService(":memory:")
        try:
            admin = KeyActor("1", is_admin=True)
            self.assertTrue(
                service.create_key(admin, "fuzz",
                                   ["read:notes"]).raw_key)
            for name, scopes in [(HUGE, ["read:notes"]),
                                 ("ok", ["read:" + HUGE]),
                                 ("ok", ["read:notes"] * 10000)]:
                with self.assertRaises(KeyValidationError) as ctx:
                    service.create_key(admin, name, scopes)
                self.assertLessEqual(len(str(ctx.exception)), 512)
        finally:
            service.close()


if __name__ == "__main__":
    unittest.main()
