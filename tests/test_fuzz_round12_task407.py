"""Fuzz round 12 (Task 407): email template, proxy host, rate keys,
CSV cell, config bind, board render absurd shapes refuse typed."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from gharbase.board import BoardSourceError, render_board_md  # noqa: E402
from gharbase.config import Config, ConfigError, validate_bind  # noqa: E402
from gharbase.csv_import import _CellError, coerce_cell  # noqa: E402
from gharbase.email_otp import EmailError, render_template  # noqa: E402
from gharbase.proxy import (  # noqa: E402
    ProxyConfigError, host_allowed, normalise_allowed_hosts,
    split_host_port)
from gharbase.rate_limit import ip_key, route_key, user_key  # noqa: E402

S = "\ud800"


class EmailTemplateTest(unittest.TestCase):
    def test_legit_renders(self):
        subject, body = render_template("otp", code="123456", minutes=10)
        self.assertIn("123456", body)

    def test_absurd_code_minutes_refuse(self):
        for code in (None, 123456, S, "x" * 5000, "12\r\nBcc: x", True):
            with self.assertRaises(EmailError):
                render_template("otp", code=code)
        for minutes in (0, -1, None, "10", float("nan"), 10 ** 400, True):
            with self.assertRaises(EmailError):
                render_template("otp", code="123456", minutes=minutes)


class ProxyHostTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(split_host_port("example.com:443"),
                         ("example.com", 443))
        self.assertTrue(host_allowed("example.com", ("example.com",)))
        self.assertEqual(normalise_allowed_hosts(["EXAMPLE.com."]),
                         ("example.com",))

    def test_absurd_fail_closed(self):
        for host in (None, 123, "", S, True, b"example.com"):
            self.assertEqual(split_host_port(host), (None, None))
            self.assertFalse(host_allowed(host, ("example.com",)))
        self.assertFalse(host_allowed("example.com", 123))
        self.assertFalse(host_allowed("example.com", (123,)))
        for hosts in (123, [None], [123], [True]):
            with self.assertRaises(ProxyConfigError):
                normalise_allowed_hosts(hosts)


class RateKeyTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(ip_key("login", "127.0.0.1"), "login:ip:127.0.0.1")
        self.assertEqual(user_key("login", 7), "login:user:7")
        self.assertEqual(route_key("login", "/api/x?q=1"),
                         "login:route:/api/x")

    def test_absurd_refuse(self):
        for surface in ("", None, 123, S, "x" * 5000, "a:b", True):
            with self.assertRaises(ValueError):
                ip_key(surface, "127.0.0.1")
        for user in (None, "", S, 10 ** 400, True, 1.5):
            with self.assertRaises(ValueError):
                user_key("login", user)
        for route in (None, 123, "", S, "x" * 5000, True, "api/x"):
            with self.assertRaises(ValueError):
                route_key("login", route)


class CsvCellTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(coerce_cell("int", "7", "qty"), 7)
        self.assertEqual(coerce_cell("text", "kitab", "title"), "kitab")

    def test_absurd_refuse_typed(self):
        for col_type, raw, name in (
                (None, "7", "qty"), ("int", None, "qty"),
                ("int", 123, "qty"), ("text", S, "title"),
                ("int", "7", None), ("int", "7", S)):
            with self.assertRaises(_CellError):
                coerce_cell(col_type, raw, name)


class ConfigBindTest(unittest.TestCase):
    def test_legit(self):
        validate_bind(Config(Path("/tmp"), host="127.0.0.1", port=0))
        validate_bind(Config(Path("/tmp"), host="0.0.0.0", port=8765),
                      has_strong_admin=True)

    def test_absurd_refuse(self):
        for bad in (None, "x", 123):
            with self.assertRaises(ConfigError):
                validate_bind(bad, has_strong_admin=True)
        for kwargs in ({"host": None}, {"host": 123}, {"host": S},
                       {"host": "exam ple.com"}, {"port": "8765"},
                       {"port": 99999}, {"port": True},
                       {"debug": "yes"}):
            with self.assertRaises(ConfigError):
                validate_bind(Config(Path("/tmp"), **kwargs),
                              has_strong_admin=True)


class BoardRenderTest(unittest.TestCase):
    def test_absurd_refuse_typed(self):
        for board in (None, {}, "x", 123,
                      {"status": "ok", "tasks_passed": "x"},
                      {"status": "error", "error": "boom"}):
            with self.assertRaises(BoardSourceError):
                render_board_md(board)


if __name__ == "__main__":
    unittest.main()
