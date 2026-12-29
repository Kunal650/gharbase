"""Fuzz round 27 (Task 468): zipbound evil stream, email
template/outbox prune, webhook iso/verify clock, public
relpath/books path, realtime SSE format cap, board INR error."""
import io
import os
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import build_public  # noqa: E402
import chain  # noqa: E402
import generate_public  # noqa: E402
from gharbase._zipbound import (  # noqa: E402
    ZipBoundError, bounded_zip_entry_count)
from gharbase.board import BoardSourceError, format_inr  # noqa: E402
from gharbase.email_otp import (  # noqa: E402
    EmailError, OutboxTransport, render_template)
from gharbase.realtime import Event, RealtimeError, format_sse  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookError, _derive_secret_bytes, _iso, _secret_display,
    sign_payload, verify_signature)


class _EvilRepr:
    def __repr__(self):
        raise RuntimeError("boom")


def _zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "hi")
        zf.writestr("b.txt", "yo")
    return buf.getvalue()


class ZipboundEvilStreamTest(unittest.TestCase):
    def test_legit_and_over_cap(self):
        raw = _zip_bytes()
        self.assertEqual(bounded_zip_entry_count(io.BytesIO(raw), 10), 2)
        with self.assertRaises(ZipBoundError) as ctx:
            bounded_zip_entry_count(io.BytesIO(raw), 1)
        self.assertEqual(ctx.exception.kind, "too_many")

    def test_evil_stream_typed(self):
        raw = _zip_bytes()

        class Evil:
            def __init__(self, mode):
                self.mode, self.pos = mode, 0

            def seek(self, *args):
                if self.mode == "seek_raise":
                    raise RuntimeError("boom")
                self.pos = args[0] if args else 0
                return self.pos

            def tell(self):
                if self.mode == "tell_raise":
                    raise RuntimeError("boom")
                return 10 ** 30 if self.mode == "tell_huge" else self.pos

            def read(self, count=-1):
                if self.mode == "read_raise":
                    raise RuntimeError("boom")
                if self.mode == "read_huge":
                    return b"x" * 10 ** 7
                chunk = raw[self.pos:] if count < 0 else \
                    raw[self.pos:self.pos + count]
                self.pos += len(chunk)
                return chunk

        for mode in ("seek_raise", "tell_raise", "tell_huge",
                     "read_raise", "read_huge"):
            with self.assertRaises(ZipBoundError, msg=mode):
                bounded_zip_entry_count(Evil(mode), 10)
        for stream in (None, 123, "x", object()):
            with self.assertRaises(ZipBoundError):
                bounded_zip_entry_count(stream, 10)

    def test_absurd_cap_refused(self):
        raw = _zip_bytes()
        for cap in (None, True, 0, -1, 1.5, "10", 10 ** 400, object()):
            with self.assertRaises(ValueError):
                bounded_zip_entry_count(io.BytesIO(raw), cap)


class EmailTemplateOutboxTest(unittest.TestCase):
    def test_legit_render(self):
        subject, body = render_template("otp", code="123456",
                                        minutes=10)
        self.assertIn("GharBase", subject)
        self.assertIn("123456", body)

    def test_absurd_template_name_typed_bounded(self):
        for name in (None, 123, True, b"otp", _EvilRepr(), ["otp"],
                     "\ud800", "x" * 100000, object()):
            with self.assertRaises(EmailError) as ctx:
                render_template(name)
            self.assertLessEqual(len(str(ctx.exception)), 512)

    def test_absurd_outbox_dir_typed(self):
        for value in (None, 123, True, b"x", "", "\ud800",
                      "x" * 100000, object()):
            with self.assertRaises(EmailError):
                OutboxTransport(value)

    def test_absurd_prune_deletes_nothing_legit_prunes(self):
        with tempfile.TemporaryDirectory() as tmp:
            fresh = Path(tmp) / "fresh.eml"
            fresh.write_text("hello", encoding="utf-8")
            transport = OutboxTransport(tmp)
            for age in (None, "x", True, -1, float("nan"),
                        float("inf"), 10 ** 400, object()):
                with self.assertRaises(EmailError):
                    transport.prune(older_than_seconds=age)
                self.assertTrue(fresh.exists())
            for now in ("x", True, float("nan"), float("inf"),
                        10 ** 400, object()):
                with self.assertRaises(EmailError):
                    transport.prune(older_than_seconds=60, now=now)
                self.assertTrue(fresh.exists())
            old = time.time() - 7200
            os.utime(fresh, (old, old))
            self.assertEqual(
                transport.prune(older_than_seconds=3600), 1)
            self.assertFalse(fresh.exists())


class WebhookIsoVerifyClockTest(unittest.TestCase):
    def test_legit_iso_and_verify(self):
        self.assertEqual(_iso(1700000000), "2023-11-14T22:13:20Z")
        disp = _secret_display(
            _derive_secret_bytes("server-secret-xyz", "ep1", "nonce1"))
        header = sign_payload(disp, b"{}", 1700000000)
        self.assertTrue(verify_signature(
            disp, b"{}", header, now=1700000000))
        self._disp, self._header = disp, header

    def test_absurd_iso_typed(self):
        for value in (None, True, "x", b"x", object(), ["x"],
                      float("nan"), float("inf"), -1, 10 ** 400,
                      4102444801):
            with self.assertRaises(WebhookError):
                _iso(value)

    def test_absurd_verify_clock_and_tolerance_fail(self):
        disp = _secret_display(
            _derive_secret_bytes("server-secret-xyz", "ep1", "nonce1"))
        header = sign_payload(disp, b"{}", 1700000000)
        for now in (True, "x", float("nan"), float("inf"),
                    10 ** 400, object()):
            self.assertFalse(verify_signature(
                disp, b"{}", header, now=now))
        for tolerance in (True, "x", -1, float("nan"), float("inf"),
                          10 ** 400, object()):
            self.assertFalse(verify_signature(
                disp, b"{}", header, now=1700000000,
                tolerance_seconds=tolerance))


class PublicRelpathBooksPathTest(unittest.TestCase):
    def test_legit_paths(self):
        self.assertEqual(
            generate_public.report_relpath(date(2026, 12, 21)),
            os.path.join("reports", "2026-W52.md"))
        legit = os.path.join("public", "ledger.jsonl")
        expected = os.path.join(
            os.path.dirname(os.path.abspath(legit)),
            "open-books.jsonl")
        self.assertEqual(build_public.default_books_path(legit),
                         expected)
        self.assertEqual(
            build_public.default_books_path(Path(legit)), expected)

    def test_absurd_date_and_path_typed(self):
        for value in (None, 123, True, "2026-12-21", b"x", object(),
                      ["x"], float("nan")):
            with self.assertRaises(chain.ChainError):
                generate_public.report_relpath(value)
        for value in (None, 123, True, b"x", "", "\ud800",
                      "x" * 100000, object(), ["x"], float("nan")):
            with self.assertRaises(chain.ChainError):
                build_public.default_books_path(value)


class RealtimeSseFormatCapTest(unittest.TestCase):
    def test_legit_frame(self):
        event = Event(id=1, topic="t", type="message",
                      data={"a": 1}, published_at=1700000000.0)
        self.assertEqual(
            format_sse(event),
            'id: 1\nevent: message\ndata: {"a":1}\n\n')

    def test_oversize_frame_refused(self):
        for payload in ("x" * 100000, {"x": "y" * 100000},
                        ["x" * 1000] * 100, "x" * 70000):
            event = Event(id=2, topic="t", type="message",
                          data=payload, published_at=1700000000.0)
            with self.assertRaises(RealtimeError):
                format_sse(event)


class BoardFormatInrErrorTest(unittest.TestCase):
    def test_legit_amounts(self):
        self.assertEqual(format_inr(0), "₹0")
        self.assertEqual(format_inr(299900), "₹2,999")
        self.assertEqual(format_inr(-50000), "-₹500")

    def test_absurd_amount_typed_bounded(self):
        for value in (None, True, 1.5, b"x", _EvilRepr(), ["x"],
                      "\ud800", "x" * 100000, float("nan"),
                      10 ** 400, object()):
            with self.assertRaises(BoardSourceError) as ctx:
                format_inr(value)
            self.assertLessEqual(len(str(ctx.exception)), 512)


if __name__ == "__main__":
    unittest.main()
