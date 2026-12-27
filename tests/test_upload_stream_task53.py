"""Task 53: streaming upload/download, fast text validation, clean 413.

Real HTTP against a real app on 127.0.0.1, fake data only, offline.
"""
from __future__ import annotations

import hashlib
import http.client
import io
import json
import socket
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.storage import (QuotaExceededError, UploadJail,
                              ValidationError)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
CAP = 10 * 1024 * 1024


class TestFastTextValidation(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.jail = UploadJail(Path(self._tmp.name) / "jail")

    def tearDown(self):
        self.jail.close()
        self._tmp.cleanup()

    def test_allowed_controls_and_hindi_pass(self):
        data = "नमस्ते\tदुनिया\r\nline2\fline3\n".encode("utf-8")
        record = self.jail.store("owner-a", "a.txt", data)
        self.assertEqual(record.size, len(data))

    def test_forbidden_controls_rejected(self):
        for bad in (b"a\x0bb", b"a\x1fb", "a\u0085b".encode("utf-8"),
                    b"a\x7fb", b"a\x00b"):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                self.jail.store("owner-a", "a.txt", bad)

    def test_renamed_script_and_html_still_rejected(self):
        for name, data in (
                ("evil.txt", b"#!/bin/sh\nrm -rf /\n"),
                ("evil.txt", b"<html><script>alert(1)</script></html>"),
                ("evil.png", b"#!/bin/sh\nrm -rf /\n"),
                ("evil.txt", b"<svg onload=alert(1)>")):
            with self.assertRaises(ValidationError, msg=name):
                self.jail.store("owner-a", name, data)

    def test_marker_split_across_chunk_boundary_rejected(self):
        pad = b"x" * (256 * 1024 - 3)
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "a.txt", pad + b"<script>alert(1)")

    def test_large_text_validation_is_fast(self):
        data = (b"dukaan hisaab line 12345\n" * 200_000)[:5 * 1024 * 1024]
        # Task 163: min of 3 runs -- a single loaded-CI scheduling
        # spike must not flake this, while a systematic regression
        # to the old per-char walk (~1 MB/s, 5 MB ~ 5 s+) fails
        # every run and still trips the same 2.0s bound.
        elapsed_runs = []
        for i in range(3):
            started = time.monotonic()
            record = self.jail.store(f"owner-{i}", "big.txt",
                                     io.BytesIO(data),
                                     expected_size=len(data))
            elapsed_runs.append(time.monotonic() - started)
            self.assertEqual(record.size, len(data))
        elapsed = min(elapsed_runs)
        self.assertLess(elapsed, 2.0,
                        f"5MB text store best-of-3 {elapsed:.2f}s "
                        f"(runs={elapsed_runs})")

    def test_expected_size_mismatch_rejected_and_quota_freed(self):
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "a.txt", io.BytesIO(b"x" * 10),
                            expected_size=20)
        self.assertEqual(self.jail.usage("owner-a"), (0, 0))

    def test_quota_race_with_expected_size_exact(self):
        with UploadJail(Path(self._tmp.name) / "j2", max_file_bytes=1000,
                        max_owner_bytes=100,
                        quota_wait_seconds=2.0) as jail:
            results, errors = [], []

            def work(i):
                try:
                    results.append(jail.store(
                        "owner-a", f"f{i}.txt", io.BytesIO(b"x" * 60),
                        expected_size=60))
                except Exception as exc:  # noqa: BLE001 - counted below
                    errors.append(exc)

            threads = [threading.Thread(target=work, args=(i,))
                       for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
            self.assertEqual(len(results), 1)
            self.assertEqual(len(errors), 7)
            self.assertTrue(all(isinstance(e, QuotaExceededError)
                                for e in errors))
            self.assertEqual(jail.usage("owner-a"), (1, 60))


class TestHttpStreaming(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.app = GharBaseApp(Path(self._tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed = self._json(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com",
             "password": "lamba-gupt-shabd-987", "setup_token": token})
        self.assertEqual(status, 201, parsed)
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self._tmp.cleanup()

    def _json(self, method, path, body, headers=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=30)
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        conn.request(method, path, body=json.dumps(body).encode(),
                     headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {}
        for k, v in resp.getheaders():
            out.setdefault(k.lower(), []).append(v)
        conn.close()
        return resp.status, out, json.loads(payload.decode())

    def test_10mb_upload_download_memory_shape(self):
        body = (b"hisaab line 1234567890\n" * 500_000)[:CAP]
        self.assertEqual(len(body), CAP)
        digest = hashlib.sha256(body).hexdigest()
        tracemalloc.start()
        try:
            conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                              timeout=60)
            conn.request(
                "POST", "/api/v1/files?filename=big.txt", body=body,
                headers={"Cookie": self.cookie,
                         "X-CSRF-Token": self.csrf,
                         "Content-Type": "text/plain"})
            resp = conn.getresponse()
            payload = resp.read()
            conn.close()
            self.assertEqual(resp.status, 201, payload[:200])
            file_id = json.loads(payload)["data"]["file"]["id"]

            conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                              timeout=60)
            conn.request("GET", f"/api/v1/files/{file_id}",
                         headers={"Cookie": self.cookie})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            got = hashlib.sha256()
            total = 0
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                got.update(chunk)
                total += len(chunk)
            conn.close()
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(total, CAP)
        self.assertEqual(got.hexdigest(), digest)
        # Whole-file buffering would trace >= 10 MB on upload alone and
        # again on download; chunked streaming stays far below the cap.
        self.assertLess(peak, 6 * 1024 * 1024,
                        f"traced peak {peak} bytes for 10MB up+down")

    def test_over_cap_while_sending_gets_clean_413_json(self):
        body = b"x" * (CAP + 1)
        sock = socket.create_connection((self.app.host, self.app.port),
                                        timeout=30)
        try:
            head = (
                "POST /api/v1/files?filename=big.txt HTTP/1.1\r\n"
                f"Host: {self.app.host}:{self.app.port}\r\n"
                f"Cookie: {self.cookie}\r\n"
                f"X-CSRF-Token: {self.csrf}\r\n"
                "Content-Type: text/plain\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n").encode()
            sock.sendall(head)
            # Keep sending the whole over-cap body; a reset here (the
            # Task 47 bug) raises ConnectionResetError/BrokenPipeError.
            for i in range(0, len(body), 256 * 1024):
                sock.sendall(body[i:i + 256 * 1024])
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            sock.close()
        raw = b"".join(chunks)
        self.assertIn(b" 413 ", raw.split(b"\r\n", 1)[0] + b" ")
        payload = raw.split(b"\r\n\r\n", 1)[1]
        parsed = json.loads(payload.decode())
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["error"]["code"], "body_too_large")
        self.assertTrue(parsed["error"]["message_hi"])


if __name__ == "__main__":
    unittest.main()
