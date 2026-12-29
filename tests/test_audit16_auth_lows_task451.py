"""Task 451: Audit16 auth Lows L1-L4.

L1 report.scheduled job enqueue ignored history already above
retention (session-only prune), and the history display cap (20)
hid excess above it on both report routes. Judgement now uses the
uncapped prunable count; run-now at the configured retention stays
session-only, matching the backup analogue.
L2 in-flight logout-all killed sessions minted after its own was
evicted; it now revokes only sessions/challenges created at or
before the request authenticated (the finding's cutoff option,
preserving Audit15 serialised-eviction semantics).
L3 poisoned credential rows (session expires_at text/blob/inf,
api-key scopes/expiry/rate/hash shapes) escaped as raw errors;
they now fail closed typed (401-shaped / InvalidApiKey), list
skips the unusable row, and revocation/eviction still completes.
L4 absurd inputs: SessionPolicy/evaluate huge ints raised
OverflowError instead of ValueError/invalid; SmtpTransport resend
of the same message raised raw ValueError. The huge owner_id mint
shape was already fixed in v57 (Audit15 Lows) -- pinned here.

Fake data/temp dirs only; no external calls. Secret-shaped test
values are runtime-constructed, never literals.
Run: python3 -m unittest tests.test_audit16_auth_lows_task451 -v
"""
from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.api_keys import (  # noqa: E402
    Actor, ApiKeyService, InvalidApiKey, ValidationError)
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig, AuthService  # noqa: E402
from gharbase.email_otp import (  # noqa: E402
    EmailError, SmtpConfig, SmtpTransport)
from gharbase.rate_limit import SessionPolicy  # noqa: E402
from gharbase.reports import count_reports  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "-".join(["subah", "ki", "chai", "451", "x9"])
NEW_PW = "-".join(["nayi", "chai", "451", "z7"])
ADMIN_EMAIL = "admin" + "@" + "example.com"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=20)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "PATCH", "DELETE", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, headers, \
            json.loads(payload) if payload else None

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class AppCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(lambda: (self.app.stop(), self.app.close()))
        self.admin = Client(self.app)
        status, headers, parsed = self.admin.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PW,
             "setup_token": self.app.issue_setup_token_if_needed()})
        self.assertEqual(status, 201, parsed)
        self.admin.adopt(headers, parsed)

    def login(self, password=ADMIN_PW):
        client = Client(self.app)
        status, headers, parsed = client.request(
            "POST", "/api/v1/auth/login",
            {"email": ADMIN_EMAIL, "password": password})
        self.assertEqual(status, 200, parsed)
        client.adopt(headers, parsed)
        return client

    def set_report_schedule(self, retention):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/reports/schedule",
            {"enabled": True, "cadence": "daily",
             "daily_at": "08:00", "retention": retention})
        self.assertEqual(status, 200, parsed)

    def seed_reports(self, count):
        self.app.reports_dir.mkdir(parents=True, exist_ok=True)
        base = datetime(2020, 1, 1, tzinfo=timezone.utc)
        for i in range(count):
            stamp = (base + timedelta(days=i)).strftime(
                "%Y%m%dT%H%M%SZ")
            name = f"gharbase-report-daily-{stamp}"
            (self.app.reports_dir / (name + ".json")).write_text(
                '{"x": 1}')
            (self.app.reports_dir / (name + ".txt")).write_text("x")

    def report_json_count(self):
        return len(list(self.app.reports_dir.glob("*.json")))


class TestL1ReportJobRetention(AppCase):
    def test_job_enqueue_history_above_retention_needs_stepup(self):
        self.set_report_schedule(7)
        self.seed_reports(15)  # data-dir copy / jobs.db-loss shape
        # Retention equals the schedule's own: still destructive.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/jobs/report.scheduled",
            {"cadence": "daily", "daily_at": "08:00",
             "retention": 7, "enabled": True})
        self.assertEqual(status, 401, parsed)
        self.assertEqual(self.report_json_count(), 15)
        # With step-up it enqueues; password never enters payload.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/jobs/report.scheduled",
            {"cadence": "daily", "daily_at": "08:00",
             "retention": 7, "enabled": True,
             "admin_password": ADMIN_PW})
        self.assertEqual(status, 202, parsed)
        snap = self.app.jobs.get(parsed["data"]["job_id"],
                                 include_payload=True)
        self.assertNotIn("admin_password", snap["payload"])
        self.app.jobs.process_due()
        self.assertEqual(self.report_json_count(), 7)

    def test_history_above_display_cap_still_judged(self):
        self.set_report_schedule(30)
        self.seed_reports(35)  # history display caps at 20
        self.assertEqual(
            len(self.app.report_schedule_status()["history"]), 20)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/jobs/report.scheduled",
            {"retention": 30})
        self.assertEqual(status, 401, parsed)
        # Schedule route, same retention, same excess: also 401.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/reports/schedule",
            {"enabled": True, "cadence": "daily",
             "daily_at": "08:00", "retention": 30})
        self.assertEqual(status, 401, parsed)
        self.assertEqual(self.report_json_count(), 35)

    def test_non_destructive_enqueue_stays_session_only(self):
        self.set_report_schedule(7)
        self.seed_reports(5)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/jobs/report.scheduled",
            {"retention": 7})
        self.assertEqual(status, 202, parsed)
        # Retention equal to history is not a lowering either.
        self.seed_reports(7)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/jobs/report.scheduled",
            {"retention": 7})
        self.assertEqual(status, 202, parsed)

    def test_count_reports_counts_prunable_bases(self):
        with tempfile.TemporaryDirectory() as td:
            reports = Path(td) / "reports"
            reports.mkdir()
            self.assertEqual(count_reports(reports), 0)
            self.assertEqual(count_reports(Path(td) / "missing"), 0)
            for i in range(25):
                stamp = (datetime(2020, 1, 1, tzinfo=timezone.utc)
                         + timedelta(days=i)).strftime("%Y%m%dT%H%M%SZ")
                name = f"gharbase-report-daily-{stamp}"
                (reports / (name + ".json")).write_text("{}")
                (reports / (name + ".txt")).write_text("x")
            # txt-only base counts once; unrelated files do not.
            (reports / "gharbase-report-weekly-20200201T000000Z.txt"
             ).write_text("x")
            (reports / "notes.txt").write_text("x")
            self.assertEqual(count_reports(reports), 26)
            # Future-dated plant is never pruned, so never counted.
            future = (datetime.now(timezone.utc)
                      + timedelta(days=30)).strftime("%Y%m%dT%H%M%SZ")
            (reports / f"gharbase-report-daily-{future}.json"
             ).write_text("{}")
            self.assertEqual(count_reports(reports), 26)


class TestL2LogoutAllRace(AppCase):
    def test_inflight_logout_all_spares_fresh_rotated_session(self):
        other = self.login()
        entered, release = threading.Event(), threading.Event()
        original = self.app.rate_check
        state = {"done": False}

        def pausing_rate_check(surface, **kwargs):
            result = original(surface, **kwargs)
            if surface == "credential_eviction" and not state["done"]:
                state["done"] = True
                entered.set()
                release.wait(15)
            return result

        self.app.rate_check = pausing_rate_check
        box = {}

        def run_logout_all():
            try:
                box["r"] = self.admin.request(
                    "POST", "/api/v1/auth/logout-all", {})
            except BaseException as exc:  # surfaced by assertions
                box["e"] = exc

        thread = threading.Thread(target=run_logout_all, daemon=True)
        thread.start()
        try:
            self.assertTrue(entered.wait(10),
                            "logout-all never reached rate check")
            status, headers, parsed = other.request(
                "POST", "/api/v1/auth/change-password",
                {"current_password": ADMIN_PW,
                 "new_password": NEW_PW})
            self.assertEqual(status, 200, parsed)
            other.adopt(headers, parsed)
            status, _, _ = other.request("GET", "/api/v1/auth/me")
            self.assertEqual(status, 200)
        finally:
            release.set()
            thread.join(20)
            self.app.rate_check = original
        self.assertNotIn("e", box)
        # Eviction of pre-authentication sessions completes (both
        # were already killed by the password change, so 0 more),
        # and the fresh rotated session survives.
        self.assertEqual(box["r"][0], 200, box["r"][2])
        self.assertEqual(box["r"][2]["data"]["sessions_revoked"], 0)
        status, _, _ = other.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)
        status, _, _ = self.admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)

    def test_revoke_cutoff_library_semantics(self):
        auth = AuthService(":memory:", TEST_AUTH)
        self.addCleanup(auth.close)
        user = auth.create_user(ADMIN_EMAIL, ADMIN_PW, role="admin")
        old = auth.create_session(user["id"])
        cutoff = auth.now()
        # Backdate the old session, mint a fresh one after cutoff.
        auth._conn.execute(
            "UPDATE sessions SET created_at = ? WHERE created_at <= ?",
            (cutoff - 10, cutoff))
        auth._conn.commit()
        fresh = auth.create_session(user["id"])
        auth._conn.execute(
            "UPDATE sessions SET created_at = ?"
            " WHERE created_at > ?",
            (cutoff + 10, cutoff - 10))
        auth._conn.commit()
        removed = auth.revoke_all_sessions(
            user["id"], created_before=cutoff)
        self.assertEqual(removed, 1)
        self.assertIsNone(auth.validate_session(old))
        self.assertIsNotNone(auth.validate_session(fresh))
        # Absurd cutoffs fail closed to revoke-all, never crash.
        for bad in (float("nan"), float("inf"), 10 ** 400, "soon"):
            token = auth.create_session(user["id"])
            auth.revoke_all_sessions(user["id"], created_before=bad)
            self.assertIsNone(auth.validate_session(token), bad)
        # Huge negative cutoff clamps instead of OverflowError.
        token = auth.create_session(user["id"])
        removed = auth.revoke_all_sessions(
            user["id"], created_before=-10 ** 400)
        self.assertEqual(removed, 0)
        self.assertIsNotNone(auth.validate_session(token))

    def test_normal_logout_all_still_revokes_every_session(self):
        other = self.login()
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/auth/logout-all", {})
        self.assertEqual(status, 200, parsed)
        self.assertGreaterEqual(parsed["data"]["sessions_revoked"], 2)
        for client in (self.admin, other):
            status, _, _ = client.request("GET", "/api/v1/auth/me")
            self.assertEqual(status, 401)
        # Fresh login still works afterwards.
        self.login()


class TestL3PoisonedCredentialRows(unittest.TestCase):
    def test_poisoned_session_expiry_is_invalid_not_500(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "g.db")
            auth = AuthService(db, TEST_AUTH)
            self.addCleanup(auth.close)
            user = auth.create_user(ADMIN_EMAIL, ADMIN_PW,
                                    role="admin")
            for poison in ("'abc'", "x'00ff'", "9e999", "-9e999"):
                token = auth.create_session(user["id"])
                conn = sqlite3.connect(db)
                conn.execute(
                    f"UPDATE sessions SET expires_at = {poison}")
                conn.commit()
                conn.close()
                self.assertIsNone(auth.validate_session(token), poison)
                conn = sqlite3.connect(db)
                remaining = conn.execute(
                    "SELECT COUNT(*) FROM sessions").fetchone()[0]
                conn.close()
                self.assertEqual(remaining, 0, poison)  # row deleted
            # A healthy session still validates.
            token = auth.create_session(user["id"])
            self.assertIsNotNone(auth.validate_session(token))

    def test_poisoned_api_key_scopes_fail_closed_typed(self):
        svc = ApiKeyService(":memory:")
        self.addCleanup(svc.close)
        actor = Actor("1", is_admin=True)
        good = svc.create_key(actor, "good", ["read:*"])
        shapes = ["not json", '"read:*"', '{"a": 1}', "[]",
                  "[123]", '["bogus:*"]', '["read:bad-table!"]']
        for shape in shapes:
            created = svc.create_key(actor, "bad", ["read:*"])
            svc._conn.execute(
                "UPDATE api_keys SET scopes = ? WHERE id = ?",
                (shape, created.info.id))
            svc._conn.commit()
            with self.assertRaises(InvalidApiKey, msg=shape):
                svc.verify(created.raw_key, action="read")
            # Authenticate-only must not succeed with no scopes.
            with self.assertRaises(InvalidApiKey, msg=shape):
                svc.verify(created.raw_key)
            # List skips the poisoned row, keeps the live keys.
            listed = svc.list_keys(actor)
            self.assertIn(good.info.id, [k.id for k in listed])
            self.assertNotIn(created.info.id, [k.id for k in listed])
            # Direct get is the typed refusal, bounded message.
            with self.assertRaises(ValidationError) as ctx:
                svc.get_key(actor, created.info.id)
            self.assertNotIn(shape, str(ctx.exception))
            # Revocation still completes and reports scopes=().
            info = svc.revoke_key(actor, created.info.id)
            self.assertEqual(info.scopes, ())
            self.assertIsNotNone(info.revoked_at)
        # Blob scopes shape too.
        created = svc.create_key(actor, "blob", ["read:*"])
        svc._conn.execute(
            "UPDATE api_keys SET scopes = x'00ff' WHERE id = ?",
            (created.info.id,))
        svc._conn.commit()
        with self.assertRaises(InvalidApiKey):
            svc.verify(created.raw_key, action="read")
        # The good key was never locked out by poisoned siblings.
        self.assertEqual(
            svc.verify(good.raw_key, action="read").id, good.info.id)

    def test_revoke_all_completes_with_poisoned_row(self):
        svc = ApiKeyService(":memory:")
        self.addCleanup(svc.close)
        actor = Actor("1", is_admin=True)
        svc.create_key(actor, "good", ["read:*"])
        bad = svc.create_key(actor, "bad", ["read:*"])
        svc._conn.execute(
            "UPDATE api_keys SET scopes = 'not json' WHERE id = ?",
            (bad.info.id,))
        svc._conn.commit()
        self.assertEqual(svc.revoke_all_for_owner("1", actor=actor), 2)
        live = svc._conn.execute(
            "SELECT COUNT(*) FROM api_keys"
            " WHERE revoked_at IS NULL").fetchone()[0]
        self.assertEqual(live, 0)

    def test_poisoned_expiry_rate_hash_verify_generic(self):
        svc = ApiKeyService(":memory:")
        self.addCleanup(svc.close)
        actor = Actor("1", is_admin=True)
        for column, value in (("expires_at", "abc"),
                              ("expires_at", float("inf")),
                              ("rate_limit_per_minute", "fast"),
                              ("key_hash", b"\x00\xff")):
            created = svc.create_key(actor, "k", ["read:*"])
            svc._conn.execute(
                f"UPDATE api_keys SET {column} = ? WHERE id = ?",
                (value, created.info.id))
            svc._conn.commit()
            with self.assertRaises(InvalidApiKey, msg=column):
                svc.verify(created.raw_key, action="read")

    def test_legacy_over_cap_scopes_listed_but_not_verifiable(self):
        # Over-cap stored scopes already failed has_scope's cap in
        # v57; verify now maps that to generic InvalidApiKey while
        # list/get still show the row so it can be revoked.
        svc = ApiKeyService(":memory:")
        self.addCleanup(svc.close)
        actor = Actor("1", is_admin=True)
        created = svc.create_key(actor, "legacy", ["read:*"])
        scopes = [f"read:t{i}" for i in range(60)]
        svc._conn.execute(
            "UPDATE api_keys SET scopes = ? WHERE id = ?",
            (json.dumps(scopes), created.info.id))
        svc._conn.commit()
        with self.assertRaises(InvalidApiKey):
            svc.verify(created.raw_key, action="read", table="t59")
        listed = svc.list_keys(actor)
        self.assertEqual(len(listed), 1)
        self.assertEqual(len(listed[0].scopes), 60)


class TestL4AbsurdInputs(unittest.TestCase):
    def test_session_policy_huge_int_is_value_error(self):
        huge = 10 ** 400
        for kwargs in ({"idle_seconds": huge,
                        "absolute_seconds": 3600},
                       {"idle_seconds": 3600,
                        "absolute_seconds": huge},
                       {"idle_seconds": 3600,
                        "absolute_seconds": 7200,
                        "touch_throttle_seconds": huge},
                       {"idle_seconds": float("nan"),
                        "absolute_seconds": 3600},
                       {"idle_seconds": float("inf"),
                        "absolute_seconds": 3600},
                       {"idle_seconds": "3600",
                        "absolute_seconds": 3600},
                       {"idle_seconds": True,
                        "absolute_seconds": 3600}):
            with self.assertRaises(ValueError, msg=str(kwargs)[:40]):
                SessionPolicy(**kwargs)
        policy = SessionPolicy(idle_seconds=3600,
                               absolute_seconds=7200)
        self.assertEqual(policy.idle_seconds, 3600)

    def test_evaluate_huge_int_fails_closed(self):
        policy = SessionPolicy(idle_seconds=3600,
                               absolute_seconds=7200)
        huge = 10 ** 400
        for kwargs in ({"created_at": huge, "last_seen_at": 0,
                        "now": 1000},
                       {"created_at": 0, "last_seen_at": huge,
                        "now": 1000},
                       {"created_at": 0, "last_seen_at": 0,
                        "now": huge}):
            decision = policy.evaluate(**kwargs)
            self.assertFalse(decision.valid, kwargs)

    def test_huge_owner_id_mint_already_fixed_pin(self):
        # Already fixed in v57 (Audit15 Lows owner guard); pin it.
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "g.db")
            auth = AuthService(db, TEST_AUTH)
            self.addCleanup(auth.close)
            user = auth.create_user(ADMIN_EMAIL, ADMIN_PW,
                                    role="admin")
            svc = ApiKeyService(db)
            self.addCleanup(svc.close)
            actor = Actor(str(user["id"]), is_admin=True)
            for owner_id in ("9" * 30, "9" * 100):
                with self.assertRaises(ValidationError):
                    svc.create_key(actor, "k", ["read:*"],
                                   owner_id=owner_id)
                self.assertFalse(svc._conn.in_transaction)
            created = svc.create_key(actor, "k", ["read:*"])
            self.assertEqual(created.info.owner_id, str(user["id"]))

    def test_smtp_resend_same_message_replaces_message_id(self):
        sent = []

        class FakeSMTP:
            def __init__(self, *args, **kwargs):
                pass

            def send_message(self, msg):
                sent.append(msg.as_string())

            def quit(self):
                pass

        sender = "a" + "@" + "example.com"
        transport = SmtpTransport(
            SmtpConfig(host="smtp.example.com", sender=sender,
                       username="", password="",
                       use_starttls=False, use_ssl=False),
            smtp_factory=FakeSMTP)
        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = "b" + "@" + "example.com"
        msg["Subject"] = "x"
        msg.set_content("y")
        first_id = transport.send(msg)
        second_id = transport.send(msg)  # retry: same message object
        self.assertNotEqual(first_id, second_id)
        self.assertEqual(len(sent), 2)
        for payload in sent:
            self.assertEqual(payload.count("Message-ID:"), 1)
        self.assertIn(second_id, sent[1])
        # A pre-existing Message-ID is replaced, not duplicated.
        third_id = transport.send(msg)
        self.assertEqual(sent[2].count("Message-ID:"), 1)
        self.assertIn(third_id, sent[2])
        # Non-message argument is the typed error, not AttributeError.
        with self.assertRaises(EmailError):
            transport.send(None)


if __name__ == "__main__":
    unittest.main()
