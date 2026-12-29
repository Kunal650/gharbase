"""Task 447 -- Audit16 auth Mediums M1 + M2 + M3.

M1: a valid API key presented against a malformed table name (or
bogus action) raised ValidationError AFTER verify() consumed the
rate-limit slot, leaking the open write transaction; the next key
mint 500'd. verify() now commits the consumed denied-class slot
(Audit6 L2 charging preserved) or rolls back on every exit.

M2: report/backup schedule and jobs-route step-up acts ran outside
Audit15's revalidation: destructive judgement and password proof
happened with no _write_lock hold, so a request judged
non-destructive (or proved on the old password) could disable a
schedule / prune via a job after a concurrent enable/raise or
eviction. All three routes now hold _write_lock across actor
revalidation + judgement + step-up + rate charge + apply/enqueue.
Deterministic pauses prove both orders: interleave first ->
refused on fresh state; act first (paused inside the lock after
its proof) -> eviction serialises behind it.

M3: cross-instance stale proof. authenticate() phase 3 held only
the per-instance lock, so an old-password login on instance A
minted a session after a password change on instance B; MFA acts
(disable/regenerate/admin-reset/begin-enrol, plus confirm)
verified against a snapshot and never rechecked inside their
transaction. Phase 3 now runs under BEGIN IMMEDIATE from the
current-row re-read through mint/challenge, and MFA acts recheck
password hash + is_active inside their BEGIN IMMEDIATE.

Extra (Audit16 platform M1 shape in app.py):
restore_with_session_revoke wrapped restore + revocation in one
try whose handler cleared the destination on ANY failure, so a
non-empty destination refused by restore_backup was then emptied.
It now validates the destination before restoring and clears
only a tree this call actually extracted into.
Fake data, offline.
Run: python3 -m unittest tests.test_audit16_auth_task447 -v
"""
import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import (  # noqa: E402
    Actor as KeyActor, ApiKeyService, ScopeDenied, ValidationError)
import gharbase.app as app_module  # noqa: E402
from gharbase.app import (  # noqa: E402
    GharBaseApp, restore_with_session_revoke)
from gharbase.backup import BackupError  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, InvalidCredentials, StepUpFailed)
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"
MEMBER_PW = "Sadasya!" + "Ghoda-" + "77y"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, use_cookie=True,
                use_csrf=True, headers=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=20)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if use_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if use_csrf and self.csrf and method in (
                "POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        payload = r.read()
        out = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return r.status, out, parsed, payload

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class Audit16AuthBase(unittest.TestCase):
    def make_app(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        return app

    def setup_admin(self, app):
        c = Client(app)
        s, h, p, _ = c.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": app.issue_setup_token_if_needed()},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 201, p)
        c.adopt(h, p)
        return c

    def login_admin(self, app, pw=ADMIN_PW):
        c = Client(app)
        s, h, p, _ = c.request(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": pw},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 200, p)
        c.adopt(h, p)
        return c

    # -- deterministic race helpers (Audit14/15 shape) ----------------
    def pause_once(self, obj, name, after=False):
        entered, release = threading.Event(), threading.Event()
        orig = getattr(obj, name)
        state = {"done": False}

        def wrapper(*args, **kwargs):
            if not state["done"] and not after:
                state["done"] = True
                entered.set()
                release.wait(15)
                return orig(*args, **kwargs)
            result = orig(*args, **kwargs)
            if not state["done"] and after:
                state["done"] = True
                entered.set()
                release.wait(15)
            return result

        setattr(obj, name, wrapper)
        self.addCleanup(lambda: (release.set(),
                                 setattr(obj, name, orig)))
        return entered, release, orig

    def spawn(self, fn):
        box = {}

        def run():
            try:
                box["result"] = fn()
            except BaseException as exc:
                box["error"] = exc

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, box

    def finish(self, t, box):
        t.join(20)
        self.assertFalse(t.is_alive(), "thread stuck (deadlock?)")
        if "error" in box:
            raise box["error"]
        return box["result"]

    def interleave_then_attempt(self, attempt, interleave, pause_obj,
                                pause_name, after=False):
        """Pause the attempt after it authenticated but before it can
        act, run the interleaving act to completion, release: the
        attempt must be judged/refused on the fresh state."""
        entered, release, orig = self.pause_once(
            pause_obj, pause_name, after=after)
        t, box = self.spawn(attempt)
        self.assertTrue(entered.wait(10), "attempt never reached pause")
        s, _, p, _ = interleave()
        self.assertEqual(s, 200, p)
        release.set()
        result = self.finish(t, box)
        setattr(pause_obj, pause_name, orig)
        return result

    def act_then_interleave_serialised(self, attempt, interleave,
                                       pause_obj, pause_name,
                                       after=False):
        """Pause the attempt inside _write_lock after its proof: the
        interleaving eviction must not complete until it finishes."""
        entered, release, orig = self.pause_once(
            pause_obj, pause_name, after=after)
        t, box = self.spawn(attempt)
        self.assertTrue(entered.wait(10), "attempt never reached pause")
        other_t, other_box = self.spawn(interleave)
        other_t.join(0.6)
        self.assertTrue(
            other_t.is_alive(),
            "eviction completed during the act instead of serialising")
        release.set()
        result = self.finish(t, box)
        other_result = self.finish(other_t, other_box)
        setattr(pause_obj, pause_name, orig)
        return result, other_result

    def change_password(self, client):
        return lambda: client.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": ADMIN_PW, "new_password": NEW_PW})


class Audit16M1ApiKeyTxnTest(Audit16AuthBase):
    def test_m1_bad_table_and_bogus_action_no_txn_leak_library(self):
        svc = ApiKeyService(":memory:")
        self.addCleanup(svc.close)
        actor = KeyActor(user_id="1")
        created = svc.create_key(actor, "k", ["read:*"],
                                 ttl_seconds=86400)
        for kwargs in ({"action": "read", "table": "bad-name"},
                       {"action": "bogus", "table": "grahak"},
                       {"action": "read", "table": "bad-name",
                        "consume_rate_limit": False}):
            with self.assertRaises(ValidationError):
                svc.verify(created.raw_key, **kwargs)
            self.assertFalse(svc._conn.in_transaction, kwargs)
        # The malformed probes still spent denied-class slots
        # (Audit6 L2): two consumed, the no-consume one did not.
        events = svc._conn.execute(
            "SELECT COUNT(*) FROM api_key_rate_events").fetchone()[0]
        self.assertEqual(events, 2)
        # Scope-denied still consumes and leaks nothing either.
        with self.assertRaises(ScopeDenied):
            svc.verify(created.raw_key, action="write",
                       table="grahak")
        self.assertFalse(svc._conn.in_transaction)
        # The next mint works (pre-fix: OperationalError, HTTP 500).
        minted = svc.create_key(actor, "k2", ["read:*"],
                                ttl_seconds=86400)
        self.assertTrue(minted.raw_key)
        self.assertFalse(svc._conn.in_transaction)

    def test_m1_bad_table_http_then_mint_succeeds(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "k", "scopes": ["read:*"], "ttl_seconds": 86400})
        self.assertEqual(s, 201, p)
        raw_key = p["data"]["raw_key"]
        anon = Client(app)
        s, _, p, _ = anon.request(
            "GET", "/api/v1/tables/bad-name", use_cookie=False,
            use_csrf=False,
            headers={"Authorization": "Bearer " + raw_key})
        self.assertEqual(s, 400, p)
        self.assertFalse(app.api_keys._conn.in_transaction)
        # Next session mint: was 500 internal pre-fix.
        s, _, p, _ = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "k2", "scopes": ["read:*"], "ttl_seconds": 86400})
        self.assertEqual(s, 201, p)


class Audit16M2ScheduleJobsTest(Audit16AuthBase):
    # -- judgement races (session-only, no password at all) ----------
    def test_m2_backup_schedule_judgement_race(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        stolen = self.login_admin(app)
        # Schedule starts disabled: enabled:false judges
        # non-destructive against that state. Pause the stolen
        # request after _actor (api_user rate charge), let the
        # legit admin enable the schedule, then release: the
        # judgement inside _write_lock must see enabled and demand
        # step-up the stolen request does not carry.
        s, _, p, _ = self.interleave_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/backup/schedule",
                {"enabled": False, "cadence": "daily",
                 "daily_at": "02:30", "retention": 7}),
            lambda: admin.request(
                "POST", "/api/v1/backup/schedule",
                {"enabled": True, "cadence": "daily",
                 "daily_at": "02:30", "retention": 7}),
            app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        self.assertTrue(app.backup_schedule_status()["enabled"])

    def test_m2_report_schedule_judgement_race(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        stolen = self.login_admin(app)
        s, _, p, _ = self.interleave_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/reports/schedule",
                {"enabled": False, "cadence": "daily",
                 "daily_at": "08:00", "retention": 30}),
            lambda: admin.request(
                "POST", "/api/v1/reports/schedule",
                {"enabled": True, "cadence": "daily",
                 "daily_at": "08:00", "retention": 30}),
            app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        self.assertTrue(app.report_schedule_status()["enabled"])

    def test_m2_jobs_backup_retention_judgement_race(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "02:30",
             "retention": 7})
        self.assertEqual(s, 200, p)
        stolen = self.login_admin(app)
        # Enqueue at the current retention (7) judges
        # non-destructive; legit admin raises retention to 30
        # meanwhile; released enqueue must re-judge 7 < 30 as
        # destructive and demand step-up.
        s, _, p, _ = self.interleave_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/jobs/backup.scheduled",
                {"retention": 7}),
            lambda: admin.request(
                "POST", "/api/v1/backup/schedule",
                {"enabled": True, "cadence": "daily",
                 "daily_at": "02:30", "retention": 30}),
            app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        self.assertNotIn(
            "backup.scheduled",
            [j["name"] for j in app.jobs.list_jobs()])

    # -- eviction races ----------------------------------------------
    def test_m2_report_schedule_disable_after_eviction_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/reports/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "08:00",
             "retention": 30})
        self.assertEqual(s, 200, p)
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.interleave_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/reports/schedule",
                {"enabled": False, "cadence": "daily",
                 "daily_at": "08:00", "retention": 30,
                 "admin_password": ADMIN_PW}),
            self.change_password(responder),
            app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        self.assertTrue(app.report_schedule_status()["enabled"])

    def test_m2_backup_schedule_disable_serialises_before_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "02:30",
             "retention": 7})
        self.assertEqual(s, 200, p)
        actor_client = self.login_admin(app)
        responder = self.login_admin(app)
        # Pause after the step-up proof, inside _write_lock: the
        # password change must serialise behind the disable.
        (s, _, p, _), (s2, _, p2, _) = \
            self.act_then_interleave_serialised(
                lambda: actor_client.request(
                    "POST", "/api/v1/backup/schedule",
                    {"enabled": False, "cadence": "daily",
                     "daily_at": "02:30", "retention": 7,
                     "admin_password": ADMIN_PW}),
                self.change_password(responder),
                app.auth, "verify_user_password", after=True)
        self.assertEqual(s, 200, p)
        self.assertFalse(app.backup_schedule_status()["enabled"])
        self.assertEqual(s2, 200, p2)

    def test_m2_jobs_prune_serialises_before_eviction(self):
        app = self.make_app()
        self.setup_admin(app)
        actor_client = self.login_admin(app)
        responder = self.login_admin(app)
        (s, _, p, _), (s2, _, p2, _) = \
            self.act_then_interleave_serialised(
                lambda: actor_client.request(
                    "POST", "/api/v1/jobs/webhooks.prune",
                    {"admin_password": ADMIN_PW}),
                self.change_password(responder),
                app.auth, "verify_user_password", after=True)
        self.assertEqual(s, 202, p)
        self.assertIn("webhooks.prune",
                      [j["name"] for j in app.jobs.list_jobs()])
        self.assertEqual(s2, 200, p2)

    def test_m2_jobs_session_only_enqueue_after_eviction_refused(self):
        app = self.make_app()
        self.setup_admin(app)
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        # backup.create is session-only (bucket judgement): an
        # evicted session must still enqueue nothing.
        s, _, p, _ = self.interleave_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/jobs/backup.create", {}),
            lambda: responder.request(
                "POST", "/api/v1/auth/logout-all", {}),
            app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        self.assertNotIn("backup.create",
                         [j["name"] for j in app.jobs.list_jobs()])


class Audit16M3CrossInstanceTest(Audit16AuthBase):
    def make_two(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "auth.db")
        a = AuthService(db, config=TEST_AUTH)
        b = AuthService(db, config=TEST_AUTH)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        return a, b

    def enrol_mfa(self, auth, user_id, pw):
        enrolment = auth.begin_mfa_enrolment(user_id, pw)
        code = totp_at(decode_secret_b32(enrolment["secret"]),
                       time.time())
        confirmed = auth.confirm_mfa_enrolment(user_id, code,
                                               password=pw)
        return confirmed["recovery_codes"]

    def test_m3_old_password_login_refused_after_change_on_b(self):
        a, b = self.make_two()
        user = a.create_user("member@example.com", MEMBER_PW)
        # Pause A after its scrypt verify (phase 2), change the
        # password on B, release: phase 3 must refuse generically
        # and mint nothing.
        entered, release, orig = self.pause_once(
            a, "_verify", after=True)
        t, box = self.spawn(
            lambda: a.authenticate("member@example.com", MEMBER_PW))
        self.assertTrue(entered.wait(10))
        b.change_password(user["id"], MEMBER_PW, NEW_PW)
        release.set()
        with self.assertRaises(InvalidCredentials):
            self.finish(t, box)
        setattr(a, "_verify", orig)
        self.assertFalse(a._conn.in_transaction)
        sessions = b._conn.execute(
            "SELECT COUNT(*) FROM sessions").fetchone()[0]
        self.assertEqual(sessions, 0)
        # The new password still logs in on either instance.
        result = b.authenticate("member@example.com", NEW_PW)
        self.assertIn("session_token", result)
        self.assertIsNotNone(
            a.validate_session(result["session_token"]))

    def test_m3_login_serialises_before_change_on_b(self):
        a, b = self.make_two()
        user = a.create_user("member@example.com", MEMBER_PW)
        # Pause A inside phase 3 (create_session, BEGIN IMMEDIATE
        # held): B's password change must wait behind it, then
        # revoke the session A minted.
        entered, release, orig = self.pause_once(a, "create_session")
        t, box = self.spawn(
            lambda: a.authenticate("member@example.com", MEMBER_PW))
        self.assertTrue(entered.wait(10))
        change_t, change_box = self.spawn(
            lambda: b.change_password(user["id"], MEMBER_PW, NEW_PW))
        change_t.join(0.6)
        self.assertTrue(
            change_t.is_alive(),
            "password change completed during phase 3 instead of "
            "serialising behind BEGIN IMMEDIATE")
        release.set()
        result = self.finish(t, box)
        setattr(a, "create_session", orig)
        self.finish(change_t, change_box)
        # Minted before the change, revoked by it: never survives.
        self.assertIsNone(b.validate_session(result["session_token"]))

    def test_m3_mfa_challenge_not_minted_on_old_password(self):
        a, b = self.make_two()
        user = a.create_user("member@example.com", MEMBER_PW)
        self.enrol_mfa(a, user["id"], MEMBER_PW)
        entered, release, orig = self.pause_once(
            a, "_verify", after=True)
        t, box = self.spawn(
            lambda: a.authenticate("member@example.com", MEMBER_PW))
        self.assertTrue(entered.wait(10))
        b.change_password(user["id"], MEMBER_PW, NEW_PW)
        release.set()
        with self.assertRaises(InvalidCredentials):
            self.finish(t, box)
        setattr(a, "_verify", orig)
        challenges = b._conn.execute(
            "SELECT COUNT(*) FROM mfa_challenges").fetchone()[0]
        self.assertEqual(challenges, 0)
        self.assertTrue(b.mfa_status(user["id"])["enabled"])

    def test_m3_disable_mfa_refused_after_change_on_b(self):
        a, b = self.make_two()
        user = a.create_user("member@example.com", MEMBER_PW)
        recovery = self.enrol_mfa(a, user["id"], MEMBER_PW)
        # Pause A after its password proof, change on B, release:
        # disable must refuse and MFA stays on; the recovery code
        # is not burned (recheck precedes the code gate).
        entered, release, orig = self.pause_once(
            a, "_verify_user_password", after=True)
        t, box = self.spawn(
            lambda: a.disable_mfa(user["id"], MEMBER_PW, recovery[0]))
        self.assertTrue(entered.wait(10))
        b.change_password(user["id"], MEMBER_PW, NEW_PW)
        release.set()
        with self.assertRaises(StepUpFailed):
            self.finish(t, box)
        setattr(a, "_verify_user_password", orig)
        self.assertTrue(b.mfa_status(user["id"])["enabled"])
        # Same recovery code + new password disables cleanly.
        b.disable_mfa(user["id"], NEW_PW, recovery[0])
        self.assertFalse(b.mfa_status(user["id"])["enabled"])

    def test_m3_regenerate_refused_after_change_on_b(self):
        a, b = self.make_two()
        user = a.create_user("member@example.com", MEMBER_PW)
        recovery = self.enrol_mfa(a, user["id"], MEMBER_PW)
        entered, release, orig = self.pause_once(
            a, "_verify_user_password", after=True)
        t, box = self.spawn(
            lambda: a.regenerate_recovery_codes(
                user["id"], MEMBER_PW, recovery[0]))
        self.assertTrue(entered.wait(10))
        b.change_password(user["id"], MEMBER_PW, NEW_PW)
        release.set()
        with self.assertRaises(StepUpFailed):
            self.finish(t, box)
        setattr(a, "_verify_user_password", orig)
        self.assertTrue(b.mfa_status(user["id"])["enabled"])
        # Old recovery code unburned: regenerating with the new
        # password + that code succeeds.
        codes = b.regenerate_recovery_codes(
            user["id"], NEW_PW, recovery[0])
        self.assertTrue(codes)

    def test_m3_admin_reset_refused_after_admin_change_on_b(self):
        a, b = self.make_two()
        admin = a.create_user("admin@example.com", ADMIN_PW,
                              role="admin")
        member = a.create_user("member@example.com", MEMBER_PW)
        self.enrol_mfa(a, member["id"], MEMBER_PW)
        entered, release, orig = self.pause_once(
            a, "_verify_user_password", after=True)
        t, box = self.spawn(
            lambda: a.admin_reset_mfa(
                member["id"], admin_id=admin["id"],
                admin_password=ADMIN_PW))
        self.assertTrue(entered.wait(10))
        b.change_password(admin["id"], ADMIN_PW, NEW_PW)
        release.set()
        with self.assertRaises(StepUpFailed):
            self.finish(t, box)
        setattr(a, "_verify_user_password", orig)
        self.assertTrue(b.mfa_status(member["id"])["enabled"])
        # New admin password resets cleanly.
        self.assertTrue(b.admin_reset_mfa(
            member["id"], admin_id=admin["id"],
            admin_password=NEW_PW))
        self.assertFalse(b.mfa_status(member["id"])["enabled"])

    def test_m3_begin_enrol_refused_after_change_on_b(self):
        a, b = self.make_two()
        user = a.create_user("member@example.com", MEMBER_PW)
        entered, release, orig = self.pause_once(
            a, "_verify_user_password", after=True)
        t, box = self.spawn(
            lambda: a.begin_mfa_enrolment(user["id"], MEMBER_PW))
        self.assertTrue(entered.wait(10))
        b.change_password(user["id"], MEMBER_PW, NEW_PW)
        release.set()
        with self.assertRaises(StepUpFailed):
            self.finish(t, box)
        setattr(a, "_verify_user_password", orig)
        status = b.mfa_status(user["id"])
        self.assertFalse(status["enabled"])
        self.assertFalse(status["pending"])

    def test_m3_confirm_enrol_refused_after_change_on_b(self):
        a, b = self.make_two()
        user = a.create_user("member@example.com", MEMBER_PW)
        enrolment = a.begin_mfa_enrolment(user["id"], MEMBER_PW)
        code = totp_at(decode_secret_b32(enrolment["secret"]),
                       time.time())
        entered, release, orig = self.pause_once(
            a, "_verify_user_password", after=True)
        t, box = self.spawn(
            lambda: a.confirm_mfa_enrolment(
                user["id"], code, password=MEMBER_PW))
        self.assertTrue(entered.wait(10))
        b.change_password(user["id"], MEMBER_PW, NEW_PW)
        release.set()
        with self.assertRaises(StepUpFailed):
            self.finish(t, box)
        setattr(a, "_verify_user_password", orig)
        self.assertFalse(b.mfa_status(user["id"])["enabled"])


class Audit16RestoreDestTest(Audit16AuthBase):
    def test_nonempty_symlink_and_file_dest_refused_untouched(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        # Non-empty destination: refused before the archive is
        # even read, sentinel survives (pre-fix: emptied).
        dest = root / "dest"
        dest.mkdir()
        sentinel = dest / "keep.txt"
        sentinel.write_text("keep me", encoding="utf-8")
        with self.assertRaises(BackupError):
            restore_with_session_revoke(root / "missing.zip", dest)
        self.assertEqual(sentinel.read_text(encoding="utf-8"),
                         "keep me")
        # Symlink destination: link and target both untouched.
        target = root / "target"
        target.mkdir()
        (target / "keep.txt").write_text("keep me", encoding="utf-8")
        link = root / "link"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(BackupError):
            restore_with_session_revoke(root / "missing.zip", link)
        self.assertTrue(link.is_symlink())
        self.assertEqual(
            (target / "keep.txt").read_text(encoding="utf-8"),
            "keep me")
        # Non-directory destination: file untouched.
        file_dest = root / "file-dest"
        file_dest.write_text("keep me", encoding="utf-8")
        with self.assertRaises(BackupError):
            restore_with_session_revoke(root / "missing.zip", file_dest)
        self.assertEqual(file_dest.read_text(encoding="utf-8"),
                         "keep me")

    def test_post_extraction_revocation_failure_still_clears(self):
        app = self.make_app()
        self.setup_admin(app)
        made = app.create_backup_file(actor="admin@example.com")
        archive = app.backups_dir / made["filename"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        orig = app_module.revoke_restored_credentials_detailed

        def boom(db_file):
            raise BackupError("revocation failed (test)")

        app_module.revoke_restored_credentials_detailed = boom
        self.addCleanup(
            setattr, app_module,
            "revoke_restored_credentials_detailed", orig)
        # Fresh destination this call created: removed whole.
        dest = root / "restored"
        with self.assertRaises(BackupError):
            restore_with_session_revoke(archive, dest)
        self.assertFalse(dest.exists())
        # Pre-existing empty destination: emptied and kept.
        dest2 = root / "restored2"
        dest2.mkdir()
        with self.assertRaises(BackupError):
            restore_with_session_revoke(archive, dest2)
        self.assertTrue(dest2.is_dir())
        self.assertEqual(list(dest2.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
