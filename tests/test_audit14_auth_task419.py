"""Task 419 — Audit14 auth Medium M1: step-up credential mint race.

An in-flight admin API-key mint that had authenticated (and proved
the old password) before a password-change eviction could mint
AFTER the eviction revoked sessions+keys, leaving a live admin:*
key. Mint routes now hold app._write_lock across session
revalidation + step-up judgement/proof + mint (create, rotate,
user-create; logout/logout-all eviction take the same lock), the
lock password change already held while revoking. Either the mint
serialises before eviction and is revoked by it, or it is refused
after it. Deterministic thread pauses inside the lock prove both
orders; no timing luck. Fake data, offline.
Run: python3 -m unittest tests.test_audit14_auth_task419 -v
"""
import http.client
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import Actor, ApiKeyError  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"
ADMIN_ACTOR = Actor(user_id="1", is_admin=True)


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, use_cookie=True,
                use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if use_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if use_csrf and self.csrf and method in (
                "POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        payload = r.read()
        out = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        return r.status, out, json.loads(payload) if payload else None

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class Audit14AuthM1Test(unittest.TestCase):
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
        s, h, p = c.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": app.issue_setup_token_if_needed()},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 201, p)
        c.adopt(h, p)
        return c

    def login_admin(self, app):
        c = Client(app)
        s, h, p = c.request(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": ADMIN_PW},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 200, p)
        c.adopt(h, p)
        return c

    def pause_once(self, obj, name, thread_name=None, after=False):
        """Pause the first call to obj.name until released. With
        thread_name, only that thread pauses; with after, the pause
        is after the original call returns (e.g. session was valid
        when validated, eviction lands before the caller acts)."""
        entered, release = threading.Event(), threading.Event()
        orig = getattr(obj, name)

        def wrapper(*args, **kwargs):
            mine = thread_name is None or \
                threading.current_thread().name == thread_name
            if mine and not entered.is_set() and not after:
                entered.set()
                release.wait(10)
                return orig(*args, **kwargs)
            result = orig(*args, **kwargs)
            if mine and not entered.is_set() and after:
                entered.set()
                release.wait(10)
            return result

        setattr(obj, name, wrapper)
        self.addCleanup(lambda: (release.set(),
                                 setattr(obj, name, orig)))
        return entered, release

    def spawn(self, fn, name=None):
        box = {}

        def run():
            try:
                box["result"] = fn()
            except BaseException as exc:  # surfaced by finish()
                box["error"] = exc

        t = threading.Thread(target=run, daemon=True, name=name)
        t.start()
        return t, box

    def finish(self, t, box):
        t.join(15)
        self.assertFalse(t.is_alive(), "request thread stuck (deadlock?)")
        if "error" in box:
            raise box["error"]
        return box["result"]

    def evict_then_attempt(self, app, responder, attempt,
                           pause_obj, pause_name, after=False):
        """Start the mint attempt and pause it AFTER it has
        authenticated on the old session but BEFORE it can mint
        (rate_check on key routes; just after session validation
        on user-create), run password-change eviction to
        completion, then release the mint. Pre-fix it minted on
        the stale session/old-password proof and survived; now
        revalidation/step-up inside _write_lock must refuse it."""
        entered, release = self.pause_once(
            pause_obj, pause_name, after=after)
        mint_t, mint_box = self.spawn(attempt, name="mint")
        self.assertTrue(entered.wait(10), "mint never reached pause")
        s, _, p = responder.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": ADMIN_PW, "new_password": NEW_PW})
        self.assertEqual(s, 200, p)
        release.set()
        return self.finish(mint_t, mint_box)


    def mint_before_eviction_serialized(self, app, responder, attempt,
                                        pause_obj, pause_name):
        """Pause the mint after its step-up proof (inside _write_lock
        post-fix; the exact check-then-act window pre-fix), prove
        password-change eviction cannot complete until it finishes,
        then release. Returns (mint_result, eviction_result)."""
        entered, release = self.pause_once(pause_obj, pause_name)
        mint_t, mint_box = self.spawn(attempt)
        self.assertTrue(entered.wait(10), "mint never reached pause")
        evict_t, evict_box = self.spawn(lambda: responder.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": ADMIN_PW, "new_password": NEW_PW}))
        evict_t.join(0.6)
        self.assertTrue(
            evict_t.is_alive(),
            "eviction completed during mint instead of serialising")
        release.set()
        return (self.finish(mint_t, mint_box),
                self.finish(evict_t, evict_box))

    def live_keys(self, app):
        return [k for k in app.api_keys.list_keys(ADMIN_ACTOR)
                if k.revoked_at is None]

    # -- create: mint after eviction refused -------------------------
    def test_admin_key_mint_after_eviction_refused(self):
        app = self.make_app()
        stolen = self.setup_admin(app)
        responder = self.login_admin(app)
        s, _, p = self.evict_then_attempt(app, responder, lambda:
            stolen.request("POST", "/api/v1/api-keys",
                           {"name": "persist", "scopes": ["admin:*"],
                            "ttl_seconds": 86400,
                            "admin_password": ADMIN_PW}),
            app, "rate_check")
        self.assertEqual(s, 401, p)
        self.assertEqual(self.live_keys(app), [])

    def test_session_only_key_mint_after_eviction_refused(self):
        # Own finite read key needs no step-up; session revalidation
        # inside the lock is what refuses it after eviction.
        app = self.make_app()
        stolen = self.setup_admin(app)
        responder = self.login_admin(app)
        s, _, p = self.evict_then_attempt(app, responder, lambda:
            stolen.request("POST", "/api/v1/api-keys",
                           {"name": "own", "scopes": ["read:*"],
                            "ttl_seconds": 86400}),
            app, "rate_check")
        self.assertEqual(s, 401, p)
        self.assertEqual(self.live_keys(app), [])

    # -- create: mint before eviction is revoked by it ---------------
    def test_mint_before_eviction_is_revoked_by_it(self):
        app = self.make_app()
        stolen = self.setup_admin(app)
        responder = self.login_admin(app)
        # Pause the mint at its step-up proof, inside _write_lock.
        entered, release = self.pause_once(
            app.auth, "verify_user_password")
        mint_t, mint_box = self.spawn(lambda: stolen.request(
            "POST", "/api/v1/api-keys",
            {"name": "persist", "scopes": ["admin:*"],
             "ttl_seconds": 86400, "admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10), "mint never reached step-up")
        evict_t, evict_box = self.spawn(lambda: responder.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": ADMIN_PW, "new_password": NEW_PW}))
        evict_t.join(0.6)
        self.assertTrue(
            evict_t.is_alive(),
            "eviction completed during mint instead of serialising")
        release.set()
        s, _, p = self.finish(mint_t, mint_box)
        self.assertEqual(s, 201, p)
        raw = p["data"]["raw_key"]
        s, _, p = self.finish(evict_t, evict_box)
        self.assertEqual(s, 200, p)
        self.assertGreaterEqual(p["data"]["api_keys_revoked"], 1)
        self.assertEqual(self.live_keys(app), [])
        with self.assertRaises(ApiKeyError):
            app.api_keys.verify(raw, action="admin")

    # -- rotate: same shape -------------------------------------------
    def test_rotate_after_eviction_refused(self):
        app = self.make_app()
        stolen = self.setup_admin(app)
        s, _, p = stolen.request(
            "POST", "/api/v1/api-keys",
            {"name": "adm", "scopes": ["admin:*"],
             "ttl_seconds": 86400, "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        key_id, raw = p["data"]["api_key"]["id"], p["data"]["raw_key"]
        responder = self.login_admin(app)
        s, _, p = self.evict_then_attempt(app, responder, lambda:
            stolen.request("POST", f"/api/v1/api-keys/{key_id}/rotate",
                           {"admin_password": ADMIN_PW}),
            app, "rate_check")
        self.assertEqual(s, 401, p)
        self.assertEqual(self.live_keys(app), [])
        with self.assertRaises(ApiKeyError):
            app.api_keys.verify(raw, action="admin")

    # -- user-create: same shape ---------------------------------------
    def test_user_create_after_eviction_refused(self):
        app = self.make_app()
        stolen = self.setup_admin(app)
        responder = self.login_admin(app)
        s, _, p = self.evict_then_attempt(app, responder, lambda:
            stolen.request("POST", "/api/v1/auth/users",
                           {"email": "planted@example.com",
                            "password": NEW_PW, "role": "admin",
                            "admin_password": ADMIN_PW}),
            app.auth, "validate_session", after=True)
        self.assertEqual(s, 401, p)
        self.assertEqual(
            [u["email"] for u in app.auth.list_users()],
            ["admin@example.com"])


    def test_user_create_serialized_with_eviction(self):
        # Pause at the credential_change rate charge: step-up already
        # proved the old password. Pre-fix eviction completed here
        # and the planted admin was created after it; now the whole
        # proof+rate+create holds _write_lock, so creation lands
        # strictly before eviction (or, in the test above, is
        # refused after it).
        app = self.make_app()
        stolen = self.setup_admin(app)
        responder = self.login_admin(app)
        (s, _, p), (es, _, ep) = self.mint_before_eviction_serialized(
            app, responder, lambda: stolen.request(
                "POST", "/api/v1/auth/users",
                {"email": "planted@example.com", "password": NEW_PW,
                 "role": "admin", "admin_password": ADMIN_PW}),
            app, "rate_check")
        self.assertEqual(s, 201, p)
        self.assertEqual(es, 200, ep)

    def test_cross_owner_rotate_serialized_with_eviction(self):
        # Actor eviction does not revoke the TARGET owner's key, so
        # a rotate paused after step-up (at rotate_key) is the real
        # survival shape pre-fix: eviction completed, then rotation
        # minted a fresh admin key for the other owner.
        app = self.make_app()
        stolen = self.setup_admin(app)
        s, _, p = stolen.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com", "password": NEW_PW,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        member_id = p["data"]["user"]["id"]
        s, _, p = stolen.request(
            "POST", "/api/v1/api-keys",
            {"name": "adm", "scopes": ["admin:*"],
             "ttl_seconds": 86400, "owner_id": member_id,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        key_id = p["data"]["api_key"]["id"]
        responder = self.login_admin(app)
        (s, _, p), (es, _, ep) = self.mint_before_eviction_serialized(
            app, responder, lambda: stolen.request(
                "POST", f"/api/v1/api-keys/{key_id}/rotate",
                {"admin_password": ADMIN_PW}),
            app.api_keys, "rotate_key")
        self.assertEqual(s, 201, p)
        self.assertEqual(es, 200, ep)

    # -- logout-all eviction serialises too -----------------------------
    def test_mint_after_logout_all_refused(self):
        app = self.make_app()
        stolen = self.setup_admin(app)
        responder = self.login_admin(app)
        entered, release = self.pause_once(
            app.auth, "revoke_all_sessions")
        evict_t, evict_box = self.spawn(lambda: responder.request(
            "POST", "/api/v1/auth/logout-all", {}))
        self.assertTrue(entered.wait(10), "logout-all never reached lock")
        mint_t, mint_box = self.spawn(lambda: stolen.request(
            "POST", "/api/v1/api-keys",
            {"name": "persist", "scopes": ["admin:*"],
             "ttl_seconds": 86400, "admin_password": ADMIN_PW}))
        mint_t.join(0.6)
        self.assertTrue(mint_t.is_alive(),
                        "mint completed during logout-all eviction")
        release.set()
        s, _, p = self.finish(evict_t, evict_box)
        self.assertEqual(s, 200, p)
        s, _, p = self.finish(mint_t, mint_box)
        self.assertEqual(s, 401, p)
        self.assertEqual(self.live_keys(app), [])

    # -- normal paths unchanged (no deadlock, step-up still gates) -----
    def test_normal_mints_still_work_and_stepup_still_gates(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        # Admin-scoped mint without proof still refused.
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "adm", "scopes": ["admin:*"],
             "ttl_seconds": 86400})
        self.assertEqual(s, 401, p)
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "adm", "scopes": ["admin:*"],
             "ttl_seconds": 86400, "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        key_id = p["data"]["api_key"]["id"]
        s, _, p = admin.request(
            "POST", f"/api/v1/api-keys/{key_id}/rotate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "own", "scopes": ["read:*"], "ttl_seconds": 86400})
        self.assertEqual(s, 201, p)
        s, _, p = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com", "password": NEW_PW,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        self.assertEqual(len(self.live_keys(app)), 2)


if __name__ == "__main__":
    unittest.main()
