"""Task 423: Audit14 AUTH Lows L1-L3 regressions.

L1 admin-owned write-only API key received admin delete-effects
   counts (account role judged instead of actor.is_admin).
L2 change_password accepted new == current (200, keys revoked,
   old password still valid).
L3 password-policy separator/leet evasions passed with no problems.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit14_auth_lows_task423 -v
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.api_keys import Actor as KeyActor  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, PasswordPolicyError,
    check_password_policy, check_strong_password)
from gharbase.table_api import Actor  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "subah-ki-chai-423-line-x9"
MEMBER_PW = "meri-kitab-423-dost-y7"
NEW_PW = "nayi-subah-chai-423-z3"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, headers=None,
                use_cookie=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = dict(headers or {}), None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        if use_cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if self.csrf and method in ("POST", "PATCH", "DELETE", "PUT"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {}
        for k, v in resp.getheaders():
            out.setdefault(k.lower(), []).append(v)
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return resp.status, out, parsed, payload

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class AppCase(unittest.TestCase):
    def make_app(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-423-")
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        client = Client(app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/setup",
            {"setup_token": app.issue_setup_token_if_needed(),
             "email": "admin@example.com", "password": ADMIN_PW},
            use_cookie=False)
        self.assertEqual(status, 201, parsed)
        client.adopt(headers, parsed)
        return app, client


class TestL1DeleteEffectsCounts(AppCase):
    def _seed(self, app, member_id):
        """One parent with 3 member-owned set_null children."""
        admin = Actor(1, "admin")
        member = Actor(member_id, "member")
        parent = app.tables.insert("parents", {"name": "p"}, admin)
        child_ids = [
            app.tables.insert(
                "children", {"parent_id": parent["id"]}, member)["id"]
            for _ in range(3)]
        return parent["id"], child_ids

    def test_write_only_key_gets_no_admin_counts(self):
        app, admin_client = self.make_app()
        member = app.auth.create_user("member@example.com", MEMBER_PW)
        admin = Actor(1, "admin")
        app.tables.create_table(
            "parents", [{"name": "name", "type": "text"}], admin)
        app.tables.create_table(
            "children",
            [{"name": "parent_id", "type": "reference",
              "references": "parents", "on_delete": "set_null"}],
            admin)
        app.tables.set_permissions(
            "parents", admin, read_rule="member",
            write_rule="member", owner_only=False)
        app.tables.set_permissions(
            "children", admin, read_rule="member",
            write_rule="member", owner_only=True)

        # Write-only key owned by the admin account: a member actor,
        # so the member-owned children are invisible to it and the
        # counts must be 0/0, not the admin totals 3/3.
        parent_id, child_ids = self._seed(app, member["id"])
        write_key = app.api_keys.create_key(
            KeyActor("1", is_admin=True), "write-only",
            ["write:parents"])
        status, _h, parsed, _ = admin_client.request(
            "DELETE", f"/api/v1/tables/parents/rows/{parent_id}",
            headers={"Authorization": f"Bearer {write_key.raw_key}"},
            use_cookie=False)
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["children_nullified"], 0)
        self.assertEqual(parsed["data"]["effects_published"], 0)
        self.assertFalse(parsed["data"]["effects_truncated"])
        # The delete itself really happened (children nullified).
        for child_id in child_ids:
            row = app.tables.get("children", child_id, admin)
            self.assertIsNone(row["parent_id"])

        # Control: a true admin session still gets the exact totals.
        parent_id, _child_ids = self._seed(app, member["id"])
        status, _h, parsed, _ = admin_client.request(
            "DELETE", f"/api/v1/tables/parents/rows/{parent_id}")
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["children_nullified"], 3)
        self.assertEqual(parsed["data"]["effects_published"], 3)

        # Control: an admin-scoped key IS an admin actor for this
        # table, so it keeps the exact totals too.
        parent_id, _child_ids = self._seed(app, member["id"])
        admin_key = app.api_keys.create_key(
            KeyActor("1", is_admin=True), "admin-scoped",
            ["admin:parents"])
        status, _h, parsed, _ = admin_client.request(
            "DELETE", f"/api/v1/tables/parents/rows/{parent_id}",
            headers={"Authorization": f"Bearer {admin_key.raw_key}"},
            use_cookie=False)
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["children_nullified"], 3)
        self.assertEqual(parsed["data"]["effects_published"], 3)


class TestL2SamePasswordRefused(AppCase):
    def test_http_same_password_400_nothing_revoked(self):
        app, admin_client = self.make_app()
        key = app.api_keys.create_key(
            KeyActor("1", is_admin=True), "keep-me", ["write:parents"])
        status, _h, parsed, _ = admin_client.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": ADMIN_PW, "new_password": ADMIN_PW})
        self.assertEqual(status, 400, parsed)
        self.assertEqual(parsed["error"]["code"], "password_policy")
        # No revocation on refusal: session, API key and the
        # password itself all still work.
        status, _h, parsed, _ = admin_client.request(
            "GET", "/api/v1/auth/me")
        self.assertEqual(status, 200, parsed)
        info = app.api_keys.verify(key.raw_key, action="write",
                                   table="parents")
        self.assertEqual(info.owner_id, "1")
        fresh = Client(app)
        status, _h, parsed, _ = fresh.request(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": ADMIN_PW},
            use_cookie=False)
        self.assertEqual(status, 200, parsed)
        # Control: a genuinely different password still changes.
        status, _h, parsed, _ = admin_client.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": ADMIN_PW, "new_password": NEW_PW})
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["password_changed"])

    def test_library_nfd_respelling_is_same_password(self):
        auth = AuthService(config=TEST_AUTH)
        self.addCleanup(auth.close)
        nfc = "café-meri-kitab-42"
        nfd = unicodedata.normalize("NFD", nfc)
        self.assertNotEqual(nfc, nfd)
        user = auth.create_user("member@example.com", nfc)
        token = auth.create_session(user["id"])
        with self.assertRaises(PasswordPolicyError):
            auth.change_password(user["id"], nfc, nfd,
                                 keep_session_token=token)
        # Session not evicted by the refusal.
        self.assertIsNotNone(auth.validate_session(token))


class TestL3PolicyEvasions(unittest.TestCase):
    def test_audit14_evasions_refused(self):
        # The four Audit14 L3 spellings, exactly as probed.
        self.assertTrue(check_password_policy("pass.word.12345"))
        self.assertTrue(check_password_policy("p a s s w o r d 99"))
        self.assertTrue(check_password_policy("ghar.base.2026x"))
        self.assertTrue(check_password_policy(
            "kun41-mera-naam-99", "kunal@example.com"))
        # Plain spelling was already refused; keep it refused.
        self.assertTrue(check_password_policy(
            "kunal-mera-naam-99", "kunal@example.com"))

    def test_related_separator_and_leet_evasions_refused(self):
        for pw, email in (
                ("p@ss.w0rd-2026x", None),
                ("sun.shine.2026", None),
                ("sun.shine.2026x", None),
                ("footba11-2026", None),      # 1 as l, common word
                ("6harbase-mera-2026", None),  # 6 as g, project word
                ("kun@l-mera-naam-99", "kunal@example.com"),
                ("k u n a l mera naam 99", "kunal@example.com"),
                ("india 12345", None)):
            self.assertTrue(check_password_policy(pw, email), pw)
        # Strong (admin) policy: same evasions, plus admin word.
        self.assertTrue(check_strong_password("Ghar." + "Base.2026!x"))
        self.assertTrue(check_strong_password("4" + ".d.m.1.n-mera-line!9"))
        self.assertTrue(check_strong_password("P a s s " + "w o r d 99!x"))

    def test_legit_strong_passwords_still_pass(self):
        for pw, email in (
                ("meri kitab ghoda 42 dost", "kunal@example.com"),
                ("lambi sahi line hai dost", None),
                ("subah ki chai aur kitab 42", None),
                ("Neeli-Chatri-Wala-Makan-42", None),
                # Banned/common words merely among other words of a
                # real passphrase are not refused.
                ("mera dost pass ho gaya kal 42", None),
                ("ghar ki baat kitab me hai 42", None),
                ("sunshine dost ki kitab 42", None),
                ("football match dost kitab 42", None),
                ("india yatra dost kitab 42", None),
                ("kunwar sahab ki kitab 42 dost",
                 "kunal@example.com")):
            self.assertEqual(check_password_policy(pw, email), [], pw)
        self.assertEqual(
            check_strong_password("Subah-Ki-" + "Chai-423-Line-X9!"), [])
        self.assertEqual(
            check_strong_password("neeli chatri " + "wala makan dost 42"),
            [])


if __name__ == "__main__":
    unittest.main()
