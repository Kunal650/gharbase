"""Fuzz round 21 (Wave 60, Task 444): enc pattern password,
realtime topic/event, hooks/jobs register names, backup-copy
retention, email smtp env config. Absurd shapes refuse typed or
fail closed; legit shapes keep working."""
import tempfile
import unittest
from pathlib import Path

from gharbase.backup_copy import (BackupCopyError, _apply_retention,
                                  _is_future_dated, _sha256,
                                  _symlink_component)
from gharbase.email_otp import EmailConfigError, SmtpConfig, transport_from_env
from gharbase.encrypted_backup import (_check_password_strength,
                                       _is_patterned_password,
                                       EncryptedBackupError)
from gharbase.hooks import HookError, HookRegistry
from gharbase.jobs import JobError, PersistentJobQueue
from gharbase.realtime import EventBus, RealtimeError


class TestEncPatternPassword(unittest.TestCase):
    def test_absurd_and_legit(self):
        self.assertFalse(_is_patterned_password("MeriKitab#2026x"))
        self.assertTrue(_is_patterned_password("abcdabcdabcd"))
        for value in (None, 123, b"x" * 20, True, ["x"], {"x": 1}):
            self.assertTrue(_is_patterned_password(value))
            with self.assertRaises(EncryptedBackupError):
                _check_password_strength(value)
        _check_password_strength("MeriKitab#2026x")


class TestRealtimeTopicEvent(unittest.TestCase):
    def test_bounded_errors_and_absurd_shapes(self):
        bus = EventBus()
        self.assertEqual(bus.validate_topic("notes"), "notes")
        for topic in (None, 123, "x" * 10000, ["notes"]):
            with self.assertRaises(RealtimeError) as ctx:
                bus.validate_topic(topic)
            self.assertLessEqual(len(str(ctx.exception)), 512)
        sub = bus.subscribe("notes")
        for prefix in (None, 123, ["x"], "x" * 10000):
            self.assertEqual(bus.close_topic_prefix(prefix), 0)
        self.assertEqual(bus.subscriber_count(topic=["x"]), 0)
        for owner in (123, ["x"], "x" * 10000):
            with self.assertRaises(RealtimeError):
                EventBus().subscribe("notes", owner_key=owner)
        with self.assertRaises(RealtimeError) as ctx:
            bus.publish("notes", {}, "x" * 10000)
        self.assertLessEqual(len(str(ctx.exception)), 512)
        sub.close()


class TestHooksRegisterName(unittest.TestCase):
    def test_bounded_errors_and_audit_fn(self):
        reg = HookRegistry()
        reg.register("ok_hook", lambda event: None)
        self.assertEqual(reg.registered_names(), ["ok_hook"])
        for kwargs in ({"name": "x" * 10000},
                       {"name": "ok2", "events": ["x" * 10000]},
                       {"name": "ok3", "tables": ["x" * 10000]}):
            name = kwargs.pop("name")
            with self.assertRaises(HookError) as ctx:
                HookRegistry().register(name, lambda event: None,
                                        **kwargs)
            self.assertLessEqual(len(str(ctx.exception)), 512)
        with self.assertRaises(HookError):
            HookRegistry(audit_fn="x")


class TestJobsRegisterName(unittest.TestCase):
    def test_bounded_error_and_legit(self):
        queue = PersistentJobQueue(":memory:")
        queue.register("ok_job", lambda payload: None)
        self.assertIn("ok_job", queue.registered_names())
        with self.assertRaises(JobError) as ctx:
            queue.register("x" * 10000, lambda payload: None)
        self.assertLessEqual(len(str(ctx.exception)), 512)
        queue.close()


class TestBackupCopyRetention(unittest.TestCase):
    def test_absurd_keep_deletes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            names = []
            for stamp in ("20260101T000000.000000Z",
                          "20260102T000000.000000Z",
                          "20260103T000000.000000Z"):
                name = f"gharbase-backup-{stamp}.zip"
                (dest / name).write_bytes(b"x")
                names.append(name)
            protect = dest / names[-1]
            for keep in (None, "x", float("nan"), True, 0, -1, 10 ** 30):
                with self.assertRaises(BackupCopyError):
                    _apply_retention(dest, keep, protect)
                self.assertEqual(len(list(dest.iterdir())), 3)
            pruned = _apply_retention(dest, 2, protect)
            self.assertEqual(len(pruned), 1)
            self.assertEqual(len(list(dest.iterdir())), 2)

    def test_absurd_entry_shapes(self):
        for entry in (None, 123, "x"):
            self.assertTrue(_is_future_dated(entry))
            with self.assertRaises(BackupCopyError):
                _symlink_component(entry, include_self=True)
            with self.assertRaises(BackupCopyError):
                _sha256(entry)


class TestEmailSmtpEnvConfig(unittest.TestCase):
    def test_absurd_env_and_bounded_repr(self):
        with tempfile.TemporaryDirectory() as tmp:
            for env in (
                    {"GHARBASE_EMAIL_TRANSPORT": "smtp",
                     "GHARBASE_SMTP_HOST": "x" * 10000},
                    {"GHARBASE_EMAIL_TRANSPORT": "smtp",
                     "GHARBASE_SMTP_HOST": "mail.example.com",
                     "GHARBASE_SMTP_PORT": "9" * 5000},
                    {"GHARBASE_EMAIL_TRANSPORT": "smtp",
                     "GHARBASE_SMTP_HOST": "mail.example.com",
                     "GHARBASE_SMTP_STARTTLS": "maybe"}):
                with self.assertRaises(EmailConfigError):
                    transport_from_env(env, Path(tmp) / "outbox")
            transport = transport_from_env(
                {"GHARBASE_EMAIL_TRANSPORT": "smtp",
                 "GHARBASE_SMTP_HOST": "mail.example.com"},
                Path(tmp) / "outbox")
            self.assertEqual(type(transport).__name__, "SmtpTransport")
        shown = repr(SmtpConfig(host="x" * 10000,
                                username="y" * 10000))
        self.assertLessEqual(len(shown), 512)
        SmtpConfig(host="mail.example.com", port=587,
                   sender="a@example.com").validate()


if __name__ == "__main__":
    unittest.main()
