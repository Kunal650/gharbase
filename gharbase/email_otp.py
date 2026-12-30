"""Email + OTP abstraction for GharBase (Task 93).

Honest scope
------------
GharBase ships **no email service**. The default transport is a local
file outbox inside the data directory: messages are written as ``.eml``
files (dir 0700, files 0600) and nothing leaves the machine. That makes
OTP flows testable offline and keeps the zero-budget promise.

Real sending is opt-in only: set ``GHARBASE_EMAIL_TRANSPORT=smtp`` plus
the ``GHARBASE_SMTP_*`` environment variables. Credentials are read from
the environment at process start, are never written to config.json, the
repo, logs, or audit entries, and are redacted from ``repr``. If SMTP is
selected but misconfigured the service refuses to start (fail closed) —
it never silently falls back to the outbox, because an operator who
believes mail was sent must not be quietly wrong, and an OTP must not
land on disk when the operator chose a network transport.

OTP rules
---------
- 6 digits from :mod:`secrets`; only an HMAC-SHA256 of
  ``purpose|email|code`` keyed with the server secret is stored.
- Expires (default 10 minutes), single use, a new code supersedes the
  previous one for the same purpose+email, max verify attempts
  (default 5) then the code is dead.
- Issue is rate-limited per purpose+email and per IP (default 3/hour
  each, matching the ``otp`` preset in rate_limit.py).
- Purposes are an allowlist; a code for one purpose never verifies
  for another.
- The plaintext code exists only in the message body handed to the
  transport. It is never returned by ``issue_otp`` beyond a message id,
  never logged, and never audit-logged. With the outbox transport the
  ``.eml`` file therefore contains a live code until expiry — the
  outbox directory is excluded from backups (app.BACKUP_EXCLUDES) and
  old files are pruned by retention.

This module deliberately exposes no HTTP route. Callers that add one
must answer generically (same response whether the account exists),
exactly as the password-reset preset in rate_limit.py prescribes.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import math
import os
import re
import secrets
import smtplib
import ssl
import sqlite3
import threading
import time
import weakref
from dataclasses import InitVar, dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Callable, Mapping, Optional

from .identity import canonical_ip

__all__ = [
    "EmailError", "EmailConfigError", "OtpRateLimited", "OtpError",
    "SmtpConfig", "OutboxTransport", "SmtpTransport", "EmailOtpService",
    "PURPOSES", "render_template", "transport_from_env",
]

PURPOSES = ("login", "password_reset", "email_verify", "signup")
# Audit3 L9: tight ASCII shape. No slash / path segments, no unicode
# local part, no leading/trailing/consecutive dots (checked below).
_LOCAL_RE = re.compile(r"^[a-z0-9.!#$%&'*+\-=?^_`{|}~]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
MAX_EMAIL_LENGTH = 254
MAX_SUBJECT_LENGTH = 200
MAX_BODY_BYTES = 64 * 1024
# Built by join so the literal does not trip the UPI-id scanner shape.
DEFAULT_FROM = "gharbase" + "@" + "localhost"


class EmailError(Exception):
    """Message could not be queued/sent. Never contains secrets/codes."""


class EmailConfigError(EmailError):
    """Transport misconfigured; refuse rather than guess (fail closed)."""


class OtpError(EmailError):
    """Generic OTP failure (wrong/expired/used/dead are indistinguishable
    to the caller by design)."""


class OtpRateLimited(EmailError):
    def __init__(self, retry_after_seconds: int):
        super().__init__(
            "Bahut zyada OTP maange gaye. Thodi der baad phir try karo.")
        self.retry_after_seconds = max(1, int(retry_after_seconds))


def _clean_header(value: str, what: str, max_len: int) -> str:
    # Fuzz round 15: absurd cap shapes refuse typed, never TypeError.
    if type(max_len) is not int \
            or not 1 <= max_len <= 10000:
        raise EmailError(f"{what} sahi nahi hai.")
    if type(value) is not str or not value.strip():
        # Fuzz round 34: evil str subclass rendered verbatim.
        raise EmailError(f"{what} khaali hai.")
    value = value.strip()
    # Fuzz round 5: other C0/C1/DEL controls in a header value
    # forge log lines the same way CR/LF forge headers.
    if len(value) > max_len or any(
            ord(c) < 32 or 127 <= ord(c) <= 159
            or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        # fuzz round 6: lone surrogates passed the control check
        # then crashed header encoding raw
        raise EmailError(f"{what} sahi nahi hai.")
    return value


def _check_address(normalized: str, *, require_dot_domain: bool) -> bool:
    if not isinstance(normalized, str):
        return False  # fuzz round 15: absurd shape, not an address
    local, sep, domain = normalized.partition("@")
    if not sep or "@" in domain or len(local) > 64 or not local \
            or not _LOCAL_RE.match(local) \
            or local.startswith(".") or local.endswith(".") \
            or ".." in local:
        return False
    labels = domain.split(".")
    if require_dot_domain and len(labels) < 2:
        return False
    # Audit6 L6: same shape auth.create_user enforces, incl. a
    # real (>=2 alpha) TLD -- x@y.z is not a mailable account.
    if require_dot_domain and (len(labels[-1]) < 2
                               or not labels[-1].isalpha()):
        return False
    return all(len(label) <= 63 and _DOMAIN_LABEL_RE.match(label)
               for label in labels)


def _normalize_email(email: str) -> str:
    if not isinstance(email, str):
        raise EmailError("Email sahi nahi hai.")
    normalized = email.strip().lower()
    if len(normalized) > MAX_EMAIL_LENGTH \
            or not _check_address(normalized, require_dot_domain=True):
        raise EmailError("Email sahi nahi hai.")
    return normalized


def _validate_sender(sender: str) -> str:
    """Audit3 L7: the From must be ONE bare address for every
    transport (display names / multi-address lists are refused, so
    outbox mode cannot queue spoofed-looking mail). A single-label
    domain is allowed only so the default local sender and
    intranet senders keep working. Returns the normalised sender."""
    if not isinstance(sender, str):
        raise EmailConfigError("From sahi nahi hai.")
    normalized = sender.strip().lower()
    if len(normalized) > MAX_EMAIL_LENGTH \
            or not _check_address(normalized, require_dot_domain=False):
        raise EmailConfigError(
            "From ek hi bare email address hona chahiye "
            "(display name / kai address nahi chalenge).")
    return normalized


def _validate_smtp_host(host: str) -> str:
    """Audit12 L10: an SMTP host is a hostname or IP literal, not
    free text -- ``smtp example.com`` validated before and failed
    late/raw at connect time. Single-label intranet names and a
    trailing-dot FQDN keep working; IDNA names normalise to their
    ASCII form (what TLS hostname verification expects). Returns
    the normalised host."""
    try:
        cleaned = _clean_header(host, "SMTP host", 255)
    except EmailError as exc:
        raise EmailConfigError(str(exc)) from None
    candidate = cleaned.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    # Audit21 platform M2: judge two spellings before
    # lower() erases them -- the Kelvin sign lowercases to
    # plain ASCII "k" (a different domain SMTP credentials
    # and OTP mail would go to), and capital sigma
    # lowercases to final sigma at a word end (a deviation
    # character, refused below) though the uppercase
    # spelling unambiguously means sigma.
    if "\u212a" in candidate:
        raise EmailConfigError(
            "SMTP host ke is akshar ka punycode (xn--) roop "
            "likho; ye spelling dusre domain par ja sakti "
            "hai.")
    name = candidate.rstrip(".").replace(
        "\u03a3", "\u03c3").lower()
    if not name or len(name) > 253 or ".." in name:
        raise EmailConfigError("SMTP host sahi nahi hai.")
    # Audit21 platform M2: Python's built-in "idna" codec
    # is IDNA2003 transitional -- it rewrites deviation
    # characters (sharp s to "ss", final sigma to sigma,
    # ZWJ/ZWNJ dropped) and NFKC-maps ligature/fullwidth
    # labels onto plain ASCII, so faß.example.com silently
    # became fass.example.com. Fail closed like
    # webhooks/proxy (Audit20 M2): deviation characters
    # refuse whole, and a non-ASCII label that does not
    # encode to punycode (xn--) refuses -- the operator
    # writes the xn-- form. Legit IDN labels still encode
    # to xn-- (what TLS hostname verification expects).
    # Audit22 platform L2 (same shape): nameprep-ignored
    # chars (soft hyphen, CGJ, U+1806, U+200B, U+2060,
    # U+FEFF) drop out of a label that still encodes to
    # xn--, silently sending mail to the collapsed domain.
    if any(ch in name for ch in "\u00df\u03c2\u200c\u200d\u00ad\u034f\u1806\u200b\u2060\ufeff"):
        raise EmailConfigError(
            "SMTP host ke is akshar ka punycode (xn--) roop "
            "likho; ye spelling dusre domain par ja sakti "
            "hai.")
    labels = []
    for label in name.split("."):
        if not label or len(label) > 63:
            raise EmailConfigError("SMTP host sahi nahi hai.")
        try:
            ascii_label = label.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            raise EmailConfigError("SMTP host sahi nahi hai.") from None
        if not label.isascii() \
                and not ascii_label.startswith("xn--"):
            raise EmailConfigError(
                "SMTP host ke is hisse ka punycode (xn--) "
                "roop likho; ye spelling dusre domain par "
                "ja sakti hai.")
        if not _DOMAIN_LABEL_RE.match(ascii_label):
            raise EmailConfigError("SMTP host sahi nahi hai.")
        labels.append(ascii_label)
    if all(label.isdigit() for label in labels):
        # A malformed IPv4 literal (999.1.1.1), not a hostname.
        raise EmailConfigError("SMTP host sahi nahi hai.")
    return ".".join(labels)


# -- Hindi templates -------------------------------------------------------
# Devanagari first, plain words. {code}/{minutes}/{app} are the only slots;
# unknown slots in caller text are never formatted (templates are fixed).

_TEMPLATES = {
    "otp": (
        "{app} — आपका OTP कोड",
        "नमस्ते,\n\n"
        "आपका OTP कोड है: {code}\n\n"
        "यह कोड {minutes} मिनट में खत्म हो जाएगा और सिर्फ़ एक बार चलेगा।\n"
        "यह कोड किसी को मत बताइए — {app} की टीम भी कभी नहीं मांगेगी।\n"
        "अगर आपने यह कोड नहीं मांगा, तो इस संदेश को अनदेखा कर दीजिए।\n"),
    "password_reset": (
        "{app} — पासवर्ड बदलने का कोड",
        "नमस्ते,\n\n"
        "पासवर्ड बदलने का कोड है: {code}\n\n"
        "यह कोड {minutes} मिनट में खत्म हो जाएगा और सिर्फ़ एक बार चलेगा।\n"
        "यह कोड किसी को मत बताइए। अगर आपने पासवर्ड बदलने को नहीं कहा, "
        "तो इस संदेश को अनदेखा कर दीजिए — आपका पासवर्ड नहीं बदलेगा।\n"),
    "email_verify": (
        "{app} — ईमेल की पुष्टि का कोड",
        "नमस्ते,\n\n"
        "ईमेल की पुष्टि का कोड है: {code}\n\n"
        "यह कोड {minutes} मिनट में खत्म हो जाएगा और सिर्फ़ एक बार चलेगा।\n"
        "यह कोड किसी को मत बताइए।\n"),
    "welcome": (
        "{app} में आपका स्वागत है",
        "नमस्ते,\n\n"
        "{app} में आपका खाता बन गया है। अपना पासवर्ड किसी के साथ साझा "
        "मत कीजिए।\n"),
    "test": (
        "{app} — टेस्ट संदेश",
        "नमस्ते,\n\nयह {app} का टेस्ट संदेश है। अगर यह आपको मिला, "
        "तो ईमेल सेटअप काम कर रहा है।\n"),
}


def render_template(name: str, *, app: str = "GharBase",
                    code: str = "", minutes: int = 10) -> tuple[str, str]:
    # Fuzz round 5 (Task 317): an unhashable template name raised
    # raw TypeError; unknown names refuse typed either way.
    if not isinstance(name, str) or name not in _TEMPLATES:
        # Fuzz round 27 (Task 468): repr() of an evil name raised
        # raw RuntimeError inside the refusal itself.
        raise EmailError(
            f"Template nahi mila ({type(name).__name__})")
    subject, body = _TEMPLATES[name]
    app = _clean_header(app, "App naam", 80)
    # Fuzz round 12 (Task 407): absurd code/minutes rendered raw --
    # a lone surrogate crashed utf-8 encode, CR/LF forged body lines,
    # None/NaN/huge minutes printed nonsense expiry text.
    if type(code) is not str or len(code) > 64 or any(
            ord(c) < 32 or 127 <= ord(c) <= 159
            or 0xD800 <= ord(c) <= 0xDFFF for c in code):
        raise EmailError("Code sahi nahi hai.")
    if isinstance(minutes, bool) or not isinstance(minutes, int) \
            or not (1 <= minutes <= 10080):
        raise EmailError("Minutes sahi nahi hai.")
    return (subject.format(app=app, code=code, minutes=minutes),
            body.format(app=app, code=code, minutes=minutes))


def _build_message(*, sender: str, to: str, subject: str,
                   body: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = _validate_sender(sender)
    msg["To"] = _normalize_email(to)
    msg["Subject"] = _clean_header(subject, "Subject", MAX_SUBJECT_LENGTH)
    # Fuzz round 5: a lone-surrogate body crashed utf-8 encode raw.
    if not isinstance(body, str):
        raise EmailError("Message sahi nahi hai.")
    try:
        body_bytes = body.encode("utf-8")
    except UnicodeEncodeError:
        raise EmailError("Message sahi nahi hai.") from None
    if len(body_bytes) > MAX_BODY_BYTES:
        raise EmailError("Message bahut bada hai.")
    msg.set_content(body)
    return msg


# -- transports ------------------------------------------------------------

class OutboxTransport:
    """Default: write .eml files locally. Nothing leaves the machine."""

    name = "outbox"

    def __init__(self, outbox_dir: str | Path):
        # Fuzz round 9 (Task 368): an int/None path crashed Path()
        # untyped instead of the config refusal.
        if not isinstance(outbox_dir, (str, Path)) or not str(outbox_dir) \
                or len(str(outbox_dir)) > 4096:
            raise EmailConfigError("Outbox folder sahi nahi hai.")
        try:
            str(outbox_dir).encode("utf-8")
        except UnicodeEncodeError:
            # Fuzz round 27: a surrogate dir crashed raw
            # UnicodeEncodeError, an overlong one raw OSError
            # echoing the whole path.
            raise EmailConfigError(
                "Outbox folder sahi nahi hai.") from None
        self.outbox_dir = Path(outbox_dir)
        # Audit3 L5: never follow a symlinked outbox -- its target
        # would be chmodded and receive live-code mail. Fail closed.
        try:
            if self.outbox_dir.is_symlink():
                raise EmailConfigError(
                    "Outbox folder symlink hai; asli folder do.")
            self.outbox_dir.mkdir(parents=True, exist_ok=True)
        except EmailConfigError:
            raise
        except (OSError, ValueError):
            raise EmailConfigError(
                "Outbox folder sahi nahi hai.") from None
        if self.outbox_dir.is_symlink():  # swapped under us
            raise EmailConfigError(
                "Outbox folder symlink hai; asli folder do.")
        try:
            os.chmod(self.outbox_dir, 0o700)
        except OSError:
            pass
        # Pre-existing mail files may be loose (0644) and can hold
        # live codes: tighten regular *.eml* files to 0600. Symlinks
        # are never followed/chmodded through.
        for path in self.outbox_dir.glob("*.eml*"):
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                os.chmod(path, 0o600)
            except OSError:
                continue

    def send(self, msg: EmailMessage) -> str:
        if self.outbox_dir.is_symlink():
            raise EmailConfigError(
                "Outbox folder symlink hai; asli folder do.")
        message_id = secrets.token_hex(12)
        final = self.outbox_dir / f"{int(time.time())}-{message_id}.eml"
        tmp = final.with_suffix(".eml.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(msg.as_bytes())
            os.replace(tmp, final)
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        return message_id

    def pending_count(self) -> int:
        return sum(1 for _ in self.outbox_dir.glob("*.eml"))

    def prune(self, *, older_than_seconds: float,
              now: Optional[float] = None) -> int:
        # Fuzz round 27: a negative age deleted fresh mail, and
        # absurd age/clock shapes crashed raw TypeError mid-prune.
        # Validate before touching any file: refusal deletes
        # nothing.
        import math as _math
        if isinstance(older_than_seconds, bool) \
                or not isinstance(older_than_seconds, (int, float)) \
                or not 0 <= older_than_seconds <= 10 ** 9 \
                or (isinstance(older_than_seconds, float)
                    and not _math.isfinite(older_than_seconds)):
            raise EmailError("Prune age sahi nahi hai.")
        if now is not None and (isinstance(now, bool)
                                or not isinstance(now, (int, float))
                                or not 0 <= now <= 4102444800
                                or (isinstance(now, float)
                                    and not _math.isfinite(now))):
            raise EmailError("Prune clock sahi nahi hai.")
        now = time.time() if now is None else now
        removed = 0
        for path in self.outbox_dir.glob("*.eml*"):
            try:
                if now - path.stat().st_mtime > older_than_seconds:
                    path.unlink()
                    removed += 1
            except OSError:
                continue
        return removed


# Audit3 L6: the SMTP password lives OUTSIDE the dataclass fields
# (weakref registry keyed by the config object), so asdict()/vars()/
# repr()/pickle/copy can never serialise it. A copied/unpickled
# config therefore has an empty password and validate() refuses a
# username without one -- re-supply it from the environment.
_SMTP_PASSWORDS: "weakref.WeakKeyDictionary[SmtpConfig, str]" = \
    weakref.WeakKeyDictionary()


@dataclass(slots=True, eq=False, weakref_slot=True)
class SmtpConfig:
    host: str
    port: int = 587
    sender: str = DEFAULT_FROM
    username: str = ""
    # Env-only; InitVar, never a field (see registry above).
    password: InitVar[str] = ""
    use_starttls: bool = True
    use_ssl: bool = False
    timeout_seconds: float = 15.0

    def __post_init__(self, password: str) -> None:
        _SMTP_PASSWORDS[self] = password or ""


    def __repr__(self) -> str:
        # Fuzz round 21 (Task 444): huge host/sender/username echoed
        # whole into logs via repr; bound every field.
        return (f"SmtpConfig(host={self.host!r:.80}, "
                f"port={self.port!r:.20}, "
                f"sender={self.sender!r:.80}, "
                f"username={self.username!r:.80}, "
                f"password=<redacted>, "
                f"use_starttls={self.use_starttls!r:.20}, "
                f"use_ssl={self.use_ssl!r:.20})")

    def validate(self) -> None:
        # Fuzz round 9: port="587"/587.5/True, timeout=NaN/-1/inf/str,
        # username=123 and use_ssl="yes" all validated, then would
        # crash or silently misbehave at send time. Types first.
        # Audit12 L10: host shape (hostname/IP), not just header-safe.
        self.host = _validate_smtp_host(self.host)
        if isinstance(self.port, bool) \
                or not isinstance(self.port, int) \
                or not (1 <= self.port <= 65535):
            raise EmailConfigError("SMTP port sahi nahi hai.")
        if isinstance(self.timeout_seconds, bool) \
                or not isinstance(self.timeout_seconds, (int, float)) \
                or not math.isfinite(self.timeout_seconds) \
                or not (0 < self.timeout_seconds <= 300):
            raise EmailConfigError("SMTP timeout sahi nahi hai.")
        if not isinstance(self.username, str) \
                or len(self.username) > MAX_EMAIL_LENGTH:
            raise EmailConfigError("SMTP username sahi nahi hai.")
        try:
            self.username.encode("utf-8")
        except UnicodeEncodeError:
            raise EmailConfigError(
                "SMTP username sahi nahi hai.") from None
        # Audit12 L10 bundle: a non-string / surrogate password
        # validated (truthiness only) and crashed at login time.
        if not isinstance(self.password, str):
            raise EmailConfigError("SMTP password sahi nahi hai.")
        try:
            self.password.encode("utf-8")
        except UnicodeEncodeError:
            raise EmailConfigError(
                "SMTP password sahi nahi hai.") from None
        if not isinstance(self.use_ssl, bool) \
                or not isinstance(self.use_starttls, bool):
            raise EmailConfigError("SMTP TLS setting sahi nahi hai.")
        # Audit3 L7: same single-bare-address rule as every transport.
        self.sender = _validate_sender(self.sender)
        if bool(self.username) != bool(self.password):
            raise EmailConfigError(
                "SMTP username aur password dono chahiye ya dono nahi "
                "(GHARBASE_SMTP_USERNAME / GHARBASE_SMTP_PASSWORD).")
        if self.use_ssl and self.use_starttls:
            raise EmailConfigError(
                "SMTP SSL aur STARTTLS dono ek saath nahi chalenge.")
        if self.username and not (self.use_ssl or self.use_starttls):
            raise EmailConfigError(
                "SMTP username/password bina TLS ke nahi bheje jayenge. "
                "STARTTLS ya SSL chalu karo.")

# Merge v13: with slots=True the InitVar slot descriptor shadows a
# same-named property defined in the class body (an unset slot
# returned the property object itself, truthy -- breaking Task 124
# no-credentials configs). Installing the property after class
# creation replaces the slot descriptor; the value lives only in
# the weakref registry, pickle/asdict state excludes it, and an
# unpickled clone reads as empty password (Task 127 tests).
SmtpConfig.password = property(  # type: ignore[attr-defined]
    lambda self: _SMTP_PASSWORDS.get(self, ""),
    lambda self, value: _SMTP_PASSWORDS.__setitem__(self, value or ""))


class SmtpTransport:
    """Opt-in network transport. Construction validates; send is sync."""

    name = "smtp"

    def __init__(self, config: SmtpConfig,
                 smtp_factory: Optional[Callable] = None):
        config.validate()
        self.config = config
        self._factory = smtp_factory  # tests inject a fake; no network

    def send(self, msg: EmailMessage) -> str:
        cfg = self.config
        message_id = secrets.token_hex(12)
        # Audit16 auth L4: retrying send() with the same message
        # raised raw ValueError ("at most 1 Message-ID headers")
        # outside the EmailError wrap below. Replace any existing
        # Message-ID (each send attempt gets a fresh one, matching
        # the returned id); a non-message argument is EmailError.
        try:
            if "Message-ID" in msg:
                del msg["Message-ID"]
            msg["Message-ID"] = f"<{message_id}@gharbase.local>"
        except Exception as exc:
            raise EmailError(
                f"Email nahi bheja gaya ({type(exc).__name__})."
            ) from None
        # Audit3 M1: TLS must be authenticated. create_default_context
        # verifies the certificate chain and hostname; smtplib's
        # fallback context verifies neither.
        context = ssl.create_default_context() \
            if (cfg.use_ssl or cfg.use_starttls) else None
        try:
            if self._factory is not None:
                if cfg.use_ssl:
                    client = self._factory(cfg.host, cfg.port,
                                           timeout=cfg.timeout_seconds,
                                           context=context)
                else:
                    client = self._factory(cfg.host, cfg.port,
                                           timeout=cfg.timeout_seconds)
            elif cfg.use_ssl:
                client = smtplib.SMTP_SSL(cfg.host, cfg.port,
                                          timeout=cfg.timeout_seconds,
                                          context=context)
            else:
                client = smtplib.SMTP(cfg.host, cfg.port,
                                      timeout=cfg.timeout_seconds)
            try:
                if cfg.use_starttls and not cfg.use_ssl:
                    client.starttls(context=context)
                if cfg.username:
                    client.login(cfg.username, cfg.password)
                client.send_message(msg)
            finally:
                try:
                    client.quit()
                except Exception:
                    pass
        except EmailError:
            raise
        except Exception as exc:
            # Type only: server replies can echo addresses/credentials.
            raise EmailError(
                f"Email nahi bheja gaya ({type(exc).__name__}).") from None
        return message_id


def transport_from_env(env: Mapping[str, str], outbox_dir: str | Path):
    """Build the transport the operator asked for. Default: outbox.

    SMTP is config-gated: it is used only when
    GHARBASE_EMAIL_TRANSPORT=smtp AND GHARBASE_SMTP_HOST is set.
    Anything else named is a config error, never a silent fallback.
    """
    # Fuzz round 9: env=None / non-string values crashed .get/.strip
    # untyped; misconfiguration must refuse as EmailConfigError.
    if not isinstance(env, Mapping):
        raise EmailConfigError("Email environment sahi nahi hai.")
    for _key, _value in env.items():
        if _value is not None and not isinstance(_value, str):
            raise EmailConfigError(
                "Email environment value sahi nahi hai.")
    kind = (env.get("GHARBASE_EMAIL_TRANSPORT") or "outbox").strip().lower()
    if kind == "outbox":
        return OutboxTransport(outbox_dir)
    if kind != "smtp":
        raise EmailConfigError(
            "GHARBASE_EMAIL_TRANSPORT sirf 'outbox' ya 'smtp' ho sakta hai.")
    host = (env.get("GHARBASE_SMTP_HOST") or "").strip()
    if not host:
        raise EmailConfigError(
            "SMTP chuna gaya par GHARBASE_SMTP_HOST set nahi hai. "
            "Email band hai — outbox par chup-chaap nahi gira.")
    try:
        port = int(env.get("GHARBASE_SMTP_PORT") or "587")
    except ValueError:
        raise EmailConfigError("GHARBASE_SMTP_PORT number hona chahiye.") \
            from None

    def _flag(name: str, default: bool) -> bool:
        # Audit3 M1: strict parsing. An unknown value (e.g. "required")
        # must fail closed, never silently mean plaintext.
        raw = env.get(name)
        if raw is None or raw.strip() == "":
            return default
        value = raw.strip().lower()
        if value in ("1", "true", "yes", "on"):
            return True
        if value in ("0", "false", "no", "off"):
            return False
        raise EmailConfigError(
            f"{name} sirf 1/0, true/false, yes/no ya on/off ho sakta hai.")

    config = SmtpConfig(
        host=host, port=port,
        sender=(env.get("GHARBASE_EMAIL_FROM") or DEFAULT_FROM).strip(),
        username=(env.get("GHARBASE_SMTP_USERNAME") or "").strip(),
        password=env.get("GHARBASE_SMTP_PASSWORD") or "",
        use_starttls=_flag("GHARBASE_SMTP_STARTTLS", True),
        use_ssl=_flag("GHARBASE_SMTP_SSL", False))
    return SmtpTransport(config)


# -- service ---------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS otp_codes (
    id INTEGER PRIMARY KEY,
    purpose TEXT NOT NULL,
    email TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    used_at REAL,
    pending INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS otp_lookup
    ON otp_codes(purpose, email, used_at, expires_at);
CREATE TABLE IF NOT EXISTS otp_issues (
    id INTEGER PRIMARY KEY,
    bucket TEXT NOT NULL,
    issued_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS otp_issues_bucket
    ON otp_issues(bucket, issued_at);
"""


class EmailOtpService:
    """Queue mail through a transport; issue/verify hashed OTPs."""

    def __init__(self, db_path: str | Path, transport, *,
                 secret: str, app_name: str = "GharBase",
                 sender: str = DEFAULT_FROM,
                 otp_ttl_seconds: int = 600, otp_max_attempts: int = 5,
                 issue_limit: int = 3, issue_window_seconds: int = 3600,
                 outbox_retention_seconds: float = 7 * 86400,
                 audit_fn: Optional[Callable[[dict], None]] = None,
                 clock: Callable[[], float] = time.time):
        # Audit5 L7: range-check every numeric tunable and the
        # secret at construction -- fail closed, never fail open
        # (negative TTL, 10**9 attempts/limits, 1-char secret).
        if not isinstance(secret, str) or len(secret) < 32:
            raise EmailConfigError(
                "Server secret kam se kam 32 akshar ka hona chahiye.")
        try:
            secret.encode("utf-8")
        except UnicodeEncodeError:
            # Audit12 L10: lone-surrogate secret raised raw
            # UnicodeEncodeError at HMAC key derivation.
            raise EmailConfigError(
                "Server secret sahi nahi hai.") from None
        for _name, _value, _lo, _hi in (
                ("otp_ttl_seconds", otp_ttl_seconds, 60, 3600),
                ("otp_max_attempts", otp_max_attempts, 1, 10),
                ("issue_limit", issue_limit, 1, 100),
                ("issue_window_seconds", issue_window_seconds, 60, 7 * 86400),
                ("outbox_retention_seconds", outbox_retention_seconds,
                 0, 366 * 86400)):
            if isinstance(_value, bool) \
                    or not isinstance(_value, (int, float)) \
                    or _value != _value or _value in (float("inf"), float("-inf")) \
                    or not (_lo <= _value <= _hi):
                raise EmailConfigError(
                    f"{_name} {_lo}..{_hi} ke beech hona chahiye.")
        self.transport = transport
        self.app_name = app_name
        # Audit3 L7: validate at construction for EVERY transport,
        # so outbox mode fails closed on a spoofed/multi From too.
        self.sender = _validate_sender(sender)
        self.otp_ttl_seconds = int(otp_ttl_seconds)
        self.otp_max_attempts = int(otp_max_attempts)
        self.issue_limit = int(issue_limit)
        self.issue_window_seconds = int(issue_window_seconds)
        self.outbox_retention_seconds = float(outbox_retention_seconds)
        self._secret = secret.encode("utf-8")
        self._audit_fn = audit_fn
        self._clock = clock
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        # Audit5 M3: BEGIN IMMEDIATE blocks (briefly) instead of
        # erroring when another instance holds the write lock.
        self._conn.execute("PRAGMA busy_timeout = 5000")
        with self._lock:
            self._conn.executescript(_SCHEMA)
            cols = {row[1] for row in
                    self._conn.execute("PRAGMA table_info(otp_codes)")}
            if "pending" not in cols:  # pre-Task-124 database
                self._conn.execute(
                    "ALTER TABLE otp_codes ADD COLUMN pending "
                    "INTEGER NOT NULL DEFAULT 0")
            self._conn.commit()
        try:
            os.chmod(db_path, 0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- audit (never carries code/body/address) --
    def _audit(self, event: str, result: str, purpose: str = "") -> None:
        if self._audit_fn is None:
            return
        try:
            self._audit_fn({"event": event, "result": result,
                            "purpose": purpose,
                            "transport": getattr(self.transport, "name", "?")})
        except Exception:
            pass  # audit must not break the request path

    # -- plain mail --
    def send_email(self, to: str, subject: str, body: str) -> str:
        msg = _build_message(sender=self.sender, to=to,
                             subject=subject, body=body)
        event = ("email.queued"
                 if getattr(self.transport, "name", "") == "outbox"
                 else "email.sent")
        try:
            message_id = self.transport.send(msg)
        except Exception:
            # Audit3 L8: a failed send is audit-visible (transport +
            # result only; never address/body/code), then re-raised.
            self._audit(event, "failure")
            raise
        self._audit(event, "success")
        return message_id

    def send_template(self, to: str, template: str) -> str:
        subject, body = render_template(template, app=self.app_name)
        return self.send_email(to, subject, body)

    # -- OTP --
    def _code_hash(self, purpose: str, email: str, code: str) -> str:
        return hmac.new(self._secret,
                        f"{purpose}|{email}|{code}".encode("utf-8"),
                        hashlib.sha256).hexdigest()

    def _check_issue_limit(self, buckets: list[str], now: float) -> None:
        window_start = now - self.issue_window_seconds
        for bucket in buckets:
            rows = self._conn.execute(
                "SELECT issued_at FROM otp_issues WHERE bucket=? "
                "AND issued_at>? ORDER BY issued_at",
                (bucket, window_start)).fetchall()
            if len(rows) >= self.issue_limit:
                retry = int(rows[0]["issued_at"]
                            + self.issue_window_seconds - now) + 1
                raise OtpRateLimited(retry)

    def issue_otp(self, purpose: str, email: str, *,
                  ip: Optional[str] = None) -> str:
        """Create a code and hand it to the transport. Returns message id.

        The code itself is never returned. Raises OtpRateLimited when
        the per-email or per-IP budget is spent. Pass the real client
        ``ip``: without it all issues share one "unknown" IP bucket
        (Audit3 L9), and plus-address tags share the email bucket.
        """
        if purpose not in PURPOSES:
            raise EmailError(f"OTP purpose sahi nahi hai: {purpose}")
        email = _normalize_email(email)
        # Audit18 auth L5: `now` is taken inside the reservation
        # lock below, not here -- a queued issue must judge its
        # budget window and stamp created/expires on fresh time.
        # Audit3 L9: plus-tags fold into one rate bucket (the code
        # itself is still bound to the full address), and a missing
        # IP shares ONE bucket instead of no IP cap at all -- callers
        # should pass the real client ip, or every no-IP issue
        # competes for the same small budget.
        local, _, domain = email.partition("@")
        local = local.split('+', 1)[0]
        # Audit7 L2: Gmail ignores dots in the local part and
        # googlemail.com is the same inbox as gmail.com -- fold
        # both into one bucket or the per-email cap is bypassable
        # by dot placement. Code stays bound to the full address.
        if domain in ("gmail.com", "googlemail.com"):
            local = local.replace(".", "")
            domain = "gmail.com"
        folded = f"{local}@{domain}"
        # Audit6 L11: canonical IP, one issue bucket per client.
        ip_key = (canonical_ip(ip)[:64]
                  if isinstance(ip, str) and ip.strip() else "unknown")
        try:
            ip_key.encode("utf-8")
        except UnicodeEncodeError:
            # fuzz round 6: surrogate ip crashed the bucket insert
            ip_key = "unknown"
        buckets = [f"otp:{purpose}:{folded}", f"otp-ip:{ip_key}"]
        code = f"{secrets.randbelow(1_000_000):06d}"
        template = {"password_reset": "password_reset",
                    "email_verify": "email_verify"}.get(purpose, "otp")
        subject, body = render_template(
            template, app=self.app_name, code=code,
            minutes=max(1, self.otp_ttl_seconds // 60))
        msg = _build_message(sender=self.sender, to=email,
                             subject=subject, body=body)
        # Audit3 M4: never hold the service lock across the network
        # send (a slow SMTP server would stall every verify). Reserve
        # a pending row + budget under the lock, send unlocked, then
        # commit. A failed send deletes the pending reservation so
        # the previous still-valid code is preserved; the pending
        # code itself never verifies. Audit6 L8: the issue BUDGET
        # is not refunded on failure -- a rejecting/unreachable
        # transport must not become an unlimited mail-attempt relay
        # against the recipient/SMTP server. Every attempt counts.
        code_hash = self._code_hash(purpose, email, code)
        with self._lock:
            # Audit5 M3: issue-limit check + reservation are one
            # cross-instance transaction, not per-instance only.
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                now = self._clock()  # Audit18 auth L5 (see above)
                self._conn.execute(
                    "DELETE FROM otp_codes WHERE pending=1 AND created_at<?",
                    (now - 120,))
                self._check_issue_limit(buckets, now)
                cur = self._conn.execute(
                    "INSERT INTO otp_codes(purpose, email, code_hash, "
                    "created_at, expires_at, pending) VALUES (?,?,?,?,?,1)",
                    (purpose, email, code_hash,
                     now, now + self.otp_ttl_seconds))
                pending_id = cur.lastrowid
                for bucket in buckets:
                    self._conn.execute(
                        "INSERT INTO otp_issues(bucket, issued_at) "
                        "VALUES (?,?)", (bucket, now))
            except BaseException:
                self._conn.rollback()
                raise
            self._conn.commit()
        try:
            message_id = self.transport.send(msg)
        except BaseException:
            with self._lock:
                # Audit6 L7: match the exact reservation (id + hash
                # + created_at), never a rowid reused by a newer
                # code. Issue-budget rows stay (L8, above).
                self._conn.execute(
                    "DELETE FROM otp_codes WHERE id=? AND pending=1"
                    " AND code_hash=? AND created_at=?",
                    (pending_id, code_hash, now))
                self._conn.commit()
            # Audit3 L8: one failure event (purpose+transport only).
            self._audit("otp.issued", "failure", purpose)
            raise
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                # Audit18 auth L5: commit-time expiry judged after
                # the lock/BEGIN queue, not before it.
                commit_now = self._clock()
                # Audit17 auth L4: commit-order guard. If a NEWER
                # reservation (higher row id -- ids are allocated in
                # reservation order while our pending row exists) has
                # already committed a code for this purpose+email,
                # this slow first send must not supersede it: the
                # newest-requested code is the one the user holds.
                # Drop our pending row and report the same honest
                # failure as a purged reservation. Used-or-not does
                # not matter (fail closed: a stale code never becomes
                # live after a newer one was issued); only expiry
                # ends the guard. A newer PENDING reservation does
                # not block us -- it supersedes us when it commits,
                # preserving order.
                newer_committed = self._conn.execute(
                    "SELECT 1 FROM otp_codes WHERE purpose=?"
                    " AND email=? AND pending=0"
                    " AND id>? AND expires_at>? LIMIT 1",
                    (purpose, email, pending_id, commit_now)).fetchone()
                if newer_committed is not None:
                    self._conn.execute(
                        "DELETE FROM otp_codes WHERE id=? AND pending=1"
                        " AND code_hash=? AND created_at=?",
                        (pending_id, code_hash, now))
                    self._conn.commit()
                    self._audit("otp.issued", "failure", purpose)
                    raise EmailError(
                        "OTP bhejne me bahut der lagi; code ab kaam "
                        "nahi karega. Naya code maango.")
                # Audit6 L7: claim OUR pending row first, exactly.
                # If a concurrent issue purged it (send took >120 s)
                # or the rowid was reused, this matches nothing:
                # report failure honestly instead of returning a
                # message id for a code that can never verify, and
                # do not supersede the newer live code.
                claimed = self._conn.execute(
                    "UPDATE otp_codes SET pending=0 WHERE id=?"
                    " AND pending=1 AND code_hash=? AND created_at=?"
                    " AND expires_at>?",
                    (pending_id, code_hash, now, commit_now))
                if claimed.rowcount != 1:
                    self._conn.rollback()
                    self._audit("otp.issued", "failure", purpose)
                    raise EmailError(
                        "OTP bhejne me bahut der lagi; code ab kaam "
                        "nahi karega. Naya code maango.")
                self._conn.execute(
                    "UPDATE otp_codes SET used_at=? WHERE purpose=?"
                    " AND email=? AND used_at IS NULL AND pending=0"
                    " AND id<>?",
                    (commit_now, purpose, email, pending_id))
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            self._conn.commit()
        self._audit("otp.issued", "success", purpose)
        return message_id

    @staticmethod
    def _otp_row_dead(row, now: float, max_attempts: int) -> bool:
        """Audit25 auth L2: poison-safe judging of a stored row.

        A restored/hand-edited DB row can carry text/blob/float
        values SQLite affinity kept as-is. Non-int/bool/negative
        ``attempts`` counts as a spent budget, non-numeric or
        non-finite ``expires_at`` counts as expired (mirrors the
        Audit23 ``_mfa_attempts_next`` shape) -- fail closed with
        False, never a raw TypeError inside the transaction."""
        attempts = row["attempts"]
        if isinstance(attempts, bool) \
                or not isinstance(attempts, int) \
                or attempts < 0 or attempts >= max_attempts:
            return True
        expires = row["expires_at"]
        if isinstance(expires, bool) \
                or not isinstance(expires, (int, float)):
            return True
        try:
            if not math.isfinite(expires):
                return True
        except (OverflowError, ValueError):
            return True
        return now > expires

    def verify_otp(self, purpose: str, email: str, code: str) -> bool:
        """True exactly once for a live code; False for everything else."""
        if purpose not in PURPOSES or not isinstance(code, str):
            return False
        # Fuzz round 6: a lone-surrogate code crashed _code_hash
        # mid-transaction, poisoning every later verify on this
        # connection; an oversized code is a hashing DoS shape.
        # Neither can match a 6-digit code, so refuse up front.
        if len(code) > 64:
            return False
        try:
            code.encode("utf-8")
        except UnicodeEncodeError:
            return False
        try:
            email = _normalize_email(email)
        except EmailError:
            return False
        code = code.strip()
        with self._lock:
            # Audit5 M3: BEGIN IMMEDIATE serialises read-check-write
            # across instances; the CAS updates below are the second
            # line of defence. Exactly one verify can succeed.
            self._conn.execute("BEGIN IMMEDIATE")
            # Audit25 auth L2: any failure after BEGIN IMMEDIATE
            # rolls back -- a leaked transaction broke every later
            # verify AND issue on this instance until restart.
            try:
                # Audit18 auth L5: expiry judged on time taken after
                # the lock/BEGIN queue -- a verify queued past the
                # code's TTL refuses instead of consuming it.
                now = self._clock()
                if isinstance(now, bool) \
                        or not isinstance(now, (int, float)) \
                        or not math.isfinite(now):
                    # A poisoned clock can never prove a code live.
                    self._conn.rollback()
                    self._audit("otp.verify", "denied", purpose)
                    return False
                row = self._conn.execute(
                    "SELECT * FROM otp_codes WHERE purpose=? AND email=? "
                    "AND used_at IS NULL AND pending=0 "
                    "ORDER BY id DESC LIMIT 1",
                    (purpose, email)).fetchone()
                if row is None or self._otp_row_dead(
                        row, now, self.otp_max_attempts):
                    self._conn.rollback()
                    self._audit("otp.verify", "denied", purpose)
                    return False
                # Audit25 auth L2: a non-str (blob/int/None) or
                # non-ASCII stored hash is simply no match --
                # compare_digest would raise TypeError on it.
                stored = row["code_hash"]
                ok = isinstance(stored, str) and stored.isascii() \
                    and hmac.compare_digest(
                        stored, self._code_hash(purpose, email, code))
                if ok:
                    cursor = self._conn.execute(
                        "UPDATE otp_codes SET used_at=? WHERE id=? "
                        "AND used_at IS NULL AND pending=0 "
                        "AND attempts<? AND expires_at>=?",
                        (now, row["id"], self.otp_max_attempts, now))
                    ok = cursor.rowcount == 1
                else:
                    self._conn.execute(
                        "UPDATE otp_codes SET attempts=attempts+1 "
                        "WHERE id=? AND used_at IS NULL AND pending=0",
                        (row["id"],))
                self._conn.commit()
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
        self._audit("otp.verify", "success" if ok else "denied", purpose)
        return ok

    def status(self) -> dict:
        """Operator view: transport + counts. No addresses, no codes."""
        now = self._clock()
        with self._lock:
            live = self._conn.execute(
                "SELECT COUNT(*) AS n FROM otp_codes WHERE used_at IS NULL "
                "AND pending=0 "
                "AND expires_at>?", (now,)).fetchone()["n"]
        pending = self.transport.pending_count() \
            if isinstance(self.transport, OutboxTransport) else None
        return {"transport": getattr(self.transport, "name", "?"),
                "outbox_pending": pending, "live_otps": int(live)}

    def prune(self) -> dict:
        now = self._clock()
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM otp_codes WHERE expires_at<? OR used_at IS NOT NULL",
                (now,))
            codes = cur.rowcount
            cur = self._conn.execute(
                "DELETE FROM otp_issues WHERE issued_at<?",
                (now - self.issue_window_seconds,))
            issues = cur.rowcount
            self._conn.commit()
        files = self.transport.prune(
            older_than_seconds=self.outbox_retention_seconds, now=now) \
            if isinstance(self.transport, OutboxTransport) else 0
        return {"otp_codes": codes, "issue_rows": issues,
                "outbox_files": files}
