"""GharBase auth module — Task 11 of 10,000 (Wave 2).

Python standard library only. Implements the exact primitives locked in
wave1/task05-security.md (section 3.1-3.3, 3.7):

- Passwords: hashlib.scrypt, per-user 16-byte salt from secrets.token_bytes,
  n=2**15, r=8, p=1, dklen=32, maxmem=128 MiB. Stored self-describing:
  ``scrypt$n=32768,r=8,p=1$<b64 salt>$<b64 hash>`` so parameters can be
  raised later and old hashes upgraded transparently on next login.
- Verification compares with hmac.compare_digest (constant time).
- Sessions: opaque ``secrets.token_urlsafe(32)`` tokens; only
  ``hashlib.sha256(token)`` is stored, with an absolute expiry. Revocable
  instantly (single session or all sessions for a user).
- No default credentials, ever. The first admin is created through a
  one-time setup-token flow: the token is generated locally, shown once
  (local console), stored only as SHA-256, expires, and is single-use.
  Once an admin exists the setup flow is closed permanently.
- Login rate limiting: failures counted per account, per IP+account and
  per IP (SQLite-backed, survives restart), with exponential-backoff
  lockout. Attempts made while locked do not extend the lock. Audit2
  M3: ``locked_until`` is honoured — when the backoff expires exactly
  one probe attempt is admitted (a failure re-locks with doubled
  backoff, a success clears), and Retry-After always states the real
  remaining lock. The account-only threshold (30) is higher than the
  IP+account one (10), so one attacking IP locks only itself out of
  the victim's account; the victim on another IP still gets in.
  Audit6 L1: probe failures keep doubling to max_lockout (the plain
  failure window no longer resets an escalating lock); probe state
  decays only after a full quiet window past the lock's expiry.
- Login failures do not leak whether the email exists: identical error,
  and a dummy scrypt verify runs for unknown users (same timing shape).
- Every scrypt operation (verify, hash, dummy verify) runs under a
  bounded concurrency semaphore (Task 59): each production verify wants
  ~32 MiB, so an unbounded parallel burst could OOM a 512 MB old laptop.
  Excess attempts queue briefly, then get an honest ServerBusy (503)
  instead of memory pressure. A busy refusal records no login failure
  and is identical for known, unknown and malformed identifiers.
- The scrypt verify runs OUTSIDE the auth lock (Task 50: a login burst
  must not stall session validation for everyone else). Exactness is
  kept by reserving an in-flight slot per throttle key under the lock
  before verifying: recorded failures + in-flight attempts may never
  reach past a threshold, so a concurrent burst gets the same
  401/429 split as a sequential one, and the 429s are answered cheaply
  without burning scrypt.
- Password policy for non-experts: minimum 10 characters, paste and long
  Hindi/Hinglish passphrases allowed, no forced symbol/rotation rules;
  common passwords (incl. leetspeak/digit-tail variants, Audit12 L5),
  the project name and the email local-part rejected; control/format
  characters refused (ZWJ/ZWNJ exempt for Indic passphrases).
  Passwords are NFC-normalised at hash and verify (Audit12 L6) so
  NFC/NFD spellings are one password; a pre-fix non-NFC hash still
  verifies with its exact old spelling and is migrated to NFC on
  that login.
- TOTP MFA (Task 92): opt-in per user, RFC 6238 via totp.py. A
  correct password for an MFA user mints NO session -- only a
  short-lived, hashed, attempt-capped challenge token; the session
  exists only after a valid TOTP code (replay-proof: matched counter
  must exceed the last accepted) or a single-use recovery code
  (stored hashed, never plaintext). The TOTP secret itself must be
  stored recoverably (server recomputes the phone's code), so DB /
  unencrypted-backup theft defeats MFA -- stated in the Hindi docs.
- All SQL is parameterised (``?`` placeholders). No formatted SQL.

This module is the auth core only. Cookie flags (HttpOnly, SameSite,
Secure, __Host-), CSRF tokens, CORS and security headers belong to the
HTTP layer (Wave 2 Task 10 / Wave 3 integration) per task05 sections
3.3 and 3.11.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import math
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from typing import Callable, Optional

from .identity import (canonical_ip, chmod_sqlite_files,
                       prepare_private_sqlite)
from .rate_limit import SessionPolicy, apply_session_policy
from .totp import (RECOVERY_CODE_COUNT, decode_secret_b32,
                   generate_recovery_codes, generate_secret_b32,
                   hash_recovery_code, match_totp_counter,
                   normalize_recovery_code, otpauth_uri)

__all__ = [
    "AuthService",
    "AuthConfig",
    "AuthError",
    "InvalidCredentials",
    "InvalidMfaCode",
    "StepUpFailed",
    "ActorEvicted",
    "LastAdminRefused",
    "LastAdminError",
    "MfaAlreadyEnabled",
    "MfaNotEnabled",
    "PasswordPolicyError",
    "RateLimited",
    "ServerBusy",
    "SetupAlreadyComplete",
    "UserAlreadyExists",
    "check_password_policy",
    "check_strong_password",
    "hash_password",
    "verify_password",
]

# --------------------------------------------------------------------------
# Constants (task05-security.md section 3.2 — do not weaken)
# --------------------------------------------------------------------------

SCRYPT_N = 2**15          # 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 128 * 1024 * 1024
SALT_BYTES = 16
# task05: never lower n below 2**14 in production to make login "feel fast".
SCRYPT_MIN_PRODUCTION_N = 2**14
# Upper bounds accepted when verifying a stored hash, so a tampered DB row
# cannot make the server burn unbounded CPU/memory on one login attempt.
_SCRYPT_MAX_N = 2**20
_SCRYPT_MAX_R = 16
_SCRYPT_MAX_P = 8
# Audit2 Low 3: cap the work product, not just each factor. Production
# is 32768*8*1; allow 4x headroom for a future parameter raise, refuse
# a tampered row that would burn ~13x CPU per login.
_SCRYPT_MAX_WORK = SCRYPT_N * SCRYPT_R * SCRYPT_P * 4
# Audit11 L6: the largest scrypt_n AuthConfig may validate. At the
# shipped r=8,p=1 the work cap above admits n=2**17, but scrypt then
# needs ~128*n*r = 128 MiB, over SCRYPT_MAXMEM once overhead counts,
# and hashlib raised a raw ValueError on first hash; n>=2**18 passed
# validation only to fail hash_password's work cap. 2**16 (~64 MiB)
# is the largest power of two the hasher + maxmem actually accept,
# so validation and hashing now agree.
_SCRYPT_MAX_CONFIG_N = 2**16
_SCRYPT_MIN_SALT_BYTES = 16
_SCRYPT_MAX_SALT_BYTES = 64

SESSION_TOKEN_BYTES = 32  # secrets.token_urlsafe(32) -> 256 bits
SETUP_TOKEN_BYTES = 32

MIN_PASSWORD_LENGTH = 10
# Cap input size so a multi-megabyte "password" cannot be used to burn CPU.
MAX_PASSWORD_LENGTH = 1024
MAX_EMAIL_LENGTH = 254

# Audit6 L6: account emails use the same tight ASCII shape as
# email_otp's validator (plus a real TLD), so every account created
# here is one the OTP/reset path can actually mail, and no control
# bytes land in audit actor fields. Kelvin-sign etc. still fold via
# .lower() before this check, so confusables collide as before.
_EMAIL_LOCAL_RE = re.compile(r"^[a-z0-9.!#$%&'*+\-=?^_`{|}~]+$")
_EMAIL_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")  # legacy login only

# Small built-in deny-list of the most common passwords (lower-cased).
# Deliberately short: this is a floor, not a breach-corpus check.
_COMMON_PASSWORDS = frozenset({
    "password", "password1", "password123", "passw0rd", "12345678",
    "123456789", "1234567890", "12345678910", "qwerty123", "qwertyuiop",
    "admin123", "administrator", "letmein123", "iloveyou", "welcome123",
    "india123", "india1234", "cricket123", "ganpati123", "sharma123",
    "kumar1234", "9876543210", "0123456789", "abcd1234", "abc123456",
    "monkey123", "dragon123", "football", "sunshine", "princess",
    "gharbase", "gharbase123", "neenvcloud", "neenvcloud123",
})

_PROJECT_WORDS = ("gharbase", "neenvcloud")
_COMMON_BASES = frozenset(
    base for entry in _COMMON_PASSWORDS
    if (base := entry.rstrip("0123456789")))


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------

class AuthError(Exception):
    """Base class for auth failures."""


class InvalidCredentials(AuthError):
    """Generic login failure — never reveals whether the email exists."""

    def __init__(self, message: str = "Email ya password galat hai."):
        super().__init__(message)


class InvalidMfaCode(InvalidCredentials):
    """Wrong/expired/replayed second-step code. Only reachable after
    a correct password (or inside an authenticated session), so a
    distinct error leaks nothing to a password-less attacker."""

    def __init__(self, message: str = "Code galat hai ya expire ho gaya "
                 "hai. Authenticator app ka naya code dalo."):
        AuthError.__init__(self, message)


class StepUpFailed(InvalidCredentials):
    """Task 293: password proof failed INSIDE a live session
    (step-up for a sensitive act, MFA enrol/disable/reset proof).
    Only reachable with a valid session, so a distinct error leaks
    nothing to a password-less attacker -- and it lets clients tell
    "confirmation password wrong, you are still logged in" apart
    from "session dead, log in again" (both are HTTP 401). Login
    itself still raises plain InvalidCredentials."""

    def __init__(self, message: str = "Pushti wala password galat "
                 "hai. Tum login ho -- sahi password se phir "
                 "koshish karo."):
        AuthError.__init__(self, message)


class ActorEvicted(StepUpFailed):
    """Audit19 auth M1/M2: the acting session/key/account no longer
    matches the state its proof/revalidation judged -- evicted,
    deactivated, demoted, key-revoked, or the password changed --
    when rechecked inside the act's own write transaction. A
    StepUpFailed subclass so existing step-up refusal handling
    (401) applies; the HTTP layer translates it to the plain
    unauthenticated / invalid-api-key shape where the caller was
    not in a step-up flow."""

    def __init__(self, message: str = "Session band ho gaya hai. "
                 "Dobara login karo."):
        AuthError.__init__(self, message)


class LastAdminRefused(AuthError):
    """Audit19 auth L1 (fixed with M1): deactivating this user
    would leave zero active admins, judged inside the act's
    BEGIN IMMEDIATE so two instances cannot each pass a stale
    count check. HTTP layer maps it to 409."""


class MfaAlreadyEnabled(AuthError):
    """Enrolment refused: MFA is already active (disable it first,
    with password + code, so a stolen session cannot swap the
    authenticator silently)."""


class MfaNotEnabled(AuthError):
    """The operation needs active (or pending) MFA enrolment."""


class PasswordPolicyError(AuthError):
    def __init__(self, problems: list[str]):
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


class RateLimited(AuthError):
    def __init__(self, retry_after_seconds: float):
        self.retry_after_seconds = max(1, int(round(retry_after_seconds)))
        super().__init__(
            "Bahut zyada galat koshish. "
            f"{self.retry_after_seconds} second baad phir try karo."
        )


class ServerBusy(AuthError):
    """Scrypt queue full (Task 59): too many password operations at once
    for this machine's memory. Honest 503, never an OOM. Identical for
    known, unknown and malformed identifiers, so it leaks nothing; no
    login failure is recorded for a busy refusal."""

    def __init__(self, retry_after_seconds: float = 2):
        self.retry_after_seconds = max(1, int(round(retry_after_seconds)))
        super().__init__(
            "Server abhi vyast hai (ek saath bahut login ho rahe hain). "
            f"{self.retry_after_seconds} second baad phir try karo."
        )


class SetupAlreadyComplete(AuthError):
    """First-admin setup is closed because an admin already exists."""


class UserAlreadyExists(AuthError):
    """A user with this email already exists."""


class LastAdminError(LastAdminRefused):
    """Audit19 auth L1 (Task 487 name for the same refusal):
    deactivating this user would leave zero active admins.
    Raised inside set_user_active's BEGIN IMMEDIATE transaction,
    so the count and the update are atomic across
    instances/processes on the same DB. Subclass of
    LastAdminRefused (the Task 483 name) so both spellings of
    the refusal catch the same raise."""


# --------------------------------------------------------------------------
# Password policy + hashing (pure functions)
# --------------------------------------------------------------------------


# Homoglyphs that survive NFKC (Cyrillic/Greek lookalikes of Latin).
_HOMOGLYPHS = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e",
    "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03c4": "t",
    "\u03c7": "x", "\u03c9": "w",
})


def _normalize_for_policy(password: str) -> str:
    """NFKC + homoglyph folding so fullwidth/Cyrillic evasions of a
    banned word (``gharb\u0430se12345``) match the plain spelling."""
    # Fuzz round 17: a non-text/huge value leaked TypeError or did
    # unbounded normalisation; a surrogate folds to nothing (the
    # control-format check already refuses it in policy).
    if not isinstance(password, str) or len(password) > 4096:
        raise ValueError("password text sahi nahi hai")
    if any(0xD800 <= ord(c) <= 0xDFFF for c in password):
        return ""
    return unicodedata.normalize("NFKC", password).translate(
        _HOMOGLYPHS).lower()


# Audit12 L5: leetspeak folding for the deny-list / banned-word checks.
# ``P@ssw0rd12345`` and ``gh4rb4se-2026`` must match the plain spellings
# they imitate; exact-match alone let both through.
_LEET = str.maketrans({
    "0": "o", "1": "i", "2": "z", "3": "e", "4": "a", "5": "s",
    "6": "g", "7": "t", "8": "b", "9": "g", "@": "a", "$": "s",
    "€": "e", "+": "t", "!": "i", "|": "i",
})

# Audit14 L3: ``1``/``!``/``|`` imitate ``l`` as readily as ``i``
# (``kun41-...`` for the local-part ``kunal``), so the deny checks
# also run against this alternate fold. Folding only one way let
# the ``l`` spelling straight through.
_LEET_L = {**_LEET, ord("1"): "l", ord("!"): "l", ord("|"): "l"}


def _leet_fold(text: str) -> str:
    if not isinstance(text, str) or len(text) > 4096:
        raise ValueError("password text sahi nahi hai")
    if any(0xD800 <= ord(c) <= 0xDFFF for c in text):
        return ""
    return text.translate(_LEET)


def _policy_variants(lowered: str) -> set[str]:
    """Spellings the deny checks judge (Audit14 L3).

    The raw normalised text, both leet folds (``1`` as ``i`` and as
    ``l``), and the alnum-only form of each: separators sprinkled
    inside a banned word (``pass.word.12345``, ``p a s s w o r d 99``,
    ``ghar.base.2026x``) must not hide it. The raw form stays in the
    set so a literal email local-part containing digits/symbols is
    still matched exactly, leet folding notwithstanding.
    """
    variants = {lowered, _leet_fold(lowered),
                lowered.translate(_LEET_L)}
    variants |= {"".join(c for c in v if c.isalnum())
                 for v in tuple(variants)}
    # Fuzz round 24: a lone-surrogate spelling stayed in the set
    # unencodable. Deny checks judge encodable variants only;
    # the surrogate password itself already refuses as a
    # control-format problem before these checks matter.
    return {v for v in variants
            if not any(0xD800 <= ord(c) <= 0xDFFF for c in v)}


def _common_password_hit(lowered: str) -> bool:
    """True if ``lowered`` (already policy-normalised) is a common
    password, a leet spelling of one, or either with a predictable
    trailing digit/symbol tail (``india12345``, ``cricket2026!``).
    Exact-candidate matching only: a real passphrase that merely
    contains such a word among others is not refused by this check."""
    if not isinstance(lowered, str) or len(lowered) > 4096:
        raise ValueError("password text sahi nahi hai")
    if any(0xD800 <= ord(c) <= 0xDFFF for c in lowered):
        return False
    # Audit14 L3: both leet folds -- ``footba11`` only reaches
    # ``football`` when ``1`` folds to ``l``, ``sunsh1ne`` only when
    # it folds to ``i``.
    folds = (lowered, _leet_fold(lowered), lowered.translate(_LEET_L))
    # Fuzz round 17: an empty candidate matched the empty base of
    # an all-digit list entry, so "" was a "common password".
    candidates = {c for c in folds if c}
    # Strip-then-fold as well as fold-then-strip: ``sunsh1ne2026``
    # only reaches ``sunshine`` if the digit tail comes off before
    # the ``1`` folds to ``i``.
    for cand in folds:
        # Every partial tail strip, not just the whole run:
        # ``footba11-2026`` merges the leet ``11`` (= ``ll``) into
        # the digit tail, so only a partial strip reaches
        # ``footba11``. Prefixes longer than any list entry can
        # never match and are skipped, bounding the work.
        tail = len(cand) - len(cand.rstrip("0123456789!@#$%^&*._-"))
        prefixes = [cand[:len(cand) - cut]
                    for cut in range(1, tail + 1)]
        # One stray letter after the digit tail (``sunshine2026x``,
        # the Audit14 L3 shape) is still just a tail; a whole extra
        # word is a passphrase and stays allowed by this check.
        core = cand.rstrip(
            "abcdefghijklmnopqrstuvwxyz") if cand else cand
        if core and len(cand) - len(core) == 1 and \
                core[-1] in "0123456789!@#$%^&*._-":
            prefixes.append(core.rstrip("0123456789!@#$%^&*._-"))
            tail_core = len(core) - len(
                core.rstrip("0123456789!@#$%^&*._-"))
            prefixes += [core[:len(core) - cut]
                         for cut in range(1, tail_core + 1)]
        for prefix in prefixes:
            if prefix and len(prefix) <= 32:
                candidates.add(prefix)
                candidates.add(_leet_fold(prefix))
                candidates.add(prefix.translate(_LEET_L))
    if candidates & _COMMON_PASSWORDS:
        return True
    # Compare tails-stripped candidates against tails-stripped list
    # entries (india123 -> india), so a longer digit tail on the same
    # predictable base does not evade the list.
    return bool(candidates & _COMMON_BASES)


# Audit12 L5: control/format characters make a password untypeable in
# header step-up and most clients (self-lockout) and invisible padding
# fakes length. ZWJ/ZWNJ are exempt: they are meaningful joiners in
# Devanagari/Indic passphrases, not padding.
_FORMAT_ALLOWED = {"\u200c", "\u200d"}


def _control_format_problems(password: str) -> list[str]:
    if not isinstance(password, str):
        return ["Password sahi nahi hai."]
    for ch in password[:4096]:
        if ch in _FORMAT_ALLOWED:
            continue
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            return ["Password me chhupa/control character mat rakho; "
                    "sirf type ho sakne wale akshar rakho."]
    return []


def _nfc(password: str) -> str:
    """Audit12 L6: canonical composition for hashing/policy, so the
    visually identical NFC/NFD spellings (café, Devanagari nukta
    forms) are one password across keyboards/devices."""
    # Fuzz round 17: a non-text/huge/surrogate value leaked
    # TypeError or normalised to unencodable text.
    if not isinstance(password, str) or len(password) > 4096 \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in password):
        raise ValueError("password text sahi nahi hai")
    return unicodedata.normalize("NFC", password)


def _low_entropy_problems(password: str) -> list[str]:
    """Audit2 Low 2: reject predictable shapes length alone misses --
    few distinct characters, repeated patterns, keyboard/alphabet
    sequences, mostly-spaces padding."""
    if not isinstance(password, str):
        return ["Password sahi nahi hai."]
    if len(password) > 4096:
        return ["Password bahut lamba hai."]
    problems = []
    stripped = password.strip()
    non_space = [c for c in password if not c.isspace()]
    if len(stripped) < MIN_PASSWORD_LENGTH or \
            (non_space and len(non_space) * 2 < len(password)):
        problems.append(
            "Password ke aage-peeche khaali jagah (space) se lamba mat "
            "banao; asal akshar hi ginne jayenge.")
    if len(set(non_space)) < 4:
        problems.append(
            "Password me bahut kam alag-alag character hain; kuch aur "
            "alag shabdon wali lambi line rakho.")
    lowered = _normalize_for_policy(stripped)
    for period in (1, 2, 3, 4):
        unit = lowered[:period]
        if unit and len(lowered) >= period * 3 and \
                (unit * (len(lowered) // period + 1))[:len(lowered)] == lowered:
            problems.append(
                "Ek hi pattern baar-baar dohrane wala password mat rakho.")
            break
    alnum = "".join(c for c in lowered if c.isalnum())
    sequences = ("abcdefghijklmnopqrstuvwxyz", "0123456789",
                 "qwertyuiop", "asdfghjkl", "zxcvbnm")
    for seq in sequences:
        for text in (seq, seq[::-1]):
            if any(text[i:i + 6] in alnum
                   for i in range(len(text) - 5)):
                problems.append(
                    "Keyboard/ankon ki seedhi line wala password "
                    "(qwerty, 123456 jaisa) mat rakho.")
                return problems
    return problems


def check_password_policy(password: str, email: Optional[str] = None) -> list[str]:
    """Return a list of policy problems (empty list = acceptable).

    Rules (task05 section 3.2): minimum 10 characters; long passphrases
    welcome; no forced symbols or rotation; reject common passwords, the
    project name, and the operator's own email local-part.
    """
    problems: list[str] = []
    if type(password) is not str or not password:
        # Fuzz round 34: evil str subclass __len__ raised raw.
        return ["Password khaali nahi ho sakta."]
    if len(password) > 4096:
        return [f"Password {MAX_PASSWORD_LENGTH} character se "
                "lamba nahi ho sakta."]
    # Audit12 L6: judge the NFC form that will actually be hashed.
    # Fuzz round 17: a surrogate password refuses as a problem,
    # never a crash from the bounded helpers.
    try:
        password = _nfc(password)
    except ValueError:
        return _control_format_problems(password) or \
            ["Password sahi nahi hai."]
    problems.extend(_control_format_problems(password))
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(
            f"Password kam se kam {MIN_PASSWORD_LENGTH} character ka rakho "
            "(ek lambi line / passphrase sabse achhi hai)."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"Password {MAX_PASSWORD_LENGTH} character se lamba nahi ho sakta.")
    lowered = _normalize_for_policy(password.strip())
    # Audit12 L5 + Audit14 L3: leet spellings (``1`` as ``i`` or
    # ``l``) and separator-sprinkled spellings fold before every
    # deny check, via the alnum-only variants.
    variants = _policy_variants(lowered)
    if any(_common_password_hit(v) for v in variants):
        problems.append("Ye password bahut common hai, kuch alag rakho.")
    if any(word in v for v in variants
           for word in _PROJECT_WORDS + ("password",)):
        problems.append("Password me project ka naam mat rakho.")
    if type(email) is str and email and len(email) <= 320:
        # Fuzz round 5 (Task 317): a non-string email crashed the
        # policy check raw; it simply contributes no local-part.
        local = email.strip().lower().split("@", 1)[0]
        local_alnum = "".join(c for c in local if c.isalnum())
        if local and len(local) >= 3 and (
                any(local in v for v in variants)
                or (len(local_alnum) >= 3
                    and any(local_alnum in v for v in variants))):
            problems.append("Password me apna email wala naam mat rakho.")
    if len(set(password)) == 1:
        problems.append("Ek hi character baar-baar wala password mat rakho.")
    problems.extend(_low_entropy_problems(password))
    return problems


def check_strong_password(password: str) -> list[str]:
    """Strong policy for ADMIN passwords (Task 24 audit H2: one credential
    system; the public-bind gate trusts this, recorded at set time).

    12+ chars with 3+ character classes, or a 20+ char passphrase; common
    passwords, project/admin words and single-repeated-char rejected.
    """
    problems: list[str] = []
    if type(password) is not str or not password:
        return ["Admin password khaali nahi ho sakta."]
    if len(password) > 4096:
        return [f"Admin password {MAX_PASSWORD_LENGTH} character se "
                "lamba nahi ho sakta."]
    try:
        password = _nfc(password)  # Audit12 L6, as check_password_policy
    except ValueError:
        return _control_format_problems(password) or \
            ["Admin password sahi nahi hai."]
    problems.extend(_control_format_problems(password))
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(
            f"Admin password {MAX_PASSWORD_LENGTH} character se "
            "lamba nahi ho sakta.")
    if len(password) < 12:
        problems.append("Admin password kam se kam 12 character ka rakho.")
    lowered = _normalize_for_policy(password.strip())
    # Audit14 L3: same folded/alnum-only variants as the member
    # policy, so separator/leet evasions refuse here too.
    variants = _policy_variants(lowered)
    if any(_common_password_hit(v) for v in variants):
        problems.append("Ye password bahut common hai, kuch alag rakho.")
    if any(w in v for v in variants
           for w in _PROJECT_WORDS + ("admin", "password")):
        problems.append("Admin password me 'admin'/'password'/project ka "
                        "naam mat rakho.")
    if len(set(password)) == 1:
        problems.append("Ek hi character baar-baar wala password mat rakho.")
    problems.extend(_low_entropy_problems(password))
    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ])
    if classes < 3 and len(password) < 20:
        problems.append("Admin password me 3 tarah ke character milao "
                        "(chhote/bade akshar, ank, nishan) ya 20+ character "
                        "ki lambi line rakho.")
    return problems


def _b64encode(raw: bytes) -> str:
    # Fuzz round 26 (Task 464): absurd shapes leaked raw TypeError
    # and an unbounded bytes value encoded unbounded; salt/hash
    # segments are small by shape (decode caps at 8192 chars).
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > 6144:
        raise ValueError("bad base64 segment")
    return base64.b64encode(bytes(raw)).decode("ascii")


def _b64decode(text: str) -> bytes:
    # Fuzz round 14: non-text/overlong input leaked AttributeError
    # or decoded unbounded; salt/hash segments are small by shape.
    if not isinstance(text, str) or len(text) > 8192:
        raise ValueError("bad base64 segment")
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError:
        # Fuzz round 26: a surrogate/non-ASCII segment leaked
        # UnicodeEncodeError instead of the typed refusal.
        raise ValueError("bad base64 segment") from None
    return base64.b64decode(raw, validate=True)


def hash_password(password: str, *, n: int = SCRYPT_N, r: int = SCRYPT_R,
                  p: int = SCRYPT_P) -> str:
    """Hash a password with scrypt and a fresh per-user salt.

    Returns the self-describing storage string from task05 section 3.2.
    """
    # Fuzz round 5 (Task 317): absurd parameters / unencodable
    # passwords raised raw TypeError/OverflowError/UnicodeEncode
    # from scrypt; refuse with the typed policy error instead.
    # Bounds mirror _parse_stored_hash so a hash we mint is a hash
    # verify_password will accept.
    if not isinstance(password, str) or not password \
            or len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            ["Password khaali nahi ho sakta."])
    try:
        # Audit12 L6: hash the NFC form; verify_password NFCs too, so
        # NFC/NFD spellings of the same password both log in.
        password_bytes = _nfc(password).encode("utf-8")
    except (UnicodeEncodeError, ValueError):
        raise PasswordPolicyError(
            ["Password sahi nahi hai."]) from None
    if any(isinstance(v, bool) or not isinstance(v, int)
           for v in (n, r, p)) \
            or not (2 <= n <= _SCRYPT_MAX_N and (n & (n - 1)) == 0) \
            or not (1 <= r <= _SCRYPT_MAX_R) \
            or not (1 <= p <= _SCRYPT_MAX_P) \
            or n * r * p > _SCRYPT_MAX_WORK:
        raise PasswordPolicyError(
            ["Password hashing parameters galat hain."])
    salt = secrets.token_bytes(SALT_BYTES)
    try:
        derived = hashlib.scrypt(
            password_bytes,
            salt=salt, n=n, r=r, p=p, dklen=SCRYPT_DKLEN,
            maxmem=SCRYPT_MAXMEM,
        )
    except (ValueError, MemoryError, OverflowError):
        # Audit11 L6: parameters inside the factor/work bounds can
        # still exceed SCRYPT_MAXMEM (e.g. n=2**17,r=8 or
        # n=2**16,r=16); that is a typed policy refusal, never a
        # raw ValueError leaking out of the hasher.
        raise PasswordPolicyError(
            ["Password hashing parameters galat hain."]) from None
    return f"scrypt$n={n},r={r},p={p}${_b64encode(salt)}${_b64encode(derived)}"


def _parse_stored_hash(stored: str) -> Optional[tuple[int, int, int, bytes, bytes]]:
    if not isinstance(stored, str) or len(stored) > 4096:
        return None
    try:
        scheme, params, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return None
        values = {}
        for part in params.split(","):
            key, sep, value = part.partition("=")
            if not sep or key in values or not re.fullmatch(r"[0-9]+", value):
                return None
            values[key] = int(value)
        if set(values) != {"n", "r", "p"}:
            return None
        n, r, p = values["n"], values["r"], values["p"]
        salt, expected = _b64decode(salt_b64), _b64decode(hash_b64)
    except (ValueError, KeyError, AttributeError):
        return None
    # Reject absurd parameters from a tampered/corrupt row before hashing.
    if not (2 <= n <= _SCRYPT_MAX_N and (n & (n - 1)) == 0):
        return None
    if not (1 <= r <= _SCRYPT_MAX_R and 1 <= p <= _SCRYPT_MAX_P):
        return None
    if n * r * p > _SCRYPT_MAX_WORK:
        return None
    if not (_SCRYPT_MIN_SALT_BYTES <= len(salt)
            <= _SCRYPT_MAX_SALT_BYTES):
        return None
    if len(expected) != SCRYPT_DKLEN:
        return None
    return n, r, p, salt, expected


def _verify_password_match(password: str, stored: str, *,
                           allow_weak_params: bool = False):
    """Which spelling matched: ``"nfc"`` (stored hash is canonical),
    ``"legacy"`` (only the exact non-NFC presented bytes matched --
    a pre-Audit12-L6 hash), or None. Audit21 auth L3:
    authenticate() rehashes on a legacy match (one-time migration)
    or outdated parameters only; an NFD spelling against an
    already-canonical hash must not rotate ``password_hash`` on
    every login and kill in-flight step-up proofs."""
    if not isinstance(password, str) or len(password) > MAX_PASSWORD_LENGTH:
        return None
    parsed = _parse_stored_hash(stored) if isinstance(stored, str) else None
    if parsed is None:
        return None
    if parsed[0] < SCRYPT_MIN_PRODUCTION_N and not allow_weak_params:
        return None
    n, r, p, salt, expected = parsed

    def _matches(candidate: str) -> bool:
        try:
            derived = hashlib.scrypt(
                candidate.encode("utf-8"),
                salt=salt, n=n, r=r, p=p, dklen=SCRYPT_DKLEN,
                maxmem=SCRYPT_MAXMEM,
            )
        except (ValueError, MemoryError, UnicodeEncodeError):
            return False
        return hmac.compare_digest(derived, expected)

    # Audit12 L6: verify the NFC form (what hash_password stores).
    # One-time legacy effect: a hash minted before this fix from a
    # non-NFC spelling stores the raw bytes, so the NFC spelling
    # alone would lock that user out. When the presented spelling is
    # itself non-NFC and the NFC form fails, fall back to the exact
    # presented bytes -- the old spelling still works, and
    # authenticate() rehashes to NFC on that login (migration), after
    # which every spelling works. A wrong non-NFC guess costs one
    # extra scrypt under the caller's semaphore; that is the price
    # of not locking legacy users out.
    try:
        normalized = _nfc(password)
    except ValueError:
        return None
    if _matches(normalized):
        return "nfc"
    if normalized != password and _matches(password):
        return "legacy"
    return None


def verify_password(password: str, stored: str, *,
                    allow_weak_params: bool = False,
                    _match_out=None) -> bool:
    """Constant-time verify of a password against a stored scrypt string.

    Audit2 Low 3: a stored hash below the production floor
    (n < 2**14) is refused unless the caller explicitly opted into
    test parameters -- a tampered/weakened row must not quietly
    downgrade login cost. Work-product and salt bounds live in
    _parse_stored_hash."""
    match = _verify_password_match(
        password, stored, allow_weak_params=allow_weak_params)
    if _match_out is not None:
        _match_out.append(match)
    return match is not None


def _valid_user_id(user_id: object) -> bool:
    """Audit15 auth L1: a user id that can exist AND bind in SQLite.

    ``users.id`` is an AUTOINCREMENT INTEGER (signed 64-bit), so a
    parsed 30-digit id from ``/auth/users/<id>/deactivate`` overflowed
    the SQLite bind (OverflowError -> HTTP 500) instead of simply
    being no such user (404). Bool/str/float shapes are likewise not
    user ids (True used to alias user 1 through the bind). Every
    user-id entry point below judges this BEFORE binding; an invalid
    id behaves exactly like an unknown one. Same shape as jobs.get.
    """
    return not isinstance(user_id, bool) \
        and isinstance(user_id, int) \
        and 1 <= user_id <= 2 ** 63 - 1


def _token_hash(token: str) -> str:
    """SHA-256 hex digest under which a session/setup token is stored."""
    # Fuzz round 8 (Task 352): a lone-surrogate token (JSON body /
    # internal caller) crashed validate/revoke with
    # UnicodeEncodeError. surrogatepass hashes it to a digest that
    # simply never matches a stored token; legit ASCII tokens hash
    # exactly as before.
    if not isinstance(token, str):
        raise ValueError("token must be text")
    return hashlib.sha256(
        token.encode("utf-8", "surrogatepass")).hexdigest()


class RecoveryCodes(list):
    """Fresh recovery codes (plaintext, shown once) plus the rotated
    acting-session token.

    Audit18 auth L2: ``regenerate_recovery_codes`` historically
    returned a plain ``list[str]``; this subclass keeps that exact
    shape (len / iteration / JSON) while carrying
    ``session_token`` -- the fresh replacement for the kept session,
    or None when no live session was named. The old kept token is
    dead either way, so a stolen copy cannot survive regeneration.
    """

    def __init__(self, codes, session_token=None):
        super().__init__(codes)
        self.session_token = session_token


def _normalize_email(email: str, *, strict: bool = True) -> str:
    if not isinstance(email, str):
        raise AuthError("Email sahi nahi hai.")
    normalized = email.strip().lower()
    if len(normalized) > MAX_EMAIL_LENGTH:
        raise AuthError("Email sahi nahi hai.")
    try:
        normalized.encode("utf-8")
    except UnicodeEncodeError:
        # Audit12 L9/L10: a lone-surrogate identifier is malformed,
        # never a raw encode crash at the sqlite bind.
        raise AuthError("Email sahi nahi hai.") from None
    if not strict:
        # Legacy-login lookup only (authenticate): an account created
        # before Audit6 L6 must not be locked out by the new shape.
        # Creation/setup always use the strict shape below.
        if not _EMAIL_RE.match(normalized):
            raise AuthError("Email sahi nahi hai.")
        return normalized
    local, sep, domain = normalized.partition("@")
    labels = domain.split(".") if sep else []
    if (not sep or "@" in domain or not local or len(local) > 64
            or not _EMAIL_LOCAL_RE.match(local)
            or local.startswith(".") or local.endswith(".")
            or ".." in local or len(labels) < 2
            or any(len(label) > 63
                   or not _EMAIL_LABEL_RE.match(label)
                   for label in labels)
            or len(labels[-1]) < 2 or not labels[-1].isalpha()):
        raise AuthError("Email sahi nahi hai.")
    return normalized


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

@dataclass
class AuthConfig:
    """Tunables. Defaults follow task05; tests may shrink the numbers."""

    scrypt_n: int = SCRYPT_N
    # Test-only escape hatch: production must never go below 2**14.
    allow_test_scrypt_params: bool = False
    session_ttl_seconds: float = 7 * 24 * 3600        # app-user absolute 7d
    admin_session_ttl_seconds: float = 7 * 24 * 3600  # admin absolute 7d
    # Idle timeouts (Task 27, audit M8): admin 12h, app user 7d. Activity
    # never extends a session past its absolute expiry above.
    session_idle_seconds: float = 7 * 24 * 3600
    admin_session_idle_seconds: float = 12 * 3600
    session_touch_throttle_seconds: float = 60.0
    setup_token_ttl_seconds: float = 3600             # 1 hour
    # Login throttling (task05 section 3.7): 10 failures / 10 min, backoff.
    max_failed_attempts: int = 10          # per IP+account
    # Audit2 M3: the account-only key locks at a higher threshold, so a
    # single attacking IP cannot lock the victim out from everywhere;
    # it takes failures from several IPs to lock the account itself.
    max_failed_attempts_account: int = 30  # per account, all IPs combined
    max_failed_attempts_per_ip: int = 50   # credential stuffing across users
    # Audit2 M2: cap live sessions per user; the oldest are evicted
    # when a new login would exceed the cap.
    max_sessions_per_user: int = 10
    failure_window_seconds: float = 600
    base_lockout_seconds: float = 60
    max_lockout_seconds: float = 3600
    # Scrypt concurrency bound (Task 59). One production verify
    # (n=2**15, r=8, p=1) allocates ~128*n*r*p = 32 MiB; 10 parallel
    # verifies would spike ~320 MiB and can OOM a 512 MB old laptop.
    # Default 2 caps scrypt memory at ~64 MiB. Excess operations queue
    # up to the timeout, then fail honestly with ServerBusy (503).
    scrypt_max_concurrent: int = 2
    scrypt_queue_timeout_seconds: float = 10.0
    # TOTP MFA (Task 92): second-step challenge lifetime and the
    # wrong-code budget per challenge / pending enrolment. A burned
    # challenge needs a fresh password login (scrypt + login limits),
    # so 5 guesses per password proof is the real bound.
    mfa_challenge_ttl_seconds: float = 300
    mfa_max_attempts: int = 5
    # Audit3 L1: a pending (unconfirmed) enrolment is a standing
    # activation path, so it expires quickly; begin again after that.
    mfa_pending_ttl_seconds: float = 900
    # Audit3 L4: wrong-code lockout for disable/regenerate in the auth
    # layer itself (HTTP rate limits are a second belt, not the only).
    mfa_code_lockout_seconds: float = 900
    mfa_recovery_code_count: int = RECOVERY_CODE_COUNT
    now_fn: Callable[[], float] = field(default=time.time)

    def validate(self) -> None:
        # Audit5 L7: every numeric tunable is range-checked, finite
        # and positive with a sane ceiling -- a negative lockout or
        # scrypt_n=2**30 must refuse at construction, not fail open
        # (or OOM) when a future caller/env wiring supplies it.
        if isinstance(self.scrypt_n, bool) \
                or not isinstance(self.scrypt_n, int) \
                or not (2 <= self.scrypt_n <= _SCRYPT_MAX_CONFIG_N) \
                or (self.scrypt_n & (self.scrypt_n - 1)) != 0:
            # Audit11 L6: cap at what hash_password + SCRYPT_MAXMEM
            # accept (2**16), not 2**20 -- a validated config must
            # be a hashable config.
            raise ValueError(
                "scrypt_n must be a power of two between 2 and 2**16")
        _ranges = {
            "session_ttl_seconds": (60, 366 * 86400),
            "admin_session_ttl_seconds": (60, 366 * 86400),
            "session_idle_seconds": (60, 366 * 86400),
            "admin_session_idle_seconds": (60, 366 * 86400),
            "session_touch_throttle_seconds": (0, 86400),
            "setup_token_ttl_seconds": (60, 86400),
            "failure_window_seconds": (1, 7 * 86400),
            "base_lockout_seconds": (1, 86400),
            "max_lockout_seconds": (1, 7 * 86400),
        }
        for _name, (_lo, _hi) in _ranges.items():
            _value = getattr(self, _name)
            # Fuzz11: bound-compare first; isfinite(huge int) raised
            # OverflowError instead of the typed ValueError.
            if isinstance(_value, bool) \
                    or not isinstance(_value, (int, float)) \
                    or not (_lo <= _value <= _hi) \
                    or not math.isfinite(_value):
                raise ValueError(
                    f"{_name} must be finite and {_lo}..{_hi}")
        if self.max_lockout_seconds < self.base_lockout_seconds:
            raise ValueError(
                "max_lockout_seconds must be >= base_lockout_seconds")
        for _name in ("max_failed_attempts",
                      "max_failed_attempts_account",
                      "max_failed_attempts_per_ip",
                      "max_sessions_per_user"):
            _value = getattr(self, _name)
            if isinstance(_value, bool) \
                    or not isinstance(_value, int) \
                    or not (1 <= _value <= 10000):
                raise ValueError(f"{_name} must be an int 1..10000")
        if self.scrypt_n < SCRYPT_MIN_PRODUCTION_N and not self.allow_test_scrypt_params:
            raise ValueError(
                "scrypt_n below 2**14 is forbidden outside tests "
                "(task05-security.md section 3.2)"
            )
        if self.max_failed_attempts < 1 or self.max_failed_attempts_per_ip < 1 \
                or self.max_failed_attempts_account < 1:
            raise ValueError("rate-limit thresholds must be >= 1")
        if self.max_sessions_per_user < 1:
            raise ValueError("max_sessions_per_user must be >= 1")
        # Fuzz11: every remaining tunable gets the same typed shape
        # check (non-numeric/bool/huge raised Type/OverflowError).
        if not isinstance(self.allow_test_scrypt_params, bool):
            raise ValueError("allow_test_scrypt_params must be a bool")
        for _name, _lo, _hi, _int_only in (
                ("scrypt_max_concurrent", 1, 16, True),
                ("scrypt_queue_timeout_seconds", 0, 60, False),
                ("mfa_challenge_ttl_seconds", 30, 900, False),
                ("mfa_max_attempts", 1, 10, True),
                ("mfa_pending_ttl_seconds", 60, 3600, False),
                ("mfa_code_lockout_seconds", 60, 86400, False),
                ("mfa_recovery_code_count", 1, 20, True)):
            _value = getattr(self, _name)
            _ok = not isinstance(_value, bool) and (
                isinstance(_value, int) if _int_only
                else isinstance(_value, (int, float)))
            _in = _ok and ((_lo < _value <= _hi)
                           if _name == "scrypt_queue_timeout_seconds"
                           else (_lo <= _value <= _hi))
            if not _in or not math.isfinite(_value):
                raise ValueError(f"{_name} must be {_lo}..{_hi}")
        # Constructing the policies validates idle/absolute/throttle.
        self.session_policy("admin")
        self.session_policy("user")

    def session_policy(self, role: str) -> SessionPolicy:
        if role == "admin":
            return SessionPolicy(
                idle_seconds=self.admin_session_idle_seconds,
                absolute_seconds=self.admin_session_ttl_seconds,
                touch_throttle_seconds=self.session_touch_throttle_seconds)
        return SessionPolicy(
            idle_seconds=self.session_idle_seconds,
            absolute_seconds=self.session_ttl_seconds,
            touch_throttle_seconds=self.session_touch_throttle_seconds)


# --------------------------------------------------------------------------
# Auth service (SQLite-backed)
# --------------------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    is_active     INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    password_strong INTEGER NOT NULL DEFAULT 0 CHECK (password_strong IN (0, 1)),
    created_at    REAL NOT NULL,
    updated_at    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    last_seen_at REAL NOT NULL,
    ip          TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS setup_tokens (
    token_hash TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    used_at    REAL
);
CREATE TABLE IF NOT EXISTS login_throttle (
    key_hash      TEXT PRIMARY KEY,
    failure_count INTEGER NOT NULL,
    first_failure_at REAL NOT NULL,
    locked_until  REAL NOT NULL DEFAULT 0,
    updated_at    REAL NOT NULL,
    account_key_hash TEXT
);
CREATE TABLE IF NOT EXISTS login_inflight (
    reservation_id TEXT NOT NULL,
    key_hash       TEXT NOT NULL,
    expires_at     REAL NOT NULL,
    PRIMARY KEY (reservation_id, key_hash)
);
CREATE INDEX IF NOT EXISTS idx_login_inflight_key
    ON login_inflight(key_hash, expires_at);
-- Task 92 TOTP MFA. secret_b32 is stored recoverably BY NECESSITY
-- (the server must recompute the authenticator's code; it cannot be
-- hashed like a password). DB/unencrypted-backup theft therefore
-- defeats MFA -- documented, never hidden. Recovery codes are the
-- opposite: only SHA-256 hashes, single-use via used_at.
CREATE TABLE IF NOT EXISTS mfa_totp (
    user_id      INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_b32   TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('pending', 'active')),
    created_at   REAL NOT NULL,
    confirmed_at REAL,
    last_counter INTEGER NOT NULL DEFAULT -1,
    attempts     INTEGER NOT NULL DEFAULT 0,
    attempts_locked_until REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    created_at REAL NOT NULL,
    used_at    REAL,
    UNIQUE (user_id, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user
    ON mfa_recovery_codes(user_id);
-- Second-step login challenges: hashed like sessions, short-lived,
-- attempt-capped, deleted on success/burn. A challenge token is NOT
-- a session and validate_session never accepts it.
CREATE TABLE IF NOT EXISTS mfa_challenges (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    ip         TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_mfa_challenges_user
    ON mfa_challenges(user_id);
"""


class AuthService:
    """SQLite-backed users, sessions, first-admin setup and throttling."""

    def __init__(self, db_path: str = ":memory:",
                 config: Optional[AuthConfig] = None):
        self.config = config or AuthConfig()
        self.config.validate()
        self.db_path = db_path
        self._lock = threading.RLock()
        # Login attempts currently verifying (scrypt) outside the lock,
        # counted per throttle key hash. Guarded by _lock. This is what
        # keeps rate limiting exact once verification leaves the lock:
        # admission requires failures + in-flight < threshold.
        self._login_inflight: dict[str, int] = {}
        prepare_private_sqlite(db_path)  # M9: sidecars born 0600
        # Bounded scrypt concurrency (Task 59): caps simultaneous
        # password operations so a login burst queues instead of
        # spiking RAM (~32 MiB per production verify) into an OOM.
        # Holders never take _lock while holding a slot, so a caller
        # that hashes under _lock can wait for a slot without deadlock.
        self._scrypt_semaphore = threading.BoundedSemaphore(
            self.config.scrypt_max_concurrent)
        self._scrypt_stats_lock = threading.Lock()
        self._scrypt_active = 0
        self._scrypt_peak = 0
        self._scrypt_busy_rejections = 0
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(_SCHEMA)
            cols = {r[1] for r in
                    self._conn.execute("PRAGMA table_info(users)")}
            if "password_strong" not in cols:  # pre-Task-17 database
                self._conn.execute(
                    "ALTER TABLE users ADD COLUMN password_strong "
                    "INTEGER NOT NULL DEFAULT 0")
            throttle_cols = {r[1] for r in
                             self._conn.execute(
                                 "PRAGMA table_info(login_throttle)")}
            if throttle_cols and "account_key_hash" not in throttle_cols:
                # Audit19 auth L4: tag account-scoped throttle rows
                # (account / IP+account / shared step-up) with the
                # account key hash, so a password change can clear
                # every IP+account row for the account even though
                # the row keys themselves are one-way hashes. The
                # pure-IP row stays untagged and is never cleared.
                # Legacy rows are untagged until their next failure
                # re-tags them; they still expire by window/prune.
                self._conn.execute(
                    "ALTER TABLE login_throttle ADD COLUMN "
                    "account_key_hash TEXT")
            # Index after the column migration above: putting it in
            # _SCHEMA would fail executescript on a legacy table
            # that does not have the column yet.
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS "
                "idx_login_throttle_account "
                "ON login_throttle(account_key_hash)")
            mfa_cols = {r[1] for r in
                        self._conn.execute("PRAGMA table_info(mfa_totp)")}
            if mfa_cols and "attempts_locked_until" not in mfa_cols:
                # Audit3 L4 lockout column on a pre-existing database.
                self._conn.execute(
                    "ALTER TABLE mfa_totp ADD COLUMN "
                    "attempts_locked_until REAL NOT NULL DEFAULT 0")
            self._conn.commit()
        # DB holds password hashes and session hashes: owner-only,
        # including -wal/-shm sidecars (audit M9).
        chmod_sqlite_files(db_path)
        # Dummy stored hash (same cost parameters) so unknown-user logins
        # run a real scrypt verify and match the known-user timing shape.
        self._dummy_hash = (
            f"scrypt$n={self.config.scrypt_n},r={SCRYPT_R},p={SCRYPT_P}$"
            f"{_b64encode(bytes(SALT_BYTES))}${_b64encode(bytes(SCRYPT_DKLEN))}"
        )

    # -- plumbing ----------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "AuthService":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _now(self) -> float:
        return float(self.config.now_fn())

    def now(self) -> float:
        """Current time on the same clock that stamps session
        ``created_at`` (Audit16 auth L2 cutoff for logout-all)."""
        return self._now()

    @staticmethod
    def _is_locked_error(exc: BaseException) -> bool:
        if not isinstance(exc, sqlite3.OperationalError):
            return False
        msg = str(exc).lower()
        return "locked" in msg or "busy" in msg

    def _begin_immediate(self, conn=None, *,
                         deadline_seconds: float = 30.0) -> None:
        """Audit20 auth M1: BEGIN IMMEDIATE that a brief cross-
        instance writer cannot make fail. Each attempt waits out
        the connection busy_timeout; a locked/busy refusal is
        retried with backoff until the deadline, then raised as
        typed ServerBusy (503, retryable) -- never a raw
        OperationalError 500, and (for the eviction acts that use
        this) never a silently un-evicted session reported as a
        server error. Non-contention errors (e.g. a leaked
        transaction on this connection: "cannot start a
        transaction within a transaction") are NOT retried: they
        propagate at once so the caller's rollback clears the
        leak (Audit15 auth M1 semantics preserved). Caller holds
        _lock for the service connection."""
        db = conn or self._conn
        deadline = time.monotonic() + max(0.0, deadline_seconds)
        delay = 0.05
        while True:
            try:
                db.execute("BEGIN IMMEDIATE")
                return
            except sqlite3.OperationalError as exc:
                if not self._is_locked_error(exc):
                    raise
                if db.in_transaction:
                    db.rollback()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ServerBusy(2) from None
                time.sleep(min(delay, remaining))
                delay = min(delay * 2, 0.5)

    def _revoke_api_keys_locked(self, user_id: int, hook,
                                now: float) -> None:
        """Audit20 auth M2: revoke the user's API keys INSIDE the
        credential act's BEGIN IMMEDIATE (api_keys lives in this
        same DB file in the real deployment), so the act and the
        key eviction commit or roll back together -- a locked or
        crashed second step can no longer leave the password
        changed / account deactivated with keys still live, and
        reactivation can never revive them. ``hook`` (HTTP layer:
        ApiKeyService.revoke_all_for_owner_on_conn, for the count
        + per-key audit) runs on this connection inside the
        transaction; without a hook the update is done directly
        here, so library callers get the same atomicity. A
        database with no api_keys table (auth-only library use)
        has no keys to revoke; a present-but-poisoned table
        raises and the whole act rolls back (fail closed).
        Caller holds _lock and owns the transaction."""
        if hook is not None:
            hook(self._conn)
            return
        has_keys = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table'"
            " AND name = 'api_keys'").fetchone()
        if has_keys is None:
            return
        self._conn.execute(
            "UPDATE api_keys SET revoked_at = ?"
            " WHERE owner_id = ? AND revoked_at IS NULL",
            (now, str(user_id)))

    @staticmethod
    def _check_key_eviction_hook(hook) -> None:
        if hook is not None and not callable(hook):
            raise AuthError("key eviction hook sahi nahi hai.")

    @staticmethod
    def _public_user(row: sqlite3.Row) -> dict:
        # password_hash is never exposed outside this module.
        return {
            "id": row["id"],
            "email": row["email"],
            "role": row["role"],
            "is_active": bool(row["is_active"]),
            "created_at": row["created_at"],
        }

    @contextlib.contextmanager
    def _scrypt_slot(self):
        """One bounded scrypt operation (Task 59).

        Queues up to scrypt_queue_timeout_seconds for a slot; on timeout
        raises ServerBusy instead of allocating ~32 MiB the machine may
        not have. The wait is identical whatever the identifier, so the
        refusal leaks nothing about account existence.
        """
        acquired = self._scrypt_semaphore.acquire(
            timeout=self.config.scrypt_queue_timeout_seconds)
        if not acquired:
            with self._scrypt_stats_lock:
                self._scrypt_busy_rejections += 1
            raise ServerBusy()
        with self._scrypt_stats_lock:
            self._scrypt_active += 1
            self._scrypt_peak = max(self._scrypt_peak, self._scrypt_active)
        try:
            yield
        finally:
            with self._scrypt_stats_lock:
                self._scrypt_active -= 1
            self._scrypt_semaphore.release()

    def scrypt_stats(self) -> dict:
        """Concurrency/memory shape of password operations (Task 59)."""
        approx_per_op = 128 * self.config.scrypt_n * SCRYPT_R * SCRYPT_P
        with self._scrypt_stats_lock:
            return {
                "max_concurrent": self.config.scrypt_max_concurrent,
                "active": self._scrypt_active,
                "peak": self._scrypt_peak,
                "busy_rejections": self._scrypt_busy_rejections,
                "approx_bytes_per_op": approx_per_op,
                "approx_peak_bytes": approx_per_op
                * self.config.scrypt_max_concurrent,
            }

    def _hash(self, password: str) -> str:
        with self._scrypt_slot():
            return hash_password(password, n=self.config.scrypt_n)

    def _verify(self, password: str, stored: str,
                _match_out=None) -> bool:
        """Semaphore-bounded verify. Audit21 auth L3: when
        ``_match_out`` (a list) is given, the match kind
        ("nfc"/"legacy"/None, see _verify_password_match) is
        appended for authenticate()'s rehash decision -- through
        this same seam, so phase-2 pause/interleave shapes that
        wrap _verify still wrap the whole verify."""
        # Merge v76 fix: go through the module-level
        # verify_password seam (tests/operators wrap it to pause
        # or count scrypt); calling _verify_password_match
        # directly bypassed that seam.
        with self._scrypt_slot():
            return verify_password(
                password, stored,
                allow_weak_params=self.config.allow_test_scrypt_params,
                _match_out=_match_out)

    def _verify_match(self, password: str, stored: str):
        """Audit21 auth L3: which spelling matched, via _verify."""
        out: list = []
        self._verify(password, stored, _match_out=out)
        return out[0] if out else None

    # -- first-admin setup (no default credentials, ever) ------------------

    def needs_first_admin_setup(self) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM users WHERE role = 'admin'"
            ).fetchone()
            return row["c"] == 0

    def has_strong_admin(self) -> bool:
        """True iff an active admin whose password met the strong policy
        at set time exists. This -- not any config flag -- is what the
        public-bind gate checks (Task 24 audit H2/M6)."""
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM users WHERE role = 'admin'"
                " AND is_active = 1 AND password_strong = 1"
            ).fetchone()
            return row["c"] > 0

    def issue_first_admin_setup_token(self) -> str:
        """Generate the one-time setup token. Show it once, locally only.

        Re-issuing replaces any previous unused token (lost-token path is
        local access to the machine, which already wins — task05 3.2).
        """
        with self._lock:
            self._begin_immediate()
            try:
                return self._issue_setup_token_locked()
            except BaseException:
                self._conn.rollback()
                raise

    def _issue_setup_token_locked(self) -> str:
        if not self.needs_first_admin_setup():
            raise SetupAlreadyComplete(
                "Admin pehle se bana hai; setup band hai."
            )
        token = secrets.token_urlsafe(SETUP_TOKEN_BYTES)
        now = self._now()
        self._conn.execute("DELETE FROM setup_tokens WHERE used_at IS NULL")
        self._conn.execute(
            "INSERT INTO setup_tokens (token_hash, created_at, expires_at)"
            " VALUES (?, ?, ?)",
            (_token_hash(token), now, now + self.config.setup_token_ttl_seconds),
        )
        self._conn.commit()
        return token

    def create_first_admin(self, email: str, password: str,
                           setup_token: str) -> dict:
        """Create the first admin. Requires a valid one-time setup token."""
        # Audit2 Low 5: token BEFORE email/password policy, so an
        # unauthenticated caller gets no policy oracle and cannot force
        # scrypt. Hash outside the lock (Task 59 semaphore); final
        # claim is one BEGIN IMMEDIATE transaction (Low 4) so two
        # AuthService instances on one DB cannot both spend the token.
        with self._lock:
            token_hash = self._check_setup_token_locked(setup_token)
        email = _normalize_email(email)
        problems = check_password_policy(password, email) \
            + check_strong_password(password)
        if problems:
            raise PasswordPolicyError(problems)
        password_hash = self._hash(password)
        with self._lock:
            self._begin_immediate()
            try:
                if self._check_setup_token_locked(setup_token) != token_hash:
                    raise InvalidCredentials(
                        "Setup token galat ya expire ho gaya hai.")
                now = self._now()
                user = self._insert_user(
                    email, password, role="admin", now=now,
                    password_hash=password_hash)
                cursor = self._conn.execute(
                    "UPDATE setup_tokens SET used_at = ?"
                    " WHERE token_hash = ? AND used_at IS NULL",
                    (now, token_hash),
                )
                if cursor.rowcount != 1:
                    raise InvalidCredentials(
                        "Setup token galat ya expire ho gaya hai.")
                self._conn.commit()
                return user
            except BaseException:
                self._conn.rollback()
                raise

    def setup_token_valid(self, setup_token: str) -> bool:
        """Peek (never consumes): lets the HTTP layer spend the signup
        rate budget only on attempts carrying the real token, so junk
        POSTs cannot lock the owner out of setup (Audit2 Low 5)."""
        with self._lock:
            try:
                self._check_setup_token_locked(setup_token)
            except AuthError:
                return False
            return True

    def first_admin_setup_problems(self, email: str,
                                   password: str) -> list[str]:
        """Audit12 L1: the email/policy problems create_first_admin
        would raise, WITHOUT touching the setup token or hashing.
        The HTTP layer calls this only after setup_token_valid() and
        spends the scarce signup bucket only when this is empty, so
        weak-password typos with the real token cannot burn the
        5/hour budget and lock setup past the token's own TTL. Junk
        tokens never reach this (no policy oracle for them)."""
        try:
            normalized = _normalize_email(email)
        except AuthError as exc:
            return [str(exc)]
        return check_password_policy(password, normalized) \
            + check_strong_password(password)

    def _check_setup_token_locked(self, setup_token: str) -> str:
        """Validate setup state; caller holds _lock. Returns token hash."""
        if not self.needs_first_admin_setup():
            raise SetupAlreadyComplete(
                "Admin pehle se bana hai; setup band hai."
            )
        if not isinstance(setup_token, str) or not setup_token:
            raise InvalidCredentials("Setup token galat ya expire ho gaya hai.")
        row = self._conn.execute(
            "SELECT token_hash, expires_at, used_at FROM setup_tokens"
            " WHERE token_hash = ?",
            (_token_hash(setup_token),),
        ).fetchone()
        if (row is None or row["used_at"] is not None
                or row["expires_at"] <= self._now()):
            raise InvalidCredentials("Setup token galat ya expire ho gaya hai.")
        # Constant-time confirmation of the stored hash match.
        if not hmac.compare_digest(row["token_hash"], _token_hash(setup_token)):
            raise InvalidCredentials("Setup token galat ya expire ho gaya hai.")
        return row["token_hash"]

    # -- user management ----------------------------------------------------

    def _insert_user(self, email: str, password: str, role: str,
                     now: float,
                     password_hash: Optional[str] = None) -> dict:
        try:
            cursor = self._conn.execute(
                "INSERT INTO users (email, password_hash, role, is_active,"
                " password_strong, created_at, updated_at)"
                " VALUES (?, ?, ?, 1, ?, ?, ?)",
                (email, password_hash or self._hash(password), role,
                 0 if check_strong_password(password) else 1, now, now),
            )
        except sqlite3.IntegrityError:
            # Audit15 auth M1: roll back before converting -- the
            # failed INSERT opened an implicit write transaction;
            # leaving it open held the DB write lock against every
            # other connection and made the next BEGIN IMMEDIATE
            # (login / step-up admission) fail raw (500) until some
            # later committing auth write happened to clear it.
            self._conn.rollback()
            raise UserAlreadyExists("Is email se account pehle se hai.") from None
        # Audit7 L6: failures against a not-yet-created email record
        # throttle rows (enumeration resistance); creating the
        # account must clear the account-scoped lock or an attacker
        # pre-locks a known incoming email. Pure-IP rows stay.
        acct_hash = hashlib.sha256(
            f"acct:{email}".encode("utf-8")).hexdigest()
        self._conn.execute(
            "DELETE FROM login_throttle WHERE key_hash = ?",
            (acct_hash,))
        row = self._conn.execute(
            "SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)
        ).fetchone()
        return self._public_user(row)

    def _session_state_locked(self, user_id: int, token: object,
                              now: float, role: str,
                              conn=None) -> str:
        """Audit18 auth M2: classify a named session on the CURRENT
        rows. Caller holds _lock and a BEGIN IMMEDIATE transaction, so
        a cross-instance eviction (logout-all / deactivation /
        password change, which DELETE the session row) either
        committed first -- ``absent`` here -- or waits behind this
        transaction and then evicts whatever the act left. Returns
        ``live`` / ``expired`` (row present, idle/absolute past) /
        ``absent`` (revoked, evicted, another user's, malformed)."""
        if not isinstance(token, str) or not token \
                or not _valid_user_id(user_id):
            return "absent"
        row = (conn or self._conn).execute(
            "SELECT created_at, expires_at, last_seen_at FROM sessions"
            " WHERE token_hash = ? AND user_id = ?",
            (_token_hash(token), user_id)).fetchone()
        if row is None:
            return "absent"
        # Audit6 L5: idle expiry counts too, judged on the fresh
        # role's policy exactly as validate_session judges it. A
        # poisoned non-numeric expiry is expired, never a TypeError.
        if isinstance(row["expires_at"], (int, float)) \
                and not isinstance(row["expires_at"], bool) \
                and row["expires_at"] > now \
                and self.config.session_policy(
                    role).evaluate(created_at=row["created_at"],
                               last_seen_at=row["last_seen_at"],
                               now=now).valid:
            return "live"
        return "expired"

    def _recheck_actor_locked(self, actor_user_id: int, *,
                              actor_session_token: object = None,
                              actor_password_hash: object = None,
                              require_admin: bool = True,
                              conn=None,
                              actor_key_id: object = None,
                              expected_role: object = None) -> None:
        """Audit18 auth M2 + Audit19 auth M1/M2: revalidate the
        ACTING user inside the act's BEGIN IMMEDIATE (caller holds
        that transaction, on ``conn`` -- this service's connection
        by default, or the act store's own connection when the act
        writes through another service sharing this DB file):
        still exists, still active, still admin where required, the
        password hash the step-up proved is still current (proof
        freshness: a password change since the proof refuses), the
        named acting session is still live, and the named acting
        API key is still live (not revoked/expired, still owned by
        the actor). Any mismatch raises ActorEvicted and the act
        acts on nothing -- an actor evicted on another instance
        during the proof/body-read window cannot act on stale
        proof, and an eviction arriving later waits behind this
        transaction and then revokes whatever the act left."""
        db = conn or self._conn
        row = None
        if _valid_user_id(actor_user_id):
            row = db.execute(
                "SELECT role, is_active, password_hash FROM users"
                " WHERE id = ?", (actor_user_id,)).fetchone()
        if row is None or not row["is_active"] \
                or (expected_role is not None
                    and row["role"] != expected_role) \
                or (require_admin and row["role"] != "admin") \
                or (actor_password_hash is not None
                    and row["password_hash"] != actor_password_hash) \
                or (actor_session_token is not None
                    and self._session_state_locked(
                        actor_user_id, actor_session_token,
                        self._now(), row["role"], conn=db) != "live"):
            raise ActorEvicted()
        if actor_key_id is not None:
            # The key table lives in this same DB file in the real
            # deployment; a named key with no table/row is dead.
            key = None
            if isinstance(actor_key_id, str) and actor_key_id:
                try:
                    key = db.execute(
                        "SELECT owner_id, revoked_at, expires_at"
                        " FROM api_keys WHERE id = ?",
                        (actor_key_id,)).fetchone()
                except sqlite3.Error:
                    key = None
            now = self._now()
            if key is None or str(key["owner_id"]) != str(actor_user_id) \
                    or key["revoked_at"] is not None \
                    or (key["expires_at"] is not None
                        and not (isinstance(key["expires_at"],
                                            (int, float))
                                 and not isinstance(
                                     key["expires_at"], bool)
                                 and key["expires_at"] > now)):
                raise ActorEvicted()

    def recheck_actor_on_conn(self, conn, actor_user_id: int, *,
                              actor_session_token: object = None,
                              actor_password_hash: object = None,
                              require_admin: bool = False,
                              actor_key_id: object = None) -> None:
        """Audit19 auth M1/M2: _recheck_actor_locked on the ACT
        store's connection. The caller must already hold a
        BEGIN IMMEDIATE write transaction on ``conn`` (the same
        transaction that will perform the act's write), so the
        recheck and the write serialise together against an
        eviction committed by any other instance/process sharing
        the DB file. Raises ActorEvicted on any mismatch."""
        self._recheck_actor_locked(
            actor_user_id, actor_session_token=actor_session_token,
            actor_password_hash=actor_password_hash,
            require_admin=require_admin, conn=conn,
            actor_key_id=actor_key_id)

    def revalidate_actor(self, actor_user_id: int, *,
                         actor_session_token=None,
                         actor_password_hash=None,
                         require_admin: bool = False,
                         actor_key_id=None) -> dict:
        """Audit20 auth M1: fresh actor recheck WITHOUT the write
        lock, for chunked sends / long acts that must not hold
        actor_write_guard across client-paced or network time
        (holding it made cross-instance eviction fail locked).
        The same judgements as _recheck_actor_locked (exists,
        active, admin where required, proved password hash still
        current, named session/key still live) are read from one
        consistent snapshot -- a deferred read transaction on a
        dedicated connection, which in WAL never blocks a writer
        -- so an eviction committed by any instance before this
        check refuses (ActorEvicted), and one committing after
        it is caught by the next chunk's check. Returns the
        fresh public user row. This is a disclosure gate, not
        act serialisation: brief acts that must serialise with
        eviction still use actor_write_guard / the act's own
        BEGIN IMMEDIATE."""
        if self.db_path == ":memory:":
            with self._lock:
                self._recheck_actor_locked(
                    actor_user_id,
                    actor_session_token=actor_session_token,
                    actor_password_hash=actor_password_hash,
                    require_admin=require_admin,
                    actor_key_id=actor_key_id)
                row = self._conn.execute(
                    "SELECT * FROM users WHERE id = ?",
                    (actor_user_id,)).fetchone()
                return self._public_user(row)
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("BEGIN")
            try:
                self._recheck_actor_locked(
                    actor_user_id,
                    actor_session_token=actor_session_token,
                    actor_password_hash=actor_password_hash,
                    require_admin=require_admin, conn=conn,
                    actor_key_id=actor_key_id)
                row = conn.execute(
                    "SELECT * FROM users WHERE id = ?",
                    (actor_user_id,)).fetchone()
                return self._public_user(row)
            finally:
                if conn.in_transaction:
                    conn.rollback()
        finally:
            conn.close()

    def recheck_actor_read(self, actor_user_id: int, *,
                           actor_session_token: str | None = None,
                           actor_key_id: object = None,
                           require_admin: bool = False,
                           expected_role: object = None) -> None:
        """Audit20 auth L1: read-only post-computation revalidation
        for a plain GET disclosure. Same fresh-row judgement as
        _recheck_actor_locked (active, admin where required, role
        unchanged since the request authenticated, session/key
        still live) but takes no write transaction and writes
        nothing -- in particular no session last_seen touch, so it
        is safe inside an actor_write_guard another connection
        holds and never blocks eviction. Raises ActorEvicted."""
        with self._lock:
            self._recheck_actor_locked(
                actor_user_id,
                actor_session_token=actor_session_token,
                require_admin=require_admin,
                actor_key_id=actor_key_id,
                expected_role=expected_role)

    @contextlib.contextmanager
    def actor_write_guard(self, actor_user_id: int, *,
                          actor_session_token: object = None,
                          actor_password_hash: object = None,
                          require_admin: bool = False,
                          actor_key_id: object = None):
        """Audit19 auth M1/M2: cross-instance guard for BRIEF acts
        whose writes land OUTSIDE this DB (webhooks.db, jobs.db,
        files). Audit20 auth M1: never hold this across a socket
        send or other client-paced / network / long act -- that
        blocked cross-instance eviction past busy_timeout and
        the eviction failed locked with the stolen session still
        live. Long disclosures use revalidate_actor per bounded
        chunk instead; long acts revalidate before/after and
        undo or refuse disclosure. Holds a BEGIN IMMEDIATE
        write transaction on the auth DB -- on a dedicated
        connection, so this service's lock/connection stay free
        for reads -- across the whole act, after rechecking the
        actor on fresh rows inside it. An eviction (session/key
        revocation, deactivation, password change: all writes to
        this DB) therefore either committed before the guard was
        taken (the recheck refuses, ActorEvicted, nothing acts)
        or waits behind the guard (busy_timeout) and then evicts
        whatever the act left. The act itself must not write to
        this DB through another connection while the guard is
        held (it would wait on its own guard); main-DB acts use
        recheck_actor_on_conn inside their own transaction
        instead. No writes are made on the guard connection;
        commit on exit simply releases the write lock."""
        if self.db_path == ":memory:":
            # Library/test shape: one connection is the whole DB.
            with self._lock:
                self._begin_immediate()
                try:
                    self._recheck_actor_locked(
                        actor_user_id,
                        actor_session_token=actor_session_token,
                        actor_password_hash=actor_password_hash,
                        require_admin=require_admin,
                        actor_key_id=actor_key_id)
                    yield
                except BaseException:
                    if self._conn.in_transaction:
                        self._conn.rollback()
                    raise
                else:
                    self._conn.commit()
            return
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 5000")
            # Audit20 auth M1: contention with a brief eviction /
            # guard act retries, then typed ServerBusy -- never a
            # raw locked 500.
            self._begin_immediate(conn, deadline_seconds=15.0)
            try:
                self._recheck_actor_locked(
                    actor_user_id,
                    actor_session_token=actor_session_token,
                    actor_password_hash=actor_password_hash,
                    require_admin=require_admin, conn=conn,
                    actor_key_id=actor_key_id)
                yield
            except BaseException:
                if conn.in_transaction:
                    conn.rollback()
                raise
            else:
                conn.commit()
        finally:
            conn.close()

    def create_user(self, email: str, password: str, role: str = "user",
                    *, actor_user_id: Optional[int] = None,
                    actor_session_token: Optional[str] = None,
                    actor_password_hash: Optional[str] = None) -> dict:
        """Create a user. Caller (HTTP layer) must authorise this action;
        public signup is off by default per task05 section 3.7.

        Audit18 auth M2: when the caller names the acting admin
        (the HTTP user-create route always does: id + session token
        + the password hash its step-up proved), that actor is
        rechecked inside the insert's BEGIN IMMEDIATE -- see
        _recheck_actor_locked. Library callers naming no actor keep
        the caller-authorises contract above."""
        if role not in ("admin", "user"):
            raise AuthError("Role sahi nahi hai.")
        if actor_user_id is None and (actor_session_token is not None
                                      or actor_password_hash is not None):
            # A proof fragment without its actor proves nothing.
            raise StepUpFailed()
        email = _normalize_email(email)
        problems = check_password_policy(password, email)
        if role == "admin":
            problems += check_strong_password(password)
        if problems:
            raise PasswordPolicyError(problems)
        # Hash outside the lock (Task 59 semaphore queue must not stall
        # session validation); the actor recheck below is what makes
        # this hash window safe against cross-instance eviction.
        password_hash = self._hash(password)
        with self._lock:
            try:
                self._begin_immediate()
                if actor_user_id is not None:
                    self._recheck_actor_locked(
                        actor_user_id,
                        actor_session_token=actor_session_token,
                        actor_password_hash=actor_password_hash)
                user = self._insert_user(email, password, role=role,
                                         now=self._now(),
                                         password_hash=password_hash)
                self._conn.commit()
            except BaseException:
                # Audit15 auth M1: no path out of create_user may
                # leak an open write transaction (duplicate email
                # above all -- see _insert_user, whose own rollback
                # already ended this transaction; this one is then
                # a no-op).
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            return user

    def get_user(self, user_id: int) -> Optional[dict]:
        if not _valid_user_id(user_id):  # Audit15 L1: 404, never 500
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return self._public_user(row) if row else None

    def list_users(self) -> list[dict]:
        """All users (public shape only). Caller must authorise (admin)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM users ORDER BY id").fetchall()
            return [self._public_user(r) for r in rows]

    def count_active_admins(self) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM users"
                " WHERE role = 'admin' AND is_active = 1").fetchone()[0]

    def set_user_active(self, user_id: int, active: bool, *,
                        key_eviction_hook=None,
                        actor_user_id: Optional[int] = None,
                        actor_session_token: object = None,
                        actor_password_hash: object = None
                        ) -> Optional[dict]:
        """Deactivating a user also revokes all of their sessions.

        Returns the updated public user, or None if no such user.
        Audit20 auth M2: API keys are revoked in this same
        transaction on deactivation (see _revoke_api_keys_locked;
        key_eviction_hook is the HTTP layer's count/audit form),
        and again on an inactive-to-active transition, so keys
        that somehow survived a pre-fix half-applied deactivation
        are killed by reactivation instead of revived by it.
        Activating an already-active user revokes nothing.
        Reactivation never revives sessions (deleted, not
        suspended).

        Audit19 auth M1: when the caller names the acting admin
        (the HTTP deactivate/activate route always does: id +
        session token + the password hash its step-up proved), that
        actor is rechecked inside this act's BEGIN IMMEDIATE, so an
        admin evicted cross-instance after proving cannot lock a
        user out or revive one on stale proof. Audit19 auth L1:
        the last-admin guard is judged in the same transaction --
        two instances deactivating the last two admins cannot both
        pass a stale count and leave zero active admins
        (LastAdminRefused). Library callers naming no actor keep
        the caller-authorises contract, but the last-admin guard
        still applies to deactivation."""
        self._check_key_eviction_hook(key_eviction_hook)
        if not _valid_user_id(user_id):  # Audit15 L1
            return None
        if actor_user_id is None and (actor_session_token is not None
                                      or actor_password_hash is not None):
            raise ActorEvicted()
        with self._lock:
            # Audit19 auth L1 + M1: judge-and-deactivate in ONE
            # BEGIN IMMEDIATE (joining a caller's transaction keeps
            # the same atomicity when it is BEGIN IMMEDIATE), with
            # the named actor rechecked first so an evicted actor
            # gets ActorEvicted, not the last-admin refusal. Two
            # instances cannot each judge count=2 and deactivate
            # both admins, leaving zero active admins.
            own_txn = not self._conn.in_transaction
            if own_txn:
                self._begin_immediate()
            try:
                if actor_user_id is not None:
                    self._recheck_actor_locked(
                        actor_user_id,
                        actor_session_token=actor_session_token,
                        actor_password_hash=actor_password_hash)
                target = self._conn.execute(
                    "SELECT role, is_active FROM users WHERE id = ?",
                    (user_id,)).fetchone()
                if target is None:
                    if own_txn:
                        self._conn.rollback()
                    return None
                if not active and target["role"] == "admin" \
                        and target["is_active"]:
                    count = self._conn.execute(
                        "SELECT COUNT(*) FROM users"
                        " WHERE role = 'admin'"
                        " AND is_active = 1").fetchone()[0]
                    if count <= 1:
                        raise LastAdminError(
                            "Cannot deactivate the last active admin.")
                was_active = bool(target["is_active"])
                cursor = self._conn.execute(
                    "UPDATE users SET is_active = ?, updated_at = ?"
                    " WHERE id = ?",
                    (1 if active else 0, self._now(), user_id),
                )
                if cursor.rowcount == 0:
                    if own_txn:
                        self._conn.rollback()
                    return None
                if not active:
                    self._conn.execute(
                        "DELETE FROM sessions WHERE user_id = ?",
                        (user_id,))
                    # Pending second-step challenges die too (Task 92);
                    # the ACTIVE MFA enrolment itself stays, so
                    # reactivation does not silently downgrade the
                    # account. Audit12 L4: a PENDING enrolment dies --
                    # its secret was shown to whoever began it, and
                    # deactivate/reactivate must not keep that
                    # standing activation path alive.
                    self._conn.execute(
                        "DELETE FROM mfa_challenges WHERE user_id = ?",
                        (user_id,))
                    self._conn.execute(
                        "DELETE FROM mfa_totp WHERE user_id = ?"
                        " AND status = 'pending'", (user_id,))
                if not active or not was_active:
                    # Audit20 auth M2 (see docstring): deactivation
                    # and reactivation both kill the user's keys
                    # in this transaction; already-active is a
                    # no-op and revokes nothing.
                    self._revoke_api_keys_locked(
                        user_id, key_eviction_hook, self._now())
                if own_txn:
                    self._conn.commit()
            except BaseException:
                if own_txn and self._conn.in_transaction:
                    self._conn.rollback()
                raise
            row = self._conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._public_user(row)

    def change_password(self, user_id: int, current_password: str,
                        new_password: str,
                        keep_session_token: Optional[str] = None,
                        ip: str = "", user_agent: str = "",
                        key_eviction_hook=None
                        ) -> Optional[str]:
        """Change password; evict every session, rotate the kept one.

        Task 50: both scrypt operations (verify current, hash new) run
        outside the auth lock so one change cannot stall everyone else;
        the update is a compare-and-swap on the verified hash, so a
        password changed concurrently wins and this call fails instead
        of overwriting it on stale proof.

        Audit2 M2: ALL sessions are deleted, including the caller's.
        If ``keep_session_token`` was a live session of this user, a
        fresh replacement token is minted and returned (the old token
        is dead, so a stolen copy of it does not survive the change);
        otherwise None is returned and the user logs in fresh.
        Audit20 auth M2: the user's API keys are revoked in this
        same transaction (key_eviction_hook is the HTTP layer's
        count/audit form); the change cannot land with keys live.

        Audit18 auth M2: hash + is_active + the named session are
        rechecked inside the act's BEGIN IMMEDIATE (see below),
        so a cross-instance eviction during the hash window
        refuses the change; a named session already revoked
        refuses too, instead of merely suppressing rotation.
        """
        self._check_key_eviction_hook(key_eviction_hook)
        # Audit9 M2: current-password proof draws on the same
        # per-account step-up failure budget as every other
        # in-session password proof.
        snapshot = self._verify_user_password(
            user_id, current_password, ip=ip)
        # Audit14 L2: new == current is not a change. Accepting it
        # revoked every session/API key while the (possibly
        # compromised) password itself stayed valid. Refuse before
        # any hashing/update, so nothing is revoked on refusal.
        # NFC-compare: hashing NFCs, so an NFD respelling of the
        # same password is the same password.
        if isinstance(new_password, str) and isinstance(
                current_password, str) and \
                _nfc(new_password) == _nfc(current_password):
            raise PasswordPolicyError(
                ["Naya password purane password se alag rakho; "
                 "wahi password dobara mat rakho."])
        problems = check_password_policy(new_password, snapshot["email"])
        if problems:
            raise PasswordPolicyError(problems)
        if snapshot["role"] == "admin":
            strong_problems = check_strong_password(new_password)
            if strong_problems:
                raise PasswordPolicyError(strong_problems)
        new_hash = self._hash(new_password)  # scrypt, outside the lock
        with self._lock:
            # Audit18 auth M2: the whole act runs in ONE BEGIN
            # IMMEDIATE, rechecking on fresh rows what the proof
            # snapshot claimed -- password hash unchanged, account
            # still active, and (where a session is named) that
            # session not evicted. A deactivation / logout-all /
            # password change on another instance during the hash
            # window above therefore refuses the change instead of
            # committing an attacker-chosen password after eviction;
            # an eviction arriving later waits behind this
            # transaction and then revokes the rotated session too.
            try:
                self._begin_immediate()
                now = self._now()
                fresh = self._conn.execute(
                    "SELECT email, role, is_active, password_hash"
                    " FROM users WHERE id = ?", (user_id,)).fetchone()
                if fresh is None or not fresh["is_active"] \
                        or fresh["password_hash"] \
                        != snapshot["password_hash"]:
                    raise InvalidCredentials()
                # Was the kept token a live session of this user?
                # Only then mint its replacement. A named token
                # whose row is GONE was revoked/evicted after the
                # proof (logout-all deletes rows): refuse the whole
                # change, never merely suppress rotation. A row
                # present but idle/absolute-expired is not an
                # eviction -- the password proof stands, the change
                # proceeds, and no fresh session is minted (Audit6
                # L5, unchanged).
                rotate = False
                if keep_session_token:
                    state = self._session_state_locked(
                        user_id, keep_session_token, now, fresh["role"])
                    if state == "absent":
                        raise InvalidCredentials()
                    rotate = state == "live"
                cursor = self._conn.execute(
                    "UPDATE users SET password_hash = ?,"
                    " password_strong = ?, updated_at = ?"
                    " WHERE id = ? AND password_hash = ?"
                    " AND is_active = 1",
                    (new_hash,
                     0 if check_strong_password(new_password) else 1,
                     now, user_id, snapshot["password_hash"]),
                )
                if cursor.rowcount == 0:
                    raise InvalidCredentials()
                self._conn.execute(
                    "DELETE FROM sessions WHERE user_id = ?", (user_id,))
                # Task 92: challenges minted on the old password die
                # with it. The ACTIVE MFA enrolment survives a
                # password change; Audit12 L4: a PENDING enrolment
                # does not -- it was begun under the old credential,
                # and confirming it with the new password would
                # activate a secret shown to whoever held the old one.
                self._conn.execute(
                    "DELETE FROM mfa_challenges WHERE user_id = ?",
                    (user_id,))
                self._conn.execute(
                    "DELETE FROM mfa_totp WHERE user_id = ?"
                    " AND status = 'pending'", (user_id,))
                # Audit22 auth M1: the MFA code-gate lockout
                # (attempts + attempts_locked_until on the ACTIVE
                # enrolment) is deliberately NOT cleared here, in
                # session or otherwise. Audit21 auth M2 cleared it
                # for a live kept session, but password + stolen
                # session is exactly who MFA step-up exists to
                # throttle: alternating passwords in-session reset
                # the 5-guess budget every cycle, so TOTP guessing
                # at disable/regenerate/login was uncapped. The
                # owner is not locked out by keeping the lock:
                # a valid recovery code works during the lockout
                # (see _mfa_code_gate_locked, Audit21 M2 escape
                # path) and clears it on use, and the lock itself
                # expires on schedule. Only a correct MFA/recovery
                # code or expiry may reset this budget -- never a
                # password change alone.
                # Audit19 auth L4: the compromise response resets
                # the guessing budget judged against the OLD
                # password. Clear every account-scoped throttle
                # row (account, every IP+account row via its
                # account tag, the shared login/step-up row) in
                # this same transaction, so pre-change failures
                # cannot lock the correct NEW password out. The
                # pure-IP row is untagged and stays, exactly as
                # on login success, so one password change cannot
                # launder a credential-stuffing run from that IP
                # against other accounts; other accounts' rows
                # carry a different tag and are untouched.
                acct_hash = self._throttle_keys(
                    fresh["email"], ip or "")[0][0]
                self._conn.execute(
                    "DELETE FROM login_throttle"
                    " WHERE account_key_hash = ? OR key_hash IN (?, ?)",
                    (acct_hash, acct_hash,
                     self._stepup_key(user_id)))
                # Audit9 L4 (same race class): mint the rotated
                # session inside this transaction, not after commit,
                # so an eviction landing in between cannot be
                # outlived by the replacement session.
                token = None
                if rotate:
                    token = self._insert_session_locked(
                        user_id, ip=ip, user_agent=user_agent)
                # Audit20 auth M2: keys die in this transaction.
                self._revoke_api_keys_locked(
                    user_id, key_eviction_hook, now)
                self._conn.commit()
                return token
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise

    # -- login throttling ----------------------------------------------------

    def _throttle_keys(self, email: str, ip: str) -> list[tuple[str, int]]:
        """(hashed key, threshold) pairs: account, IP+account, IP."""
        cfg = self.config
        ip = canonical_ip(ip)  # Audit6 L11: one bucket per client
        raw = [
            (f"acct:{email}", cfg.max_failed_attempts_account),
            (f"ipacct:{ip}:{email}", cfg.max_failed_attempts),
            (f"ip:{ip}", cfg.max_failed_attempts_per_ip),
        ]
        # Audit12 L9: surrogatepass so a lone-surrogate identifier
        # hashes to a bucket instead of crashing the throttle.
        return [(hashlib.sha256(
            k.encode("utf-8", "surrogatepass")).hexdigest(), t)
            for k, t in raw]

    def _login_keys(self, email: str,
                    ip: str) -> list[tuple[str, int]]:
        """Login throttle keys plus, for a known account, the shared
        login/step-up guessing key (Audit19 auth L3).

        The step-up budget used to be a parallel counter: 10 wrong
        step-up proofs plus 10 wrong logins from one IP gave 20
        guesses against a 10 IP+account budget. Login ADMISSION
        and success CLEARING now include the same ``stepup:`` row
        the in-session proof uses (threshold
        ``max_failed_attempts``), and step-up failures record on
        the account and (where the caller supplies it) the
        IP+account keys too (see _finish_stepup), so both surfaces
        draw on one budget: step-up guesses lock login, and
        same-IP login guesses lock step-up via the IP+account row
        step-up admission judges. Login failures deliberately do
        NOT record on the shared row: an unauthenticated attacker
        burning 10 logins from one IP must not lock the victim's
        step-up / password change / login-from-elsewhere (the
        Audit2 M3 account-threshold design); only a session
        holder's wrong proofs spend the shared row. Unknown /
        malformed identifiers have no account and no shared row;
        their account/IP+account/IP keys are unchanged. Caller
        holds _lock (the user lookup must agree with the
        admission transaction around it)."""
        keys = self._throttle_keys(email, ip)
        try:
            email.encode("utf-8")
        except (UnicodeEncodeError, AttributeError):
            # Audit12 L9 shape: a lone-surrogate / non-text
            # identifier has no account; never crash the bind.
            return keys
        row = self._conn.execute(
            "SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if row is not None:
            keys.append((self._stepup_key(row["id"]),
                         self.config.max_failed_attempts))
        return keys

    def _throttle_window_expired(self, row, threshold: int,
                                 now: float) -> bool:
        """Has this throttle row's failure history decayed away?

        Audit6 L1: a row at/over its threshold that has served a
        lockout is in probe state -- its count (and doubled backoff)
        must survive the plain failure window, or max_lockout is
        unreachable sequentially and a fresh burst gets a full new
        budget. Probe state decays only after a full failure window
        of quiet *past the lock's expiry* (no probe, no failure), so
        an attacker who keeps probing escalates to the cap, while a
        user who simply waits it out eventually starts clean.
        Below-threshold rows keep the plain window rule."""
        cfg = self.config
        if row["locked_until"] > now:
            return False
        if row["failure_count"] >= threshold \
                and row["locked_until"] > 0:
            return now > row["locked_until"] \
                + cfg.failure_window_seconds
        return now - row["first_failure_at"] \
            > cfg.failure_window_seconds

    def _check_throttle(self, email: str, ip: str, now: float) -> None:
        for key_hash, _threshold in self._throttle_keys(email, ip):
            row = self._conn.execute(
                "SELECT locked_until FROM login_throttle WHERE key_hash = ?",
                (key_hash,),
            ).fetchone()
            if row is not None and row["locked_until"] > now:
                raise RateLimited(row["locked_until"] - now)

    def _admit_login(self, email: str, ip: str,
                     now: float) -> list[tuple[str, str]]:
        """Reserve an in-flight login slot (Task 50; Audit2 Low 4).

        Caller must hold _lock and must pass the returned reservations
        to _release_login under the lock when the attempt finishes.
        Reservations live in SQLite under BEGIN IMMEDIATE, so two
        AuthService instances/processes on one DB share one admission
        budget (the old in-memory dict split it). Rows expire after
        180 s so a crashed attempt cannot reserve forever; expired
        rows are pruned inside the admission transaction.

        Raises RateLimited if any throttle key is locked, or if
        recorded failures plus in-flight attempts reach the threshold.
        Audit2 M3: after ``locked_until`` passes exactly one probe
        attempt is admitted (success clears, failure re-locks with
        doubled backoff), so Retry-After is never a lie and one burst
        is not a 10-minute account DoS. Unknown and known accounts
        reserve identically."""
        reservation_id = uuid.uuid4().hex
        try:
            # Audit15 auth M1: BEGIN inside the try, so a BEGIN
            # failure (e.g. a transaction leaked by an earlier bug)
            # rolls that transaction back instead of leaving the
            # write lock held for every later attempt.
            self._begin_immediate()
            # Audit19 auth L3: resolve the shared key inside the
            # admission transaction, so the account lookup and the
            # reservation insert serialise cross-instance.
            keys = self._login_keys(email, ip)
            self._conn.execute(
                "DELETE FROM login_inflight WHERE expires_at <= ?", (now,))
            for key_hash, threshold in keys:
                row = self._conn.execute(
                    "SELECT failure_count, first_failure_at, locked_until"
                    " FROM login_throttle WHERE key_hash = ?",
                    (key_hash,),
                ).fetchone()
                if row is not None and row["locked_until"] > now:
                    raise RateLimited(row["locked_until"] - now)
                failures = 0
                if row is not None and not self._throttle_window_expired(
                        row, threshold, now):
                    failures = row["failure_count"]
                inflight = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM login_inflight"
                    " WHERE key_hash = ? AND expires_at > ?",
                    (key_hash, now)).fetchone()["c"]
                if failures >= threshold:
                    # Audit2 M3: lock expired (checked above) -- admit
                    # exactly one probe; it clears on success or
                    # re-locks with doubled backoff on failure. While
                    # a probe is in flight, refuse cheaply.
                    if inflight >= 1:
                        raise RateLimited(1)
                elif failures + inflight >= threshold:
                    raise RateLimited(1)
            for key_hash, _threshold in keys:
                self._conn.execute(
                    "INSERT INTO login_inflight"
                    " (reservation_id, key_hash, expires_at)"
                    " VALUES (?, ?, ?)",
                    (reservation_id, key_hash, now + 180.0))
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise
        for key_hash, _threshold in keys:
            self._login_inflight[key_hash] = \
                self._login_inflight.get(key_hash, 0) + 1
        return [(reservation_id, key_hash) for key_hash, _ in keys]

    def _release_login(self, reservations: list[tuple[str, str]]) -> None:
        """Drop in-flight reservations. Caller must hold _lock, and
        must record the attempt's outcome before releasing, so
        admission never sees a gap (the DB row still counts until
        this delete commits)."""
        if not reservations:
            return
        reservation_id = reservations[0][0]
        try:
            self._conn.execute(
                "DELETE FROM login_inflight WHERE reservation_id = ?",
                (reservation_id,))
            self._conn.commit()
        except sqlite3.Error:
            self._conn.rollback()
            raise
        for _rid, key_hash in reservations:
            remaining = self._login_inflight.get(key_hash, 0) - 1
            if remaining > 0:
                self._login_inflight[key_hash] = remaining
            else:
                self._login_inflight.pop(key_hash, None)

    def _next_failure_count(self, row, threshold: int) -> int:
        """Audit21 auth L7(b): next throttle count from a stored row,
        poison-safe. A huge stored count (restored/hand-edited DB)
        is capped just past the escalation the backoff can use, and
        a non-integer count fails closed at the threshold -- the
        exponent in _throttle_backoff is capped before any pow, so
        failure_count=100000000 cannot blow up the login path."""
        raw = row["failure_count"]
        if isinstance(raw, bool) or not isinstance(raw, int) \
                or raw < 0:
            return threshold
        return min(raw + 1, threshold + 64)

    def _throttle_backoff(self, count: int, threshold: int) -> float:
        """Exponential lockout, exponent capped BEFORE the pow
        (Audit21 auth L7(b)): base >= 1 and max <= 7 days by config
        validation, so 2**20 already overshoots every legal cap;
        32 is belt-and-braces and keeps the pow trivial."""
        cfg = self.config
        exponent = min(max(count - threshold, 0), 32)
        return min(cfg.base_lockout_seconds * (2 ** exponent),
                   cfg.max_lockout_seconds)

    def _record_login_failure(self, email: str, ip: str, now: float) -> None:
        """Count one failure on every throttle key.

        Audit6 L10: the read-modify-write runs under BEGIN IMMEDIATE
        (the Audit5 M3 pattern), so two AuthService instances on one
        DB cannot lose an increment between SELECT and upsert.
        Audit6 L1: probe-state rows keep escalating (see
        _throttle_window_expired) instead of resetting at the plain
        failure window."""
        cfg = self.config
        own_txn = not self._conn.in_transaction
        if own_txn:
            self._begin_immediate()
        try:
            # Audit19 auth L3: login failures do NOT spend the
            # shared stepup: row (see _login_keys); step-up
            # admission judges this IP+account row instead.
            keys = self._throttle_keys(email, ip)
            acct_hash = keys[0][0]
            for index, (key_hash, threshold) in enumerate(keys):
                row = self._conn.execute(
                    "SELECT failure_count, first_failure_at, locked_until"
                    " FROM login_throttle WHERE key_hash = ?",
                    (key_hash,),
                ).fetchone()
                if row is None or self._throttle_window_expired(
                        row, threshold, now):
                    count, first = 1, now
                else:
                    count = self._next_failure_count(row, threshold)
                    first = row["first_failure_at"]
                locked_until = 0.0
                if count >= threshold:
                    locked_until = now + self._throttle_backoff(
                        count, threshold)
                # Audit19 auth L4: tag account-scoped rows
                # (account / IP+account) with the account
                # hash so a password change can clear them all;
                # the pure-IP row (index 2) stays untagged.
                self._conn.execute(
                    "INSERT INTO login_throttle"
                    " (key_hash, failure_count, first_failure_at,"
                    "  locked_until, updated_at, account_key_hash)"
                    " VALUES (?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT(key_hash) DO UPDATE SET"
                    "  failure_count = excluded.failure_count,"
                    "  first_failure_at = excluded.first_failure_at,"
                    "  locked_until = excluded.locked_until,"
                    "  updated_at = excluded.updated_at,"
                    "  account_key_hash = excluded.account_key_hash",
                    (key_hash, count, first, locked_until, now,
                     None if index == 2 else acct_hash),
                )
            if own_txn:
                self._conn.commit()
        except BaseException:
            if own_txn:
                self._conn.rollback()
            raise

    def _clear_throttle(self, email: str, ip: str) -> None:
        # Success clears the account-scoped keys. The pure-IP key is kept
        # so one valid login cannot launder a credential-stuffing run.
        # Audit16 auth M3: no commit here -- authenticate() phase 3
        # owns the BEGIN IMMEDIATE transaction and commits the clear
        # atomically with the session/challenge mint; committing
        # here would reopen the cross-instance eviction window
        # between the clear and the mint.
        # Audit19 auth L3: a correct login also clears the shared
        # login/step-up row -- the owner just proved the password,
        # so earlier step-up guesses must not lock the next proof.
        keys = self._login_keys(email, ip)
        keys = keys[:2] + keys[3:]
        for key_hash, _threshold in keys:
            self._conn.execute(
                "DELETE FROM login_throttle WHERE key_hash = ?", (key_hash,)
            )

    # -- sessions --------------------------------------------------------------

    def create_session(self, user_id: int, ip: str = "",
                       user_agent: str = "") -> str:
        """Create a session; returns the raw token (shown to client once).

        Audit9 L4: the insert runs under BEGIN IMMEDIATE (or joins the
        caller's transaction), so a concurrent credential eviction
        (password change / MFA reset / deactivation on another
        instance) either commits first -- and the active-user recheck
        below sees it -- or waits and then revokes this session too.
        There is no commit-then-mint window."""
        with self._lock:
            own_txn = not self._conn.in_transaction
            if own_txn:
                self._begin_immediate()
            try:
                token = self._insert_session_locked(
                    user_id, ip=ip, user_agent=user_agent)
            except BaseException:
                if own_txn:
                    self._conn.rollback()
                raise
            if own_txn:
                self._conn.commit()
            return token

    def _insert_session_locked(self, user_id: int, ip: str = "",
                               user_agent: str = "") -> str:
        """Insert one session row. Caller holds _lock AND owns the
        transaction (no commit here), so callers that must mint
        atomically with another write (MFA challenge consumption,
        Audit9 L4) can do both in one BEGIN IMMEDIATE."""
        if not _valid_user_id(user_id):  # Audit15 L1: no such user
            raise InvalidCredentials()
        row = self._conn.execute(
            "SELECT role, is_active FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if row is None or not row["is_active"]:
            raise InvalidCredentials()
        token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
        now = self._now()
        ttl = (self.config.admin_session_ttl_seconds
               if row["role"] == "admin"
               else self.config.session_ttl_seconds)
        # Audit2 M2: cap live sessions per user (oldest evicted),
        # so a stolen password cannot mint unbounded sessions.
        self._conn.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash"
            " NOT IN (SELECT token_hash FROM sessions"
            "          WHERE user_id = ?"
            "          ORDER BY created_at DESC, rowid DESC"
            "          LIMIT ?)",
            (user_id, user_id,
             max(0, self.config.max_sessions_per_user - 1)))
        self._conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at,"
            " expires_at, last_seen_at, ip, user_agent)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (_token_hash(token), user_id, now, now + ttl, now,
             canonical_ip(ip or "")[:64],
             (user_agent or "")[:256]),
        )
        return token

    def validate_session(self, token: str) -> Optional[dict]:
        """Return the session's user, or None if unknown/expired/revoked.

        Audit17 auth M2: after the policy check the session+user row
        is RE-READ, and the fresh row is what returns. A session
        revoked (or a user deactivated / role-changed) on another
        instance while this validate was in flight therefore cannot
        return a user from the pre-revoke snapshot: the re-read sees
        the row gone/inactive and refuses. Steady state stays
        read-only (Task 50): the re-read is one more SELECT, no
        write transaction is taken, and the policy touch semantics
        are unchanged. Contention past busy_timeout on the policy
        touch/delete is a fail-closed None, never a raw
        ``sqlite3.OperationalError``.
        """
        if not isinstance(token, str) or not token:
            return None
        with self._lock:
            try:
                return self._validate_session_locked(token)
            except sqlite3.OperationalError as exc:
                if self._conn.in_transaction:
                    self._conn.rollback()
                msg = str(exc).lower()
                if "locked" in msg or "busy" in msg:
                    return None
                raise

    def _validate_session_locked(self, token: str) -> Optional[dict]:
        """validate_session body; caller holds _lock."""
        row = self._conn.execute(
            "SELECT s.expires_at AS expires_at, u.* FROM sessions s"
            " JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            (_token_hash(token),),
        ).fetchone()
        if row is None:
            return None
        if not row["is_active"]:
            self._conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (_token_hash(token),),
            )
            self._conn.commit()
            return None
        # Task 27 wiring (audit M8): idle + absolute policy, with
        # last_seen_at rewritten at most once per touch throttle
        # instead of on every request. Deletes the row on expiry.
        # Task 50: steady state is read-only -- inside the touch
        # throttle this path performs no UPDATE/DELETE/commit at all
        # (proven by total_changes tests), so authenticated reads
        # are not writes; the lock is held only for SELECTs.
        decision = apply_session_policy(
            self._conn, _token_hash(token),
            self.config.session_policy(row["role"]),
            clock=self._now)
        if decision is None or not decision.valid:
            return None
        # Audit17 auth M2: re-read after the policy check (see
        # validate_session). The policy helper may have touched
        # last_seen_at; a revoke that landed before this re-read
        # (same or another instance) removes the row, and a
        # deactivation flips is_active -- both refuse here instead
        # of returning the snapshot user. The fresh row also means
        # a role change is honoured immediately.
        fresh = self._conn.execute(
            "SELECT s.expires_at AS expires_at, u.* FROM sessions s"
            " JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            (_token_hash(token),),
        ).fetchone()
        if fresh is None:
            return None
        if not fresh["is_active"]:
            self._conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (_token_hash(token),),
            )
            self._conn.commit()
            return None
        return self._public_user(fresh)

    @contextlib.contextmanager
    def _write_or_rollback(self):
        """Audit20 auth L4: a bare DELETE+commit that fails locked
        (another instance holding the write guard past
        busy_timeout) left this connection in an open transaction;
        the next login/step-up admission then failed once with
        'cannot start a transaction within a transaction'. Every
        exit that did not commit rolls back, so the connection is
        always clean for the next caller. Caller-visible errors
        are unchanged."""
        with self._lock:
            try:
                yield
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise

    def revoke_session(self, token: str) -> bool:
        if not isinstance(token, str) or not token:
            return False
        with self._lock:
            # Audit20 auth M1: eviction is never a raw locked 500
            # and never leaks an open transaction into the next
            # login/step-up admission on this instance.
            try:
                self._begin_immediate()
                cursor = self._conn.execute(
                    "DELETE FROM sessions WHERE token_hash = ?",
                    (_token_hash(token),),
                )
                removed = cursor.rowcount > 0
                self._conn.commit()
                return removed
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise

    def revoke_all_sessions(self, user_id: int, *,
                            created_before: float | None = None) -> int:
        """'Sab devices se logout' — delete every session row for a user.

        Audit6 L3: pending MFA challenges die too (as on password
        change / deactivation) -- this is the compromise-response
        path, and a challenge minted before it must not mint a fresh
        session after it. Audit21 auth L2: a PENDING MFA enrolment
        dies too (the secret was shown to whoever began it, the
        Audit12 L4 password-change/deactivation rule) -- it must
        not confirm after a fresh login following logout-all. An
        ACTIVE enrolment is untouched. Returns sessions removed
        (challenges/enrolments are not counted, keeping the HTTP
        response shape).

        Audit16 auth L2: with ``created_before`` (the moment the
        logout-all request authenticated, on this service's clock),
        only sessions/challenges created at or before it die. A
        fresh session minted after that moment -- e.g. the rotated
        responder session from a password change that evicted the
        caller mid-flight -- survives, while eviction of everything
        that existed when the caller authenticated still completes
        (the Audit15 serialised-eviction semantics). Rows with a
        poisoned non-numeric ``created_at`` die regardless (they
        cannot prove they are fresh). An absurd cutoff fails closed
        to revoking everything, never a bind crash.
        """
        # Fuzz round 8 (Task 352): an absurd user_id (list/None/str)
        # crashed sqlite binding; it simply owns no sessions.
        # Audit15 L1: a huge int overflowed the bind the same way.
        if not _valid_user_id(user_id):
            return 0
        cutoff = created_before
        if cutoff is not None and (
                isinstance(cutoff, bool)
                or not isinstance(cutoff, (int, float))
                or (isinstance(cutoff, float)
                    and cutoff != cutoff)  # NaN proves nothing
                or cutoff > 4102444800):  # past 2100: everything is older
            cutoff = None
        elif cutoff is not None and cutoff < -4102444800:
            cutoff = -4102444800  # clamp: float() of a huge int crashes
        with self._lock:
            # Audit20 auth M1: see revoke_session -- retry past a
            # brief cross-instance writer, typed ServerBusy after
            # the deadline, no leaked transaction on failure.
            try:
                self._begin_immediate()
                if cutoff is None:
                    cursor = self._conn.execute(
                        "DELETE FROM sessions WHERE user_id = ?",
                        (user_id,))
                    removed = cursor.rowcount
                    self._conn.execute(
                        "DELETE FROM mfa_challenges WHERE user_id = ?",
                        (user_id,))
                    self._conn.execute(
                        "DELETE FROM mfa_totp WHERE user_id = ?"
                        " AND status = 'pending'", (user_id,))
                else:
                    cursor = self._conn.execute(
                        "DELETE FROM sessions WHERE user_id = ? AND ("
                        " typeof(created_at) NOT IN ('integer', 'real')"
                        " OR created_at <= ?)",
                        (user_id, float(cutoff)))
                    removed = cursor.rowcount
                    self._conn.execute(
                        "DELETE FROM mfa_challenges WHERE user_id = ?"
                        " AND (typeof(created_at) NOT IN"
                        " ('integer', 'real') OR created_at <= ?)",
                        (user_id, float(cutoff)))
                    # Audit21 auth L2: pending enrolment begun at
                    # or before the cutoff (or poisoned created_at)
                    # dies; one begun after it is the responder's
                    # fresh act and survives, like fresh sessions.
                    self._conn.execute(
                        "DELETE FROM mfa_totp WHERE user_id = ?"
                        " AND status = 'pending'"
                        " AND (typeof(created_at) NOT IN"
                        " ('integer', 'real') OR created_at <= ?)",
                        (user_id, float(cutoff)))
                self._conn.commit()
                return removed
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise

    def cleanup_expired_sessions(self) -> int:
        """Delete absolute-expired AND idle-expired sessions."""
        with self._write_or_rollback():
            now = self._now()
            cursor = self._conn.execute(
                "DELETE FROM sessions WHERE expires_at <= ?", (now,))
            removed = cursor.rowcount
            for role in ("admin", "user"):
                idle = self.config.session_policy(role).idle_seconds
                cursor = self._conn.execute(
                    "DELETE FROM sessions WHERE last_seen_at + ? <= ?"
                    " AND user_id IN (SELECT id FROM users WHERE role = ?)",
                    (idle, now, role))
                removed += cursor.rowcount
            self._conn.commit()
            return removed

    def prune_login_throttle(self) -> int:
        """Audit5 L5: delete throttle rows whose window AND lock have
        both passed (plus expired in-flight reservations), so fake
        emails from rotating IPs cannot grow the DB forever. Active
        locks and in-window failure counts are preserved exactly --
        pruning must never shorten a lockout. Audit6 L1: probe state
        (lock served, backoff still escalating) also survives until
        a full failure window past the lock's expiry, matching
        _throttle_window_expired. Returns rows removed.
        Wired into the hourly sessions.cleanup job in app.py."""
        with self._write_or_rollback():
            now = self._now()
            cursor = self._conn.execute(
                "DELETE FROM login_throttle"
                " WHERE (locked_until = 0 OR locked_until + ? <= ?)"
                " AND first_failure_at + ? <= ?"
                " AND updated_at + ? <= ?",
                (self.config.failure_window_seconds, now,
                 self.config.failure_window_seconds, now,
                 self.config.failure_window_seconds, now))
            removed = cursor.rowcount
            cursor = self._conn.execute(
                "DELETE FROM login_inflight WHERE expires_at <= ?",
                (now,))
            removed += cursor.rowcount
            self._conn.commit()
            return removed

    # -- TOTP MFA (Task 92) --------------------------------------------------

    def _mfa_row(self, user_id: int):
        if not _valid_user_id(user_id):  # Audit15 L1
            return None
        return self._conn.execute(
            "SELECT * FROM mfa_totp WHERE user_id = ?", (user_id,)
        ).fetchone()

    def _purge_expired_pending_locked(self, user_id: int, now: float):
        """Audit3 L1: delete a pending enrolment past its TTL.
        Caller holds _lock and commits. Returns the live row or None."""
        row = self._mfa_row(user_id)
        if row is not None and row["status"] == "pending" and \
                row["created_at"] + self.config.mfa_pending_ttl_seconds \
                <= now:
            self._conn.execute(
                "DELETE FROM mfa_totp WHERE user_id = ?"
                " AND status = 'pending'", (user_id,))
            return None
        return row

    def mfa_status(self, user_id: int) -> dict:
        """Enrolment state for the dashboard. Never carries the secret.
        An expired pending enrolment is purged here too (Audit3 L1),
        so status never advertises a dead activation path."""
        if not _valid_user_id(user_id):  # Audit15 L1: no enrolment
            return {"enabled": False, "pending": False,
                    "pending_expires_at": None, "confirmed_at": None,
                    "recovery_codes_remaining": 0}
        with self._lock:
            row = self._purge_expired_pending_locked(user_id, self._now())
            self._conn.commit()
            remaining = self._conn.execute(
                "SELECT COUNT(*) AS c FROM mfa_recovery_codes"
                " WHERE user_id = ? AND used_at IS NULL",
                (user_id,)).fetchone()["c"]
            return {
                "enabled": row is not None and row["status"] == "active",
                "pending": row is not None and row["status"] == "pending",
                "pending_expires_at": (
                    row["created_at"]
                    + self.config.mfa_pending_ttl_seconds
                    if row is not None and row["status"] == "pending"
                    else None),
                "confirmed_at": (row["confirmed_at"] if row else None),
                "recovery_codes_remaining": remaining,
            }

    def verify_user_password(self, user_id: int, password: str,
                             ip: str = "") -> dict:
        """Public step-up proof (Audit6 M1): raises StepUpFailed
        (an InvalidCredentials) unless password matches the active
        user's current password. Audit9 M2 + Audit19 auth L3:
        failures share ONE guessing budget with login (the
        stepup: row login admission/recording also use, plus the
        account key)."""
        return self._verify_user_password(user_id, password, ip=ip)

    # -- Audit9 M2 + Audit19 auth L3: shared guessing lockout ----------
    # Every in-session password proof (step-up acts, MFA enrol /
    # disable / regenerate, admin MFA reset) AND login itself draw
    # on ONE per-account failure budget in login_throttle under a
    # stepup: key, with the login threshold/window/backoff. Route
    # rate buckets differ per surface, so without this a stolen
    # session could guess across surfaces far faster than the
    # login throttle allows -- and before L3 the step-up row was
    # parallel to login's, doubling the budget (10 + 10). Login
    # admission/clearing include this row for known accounts
    # (_login_keys); step-up failures also record on the account
    # and IP+account keys, step-up admission judges those rows,
    # and a correct proof on either surface clears the shared +
    # account rows. Login failures never spend this row, so an
    # unauthenticated burn cannot lock the owner's step-up
    # (Audit2 M3). No pre-charge anywhere: failure
    # is recorded after the fact, so a burned route bucket can
    # never block a correct proof (Audit13 L1, app.py). Admission
    # reserves an in-flight slot in login_inflight (BEGIN
    # IMMEDIATE) on the shared key, so parallel guesses across
    # BOTH surfaces cannot burst past the threshold and two
    # instances on one DB share the budget. A locked account is
    # refused (429) even with the right password until the lock
    # expires, then exactly one probe is admitted.

    def _stepup_key(self, user_id: int) -> str:
        return hashlib.sha256(
            f"stepup:{user_id}".encode("utf-8")).hexdigest()

    def _admit_stepup(self, user_id: int, email: str, ip: str,
                      now: float) -> str:
        """Reserve one proof attempt. Caller holds _lock.

        Audit19 auth L3: admission judges the shared stepup: row,
        the account row, and -- where the caller supplies the
        client IP (every HTTP step-up/MFA/change-password route
        does) -- the IP+account row login failures record on, so
        same-IP guesses across both surfaces share one budget in
        either order. Reservations are taken on every judged key,
        so parallel login + step-up bursts cannot overshoot."""
        keys = self._stepup_keys(user_id, email, ip)
        reservation_id = uuid.uuid4().hex
        try:
            # Audit15 auth M1: BEGIN inside the try (see
            # _admit_login) -- a failed BEGIN rolls back instead
            # of leaking the write lock.
            self._begin_immediate()
            self._conn.execute(
                "DELETE FROM login_inflight WHERE expires_at <= ?", (now,))
            for key_hash, threshold in keys:
                row = self._conn.execute(
                    "SELECT failure_count, first_failure_at, locked_until"
                    " FROM login_throttle WHERE key_hash = ?",
                    (key_hash,)).fetchone()
                if row is not None and row["locked_until"] > now:
                    raise RateLimited(row["locked_until"] - now)
                failures = 0
                if row is not None and not self._throttle_window_expired(
                        row, threshold, now):
                    failures = row["failure_count"]
                inflight = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM login_inflight"
                    " WHERE key_hash = ? AND expires_at > ?",
                    (key_hash, now)).fetchone()["c"]
                if failures >= threshold:
                    if inflight >= 1:  # one probe after lock expiry
                        raise RateLimited(1)
                elif failures + inflight >= threshold:
                    raise RateLimited(1)
            for key_hash, _threshold in keys:
                self._conn.execute(
                    "INSERT INTO login_inflight"
                    " (reservation_id, key_hash, expires_at)"
                    " VALUES (?, ?, ?)",
                    (reservation_id, key_hash, now + 180.0))
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise
        return reservation_id

    def _stepup_keys(self, user_id: int, email: str,
                     ip: str) -> list[tuple[str, int]]:
        """(shared, account[, IP+account]) keys a proof judges."""
        cfg = self.config
        throttle = self._throttle_keys(email, ip or "")
        keys = [(self._stepup_key(user_id), cfg.max_failed_attempts),
                throttle[0]]
        if ip:
            keys.append(throttle[1])
        return keys

    def _finish_stepup(self, user_id: int, email: str, ip: str,
                       reservation_id: str,
                       *, success: bool, now: float) -> None:
        """Record outcome + release reservation. Caller holds _lock.
        Outcome is written in the same transaction as the release, so
        admission never sees a gap.

        Audit19 auth L3: failure records on the shared stepup: row
        (threshold max_failed_attempts, the row login admission
        also judges), the account key (its higher all-IPs
        threshold) and, where supplied, the IP+account key login
        judges; success clears the same rows."""
        cfg = self.config
        acct_hash = self._throttle_keys(email, ip or "")[0][0]
        keys = self._stepup_keys(user_id, email, ip)
        try:
            # Audit15 auth M1: BEGIN inside the try (see
            # _admit_login).
            self._begin_immediate()
            if success:
                for key_hash, _threshold in keys:
                    self._conn.execute(
                        "DELETE FROM login_throttle WHERE key_hash = ?",
                        (key_hash,))
            else:
                for key_hash, threshold in keys:
                    row = self._conn.execute(
                        "SELECT failure_count, first_failure_at,"
                        " locked_until FROM login_throttle"
                        " WHERE key_hash = ?",
                        (key_hash,)).fetchone()
                    if row is None or self._throttle_window_expired(
                            row, threshold, now):
                        count, first = 1, now
                    else:
                        count = self._next_failure_count(
                            row, threshold)
                        first = row["first_failure_at"]
                    locked_until = 0.0
                    if count >= threshold:
                        locked_until = now + self._throttle_backoff(
                            count, threshold)
                    self._conn.execute(
                        "INSERT INTO login_throttle"
                        " (key_hash, failure_count, first_failure_at,"
                        "  locked_until, updated_at, account_key_hash)"
                        " VALUES (?, ?, ?, ?, ?, ?)"
                        " ON CONFLICT(key_hash) DO UPDATE SET"
                        "  failure_count = excluded.failure_count,"
                        "  first_failure_at = excluded.first_failure_at,"
                        "  locked_until = excluded.locked_until,"
                        "  updated_at = excluded.updated_at,"
                        "  account_key_hash = excluded.account_key_hash",
                        (key_hash, count, first, locked_until, now,
                         acct_hash))
            self._conn.execute(
                "DELETE FROM login_inflight WHERE reservation_id = ?",
                (reservation_id,))
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise

    def _verify_user_password(self, user_id: int, password: str,
                              ip: str = "") -> dict:
        """Snapshot + scrypt verify outside the lock (Task 50 shape).
        Raises StepUpFailed (or RateLimited, Audit9 M2); returns
        the user row snapshot. Every caller is an in-session
        password proof, never login."""
        if not _valid_user_id(user_id):  # Audit15 L1: no account
            raise StepUpFailed()
        now = self._now()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            snapshot = dict(row) if row is not None else None
            if snapshot is None or not snapshot["is_active"]:
                # No account to protect; keep the plain refusal and do
                # not mint throttle rows for arbitrary ids.
                raise StepUpFailed()
            if not isinstance(password, str) or not password:
                # Missing proof is not a guess (an empty string can
                # never be the password); refuse without spending
                # the failure budget.
                raise StepUpFailed()
            reservation = self._admit_stepup(
                user_id, snapshot["email"], ip, now)
        try:
            ok = self._verify(
                password if isinstance(password, str) else "",
                snapshot["password_hash"])
        except BaseException:
            # ServerBusy etc: not a guess, release without counting.
            with self._lock:
                self._conn.execute(
                    "DELETE FROM login_inflight"
                    " WHERE reservation_id = ?", (reservation,))
                self._conn.commit()
            raise
        with self._lock:
            self._finish_stepup(user_id, snapshot["email"], ip,
                                reservation, success=ok,
                                now=self._now())
        if not ok:
            raise StepUpFailed()
        return snapshot

    def _recheck_proof_locked(self, snapshot: dict, *,
                              keep_session_token: object = None,
                              require_admin: bool = False) -> None:
        """Audit16 auth M3: revalidate a password proof inside the
        act's own BEGIN IMMEDIATE transaction. _verify_user_password
        verifies against a snapshot outside any cross-instance
        transaction, so a password change / deactivation on another
        AuthService instance could land between the proof and the
        act, and the act (MFA disable/regenerate/reset/enrol)
        completed on the old credential. Caller holds _lock AND
        has begun BEGIN IMMEDIATE: the current row is re-read under
        the write lock, so the eviction either committed first
        (hash/active mismatch -> StepUpFailed, nothing acts, no
        MFA code is burned) or waits behind this transaction (and
        then evicts whatever this act left).

        Audit18 auth M2: a logout-all changes neither hash nor
        is_active, so hash/active alone let MFA confirm deliver
        recovery codes to a session evicted cross-instance during
        the proof. Where the caller names the acting session
        (HTTP always does), it must still be LIVE on the fresh
        rows in this same transaction; require_admin likewise
        rechecks the acting admin's role (admin MFA reset)."""
        row = self._conn.execute(
            "SELECT role, password_hash, is_active FROM users"
            " WHERE id = ?", (snapshot["id"],)).fetchone()
        if row is None or not row["is_active"] \
                or row["password_hash"] != snapshot["password_hash"] \
                or (require_admin and row["role"] != "admin") \
                or (keep_session_token is not None
                    and self._session_state_locked(
                        snapshot["id"], keep_session_token,
                        self._now(), row["role"]) != "live"):
            raise StepUpFailed()

    def _evict_and_rotate_locked(self, user_id: int,
                                 keep_session_token, now: float,
                                 role: str, *, ip: str = "",
                                 user_agent: str = ""):
        """Audit18 auth L2: delete EVERY session of the user and, iff
        ``keep_session_token`` was a live session of theirs, mint its
        fresh replacement in the same transaction -- the
        change-password rotation pattern. The kept token itself
        dies, so a stolen copy of it does not survive the MFA
        confirm / disable / recovery-regenerate upgrade (it used to
        stay valid, bypassing MFA for its remaining life). A dead,
        idle-expired or foreign kept token earns no replacement
        (fail closed, Audit6 L5 shape). Caller holds _lock AND owns
        the transaction; returns the new token or None."""
        rotate = False
        if isinstance(keep_session_token, str) and keep_session_token:
            row = self._conn.execute(
                "SELECT created_at, expires_at, last_seen_at"
                " FROM sessions WHERE token_hash = ? AND user_id = ?",
                (_token_hash(keep_session_token), user_id),
            ).fetchone()
            rotate = (
                row is not None and row["expires_at"] > now
                and self.config.session_policy(role).evaluate(
                    created_at=row["created_at"],
                    last_seen_at=row["last_seen_at"],
                    now=now).valid)
        self._conn.execute(
            "DELETE FROM sessions WHERE user_id = ?", (user_id,))
        if not rotate:
            return None
        try:
            return self._insert_session_locked(
                user_id, ip=ip, user_agent=user_agent)
        except InvalidCredentials:
            return None

    def begin_mfa_enrolment(self, user_id: int, password: str,
                            keep_session_token=None,
                            ip: str = "") -> dict:
        """Start enrolment: password proof first, then a fresh pending
        secret shown ONCE (plus its otpauth URI as text -- no QR
        library in stdlib, and none is claimed). Refused while MFA is
        active: swapping authenticators requires disable (password +
        code) first, so a stolen session alone cannot do it. A new
        begin replaces any unconfirmed pending secret."""
        snapshot = self._verify_user_password(user_id, password, ip=ip)
        secret_b32 = generate_secret_b32()
        with self._lock:
            # Audit16 auth M3: BEGIN IMMEDIATE + proof recheck, so
            # a pending secret is never minted on a password that
            # another instance has already replaced.
            try:
                self._begin_immediate()
                self._recheck_proof_locked(
                    snapshot,
                    keep_session_token=keep_session_token)
                row = self._mfa_row(user_id)
                if row is not None and row["status"] == "active":
                    raise MfaAlreadyEnabled(
                        "MFA pehle se chalu hai. Naya authenticator "
                        "lagana hai to pehle purana band karo "
                        "(password + code).")
                now = self._now()
                self._conn.execute(
                    "INSERT INTO mfa_totp (user_id, secret_b32, status,"
                    " created_at, confirmed_at, last_counter, attempts)"
                    " VALUES (?, ?, 'pending', ?, NULL, -1, 0)"
                    " ON CONFLICT(user_id) DO UPDATE SET"
                    "  secret_b32 = excluded.secret_b32,"
                    "  status = 'pending',"
                    " created_at = excluded.created_at,"
                    "  confirmed_at = NULL, last_counter = -1,"
                    " attempts = 0, attempts_locked_until = 0",
                    (user_id, secret_b32, now))
                self._conn.commit()
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
        return {
            "expires_at": now + self.config.mfa_pending_ttl_seconds,
            "secret": secret_b32,
            "otpauth_uri": otpauth_uri(secret_b32, snapshot["email"]),
            "warning_hinglish": (
                "Ye secret sirf ek baar dikh raha hai. Authenticator "
                "app me haath se dalo (QR code nahi banta), phir app "
                "ka 6-ank wala code dekar confirm karo. Secret kisi "
                "ko mat bhejo."),
        }

    def _check_mfa_code_locked(self, user_id: int, code: object,
                               now: float) -> str | None:
        """Verify a TOTP or recovery code against the ACTIVE enrolment.
        Caller holds _lock; on success the replay counter / recovery
        use is recorded in the same hold. Returns 'totp'/'recovery'
        or None. Does not commit (caller owns the transaction)."""
        row = self._mfa_row(user_id)
        if row is None or row["status"] != "active":
            return None
        try:
            secret = decode_secret_b32(row["secret_b32"])
        except ValueError:
            secret = None
        if secret is not None:
            counter = match_totp_counter(secret, code, now)
            # Audit7 L5: refuse future-window counters outright.
            # Accepting one stored it as last_counter and burned
            # the code in its own period; clamping would allow
            # replay. A fast-clock user waits one period and the
            # same code works then. Past-window skew still works.
            if counter is not None and counter > int(now // 30):
                counter = None
            if counter is not None and counter > row["last_counter"]:
                # Audit5 M3: CAS so a second instance that already
                # spent this counter cannot also succeed (replay).
                cursor = self._conn.execute(
                    "UPDATE mfa_totp SET last_counter = ?"
                    " WHERE user_id = ? AND last_counter < ?",
                    (counter, user_id, counter))
                if cursor.rowcount == 1:
                    return "totp"
        if self._check_recovery_code_locked(user_id, code, now):
            return "recovery"
        return None

    def _check_recovery_code_locked(self, user_id: int,
                                    code: object,
                                    now: float) -> bool:
        """Spend a single-use recovery code if ``code`` is one.
        Caller holds _lock; does not commit. Recovery codes carry
        60 bits (totp.py), so examining one is never the 6-digit
        guessing surface the attempt gate exists to throttle --
        Audit21 auth M2 relies on that split."""
        if normalize_recovery_code(code) is None:
            return False
        cursor = self._conn.execute(
            "UPDATE mfa_recovery_codes SET used_at = ?"
            " WHERE user_id = ? AND code_hash = ?"
            " AND used_at IS NULL",
            (now, user_id, hash_recovery_code(code)))  # type: ignore[arg-type]
        return cursor.rowcount == 1

    def _mint_recovery_codes_locked(self, user_id: int,
                                    now: float) -> list[str]:
        """Replace all recovery codes; return plaintext ONCE (only
        SHA-256 hashes are stored). Caller holds _lock, commits."""
        codes = generate_recovery_codes(
            self.config.mfa_recovery_code_count)
        self._conn.execute(
            "DELETE FROM mfa_recovery_codes WHERE user_id = ?", (user_id,))
        for code in codes:
            self._conn.execute(
                "INSERT INTO mfa_recovery_codes"
                " (user_id, code_hash, created_at) VALUES (?, ?, ?)",
                (user_id, hash_recovery_code(code), now))
        return codes

    def _mfa_attempts_next(self, raw) -> int:
        """Audit23 auth L1: next wrong-code counter, poison-safe.

        A non-int/bool/negative stored counter (restored/hand-edited
        DB) counts as a full budget -- like the Audit21 L7(a) gate
        -- so the wrong code burns/locks instead of raising a raw
        TypeError inside the caller's BEGIN IMMEDIATE."""
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            raw = self.config.mfa_max_attempts
        return min(raw, self.config.mfa_max_attempts) + 1

    def confirm_mfa_enrolment(self, user_id: int, code: object,
                              keep_session_token: Optional[str] = None,
                              password: Optional[str] = None,
                              *, ip: str = "", user_agent: str = "",
                              key_eviction_hook=None) -> dict:
        """Activate a pending enrolment with the authenticator's code.
        Returns the shown-once recovery codes. Wrong codes burn the
        pending secret after mfa_max_attempts. Every session is
        revoked (enrolling MFA is exactly when a possibly-stolen
        second session must die); Audit18 auth L2: the caller's kept
        session is ROTATED -- the result's ``session_token`` is its
        fresh replacement (None if the named token was not live) and
        the old token, stolen copy included, is dead.
        Audit17 auth L1 + Audit20 auth M2: the user's API keys
        are revoked in this same transaction on confirm (and on
        recovery-code regeneration), so a key minted by that
        stolen session does not outlive the upgrade and the
        confirm cannot land with keys live.

        Audit3 L1: the pending secret expires after
        mfa_pending_ttl_seconds (checked here and in mfa_status; an
        expired pending row is deleted, so begin again). Audit6 L4:
        ``password`` is mandatory step-up -- omitting it (None) is
        refused exactly like a wrong password, never skipped, so a
        stolen session + pending enrolment cannot activate MFA and
        mint recovery codes without the account password."""
        self._check_key_eviction_hook(key_eviction_hook)
        snapshot = self._verify_user_password(
            user_id, password if isinstance(password, str) else "",
            ip=ip)
        with self._lock:
            # Audit5 M3: serialise read-check-write across instances.
            # Audit16 auth M3: recheck the proof inside the
            # transaction (see _recheck_proof_locked) -- a pending
            # enrolment begun under the old password must not
            # activate on stale proof after a cross-instance
            # password change (which also deletes pending rows, so
            # this is belt-and-braces on the same shape).
            try:
                self._begin_immediate()
                self._recheck_proof_locked(
                    snapshot,
                    keep_session_token=keep_session_token)
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            # Audit23 auth L1: any failure shape after BEGIN
            # IMMEDIATE rolls back -- a leaked transaction broke
            # every later auth act on this instance. Paths that
            # commit before raising leave in_transaction False.
            try:
                now = self._now()
                row = self._purge_expired_pending_locked(user_id, now)
                if row is None or row["status"] != "pending":
                    self._conn.commit()
                    raise MfaNotEnabled(
                        "Koi pending MFA enrolment nahi hai. Pehle "
                        "enrolment shuru karo.")
                try:
                    secret = decode_secret_b32(row["secret_b32"])
                except ValueError:
                    secret = None
                counter = (match_totp_counter(secret, code, now)
                           if secret is not None else None)
                # Audit9 L5: refuse a future-window counter at enrolment
                # confirm too (Audit7 L5 did login). Accepting it stored
                # it as last_counter and burned the legitimate code in
                # its own period (self-DoS for a fast-clock phone). The
                # refusal counts as a wrong attempt like login, but the
                # code itself stays usable when its period arrives.
                if counter is not None and counter > int(now // 30):
                    counter = None
                if counter is None:
                    attempts = self._mfa_attempts_next(row["attempts"])  # Audit23 L1
                    if attempts >= self.config.mfa_max_attempts:
                        self._conn.execute(
                            "DELETE FROM mfa_totp WHERE user_id = ?"
                            " AND status = 'pending'", (user_id,))
                    else:
                        self._conn.execute(
                            "UPDATE mfa_totp SET attempts = ?"
                            " WHERE user_id = ?", (attempts, user_id))
                    self._conn.commit()
                    raise InvalidMfaCode()
                self._conn.execute(
                    "UPDATE mfa_totp SET status = 'active',"
                    " confirmed_at = ?, last_counter = ?, attempts = 0,"
                    " attempts_locked_until = 0"
                    " WHERE user_id = ?", (now, counter, user_id))
                codes = self._mint_recovery_codes_locked(user_id, now)
                # Audit18 auth L2: rotate the kept session (see docstring).
                new_token = self._evict_and_rotate_locked(
                    user_id, keep_session_token, now, snapshot["role"],
                    ip=ip, user_agent=user_agent)
                self._conn.execute(
                    "DELETE FROM mfa_challenges WHERE user_id = ?", (user_id,))
                try:
                    # Audit20 auth M2: keys die in this transaction; a
                    # hook failure rolls the whole confirm back.
                    self._revoke_api_keys_locked(
                        user_id, key_eviction_hook, now)
                    self._conn.commit()
                except BaseException:
                    if self._conn.in_transaction:
                        self._conn.rollback()
                    raise
                return {
                    "enabled": True,
                    "recovery_codes": codes,
                    "session_token": new_token,
                    "warning_hinglish": (
                        "Recovery codes sirf ek baar dikh rahe hain. "
                        "Kagaz par likhkar surakshit jagah rakho -- phone "
                        "kho jaye to yahi login ka raasta hai. Har code "
                        "sirf ek baar chalta hai."),
                }
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise

    def _mfa_code_gate_locked(self, user_id: int, code: object,
                              now: float, *, commit: bool = True) -> str:
        """Audit3 L4: code check with an auth-layer attempt cap for
        disable/regenerate. Caller holds _lock; commits on failure
        (and on the success reset) before returning/raising. After
        mfa_max_attempts wrong codes, even the correct TOTP code is
        refused until mfa_code_lockout_seconds pass; a success or an
        expired lockout resets the counter. Raises InvalidMfaCode.

        Audit21 auth M2: the lock throttles 6-digit TOTP guessing;
        it must not refuse the designed escape path. A recovery
        code (60 bits, single-use) is still examined during the
        lockout at login, disable, regenerate and self-reset
        alike: a valid one succeeds and resets the counter, so a
        password-knower who re-burns the TOTP budget every expiry
        can no longer keep a sole admin with password + recovery
        codes locked out indefinitely. A wrong recovery-shaped
        guess during the lockout neither counts nor extends the
        lock (mfa_locked shape, like a refused TOTP), so it cannot
        renew the lockout either."""
        row = self._mfa_row(user_id)
        locked_until = row["attempts_locked_until"] if row else 0
        # Audit21 auth L7(a): a poisoned attempts_locked_until
        # (text/blob/NaN/inf from a restored/hand-edited DB) raised
        # TypeError inside the caller's transaction, which disable/
        # regenerate caught only for InvalidMfaCode -- the
        # transaction leaked and the next login failed raw. A
        # non-numeric/non-finite lock fails CLOSED as locked
        # (typed, code unexamined, nothing to commit but the
        # caller's rollback/commit of an unchanged row); it never
        # silently unlocks the gate.
        if isinstance(locked_until, bool) or not isinstance(
                locked_until, (int, float)) or (
                isinstance(locked_until, float)
                and not math.isfinite(locked_until)):
            err = InvalidMfaCode()
            err.mfa_locked = True  # type: ignore[attr-defined]
            raise err
        if locked_until and locked_until > now:
            if row is not None and row["status"] == "active" \
                    and self._check_recovery_code_locked(
                        user_id, code, now):
                self._conn.execute(
                    "UPDATE mfa_totp SET attempts = 0,"
                    " attempts_locked_until = 0 WHERE user_id = ?",
                    (user_id,))
                return "recovery"
            err = InvalidMfaCode()
            err.mfa_locked = True  # type: ignore[attr-defined]
            raise err
        if locked_until:  # lockout window passed: fresh budget
            self._conn.execute(
                "UPDATE mfa_totp SET attempts = 0,"
                " attempts_locked_until = 0 WHERE user_id = ?",
                (user_id,))
            if commit:
                self._conn.commit()
            row = self._mfa_row(user_id)
        method = self._check_mfa_code_locked(user_id, code, now)
        if method is None:
            # Audit21 auth L7(a): poisoned attempts shape counts as
            # a full budget (wrong code locks), never TypeError.
            raw_attempts = row["attempts"] if row else 0
            if isinstance(raw_attempts, bool) or not isinstance(
                    raw_attempts, int) or raw_attempts < 0:
                raw_attempts = self.config.mfa_max_attempts
            attempts = min(raw_attempts,
                           self.config.mfa_max_attempts) + 1
            lock = (now + self.config.mfa_code_lockout_seconds
                    if attempts >= self.config.mfa_max_attempts else 0)
            self._conn.execute(
                "UPDATE mfa_totp SET attempts = ?,"
                " attempts_locked_until = ? WHERE user_id = ?",
                (attempts, lock, user_id))
            if commit:
                self._conn.commit()
            raise InvalidMfaCode()
        self._conn.execute(
            "UPDATE mfa_totp SET attempts = 0,"
            " attempts_locked_until = 0 WHERE user_id = ?", (user_id,))
        return method

    def disable_mfa(self, user_id: int, password: str, code: object,
                    keep_session_token: Optional[str] = None,
                    *, ip: str = "", user_agent: str = "",
                    key_eviction_hook=None) -> Optional[str]:
        """Turn MFA off: password AND a valid code (TOTP or recovery).
        Every session and pending challenge is revoked; Audit18
        auth L2: the kept session is rotated and its fresh token
        returned (None if the named token was not live), so a stolen
        copy of the old token does not survive the downgrade.
        Audit21 auth L1: the user's API keys are revoked in this
        same transaction (key_eviction_hook, as confirm/regenerate/
        admin-reset already did) -- disable is the strongest
        downgrade act, and keys minted before it must not survive
        it; a hook failure rolls the whole disable back."""
        self._check_key_eviction_hook(key_eviction_hook)
        snapshot = self._verify_user_password(user_id, password, ip=ip)
        with self._lock:
            try:
                self._begin_immediate()  # Audit5 M3
                # Audit16 auth M3: proof recheck inside the
                # transaction, before the code gate burns a code.
                self._recheck_proof_locked(
                    snapshot,
                    keep_session_token=keep_session_token)
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            now = self._now()
            row = self._mfa_row(user_id)
            if row is None or row["status"] != "active":
                self._conn.rollback()
                raise MfaNotEnabled("MFA chalu hi nahi hai.")
            try:
                self._mfa_code_gate_locked(user_id, code, now,
                                           commit=False)
            except InvalidMfaCode:
                self._conn.commit()  # persist the attempt count
                raise
            except BaseException:
                # Audit21 auth L7(a): no gate failure shape may
                # leak this transaction into the next act.
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            self._conn.execute(
                "DELETE FROM mfa_totp WHERE user_id = ?", (user_id,))
            self._conn.execute(
                "DELETE FROM mfa_recovery_codes WHERE user_id = ?",
                (user_id,))
            self._conn.execute(
                "DELETE FROM mfa_challenges WHERE user_id = ?", (user_id,))
            # Audit18 auth L2: rotate the kept session (see docstring).
            # No keep token named: every session dies, as before.
            new_token = self._evict_and_rotate_locked(
                user_id, keep_session_token, now, snapshot["role"],
                ip=ip, user_agent=user_agent)
            try:
                # Audit21 auth L1: keys die in this transaction.
                self._revoke_api_keys_locked(
                    user_id, key_eviction_hook, now)
                self._conn.commit()
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            return new_token

    def regenerate_recovery_codes(self, user_id: int, password: str,
                                  code: object,
                                  keep_session_token: Optional[str] = None,
                                  *, ip: str = "", user_agent: str = "",
                                  key_eviction_hook=None
                                  ) -> RecoveryCodes:
        """Fresh recovery-code set (password + valid code required);
        every old code dies, used or not. Plaintext returned once.

        Audit12 L3: regeneration is an eviction act (codes may have
        leaked), so -- mirroring confirm/disable -- every session
        and every pending MFA challenge dies with the old codes.
        Audit18 auth L2: the caller's named session is ROTATED, not
        kept -- the returned RecoveryCodes carries the fresh
        ``session_token`` (None when none was named / it was not
        live); library callers who name none lose all sessions
        (fail closed, like confirm)."""
        self._check_key_eviction_hook(key_eviction_hook)
        snapshot = self._verify_user_password(user_id, password, ip=ip)
        with self._lock:
            try:
                self._begin_immediate()  # Audit5 M3
                # Audit16 auth M3: see disable_mfa.
                self._recheck_proof_locked(
                    snapshot,
                    keep_session_token=keep_session_token)
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            now = self._now()
            row = self._mfa_row(user_id)
            if row is None or row["status"] != "active":
                self._conn.rollback()
                raise MfaNotEnabled("MFA chalu hi nahi hai.")
            try:
                self._mfa_code_gate_locked(user_id, code, now,
                                           commit=False)
            except InvalidMfaCode:
                self._conn.commit()  # persist the attempt count
                raise
            except BaseException:
                # Audit21 auth L7(a): see disable_mfa.
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            codes = self._mint_recovery_codes_locked(user_id, now)
            # Audit12 L3 + Audit18 auth L2 (see docstring): evict
            # every session (rotating the named one) and all pending
            # challenges in the same transaction.
            self._conn.execute(
                "DELETE FROM mfa_challenges WHERE user_id = ?",
                (user_id,))
            new_token = self._evict_and_rotate_locked(
                user_id, keep_session_token, now, snapshot["role"],
                ip=ip, user_agent=user_agent)
            try:
                # Audit20 auth M2: keys die in this transaction.
                self._revoke_api_keys_locked(
                    user_id, key_eviction_hook, now)
                self._conn.commit()
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            return RecoveryCodes(codes, session_token=new_token)

    def admin_reset_mfa(self, user_id: int, *, admin_id: int,
                        admin_password: str, code: object = None,
                        admin_session_token: Optional[str] = None,
                        admin_ip: str = "",
                        key_eviction_hook=None) -> bool:
        """Admin rescue for a user who lost phone AND recovery codes.

        Audit3 M2 step-up: the acting admin must prove their own
        password, so a stolen admin session alone cannot strip MFA.
        Resetting YOURSELF additionally requires a valid MFA/recovery
        code (same proof as disable) -- password + stolen session must
        not convert into password-only access. A sole admin who lost
        phone AND codes cannot self-rescue over HTTP; another admin
        (with step-up) or the machine operator must do it. Removes
        enrolment, codes and challenges and revokes sessions; the
        password is never revealed or changed. Caller must authorise
        admin and audit-log loudly. False if nothing to reset."""
        self._check_key_eviction_hook(key_eviction_hook)
        # Step-up first (unchanged); only then does an absurd target
        # id (Audit15 L1) read as "nothing to reset", never overflow.
        snapshot = self._verify_user_password(
            admin_id, admin_password, ip=admin_ip)
        if not _valid_user_id(user_id):
            return False
        # Audit16 auth M3: ONE BEGIN IMMEDIATE covers the admin
        # proof recheck, the self-reset code gate and the
        # deletions. Previously the code gate committed in its own
        # transaction and the deletions ran in a second, implicit
        # one with no proof recheck at all, so an admin password
        # change on another instance between proof and delete
        # still stripped the target's MFA on stale proof.
        with self._lock:
            try:
                self._begin_immediate()  # Audit5 M3
                # Role recheck only where an acting session is
                # named (HTTP admin route): unnamed library callers
                # keep the caller-authorises contract (self-reset
                # with password + code is a library shape).
                self._recheck_proof_locked(
                    snapshot,
                    keep_session_token=admin_session_token,
                    require_admin=admin_session_token is not None)
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            if admin_id == user_id:
                row = self._mfa_row(user_id)
                if row is not None and row["status"] == "active":
                    # Audit5 L8: self-reset guesses go through the
                    # same per-account attempt gate as disable.
                    try:
                        self._mfa_code_gate_locked(
                            user_id, code, self._now(), commit=False)
                    except InvalidMfaCode:
                        self._conn.commit()  # persist attempt count
                        raise
                    except BaseException:
                        # Audit21 auth L7(a): see disable_mfa.
                        if self._conn.in_transaction:
                            self._conn.rollback()
                        raise
            existed = self._mfa_row(user_id) is not None
            self._conn.execute(
                "DELETE FROM mfa_totp WHERE user_id = ?", (user_id,))
            self._conn.execute(
                "DELETE FROM mfa_recovery_codes WHERE user_id = ?",
                (user_id,))
            self._conn.execute(
                "DELETE FROM mfa_challenges WHERE user_id = ?", (user_id,))
            self._conn.execute(
                "DELETE FROM sessions WHERE user_id = ?", (user_id,))
            try:
                # Audit20 auth M2: target keys die in this
                # transaction, whether or not MFA existed (the
                # HTTP layer's old second-step shape).
                self._revoke_api_keys_locked(
                    user_id, key_eviction_hook, self._now())
                self._conn.commit()
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            return existed

    def mfa_challenge_user_id(self, challenge_token: object,
                              ip: str = "unknown",
                              require_same_ip: bool = True):
        """Audit12 M2: owner id of a LIVE challenge, else None.

        Read-only peek for the HTTP layer's rate-bucket choice: a
        live challenge (exists, unexpired, owner active, same IP
        where bound) spends the per-user "mfa" budget; junk /
        expired / wrong-IP tokens spend a separate per-IP probing
        bucket, so unauthenticated junk from a shared NAT address
        cannot burn a victim's second step. Consumes nothing, counts
        no attempt, and reveals nothing to the caller beyond which
        bucket the (already generic) refusal spent."""
        if not isinstance(challenge_token, str) or not challenge_token:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT c.user_id AS user_id, c.expires_at AS expires_at,"
                " c.ip AS ip, u.is_active AS is_active"
                " FROM mfa_challenges c JOIN users u ON u.id = c.user_id"
                " WHERE c.token_hash = ?",
                (_token_hash(challenge_token),)).fetchone()
        if row is None or row["expires_at"] <= self._now() \
                or not row["is_active"]:
            return None
        if require_same_ip:
            minted_ip = canonical_ip(row["ip"] or "")
            given_ip = canonical_ip(ip or "")[:64]
            concrete = ("", "unknown")
            if minted_ip not in concrete and given_ip not in concrete \
                    and minted_ip != given_ip:
                return None
        return row["user_id"]

    def complete_mfa_login(self, challenge_token: str, code: object,
                           ip: str = "unknown",
                           user_agent: str = "",
                           require_same_ip: bool = True) -> dict:
        """Second login step: challenge token + TOTP/recovery code ->
        session. Wrong codes count against the challenge AND the
        account (Audit5 M2: mfa_max_attempts wrong guesses across
        any challenges/IPs lock MFA guessing for
        mfa_code_lockout_seconds; password login still reaches
        step 2, a correct TOTP works again after the lockout, and
        Audit21 auth M2: a valid recovery code works even during
        it -- the lock throttles TOTP guessing, never the escape
        path).
        At mfa_max_attempts the challenge is burned and a fresh
        password login is required. Returns the authenticate()
        result shape plus ``mfa_method`` ('totp' or 'recovery').

        Audit3 L3: with ``require_same_ip`` (default) a challenge
        minted from a concrete IP only completes from that same IP,
        so a leaked challenge is not usable from anywhere. The check
        is skipped when either side has no concrete IP (''/'unknown',
        e.g. a caller that cannot supply one) and can be turned off
        explicitly for deployments whose client IP legitimately
        churns mid-login. User-Agent is recorded but deliberately
        not bound (browser updates change it; IP is the signal).
        An IP mismatch refuses generically WITHOUT consuming the
        code or an attempt, so the real user can still finish from
        the original IP. Callers must pass the trusted-proxy-aware
        client IP (app.py already resolves it for authenticate())."""
        if not isinstance(challenge_token, str) or not challenge_token:
            raise InvalidMfaCode()
        token_hash = _token_hash(challenge_token)
        with self._lock:
            # Audit5 M3: BEGIN IMMEDIATE serialises the whole
            # read-check-write across AuthService instances/processes
            # on one DB, so one challenge + one code can mint exactly
            # one session (busy_timeout makes the loser wait, then it
            # sees the challenge gone). Audit5 M2: the code check
            # goes through the per-account gate below, so wrong
            # guesses count against the account across challenges
            # and IPs, not just against one challenge.
            self._begin_immediate()
            # Audit23 auth L1: rollback on any failure shape
            # (poisoned challenge row included); commit-then-
            # raise paths leave in_transaction False.
            try:
                now = self._now()
                row = self._conn.execute(
                    "SELECT c.*, u.email AS email, u.role AS role,"
                    " u.is_active AS is_active, u.created_at AS u_created"
                    " FROM mfa_challenges c JOIN users u ON u.id = c.user_id"
                    " WHERE c.token_hash = ?", (token_hash,)).fetchone()
                if row is None or row["expires_at"] <= now \
                        or not row["is_active"]:
                    if row is not None:
                        self._conn.execute(
                            "DELETE FROM mfa_challenges WHERE token_hash = ?",
                            (token_hash,))
                        self._conn.commit()
                    else:
                        self._conn.rollback()
                    raise InvalidMfaCode()
                if require_same_ip:
                    # Audit6 L11: compare canonical forms, so a
                    # challenge minted via ::ffff:a.b.c.d completes
                    # from a.b.c.d (same client, other spelling).
                    minted_ip = canonical_ip(row["ip"] or "")
                    given_ip = canonical_ip(ip or "")[:64]
                    concrete = ("", "unknown")
                    if minted_ip not in concrete \
                            and given_ip not in concrete \
                            and minted_ip != given_ip:
                        self._conn.rollback()
                        raise InvalidMfaCode()
                user_id = row["user_id"]
                try:
                    method = self._mfa_code_gate_locked(
                        user_id, code, now, commit=False)
                except InvalidMfaCode as err:
                    if getattr(err, "mfa_locked", False):
                        # Account lockout (Audit5 M2): refuse without
                        # burning the challenge or counting a guess --
                        # no code was checked. Password login still
                        # reaches step 2; only MFA guesses are locked.
                        self._conn.rollback()
                        raise
                    # Wrong code: the gate already counted it against
                    # the account; count it against the challenge too
                    # and burn the challenge at its cap. One commit
                    # persists both counters atomically.
                    attempts = self._mfa_attempts_next(row["attempts"])  # Audit23 L1
                    if attempts >= self.config.mfa_max_attempts:
                        self._conn.execute(
                            "DELETE FROM mfa_challenges WHERE token_hash = ?",
                            (token_hash,))
                    else:
                        self._conn.execute(
                            "UPDATE mfa_challenges SET attempts = ?"
                            " WHERE token_hash = ?", (attempts, token_hash))
                    self._conn.commit()
                    raise
                except BaseException:
                    self._conn.rollback()
                    raise
                # Audit9 L4: consume the challenge AND mint the session
                # in this one BEGIN IMMEDIATE transaction. Previously the
                # challenge deletion committed first and create_session()
                # ran after, so a password change / MFA reset /
                # deactivation landing in that window (another instance
                # or process) evicted sessions and challenges, yet the
                # in-flight completion still minted a fresh session that
                # survived the eviction. Now the eviction either commits
                # first (challenge row gone / user inactive above) or
                # blocks on the write lock and then revokes this session
                # with all the others.
                try:
                    self._conn.execute(
                        "DELETE FROM mfa_challenges WHERE token_hash = ?",
                        (token_hash,))
                    token = self._insert_session_locked(
                        user_id, ip=canonical_ip(ip or "unknown")[:64],
                        user_agent=user_agent)
                except InvalidCredentials:
                    self._conn.rollback()
                    raise InvalidMfaCode() from None
                except BaseException:
                    self._conn.rollback()
                    raise
                self._conn.commit()
                ttl = (self.config.admin_session_ttl_seconds
                       if row["role"] == "admin"
                       else self.config.session_ttl_seconds)
                return {
                    "session_token": token,
                    "user": {"id": user_id, "email": row["email"],
                             "role": row["role"], "is_active": True,
                             "created_at": row["u_created"]},
                    "expires_at": now + ttl,
                    "mfa_method": method,
                }
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise

    # -- login -----------------------------------------------------------------

    def authenticate(self, email: str, password: str, ip: str = "unknown",
                     user_agent: str = "") -> dict:
        """Verify credentials and open a fresh session (rotation on login).

        Returns {"session_token", "user", "expires_at"}. Raises
        InvalidCredentials (generic) or RateLimited.

        Task 92: if the user has active TOTP MFA, a correct password
        mints NO session. The result is {"mfa_required": True,
        "challenge_token", "user", "expires_at"} and the caller must
        finish with complete_mfa_login(). MFA status is revealed only
        after a correct password, never to a password-less caller.
        """
        try:
            # strict=False: legacy accounts (pre-Audit6 L6 shape) can
            # still log in; new accounts cannot be created that way.
            email = _normalize_email(email, strict=False)
        except AuthError:
            # Same generic failure as a wrong password; still run the
            # dummy verify so the timing shape does not leak anything.
            # Task 59: through the semaphore too -- this path was the
            # unbounded parallel-scrypt hole Task 50 recorded. A busy
            # refusal here is identical to a known-account busy refusal.
            # Audit12 L9: malformed identifiers go through the SAME
            # throttle admission/recording as real ones (namespaced
            # label, shared pure-IP key) BEFORE the dummy verify --
            # previously they burned unthrottled scrypt forever for
            # direct library callers. RateLimited past the threshold
            # is identical to the wrong-password lockout.
            bad_ip = canonical_ip(ip or "unknown")[:64]
            label = "malformed:" + (
                email.strip().lower()[:MAX_EMAIL_LENGTH]
                if isinstance(email, str) else "")
            with self._lock:
                admitted = self._admit_login(label, bad_ip, self._now())
            try:
                self._verify(
                    password if isinstance(password, str) else "",
                    self._dummy_hash)
            except BaseException:
                with self._lock:
                    self._release_login(admitted)
                raise
            with self._lock:
                try:
                    self._record_login_failure(
                        label, bad_ip, self._now())
                finally:
                    self._release_login(admitted)
            raise InvalidCredentials() from None
        ip = canonical_ip(ip or "unknown")[:64]  # Audit6 L11
        # Phase 1 (lock, brief): throttle admission + snapshot the row.
        # The reservation keeps the rate limit exact while phase 2 runs
        # unlocked; a burst past the threshold is refused here, cheaply,
        # before any scrypt is burned.
        with self._lock:
            admitted = self._admit_login(email, ip, self._now())
            row = self._conn.execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()
            snapshot = dict(row) if row is not None else None
        # Phase 2 (NO lock): the expensive scrypt verify. Unknown users
        # verify against the dummy hash, same cost, same timing shape.
        # Session validation and every other request proceed meanwhile;
        # only CPU is shared, never the auth lock (Task 50).
        try:
            stored = (snapshot["password_hash"] if snapshot is not None
                      else self._dummy_hash)
            # Task 59: semaphore-bounded; queueing is identical for
            # known/unknown accounts. ServerBusy propagates after the
            # reservation is released below, with NO failure recorded:
            # a busy machine must not count towards anyone's lockout.
            _match_out: list = []
            verified = self._verify(
                password, stored, _match_out=_match_out)
            match = _match_out[0] if _match_out else None
            # Transparent hash upgrade if parameters were raised since;
            # hashed here, outside the lock, applied by CAS in phase 3.
            upgraded_hash = None
            if verified and snapshot is not None:
                parsed = _parse_stored_hash(stored)
                # Audit12 L6 + Audit21 auth L3: rehash ONLY when the
                # stored hash is not already canonical/current --
                # a legacy raw-bytes match (one-time migration to
                # NFC, after which every spelling verifies as
                # "nfc") or outdated scrypt parameters. An NFD
                # spelling matching the canonical hash ("nfc")
                # rehashes nothing: rotating password_hash on every
                # such login killed in-flight step-up proofs
                # (hash-equality recheck) for the same password.
                if parsed is not None and (
                        match == "legacy"
                        or parsed[0] < self.config.scrypt_n
                        or parsed[1] < SCRYPT_R
                        or parsed[2] < SCRYPT_P):
                    upgraded_hash = self._hash(password)
        except BaseException:
            with self._lock:
                self._release_login(admitted)
            raise
        # Phase 3 (lock, brief): record the outcome and release the
        # reservation in the same hold. The credential must still be the
        # one that was verified: if the password changed or the account
        # was deactivated/deleted during phase 2, this login fails
        # generically instead of minting a session on stale proof.
        # Audit16 auth M3: phase 3 runs under BEGIN IMMEDIATE from
        # the current-row re-read through the mint/challenge insert
        # (one commit at the end; _record_login_failure /
        # _clear_throttle / create_session all join this
        # transaction). The per-instance _lock alone did not
        # serialise against a second AuthService instance/process
        # on the same DB: its password change could commit between
        # the re-read here and create_session (which rechecks only
        # is_active), minting a session on the old password that
        # survived the eviction. Under BEGIN IMMEDIATE the eviction
        # either commits first (re-read sees the new hash -> generic
        # refusal) or waits behind this transaction (and then
        # revokes the session/challenge minted here).
        with self._lock:
            try:
                self._begin_immediate()
                now = self._now()
                current = None
                if snapshot is not None:
                    current = self._conn.execute(
                        "SELECT * FROM users WHERE id = ?",
                        (snapshot["id"],),
                    ).fetchone()
                if (not verified or snapshot is None or current is None
                        or not current["is_active"]
                        or current["password_hash"] != snapshot["password_hash"]):
                    # Audit17 auth L3: a VERIFIED password on a
                    # deactivated account (hash unchanged) is not a
                    # guessing failure -- recording it let whoever
                    # knows the password lock the account past
                    # reactivation. Refuse generically, record
                    # nothing, and clear nothing either (a refusal
                    # must not launder earlier wrong guesses). Wrong
                    # passwords, unknown/deleted accounts and stale
                    # (changed-hash) proofs still count as before.
                    verified_inactive = (
                        verified and snapshot is not None
                        and current is not None
                        and not current["is_active"]
                        and current["password_hash"]
                        == snapshot["password_hash"])
                    if not verified_inactive:
                        self._record_login_failure(email, ip, now)
                    self._conn.commit()  # persist the failure record
                    raise InvalidCredentials()
                self._clear_throttle(email, ip)
                if upgraded_hash is not None:
                    self._conn.execute(
                        "UPDATE users SET password_hash = ?, updated_at = ?"
                        " WHERE id = ? AND password_hash = ?",
                        (upgraded_hash, now, current["id"],
                         snapshot["password_hash"]),
                    )
                mfa = self._mfa_row(current["id"])
                if mfa is not None and mfa["status"] == "active":
                    # Task 92 second step: challenge, not a session.
                    # One live challenge per user -- a fresh password
                    # proof replaces any older unfinished attempt.
                    self._conn.execute(
                        "DELETE FROM mfa_challenges WHERE user_id = ?",
                        (current["id"],))
                    self._conn.execute(
                        "DELETE FROM mfa_challenges WHERE expires_at <= ?",
                        (now,))
                    challenge = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
                    expires = now + self.config.mfa_challenge_ttl_seconds
                    self._conn.execute(
                        "INSERT INTO mfa_challenges (token_hash, user_id,"
                        " created_at, expires_at, attempts, ip, user_agent)"
                        " VALUES (?, ?, ?, ?, 0, ?, ?)",
                        (_token_hash(challenge), current["id"], now,
                         expires, ip, (user_agent or "")[:256]))
                    self._conn.commit()
                    return {
                        "mfa_required": True,
                        "challenge_token": challenge,
                        "user": self._public_user(current),
                        "expires_at": expires,
                    }
                token = self.create_session(current["id"], ip=ip,
                                            user_agent=user_agent)
                # create_session joined this transaction (Audit9 L4
                # shape); commit throttle-clear + hash upgrade +
                # mint atomically, still under the write lock.
                self._conn.commit()
                ttl = (self.config.admin_session_ttl_seconds
                       if current["role"] == "admin"
                       else self.config.session_ttl_seconds)
                return {
                    "session_token": token,
                    "user": self._public_user(current),
                    "expires_at": now + ttl,
                }
            except BaseException:
                # Roll back anything still open (the failure path
                # above already committed its record; a failed
                # BEGIN -- leaked transaction -- is cleared here
                # too, Audit15 M1 shape) so no exit leaks the
                # write lock.
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
            finally:
                self._release_login(admitted)
