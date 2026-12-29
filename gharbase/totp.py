"""GharBase TOTP MFA primitives — Task 92 of 10,000 (Wave 12).

Python standard library only (hmac / hashlib / base64 / secrets):
RFC 4226 HOTP and RFC 6238 TOTP exactly as authenticator apps
(Google Authenticator, Microsoft Authenticator, FreeOTP, Aegis, ...)
implement them — SHA-1, 30-second period, 6 digits. No QR-code
library exists in the stdlib, so enrolment shows the secret and the
``otpauth://`` URI as text for manual entry; nothing here claims a
QR code is generated.

Storage truth (stated in the Hindi docs too): a TOTP secret cannot
be hashed like a password — the server must recompute the same code
the phone shows, so the secret itself is stored in the database.
Whoever reads the database file (or an unencrypted backup of it)
can mint valid codes and MFA stops protecting that account. The DB
file is owner-only (0600); encrypted backup is the safe way to move
it. Recovery codes are different: they are high-entropy random
strings checked by equality, so only their SHA-256 hashes are
stored, never the codes themselves.
"""

from __future__ import annotations

import base64
import hashlib
import math
import hmac
import secrets
import struct
from urllib.parse import quote

__all__ = [
    "SECRET_BYTES",
    "PERIOD_SECONDS",
    "DIGITS",
    "RECOVERY_CODE_COUNT",
    "generate_secret_b32",
    "decode_secret_b32",
    "hotp",
    "totp_at",
    "counter_at",
    "match_totp_counter",
    "otpauth_uri",
    "generate_recovery_codes",
    "normalize_recovery_code",
    "hash_recovery_code",
]

SECRET_BYTES = 20          # 160 bits, RFC 4226 section 4 recommendation
PERIOD_SECONDS = 30
DIGITS = 6
RECOVERY_CODE_COUNT = 10

# 32 unambiguous symbols (no 0/O, 1/I/L) -> 12 chars = 60 bits per code.
_RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_RECOVERY_CHARS = 12


def generate_secret_b32() -> str:
    """Fresh enrolment secret, base32 without padding (authenticator
    apps accept the unpadded form; manual entry stays short)."""
    raw = secrets.token_bytes(SECRET_BYTES)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def decode_secret_b32(secret_b32: str) -> bytes:
    """Decode a base32 secret, tolerating the shapes manual entry
    produces: lowercase, spaces, hyphens, missing padding.

    Raises ValueError on anything that is not a plausible secret
    (bad alphabet, or under 10 bytes / 80 bits)."""
    if type(secret_b32) is not str:
        # Fuzz round 34: evil str subclass __len__ raised raw.
        raise ValueError("TOTP secret sahi nahi hai.")
    # Fuzz round 9 (Task 368): a megabyte of base32 decoded to a
    # huge "secret" (unbounded work/memory). Real secrets here are
    # 20 bytes; allow generous headroom, refuse the rest up front.
    if len(secret_b32) > 512:
        raise ValueError("TOTP secret sahi nahi hai.")
    cleaned = "".join(secret_b32.split()).replace("-", "").upper()
    cleaned = cleaned.rstrip("=")
    if not cleaned or len(cleaned) > 128:
        raise ValueError("TOTP secret sahi nahi hai.")
    padded = cleaned + "=" * (-len(cleaned) % 8)
    try:
        raw = base64.b32decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise ValueError("TOTP secret sahi nahi hai.") from None
    if len(raw) < 10:
        raise ValueError("TOTP secret bahut chhota hai.")
    if len(raw) > 64:
        raise ValueError("TOTP secret sahi nahi hai.")
    return raw


_DIGESTS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256,
            "sha512": hashlib.sha512}


def _check_secret(secret) -> bytes:
    # Fuzz round 9: str/None/empty secrets crashed hmac untyped (or
    # silently minted codes from an empty key).
    if not isinstance(secret, (bytes, bytearray)) \
            or not (10 <= len(secret) <= 64):
        raise ValueError("TOTP secret sahi nahi hai.")
    return bytes(secret)


def _check_digits(digits) -> int:
    # digits=0/-1 produced nonsense codes; digits=100000 built a
    # giant int/string (DoS shape).
    if isinstance(digits, bool) or not isinstance(digits, int) \
            or not (4 <= digits <= 10):
        raise ValueError("TOTP digits sahi nahi hain.")
    return digits


def hotp(secret: bytes, counter: int, *, digits: int = DIGITS,
         digest: str = "sha1") -> str:
    """RFC 4226 HOTP: HMAC over the 8-byte big-endian counter,
    dynamic truncation, ``digits`` decimal digits, zero-padded."""
    secret = _check_secret(secret)
    digits = _check_digits(digits)
    if isinstance(counter, bool) or not isinstance(counter, int) \
            or not (0 <= counter < 2 ** 64):
        raise ValueError("counter sahi nahi hai.")
    if not isinstance(digest, str) or digest not in _DIGESTS:
        raise ValueError("TOTP digest sahi nahi hai.")
    mac = hmac.new(secret, struct.pack(">Q", counter),
                   _DIGESTS[digest]).digest()
    offset = mac[-1] & 0x0F
    binary = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFF_FFFF
    return str(binary % (10 ** digits)).zfill(digits)


def counter_at(at_time: float, *, period: int = PERIOD_SECONDS) -> int:
    # Fuzz round 9: period=0 divided by zero, NaN/inf/str times
    # crashed untyped, negative period silently inverted counters.
    if isinstance(period, bool) or not isinstance(period, int) \
            or not (1 <= period <= 86400):
        raise ValueError("TOTP period sahi nahi hai.")
    # Fuzz round 23 (Task 452): math.isfinite(10**400) raised raw
    # OverflowError, and a huge finite time counted past hotp's
    # 2**64 counter bound. Bound before any float conversion.
    if isinstance(at_time, bool) \
            or not isinstance(at_time, (int, float)) \
            or at_time < 0 or at_time >= 2 ** 64 \
            or (isinstance(at_time, float)
                and not math.isfinite(at_time)):
        raise ValueError("TOTP samay sahi nahi hai.")
    return int(at_time // period)


def totp_at(secret: bytes, at_time: float, *, period: int = PERIOD_SECONDS,
            digits: int = DIGITS, digest: str = "sha1") -> str:
    """RFC 6238 TOTP for one instant."""
    return hotp(secret, counter_at(at_time, period=period),
                digits=digits, digest=digest)


def _normalize_code(code: object, digits: int) -> str | None:
    # Fuzz round 19: digits=True/6.0 matched len() by equality and a
    # 100k-digit code normalised whole; absurd shapes are a wrong
    # code (None), never an accepted one.
    try:
        digits = _check_digits(digits)
    except ValueError:
        return None
    if not isinstance(code, str) or len(code) > 64:
        return None
    cleaned = "".join(code.split()).replace("-", "")
    # Audit5 L1: Unicode digits pass isdigit() but crash
    # hmac.compare_digest on non-ASCII str (500, attempt uncounted).
    if len(cleaned) != digits or not cleaned.isascii() \
            or not cleaned.isdigit():
        return None
    return cleaned


def match_totp_counter(secret: bytes, code: object, at_time: float, *,
                       window: int = 1, period: int = PERIOD_SECONDS,
                       digits: int = DIGITS) -> int | None:
    """Return the counter ``code`` matches within +-``window`` steps of
    ``at_time``, or None. Every candidate in the window is computed
    and compared with hmac.compare_digest (no early exit on the
    matching step). The caller stores the matched counter and refuses
    any counter <= the last accepted one, so a code can never be
    replayed inside its validity window."""
    # Fuzz round 9: window=10**9 looped effectively forever (DoS);
    # absurd shapes answer None like a wrong code, never raise/hang.
    if isinstance(window, bool) or not isinstance(window, int) \
            or not (0 <= window <= 10):
        return None
    try:
        _check_secret(secret)
        digits = _check_digits(digits)
        centre = counter_at(at_time, period=period)
    except ValueError:
        return None
    cleaned = _normalize_code(code, digits)
    if cleaned is None:
        return None
    matched: int | None = None
    for counter in range(centre - window, centre + window + 1):
        if counter < 0:
            continue
        candidate = hotp(secret, counter, digits=digits)
        if hmac.compare_digest(candidate, cleaned):
            matched = counter
    return matched


def otpauth_uri(secret_b32: str, account: str,
                issuer: str = "GharBase") -> str:
    """The otpauth:// URI authenticator apps parse. Shown as text
    (no QR library in stdlib); the secret inside it is the same
    shown-once secret, so the URI is exactly as sensitive."""
    # Fuzz round 9: None/int account/issuer and lone surrogates
    # crashed quote() untyped or minted a URI for "None"; a bad
    # secret was embedded unchecked.
    decode_secret_b32(secret_b32)  # validates; raises ValueError
    for value in (account, issuer):
        # Fuzz round 30: control characters (and padding spaces
        # the authenticator may trim differently) were
        # percent-encoded into the label, so the enrolled
        # account could render as a different account.
        if not isinstance(value, str) or not value.strip() \
                or value != value.strip() or len(value) > 254 \
                or any(ord(ch) < 0x20 or ord(ch) == 0x7f
                       for ch in value):
            raise ValueError("otpauth account/issuer sahi nahi hai.")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError(
                "otpauth account/issuer sahi nahi hai.") from None
    label = quote(f"{issuer}:{account}", safe="")
    return (
        f"otpauth://totp/{label}"
        f"?secret={quote(secret_b32, safe='')}"
        f"&issuer={quote(issuer, safe='')}"
        f"&algorithm=SHA1&digits={DIGITS}&period={PERIOD_SECONDS}"
    )


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Shown-once recovery codes, grouped XXXX-XXXX-XXXX for copying
    onto paper. Only hashes of these are ever stored."""
    # Fuzz round 8 (Task 352): an absurd count generated unbounded
    # codes (CPU/memory); a float/str/bool crashed untyped.
    if isinstance(count, bool) or not isinstance(count, int) \
            or not (0 <= count <= 64):
        raise ValueError("Recovery code count sahi nahi hai.")
    codes = []
    for _ in range(count):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET)
                      for _ in range(_RECOVERY_CHARS))
        codes.append(f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}")
    return codes


def normalize_recovery_code(code: object) -> str | None:
    """Canonical form for hashing: uppercase, separators removed.
    Returns None for shapes that cannot be a recovery code."""
    if not isinstance(code, str):
        return None
    cleaned = "".join(code.split()).replace("-", "").upper()
    if len(cleaned) != _RECOVERY_CHARS or \
            any(c not in _RECOVERY_ALPHABET for c in cleaned):
        return None
    return cleaned


def hash_recovery_code(code: str) -> str:
    """SHA-256 of the normalised code. 60 bits of randomness makes a
    fast hash safe here (unlike human passwords, which get scrypt)."""
    normalized = normalize_recovery_code(code)
    if normalized is None:
        raise ValueError("Recovery code sahi nahi hai.")
    return hashlib.sha256(normalized.encode("ascii")).hexdigest()
