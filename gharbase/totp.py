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
    if not isinstance(secret_b32, str):
        raise ValueError("TOTP secret sahi nahi hai.")
    cleaned = "".join(secret_b32.split()).replace("-", "").upper()
    cleaned = cleaned.rstrip("=")
    if not cleaned:
        raise ValueError("TOTP secret sahi nahi hai.")
    padded = cleaned + "=" * (-len(cleaned) % 8)
    try:
        raw = base64.b32decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise ValueError("TOTP secret sahi nahi hai.") from None
    if len(raw) < 10:
        raise ValueError("TOTP secret bahut chhota hai.")
    return raw


def hotp(secret: bytes, counter: int, *, digits: int = DIGITS,
         digest: str = "sha1") -> str:
    """RFC 4226 HOTP: HMAC over the 8-byte big-endian counter,
    dynamic truncation, ``digits`` decimal digits, zero-padded."""
    if counter < 0:
        raise ValueError("counter negative nahi ho sakta.")
    mac = hmac.new(secret, struct.pack(">Q", counter),
                   getattr(hashlib, digest)).digest()
    offset = mac[-1] & 0x0F
    binary = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFF_FFFF
    return str(binary % (10 ** digits)).zfill(digits)


def counter_at(at_time: float, *, period: int = PERIOD_SECONDS) -> int:
    return int(at_time // period)


def totp_at(secret: bytes, at_time: float, *, period: int = PERIOD_SECONDS,
            digits: int = DIGITS, digest: str = "sha1") -> str:
    """RFC 6238 TOTP for one instant."""
    return hotp(secret, counter_at(at_time, period=period),
                digits=digits, digest=digest)


def _normalize_code(code: object, digits: int) -> str | None:
    if not isinstance(code, str):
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
    cleaned = _normalize_code(code, digits)
    if cleaned is None:
        return None
    centre = counter_at(at_time, period=period)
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
