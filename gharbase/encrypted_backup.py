"""GharBase encrypted backup (Task 61 of 10,000) -- OPT-IN only.

The plain backup path in :mod:`gharbase.backup` is unchanged and still
honestly labelled NOT encrypted. This module wraps that ZIP in a vetted
AEAD stream when the owner explicitly asks for a password:

- Cipher: libsodium ``crypto_secretstream_xchacha20poly1305`` -- a
  battle-tested streaming AEAD (XChaCha20-Poly1305) that detects
  modification, truncation, reordering and duplication of chunks.
  Nothing is hand-rolled: Python stdlib has no AEAD, so the primitive
  comes from the system libsodium shared library (ISC licence),
  called through ctypes with fully declared prototypes.
- Key: ``hashlib.scrypt`` (stdlib) over the owner's password with a
  fresh 16-byte random salt, n=32768, r=8, p=1 (same cost family as
  auth password hashing). The password itself is never stored,
  logged, or written anywhere.
- The JSON header (KDF parameters, salt, stream header, chunk size)
  is passed as additional data to every chunk, so header tampering
  fails authentication instead of silently changing parameters.

Fail-closed rules:
- If libsodium is not present / too old, encrypted backup REFUSES
  with a Hindi+English explanation. It never falls back to writing a
  plaintext file the owner believes is encrypted.
- Wrong password, tampered bytes, truncation, or trailing garbage:
  clean Hindi refusal, no plaintext output file left behind.
- Restore decrypts to a temp file, then the existing
  verify-then-restore path runs unchanged (manifest hashes, zip-slip,
  staging, integrity_check) before anything is swapped into place.
- Losing the password means losing the backup. There is no recovery
  key and no back door; the UI/docs must say so before creation.

File format (``.gbenc``)::

    "GBENC1\\n"                       magic
    uint32be header_len               length of header JSON
    header JSON (utf-8)               format/kdf/cipher/stream header
    chunks: uint32be ct_len + ciphertext   (plaintext 64 KiB per chunk,
                                            last chunk carries FINAL tag)
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import json
import os
import secrets
import shutil
import struct
import tempfile
import unicodedata
from pathlib import Path

from .backup import (BackupError, clear_restored_destination,
                     create_backup, restore_backup,
                     revoke_restored_credentials_detailed,
                     verify_backup)

__all__ = [
    "EncryptedBackupError",
    "EncryptedBackupUnavailable",
    "WrongPasswordError",
    "libsodium_status",
    "encrypt_backup_file",
    "decrypt_backup_file",
    "create_encrypted_backup",
    "verify_encrypted_backup",
    "restore_encrypted_backup",
    "MAGIC",
    "MIN_PASSWORD_CHARS",
    "MAX_DECRYPT_PLAIN_BYTES",
]

MAGIC = b"GBENC1\n"
FORMAT_NAME = "gharbase-encrypted-backup"
FORMAT_VERSION = 1
CHUNK_PLAINTEXT = 64 * 1024
MIN_PASSWORD_CHARS = 12
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 32768, 8, 1
_SALT_BYTES = 16
_KEY_BYTES = 32
_MAX_HEADER_BYTES = 64 * 1024
# Sanity caps so a hostile header cannot force huge allocations / KDF cost.
_MAX_CHUNK_CIPHERTEXT = CHUNK_PLAINTEXT + 1024
_MAX_SCRYPT_N = 2**20
# Audit5 L8: per-parameter caps alone allowed n=2^20, r=32, p=16 --
# combined scrypt work 512x the shipped parameters and ~4 GiB of
# KDF memory, which hashlib.scrypt refused with a raw ValueError
# (maxmem) escaping decrypt. Cap the COMBINED work and memory:
# shipped params are n=32768, r=8, p=1 (work 262,144, memory
# ~33.5 MiB); the caps below allow 4x work / ~4x memory for future
# parameter bumps and refuse everything beyond BEFORE deriving.
_MAX_SCRYPT_WORK = 2**20            # n * r * p
_MAX_SCRYPT_MEMORY = 128 * 1024 * 1024  # ~128 * n * r bytes
# Audit5 L8: total decrypted-plaintext cap. A plain backup's payload
# is already capped at 10 GiB decompressed (backup.DEFAULT_MAX_
# TOTAL_BYTES); the ZIP container adds manifest/headers, so 16 GiB
# never refuses a backup verify_backup would accept, while a
# hostile .gbenc stream aborts instead of filling the disk.
MAX_DECRYPT_PLAIN_BYTES = 16 * 1024**3


class EncryptedBackupError(BackupError):
    """Encrypted-backup failure (message is Hindi-first, English after)."""


class EncryptedBackupUnavailable(EncryptedBackupError):
    """No vetted AEAD library on this machine; refusing, not faking."""


class WrongPasswordError(EncryptedBackupError):
    """Password wrong or file tampered (indistinguishable by design)."""


_HI_UNAVAILABLE = (
    "Encrypted backup is machine par nahi ban sakta: vetted crypto "
    "library (libsodium) nahi mili. Plain backup chupke se NAHI banaya "
    "gaya hai. (Encrypted backup unavailable: libsodium not found; "
    "no plaintext fallback was written.)"
)
_HI_WRONG = (
    "Password galat hai ya backup file kharab/badli hui hai. Kuch bhi "
    "restore nahi hua. (Wrong password or tampered backup; nothing "
    "was restored.)"
)
_HI_WEAK = (
    f"Backup password kam se kam {MIN_PASSWORD_CHARS} akshar ka rakho "
    "-- sirf khaali jagah, ek hi pattern baar-baar (abcdabcd), "
    "seedhi ginti/akshar-kram (1234567890123, abcdefghijkl), ya "
    "aam password nahi chalega -- aur kahin surakshit likh kar "
    "rakho; password kho gaya to backup hamesha ke liye gaya, "
    "koi recovery nahi hai. (Use at least "
    f"{MIN_PASSWORD_CHARS} characters, not only spaces, a "
    "repeated pattern, a straight sequence, or a common "
    "password; a lost password means a lost backup, there is "
    "no recovery.)"
)
# Audit7 L13: length-only accepted 12 spaces. A tiny common-password
# deny-list plus whitespace/repetition checks; this is a floor, not
# a strength meter -- a long passphrase remains the advice.
_COMMON_PASSWORDS = frozenset({
    "password123", "password1234", "password12345", "123456789012",
    "1234567890", "qwerty123456", "qwertyuiop12", "letmein12345",
    "admin1234567", "gharbase1234", "iloveyou1234", "welcome12345",
    "changeme1234", "secret123456",
})


# --------------------------------------------------------------------------
# libsodium loading (declared prototypes only; see Task 61 report for why
# a bare ctypes call without restype segfaulted during research)
# --------------------------------------------------------------------------

_lib = None
_lib_tried = False


def _load_libsodium():
    """Return the loaded libsodium CDLL or raise Unavailable (cached)."""
    global _lib, _lib_tried
    if _lib_tried:
        if _lib is None:
            raise EncryptedBackupUnavailable(_HI_UNAVAILABLE)
        return _lib
    _lib_tried = True
    candidates = []
    found = ctypes.util.find_library("sodium")
    if found:
        candidates.append(found)
    candidates += ["libsodium.so.23", "libsodium.so", "libsodium.dll",
                   "libsodium.dylib"]
    lib = None
    for name in candidates:
        try:
            lib = ctypes.CDLL(name)
            break
        except OSError:
            continue
    if lib is None:
        raise EncryptedBackupUnavailable(_HI_UNAVAILABLE)
    try:
        _declare_prototypes(lib)
        if lib.sodium_init() < 0:
            raise EncryptedBackupUnavailable(_HI_UNAVAILABLE)
        version = lib.sodium_version_string().decode("ascii", "replace")
        parts = tuple(int(p) for p in version.split(".")[:3])
        # secretstream_xchacha20poly1305 exists since libsodium 1.0.14.
        if parts < (1, 0, 14):
            raise EncryptedBackupUnavailable(_HI_UNAVAILABLE)
        if lib.crypto_secretstream_xchacha20poly1305_keybytes() != _KEY_BYTES:
            raise EncryptedBackupUnavailable(_HI_UNAVAILABLE)
    except (AttributeError, ValueError):
        raise EncryptedBackupUnavailable(_HI_UNAVAILABLE) from None
    _lib = lib
    return lib


def _declare_prototypes(lib) -> None:
    vp, sz, i = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int
    lib.sodium_init.argtypes, lib.sodium_init.restype = [], i
    lib.sodium_version_string.argtypes = []
    lib.sodium_version_string.restype = ctypes.c_char_p
    for name in ("keybytes", "headerbytes", "abytes", "statebytes"):
        fn = getattr(lib, f"crypto_secretstream_xchacha20poly1305_{name}")
        fn.argtypes, fn.restype = [], sz
    lib.crypto_secretstream_xchacha20poly1305_init_push.argtypes = [vp, vp, vp]
    lib.crypto_secretstream_xchacha20poly1305_init_push.restype = i
    lib.crypto_secretstream_xchacha20poly1305_push.argtypes = [
        vp, vp, ctypes.POINTER(ctypes.c_ulonglong), vp, ctypes.c_ulonglong,
        vp, ctypes.c_ulonglong, ctypes.c_ubyte]
    lib.crypto_secretstream_xchacha20poly1305_push.restype = i
    lib.crypto_secretstream_xchacha20poly1305_init_pull.argtypes = [vp, vp, vp]
    lib.crypto_secretstream_xchacha20poly1305_init_pull.restype = i
    lib.crypto_secretstream_xchacha20poly1305_pull.argtypes = [
        vp, vp, ctypes.POINTER(ctypes.c_ulonglong), ctypes.POINTER(ctypes.c_ubyte),
        vp, ctypes.c_ulonglong, vp, ctypes.c_ulonglong]
    lib.crypto_secretstream_xchacha20poly1305_pull.restype = i
    lib.crypto_secretstream_xchacha20poly1305_tag_final.argtypes = []
    lib.crypto_secretstream_xchacha20poly1305_tag_final.restype = ctypes.c_ubyte
    lib.sodium_memzero.argtypes, lib.sodium_memzero.restype = [vp, sz], None


def libsodium_status() -> dict:
    """{'available': bool, 'version': str|None} -- never raises."""
    try:
        lib = _load_libsodium()
    except EncryptedBackupUnavailable:
        return {"available": False, "version": None}
    return {"available": True,
            "version": lib.sodium_version_string().decode("ascii", "replace")}


def _state_buffer(lib):
    size = lib.crypto_secretstream_xchacha20poly1305_statebytes()
    # uint64 array => 8-byte alignment for the opaque state struct.
    return (ctypes.c_uint64 * ((size + 7) // 8))()


def _derive_key(password: str, salt: bytes, n: int, r: int, p: int,
                *, _legacy_raw: bool = False) -> bytes:
    # Fuzz round 14: absurd password/salt/params leaked raw
    # UnicodeEncodeError/TypeError/ValueError from scrypt. Bounds
    # mirror the header caps; shipped params are inside them.
    if not isinstance(password, str) or not password \
            or len(password) > 1024 \
            or not isinstance(salt, (bytes, bytearray)) \
            or not 16 <= len(salt) <= 64 \
            or any(isinstance(v, bool) or not isinstance(v, int)
                   for v in (n, r, p)) \
            or n < 2 or n > _MAX_SCRYPT_N or n & (n - 1) \
            or not 1 <= r <= 32 or not 1 <= p <= 16 \
            or n * r * p > _MAX_SCRYPT_WORK \
            or 128 * n * r > _MAX_SCRYPT_MEMORY:
        raise EncryptedBackupError(_HI_WRONG)
    # Audit22 platform L3: NFC-normalise like auth passwords
    # (Audit12 L6), so the composed/decomposed spellings of
    # one password derive one key. _legacy_raw is the
    # decrypt-only fallback for .gbenc files created before
    # this fix with a non-NFC spelling.
    if not _legacy_raw:
        password = unicodedata.normalize("NFC", password)
    try:
        password_bytes = password.encode("utf-8")
    except UnicodeEncodeError:
        raise EncryptedBackupError(_HI_WRONG) from None
    try:
        return hashlib.scrypt(password_bytes, salt=bytes(salt), n=n, r=r,
                              p=p, dklen=_KEY_BYTES,
                              maxmem=256 * 1024 * 1024)
    except (ValueError, MemoryError, OverflowError) as exc:
        raise EncryptedBackupError(_HI_WRONG) from exc


_KEYBOARD_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl",
                  "zxcvbnm")


def _is_patterned_password(text: str) -> bool:
    """Audit13 L10: patterned passwords the length/distinct floor
    accepted (``abcdabcdabcd``, ``1234567890123``) for an
    offline-attackable .gbenc file. Checked on the casefolded,
    whitespace-free form so spacing/case cannot disguise them:

    - periodic: the whole password is a repeated unit
      (``abc123abc123``, ``passwordpassword``), partial final
      repeat included;
    - a straight run of >= 6 in digits/letters, either direction
      (``123456``, ``fedcba``), or a constant-step run of >= 8
      (``13579246``);
    - a keyboard-row run of >= 6, either direction
      (``qwerty``, ``asdfgh``, ``zxcvbn``).

    This is still a floor, not a strength meter: a short run
    inside a real passphrase (``sahi-password-123``) passes."""
    # Fuzz round 21 (Task 444): non-text crashed casefold raw;
    # absurd shapes are judged patterned (weak), never accepted.
    if not isinstance(text, str):
        return True
    s = "".join(text[:16384].casefold().split())
    if len(s) < MIN_PASSWORD_CHARS:
        return False
    # Bounded sample: a megabyte password must not turn the
    # period search quadratic. A repeated unit shows within the
    # first 8192 chars for any period up to 4096.
    sample = s[:8192]
    for period in range(1, len(sample) // 2 + 1):
        if sample[period:] == sample[:-period]:
            return True
    # Straight / constant-step runs within one character class.
    def _class(ch: str):
        if ch.isdigit():
            return "d"
        if "a" <= ch <= "z":
            return "a"
        return None
    run = 1
    step = None
    for prev, cur in zip(sample, sample[1:]):
        if _class(prev) is None or _class(prev) != _class(cur):
            run, step = 1, None
            continue
        delta = ord(cur) - ord(prev)
        if delta == 0:
            run, step = 1, None
        elif step is None or delta == step:
            run += 1
            step = delta
            if (abs(step) == 1 and run >= 6) or run >= 8:
                return True
        else:
            run, step = 2, delta
    for row in _KEYBOARD_ROWS:
        for i in range(len(sample) - 5):
            window = sample[i:i + 6]
            if window in row or window in row[::-1]:
                return True
    return False


# Audit19 platform L5: the deny-list was exact-match on the
# stripped lowercase password, so one trailing punctuation
# character evaded it (Password1234! accepted), and a password
# built only from short straight/keyboard chunks
# (abcd1234!xyz) saw no run long enough to refuse. Normalise
# before judging: leet-fold, drop punctuation, strip a
# trailing digit tail off a common core word. This stays a
# floor: a passphrase merely containing a common word
# (sahi-password-123, mera-lamba-passphrase-42) passes.
_COMMON_CORES = frozenset({
    "password", "qwerty", "letmein", "admin", "gharbase",
    "iloveyou", "welcome", "changeme", "secret", "abcd",
    "passw0rd".replace("0", "o"),
})
# Digit leets (1/3) are not folded: they are usually the
# digit tail itself, and folding them hid the core word.
_LEET_FOLD = str.maketrans({"@": "a", "0": "o",
                            "$": "s", "!": "i"})


def _is_common_password(password: str) -> bool:
    if not isinstance(password, str):
        return True
    s = password.strip().lower()
    # Judge folded and unfolded forms: leet-folding turns the
    # digit tail itself (1234 -> l234), so neither form alone
    # sees both p@ssw0rd and Password1234!.
    trimmed = s.strip("!@#$%^&*._-+=~")
    variants = {
        "".join(ch for ch in form if ch.isalnum())
        for form in (s, s.translate(_LEET_FOLD), trimmed,
                     trimmed.translate(_LEET_FOLD))}
    alnum = "".join(ch for ch in s if ch.isalnum())
    if s in _COMMON_PASSWORDS \
            or variants & _COMMON_PASSWORDS:
        return True
    for variant in variants:
        core = variant.rstrip("0123456789")
        # A folded "1" can leave one stray "l" on the core.
        for cand in (core, core[:-1] if core.endswith("l")
                     else core):
            if cand in _COMMON_CORES \
                    and len(variant) - len(cand) <= 7:
                return True
    # Chunk-built: nearly every alnum char sits in a length-3
    # straight (abc/321) or keyboard-row (qwe/asd) window.
    if 10 <= len(alnum) <= 20:
        covered = set()
        rows = _KEYBOARD_ROWS + tuple(
            row[::-1] for row in _KEYBOARD_ROWS)
        for i in range(len(alnum) - 2):
            w = alnum[i:i + 3]
            straight = (
                (w.isalpha() or w.isdigit())
                and ord(w[1]) - ord(w[0])
                == ord(w[2]) - ord(w[1])
                and abs(ord(w[1]) - ord(w[0])) == 1)
            if straight or any(w in row for row in rows):
                covered.update((i, i + 1, i + 2))
        if len(covered) >= 0.8 * len(alnum):
            return True
    return False


def _check_password_strength(password: str) -> None:
    # Fuzz round 5 (Task 317): a lone-surrogate password passed
    # strength, then crashed scrypt's utf-8 encode raw on encrypt.
    if isinstance(password, str):
        try:
            password.encode("utf-8")
        except UnicodeEncodeError:
            raise EncryptedBackupError(_HI_WEAK) from None
    if not isinstance(password, str) or len(password) > 1024 \
            or len(password.strip()) < MIN_PASSWORD_CHARS \
            or len(set(password.strip())) < 4 \
            or _is_common_password(password) \
            or _is_patterned_password(password.strip()):
        raise EncryptedBackupError(_HI_WEAK)


def _enc_path(value, what: str = "backup") -> Path:
    """Fuzz round 31 (Task 484): absurd path shapes (None/int/
    bytes/list, lone surrogate, 100k chars, empty) leaked raw
    TypeError/OSError -- or an unencodable, unbounded echo of the
    path itself -- out of every encrypted-backup entry point.
    Validate shape first; the refusal names only the type."""
    try:
        text = os.fspath(value)
    except (TypeError, ValueError):
        raise EncryptedBackupError(
            f"{what} path sahi nahi hai "
            f"({type(value).__name__}). (Invalid {what} path.)"
        ) from None
    if not isinstance(text, str) or not text or len(text) > 4096:
        raise EncryptedBackupError(
            f"{what} path sahi nahi hai "
            f"({type(value).__name__}). (Invalid {what} path.)")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise EncryptedBackupError(
            f"{what} path sahi nahi hai (unencodable). "
            f"(Invalid {what} path.)") from None
    return Path(text)


def _short_path(path: Path) -> str:
    """Bounded encodable path echo for refusal messages."""
    return str(path).encode(
        "utf-8", "backslashreplace").decode("utf-8")[:200]


def _atomic_write(out_path: Path, write_fn) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=out_path.name + ".", suffix=".tmp",
                                    dir=str(out_path.parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            write_fn(fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, out_path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


# --------------------------------------------------------------------------
# Encrypt / decrypt a plain backup ZIP
# --------------------------------------------------------------------------

def encrypt_backup_file(plain_zip, out_path, password: str) -> dict:
    """Encrypt an existing plain backup ZIP to ``out_path`` (.gbenc)."""
    _check_password_strength(password)
    plain_zip = _enc_path(plain_zip)
    out_path = _enc_path(out_path, "output")
    lib = _load_libsodium()
    if not plain_zip.is_file():
        raise EncryptedBackupError(
            f"backup file nahi mili: {_short_path(plain_zip)}")
    if plain_zip.resolve() == out_path.resolve():
        raise EncryptedBackupError(
            "Encrypted file plain file ke upar nahi likhi jayegi. "
            "(Refusing to overwrite the plain backup in place.)")

    salt = secrets.token_bytes(_SALT_BYTES)
    key = bytearray(_derive_key(password, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P))
    header_bytes_len = lib.crypto_secretstream_xchacha20poly1305_headerbytes()
    stream_header = ctypes.create_string_buffer(header_bytes_len)
    state = _state_buffer(lib)
    key_buf = (ctypes.c_ubyte * _KEY_BYTES).from_buffer(key)
    if lib.crypto_secretstream_xchacha20poly1305_init_push(
            state, stream_header, key_buf) != 0:
        lib.sodium_memzero(key_buf, _KEY_BYTES)
        raise EncryptedBackupError("Encryption shuru nahi ho payi. "
                                   "(Encryption init failed.)")
    header = {
        "format": FORMAT_NAME, "version": FORMAT_VERSION,
        "cipher": "libsodium-secretstream-xchacha20poly1305",
        "kdf": {"name": "scrypt", "n": _SCRYPT_N, "r": _SCRYPT_R,
                "p": _SCRYPT_P, "salt_b64": base64.b64encode(salt).decode()},
        "chunk_plaintext_bytes": CHUNK_PLAINTEXT,
        "stream_header_b64": base64.b64encode(stream_header.raw).decode(),
        "note_hi": "Ye backup password se encrypted hai. Password kho "
                   "gaya to backup hamesha ke liye gaya.",
    }
    header_json = json.dumps(header, ensure_ascii=False,
                             sort_keys=True).encode("utf-8")
    abytes = lib.crypto_secretstream_xchacha20poly1305_abytes()
    tag_final = lib.crypto_secretstream_xchacha20poly1305_tag_final()
    total_plain = 0

    def write_all(fh):
        nonlocal total_plain
        fh.write(MAGIC)
        fh.write(struct.pack(">I", len(header_json)))
        fh.write(header_json)
        with open(plain_zip, "rb") as src:
            while True:
                chunk = src.read(CHUNK_PLAINTEXT)
                nxt = src.read(1) if len(chunk) == CHUNK_PLAINTEXT else b""
                final = not nxt
                if nxt:  # peeked one byte too far: rewind it
                    src.seek(-1, os.SEEK_CUR)
                total_plain += len(chunk)
                ct = ctypes.create_string_buffer(len(chunk) + abytes)
                ct_len = ctypes.c_ulonglong(0)
                pt_buf = (ctypes.c_ubyte * max(len(chunk), 1)).from_buffer_copy(chunk)
                ad_buf = (ctypes.c_ubyte * len(header_json)).from_buffer_copy(header_json)
                rc = lib.crypto_secretstream_xchacha20poly1305_push(
                    state, ct, ctypes.byref(ct_len), pt_buf, len(chunk),
                    ad_buf, len(header_json), tag_final if final else 0)
                if rc != 0:
                    raise EncryptedBackupError(
                        "Encryption beech mein fail ho gayi; aadhi file "
                        "nahi rakhi gayi. (Encryption failed mid-stream.)")
                fh.write(struct.pack(">I", ct_len.value))
                fh.write(ct.raw[:ct_len.value])
                if final:
                    break

    try:
        _atomic_write(out_path, write_all)
    finally:
        lib.sodium_memzero(key_buf, _KEY_BYTES)
    return {"encrypted": True, "cipher": header["cipher"],
            "plain_bytes": total_plain, "output": str(out_path)}


def _read_header(fh) -> tuple[dict, bytes]:
    magic = fh.read(len(MAGIC))
    if magic != MAGIC:
        raise EncryptedBackupError(
            "Ye GharBase encrypted backup file nahi lagti. "
            "(Not a GharBase encrypted backup file.)")
    raw_len = fh.read(4)
    if len(raw_len) != 4:
        raise WrongPasswordError(_HI_WRONG)
    (header_len,) = struct.unpack(">I", raw_len)
    if header_len == 0 or header_len > _MAX_HEADER_BYTES:
        raise WrongPasswordError(_HI_WRONG)
    header_json = fh.read(header_len)
    if len(header_json) != header_len:
        raise WrongPasswordError(_HI_WRONG)
    def _no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate header key")
            obj[key] = value
        return obj
    try:
        # Fuzz round 14: duplicate header keys were last-wins; a
        # hostile header must refuse, never reinterpret.
        header = json.loads(header_json.decode("utf-8"),
                            object_pairs_hook=_no_dupes)
        if not isinstance(header, dict) \
                or not isinstance(header.get("kdf"), dict):
            raise ValueError("shape")
        kdf = header["kdf"]
        if (header["format"] != FORMAT_NAME
                or header["version"] != FORMAT_VERSION
                or header["cipher"] != "libsodium-secretstream-xchacha20poly1305"
                or kdf["name"] != "scrypt"):
            raise ValueError("shape")
        # Audit5 L8: strict int types -- int() coercion accepted
        # "32768", 32768.9 and True from a hostile header.
        n, r, p = kdf["n"], kdf["r"], kdf["p"]
        chunk_size = header["chunk_plaintext_bytes"]
        if any(isinstance(v, bool) or not isinstance(v, int)
               for v in (n, r, p, chunk_size)):
            raise ValueError("shape")
        if not isinstance(kdf["salt_b64"], str) \
                or len(kdf["salt_b64"]) > 128 \
                or not isinstance(header["stream_header_b64"], str) \
                or len(header["stream_header_b64"]) > 64:
            raise ValueError("shape")
        salt = base64.b64decode(kdf["salt_b64"], validate=True)
        stream_header = base64.b64decode(header["stream_header_b64"],
                                         validate=True)
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise WrongPasswordError(_HI_WRONG) from exc
    if (n < 2**14 or n > _MAX_SCRYPT_N or n & (n - 1) or r < 1 or r > 32
            or p < 1 or p > 16 or len(salt) < 16 or len(salt) > 64
            or chunk_size < 1024 or chunk_size > 1024 * 1024
            # Fuzz round 14: stream header is exactly libsodium's
            # 24-byte secretstream header; any other length is a
            # hostile/corrupt header, refused before init_pull.
            or len(stream_header) != 24
            # Audit5 L8: combined work + memory, not just each knob.
            or n * r * p > _MAX_SCRYPT_WORK
            or 128 * n * r > _MAX_SCRYPT_MEMORY):
        raise WrongPasswordError(_HI_WRONG)
    header["_parsed"] = (n, r, p, salt, stream_header, chunk_size)
    return header, header_json


def decrypt_backup_file(enc_path, out_zip, password: str, *,
                        max_plain_bytes: int = MAX_DECRYPT_PLAIN_BYTES
                        ) -> dict:
    """Decrypt ``enc_path`` to ``out_zip``; refusal leaves no output.

    Audit5 L8: decryption aborts (no output file) once the plaintext
    would exceed ``max_plain_bytes`` -- a hostile stream cannot fill
    the disk chunk by chunk."""
    if isinstance(max_plain_bytes, bool) \
            or not isinstance(max_plain_bytes, int) \
            or max_plain_bytes < 0:
        raise EncryptedBackupError(
            "max_plain_bytes must be an int >= 0")
    if not isinstance(password, str) or not password:
        raise WrongPasswordError(_HI_WRONG)
    enc_path = _enc_path(enc_path)
    out_zip = _enc_path(out_zip, "output")
    lib = _load_libsodium()
    if not enc_path.is_file():
        raise EncryptedBackupError(
            f"backup file nahi mili: {_short_path(enc_path)}")
    if enc_path.resolve() == out_zip.resolve():
        raise EncryptedBackupError(
            "Decrypted file encrypted file ke upar nahi likhi jayegi. "
            "(Refusing to overwrite in place.)")
    abytes = lib.crypto_secretstream_xchacha20poly1305_abytes()
    tag_final = lib.crypto_secretstream_xchacha20poly1305_tag_final()
    total_plain = 0

    with open(enc_path, "rb") as src:
        header, header_json = _read_header(src)
        n, r, p, salt, stream_header, chunk_size = header.pop("_parsed")
        if len(stream_header) != lib.crypto_secretstream_xchacha20poly1305_headerbytes():
            raise WrongPasswordError(_HI_WRONG)
        # Audit22 platform L3: try the NFC spelling first,
        # then (only when it differs) the exact raw spelling
        # a pre-fix .gbenc may have been created with. A
        # wrong password fails both and leaves no output
        # (_atomic_write removes its temp on refusal).
        data_start = src.tell()
        legacy_tries = [False]
        if unicodedata.normalize("NFC", password) != password:
            legacy_tries.append(True)
        for attempt, legacy_raw in enumerate(legacy_tries):
            src.seek(data_start)
            total_plain = 0
            try:
                key = bytearray(_derive_key(
                    password, salt, n, r, p,
                    _legacy_raw=legacy_raw))
            except (ValueError, OverflowError, MemoryError) as exc:
                # Audit5 L8: hostile KDF params that slip past
                # the caps (or a platform scrypt limit) refuse
                # exactly like a wrong password -- never a raw
                # ValueError escape.
                raise WrongPasswordError(_HI_WRONG) from exc
            key_buf = (ctypes.c_ubyte * _KEY_BYTES).from_buffer(key)
            state = _state_buffer(lib)
            sh_buf = (ctypes.c_ubyte * len(stream_header)).from_buffer_copy(stream_header)
            try:
                if lib.crypto_secretstream_xchacha20poly1305_init_pull(
                        state, sh_buf, key_buf) != 0:
                    raise WrongPasswordError(_HI_WRONG)

                def write_all(fh):
                    nonlocal total_plain
                    seen_final = False
                    while True:
                        raw_len = src.read(4)
                        if not raw_len:
                            break
                        if len(raw_len) != 4 or seen_final:
                            raise WrongPasswordError(_HI_WRONG)
                        (ct_len,) = struct.unpack(">I", raw_len)
                        if ct_len < abytes or ct_len > chunk_size + abytes \
                                or ct_len > _MAX_CHUNK_CIPHERTEXT:
                            raise WrongPasswordError(_HI_WRONG)
                        ct = src.read(ct_len)
                        if len(ct) != ct_len:
                            raise WrongPasswordError(_HI_WRONG)
                        pt = ctypes.create_string_buffer(ct_len)
                        pt_len = ctypes.c_ulonglong(0)
                        tag = ctypes.c_ubyte(0)
                        ct_buf = (ctypes.c_ubyte * ct_len).from_buffer_copy(ct)
                        ad_buf = (ctypes.c_ubyte * len(header_json)).from_buffer_copy(header_json)
                        rc = lib.crypto_secretstream_xchacha20poly1305_pull(
                            state, pt, ctypes.byref(pt_len), ctypes.byref(tag),
                            ct_buf, ct_len, ad_buf, len(header_json))
                        if rc != 0:
                            raise WrongPasswordError(_HI_WRONG)
                        if tag.value == tag_final:
                            seen_final = True
                        elif tag.value != 0:
                            raise WrongPasswordError(_HI_WRONG)
                        if total_plain + pt_len.value > max_plain_bytes:
                            raise EncryptedBackupError(
                                "Backup file bahut badi hai -- suraksha "
                                f"seema ({max_plain_bytes} bytes) se zyada "
                                "data hai, isliye decrypt rok diya gaya. "
                                "Kuch bhi restore nahi hua. (Decrypted "
                                "size cap exceeded; nothing was restored.)")
                        fh.write(pt.raw[:pt_len.value])
                        total_plain += pt_len.value
                    if not seen_final:  # truncated stream
                        raise WrongPasswordError(_HI_WRONG)

                _atomic_write(out_zip, write_all)
            except WrongPasswordError:
                if attempt + 1 < len(legacy_tries):
                    continue
                raise
            finally:
                lib.sodium_memzero(key_buf, _KEY_BYTES)
            break
    return {"decrypted": True, "plain_bytes": total_plain,
            "output": str(out_zip)}


# --------------------------------------------------------------------------
# Whole-flow helpers (plain path untouched; verify before any swap)
# --------------------------------------------------------------------------

def create_encrypted_backup(data_dir, db_path, out_path, password: str,
                            **create_kwargs) -> dict:
    """create_backup() to a temp ZIP, encrypt it, delete the plain temp."""
    _check_password_strength(password)
    data_dir = _enc_path(data_dir, "data-dir")
    db_path = _enc_path(db_path, "database")
    out_path = _enc_path(out_path, "output")
    _load_libsodium()  # refuse BEFORE doing any work / writing anything
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise EncryptedBackupError(
            "output folder nahi ban paya: "
            f"{_short_path(out_path.parent)} "
            "(Could not create the output folder.)") from None
    fd, tmp_name = tempfile.mkstemp(prefix=".gb-plain-", suffix=".zip",
                                    dir=str(out_path.parent))
    os.close(fd)
    tmp_zip = Path(tmp_name)
    try:
        os.chmod(tmp_zip, 0o600)
        manifest = create_backup(data_dir, db_path, tmp_zip, **create_kwargs)
        info = encrypt_backup_file(tmp_zip, out_path, password)
    finally:
        tmp_zip.unlink(missing_ok=True)
    # Audit23 auth L2: skipped-file lists ride along so callers
    # can warn instead of reporting plain success.
    return {**info, "manifest_file_count": manifest["file_count"],
            "manifest_total_bytes": manifest["total_bytes"],
            "skipped_changed_during_backup": manifest.get(
                "skipped_changed_during_backup", []),
            "skipped_non_regular": manifest.get(
                "skipped_non_regular", [])}


def verify_encrypted_backup(enc_path, password: str, **verify_kwargs) -> dict:
    """Decrypt to temp, run the existing manifest verification, clean up.

    Audit10 platform L6: the plaintext temp lives beside the
    encrypted file, never in system temp (/tmp is often a small
    RAM tmpfs and a wider exposure window; same rationale as the
    Task 56 backup snapshot temp)."""
    # Fuzz round 31: validate path + password shape BEFORE any
    # temp dir is created beside the (possibly absurd) source.
    enc_path = _enc_path(enc_path)
    if not isinstance(password, str) or not password \
            or len(password) > 1024:
        raise WrongPasswordError(_HI_WRONG)
    try:
        password.encode("utf-8")
    except UnicodeEncodeError:
        raise WrongPasswordError(_HI_WRONG) from None
    if not enc_path.is_file():
        raise EncryptedBackupError(
            f"backup file nahi mili: {_short_path(enc_path)}")
    enc_dir = enc_path.parent
    try:
        tmp_ctx = tempfile.TemporaryDirectory(
            prefix=".gharbase-enc-verify-", dir=str(enc_dir))
    except OSError:
        raise EncryptedBackupError(
            "verify ke liye temp folder nahi ban paya: "
            f"{_short_path(enc_dir)} "
            "(Could not create a verify temp folder.)") from None
    with tmp_ctx as tmp:
        plain = Path(tmp) / "backup.zip"
        decrypt_backup_file(enc_path, plain, password)
        return verify_backup(plain, **verify_kwargs)


# Top-level entries that must never survive a restore, even from a
# hand-made or include_secrets=True archive (Audit3 L2): the server
# secret, live OTP material, and nested backup/restore trees that
# could carry a decrypted plain backup. Normal archives exclude
# all of these at create time; this is defence in depth.
_RESTORED_SECRET_ENTRIES = (
    "config.json", "config.json.tmp",
    "email.db", "email.db-wal", "email.db-shm", "email.db-journal",
    "outbox", "restored", "restore-tmp", "backups",
)
# Live-credential tables cleared from the restored DB by the
# shared revocation in gharbase.backup (Audit7 L13:
# mfa_recovery_codes belongs here -- a spent code must not
# revive via encrypted restore).
_RESTORED_SECRET_TABLES = (
    "sessions", "setup_tokens", "mfa_challenges",
    "mfa_recovery_codes", "otp_codes", "otp_issues",
)
# Live-credential tables in the restored DB (sessions, setup
# tokens, MFA challenges/recovery codes, OTP rows) are cleared by
# backup.revoke_restored_credentials_detailed -- the one shared
# revocation path for CLI/app/encrypted restore (Audit7 L13,
# Audit10 platform M1). Active TOTP enrolment rolls back to
# backup time (docs state it); pending enrolments die and the
# counter advances past now, same as the other paths.


def _scrub_restored_secrets(dest_dir) -> list[str]:
    """Remove secret entries a restored archive should not carry.

    Symlinks are unlinked, never followed, so a planted link cannot
    trick the scrub into deleting outside ``dest_dir``. Returns the
    names actually removed.
    """
    dest = Path(dest_dir)
    removed: list[str] = []
    for name in _RESTORED_SECRET_ENTRIES:
        entry = dest / name
        if entry.is_symlink() or entry.is_file():
            entry.unlink()
            removed.append(name)
        elif entry.is_dir():
            shutil.rmtree(entry)
            removed.append(name)
    return removed


def restore_encrypted_backup(enc_path, dest_dir, password: str,
                             **restore_kwargs) -> dict:
    """Decrypt to temp; existing verify+staging restore does the swap.

    Audit2 M17 + Audit3 L2: like every restore path, restored
    sessions/setup tokens/MFA challenges (and any OTP rows) are
    deleted, every restored API key is revoked, and secret entries
    a normal archive never carries (``config.json``, ``email.db``,
    ``outbox/``, nested backup/restore trees) are removed, so an
    old or hand-made backup can never resurrect a revoked key, a
    used OTP, or a live MFA challenge. The report gains
    ``sessions_revoked`` / ``mfa_challenges_cleared`` /
    ``secret_entries_removed`` / ``api_keys_revoked``.
    """
    # Audit10 platform M1: same shared schema-variant-safe
    # revocation as every other restore path, and the destination
    # tree is removed on ANY failure after extraction -- a crafted
    # DB (e.g. RAISE(ABORT) trigger) must not leave unrevoked
    # credential material behind or surface a raw sqlite error.
    # Audit10 platform L6: plaintext temp beside the destination
    # (dest parent, mirroring restore_backup's staging), never in
    # system temp.
    # Audit16 platform M1: validate the destination is fresh/empty
    # BEFORE decrypting, and only clear a destination this call
    # actually extracted into. The old code wrapped decrypt in the
    # same try as extraction, so a wrong password emptied a
    # pre-existing non-empty destination (data loss): decrypt and
    # verify failures happen before anything is written and must
    # never clear the destination. restore_backup re-validates, so
    # a destination filled concurrently also refuses untouched.
    enc_path = _enc_path(enc_path)
    dest = _enc_path(dest_dir, "restore destination")
    if not isinstance(password, str) or not password \
            or len(password) > 1024:
        raise WrongPasswordError(_HI_WRONG)
    try:
        password.encode("utf-8")
    except UnicodeEncodeError:
        raise WrongPasswordError(_HI_WRONG) from None
    if dest.is_symlink():
        raise BackupError(
            "restore destination is a symlink, refusing: "
            f"{_short_path(dest)}")
    dest_existed = dest.exists()
    if dest_existed:
        if not dest.is_dir():
            raise BackupError(
                "restore destination is not a directory: "
                f"{_short_path(dest)}")
        if any(dest.iterdir()):
            raise BackupError(
                "restore destination is not empty, refusing to "
                f"overwrite: {_short_path(dest)}")
    dest_parent = dest.parent
    try:
        dest_parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise EncryptedBackupError(
            "restore folder nahi ban paya: "
            f"{_short_path(dest_parent)} "
            "(Could not create the restore folder.)") from None
    extracted = False
    try:
        with tempfile.TemporaryDirectory(
                prefix=".gharbase-enc-restore-",
                dir=str(dest_parent)) as tmp:
            plain = Path(tmp) / "backup.zip"
            decrypt_backup_file(enc_path, plain, password)
            report = restore_backup(plain, dest_dir, **restore_kwargs)
            extracted = True
        removed = _scrub_restored_secrets(dest_dir)
        db_file = (Path(report["database_path"])
                   if report.get("database_path") else None)
        counts = {"api_keys_revoked": 0,
                  "mfa_recovery_codes_revoked": 0}
        if db_file is not None and db_file.is_file():
            counts = revoke_restored_credentials_detailed(db_file)
    except BaseException:
        if extracted:
            clear_restored_destination(dest_dir, dest_existed)
        raise
    keys_revoked = counts["api_keys_revoked"]
    mfa_codes_revoked = counts["mfa_recovery_codes_revoked"]
    report["sessions_revoked"] = bool(db_file is not None and db_file.is_file())
    report["mfa_challenges_cleared"] = report["sessions_revoked"]
    report["mfa_recovery_codes_revoked"] = mfa_codes_revoked
    report["secret_entries_removed"] = removed
    report["api_keys_revoked"] = keys_revoked
    return report
