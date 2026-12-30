"""Canonical owner identity + private SQLite files (audit L5/M9).

One owner-id format for every module: auth user ids are ints, table
``Actor`` ids, storage owner ids and API-key owner ids must all denote
the SAME identity for the same user. ``canonical_owner_id`` is the only
conversion: ``1``, ``"1"`` and ``" 01 "`` are one owner (``"1"``), never
three. Non-numeric ids (admin/service labels like ``"demo-admin"``) must
match the storage owner shape, so an id accepted by one module is
accepted identically by all of them.

M9: SQLite ``-wal``/``-shm`` sidecars inherit the main file's mode when
created, so the database file must exist at 0600 BEFORE connecting —
chmodding only the main file afterwards leaves sidecars (which hold
recent password/session rows) at the default umask mode.
"""

from __future__ import annotations

import ipaddress
import os
import re

OWNER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
ANONYMOUS_OWNER = "__anonymous__"


def canonical_owner_id(value) -> str:
    """Return the one canonical string form of an owner/user id.

    Raises ValueError for bools, non-positive ints, empty/overlong or
    shape-invalid strings, and the reserved anonymous sentinel.
    """
    if isinstance(value, bool):
        raise ValueError("owner id must not be a bool")
    if type(value) is int:
        if value < 1:
            raise ValueError("owner id must be a positive integer")
        # Fuzz round 4: str() of a >4300-digit int raises, and a
        # canonical form longer than the 128-char owner shape
        # could not re-canonicalise (not idempotent).
        if value >= 10 ** 128:
            raise ValueError("owner id too large")
        return str(value)
    # Fuzz round 33: exact str only -- a hostile subclass
    # raised raw from strip()/len() on the identity path.
    if type(value) is not str:
        raise ValueError("owner id must be an int or string")
    text = value.strip()
    if not text or len(text) > 128 or text == ANONYMOUS_OWNER:
        raise ValueError("invalid owner id")
    if text.isascii() and text.isdigit():
        number = int(text)
        if number < 1:
            raise ValueError("owner id must be a positive integer")
        return str(number)  # "01" and 1 are the same owner: "1"
    if not OWNER_ID_RE.match(text):
        raise ValueError("invalid owner id")
    return text


# Audit20 platform L8: NAT64 well-known prefix (RFC 6052) embeds
# the IPv4 in the low 32 bits, like the mapped/compatible/6to4
# forms folded in canonical_ip below.
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
# Audit21 platform L4: NAT64 local-use prefix (RFC 8215)
# 64:ff9b:1::/48 embeds the IPv4 per RFC 6052 /48 encoding
# (bits 48-63 = IPv4[0:16], u octet, bits 72-79 = IPv4[16:24],
# bits 80-87 = IPv4[24:32]); ISATAP embeds it in the interface
# identifier 0000:5efe:<IPv4> under any prefix.
_NAT64_LOCAL_USE = ipaddress.ip_network("64:ff9b:1::/48")


def canonical_ip(value) -> str:
    """One string form per client IP (Audit6 L11).

    IPv4-mapped IPv6 (``::ffff:198.51.100.7`` / ``::ffff:c633:6407``)
    folds to the plain IPv4 form, and other addresses take the
    ``ipaddress`` canonical spelling, so throttle / rate-limit /
    OTP buckets cannot split across representations of one client.
    Audit20 platform L8: the other transition embeddings of one
    IPv4 fold too -- IPv4-compatible (``::cb00:7107``),
    IPv4-translated (``::ffff:0:cb00:7107``), 6to4
    (``2002:cb00:7107::1``), NAT64 well-known
    (``64:ff9b::cb00:7107``) and Teredo (client IPv4 in the low
    bits) -- or one client got a bucket per presented form.
    Audit21 platform L4: ISATAP (``::5efe:cb00:7107``, any
    prefix with the 0000:5efe interface identifier) and NAT64
    local-use ``64:ff9b:1::/48`` (RFC 6052 /48 embedding, e.g.
    ``64:ff9b:1:cb00:71:700::``) fold the same way.
    ``::`` and ``::1`` are NOT folded: unspecified/loopback are
    their own identities, not 0.0.0.0/0.0.0.1.
    Non-IP labels (``"unknown"``, ``""``) pass through stripped --
    callers that must refuse garbage validate separately."""
    # Fuzz round 10: str() of a >4300-digit int raised, and a
    # surrogate/control/overlong label flowed into rate-limit keys,
    # audit rows and headers unencodable. Absurd labels fold to ""
    # (callers already treat "" as no-IP); sane labels pass through.
    if type(value) is not str:
        return ""
    text = value.strip()
    if not text:
        return text
    if len(text) > 64 or any(
            ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in text):
        return ""
    # Fuzz round 20 (Task 440): a zone id ("%eth0") split one
    # client into per-interface buckets, and IP-shaped garbage
    # ("010.0.0.1" leading-zero, "999.1.1.1") passed through as a
    # distinct label bucket. Zone is interface, not identity:
    # fold it away. IP-shaped text that does not parse is no-IP
    # (""); only non-IP labels like "unknown" pass through.
    base, sep, zone = text.partition("%")
    if sep and (not zone or len(zone) > 32):
        return ""
    try:
        parsed = ipaddress.ip_address(base if sep else text)
    except ValueError:
        if re.fullmatch(r"[0-9A-Fa-f:.%]+", text) and \
                ("." in text or ":" in text):
            return ""
        return text
    mapped = getattr(parsed, "ipv4_mapped", None)
    if mapped is not None:
        return str(mapped)
    if isinstance(parsed, ipaddress.IPv6Address):
        # Audit20 L8 embedding folds (see docstring). sixtofour /
        # teredo are stdlib properties; compatible/translated/
        # NAT64 are prefix checks on the high 96 bits.
        if parsed.sixtofour is not None:
            return str(parsed.sixtofour)
        if parsed.teredo is not None:
            return str(parsed.teredo[1])  # embedded client IPv4
        number = int(parsed)
        high = number >> 32
        if high == 0 and number > 1:
            # IPv4-compatible ::a.b.c.d (but not :: / ::1 above).
            return str(ipaddress.IPv4Address(number))
        if high == 0xFFFF0000:
            # IPv4-translated ::ffff:0:a.b.c.d (SIIT).
            return str(ipaddress.IPv4Address(number & 0xFFFFFFFF))
        if parsed in _NAT64_WELL_KNOWN:
            return str(ipaddress.IPv4Address(number & 0xFFFFFFFF))
        if parsed in _NAT64_LOCAL_USE:
            # RFC 6052 /48 embedding (see _NAT64_LOCAL_USE);
            # a plain low-32 spelling (64:ff9b:1::cb00:7107,
            # RFC-decoded 0.0.0.0) folds to its low bits too,
            # so both presented forms share one bucket.
            embedded = (((number >> 64) & 0xFFFF) << 16) \
                | (((number >> 48) & 0xFF) << 8) \
                | ((number >> 40) & 0xFF)
            if embedded:
                return str(ipaddress.IPv4Address(embedded))
            if number & 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(
                    number & 0xFFFFFFFF))
            return str(parsed)
        if (number >> 32) & 0xFFFFFFFF == 0x00005EFE:
            # ISATAP interface identifier 0000:5efe:<IPv4>.
            return str(ipaddress.IPv4Address(number & 0xFFFFFFFF))
    return str(parsed)


def _sqlite_path_text(db_path) -> str | None:
    """Fuzz round 18 (Task 432): str(db_path) turned None/123/True
    into real files named "None"/"123"/"True" in the cwd, and a
    lone-surrogate path crashed os.path.exists raw. Only a
    non-empty text/PathLike path is a path; anything else is a
    silent no-op (these helpers are best-effort by design)."""
    if isinstance(db_path, os.PathLike):
        # Fuzz round 25: an evil PathLike whose __fspath__ raises
        # (or returns bytes/int) crashed the best-effort helpers
        # raw; unreadable is a silent no-op like every other
        # absurd shape here.
        try:
            db_path = os.fspath(db_path)
        except Exception:
            return None
    if not isinstance(db_path, str) or not db_path \
            or len(db_path) > 4096:
        return None
    try:
        db_path.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return db_path


def prepare_private_sqlite(db_path) -> None:
    """Create the DB file at 0600 before sqlite connects (audit M9), so
    WAL sidecars are born private too. Existing files are tightened.
    Best-effort on filesystems without POSIX modes; a missing parent
    directory is left for sqlite to report as before."""
    path = _sqlite_path_text(db_path)
    if path is None or path == ":memory:":
        return
    try:
        if os.path.exists(path):
            os.chmod(path, 0o600)
            return
        parent = os.path.dirname(os.path.abspath(path))
        if os.path.isdir(parent):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            os.chmod(path, 0o600)
    except (OSError, FileExistsError):
        pass


def chmod_sqlite_files(db_path) -> None:
    """Tighten DB + sidecars to 0600 (best-effort). Call after WAL is
    enabled and schema created, to cover sidecars created during init
    on a pre-existing loose-mode database."""
    path = _sqlite_path_text(db_path)
    if path is None or path == ":memory:":
        return
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            os.chmod(path + suffix, 0o600)
        except OSError:
            pass
