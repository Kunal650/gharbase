"""GharBase API-keys module — Task 21 of 10,000 (Wave 3).

Python standard library only (``sqlite3``, ``hashlib``, ``hmac``,
``secrets``). Implements the API-key rules locked in
``wave1/task05-security.md`` sections 3.1, 3.3, 3.7 and 3.8:

- Keys are shown **once**, at creation. Only a SHA-256 hash is stored, so a
  leaked database yields no usable keys. The raw key is never written to
  the DB, never returned by list/get, never included in ``repr`` and never
  passed to the audit hook.
- Key format (recognisable by secret scanners, per task05 section 3.3)::

      gb_live_<lookup>.<secret>
      gb_test_<lookup>.<secret>

  ``<lookup>`` is a public 16-hex-char prefix stored in clear and indexed
  for O(1) lookup; ``<secret>`` is ``secrets.token_urlsafe(32)`` (256 bits).
  The stored hash is ``sha256(full_key)`` and verification compares hashes
  with :func:`hmac.compare_digest` (constant time). Unknown/malformed keys
  run a dummy compare so the timing shape does not leak whether a prefix
  exists. All authentication failures raise the same generic
  :class:`InvalidApiKey` — the caller cannot tell malformed vs unknown vs
  revoked vs expired apart (map it to one generic 401 in the HTTP layer).
- Scopes: ``read`` / ``write`` / ``admin``, either global (``"read"``,
  ``"write"``, ``"admin"`` — equivalently ``"read:*"`` etc.) or per-table
  (``"read:customers"``, ``"write:orders"``, ``"admin:stock"``).
  Hierarchy within the same reach: admin > write > read. A global scope
  covers every table; a per-table scope covers only that table, and a
  per-table ``admin`` never implies global admin. Creating any
  ``admin``-scoped key requires an admin actor (no privilege escalation
  by minting yourself an admin key).
- Expiry (default 365 days; never-expiring is admin-only, Audit2 M1),
  instant revocation, rotation (new key with same scopes, old key
  revoked — live keys only: a revoked/expired key can never be
  rotated back to life, Audit2 H1), and ``last_used_at`` tracking
  (updated only on a successful, in-scope, in-limit verify).
- Per-key rate limiting: sliding 60-second window, SQLite-backed so it
  survives restart, default 600 requests/minute (task05 section 3.7
  generated-API key limit). There is deliberately **no "unlimited"**
  setting: the limit must be a positive integer. The owner's keys also
  share scope-aware aggregate windows (Audit12 M1, Audit13 auth M1):
  throughput for an action class / table reach is capped at the
  highest rate among live same-environment keys authorised for that
  class / reach, so minting more keys -- or holding an unused
  high-rate key of a weaker or different-reach scope -- never raises
  it. Hierarchy: write implies read and admin implies both, within
  the same reach (see ``has_scope``), so a write/admin key's rate
  legitimately counts toward the read ceiling; a read key's never
  counts toward write/admin.
- Actor-based caps (Audit2 M1): a member minting their own keys is
  capped at 600/minute, a finite TTL of at most 365 days (never-expiring
  keys are admin-only), and 10 active keys per owner. An admin actor is
  capped at 10,000/minute and 50 active keys per owner. Rotating a
  legacy over-cap key clamps the replacement into the caps instead of
  failing, and the replaced key does not count against the cap.
- Owner isolation: a non-admin actor can create/list/get/revoke/rotate
  only their own keys. Touching another owner's key raises
  :class:`NotFound` — identical to a nonexistent key, so key IDs cannot
  be enumerated. An admin actor manages all keys.

Trust boundary: :class:`Actor` must be built by the integration layer
**only** from an authenticated session (Wave 2 Task 11 auth), never from
request-supplied fields. This module trusts the ``Actor`` it is given.
Keys must travel in the ``Authorization`` header, never the query string
(logs leak) — that is an HTTP-layer rule, noted here because it is part
of the same design.

All SQL is parameterised (``?`` placeholders). No formatted SQL.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import threading
from contextlib import ExitStack, contextmanager
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

try:
    from .identity import (canonical_owner_id, chmod_sqlite_files,
                           prepare_private_sqlite)
except ImportError:  # standalone module use (copied out of the package)
    from identity import (canonical_owner_id, chmod_sqlite_files,
                          prepare_private_sqlite)

__all__ = [
    "Actor",
    "ApiKeyInfo",
    "ApiKeyService",
    "CreatedApiKey",
    "ApiKeyError",
    "InvalidApiKey",
    "KeyNotLive",
    "revoke_all_api_keys_in_db",
    "NotFound",
    "PermissionDenied",
    "RateLimited",
    "ScopeDenied",
    "ServerBusy",
    "ValidationError",
    "has_scope",
    "normalize_scopes",
    "DEFAULT_RATE_LIMIT_PER_MINUTE",
    "DEFAULT_TTL_SECONDS",
    "MEMBER_MAX_RATE_LIMIT_PER_MINUTE",
    "MEMBER_MAX_TTL_SECONDS",
    "MEMBER_MAX_ACTIVE_KEYS",
    "ADMIN_MAX_ACTIVE_KEYS",
]

# --------------------------------------------------------------------------
# Constants (task05-security.md sections 3.3 / 3.7 — do not weaken)
# --------------------------------------------------------------------------

KEY_PREFIXES = ("gb_live_", "gb_test_")
LOOKUP_HEX_CHARS = 16          # 64-bit public lookup id, stored in clear
SECRET_BYTES = 32              # 256-bit secret, secrets.token_urlsafe(32)
DEFAULT_RATE_LIMIT_PER_MINUTE = 600   # task05 section 3.7: API key 600/min
# Audit2 M1: no actor may mint a 1,000,000/min key. Members are capped
# at the task05 generated-API ceiling; admins get headroom for a busy
# integration but still a hard, finite ceiling.
MEMBER_MAX_RATE_LIMIT_PER_MINUTE = 600
MAX_RATE_LIMIT_PER_MINUTE = 10_000
RATE_WINDOW_SECONDS = 60.0
DEFAULT_TTL_SECONDS = 365 * 24 * 3600  # keys expire by default
MEMBER_MAX_TTL_SECONDS = 365 * 24 * 3600  # finite; never-expiry is admin-only
MEMBER_MAX_ACTIVE_KEYS = 10   # per owner, when the actor is a member
ADMIN_MAX_ACTIVE_KEYS = 50    # per owner, when the actor is an admin
MAX_SCOPES_PER_KEY = 50
MAX_NAME_CHARS = 100

_ACTIONS = ("read", "write", "admin")
# Hierarchy: a stronger action implies the weaker ones in the same reach.
_ACTION_RANK = {"read": 1, "write": 2, "admin": 3}
# Fuzz round 9 (Task 368): unbounded table reach stored a
# 100k-char scope; real table names cap at 63 chars.
# Audit27 auth L5: table names are lowercase-only
# (table_api ^[a-z][a-z0-9_]{0,62}$), so a scope reach must be
# that exact shape after lowercasing -- read:DUKAAN canonicalises
# to the live read:dukaan, read:_dukaan refuses typed instead of
# minting a silently dead key.
_TABLE_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
_LOOKUP_RE = re.compile(r"^[0-9a-f]{16}$")

# Dummy hash compared against for unknown/malformed keys (timing shape).
_DUMMY_HASH = hashlib.sha256(b"gharbase-dummy-api-key-hash").hexdigest()


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------

class ApiKeyError(Exception):
    """Base class for API-key failures."""


class ValidationError(ApiKeyError):
    """Bad input (name, scopes, expiry, rate limit, env)."""


class PermissionDenied(ApiKeyError):
    """The actor may not do this (e.g. non-admin minting an admin key)."""


class NotFound(ApiKeyError):
    """Key does not exist — or belongs to someone else. Same error either
    way, deliberately, so key IDs cannot be enumerated."""


class InvalidApiKey(ApiKeyError):
    """Generic authentication failure: malformed, unknown, wrong secret,
    revoked or expired. One error for all of them so an unauthenticated
    caller learns nothing about which case it hit."""


class KeyNotLive(ApiKeyError):
    """Rotate was asked for a revoked or expired key (Audit2 H1).

    Revocation must mean revocation: a dead key can never mint a
    replacement, however often rotate is called on its id. ``reason``
    is ``"revoked"`` or ``"expired"`` so the HTTP layer can answer with
    a clear Hindi message; the caller already sees this status in
    their own key list, so naming it leaks nothing. Cross-owner ids
    still raise NotFound before this check.
    """

    def __init__(self, reason: str):
        super().__init__(f"api key is {reason}; rotate refused")
        self.reason = reason


class ScopeDenied(ApiKeyError):
    """Key is valid but its scopes do not allow this action/table."""


class RateLimited(ApiKeyError):
    """Per-key rate limit exceeded. ``retry_after`` is in seconds."""

    def __init__(self, message: str, retry_after: float):
        super().__init__(message)
        self.retry_after = retry_after


class ServerBusy(RateLimited):
    """Audit21 auth L5: a cross-instance writer held the DB past
    the retry deadline on a mint/rotate/revoke BEGIN IMMEDIATE.
    Typed and retryable (HTTP 503, like auth.ServerBusy), never a
    raw sqlite3.OperationalError 500. Subclasses RateLimited so
    existing library callers catching the retryable family keep
    working; the HTTP layer catches this first for the 503 shape."""

    def __init__(self, retry_after: float = 2.0):
        super().__init__(
            "Server vyast hai; thodi der baad phir try karo.",
            retry_after)


def _expiry_live(expires_at, now: float) -> bool:
    """Audit21 auth L4: is a stored expiry live at ``now``, judged
    in Python. SQL ``expires_at > ?`` is type-ordered in SQLite:
    TEXT 'never' sorts above every REAL, so a poisoned sibling row
    counted as live forever (lifting aggregate ceilings and
    consuming the active-key cap). None = never expires (live);
    bool/non-numeric/non-finite = poisoned, NOT live (fail
    closed, matching verify/is_expired)."""
    if expires_at is None:
        return True
    if isinstance(expires_at, bool) or not isinstance(
            expires_at, (int, float)):
        return False
    try:
        return math.isfinite(expires_at) and expires_at > now
    except OverflowError:
        return False


# --------------------------------------------------------------------------
# Actor / records
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Actor:
    """Who is managing keys. Build ONLY from an authenticated session."""

    user_id: str
    is_admin: bool = False

    def __post_init__(self):
        # Audit L5: one canonical owner id across modules (1 == "01").
        try:
            object.__setattr__(self, "user_id",
                               canonical_owner_id(self.user_id))
        except ValueError:
            raise ValidationError(
                "actor user_id must be a valid owner id") from None


@dataclass(frozen=True)
class ApiKeyInfo:
    """Public metadata for a key. Contains no hash and no raw key, ever."""

    id: str
    owner_id: str
    name: str
    prefix: str                 # public lookup prefix, e.g. gb_live_ab12…
    scopes: tuple
    created_at: float
    expires_at: Optional[float]
    revoked_at: Optional[float]
    last_used_at: Optional[float]
    rate_limit_per_minute: int

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None

    def is_expired(self, now: Optional[float] = None) -> bool:
        if self.expires_at is None:
            return False
        # Fuzz11: a poisoned stored expiry / absurd now fails closed
        # (expired), never a TypeError in an auth path.
        moment = time.time() if now is None else now
        if isinstance(moment, bool) \
                or not isinstance(moment, (int, float)) \
                or isinstance(self.expires_at, bool) \
                or not isinstance(self.expires_at, (int, float)):
            return True
        try:
            return not (math.isfinite(moment)
                        and math.isfinite(self.expires_at)) \
                or moment >= self.expires_at
        except OverflowError:
            return True


@dataclass(frozen=True)
class CreatedApiKey:
    """Returned exactly once, at creation/rotation. ``raw_key`` is the only
    place the secret ever exists outside the caller's hands; it is excluded
    from ``repr`` so it cannot leak into logs via a stray print."""

    info: ApiKeyInfo
    raw_key: str = field(repr=False)


# --------------------------------------------------------------------------
# Scopes
# --------------------------------------------------------------------------

def normalize_scopes(scopes: Iterable[str]) -> tuple:
    """Validate and canonicalise scopes.

    Accepted: ``read`` / ``write`` / ``admin`` (global, stored as
    ``read:*`` etc.), ``read:*`` / ``write:*`` / ``admin:*``, and
    ``read:<table>`` / ``write:<table>`` / ``admin:<table>`` where
    ``<table>`` lowercases to ``^[a-z][a-z0-9_]{0,62}$`` (the real
    table-name shape; Audit27 auth L5).
    Returns a sorted, de-duplicated tuple of canonical ``action:reach``.
    """
    if isinstance(scopes, (str, bytes, dict)) or scopes is None:
        # dict would silently iterate its keys -- not a scope list.
        raise ValidationError("scopes must be an iterable of scope strings")
    try:
        iterator = iter(scopes)
    except Exception:
        raise ValidationError(
            "scopes must be an iterable of scope strings") from None
    out = set()
    i = 0
    while True:
        # Fuzz round 33: a hostile iterable/generator raised raw
        # mid-iteration, and a hostile str item raised from
        # strip(); both are the same typed refusal.
        try:
            raw = next(iterator)
        except StopIteration:
            break
        except Exception:
            raise ValidationError(
                "scopes must be an iterable of scope strings") from None
        if i >= 1000:  # bound work on hostile/huge input before dedupe
            raise ValidationError("too many scopes")
        i += 1
        if type(raw) is not str:
            raise ValidationError("scope must be a string")
        s = raw.strip()
        if not s:
            raise ValidationError("empty scope")
        if ":" in s:
            action, _, reach = s.partition(":")
            action, reach = action.strip().lower(), reach.strip().lower()
        else:
            action, reach = s.lower(), "*"
        if action not in _ACTION_RANK:
            raise ValidationError(
                "unknown scope action (use read/write/admin)")
        if reach != "*" and not _TABLE_RE.match(reach):
            raise ValidationError("invalid table name in scope")
        out.add(f"{action}:{reach}")
    if not out:
        raise ValidationError("at least one scope is required")
    if len(out) > MAX_SCOPES_PER_KEY:
        raise ValidationError(f"too many scopes (max {MAX_SCOPES_PER_KEY})")
    return tuple(sorted(out))


def has_scope(scopes: Iterable[str], action: str, table: Optional[str] = None) -> bool:
    """True if ``scopes`` allow ``action`` on ``table``.

    ``table=None`` asks about the global reach (e.g. an admin-only
    operation not tied to a table): only a global scope of sufficient
    rank satisfies it — a per-table admin never implies global admin.
    Hierarchy: admin > write > read within the same reach; a global
    scope covers every table.
    """
    # Fuzz round 4: unhashable action / non-string table raised
    # raw TypeError instead of ValidationError.
    if type(action) is not str or action not in _ACTION_RANK:
        raise ValidationError("unknown action")
    if table is not None and (type(table) is not str
                              or not _TABLE_RE.match(table)):
        raise ValidationError("invalid table name")
    need = _ACTION_RANK[action]
    for scope in normalize_scopes(scopes):
        s_action, _, reach = scope.partition(":")
        if _ACTION_RANK[s_action] < need:
            continue
        if reach == "*":
            return True
        if table is not None and reach == table:
            return True
    return False


def _has_admin_scope(scopes: tuple) -> bool:
    # Fuzz round 19: absurd scope shapes (None/str/non-str items)
    # are not admin, never a raw TypeError/AttributeError on the
    # mint path. Canonical scopes are a bounded tuple of str.
    if not isinstance(scopes, (tuple, list)) \
            or len(scopes) > MAX_SCOPES_PER_KEY:
        return False
    return any(isinstance(s, str) and s.startswith("admin:")
               for s in scopes)


# --------------------------------------------------------------------------
# Key format helpers
# --------------------------------------------------------------------------

def _hash_key(raw_key: str) -> str:
    # Audit12 L10: surrogatepass -- a lone-surrogate presented key
    # hashes to a digest that simply never matches (generic
    # InvalidApiKey from verify), never a raw UnicodeEncodeError.
    # Legit ASCII keys hash exactly as before. Fuzz round 19:
    # non-text/overlong keys refuse typed, never AttributeError.
    if type(raw_key) is not str or len(raw_key) > 4096:
        raise ValueError("api key sahi nahi hai")
    return hashlib.sha256(
        raw_key.encode("utf-8", "surrogatepass")).hexdigest()


def _parse_key(raw_key) -> Optional[str]:
    """Return the public prefix (``gb_live_<lookup>``) or None if malformed.

    Malformed keys still go through a dummy hash compare in verify(), so
    this early shape check does not create a timing oracle.
    """
    # Fuzz round 33: exact str only (a hostile subclass raised
    # from startswith()), and the secret is token_urlsafe(32)
    # (43 chars) -- a 100k-char "secret" is malformed, not a
    # lookup-shaped key doing unbounded hash work.
    if type(raw_key) is not str or len(raw_key) > 256:
        return None
    for env_prefix in KEY_PREFIXES:
        if raw_key.startswith(env_prefix):
            rest = raw_key[len(env_prefix):]
            lookup, dot, secret = rest.partition(".")
            if dot and _LOOKUP_RE.match(lookup) \
                    and 32 <= len(secret) <= 128:
                return env_prefix + lookup
            return None
    return None


# --------------------------------------------------------------------------
# Service
# --------------------------------------------------------------------------

def _is_locked_error(exc: sqlite3.OperationalError) -> bool:
    """True for SQLite contention (busy/locked), the one
    OperationalError class verify() maps to a typed refusal
    (Audit17 auth M2) instead of leaking raw."""
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


class ApiKeyService:
    """SQLite-backed API-key store.

    ``db_path`` may be a filesystem path or ``":memory:"``.
    ``now_fn`` is injectable for tests. ``audit_fn(event: dict)`` is called
    on create/revoke/rotate with metadata only — never the raw key or hash.
    """

    def __init__(self, db_path: str = ":memory:",
                 now_fn: Callable[[], float] = time.time,
                 audit_fn: Optional[Callable[[dict], None]] = None):
        self._now = now_fn
        self._db_path = db_path
        self._audit = audit_fn
        # RLock: rotate_key holds the lock across check-live + create +
        # revoke-old (Audit2 H1) while create/revoke re-acquire it, so
        # two concurrent rotates of one live key cannot both mint.
        self._lock = threading.RLock()
        prepare_private_sqlite(db_path)  # M9: sidecars born 0600
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys=ON")
            # Audit17 auth M2: like the sibling services, contended
            # cross-instance writes (verify vs revoke) wait briefly
            # instead of raising raw "database is locked". This was
            # previously set only as a create_key side effect, so a
            # fresh instance's verify was the exposed shape.
            self._conn.execute("PRAGMA busy_timeout=5000")
            if db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    prefix TEXT NOT NULL UNIQUE,
                    key_hash TEXT NOT NULL,
                    scopes TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL,
                    revoked_at REAL,
                    last_used_at REAL,
                    rate_limit_per_minute INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_api_keys_owner
                    ON api_keys(owner_id);
                CREATE TABLE IF NOT EXISTS api_key_rate_events (
                    key_id TEXT NOT NULL REFERENCES api_keys(id),
                    ts REAL NOT NULL,
                    scope_class TEXT,
                    scope_table TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_rate_events_key_ts
                    ON api_key_rate_events(key_id, ts);
                """
            )
            # Audit13 auth M1 migration: pre-existing DBs have the
            # two-column rate-events table. Add the scope tag columns
            # in place; legacy rows keep NULL scope_class and are
            # counted against every aggregate window until they age
            # out (<=60s, fail-closed) in _consume_rate_limit.
            _rate_cols = {r[1] for r in self._conn.execute(
                "PRAGMA table_info(api_key_rate_events)")}
            for _col in ("scope_class", "scope_table"):
                if _col not in _rate_cols:
                    try:
                        self._conn.execute(
                            "ALTER TABLE api_key_rate_events"
                            f" ADD COLUMN {_col} TEXT")
                    except sqlite3.OperationalError:
                        # A concurrent instance migrated first; only
                        # swallow it if the column is really there.
                        _now_cols = {r[1] for r in self._conn.execute(
                            "PRAGMA table_info(api_key_rate_events)")}
                        if _col not in _now_cols:
                            raise
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rate_events_scope_ts"
                " ON api_key_rate_events(scope_class, scope_table, ts)")
            self._conn.commit()
        chmod_sqlite_files(db_path)  # M9: DB + sidecars 0600

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _writer_conn(self):
        """Audit23 auth L3: connection for mint/revoke/rotate.

        File DB: a fresh connection per act, used WITHOUT the
        service lock -- BEGIN IMMEDIATE on it serialises writers
        (same- and cross-instance) exactly as before, while the
        30 s locked-DB retry no longer queues verify/list behind
        ``self._lock`` (WAL reads proceed; verify's own write
        wait is bounded separately). ``:memory:`` has no second
        connection to the same DB, so it keeps the shared
        connection under the lock (no cross-instance writer can
        exist there)."""
        if self._db_path == ":memory:":
            with self._lock:
                yield self._conn
            return
        conn = sqlite3.connect(self._db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")
            yield conn
        finally:
            if conn.in_transaction:
                conn.rollback()
            conn.close()

    def _begin_immediate_retry(self, conn=None, *,
                               deadline_seconds: float = 30.0) -> None:
        """Audit20 auth M1 + Audit21 auth L5: BEGIN IMMEDIATE that
        a cross-instance writer cannot make fail raw -- eviction,
        mint (create) and rotate all take this path. Locked/busy
        retries with backoff until the deadline (30 s, the auth
        _begin_immediate shape), then typed ServerBusy (503,
        retryable); other errors (e.g. a leaked transaction)
        propagate at once. Each attempt's busy wait is bounded
        to 1 s so the deadline is honoured promptly and a writer
        releasing mid-wait is picked up on the next attempt; the
        connection's usual 5 s busy_timeout is restored on exit.
        Caller holds _lock only for the :memory: shape (Audit23 L3)."""
        conn = self._conn if conn is None else conn
        deadline = time.monotonic() + max(0.0, deadline_seconds)
        delay = 0.05
        conn.execute("PRAGMA busy_timeout=1000")
        try:
            while True:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    return
                except sqlite3.OperationalError as exc:
                    if not _is_locked_error(exc):
                        raise
                    if conn.in_transaction:
                        conn.rollback()
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ServerBusy(2) from None
                    time.sleep(min(delay, remaining))
                    delay = min(delay * 2, 0.5)
        finally:
            conn.execute("PRAGMA busy_timeout=5000")

    # -- internal helpers --------------------------------------------------

    def _emit_audit(self, event: str, info: ApiKeyInfo, actor: Actor,
                    result: str = "success") -> None:
        # Audit12 L8: a fallible audit hook must never orphan a live
        # key (create raised after insert, raw key never returned)
        # or double-live a rotation. Mirror EmailOtpService._audit:
        # hook errors are swallowed; the credential operation --
        # already committed -- stands and its result is returned.
        if self._audit is None:
            return
        try:
            self._audit({
                "event": event,
                "result": result,
                "key_id": info.id,
                "owner_id": info.owner_id,
                "prefix": info.prefix,
                "scopes": list(info.scopes),
                "actor_id": actor.user_id,
                "actor_is_admin": actor.is_admin,
                "at": self._now(),
            })
        except Exception:
            pass  # audit must not break the credential operation

    @staticmethod
    def _stored_scopes(row: sqlite3.Row) -> tuple:
        """Audit16 auth L3: parse stored scopes fail-closed.

        A poisoned row (restored/hand-edited DB: ``scopes='not
        json'``, a JSON scalar/dict, non-string entries) raised raw
        ``json.JSONDecodeError`` from verify/list (HTTP 500). Now it
        is a typed :class:`ValidationError` with a bounded message
        (the stored value is never echoed); verify() maps it to the
        generic :class:`InvalidApiKey`. Each entry is canonicalised
        individually so a legacy key with more than
        ``MAX_SCOPES_PER_KEY`` stored scopes still lists/gets for
        management (verify refuses it generically) -- only
        unparseable shapes are refused here.
        """
        try:
            parsed = json.loads(row["scopes"])
        except (ValueError, TypeError):
            raise ValidationError(
                "stored api key scopes are invalid") from None
        if not isinstance(parsed, list) or not parsed \
                or len(parsed) > 1000:
            raise ValidationError("stored api key scopes are invalid")
        out = set()
        for entry in parsed:
            # normalize_scopes raises ValidationError on any
            # non-string / unknown-action / bad-reach entry.
            out.update(normalize_scopes([entry]))
        return tuple(sorted(out))

    @staticmethod
    def _row_to_info(row: sqlite3.Row, *,
                     strict_scopes: bool = True) -> ApiKeyInfo:
        if strict_scopes:
            scopes = ApiKeyService._stored_scopes(row)
        else:
            # Revocation paths only: the key is already dead in the
            # DB, so reporting it with no scopes must not fail the
            # eviction that killed it (password change / logout).
            try:
                scopes = ApiKeyService._stored_scopes(row)
            except ValidationError:
                scopes = ()
        return ApiKeyInfo(
            id=row["id"],
            owner_id=row["owner_id"],
            name=row["name"],
            prefix=row["prefix"],
            scopes=scopes,
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            revoked_at=row["revoked_at"],
            last_used_at=row["last_used_at"],
            rate_limit_per_minute=row["rate_limit_per_minute"],
        )

    def _get_row(self, key_id: str, conn=None) -> Optional[sqlite3.Row]:
        return (self._conn if conn is None else conn).execute(
            "SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()

    def _visible_row(self, actor: Actor, key_id: str,
                     conn=None) -> sqlite3.Row:
        """Fetch a key the actor may manage, else NotFound (cross-owner
        looks exactly like nonexistent)."""
        row = self._get_row(key_id, conn)
        if row is None or (not actor.is_admin and row["owner_id"] != actor.user_id):
            raise NotFound("api key not found")
        return row

    @staticmethod
    def _validate_rate_limit(value) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValidationError("rate_limit_per_minute must be an integer")
        if value < 1 or value > MAX_RATE_LIMIT_PER_MINUTE:
            raise ValidationError(
                f"rate_limit_per_minute must be 1..{MAX_RATE_LIMIT_PER_MINUTE} "
                "(unlimited is not offered)")
        return value

    # -- create ------------------------------------------------------------

    def create_key(self, actor: Actor, name: str, scopes: Iterable[str], *,
                   owner_id: Optional[str] = None,
                   env: str = "live",
                   ttl_seconds=...,  # omitted = DEFAULT_TTL_SECONDS; None = never
                   expires_at: Optional[float] = None,
                   rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE,
                   _replacing_key_id: Optional[str] = None,
                   actor_guard=None
                   ) -> CreatedApiKey:
        """Create a key. The raw key in the result is shown this once only.

        Non-admin actors create keys only for themselves and cannot mint
        ``admin``-scoped keys. Admins may create for any owner.
        ``ttl_seconds=None`` means no expiry and is admin-only (Audit2
        M1); members must pick a finite TTL of at most 365 days and a
        rate of at most 600/minute, and may hold at most 10 active keys.
        ``expires_at`` (epoch seconds) is an alternative to ``ttl_seconds``.
        ``_replacing_key_id`` is internal (rotation): it is honoured
        only when that key belongs to the owner and is ALREADY revoked
        (rotate_key claims/revokes first). Audit17 auth L2: naming a
        live key here used to exclude it from the active-key cap
        without revoking it, minting cap+1 live keys; a live, foreign
        or unknown id is now a typed refusal, never a cap exclusion.
        Audit12 L7: scope PRESERVATION on rotation lives only in
        _create_key, reachable solely from rotate_key after it has
        verified the old key is live, visible to the actor, and being
        replaced with identical scopes -- public create can never
        preserve (or widen into) admin scopes.
        """
        return self._create_key(
            actor, name, scopes, owner_id=owner_id, env=env,
            ttl_seconds=ttl_seconds, expires_at=expires_at,
            rate_limit_per_minute=rate_limit_per_minute,
            _replacing_key_id=_replacing_key_id,
            actor_guard=actor_guard)

    def _create_key(self, actor: Actor, name: str,
                    scopes: Iterable[str], *,
                    owner_id: Optional[str] = None,
                    env: str = "live",
                    ttl_seconds=...,
                    expires_at: Optional[float] = None,
                    rate_limit_per_minute: int = (
                        DEFAULT_RATE_LIMIT_PER_MINUTE),
                    _replacing_key_id: Optional[str] = None,
                    _preserve_existing_scopes: bool = False,
                    _join_txn: bool = False,
                    _conn=None,
                    actor_guard=None
                    ) -> CreatedApiKey:
        # Fuzz11: absurd actor is a typed refusal, not AttributeError
        # (public create_key delegates here, so both paths are covered).
        if not isinstance(actor, Actor):
            raise ValidationError("actor sahi nahi hai")
        # Audit17 auth L2: absurd replacing id is a typed refusal,
        # never a silent cap-count comparison against a non-id.
        if _replacing_key_id is not None and not isinstance(
                _replacing_key_id, str):
            raise ValidationError("replacing key id sahi nahi hai")
        if not isinstance(name, str) or not name.strip():
            raise ValidationError("name must be a non-empty string")
        name = name.strip()
        try:
            name.encode("utf-8")
        except UnicodeEncodeError:
            # Audit12 L10 bundle: typed refusal, not a raw sqlite
            # encode crash on insert.
            raise ValidationError("name must be valid text") from None
        # Audit13 L4: control characters (C0/C1/DEL) in a key name
        # were stored verbatim -- log/terminal injection via list
        # output. Typed refusal, like the surrogate case above.
        if any(ord(ch) < 0x20 or 0x7f <= ord(ch) <= 0x9f
               for ch in name):
            raise ValidationError(
                "name must not contain control characters")
        if len(name) > MAX_NAME_CHARS:
            raise ValidationError(f"name too long (max {MAX_NAME_CHARS} chars)")
        if env not in ("live", "test"):
            raise ValidationError("env must be 'live' or 'test'")
        canonical = normalize_scopes(scopes)
        rate = self._validate_rate_limit(rate_limit_per_minute)

        try:  # audit L5: canonical owner id (1 == "01" == "1")
            owner = canonical_owner_id(
                actor.user_id if owner_id is None else owner_id)
        except ValueError:
            raise ValidationError("owner_id must be a valid owner id") \
                from None
        if owner != actor.user_id and not actor.is_admin:
            raise PermissionDenied("you can only create keys for yourself")
        if _has_admin_scope(canonical) and not actor.is_admin:
            # Audit12 L7: the ONLY non-admin path is rotate_key
            # preserving the exact scopes of the owner's own live
            # key (identical scopes, clamped rate/TTL -- no
            # widening). Anything else is still refused.
            if not (_preserve_existing_scopes
                    and owner == actor.user_id
                    and _replacing_key_id):
                raise PermissionDenied(
                    "only an admin can create an admin-scoped key")

        now = self._now()
        if expires_at is not None and ttl_seconds is not ...:
            raise ValidationError("pass ttl_seconds or expires_at, not both")
        if ttl_seconds is ...:
            ttl_seconds = DEFAULT_TTL_SECONDS
        if expires_at is not None:
            # Audit5 M1: NaN comparisons are all False and SQLite
            # stores NaN as NULL (= never expires), so a member could
            # mint an immortal key with ttl/expires_at = NaN. Only a
            # finite expiry (or explicit None, admin-only) is valid.
            # Fuzz11: bound-compare before isfinite/float -- a huge
            # int raised OverflowError there instead of refusing.
            if isinstance(expires_at, bool) or not isinstance(
                    expires_at, (int, float)) \
                    or not (0 < expires_at <= (1 << 38)) \
                    or not math.isfinite(expires_at):
                raise ValidationError(
                    "expires_at must be a finite epoch time or None")
            expiry = float(expires_at)
        elif ttl_seconds is None:
            expiry = None
        else:
            if isinstance(ttl_seconds, bool) or not isinstance(
                    ttl_seconds, (int, float)) \
                    or not (0 < ttl_seconds <= 100 * 366 * 86400) \
                    or not math.isfinite(ttl_seconds):
                raise ValidationError(
                    "ttl_seconds must be positive and finite, or None")
            expiry = now + float(ttl_seconds)
            if not math.isfinite(expiry):
                raise ValidationError(
                    "ttl_seconds must be positive and finite, or None")
        if expiry is not None and expiry <= now:
            raise ValidationError("expiry must be in the future")
        # Audit2 M1 actor caps: a member session (possibly stolen) must
        # not mint effectively unlimited, immortal API access.
        if not actor.is_admin:
            if rate > MEMBER_MAX_RATE_LIMIT_PER_MINUTE:
                raise ValidationError(
                    "rate_limit_per_minute for a member key must be at "
                    f"most {MEMBER_MAX_RATE_LIMIT_PER_MINUTE} "
                    "(admin se zyada limit mang sakte ho)")
            if expiry is None:
                raise ValidationError(
                    "member keys must expire: ttl_seconds=None "
                    "(never expires) is admin-only; pick 30/90/365 days")
            if expiry - now > MEMBER_MAX_TTL_SECONDS:
                raise ValidationError(
                    "member key ttl must be at most "
                    f"{MEMBER_MAX_TTL_SECONDS // 86400} days")

        # Audit23 auth L3: writer connection outside the service
        # lock (file DB); cap-count + insert still serialise on
        # BEGIN IMMEDIATE, so no duplicate/cap race is opened.
        with ExitStack() as _stack:
            if _join_txn:
                conn = conn if _conn is None else _conn
                if not conn.in_transaction:
                    raise ValidationError(
                        "rotate transaction sahi nahi hai")
            else:
                conn = _stack.enter_context(self._writer_conn())
                # Audit21 auth L5: retry past a >5 s cross-instance
                # writer, typed ServerBusy after the deadline --
                # never a raw OperationalError.
                self._begin_immediate_retry(conn)
            try:
                # Audit19 auth M1: the HTTP layer names the acting
                # session (+ proved password hash for sensitive
                # mints) via actor_guard; it rechecks that actor on
                # THIS connection inside this BEGIN IMMEDIATE, so a
                # mint paused after its step-up proof refuses if an
                # eviction committed on another instance meanwhile,
                # and an eviction arriving later waits behind this
                # transaction and then revokes the minted key too.
                if actor_guard is not None:
                    actor_guard(conn)
                # Audit18 auth L5: expiry was judged on a `now`
                # taken before the lock; a create queued past its
                # expiry must refuse here instead of minting a
                # born-dead (or cap-counted) key on stale time.
                # The cap count below also uses this fresh now.
                now = self._now()
                if expiry is not None and expiry <= now:
                    raise ValidationError(
                        "expiry must be in the future")
                # Audit5 L6: when this DB also holds the auth users table
                # (the real deployment: one gharbase.db), the owner must
                # be an existing ACTIVE user -- an admin must not mint a
                # live key for a future user id that silently activates
                # when that account is created. Standalone module use
                # (no users table) keeps caller-managed owner ids.
                _has_users = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table'"
                    " AND name = 'users'").fetchone()
                if _has_users is not None:
                    _owner_row = None
                    if owner.isascii() and owner.isdigit() and len(owner.lstrip("0") or "0") <= 18:
                        _owner_row = conn.execute(
                            "SELECT is_active FROM users WHERE id = ?",
                            (int(owner),)).fetchone()
                    if _owner_row is None or not _owner_row[0]:
                        raise ValidationError(
                            "owner_id must be an existing active user")
                # Audit17 auth L2: honour _replacing_key_id only for
                # the owner's own ALREADY-revoked key (rotate_key
                # claims/revokes before minting, inside this same
                # BEGIN IMMEDIATE discipline). A live, expired-only,
                # foreign or unknown id is refused typed -- naming a
                # live key must not exclude it from the cap below
                # while it stays usable (cap+1 bypass).
                if _replacing_key_id is not None:
                    _replaced = conn.execute(
                        "SELECT owner_id, revoked_at FROM api_keys"
                        " WHERE id = ?", (_replacing_key_id,)).fetchone()
                    if (_replaced is None
                            or _replaced[0] != owner
                            or _replaced[1] is None):
                        raise ValidationError(
                            "replacing key must be your own already-"
                            "revoked key (purani key pehle band karo)")
                # Per-owner active-key cap, counted under the lock so a
                # concurrent burst cannot race past it. Revoked/expired
                # keys do not count; the key being rotated away does not
                # count either (it is revoked already, so the id
                # exclusion is belt-and-braces, never a live exclusion).
                cap = (ADMIN_MAX_ACTIVE_KEYS if actor.is_admin
                       else MEMBER_MAX_ACTIVE_KEYS)
                # Audit21 auth L4: expiry judged in Python
                # (_expiry_live) -- SQL type ordering counted a
                # poisoned expires_at='never' row as live forever,
                # consuming cap it must not consume.
                active = sum(
                    1 for _row in conn.execute(
                        "SELECT expires_at FROM api_keys"
                        " WHERE owner_id = ? AND revoked_at IS NULL"
                        " AND id != ?",
                        (owner, _replacing_key_id or ""))
                    if _expiry_live(_row[0], now))
                if active >= cap:
                    raise ValidationError(
                        f"too many active api keys for this owner "
                        f"(max {cap}); revoke an old key first "
                        "(purani key band karo, phir nayi banao)")
                for _attempt in range(5):  # retry on (astronomically rare) prefix clash
                    lookup = secrets.token_hex(LOOKUP_HEX_CHARS // 2)
                    prefix = f"gb_{env}_{lookup}"
                    raw_key = f"{prefix}.{secrets.token_urlsafe(SECRET_BYTES)}"
                    key_id = secrets.token_hex(16)
                    # Audit18 auth M3: a SAVEPOINT per attempt, so a
                    # prefix clash rolls back only this insert --
                    # never the caller's whole rotation transaction
                    # (claim included) when _join_txn.
                    conn.execute("SAVEPOINT gb_create_key_insert")
                    try:
                        conn.execute(
                            "INSERT INTO api_keys (id, owner_id, name, prefix,"
                            " key_hash, scopes, created_at, expires_at,"
                            " revoked_at, last_used_at, rate_limit_per_minute)"
                            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)",
                            (key_id, owner, name, prefix, _hash_key(raw_key),
                             json.dumps(list(canonical)), now, expiry, rate))
                    except sqlite3.IntegrityError:
                        conn.execute(
                            "ROLLBACK TO gb_create_key_insert")
                        conn.execute(
                            "RELEASE gb_create_key_insert")
                        continue
                    conn.execute("RELEASE gb_create_key_insert")
                    break
                else:  # pragma: no cover - 64-bit lookup collision x5
                    raise ApiKeyError("could not allocate a unique key prefix")
                info = self._row_to_info(self._get_row(key_id, conn))
                if not _join_txn:
                    conn.commit()
            except BaseException:
                if not _join_txn and conn.in_transaction:
                    conn.rollback()
                raise
        if not _join_txn:
            self._emit_audit("api_key.created", info, actor)
        return CreatedApiKey(info=info, raw_key=raw_key)

    # -- verify / authorise --------------------------------------------------

    def verify(self, raw_key: str, *, action: Optional[str] = None,
               table: Optional[str] = None,
               consume_rate_limit: bool = True,
               allow_test_keys: bool = False) -> ApiKeyInfo:
        """Authenticate a presented key; optionally enforce scope + rate limit.

        Raises :class:`InvalidApiKey` (generic) for malformed / unknown /
        wrong-secret / revoked / expired, :class:`ScopeDenied` if
        ``action``/``table`` is outside the key's scopes, and
        :class:`RateLimited` when the per-key sliding window (or a
        per-owner scope-aware aggregate window, Audit12 M1 /
        Audit13 auth M1) is full.
        Audit6 L2: a scope-denied probe CONSUMES the per-key rate
        budget (and stamps last_used_at) -- scope-oracle churn is
        not free. It is charged to the strongest scope class the
        presenting key could actually exercise on that reach (or a
        separate ``denied`` class when it could exercise none), so
        a stolen read key cannot burn the owner's write window with
        denied probes. On success updates ``last_used_at`` and
        returns the key metadata.

        Audit17 auth M2: after the initial lookup + constant-time
        hash compare, the row is RE-READ under ``BEGIN IMMEDIATE``
        and every liveness check (revoked / expiry / rate shape /
        owner active / scopes) is rechecked on that fresh row,
        through rate-consume + last_used stamp, in ONE commit.
        Cross-instance, a revoke therefore serialises either before
        the re-read (this refuses ``InvalidApiKey``) or after the
        commit (the verify legitimately completed first, and the
        revoke then waits out only this brief transaction via
        ``busy_timeout``). A contended verify waits the same way
        instead of raising raw ``database is locked``; contention
        past the timeout is a typed :class:`RateLimited` refusal,
        never a raw ``sqlite3.OperationalError``.

        Audit18 auth L5: expiry is judged on a ``now`` taken inside
        the lock and refreshed after ``BEGIN IMMEDIATE``, so a
        verify queued behind other verifies / a busy-wait past the
        key's expiry refuses instead of succeeding on stale time.
        Rate-event and last_used stamps use that same fresh now.
        """
        prefix = _parse_key(raw_key)
        # Fuzz round 19: overlong presented keys take the dummy
        # hash path (generic InvalidApiKey), never _hash_key's
        # typed refusal leaking as a 500.
        candidate_hash = _hash_key(raw_key) if isinstance(
            raw_key, str) and len(raw_key) <= 4096 else _DUMMY_HASH
        with self._lock:
            # Audit18 auth L5: fresh now inside the lock (above).
            now = self._now()
            row = None
            if prefix is not None:
                row = self._conn.execute(
                    "SELECT * FROM api_keys WHERE prefix = ?",
                    (prefix,)).fetchone()
            # Audit16 auth L3: a poisoned key_hash (blob/text of the
            # wrong type from a restored DB) must fail generically,
            # not raise TypeError out of compare_digest.
            _stored = row["key_hash"] if row is not None else None
            stored_hash = _stored if isinstance(_stored, str) \
                else _DUMMY_HASH
            # Constant-time compare in every path, including unknown
            # keys. Unknown/malformed/wrong-secret refuse here,
            # before any write transaction is taken.
            hash_ok = hmac.compare_digest(candidate_hash, stored_hash)
            if row is None or not isinstance(_stored, str) or not hash_ok:
                raise InvalidApiKey("invalid api key")
            # Already-dead keys refuse before taking the write
            # transaction (revoked/test/expiry are permanent states;
            # all three are rechecked on the fresh row inside it, so
            # this fast path cannot admit a key that dies in flight).
            if not allow_test_keys and isinstance(row["prefix"], str) \
                    and row["prefix"].startswith("gb_test_"):
                raise InvalidApiKey("invalid api key")
            if row["revoked_at"] is not None:
                raise InvalidApiKey("invalid api key")
            _expires = row["expires_at"]
            if _expires is not None and (
                    isinstance(_expires, bool)
                    or not isinstance(_expires, (int, float))
                    or (isinstance(_expires, float)
                        and not math.isfinite(_expires))
                    or now >= _expires):
                raise InvalidApiKey("invalid api key")
            key_id = row["id"]
            # Audit17 auth M2: one BEGIN IMMEDIATE from the row
            # re-read through consume + stamp (see docstring). An
            # already-open transaction here can only be leaked state
            # (every verify exit commits or rolls back, Audit16 M1;
            # no caller wraps verify in its own transaction), so
            # roll it back rather than wedging on BEGIN.
            if self._conn.in_transaction:
                self._conn.rollback()
            # Audit23 auth L3: bound verify's own write wait to
            # ~1 s (typed RateLimited past it) instead of the
            # connection's 5 s -- a locked DB / retrying mint must
            # not queue authentication for the retry window.
            self._conn.execute("PRAGMA busy_timeout=1000")
            try:
                self._conn.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                if _is_locked_error(exc):
                    raise RateLimited(
                        "api key verification busy; retry shortly",
                        retry_after=1.0) from None
                raise
            finally:
                self._conn.execute("PRAGMA busy_timeout=5000")
            try:
                # Audit18 auth L5: the BEGIN IMMEDIATE busy-wait is
                # part of the queueing delay -- re-judge expiry (and
                # stamp rate/last_used) on time taken after it.
                now = self._now()
                row = self._get_row(key_id)
                if row is None:
                    raise InvalidApiKey("invalid api key")
                _stored = row["key_hash"]
                if not isinstance(_stored, str) or not hmac.compare_digest(
                        candidate_hash, _stored):
                    raise InvalidApiKey("invalid api key")
                # Audit2 Low 5: gb_test_ keys never authenticate on
                # live routes; a test fixture must opt in explicitly.
                if not allow_test_keys and isinstance(
                        row["prefix"], str) \
                        and row["prefix"].startswith("gb_test_"):
                    raise InvalidApiKey("invalid api key")
                if row["revoked_at"] is not None:
                    raise InvalidApiKey("invalid api key")
                # Audit16 auth L3: poisoned expiry/rate shapes fail
                # generically -- text/blob expiry raised TypeError,
                # NaN expiry compared False (immortal key), a text
                # rate crashed the rate-window comparison.
                _expires = row["expires_at"]
                if _expires is not None and (
                        isinstance(_expires, bool)
                        or not isinstance(_expires, (int, float))
                        or (isinstance(_expires, float)
                            and not math.isfinite(_expires))
                        or now >= _expires):
                    raise InvalidApiKey("invalid api key")
                _rate = row["rate_limit_per_minute"]
                if isinstance(_rate, bool) or not isinstance(_rate, int) \
                        or _rate < 1:
                    raise InvalidApiKey("invalid api key")
                # Audit9 L8 (defence in depth; HTTP _actor() also
                # checks): when this DB holds the auth users table
                # (the real one-file deployment), the key's owner
                # must still exist and be active -- rechecked on the
                # fresh row inside this transaction, so a
                # cross-instance deactivation serialises the same
                # way as a revoke. Standalone module use (no users
                # table) keeps caller-managed owner ids, like
                # create_key. After the hash compare, so it is no
                # oracle for invalid keys, and before rate-limit
                # consumption, so a dead owner's key spends no
                # budget. Non-numeric or overlong owner ids fail
                # generically.
                _has_users = self._conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table'"
                    " AND name = 'users'").fetchone()
                if _has_users is not None:
                    _owner = row["owner_id"]
                    _owner_row = None
                    if isinstance(_owner, str) and _owner.isascii() \
                            and _owner.isdigit() and len(_owner) <= 18:
                        _owner_row = self._conn.execute(
                            "SELECT is_active FROM users WHERE id = ?",
                            (int(_owner),)).fetchone()
                    if _owner_row is None or not _owner_row[0]:
                        raise InvalidApiKey("invalid api key")
                try:
                    info = self._row_to_info(row)
                except ValidationError:
                    # Audit16 auth L3: poisoned stored scopes are a
                    # generic authentication failure, never a 500.
                    raise InvalidApiKey("invalid api key") from None
                if len(info.scopes) > MAX_SCOPES_PER_KEY:
                    raise InvalidApiKey("invalid api key")
                # Audit16 auth M1 + Audit17 auth M2: every exit
                # from consume + scope check commits exactly once
                # (consumed slot / prune / stamp) or rolls back.
                try:
                    if consume_rate_limit:
                        self._consume_rate_limit(
                            row["id"], row["owner_id"],
                            row["rate_limit_per_minute"], now,
                            scopes=info.scopes, action=action,
                            table=table, prefix=row["prefix"])
                    try:
                        allowed = action is None or has_scope(
                            info.scopes, action, table)
                    except ValidationError:
                        if consume_rate_limit:
                            self._conn.execute(
                                "UPDATE api_keys SET last_used_at = ?"
                                " WHERE id = ?", (now, row["id"]))
                        self._conn.commit()
                        raise
                    if not allowed:
                        if consume_rate_limit:
                            # Persist the consumed slot + last-used
                            # stamp before refusing (Audit6 L2).
                            self._conn.execute(
                                "UPDATE api_keys SET last_used_at = ?"
                                " WHERE id = ?", (now, row["id"]))
                            self._conn.commit()
                        raise ScopeDenied(
                            f"key scopes do not allow {action}"
                            + (f" on {table}" if table else ""))
                    self._conn.execute(
                        "UPDATE api_keys SET last_used_at = ?"
                        " WHERE id = ?", (now, row["id"]))
                    # Build the result from the in-transaction row,
                    # before commit: a revoke serialising after
                    # this commit must not rewrite the returned
                    # info of a verify that completed first.
                    info = self._row_to_info(self._get_row(row["id"]))
                    self._conn.commit()
                    return info
                except RateLimited:
                    # Persist only the prune _consume_rate_limit
                    # already staged; no slot, no stamp. This is
                    # the one commit for this exit.
                    if self._conn.in_transaction:
                        self._conn.commit()
                    raise
                except (ValidationError, ScopeDenied):
                    # Already committed above where a slot was
                    # consumed; roll back anything still open (e.g.
                    # a ValidationError from inside the consume, or
                    # a scope denial with consume_rate_limit=False)
                    # so no exit leaks the transaction.
                    if self._conn.in_transaction:
                        self._conn.rollback()
                    raise
            except sqlite3.OperationalError as exc:
                if self._conn.in_transaction:
                    self._conn.rollback()
                if _is_locked_error(exc):
                    raise RateLimited(
                        "api key verification busy; retry shortly",
                        retry_after=1.0) from None
                raise
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise

    @staticmethod
    def _rate_scope_class(scopes: tuple, action: Optional[str],
                          table: Optional[str]) -> str:
        """Scope class an attempt is charged to (Audit13 auth M1).

        - Allowed attempt: the requested ``action`` -- the class
          actually exercised. A write key reading charges ``read``;
          an admin key writing charges ``write``.
        - Scope-denied attempt: the strongest class the presenting
          key could exercise on this reach (read key probing write
          charges ``read``), or ``denied`` when it could exercise
          none there (per-table mismatch) or the action/table is
          invalid. A denied probe never charges a class the key
          cannot exercise, so it cannot burn that class's window.
        - ``action=None`` (authenticate-only; the caller may still
          ``authorize()`` afterwards): the strongest scope rank the
          key holds anywhere, so verify()+authorize() cannot route
          write throughput around the write window via a read tag.
        """
        if action is not None:
            try:
                if has_scope(scopes, action, table):
                    return action
                for cand in ("admin", "write", "read"):
                    if has_scope(scopes, cand, table):
                        return cand
            except ValidationError:
                pass  # invalid action/table: charged as denied below,
                # then verify() re-raises via has_scope as before
            return "denied"
        best = "read"
        for scope in scopes:
            if not isinstance(scope, str):
                continue  # poisoned stored scope: no rank credit
            s_action = scope.partition(":")[0]
            if _ACTION_RANK.get(s_action, 0) > _ACTION_RANK[best]:
                best = s_action
        return best

    def _aggregate_ceilings(self, owner_id: str, scope_class: str,
                            table: Optional[str], env_prefix: str,
                            limit: int, now: float) -> tuple:
        """(class_ceiling, reach_ceiling, total_ceiling).

        Audit19 auth L2: total_ceiling is the highest rate among
        the owner's live same-environment keys of ANY scope class,
        for the owner-total window in _consume_rate_limit -- the
        per-class windows alone multiplied the aggregate ceiling
        by the number of classes exercised (read+write+admin at
        2/min each delivered 6/min for one owner).

        Class ceiling: highest rate among the owner's live
        same-environment keys holding a scope of at least this
        class's rank on any reach (write/admin imply read; admin
        implies write). Reach ceiling: highest rate among live
        same-environment keys authorised for this class on this
        exact reach (``table=None`` = global reach only, matching
        ``has_scope``). A read-only key therefore never raises the
        write/admin ceilings, and a ``write:orders`` key never
        raises the write-on-``customers`` reach ceiling. The
        ``denied`` class and the no-qualifying-key fallback (only
        reachable for authenticate-only per-table keys) cap at the
        presenting key's own rate. Poisoned sibling rows (bad
        scopes JSON / non-integer rate / non-numeric expiry,
        Audit21 auth L4) are ignored for ceilings:
        they cannot raise a ceiling, and one bad row must not lock
        the owner out of every key.
        """
        if scope_class == "denied":
            return limit, limit, limit
        need = _ACTION_RANK[scope_class]
        class_ceiling = None
        reach_ceiling = None
        total_ceiling = None
        rows = self._conn.execute(
            "SELECT prefix, scopes, rate_limit_per_minute, expires_at"
            " FROM api_keys"
            " WHERE owner_id = ? AND revoked_at IS NULL",
            (owner_id,)).fetchall()
        for row in rows:
            # Audit21 auth L4: expiry type-checked in Python; a
            # poisoned expires_at='never' sibling is not live and
            # cannot raise any ceiling (docstring promise).
            if not _expiry_live(row["expires_at"], now):
                continue
            prefix = row["prefix"]
            if not isinstance(prefix, str) \
                    or not prefix.startswith(env_prefix):
                continue  # a gb_test_ key never lifts live ceilings
            rate = row["rate_limit_per_minute"]
            if isinstance(rate, bool) or not isinstance(rate, int) \
                    or rate < 1:
                continue
            try:
                key_scopes = normalize_scopes(json.loads(row["scopes"]))
            except (ValueError, TypeError, ValidationError):
                continue
            if total_ceiling is None or rate > total_ceiling:
                total_ceiling = rate
            if any(_ACTION_RANK[s.partition(":")[0]] >= need
                   for s in key_scopes):
                if class_ceiling is None or rate > class_ceiling:
                    class_ceiling = rate
            try:
                if has_scope(key_scopes, scope_class, table):
                    if reach_ceiling is None or rate > reach_ceiling:
                        reach_ceiling = rate
            except ValidationError:
                pass  # invalid table: reach falls back below
        return (limit if class_ceiling is None else class_ceiling,
                limit if reach_ceiling is None else reach_ceiling,
                limit if total_ceiling is None else total_ceiling)

    def _consume_rate_limit(self, key_id: str, owner_id: str,
                            limit: int, now: float, *,
                            scopes: tuple = (),
                            action: Optional[str] = None,
                            table: Optional[str] = None,
                            prefix: str = "") -> None:
        """Sliding-window consume. Caller must hold the lock, so the
        count-then-insert is atomic within this process; SQLite rows make
        the window survive restart.

        Audit12 M1: the per-key cap alone multiplied by key count
        (member 10 x 600/min, admin-actor 50 x 10,000/min) with no
        aggregate ceiling. Audit13 auth M1: that aggregate ceiling
        was scope-blind -- MAX(rate) over all live keys -- so an
        unused high-rate read key lifted write throughput past the
        authorised write ceiling. The owner's keys now share
        scope-aware aggregate windows, all charged by the SAME one
        event row (tagged with its scope class + table reach):

        - per-key window, capped at the presenting key's rate;
        - per-owner class window (all reaches), capped at the
          highest rate among live same-environment keys authorised
          for at least that class -- key count and weaker-scope
          keys never raise total class throughput, and splitting
          work across tables cannot multiply it either;
        - per-owner reach window (this table, or global when
          ``table=None``), capped at the highest rate among live
          same-environment keys authorised for that class on that
          reach -- a high-rate key for another table never raises
          this reach's throughput;
        - per-owner TOTAL window (Audit19 auth L2, all classes
          together), capped at the highest rate among live
          same-environment keys of any class -- splitting work
          across read/write/admin cannot multiply the aggregate
          ceiling by the class count. Scope-denied attempts are
          exempt from (and do not count toward) the total window:
          they already charge the denied class, and a probing key
          must not burn the owner's legitimate total throughput.

        A >600/min rate itself still needs step-up at mint/rotate
        (app.py, Audit12 M1). Legacy pre-migration rows (NULL
        scope_class) count against every window until they age out
        (<=60s after upgrade, fail-closed)."""
        scope_class = self._rate_scope_class(scopes, action, table)
        # Only a well-formed table name is stored as the reach;
        # anything else was already a ValidationError path in
        # has_scope and is charged to the denied class above.
        scope_table = table if isinstance(table, str) \
            and _TABLE_RE.match(table) else None
        env_prefix = next((p for p in KEY_PREFIXES
                           if isinstance(prefix, str)
                           and prefix.startswith(p)), "gb_live_")
        cutoff = now - RATE_WINDOW_SECONDS
        self._conn.execute(
            "DELETE FROM api_key_rate_events WHERE ts <= ?"
            " AND key_id IN (SELECT id FROM api_keys"
            " WHERE owner_id = ?)", (cutoff, owner_id))
        # Same-owner, same-environment events in the window. Legacy
        # NULL-tagged rows count everywhere (see docstring); their
        # key's environment is unknown, so they are not env-filtered.
        base = (" FROM api_key_rate_events e"
                " JOIN api_keys k ON k.id = e.key_id"
                " WHERE k.owner_id = ? AND e.ts > ?"
                " AND (e.scope_class IS NULL"
                "      OR substr(k.prefix, 1, ?) = ?)")
        base_params = (owner_id, cutoff, len(env_prefix), env_prefix)
        count, oldest = self._conn.execute(
            "SELECT COUNT(*), MIN(ts) FROM api_key_rate_events"
            " WHERE key_id = ?", (key_id,)).fetchone()
        class_count, class_oldest = self._conn.execute(
            "SELECT COUNT(*), MIN(e.ts)" + base
            + " AND (e.scope_class IS NULL OR e.scope_class = ?)",
            base_params + (scope_class,)).fetchone()
        if scope_table is None:
            reach_sql = (" AND (e.scope_class IS NULL"
                         "      OR (e.scope_class = ?"
                         "          AND e.scope_table IS NULL))")
            reach_params = base_params + (scope_class,)
        else:
            reach_sql = (" AND (e.scope_class IS NULL"
                         "      OR (e.scope_class = ?"
                         "          AND e.scope_table = ?))")
            reach_params = base_params + (scope_class, scope_table)
        reach_count, reach_oldest = self._conn.execute(
            "SELECT COUNT(*), MIN(e.ts)" + base + reach_sql,
            reach_params).fetchone()
        # Audit19 auth L2: owner-total window over every
        # non-denied class (legacy NULL rows count, fail-closed).
        total_count, total_oldest = self._conn.execute(
            "SELECT COUNT(*), MIN(e.ts)" + base
            + " AND (e.scope_class IS NULL"
              "      OR e.scope_class != 'denied')",
            base_params).fetchone()
        (class_ceiling, reach_ceiling,
         total_ceiling) = self._aggregate_ceilings(
            owner_id, scope_class, scope_table, env_prefix, limit, now)
        retry_after = None
        windows = [(count, limit, oldest),
                   (class_count, class_ceiling, class_oldest),
                   (reach_count, reach_ceiling, reach_oldest)]
        if scope_class != "denied":
            windows.append((total_count, total_ceiling, total_oldest))
        for seen, ceiling, first in windows:
            if seen >= ceiling:
                wait = max(0.0, (first + RATE_WINDOW_SECONDS) - now) \
                    if first is not None else RATE_WINDOW_SECONDS
                retry_after = wait if retry_after is None \
                    else max(retry_after, wait)
        if retry_after is not None:
            # Audit17 auth M2: no commit here -- verify() owns the
            # BEGIN IMMEDIATE transaction and commits the prune as
            # its one commit for the RateLimited exit.
            raise RateLimited("api key rate limit exceeded",
                              retry_after=retry_after)
        self._conn.execute(
            "INSERT INTO api_key_rate_events"
            " (key_id, ts, scope_class, scope_table)"
            " VALUES (?, ?, ?, ?)",
            (key_id, now, scope_class, scope_table))
        # committed by verify() together with last_used_at

    @staticmethod
    def authorize(info: ApiKeyInfo, action: str,
                  table: Optional[str] = None) -> None:
        """Scope check for an already-verified key. Raises ScopeDenied."""
        if not has_scope(info.scopes, action, table):
            raise ScopeDenied(
                f"key scopes do not allow {action}"
                + (f" on {table}" if table else ""))

    # -- manage (owner isolation) -------------------------------------------

    def get_key(self, actor: Actor, key_id: str) -> ApiKeyInfo:
        with self._lock:
            return self._row_to_info(self._visible_row(actor, key_id))

    # Audit7 L4: revoked rows are pruned after this retention so
    # create+revoke churn cannot grow rows/list payloads forever.
    REVOKED_RETENTION_SECONDS = 30 * 24 * 60 * 60
    LIST_MAX_LIMIT = 500

    def prune_revoked_keys(self, now: Optional[float] = None) -> int:
        """Delete revoked keys older than retention (+rate events)."""
        if now is not None and (isinstance(now, bool)
                                or not isinstance(now, (int, float))
                                or not (0 <= now <= (1 << 38))
                                or not math.isfinite(now)):
            raise ValidationError("now sahi nahi hai")
        cutoff = (self._now() if now is None else now) \
            - self.REVOKED_RETENTION_SECONDS
        with self._lock:
            ids = [r[0] for r in self._conn.execute(
                "SELECT id FROM api_keys WHERE revoked_at IS NOT NULL"
                " AND revoked_at < ?", (cutoff,))]
            for key_id in ids:
                self._conn.execute(
                    "DELETE FROM api_key_rate_events WHERE key_id = ?",
                    (key_id,))
                self._conn.execute(
                    "DELETE FROM api_keys WHERE id = ?", (key_id,))
            if ids:
                self._conn.commit()
            return len(ids)

    def list_keys(self, actor: Actor,
                  owner_id: Optional[str] = None,
                  limit: int = 500, offset: int = 0) -> list:
        """Own keys for a normal actor; admins may list any owner's, or
        all keys when ``owner_id`` is None. Audit7 L4: paginated
        (limit capped) and stale revoked rows pruned on list."""
        if not isinstance(actor, Actor):
            raise ValidationError("actor sahi nahi hai")
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or isinstance(offset, bool) \
                or not isinstance(offset, int) or offset < 0 \
                or offset > 10 ** 12:
            raise ValidationError("limit/offset sahi nahi hai")
        limit = max(1, min(limit, self.LIST_MAX_LIMIT))
        if owner_id is not None:
            try:
                owner_id = canonical_owner_id(owner_id)
            except ValueError:
                raise ValidationError(
                    "owner_id must be a valid owner id") from None
        if owner_id is not None and owner_id != actor.user_id \
                and not actor.is_admin:
            raise PermissionDenied("you can only list your own keys")
        self.prune_revoked_keys()
        with self._lock:
            if actor.is_admin and owner_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM api_keys ORDER BY created_at, rowid"
                    " LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM api_keys WHERE owner_id = ?"
                    " ORDER BY created_at, rowid LIMIT ? OFFSET ?",
                    (owner_id or actor.user_id, limit, offset)).fetchall()
        # Audit16 auth L3: one poisoned-scopes row must not 500 the
        # whole list and hide every live key from its owner/admin
        # (the _aggregate_ceilings precedent). The poisoned key
        # cannot verify; it is skipped here and get_key() on it
        # raises the typed ValidationError.
        infos = []
        for r in rows:
            try:
                infos.append(self._row_to_info(r))
            except ValidationError:
                continue
        return infos

    def revoke_key(self, actor: Actor, key_id: str,
                   actor_guard=None) -> ApiKeyInfo:
        """Revoke instantly. Idempotent: revoking an already-revoked key
        returns its info unchanged. Cross-owner raises NotFound.

        Audit19 auth M1: visibility judgement + actor recheck +
        revoke run in one BEGIN IMMEDIATE; ``actor_guard`` (HTTP
        layer: acting session + proved hash for cross-owner
        revokes) is judged on this connection inside it, so a
        revoke paused after its step-up proof refuses after a
        cross-instance eviction instead of locking a responder
        out on stale proof."""
        with self._writer_conn() as conn:  # Audit23 L3
            self._begin_immediate_retry(conn)
            try:
                if actor_guard is not None:
                    actor_guard(conn)
                row = self._visible_row(actor, key_id, conn)
                if row["revoked_at"] is None:
                    conn.execute(
                        "UPDATE api_keys SET revoked_at = ?"
                        " WHERE id = ?",
                        (self._now(), key_id))
                conn.commit()
                row = self._get_row(key_id, conn)
            except BaseException:
                if conn.in_transaction:
                    conn.rollback()
                raise
            # Audit16 auth L3: revocation already committed; a
            # poisoned-scopes row reports scopes=() instead of
            # raising after the key is dead.
            info = self._row_to_info(row, strict_scopes=False)
        self._emit_audit("api_key.revoked", info, actor)
        return info

    def revoke_all_for_owner_on_conn(self, conn, owner_id: str,
                                     actor: Optional[Actor] = None
                                     ) -> list:
        """Audit20 auth M2: revoke every active key of an owner on
        the CALLER's connection, inside the caller's BEGIN
        IMMEDIATE (the credential act's transaction on the same
        DB file). No commit and no audit emit here: the caller
        commits act + revocation together (or rolls both back),
        then calls emit_revoked. Returns the revoked infos.
        ``actor`` is accepted for symmetry; authorisation is the
        caller's job (eviction primitive, not a user route)."""
        try:
            owner = canonical_owner_id(owner_id)
        except ValueError:
            raise ValidationError("owner_id must be a valid owner id") \
                from None
        now = self._now()
        rows = conn.execute(
            "SELECT * FROM api_keys WHERE owner_id = ?"
            " AND revoked_at IS NULL", (owner,)).fetchall()
        if rows:
            conn.execute(
                "UPDATE api_keys SET revoked_at = ?"
                " WHERE owner_id = ? AND revoked_at IS NULL",
                (now, owner))
        infos = []
        for r in rows:
            # Audit16 auth L3: eviction must complete even when a
            # revoked row's stored scopes are poisoned.
            try:
                scopes = self._stored_scopes(r)
            except ValidationError:
                scopes = ()
            infos.append(ApiKeyInfo(
                id=r["id"], owner_id=r["owner_id"], name=r["name"],
                prefix=r["prefix"], scopes=scopes,
                created_at=r["created_at"],
                expires_at=r["expires_at"], revoked_at=now,
                last_used_at=r["last_used_at"],
                rate_limit_per_minute=r["rate_limit_per_minute"]))
        return infos

    def emit_revoked(self, infos, actor: Actor) -> None:
        """Per-key audit for a committed revoke_all_for_owner /
        revoke_all_for_owner_on_conn (Audit20 auth M2: deferred
        until the act transaction that revoked them commits, so
        the audit never claims a revocation that rolled back)."""
        for info in infos:
            self._emit_audit("api_key.revoked", info, actor)

    def revoke_all_for_owner(self, owner_id: str,
                             actor: Optional[Actor] = None) -> int:
        """Revoke every active key of an owner; returns how many.

        Audit2 M2: password change and deactivation must evict API keys
        too, not just sessions — and because revocation is permanent,
        reactivation can never revive them. ``actor`` is only for the
        audit hook; authorisation is the caller's job (this is an
        eviction primitive, not a user-facing route).

        Audit20 auth M2: credential acts no longer call this as a
        second commit after the auth act; they revoke inside the
        act transaction via revoke_all_for_owner_on_conn. This
        standalone form remains for direct eviction callers.
        """
        # Audit18 auth M3: SELECT + UPDATE in one BEGIN
        # IMMEDIATE, so a rotation committing cross-instance
        # serialises wholly before this revocation (its new key
        # is selected and revoked here) or wholly after it
        # (rotate then refuses the revoked old key) -- never
        # between the select and the update. Audit23 L3: that
        # transaction runs on a writer connection outside the
        # service lock, unless a caller already opened one on
        # the shared connection (join it under the lock).
        with ExitStack() as _stack:
            if self._conn.in_transaction:
                _stack.enter_context(self._lock)
                conn = self._conn
                own_txn = False
            else:
                conn = _stack.enter_context(self._writer_conn())
                own_txn = True
                self._begin_immediate_retry(conn)
            try:
                infos = self.revoke_all_for_owner_on_conn(
                    conn, owner_id, actor)
                if own_txn:
                    conn.commit()
            except BaseException:
                if own_txn and conn.in_transaction:
                    conn.rollback()
                raise
        if actor is not None:
            self.emit_revoked(infos, actor)
        return len(infos)

    def rotate_key(self, actor: Actor, key_id: str,
                   actor_guard=None) -> CreatedApiKey:
        """Mint a replacement for a LIVE key (same owner/name/scopes)
        and revoke the old key. The new raw key is shown once.

        Audit2 H1: a revoked or expired key is refused with
        :class:`KeyNotLive` and mints nothing — revocation is the
        compromise/abuse response and must not be undoable by the key
        owner. A rotated-away key is revoked, so it can never mint
        again either. To get a working key after revocation/expiry,
        create a fresh key (a deliberate, audited act).

        Audit2 M1: a legacy key minted before the actor caps (member
        never-expiring, or rate above the member ceiling) rotates into
        a clamped replacement — finite TTL, rate capped — so rotation
        stays possible but never perpetuates over-cap access.

        Audit18 auth M3: claim + mint are ONE BEGIN IMMEDIATE
        transaction. The old shape committed the claim, minted in a
        second transaction, and un-claimed on mint failure, so a
        cross-instance revoke_all landing between claim and mint
        either left the new key live after the revocation or (after
        deactivation) saw the un-claim resurrect the old key. Now a
        revocation/deactivation serialises wholly before this
        transaction (rotate refuses the dead key / inactive owner)
        or wholly after its commit (and then revokes the new key
        too). A mint failure rolls the claim back atomically --
        there is no un-claim update, and no eviction can have
        committed in between to be undone by the rollback.
        """
        with self._writer_conn() as conn:  # Audit23 L3
            # Audit21 auth L5: retry + typed ServerBusy (see create).
            self._begin_immediate_retry(conn)
            try:
                # Audit19 auth M1: actor recheck inside the claim+
                # mint transaction (see create_key) -- rotation on
                # stale step-up proof mints nothing after a
                # cross-instance eviction.
                if actor_guard is not None:
                    actor_guard(conn)
                old = self._row_to_info(
                    self._visible_row(actor, key_id, conn))
                now = self._now()
                reason = None
                if old.revoked_at is not None:
                    reason = "revoked"
                elif old.is_expired(now):
                    reason = "expired"
                if reason is not None:
                    conn.rollback()
                    self._emit_audit("api_key.rotate_denied", old,
                                     actor, result="denied")
                    raise KeyNotLive(reason)
                # Claim the old key inside this transaction (the
                # conditional UPDATE stays the cross-instance CAS:
                # exactly one concurrent rotate can win it, and the
                # loser -- serialised after the winner commits --
                # already refused above on the revoked row).
                claimed = conn.execute(
                    "UPDATE api_keys SET revoked_at = ?"
                    " WHERE id = ? AND revoked_at IS NULL",
                    (now, key_id)).rowcount
                if claimed != 1:  # pragma: no cover - BEGIN serialises
                    conn.rollback()
                    self._emit_audit("api_key.rotate_denied", old,
                                     actor, result="denied")
                    raise KeyNotLive("revoked")
                rate = old.rate_limit_per_minute
                if not actor.is_admin:
                    rate = min(rate, MEMBER_MAX_RATE_LIMIT_PER_MINUTE)
                env = ("test" if old.prefix.startswith("gb_test_")
                       else "live")
                if old.expires_at is not None:
                    # Live key: expiry is in the future (checked above).
                    expires_at = old.expires_at
                    if not actor.is_admin:
                        expires_at = min(
                            expires_at, now + MEMBER_MAX_TTL_SECONDS)
                    # Audit12 L7: identical scopes preserved for the
                    # owner (no widening); rate/expiry clamped above.
                    created = self._create_key(
                        actor, old.name, old.scopes,
                        owner_id=old.owner_id, env=env,
                        expires_at=expires_at,
                        rate_limit_per_minute=rate,
                        _replacing_key_id=key_id,
                        _preserve_existing_scopes=True,
                        _join_txn=True, _conn=conn)
                else:
                    # Never-expiring survives rotation only for an
                    # admin actor (M1); a member gets the default
                    # finite TTL.
                    ttl = (None if actor.is_admin
                           else DEFAULT_TTL_SECONDS)
                    created = self._create_key(
                        actor, old.name, old.scopes,
                        owner_id=old.owner_id, env=env,
                        ttl_seconds=ttl,
                        rate_limit_per_minute=rate,
                        _replacing_key_id=key_id,
                        _preserve_existing_scopes=True,
                        _join_txn=True, _conn=conn)
                conn.commit()
            except BaseException:
                if conn.in_transaction:
                    conn.rollback()
                raise
        self._emit_audit("api_key.rotated", created.info, actor)
        return created


def revoke_all_api_keys_in_db(db_path, now: Optional[float] = None) -> int:
    """Revoke every not-yet-revoked key in a restored database file.

    Audit2 M17: restoring an older backup must not resurrect keys
    that were revoked after the backup was taken, so restore paths
    call this on the restored ``gharbase.db`` before it goes live.
    Returns how many keys were newly revoked (0 when the table is
    absent, e.g. a pre-API-keys backup). Rate-limit events for the
    dead keys are cleared too.
    """
    conn = sqlite3.connect(str(db_path))
    try:
        has_keys = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table'"
            " AND name = 'api_keys'").fetchone()
        if not has_keys:
            return 0
        # Audit7 M1: a schema-variant (legacy/hand-made) DB may lack
        # revoked_at and/or api_key_rate_events. Crashing here rolled
        # back every revocation and resurrected live keys. Check
        # columns/tables first; a key table with no revoked_at column
        # cannot mark keys dead, so its rows are deleted instead.
        cols = {r[1] for r in conn.execute("PRAGMA table_info(api_keys)")}
        if "revoked_at" in cols:
            cursor = conn.execute(
                "UPDATE api_keys SET revoked_at = ?"
                " WHERE revoked_at IS NULL",
                (time.time() if now is None else now,))
            revoked = cursor.rowcount
        else:
            revoked = conn.execute(
                "DELETE FROM api_keys").rowcount
        if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table'"
                " AND name = 'api_key_rate_events'").fetchone():
            conn.execute("DELETE FROM api_key_rate_events")
        conn.commit()
        return revoked
    finally:
        conn.close()
