"""GharBase HTTP rate limiting + session idle-timeout policy (Task 27).

Stdlib only. Two pieces, both closing audit finding M8 / Wave 3 gaps
("no audit log, session idle timeout, or HTTP rate limits yet") and
implementing the defaults in wave1/task05-security.md section 3.7:

1. ``RateLimiter`` -- exact sliding-window limiter, SQLite-backed so
   limits survive a restart (a restart must not reset a login
   attacker's budget). Buckets are arbitrary keys; helpers build
   per-IP / per-user / per-route keys and ``check_many`` consumes from
   several buckets atomically (all-or-nothing), which is how
   "per IP *and* per account" login limits are enforced without a
   denied request burning budget in the other buckets.

   Denied requests are NOT recorded. Recording them would let an
   attacker keep extending their own (or a victim account's) window
   forever and would make Retry-After slide on every retry.

   Bucket keys are stored only as SHA-256 hashes, so the limiter DB
   does not become a list of visitor IPs / account ids.

2. ``SessionPolicy`` + ``apply_session_policy`` -- idle expiry kept
   separate from absolute expiry (Task 5 section 3.3: admin idle 12 h,
   absolute 7 d; app-user idle default 7 d), with activity-touch
   throttling so ``last_seen_at`` is not rewritten on every request
   (the write-per-request behaviour audit M8 flagged in auth.py).

The clock is injectable everywhere (``clock=`` callable returning epoch
seconds) so tests run on a fake clock. In production pass nothing:
``time.time`` is used. Persisted timestamps need wall-clock time; if
the host clock jumps backwards, future-dated events simply keep
counting until the window passes them -- restrictive, never permissive.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional, Sequence

try:
    from .identity import (canonical_ip, chmod_sqlite_files,
                           prepare_private_sqlite)
except ImportError:  # standalone module use (copied out of the package)
    from identity import (canonical_ip, chmod_sqlite_files,
                          prepare_private_sqlite)

__all__ = [
    "Rule",
    "MAX_RULE_LIMIT",
    "MAX_RULE_WINDOW_SECONDS",
    "Decision",
    "RateLimiter",
    "PRESETS",
    "ip_key",
    "user_key",
    "route_key",
    "client_ip",
    "SessionPolicy",
    "SessionDecision",
    "ADMIN_SESSION_POLICY",
    "APP_USER_SESSION_POLICY",
    "apply_session_policy",
]

Clock = Callable[[], float]


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

# Task 263 (fuzz round 3): absurd rule values are refused at
# construction. A huge int window raised OverflowError from
# math.isfinite / the SQLite rate_meta insert instead of a clean
# ValueError; caps are far above every preset and custom use.
MAX_RULE_LIMIT = 10 ** 9
MAX_RULE_WINDOW_SECONDS = 10 * 366 * 86400  # ~10 years


@dataclass(frozen=True)
class Rule:
    """``limit`` events allowed per sliding ``window_seconds``."""

    limit: int
    window_seconds: float

    def __post_init__(self) -> None:
        if isinstance(self.limit, bool) \
                or not isinstance(self.limit, int) \
                or not (1 <= self.limit <= MAX_RULE_LIMIT):
            raise ValueError(
                f"limit must be an int in [1, {MAX_RULE_LIMIT}]")
        # Audit6 L9 (adjacent config gap): an infinite/NaN window
        # crashed Decision.headers(); refuse it at construction.
        # The range check comes before isfinite so a huge int is a
        # clean ValueError, not an OverflowError (Task 263).
        if isinstance(self.window_seconds, bool) \
                or not isinstance(self.window_seconds, (int, float)) \
                or not (0 < self.window_seconds
                        <= MAX_RULE_WINDOW_SECONDS) \
                or not math.isfinite(self.window_seconds):
            raise ValueError(
                "window_seconds must be finite, positive and "
                f"<= {MAX_RULE_WINDOW_SECONDS}")


# Defaults from wave1/task05-security.md section 3.7. Operator-tunable at
# the call site (pass your own Rule); these are the shipped presets.
# Login additionally gets exponential backoff from auth's existing
# login_throttle -- this limiter is the hard cap on top of it.
PRESETS: dict[str, Rule] = {
    "login": Rule(limit=10, window_seconds=10 * 60),          # per IP + per account
    "signup": Rule(limit=5, window_seconds=60 * 60),          # per IP; signup off by default
    "otp": Rule(limit=3, window_seconds=60 * 60),             # per phone + per IP
    "password_reset": Rule(limit=3, window_seconds=60 * 60),  # per account + IP, generic 200 outside
    "upload": Rule(limit=20, window_seconds=60 * 60),         # per user, plus storage quota
    "api_anon": Rule(limit=60, window_seconds=60),            # generated API, anonymous
    "api_user": Rule(limit=300, window_seconds=60),           # generated API, logged-in user
    "api_key": Rule(limit=600, window_seconds=60),            # generated API, API key
    # Audit2 M1/M2: credential-management surfaces are rate-limited too,
    # so a stolen session cannot churn keys/passwords at machine speed.
    "api_key_manage": Rule(limit=30, window_seconds=60),      # create/rotate/revoke, per user + IP
    "credential_change": Rule(limit=10, window_seconds=60 * 60),  # user create / deactivate / MFA acts; charged AFTER proof (Audit13 L1), hard-gates only user-create
    # Audit11 L1: defensive eviction (logout-all) gets its OWN bucket.
    # It used to share credential_change, which a stolen session could
    # burn with 10 empty/wrong step-up proofs on other surfaces, then
    # the real admin could not evict the thief for up to an hour.
    # Logout-all revokes every session including the caller's, so this
    # bucket cannot be burned without fresh logins (password + MFA);
    # 30/hour is generous headroom, not a guessing budget. Password
    # change is not pre-charged at all (app.py): a correct current
    # password must never be blocked by a burned bucket, and guessing
    # is bounded by auth's step-up lockout.
    "credential_eviction": Rule(limit=30, window_seconds=60 * 60),  # logout-all only
    # Task 92: second-step MFA code guesses, per IP. On top of the
    # per-challenge attempt cap in auth (burned challenge = fresh
    # password login required).
    "mfa": Rule(limit=10, window_seconds=10 * 60),            # TOTP/recovery code attempts (live challenge, per user + IP-user)
    # Audit12 M2: junk/expired/wrong-IP MFA challenges spend this
    # separate per-IP probing bucket, never the live-challenge
    # "mfa" budget -- a NAT-mate cannot burn a victim's second step
    # with unauthenticated junk (mirrors setup_junk isolation).
    "mfa_junk": Rule(limit=30, window_seconds=60),            # junk MFA challenge probes, per IP
    # Audit12 M3: authenticated admin-gate / CSRF refusals spend a
    # per-user failure bucket (charged only on refusal, so a valid
    # caller is never locked out by someone else's probing).
    "authz_failure": Rule(limit=30, window_seconds=60),       # authenticated 403/CSRF failures, per user + IP-user
    "csv_import": Rule(limit=30, window_seconds=60 * 60),  # CSV preview+import, per user + IP (Task 95)
    "csv_export": Rule(limit=30, window_seconds=60 * 60),  # CSV download, per user + IP (Task 103)
    "webhook_manage": Rule(limit=30, window_seconds=60),  # webhook create/update/test, per user + IP (Task 117)
    "search_hi": Rule(limit=30, window_seconds=60),  # Audit3 S-1 / Task 140, per user + IP
    "report_manage": Rule(limit=30, window_seconds=60),  # Audit4 L5 report schedule/run-now, per user + IP
    # Audit7 M6: backup create/verify/restore and job enqueue are
    # heavy (full copy + self-verify, scrypt, decompress) -- a stolen
    # admin session must not loop them at machine speed.
    "backup_manage": Rule(limit=10, window_seconds=60 * 60),  # per user + IP
    # Audit13 L1: failed step-up proofs on backup download/restore/
    # destructive-schedule spend this separate bucket, charged only
    # AFTER the proof fails -- wrong-password downloads used to burn
    # backup_manage pre-proof and block creating a backup (incident
    # response) for up to an hour. A correct proof is never gated by
    # it; guessing is bounded by auth's step-up lockout plus this.
    "backup_proof": Rule(limit=10, window_seconds=60 * 60),  # failed backup step-ups, per user + IP
    "job_manage": Rule(limit=30, window_seconds=60),  # job enqueue, per user + IP
    "reference_options": Rule(limit=120, window_seconds=60),  # Audit4 L6 picker, per user + IP
    # Audit6 L2: failed authentication attempts (invalid session
    # cookie / Bearer key / scope-denied key) are charged per IP.
    # Only failures consume it, so a valid caller behind the same
    # NAT is never locked out by a prober; 60/min matches api_anon.
    "auth_failure": Rule(limit=60, window_seconds=60),
    # Audit7 M2: denied-audit appends are capped per IP + action
    # (app.py charges "denied_audit.<action>" with this rule), so
    # unauthenticated junk cannot grow the hash-chained audit log
    # one row per request. First denials still record.
    "denied_audit": Rule(limit=5, window_seconds=10 * 60),
    "file_preview": Rule(limit=60, window_seconds=60),  # Audit7 data L7: PDF scan CPU, per user + IP
}


@dataclass(frozen=True)
class Decision:
    allowed: bool
    limit: int
    remaining: int            # budget left after this request (0 if denied)
    retry_after_seconds: int  # 0 if allowed; else seconds until a slot frees
    reset_at: float           # epoch when the oldest counted event leaves the window
    bucket: str = ""          # key of the deciding bucket (the denied one, if any)

    @property
    def http_status(self) -> int:
        return 200 if self.allowed else 429

    def headers(self) -> dict[str, str]:
        """Headers for the HTTP layer. Retry-After only on a 429.

        Fuzz round 20 (Task 440): a poisoned Decision (inf/NaN
        reset, >4300-digit limit, negative retry) crashed headers()
        raw or emitted a negative Retry-After. Header values are
        bounded non-negative ints; absurd fields clamp, never raise
        into the HTTP layer."""
        def _bounded(value, cap):
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or value != value:
                return 0
            if value <= 0:
                return 0
            return cap if value > cap else int(value)
        h = {
            "X-RateLimit-Limit": str(_bounded(self.limit, 10 ** 9)),
            "X-RateLimit-Remaining": str(
                _bounded(self.remaining, 10 ** 9)),
            "X-RateLimit-Reset": str(
                _bounded(math.ceil(self.reset_at)
                         if isinstance(self.reset_at, (int, float))
                         and not isinstance(self.reset_at, bool)
                         and self.reset_at == self.reset_at
                         and abs(self.reset_at) != float("inf")
                         else 0, 4102444800)),
        }
        if not self.allowed:
            h["Retry-After"] = str(
                _bounded(self.retry_after_seconds, 31622400))
        return h


def _hash_key(key: str) -> str:
    if not isinstance(key, str) or not key or len(key) > 512:
        raise ValueError("bucket key must be a non-empty string of <=512 chars")
    # Audit12 L10: surrogatepass -- a lone-surrogate bucket key is a
    # distinct bucket, never a raw UnicodeEncodeError.
    return hashlib.sha256(
        key.encode("utf-8", "surrogatepass")).hexdigest()


# Fuzz round 12 (Task 407): absurd surfaces/users/routes minted
# unbounded or colliding bucket keys (None surface -> "None:ip:",
# a 400-digit user id, route None crashed raw). Keys are hashed
# before storage, but cardinality/collision is the point of a key.
_SURFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _check_surface(surface: str) -> str:
    if not isinstance(surface, str) or not _SURFACE_RE.match(surface):
        raise ValueError("rate-limit surface sahi nahi hai")
    return surface


def ip_key(surface: str, ip: str) -> str:
    # Audit6 L11: canonical form, one bucket per client.
    return f"{_check_surface(surface)}:ip:{canonical_ip(ip)}"


def user_key(surface: str, user_id: object) -> str:
    if isinstance(user_id, bool) or not isinstance(user_id, (int, str)) \
            or (isinstance(user_id, int)
                and not (-(2 ** 63) <= user_id <= 2 ** 63 - 1)) \
            or (isinstance(user_id, str) and (
                not user_id or len(user_id) > 64 or any(
                    ord(c) < 32 or 127 <= ord(c) <= 159
                    or 0xD800 <= ord(c) <= 0xDFFF or c == ":"
                    for c in user_id))):
        raise ValueError("rate-limit user id sahi nahi hai")
    return f"{_check_surface(surface)}:user:{user_id}"


def route_key(surface: str, route: str) -> str:
    """Per-route bucket. Pass the route *template* (``/api/tables/{name}``),
    never a raw path with ids in it -- raw paths explode bucket cardinality
    and let an attacker mint a fresh bucket per id."""
    if not isinstance(route, str) or not route.startswith("/") \
            or len(route) > 256 or any(
                ord(c) <= 32 or 127 <= ord(c) <= 159
                or 0xD800 <= ord(c) <= 0xDFFF for c in route):
        raise ValueError("rate-limit route sahi nahi hai")
    return f"{_check_surface(surface)}:route:{route.split('?', 1)[0]}"


def client_ip(remote_addr: str, x_forwarded_for: Optional[str] = None,
              trusted_proxy: bool = False) -> str:
    """IP to key limits on (Task 5 section 3.7).

    ``X-Forwarded-For`` is attacker-controlled text: it is ignored unless
    the operator explicitly enabled trusted-proxy mode AND the socket
    peer is loopback (same-machine proxy, mirroring proxy.py -- Audit2
    Low 5: the old first-entry/no-peer-check shape was a loaded gun).
    The LAST entry is the one the trusted proxy appended; any malformed
    entry discards the whole header.
    """
    try:
        peer_is_loopback = ipaddress.ip_address(
            canonical_ip(remote_addr)).is_loopback
    except ValueError:
        peer_is_loopback = False
    if trusted_proxy and peer_is_loopback \
            and isinstance(x_forwarded_for, str) and x_forwarded_for \
            and len(x_forwarded_for) <= 4096:
        # Fuzz round 20: an unbounded forwarded list was split and
        # parsed entry by entry (100k entries ~1s); a real proxy
        # chain is a handful of hops. Oversized = trust none.
        entries = [e.strip() for e in x_forwarded_for.split(",")]
        if len(entries) > 32:
            return canonical_ip(remote_addr)
        try:
            parsed = [canonical_ip(str(ipaddress.ip_address(e)))
                      for e in entries]
        except ValueError:
            return canonical_ip(remote_addr)
        if parsed:
            return parsed[-1]
    return canonical_ip(remote_addr)


class RateLimiter:
    """Exact sliding-window limiter over a SQLite event log.

    ``db_path`` may be a file path (limits survive restart; file is
    chmodded 0600 best-effort) or ``":memory:"`` for tests/ephemeral use.
    One instance is thread-safe; separate processes sharing the file are
    kept consistent by ``BEGIN IMMEDIATE`` transactions.
    """

    def __init__(self, db_path: str = ":memory:", clock: Clock = time.time):
        self._clock = clock
        self._lock = threading.Lock()
        prepare_private_sqlite(db_path)  # M9: sidecars born 0600
        self._conn = sqlite3.connect(db_path, check_same_thread=False,
                                     isolation_level=None)
        if db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
            chmod_sqlite_files(db_path)  # M9: DB + sidecars 0600
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS rate_events ("
            " bucket_hash TEXT NOT NULL, ts REAL NOT NULL)")
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rate_events_bucket_ts"
            " ON rate_events(bucket_hash, ts)")
        # Audit6 L9: remember the longest window ever charged, so
        # prune() cannot silently reset a custom long-window rule
        # (e.g. 1/day) at the longest *preset* window. Persisted,
        # so it survives restart like the events themselves.
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS rate_meta ("
            " key TEXT PRIMARY KEY, value REAL NOT NULL)")

    def _now(self) -> float:
        """Audit12 L10: a NaN/inf/non-numeric clock raised raw sqlite
        IntegrityError (NaN binds as NULL) or poisoned every window.
        Refuse typed (ValueError) before any DB write."""
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValueError("clock must return a finite number")
        try:
            now = float(raw)
        except (OverflowError, ValueError):
            raise ValueError("clock must return a finite number") \
                from None
        if not math.isfinite(now):
            raise ValueError("clock must return a finite number")
        return now

    # -- core -----------------------------------------------------------

    def hit(self, key: str, rule: Rule) -> Decision:
        """Consume one slot from ``key`` if the rule allows it."""
        return self.check_many([(key, rule)])

    def check_many(self, buckets: Sequence[tuple[str, Rule]]) -> Decision:
        """Atomically consume one slot from every bucket, or from none.

        This is the per-IP + per-user + per-route composition: if any
        bucket is exhausted the request is denied and *no* bucket is
        charged, so e.g. an IP-blocked attacker cannot burn a victim
        account's budget, and a user at their cap does not consume the
        shared route budget.

        Audit6 L9: a bucket listed twice is ONE bucket -- it is
        charged once and its remaining is reported honestly. The
        same key under two different rules keeps both constraints
        (each counted in its own window) but still writes one event.
        """
        if not buckets:
            raise ValueError("check_many needs at least one bucket")
        # Audit18 auth L5: `now` is taken inside the lock after
        # BEGIN IMMEDIATE below -- a queued check must judge its
        # windows and stamp its event on fresh time, not on time
        # from before the queue.
        # Audit12 L10 bundle: ill-typed buckets/rules refuse typed
        # instead of AttributeError/TypeError mid-transaction.
        prepared = []
        for entry in buckets:
            try:
                key, rule = entry
            except (TypeError, ValueError):
                raise ValueError(
                    "buckets must be (key, Rule) pairs") from None
            if not isinstance(rule, Rule):
                raise ValueError("bucket rule must be a Rule")
            prepared.append((key, _hash_key(key), rule))
        # Group constraints by bucket; dedupe identical (bucket, rule).
        groups: dict[str, tuple[str, list[Rule]]] = {}
        for key, bucket_hash, rule in prepared:
            _k, rules = groups.setdefault(bucket_hash, (key, []))
            if rule not in rules:
                rules.append(rule)
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                now = self._now()  # Audit18 auth L5 (see above)
                # Audit6 L9: record the longest window in use so
                # prune() never resets a custom long-window rule.
                cur.execute(
                    "INSERT INTO rate_meta (key, value)"
                    " VALUES ('max_window_seconds', ?)"
                    " ON CONFLICT(key) DO UPDATE SET"
                    "  value = excluded.value"
                    " WHERE excluded.value > rate_meta.value",
                    (max(rule.window_seconds
                         for _k, _h, rule in prepared),))
                states = []
                for bucket_hash, (key, rules) in groups.items():
                    # Prune only past the LONGEST window on this
                    # bucket, then count each rule's exact sliding
                    # window (now - window, now].
                    cur.execute(
                        "DELETE FROM rate_events"
                        " WHERE bucket_hash = ? AND ts <= ?",
                        (bucket_hash,
                         now - max(r.window_seconds for r in rules)))
                    for rule in rules:
                        count, oldest = cur.execute(
                            "SELECT COUNT(*), MIN(ts) FROM rate_events"
                            " WHERE bucket_hash = ? AND ts > ?",
                            (bucket_hash,
                             now - rule.window_seconds)).fetchone()
                        states.append(
                            (key, bucket_hash, rule, count, oldest))
                denied = [s for s in states if s[3] >= s[2].limit]
                if denied:
                    # Report the bucket that frees up last: that is the
                    # earliest moment a retry can possibly succeed.
                    key, _, rule, _, oldest = max(
                        denied, key=lambda s: s[4] + s[2].window_seconds)
                    reset_at = oldest + rule.window_seconds
                    cur.execute("COMMIT")  # keep the pruning, charge nothing
                    return Decision(
                        allowed=False, limit=rule.limit, remaining=0,
                        retry_after_seconds=max(1, math.ceil(reset_at - now)),
                        reset_at=reset_at, bucket=key)
                for bucket_hash in groups:  # one event per bucket
                    cur.execute(
                        "INSERT INTO rate_events (bucket_hash, ts) VALUES (?, ?)",
                        (bucket_hash, now))
                cur.execute("COMMIT")
            except BaseException:
                try:
                    cur.execute("ROLLBACK")
                except Exception:
                    pass  # Task 56: never mask original
                raise
        # Remaining/reset describe the tightest bucket after this hit.
        tightest = min(states, key=lambda s: s[2].limit - s[3] - 1)
        key, _, rule, count, oldest = tightest
        return Decision(
            allowed=True, limit=rule.limit,
            remaining=rule.limit - count - 1, retry_after_seconds=0,
            reset_at=(oldest if oldest is not None else now) + rule.window_seconds,
            bucket=key)

    def peek(self, key: str, rule: Rule) -> Decision:
        """What ``hit`` would decide right now, without consuming a slot."""
        if not isinstance(rule, Rule):
            raise ValueError("bucket rule must be a Rule")
        bucket_hash = _hash_key(key)
        with self._lock:
            now = self._now()  # Audit18 auth L5: fresh inside lock
            count, oldest = self._conn.execute(
                "SELECT COUNT(*), MIN(ts) FROM rate_events"
                " WHERE bucket_hash = ? AND ts > ?",
                (bucket_hash, now - rule.window_seconds)).fetchone()
        if count >= rule.limit:
            reset_at = oldest + rule.window_seconds
            return Decision(False, rule.limit, 0,
                            max(1, math.ceil(reset_at - now)), reset_at, key)
        return Decision(True, rule.limit, rule.limit - count, 0,
                        (oldest if oldest is not None else now) + rule.window_seconds,
                        key)

    def check_request(self, surface: str, *, ip: Optional[str] = None,
                      user_id: object = None, route: Optional[str] = None,
                      rule: Optional[Rule] = None,
                      route_rule: Optional[Rule] = None) -> Decision:
        """Convenience composition for the HTTP layer.

        ``surface`` names a preset (``"login"``, ``"upload"``, ...) or
        pass ``rule=`` to override. Every supplied dimension (ip, user,
        route) becomes a bucket charged atomically; the route bucket
        uses ``route_rule`` if given (a shared ceiling usually wants a
        bigger number than the per-user one), else the surface rule.
        """
        base = rule if rule is not None else PRESETS[surface]
        if ip is not None:
            ip = canonical_ip(ip)  # Audit6 L11
        buckets: list[tuple[str, Rule]] = []
        if ip is not None and user_id is not None:
            # Audit5 L2: authenticated surfaces must not charge a
            # shared aggregate IP bucket -- one NAT co-tenant could
            # exhaust it and lock every other user behind that IP out
            # of credential/key management. The IP dimension is keyed
            # per user; the user bucket still caps across IPs. The
            # aggregate IP bucket remains for anonymous surfaces
            # (login/signup/api_anon), where there is no user yet.
            buckets.append((f"{surface}:ipuser:{ip}:{user_id}", base))
        elif ip is not None:
            buckets.append((ip_key(surface, ip), base))
        if user_id is not None:
            buckets.append((user_key(surface, user_id), base))
        if route is not None:
            buckets.append((route_key(surface, route),
                            route_rule if route_rule is not None else base))
        if not buckets:
            raise ValueError("check_request needs ip, user_id, or route")
        return self.check_many(buckets)

    # -- maintenance ------------------------------------------------------

    def prune(self, max_window_seconds: Optional[float] = None) -> int:
        """Delete events too old to count under any rule in use.

        Per-bucket pruning already happens on every hit; this sweep is
        for buckets nobody hits any more. Audit6 L9: the default
        window is the longest of the presets and every window ever
        charged through check_many (persisted in rate_meta), so a
        custom 1/day rule is not reset by the hourly prune job.
        An explicit ``max_window_seconds`` still overrides.
        Returns rows deleted.
        """
        # Audit12 L10: a negative/zero/NaN explicit window deleted
        # EVERY event (silent budget reset). Only a finite positive
        # window within the Rule cap may override.
        if max_window_seconds is not None and (
                isinstance(max_window_seconds, bool)
                or not isinstance(max_window_seconds, (int, float))
                or not (0 < max_window_seconds
                        <= MAX_RULE_WINDOW_SECONDS)
                or not math.isfinite(max_window_seconds)):
            raise ValueError(
                "max_window_seconds must be finite, positive and "
                f"<= {MAX_RULE_WINDOW_SECONDS}")
        with self._lock:
            if max_window_seconds is not None:
                window = float(max_window_seconds)
            else:
                window = max(r.window_seconds
                             for r in PRESETS.values())
                row = self._conn.execute(
                    "SELECT value FROM rate_meta"
                    " WHERE key = 'max_window_seconds'").fetchone()
                if row is not None:
                    window = max(window, float(row[0]))
            cur = self._conn.execute(
                "DELETE FROM rate_events WHERE ts <= ?",
                (self._now() - window,))
            return cur.rowcount

    def event_count(self) -> int:
        with self._lock:
            return self._conn.execute(
                "SELECT COUNT(*) FROM rate_events").fetchone()[0]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# ---------------------------------------------------------------------------
# Session idle / absolute expiry policy (audit M8)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SessionPolicy:
    """Idle expiry is separate from absolute expiry.

    A session dies at whichever comes first: ``idle_seconds`` after its
    last recorded activity, or ``absolute_seconds`` after creation --
    activity can never push a session past its absolute deadline.
    ``touch_throttle_seconds`` caps how often activity is persisted:
    ``last_seen_at`` is rewritten at most once per throttle interval
    instead of on every request. Keep it far below the idle limit
    (default 60 s vs hours); the trade-off is that a session can expire
    up to one throttle interval earlier than its true last activity.
    """

    idle_seconds: float
    absolute_seconds: float
    touch_throttle_seconds: float = 60.0

    def __post_init__(self) -> None:
        # Fuzz round 9 (Task 368): inf/str/bool/huge durations were
        # accepted (or crashed untyped); a session policy must be
        # finite and sane (cap: one year, far above shipped 30 d).
        for value in (self.idle_seconds, self.absolute_seconds,
                      self.touch_throttle_seconds):
            # Audit16 auth L4: isfinite() on a huge int (10**400)
            # raised OverflowError, not the documented ValueError.
            # Only floats need the finite check; huge ints are
            # refused by the range checks below, which compare
            # exactly without float conversion.
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or (isinstance(value, float)
                        and not math.isfinite(value)):
                raise ValueError("session policy seconds must be finite")
        if not (0 < self.idle_seconds <= 366 * 86400
                and 0 < self.absolute_seconds <= 366 * 86400):
            raise ValueError("idle/absolute seconds must be positive")
        if not (0 <= self.touch_throttle_seconds < self.idle_seconds):
            raise ValueError("touch throttle must be >= 0 and < idle_seconds")

    def evaluate(self, *, created_at: float, last_seen_at: float,
                 now: float) -> "SessionDecision":
        # Fuzz round 9: NaN times made every comparison False, so a
        # session evaluated VALID. Absurd/future-dated times fail
        # closed (invalid), never raise into the auth path.
        for value in (created_at, last_seen_at, now):
            # Audit16 auth L4: same huge-int isfinite OverflowError
            # as SessionPolicy -- floats get the finite check, huge
            # ints fail the epoch bound by exact comparison.
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or (isinstance(value, float)
                        and not math.isfinite(value)) \
                    or value < 0 \
                    or value > 4102444800:  # 2100-01-01 epoch bound
                return SessionDecision(False, "absolute_expired",
                                       False, 0.0, 0.0)
        if created_at > now or last_seen_at > now:
            # Merge v43 reconciliation: Task 56 requires a session
            # to survive the machine clock moving back a day
            # (old-laptop RTC drift), while fuzz round 9 requires
            # absurd future-dated rows to fail closed. Bounded
            # skew tolerance: at most one day, and never more
            # than the policy's absolute lifetime. Within it,
            # created/last-seen are clamped down to now for the
            # deadline maths, so skew can never extend a session
            # past idle/absolute measured from the clamped times
            # (and should_touch stays False, so the stored row
            # is not rewritten backwards).
            skew = max(created_at, last_seen_at) - now
            if skew > min(86400.0, self.absolute_seconds):
                return SessionDecision(
                    False, "absolute_expired", False,
                    last_seen_at + self.idle_seconds,
                    created_at + self.absolute_seconds)
            created_at = min(created_at, now)
            last_seen_at = min(last_seen_at, now)
        absolute_deadline = created_at + self.absolute_seconds
        idle_deadline = last_seen_at + self.idle_seconds
        if now >= absolute_deadline:
            return SessionDecision(False, "absolute_expired", False,
                                   idle_deadline, absolute_deadline)
        if now >= idle_deadline:
            return SessionDecision(False, "idle_expired", False,
                                   idle_deadline, absolute_deadline)
        should_touch = (now - last_seen_at) >= self.touch_throttle_seconds
        return SessionDecision(True, "ok", should_touch,
                               idle_deadline, absolute_deadline)


@dataclass(frozen=True)
class SessionDecision:
    valid: bool
    reason: str  # "ok" | "idle_expired" | "absolute_expired"
    should_touch: bool  # persist last_seen_at=now (throttled)
    idle_expires_at: float
    absolute_expires_at: float


# Task 5 section 3.3: admin idle 12 h, absolute 7 d; app-user idle
# configurable, default 7 d (absolute 30 d chosen here -- Task 5 does
# not name an app-user absolute limit; operator can override).
ADMIN_SESSION_POLICY = SessionPolicy(idle_seconds=12 * 3600,
                                     absolute_seconds=7 * 24 * 3600)
APP_USER_SESSION_POLICY = SessionPolicy(idle_seconds=7 * 24 * 3600,
                                        absolute_seconds=30 * 24 * 3600)


def apply_session_policy(conn: sqlite3.Connection, token_hash: str,
                         policy: SessionPolicy,
                         clock: Clock = time.time) -> Optional[SessionDecision]:
    """Enforce ``policy`` against one row of auth's ``sessions`` table.

    Expects the Task 11/17 schema: ``sessions(token_hash, user_id,
    created_at, expires_at, last_seen_at, ...)`` where ``expires_at``
    is the absolute deadline written at creation. The effective absolute
    deadline is the *earlier* of the stored ``expires_at`` and
    ``created_at + policy.absolute_seconds``, so tightening the policy
    applies to sessions already issued.

    Returns ``None`` if no such session row exists. On expiry the row
    is deleted (a dead session must not be revivable). On a valid
    session, ``last_seen_at`` is updated only when the touch throttle
    has elapsed -- the UPDATE is itself guarded on the old value so
    concurrent requests cannot turn it back into a write per request.
    The caller still owns user lookup / is_active checks and commits
    policy for its own connection (this helper commits its writes).
    """
    # Fuzz round 23: a surrogate/non-text token_hash crashed the
    # sqlite bind raw; it is simply no such session.
    if not isinstance(token_hash, str) or len(token_hash) > 4096 \
            or any(0xD800 <= ord(c) <= 0xDFFF for c in token_hash):
        return None
    row = conn.execute(
        "SELECT created_at, expires_at, last_seen_at FROM sessions"
        " WHERE token_hash = ?", (token_hash,)).fetchone()
    if row is None:
        return None
    created_at, stored_expires_at, last_seen_at = row[0], row[1], row[2]
    try:
        now = float(clock())
    except (TypeError, ValueError, OverflowError):
        now = float("nan")  # evaluate() fails closed on absurd now
    # Fuzz round 23: a poisoned stored expires_at (text/NULL/NaN --
    # NaN lands as NULL) crashed the comparison below raw. A
    # non-finite stored deadline is an expired session, deleted.
    if isinstance(stored_expires_at, bool) \
            or not isinstance(stored_expires_at, (int, float)) \
            or not math.isfinite(stored_expires_at):
        conn.execute("DELETE FROM sessions WHERE token_hash = ?",
                     (token_hash,))
        conn.commit()
        return SessionDecision(False, "absolute_expired", False,
                               0.0, 0.0)
    decision = policy.evaluate(created_at=created_at,
                               last_seen_at=last_seen_at, now=now)
    # Audit16 auth L3: a poisoned stored expires_at (text/blob from a
    # restored or hand-edited DB) raised raw TypeError on every
    # request carrying that cookie (500, not 401); NaN/inf compared
    # False and let the session live. Invalid expiry = expired:
    # fail closed and delete the row below, like any dead session.
    # Huge ints compare exactly; the policy deadline still caps.
    _expiry_poisoned = (
        isinstance(stored_expires_at, bool)
        or not isinstance(stored_expires_at, (int, float))
        or (isinstance(stored_expires_at, float)
            and not math.isfinite(stored_expires_at)))
    if decision.valid and (_expiry_poisoned
                           or now >= stored_expires_at):
        decision = SessionDecision(
            False, "absolute_expired", False,
            decision.idle_expires_at,
            decision.absolute_expires_at if _expiry_poisoned else min(
                decision.absolute_expires_at, stored_expires_at))
    if not decision.valid:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?",
                     (token_hash,))
        conn.commit()
        return decision
    if decision.should_touch:
        conn.execute(
            "UPDATE sessions SET last_seen_at = ?"
            " WHERE token_hash = ? AND last_seen_at <= ?",
            (now, token_hash, now - policy.touch_throttle_seconds))
        conn.commit()
    return decision
