"""GharBase integration app — Wave 3 Task 17, wired further in Wave 5 Task 33.

Wires the Wave 2 modules into one runnable, offline, stdlib-only app:

- task10 core server  -> config.py + dashboard/ (copied); the HTTP handler
  here is adapted from task10 server.py (security headers, JSON envelope,
  body/header caps, path-only logs) and extended with real routes.
- task11 auth         -> auth.py (copied unchanged)
- task12 db-api       -> table_api.py (copied unchanged)
- task13 storage      -> storage.py (copied unchanged)
- task14 realtime/jobs-> realtime.py, jobs.py, scheduler.py (copied;
  scheduler import made package-relative)
- task16 backup       -> backup.py (copied unchanged)
- task21 API keys     -> api_keys.py (Task 33: Authorization-header auth on
  table routes only, scopes enforced, shown-once management routes)
- task27 rate limit   -> rate_limit.py (Task 33: login checked BEFORE the
  scrypt verify, upload/api presets, session idle timeout in auth.py)
- task28 audit log    -> audit_log.py (Task 33: login, permission change,
  key create/revoke, backup create/restore, export events; admin query)
- task29 jobs         -> jobs.py + scheduler.py (Task 33: SQLite-persistent
  queue/schedules in jobs.db, crash recovery on open)

Wave 2 originals are NOT modified; this package is the merged copy.

HTTP-layer security (the pieces Wave 2 explicitly left owed):
- Session cookie: HttpOnly, SameSite=Lax, Path=/, Max-Age; ``Secure`` (and
  the ``__Host-`` name prefix) whenever the app serves HTTPS (TLS socket or
  --secure-cookies behind a TLS proxy). Plain loopback HTTP gets no Secure
  flag, or the browser would drop the cookie.
- CSRF: every authenticated mutation must send ``X-CSRF-Token`` equal to
  HMAC-SHA256(config_secret, "csrf:" + session_token), handed to the client
  in login/setup/me JSON. It rotates with the session and cannot be forged
  cross-site. A mismatched ``Origin`` header is also refused outright, and
  on the session-issuing setup/login/MFA endpoints a cross-site
  ``Sec-Fetch-Site`` or cross-host ``Referer`` is refused when ``Origin``
  is absent (Audit38 auth L2).
- Actor is built ONLY from the authenticated session row. Client-supplied
  user ids / roles / owner fields are never read (table_api also rejects
  owner_id in payloads as mass assignment).
- SSE subscribe checks table read permission first; owner-only tables get
  per-owner topics so members never receive other owners' row events.
  Every event is additionally filtered/redacted per subscriber at
  publish time (Task 74, audit H2: hidden columns and foreign owner_id
  never reach a member, whoever wrote the row), streams reauthorize
  periodically and close on permission change (audit M16), and each
  user has a subscriber cap so one member cannot exhaust the bus.
- Backup excludes config.json (holds the server secret) and previous
  backups by default. Backups are still NOT encrypted (stdlib AEAD gap):
  whoever has the file has the data, including password/session hashes.
- No CORS headers: cross-origin browser access is denied by default.
- Host header is checked (loopback bind serves loopback Host names only:
  DNS-rebinding defence). X-Forwarded-For is never trusted by default --
  the socket peer address is the only client IP (login throttling
  included). The one exception is explicit trusted-proxy mode
  (Task 34, proxy.py): --trusted-proxy + --allowed-host <domain> lets a
  same-machine TLS proxy (Caddy/nginx) forward the real domain Host on
  a loopback bind; forwarded headers then count only from a loopback
  peer, and Secure cookies are forced on.
- Keep-alive drain-or-close (Task 42): an error raised before the request
  body is read (401/403/404/405/413/415/431 ...) never leaves body bytes
  to be parsed as the next request. A known body up to the JSON cap is
  drained after the response and the connection stays usable; anything
  larger, chunked, or with an unparseable/duplicate Content-Length gets
  ``Connection: close`` plus a lingering close (shutdown write, bounded
  discard) so the client reliably reads the error, then EOF. A body on
  GET/HEAD still closes the connection (audit M5), now with the header.
  Parse-level failures (garbage request line, unknown method) answer a
  JSON error with ``Connection: close`` instead of stdlib HTML.

Data layout under --data:
    config.json          server secret + bind gate (0600, never backed up)
    gharbase.db          auth + app tables + API-key hashes (one file, WAL)
    audit.db             hash-chained audit log (backed up)
    jobs.db              persistent jobs + schedules (backed up, lock excl.)
    rate.db              rate-limit events, hashed buckets (not backed up:
                         budgets reset on restore, by design)
    webhooks.db          webhook endpoints + delivery outbox (not backed
                         up: re-create endpoints after restore, Task 117)
    storage/             upload jail (files/ + metadata.sqlite3)
    backups/             backup ZIPs created through the API/job
    restored/            restore-by-name output, beside live data
    restore-tmp/         restore-from-upload staging (transient)

Honest limits: single process; no TLS unless cert/key supplied (or a
same-machine TLS proxy in trusted-proxy mode, Task 34); API keys work on
table routes only (files/events/backup/jobs/audit stay session only, and
table permission rules still apply under a key's scope ceiling); table
export is capped at 10,000 rows; audit-append failures are logged loudly
but do not block the request (rate-limiter failures DO fail closed with
503); backups are NOT encrypted (stdlib AEAD gap).

Task 38 additions: admin-only backup download (path-jailed, streamed,
not-encrypted warning header), restore-from-upload (verify first,
explicit X-Confirm-Restore: RESTORE confirmation, safety backup of the
live data before any swap, pre-restore copy kept under backups/,
restored sessions revoked, all services closed/reopened around the swap
-- never a silent overwrite), and trilingual error envelopes
(message_hi Devanagari + message_hinglish + message_en on every error;
see ERROR_MESSAGES). Restore-by-name (Task 33) still restores beside the
live data into data/restored/<name> and never overwrites it; only the
confirmed upload restore swaps live data. Rate-limit budgets reset on
upload-restore by design (rate.db is not backed up).
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import contextvars
import hashlib
import hmac
import errno
import json
import logging
import math
import os
import re
import shutil
import socket
import tempfile
import secrets
import socket
import sqlite3
import ssl
import stat as _stat
import threading
import time
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__
from .auth import (ActorEvicted, AuthConfig, AuthError, AuthService,
                   InvalidCredentials, InvalidMfaCode,
                   LastAdminError, LastAdminRefused, MfaAlreadyEnabled,
                   MfaNotEnabled, PasswordPolicyError, RateLimited,
                   ServerBusy,
                   SetupAlreadyComplete, StepUpFailed, UserAlreadyExists)
from .backup import (SHARED_BACKUP_EXCLUDES, BackupError, create_backup,
                     clear_restored_destination,
                     is_runtime_restore_path, fold_restore_path,
                     restore_backup,
                     revoke_restored_credentials_detailed,
                     verify_backup)
from .encrypted_backup import (MAGIC as ENC_BACKUP_MAGIC,
                               EncryptedBackupError,
                               EncryptedBackupUnavailable,
                               WrongPasswordError, create_encrypted_backup,
                               decrypt_backup_file, libsodium_status)
from .board import DEFAULT_PUBLIC_DIR, build_board, verified_public_doc
from .email_otp import EmailOtpService, OutboxTransport, transport_from_env
from .reports import (build_report, count_reports, list_reports,
                      outbox_message, prune_report_outbox,
                      prune_reports, read_report, write_report)
from .csv_import import (MAX_IMPORT_BYTES, CsvImportError,
                         preview_csv)
from .csv_export import export_columns, render_csv
from .config import (Config, is_loopback_host, load_or_create_config,
                     normalise_loopback_host, validate_bind)
from .api_keys import (Actor as KeyActor, ApiKeyService, InvalidApiKey,
                       KeyNotLive, MEMBER_MAX_RATE_LIMIT_PER_MINUTE,
                       MEMBER_MAX_TTL_SECONDS, ScopeDenied,
                       has_scope, normalize_scopes)
from .api_keys import NotFound as KeyNotFound
from .api_keys import PermissionDenied as KeyPermissionDenied
from .api_keys import RateLimited as KeyRateLimited
from .api_keys import ServerBusy as KeyServerBusy
from .api_keys import ValidationError as KeyValidation
from .audit_log import AuditLog
from .hooks import HookRegistry
from .jobs import JobError, JobQueue
from .proxy import (host_allowed, is_loopback_peer, resolve_client_ip,
                    resolve_forwarded_proto, split_host_port,
                    validate_proxy_settings)
from .rate_limit import RateLimiter, Rule
from dataclasses import replace as _dc_replace

from .preview import preview_metadata
from .realtime import EventBus, RealtimeError
from .scheduler import (SYSTEM_INTERVAL_SCHEDULES, Scheduler,
                        SchedulerError)
from .storage import (NotFoundError as StorageNotFound,
                      QuotaExceededError, StorageError, UploadJail)
from .storage import ValidationError as StorageValidation
from .table_api import (RULES as TABLE_RULES, Actor, ConflictError,
                        NotFound, PermissionDenied,
                        QuotaExceededError as TableQuotaExceeded,
                        TableAPI, ValidationError as TableValidation)
from .webhooks import WebhookError, WebhookNotFound, WebhookService

log = logging.getLogger("gharbase.app")

DASHBOARD_DIR = Path(__file__).parent / "dashboard"
_STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
# Task 167: public transparency docs the board links to. Fixed
# allowlist only -- no user-supplied filename ever reaches the
# filesystem, so traversal is impossible by construction. These are
# the generated public files (ledger/board/open-books), already
# secret-scanned by the transparency tooling; nothing else in
# public/ (jsonl sources included) is served here.
_PUBLIC_DOCS = {
    "/public/LEDGER.md": "LEDGER.md",
    "/public/BOARD.md": "BOARD.md",
    "/public/OPEN-BOOKS.md": "OPEN-BOOKS.md",
}
# Audit4 L3/L5 (Task 212): the unauthenticated surfaces no longer share
# one api_anon bucket -- a NAT-mate (or a prober) hammering one surface
# must not lock everyone else out of the others. Each surface keeps the
# old 60/min/IP ceiling, now per bucket: dashboard shell/static, board
# JSON + public docs together, health, setup-status isolated, and a
# separate probing budget charged for unknown/non-allowlisted paths
# and wrong methods on known public paths (so junk cannot burn a real
# surface's budget either). These defaults live here because the
# surfaces are app.py routes; rate_limit.PRESETS is untouched and the
# api_anon preset remains for any other anonymous API use. Operators
# may override per surface via rate_rules={surface: Rule(...)}; a lone
# legacy rate_rules={"api_anon": ...} override still sets the per-
# bucket limit for these surfaces (isolation is kept, the shared
# ceiling is not).
_PUBLIC_RATE_RULES = {
    "public_shell": Rule(limit=60, window_seconds=60),
    "public_board_docs": Rule(limit=60, window_seconds=60),
    "public_health": Rule(limit=60, window_seconds=60),
    "setup_status": Rule(limit=60, window_seconds=60),
    # Audit6 M2: junk setup POSTs get their own small bucket so they
    # cannot grow the audit log unrated or burn the owner's signup
    # budget (valid-token attempts spend "signup", never this).
    "setup_junk": Rule(limit=30, window_seconds=60),
    "public_probe": Rule(limit=60, window_seconds=60),
}
# Audit4 L5: known public paths and the methods they actually serve,
# for 405 + Allow instead of a misleading 404. Setup-status has only
# ever served GET (HEAD included), so Allow says exactly that.
_PUBLIC_KNOWN_METHODS = {
    **{path: ("GET", "HEAD") for path in _STATIC},
    **{path: ("GET", "HEAD") for path in _PUBLIC_DOCS},
    "/health": ("GET", "HEAD"),
    "/api/v1/health": ("GET", "HEAD"),
    "/api/v1/board": ("GET", "HEAD"),
    "/api/v1/setup/status": ("GET",),
}


# Audit11 L3: HTTP header values are Latin-1 on the wire, so a
# Devanagari (or any non-Latin-1) password in X-Admin-Password /
# X-Backup-Password arrives as mojibake and can never verify -- and a
# browser fetch() cannot even construct such a header. The encoded
# form X-Admin-Password-B64 / X-Backup-Password-B64 carries base64url
# of the password's UTF-8 bytes (padding optional). The plain header
# keeps working for Latin-1 passwords / existing clients; when the
# -B64 header is present it wins, and a malformed encoding decodes to
# "" (fail closed as a wrong password, never a 500, never a fallback
# to the plain copy -- two different proofs in one request is exactly
# the ambiguity the duplicate-header refusal exists to kill).
_B64_PASSWORD_HEADER_RE = re.compile(r"[A-Za-z0-9_-]+={0,2}\Z")


def _decode_b64_password_header(value) -> str:
    """base64url(UTF-8 password) header -> password, "" if malformed."""
    if type(value) is not str:
        return ""
    # Fuzz round 33: a hostile str subclass raised raw from
    # strip()/len() into a 500; malformed proof is "" (wrong
    # password), never a crash.
    try:
        text = value.strip()
    except Exception:
        return ""
    # Passwords cap at 1024 chars; 8192 base64 chars is generous
    # headroom and keeps a junk header from doing real work.
    if not text or len(text) > 8192 \
            or _B64_PASSWORD_HEADER_RE.fullmatch(text) is None:
        return ""
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError):
        return ""
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    # Fuzz round 17: the header cap allowed ~6k decoded chars, past
    # the 1024-char password cap every verifier enforces.
    return decoded if len(decoded) <= 1024 else ""


def _public_doc_etag(data: bytes) -> str:
    """Strong ETag for a public doc: quoted SHA-256 of the exact bytes
    served (Audit4 L4). Content-derived, so any regeneration changes
    it and identical bytes keep it across restarts."""
    # Fuzz round 17: a non-bytes doc leaked TypeError from hashlib.
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("public doc etag needs bytes")
    return '"' + hashlib.sha256(bytes(data)).hexdigest() + '"'


def _if_none_match_matches(header_values, etag: str) -> bool:
    """RFC 9110 If-None-Match test for GET/HEAD: ``*`` matches any
    current representation; otherwise weak comparison of each listed
    entity-tag (a ``W/`` prefix is ignored). Malformed entries simply
    do not match -- the full body is served, never a wrong 304."""
    # Fuzz11: a bare string is one header value (iterating it would
    # match "*" by accident, char by char); non-string entries and
    # non-list containers simply do not match.
    # Fuzz round 17: an absurd etag / unbounded header list is a
    # non-match (full body served), never a wrong 304 or a stall.
    if not isinstance(etag, str) or not etag or len(etag) > 128:
        return False
    if isinstance(header_values, str):
        header_values = [header_values]
    if not isinstance(header_values, (list, tuple)):
        return False
    for value in header_values[:64]:
        # Fuzz round 32: an evil str subclass whose __len__ raises
        # crashed the match; it simply does not match (full body).
        try:
            if not isinstance(value, str) or len(value) > 8192:
                continue
            value = str.__str__(value)
        except Exception:
            continue
        for candidate in value.split(","):
            candidate = candidate.strip()
            if candidate == "*":
                return True
            if candidate.startswith("W/"):
                candidate = candidate[2:].strip()
            if candidate == etag:
                return True
    return False

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
    # No HSTS: plain HTTP on loopback must not pin the browser.
}

# Honest board (Task 43): GET /api/v1/board folds public/ledger.jsonl +
# public/open-books.jsonl on every request (gharbase/board.py). There is
# no placeholder figure and no typed users/revenue/cost anywhere; a
# missing/corrupt source returns status="unavailable" with null numbers.

SESSION_COOKIE = "gb_session"
SESSION_COOKIE_SECURE = "__Host-gb_session"
# Audit3 H1: single shared source in backup.py -- app, CLI and
# scheduled backups exclude exactly the same secret/runtime paths
# (config, email.db/outbox OTP state, rate.db, locks, staging trees).
BACKUP_EXCLUDES = SHARED_BACKUP_EXCLUDES
_BACKUP_NAME_RE = re.compile(
    r"^gharbase-backup-(scheduled-|safety-)?[0-9TZ.\-]+\.zip\Z")
# Task 66: encrypted backups sit beside plain ones in backups/.
_ENC_BACKUP_NAME_RE = re.compile(r"^gharbase-backup-[0-9TZ.\-]+\.gbenc\Z")
# Task 87: scheduled backups are plain (a stored password would defeat
# the encryption) and carry a distinct prefix so retention pruning can
# only ever touch scheduled files -- never manual, safety, pre-restore
# or encrypted backups.
_SCHEDULED_BACKUP_NAME_RE = re.compile(
    r"^gharbase-backup-scheduled-[0-9TZ.\-]+\.zip\Z")
# Audit3: safety (pre-restore) backups carry their own prefix so no
# retention path can mistake them for manual backups.
_SAFETY_BACKUP_NAME_RE = re.compile(
    r"^gharbase-backup-safety-[0-9TZ.\-]+\.zip\Z")
BACKUP_SCHEDULE_NAME = "backup-scheduled"
BACKUP_SCHEDULE_JOB = "backup.scheduled"
BACKUP_RETENTION_DEFAULT = 7
BACKUP_RETENTION_MAX = 100
# Task 118: scheduled Hindi summary reports (aggregates only).
REPORT_SCHEDULE_NAME = "report-scheduled"
REPORT_SCHEDULE_JOB = "report.scheduled"
REPORT_RETENTION_DEFAULT = 30
REPORT_RETENTION_MAX = 100
_DAILY_AT_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)\Z")


def _schedule_retiming_postpones(status: dict, body: dict, *,
                                 default_daily_at: str) -> bool:
    """Audit29 auth L1: does this save move an enabled existing
    schedule's next run later by retiming it?

    Policy (next-run, not any-change): step-up is required only
    when the prospective next run -- computed exactly as
    set_backup_schedule()/set_report_schedule() would arm it --
    is later than the stored next_run by more than 30 s (both
    are minute-aligned, so the smallest real postponement, one
    minute, still counts and cannot be ratcheted in sub-tolerance
    steps). First creation / enabling a disabled schedule,
    cadence changes (daily->weekly is already destructive;
    weekly->daily strengthening stays session-only), unchanged
    timing (the dashboard always sends daily_at/weekday), and
    sooner/equal retiming stay session-only. Ill-typed values
    return False here and fall through to the typed 400 in the
    setter, changing nothing. An enabled schedule whose stored
    next_run is missing/unparseable fails closed: any relevant
    timing change needs step-up. Callers judge inside the
    existing _write_lock + _actor_write_guard re-judgement path,
    so a concurrent enable cannot race this."""
    if not status.get("enabled") or body.get("enabled") is not True:
        return False
    cadence = body.get("cadence", "daily")
    if cadence not in ("daily", "weekly") \
            or cadence != status.get("cadence"):
        return False
    daily_at = body.get("daily_at", default_daily_at)
    weekday = body.get("weekday", 0)
    match = _DAILY_AT_RE.match(daily_at) \
        if isinstance(daily_at, str) else None
    if not match or isinstance(weekday, bool) \
            or not isinstance(weekday, int) \
            or not (0 <= weekday <= 6):
        return False
    # Unchanged relevant timing never triggers (weekday is
    # irrelevant to a daily schedule's next run).
    if daily_at == status.get("daily_at") and (
            cadence == "daily" or weekday == status.get("weekday")):
        return False
    try:
        existing = datetime.fromisoformat(status.get("next_run") or "")
    except ValueError:
        return True  # enabled but unarmed/corrupt: fail closed
    if existing.tzinfo is None:
        existing = existing.replace(
            tzinfo=datetime.now().astimezone().tzinfo)
    now = datetime.now().astimezone()
    candidate = now.replace(hour=int(match.group(1)),
                            minute=int(match.group(2)),
                            second=0, microsecond=0)
    if cadence == "weekly":
        candidate += timedelta(days=(weekday - now.weekday()) % 7)
        if candidate <= now:
            candidate += timedelta(days=7)
    elif candidate <= now:
        candidate += timedelta(days=1)
    return candidate > existing + timedelta(seconds=30)
# Per-request audit context (ip + request id), set by the handler.
_AUDIT_CTX: contextvars.ContextVar = contextvars.ContextVar(
    "gharbase_audit_ctx", default={})
EXPORT_MAX_ROWS = 10_000
# Audit6 data-M3: JSON export byte budget (CSV already had 16 MiB).
EXPORT_MAX_BYTES = 16 * 1024 * 1024


def _chain_first(first, rest):
    """Yield an eagerly-fetched first item, then the lazy rest."""
    if first is not None:
        yield first
    # Fuzz round 22: a non-iterable rest crashed iteration raw,
    # and a str/bytes/dict rest yielded chars/keys as pages.
    if rest is None or isinstance(rest, (str, bytes, bytearray, dict)):
        return
    try:
        iterator = iter(rest)
    except TypeError:
        return
    yield from iterator


_COOKIE_TOKEN_RE = re.compile(r"[A-Za-z0-9._~-]{0,512}")


def session_cookie_header(token: str, *, secure: bool, max_age: int) -> str:
    """Build the Set-Cookie value. Secure+__Host- only on HTTPS.

    Fuzz round 8 (Task 352): the token is interpolated raw, so a
    token carrying ';', CR/LF or a surrogate would inject cookie
    attributes / response headers or crash header encoding. Real
    tokens are token_urlsafe; anything else refuses typed. Max-Age
    is a bounded int, never a float/NaN/huge value."""
    if not isinstance(token, str) \
            or not _COOKIE_TOKEN_RE.fullmatch(token):
        raise ValueError("session cookie token sahi nahi hai")
    if not isinstance(secure, bool):
        raise ValueError("session cookie secure sahi nahi hai")
    if isinstance(max_age, bool) or not isinstance(max_age, int) \
            or max_age > 400 * 24 * 3600:
        raise ValueError("session cookie max_age sahi nahi hai")
    # Merge v49 fix: a remaining-ttl computed against a moved clock
    # may be negative (fuzz round 8 pin); clamp to 0 (cookie expires
    # immediately) instead of refusing the login with a 500. Fuzz
    # round 13's secure-bool and absurd-type refusals stay.
    name = SESSION_COOKIE_SECURE if secure else SESSION_COOKIE
    parts = [f"{name}={token}", "Path=/", "HttpOnly", "SameSite=Lax",
             f"Max-Age={max(0, max_age)}"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def clear_cookie_header(*, secure: bool) -> str:
    return session_cookie_header("", secure=secure, max_age=0)


# Trilingual error catalog (Task 38): code -> (message_hi, message_hinglish).
# message_en stays the specific English detail at the raise site; hi and
# hinglish come from here unless a call site passes something more specific,
# so EVERY error envelope carries all three languages and message_hi is
# always Devanagari. Unknown codes fall back to the generic pair.
ERROR_MESSAGES = {
    "unauthenticated": ("पहले लॉगिन करो।", "Pehle login karo."),
    "forbidden": ("ये सिर्फ़ admin कर सकता है।",
                  "Ye sirf admin kar sakta hai."),
    "csrf": ("सुरक्षा जाँच fail हुई। Page फिर से खोलकर कोशिश करो।",
             "Suraksha jaanch fail hui. Page phir se kholkar koshish karo."),
    "host_not_allowed": ("ये पता इस server के लिए allowed नहीं है।",
                         "Ye pata is server ke liye allowed nahi hai."),
    "not_found": ("ये नहीं मिला।", "Ye nahi mila."),
    "bad_request": ("Request सही नहीं है।", "Request sahi nahi hai."),
    "bad_json": ("भेजा गया data सही JSON नहीं है।",
                 "Bheja gaya data sahi JSON nahi hai."),
    "bad_content_type": ("Data का प्रकार सही नहीं है।",
                         "Data ka prakar sahi nahi hai."),
    "body_too_large": ("भेजा गया data बहुत बड़ा है।",
                       "Bheja gaya data bahut bada hai."),
    "headers_too_large": ("Request बहुत बड़ी है।",
                          "Request bahut badi hai."),
    "method_not_allowed": ("ये तरीका allowed नहीं है।",
                           "Ye tareeka allowed nahi hai."),
    "validation": ("भरी गई जानकारी सही नहीं है।",
                   "Bhari gayi jaankari sahi nahi hai."),
    "conflict": ("ये पहले से है या अभी नहीं हो सकता।",
                 "Ye pehle se hai ya abhi nahi ho sakta."),
    "quota_exceeded": ("जगह की सीमा पूरी हो गई है।",
                       "Jagah ki seema poori ho gayi hai."),
    "rate_limited": ("बहुत ज़्यादा कोशिशें हुईं। थोड़ी देर बाद फिर कोशिश करो।",
                     "Bahut zyada koshishein huin. Thodi der baad phir "
                     "koshish karo."),
    "invalid_credentials": ("ईमेल या पासवर्ड गलत है।",
                            "Email ya password galat hai."),
    "step_up_failed": ("पुष्टि वाला password ग़लत है। तुम login हो — "
                       "सही password से फिर कोशिश करो।",
                       "Pushti wala password galat hai. Tum login "
                       "ho -- sahi password se phir koshish karo."),
    "password_policy": ("पासवर्ड मज़बूत नहीं है। लंबा पासवर्ड चुनो।",
                        "Password mazboot nahi hai. Lamba password chuno."),
    "auth_error": ("लॉगिन से जुड़ी गड़बड़ हुई।",
                   "Login se judi gadbar hui."),
    "backup_invalid": ("Backup फ़ाइल सही नहीं है या उसमें छेड़छाड़ हुई है। "
                       "Restore नहीं हुआ, कुछ नहीं बदला।",
                       "Backup file sahi nahi hai ya usme chhedchhad hui "
                       "hai. Restore nahi hua, kuch nahi badla."),
    "backup_password_weak": (
        "Backup password कम से कम 12 अक्षर का रखो — सिर्फ़ खाली जगह, "
        "एक ही अक्षर बार-बार, या आम password नहीं चलेगा। Password "
        "खो गया तो backup हमेशा के लिए गया — कोई recovery नहीं है।",
        "Backup password kam se kam 12 akshar ka rakho — sirf khaali "
        "jagah, ek hi akshar baar-baar, ya aam password nahi chalega. "
        "Password kho gaya to backup hamesha ke liye gaya — koi "
        "recovery nahi hai."),
    "backup_password_wrong": (
        "Password गलत है या backup फ़ाइल खराब/बदली हुई है। कुछ भी "
        "restore नहीं हुआ, कुछ नहीं बदला।",
        "Password galat hai ya backup file kharab/badli hui hai. Kuch "
        "bhi restore nahi hua, kuch nahi badla."),
    "backup_password_required": (
        "ये encrypted backup है — इसका password डालो।",
        "Ye encrypted backup hai — iska password dalo."),
    "backup_encryption_unavailable": (
        "इस machine पर encrypted backup नहीं बन सकता: vetted crypto "
        "library (libsodium) नहीं मिली। Plain backup चुपके से नहीं "
        "बनाया गया है।",
        "Is machine par encrypted backup nahi ban sakta: vetted crypto "
        "library (libsodium) nahi mili. Plain backup chupke se nahi "
        "banaya gaya hai."),
    "backup_schedule_invalid": (
        "Backup schedule की जानकारी सही नहीं है। समय HH:MM में लिखो "
        "(जैसे 02:30) और रखने वाले backup 1 से 100 के बीच रखो।",
        "Backup schedule ki jaankari sahi nahi hai. Samay HH:MM me "
        "likho (jaise 02:30) aur rakhne wale backup 1 se 100 ke "
        "beech rakho."),
    "report_schedule_invalid": (
        "Report schedule की जानकारी सही नहीं है। समय HH:MM में लिखो "
        "(जैसे 08:00) और रखने वाली report 1 से 100 के बीच रखो।",
        "Report schedule ki jaankari sahi nahi hai. Samay HH:MM me "
        "likho (jaise 08:00) aur rakhne wali report 1 se 100 ke "
        "beech rakho."),
    "confirmation_required": ("Restore से पहले पक्का करना ज़रूरी है। "
                              "कुछ नहीं बदला।",
                              "Restore se pehle pakka karna zaroori hai. "
                              "Kuch nahi badla."),
    "restore_failed": ("Restore बीच में रुक गया। पुराना data वापस रख दिया "
                       "गया है।",
                       "Restore beech me ruk gaya. Purana data wapas rakh "
                       "diya gaya hai."),
    "restore_in_progress": (
        "अभी restore चल रहा है। कुछ नहीं बदला — restore पूरा होने के "
        "बाद फिर कोशिश करो।",
        "Abhi restore chal raha hai. Kuch nahi badla -- restore "
        "poora hone ke baad phir koshish karo."),
    "invalid_api_key": ("API key सही नहीं है।", "API key sahi nahi hai."),
    "api_key_not_allowed_here": (
        "API key यहाँ नहीं चलेगी। Login session चाहिए।",
        "API key yahan nahi chalegi. Login session chahiye."),
    "scope_denied": ("इस API key को ये करने की इजाज़त नहीं है।",
                     "Is API key ko ye karne ki ijazat nahi hai."),
    # Audit2 H1: dead keys never rotate back to life; say so plainly
    # and point at the deliberate path (create a fresh key).
    "api_key_revoked": (
        "ये API key बंद (revoke) हो चुकी है, इसलिए rotate नहीं होगी। "
        "ज़रूरत हो तो नई key बनाओ।",
        "Ye API key band (revoke) ho chuki hai, isliye rotate nahi "
        "hogi. Zaroorat ho to nayi key banao."),
    "api_key_expired": (
        "ये API key expire हो चुकी है, इसलिए rotate नहीं होगी। "
        "ज़रूरत हो तो नई key बनाओ।",
        "Ye API key expire ho chuki hai, isliye rotate nahi hogi. "
        "Zaroorat ho to nayi key banao."),
    # Task 92 TOTP MFA: second-step failures are distinct only after
    # a correct password / inside a session, never before.
    "mfa_invalid": (
        "Code गलत है या expire हो गया है। Authenticator app का नया "
        "code डालो, या recovery code इस्तेमाल करो।",
        "Code galat hai ya expire ho gaya hai. Authenticator app ka "
        "naya code dalo, ya recovery code istemal karo."),
    "mfa_already_enabled": (
        "MFA पहले से चालू है। नया authenticator लगाना है तो पहले "
        "पुराना बंद करो (password + code)।",
        "MFA pehle se chalu hai. Naya authenticator lagana hai to "
        "pehle purana band karo (password + code)."),
    "mfa_not_enabled": (
        "MFA चालू नहीं है।",
        "MFA chalu nahi hai."),
    "too_many_streams": (
        "एक साथ बहुत ज़्यादा live stream खुले हैं। कुछ बंद करके फिर "
        "कोशिश करो।",
        "Ek saath bahut zyada live stream khule hain. Kuch band karke "
        "phir koshish karo."),
    "rate_limiter_unavailable": (
        "Server अभी request नहीं ले पा रहा। थोड़ी देर बाद कोशिश करो।",
        "Server abhi request nahi le pa raha. Thodi der baad koshish karo."),
    "server_busy": (
        "Server अभी व्यस्त है — एक साथ बहुत login हो रहे हैं। "
        "थोड़ी देर बाद फिर कोशिश करो, data सुरक्षित है।",
        "Server abhi vyast hai — ek saath bahut login ho rahe hain. "
        "Thodi der baad phir koshish karo, data surakshit hai."),
    "internal": ("Server में गड़बड़ हुई।", "Server me gadbar hui."),
    # Task 56 (old-laptop ops): disk full / RAM full are the two failures
    # a dukaan laptop actually hits; say so plainly, with the fix, in
    # Hindi first -- never a generic "try again shortly".
    "disk_full": ("Disk भर गई है। कुछ पुरानी files हटाकर जगह खाली करो, "
                  "फिर कोशिश करो। Data खराब नहीं हुआ है।",
                  "Disk bhar gayi hai. Kuch purani files hatakar jagah "
                  "khaali karo, phir koshish karo. Data kharab nahi "
                  "hua hai."),
    "memory_full": ("RAM भर गई है। दूसरे program बंद करके फिर कोशिश करो।",
                    "RAM bhar gayi hai. Doosre program band karke phir "
                    "koshish karo."),
    # Task 117 webhooks: SSRF refusals say plainly what was blocked.
    "webhook_invalid_url": (
        "Webhook URL सही नहीं है। सिर्फ़ https:// वाला पूरा public "
        "पता चलेगा (port 443)।",
        "Webhook URL sahi nahi hai. Sirf https:// wala poora public "
        "pata chalega (port 443)."),
    "webhook_blocked_address": (
        "Webhook किसी private/local address पर नहीं जाएगा। "
        "Delivery रोक दी गई है।",
        "Webhook kisi private/local address par nahi jayega. "
        "Delivery rok di gayi hai."),
    "webhook_validation": (
        "Webhook की जानकारी सही नहीं है।",
        "Webhook ki jaankari sahi nahi hai."),
    "webhook_not_found": ("ये webhook नहीं मिला।",
                          "Ye webhook nahi mila."),
    "webhook_quota": (
        "Webhook की सीमा पूरी हो गई है। पहले कोई पुराना हटाओ।",
        "Webhook ki seema poori ho gayi hai. Pehle koi purana hatao."),
    "webhook_disabled": (
        "Webhook इस machine पर बंद है।",
        "Webhook is machine par band hai."),
    # Task 95 CSV import: specific hi/hinglish ride on the exception;
    # these catalog pairs are the fallback for each code.
    "csv_invalid": ("CSV फ़ाइल सही नहीं है।", "CSV file sahi nahi hai."),
    "csv_empty": ("CSV फ़ाइल खाली है।", "CSV file khali hai."),
    "csv_too_large": ("CSV फ़ाइल बहुत बड़ी है।",
                      "CSV file bahut badi hai."),
    "csv_too_many_rows": ("CSV में बहुत ज़्यादा rows हैं।",
                          "CSV me bahut zyada rows hain."),
    "csv_too_wide": ("CSV में बहुत ज़्यादा column हैं।",
                     "CSV me bahut zyada column hain."),
    "csv_bad_header": ("CSV का header सही नहीं है।",
                       "CSV ka header sahi nahi hai."),
    "csv_bad_mapping": ("Column mapping सही नहीं है।",
                        "Column mapping sahi nahi hai."),
    "csv_encoding": ("CSV फ़ाइल UTF-8 में नहीं है। Excel में 'CSV UTF-8' "
                     "चुनकर save करो।",
                     "CSV file UTF-8 me nahi hai. Excel me 'CSV UTF-8' "
                     "chunkar save karo."),
    "csv_not_csv": ("Import के लिए .csv फ़ाइल चुनो।",
                    "Import ke liye .csv file chuno."),
}
_GENERIC_ERROR = ("कुछ गड़बड़ हुई। फिर कोशिश करो।",
                  "Kuch gadbar hui. Phir koshish karo.")

# Honest not-encrypted warning, all three languages (Task 38).
BACKUP_WARNING = {
    "warning_hi": ("Backup encrypted नहीं है: ये फ़ाइल जिसके पास गई, "
                   "उसके पास पूरा data गया।"),
    "warning_hinglish": ("Backup encrypted nahi hai: ye file jiske paas "
                         "gayi, uske paas pura data gaya."),
    "warning_en": ("Backup is NOT encrypted: whoever has this file has "
                   "the whole data."),
}

def _backup_skipped_summary(source: dict) -> dict:
    """Audit23 auth L2: bounded skipped-file summary for the
    backup-create result + audit details. Counts are exact;
    names are capped (20, 200 chars each) so a churny tree
    cannot bloat the response/audit row -- the full list stays
    in the archive manifest. Non-list/non-string shapes from a
    foreign manifest dict count as nothing, never crash."""
    def _names(key):
        raw = source.get(key) if isinstance(source, dict) else None
        if not isinstance(raw, list):
            return []
        return [item[:200] for item in raw
                if isinstance(item, str)]
    changed = _names("skipped_changed_during_backup")
    non_regular = _names("skipped_non_regular")
    return {
        "skipped_changed_count": len(changed),
        "skipped_changed_during_backup": changed[:20],
        "skipped_changed_truncated": len(changed) > 20,
        "skipped_non_regular_count": len(non_regular),
        "skipped_non_regular": non_regular[:20],
        "skipped_non_regular_truncated": len(non_regular) > 20,
    }


# Top-level data entries a restore must never replace: the server secret,
# previous backups (incl. the safety/pre-restore copies), and upload staging.
# Task 66: encrypted-backup honesty note, all three languages. Shown
# BEFORE creation in the dashboard and returned by the API.
ENC_BACKUP_NOTE = {
    "warning_hi": ("ये backup password से encrypted है। Password खो "
                   "गया तो backup हमेशा के लिए गया — कोई recovery "
                   "नहीं है। Password कहीं सुरक्षित लिखकर रखो।"),
    "warning_hinglish": ("Ye backup password se encrypted hai. Password "
                         "kho gaya to backup hamesha ke liye gaya — "
                         "koi recovery nahi hai. Password kahin "
                         "surakshit likhkar rakho."),
    "warning_en": ("This backup is password-encrypted. A lost password "
                   "means a lost backup — there is no recovery. Write "
                   "the password down somewhere safe."),
}
# Audit3 M3: restore must say what happens to MFA, before and after.
MFA_RESTORE_WARNING = {
    "mfa_warning_hi": ("Restore पर MFA backup के समय की स्थिति में लौटेगा: "
                       "सारे recovery codes बंद कर दिए जाएँगे (इस्तेमाल "
                       "हो चुका code फिर नहीं चलेगा) और authenticator "
                       "से login के बाद नए recovery codes बनाने होंगे। "
                       "Phone खो चुका है तो restore से पहले सोच लें।"),
    "mfa_warning_hinglish": ("Restore par MFA backup ke samay ki sthiti "
                             "me lautega: saare recovery codes band kar "
                             "diye jayenge (istemaal ho chuka code phir "
                             "nahi chalega) aur authenticator se login "
                             "ke baad naye recovery codes banane honge."),
    "mfa_warning_en": ("Restore returns MFA to backup-time state: all "
                       "recovery codes are revoked (a spent code will "
                       "not work again) and fresh codes must be "
                       "generated after authenticator login."),
}
RESTORE_PRESERVED = frozenset(
    {"config.json", "config.json.tmp", "backups", "restore-tmp"})
RESTORE_CONFIRMATION = "RESTORE"


class ApiError(Exception):
    def __init__(self, status: int, code: str, message_en: str,
                 message_hinglish: str | None = None,
                 message_hi: str | None = None, headers=None):
        super().__init__(message_en)
        self.status = status
        self.code = code
        self.message_en = message_en
        catalog_hi, catalog_hinglish = ERROR_MESSAGES.get(
            code, _GENERIC_ERROR)
        self.message_hi = message_hi or catalog_hi
        self.message_hinglish = message_hinglish or catalog_hinglish
        self.headers = headers or {}


def _reject_json_constant(name):
    # Audit5 M1: Python's json accepts NaN/Infinity literals, which
    # are not JSON and poison downstream numeric checks (every NaN
    # comparison is False). Refuse them at parse time.
    # Fuzz round 22: echoing an absurd name made the error itself
    # unencodable (surrogate) or unbounded (100k chars).
    shown = name if name in ("NaN", "Infinity", "-Infinity") \
        else "absurd"
    raise ValueError(f"invalid JSON constant: {shown}")


def _no_duplicate_keys(pairs):
    """Fuzz round 42 (Task 592): duplicate JSON keys were
    last-wins ({"title": "a", "title": "b"} stored "b",
    a duplicated "enabled"/"admin_password" judged only the
    last spelling) -- proxies/other parsers may judge the
    first. Refuse as bad JSON; never echo the key."""
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def _err(status, code, en, hinglish=None, hi=None, headers=None):
    return ApiError(status, code, en, hinglish, hi, headers=headers)


def _refuse_unknown_query(query, allowed, what):
    """Fuzz round 41 (Task 580): unknown query parameters on
    semantic routes were silently ignored, so a typo
    ("actoin" on audit, "forc" on row delete, "limt" on rows)
    returned the unfiltered/default result the caller never
    asked for. Refuse typed; never echo the parameter name
    (it can be huge)."""
    if set(query) - set(allowed):
        raise _err(400, "validation",
                   f"{what} me ajnabi (unknown) parameter hai.")
    # Fuzz round 42 (Task 592): a repeated parameter was
    # first-wins (?limit=1&limit=50, ?force=0&force=1) --
    # two callers/proxies can disagree on which value ran.
    # "filter" is the one legitimately repeated parameter.
    if any(len(values) > 1 for key, values in query.items()
           if key != "filter"):
        raise _err(400, "validation",
                   f"{what} me ek parameter do baar aaya hai.")


def _media_type_ok(raw, allowed, *, charset_utf8=False):
    """Fuzz round 44 (Task 616): Content-Type parameters were
    silently ignored -- "application/json; charset=utf-16"
    was accepted and the body decoded as UTF-8 anyway,
    duplicate/unknown/malformed parameters (charset twice,
    foo=bar, trailing ";") all passed, and the zip upload
    ignored parameters too. A proxy/WAF decoding by the
    declared charset and this app decoding UTF-8 disagree
    on the same bytes. Only the bare media type, plus for
    JSON one charset=utf-8 (quoted/case variants, the SDK
    spelling), is honoured; everything else refuses."""
    if not isinstance(raw, str) or not raw.strip():
        return False
    parts = raw.split(";")
    if parts[0].strip().lower() not in allowed:
        return False
    seen = set()
    for part in parts[1:]:
        part = part.strip()
        name, sep, value = part.partition("=")
        name = name.strip().lower()
        value = value.strip()
        if not sep or not name or name in seen:
            return False
        seen.add(name)
        if len(value) >= 2 and value.startswith('"') \
                and value.endswith('"'):
            value = value[1:-1]
        if not value or any(c in value for c in ' \t"'):
            return False
        if not charset_utf8 or name != "charset" \
                or value.lower() not in ("utf-8", "utf8"):
            return False
    return True


def _refuse_unknown_keys(body, allowed, what):
    """Fuzz round 38 (Task 544): unknown JSON keys on
    security-shaped creates were silently ignored, so a typo
    ("ttl" for "ttl_seconds", "rol" for "role") saved with
    defaults the caller never chose. Refuse typed; never echo
    the key (it can be huge)."""
    if set(body) - set(allowed):
        raise _err(400, "validation",
                   f"{what} me ajnabi (unknown) field hai.")


def is_disk_full_error(exc: BaseException) -> bool:
    """True for ENOSPC/EDQUOT, however the layer below wrapped it.

    SQLite reports a full disk as OperationalError("database or disk
    is full") with no errno; file writes raise OSError(ENOSPC).
    Task 56: both must reach the user as one honest Hindi message.
    """
    # Fuzz round 19: walk iteratively with a seen-set -- a cyclic
    # or 3000-deep cause chain recursed to RecursionError inside
    # the error handler itself, and non-exception shapes crashed
    # on __cause__. Absurd shapes are simply not disk-full.
    seen: set[int] = set()
    current = exc
    while isinstance(current, BaseException) \
            and id(current) not in seen and len(seen) < 10000:
        seen.add(id(current))
        if isinstance(current, OSError) and current.errno in (
                errno.ENOSPC, errno.EDQUOT):
            return True
        if isinstance(current, sqlite3.OperationalError):
            msg = str(current).lower()
            if "disk is full" in msg \
                    or "database or disk is full" in msg:
                return True
        current = current.__cause__ or current.__context__
    return False


def disk_full_error() -> ApiError:
    return _err(507, "disk_full",
                "Disk is full. Free some space, then try again. "
                "Existing data was not changed.")


def restore_in_progress_error() -> ApiError:
    """Audit22 auth M3: typed refusal for writes during restore
    staging -- the swap would silently discard them, so they are
    refused honestly instead of acknowledged then lost."""
    return _err(503, "restore_in_progress",
                "A restore is in progress. Nothing was changed; "
                "try again after it finishes.")


class _FencedWriteLock:
    """The app write lock (an RLock) plus a restore fence.

    Audit22 auth M3: restore-from-upload verifies/stages under
    _backup_lock only (Audit21 M1, eviction must not queue), but
    writes acknowledged during staging were silently discarded
    by the swap. While the fence is up, a non-exempt thread's
    OUTERMOST acquire refuses typed 503 instead of acting on
    data about to be replaced. The fence is set/cleared while
    holding the lock itself, so an act already holding it
    completes before the fence rises (and lands in the safety
    backup), and an act queued behind it sees the fence and
    refuses -- no check-then-act window. Exempt threads are the
    restore itself, read-only (GET/HEAD) requests, and eviction
    routes, which must never queue behind a restore. Audit23
    auth M1: exemption alone let an acknowledged deactivate /
    password-change / MFA-disable / MFA-reset during staging be
    silently reverted by the swap, so those four acts now
    refuse typed 503 at act time while the fence is up (see
    GharBaseApp._check_eviction_fence) -- except against the
    restoring admin, whose eviction must still land and abort
    the swap at the pre-swap recheck. Logout/logout-all stay
    allowed: the swap revokes every session anyway, so their
    effect is never reverted. Nested acquires by a thread
    already holding the lock never re-judge the fence mid-act."""

    def __init__(self):
        self._inner = threading.RLock()
        self._local = threading.local()
        self.fence_active = False

    def _depth(self) -> int:
        return getattr(self._local, "depth", 0)

    def _exempt_depth(self) -> int:
        return getattr(self._local, "exempt", 0)

    @contextlib.contextmanager
    def exempt(self):
        self._local.exempt = self._exempt_depth() + 1
        try:
            yield
        finally:
            self._local.exempt = self._exempt_depth() - 1

    def set_exempt(self, value: bool) -> None:
        """Dispatch-time exemption for this handler thread; reset
        at the start of every request so keep-alive reuse cannot
        leak it into the next request."""
        self._local.exempt = 1 if value else 0

    def check_fence(self) -> None:
        """Refuse typed if the restore fence is up and this
        thread is not exempt. For mutation paths that act under
        the auth DB guard instead of this lock."""
        if self.fence_active and not self._exempt_depth():
            raise restore_in_progress_error()

    def raise_fence(self) -> None:
        with self.exempt():
            with self:
                self.fence_active = True

    def lower_fence(self) -> None:
        with self.exempt():
            with self:
                self.fence_active = False

    def acquire(self, blocking=True, timeout=-1):
        if self._depth():
            acquired = self._inner.acquire(blocking, timeout)
            if acquired:
                self._local.depth = self._depth() + 1
            return acquired
        acquired = self._inner.acquire(blocking, timeout)
        if not acquired:
            return False
        if self.fence_active and not self._exempt_depth():
            self._inner.release()
            raise restore_in_progress_error()
        self._local.depth = 1
        return True

    def release(self):
        if self._depth():
            self._local.depth = self._depth() - 1
        self._inner.release()

    def locked(self) -> bool:
        return self._inner.locked()

    def _is_owned(self) -> bool:
        return self._inner._is_owned()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()
        return False


class GharBaseApp:
    """One process: config + auth + tables + storage + realtime + jobs."""

    def __init__(self, data_dir: str | Path, *, host: str = "127.0.0.1",
                 port: int = 8765, secure_cookies: bool = False,
                 tls_cert: str | None = None, tls_key: str | None = None,
                 auth_config: AuthConfig | None = None,
                 heartbeat_seconds: float = 15.0,
                 sse_reauthorize_seconds: float = 30.0,
                 sse_max_subscribers_per_user: int = 20,
                 max_file_bytes: int = 10 * 1024 * 1024,
                 rate_rules: dict[str, Rule] | None = None,
                 trusted_proxy: bool = False,
                 allowed_hosts=(),
                 allow_unsafe_proxy_bind: bool = False,
                 max_backup_upload_bytes: int = 256 * 1024 * 1024,
                 public_dir: str | Path | None = None,
                 email_env: dict | None = None,
                 webhook_transport=None, webhook_resolver=None):
        # Audit14 L1: SSE timing/cap knobs refuse typed BEFORE any
        # file or socket is touched. NaN passed the old ``<= 0``
        # check and silently disabled the revocation re-check
        # (monotonic() >= NaN is always False); inf parked it
        # forever; a float/NaN per-user cap unbounded the bus.
        for _name, _value in (
                ("heartbeat_seconds", heartbeat_seconds),
                ("sse_reauthorize_seconds", sse_reauthorize_seconds)):
            if isinstance(_value, bool) \
                    or not isinstance(_value, (int, float)) \
                    or not math.isfinite(_value) or _value <= 0:
                raise ValueError(
                    f"{_name} must be a finite number > 0")
        if isinstance(sse_max_subscribers_per_user, bool) \
                or not isinstance(sse_max_subscribers_per_user, int) \
                or sse_max_subscribers_per_user < 1:
            raise ValueError(
                "sse_max_subscribers_per_user must be an int >= 1")
        # Task 34 gate first: unsafe proxy settings refuse before any
        # file or socket is touched.
        self.allowed_hosts = validate_proxy_settings(
            trusted_proxy=trusted_proxy, allowed_hosts=allowed_hosts,
            tls_cert=tls_cert, host=host,
            allow_unsafe_proxy_bind=allow_unsafe_proxy_bind)
        self.trusted_proxy = bool(trusted_proxy)
        self.allow_unsafe_proxy_bind = bool(allow_unsafe_proxy_bind)
        # Audit2 M15: board cache, keyed on source file identity
        # (mtime_ns + size). Generated truth is preserved: any change
        # to either hash-chained source rebuilds and re-verifies.
        self._board_cache_lock = threading.Lock()
        self._board_cache_key = None
        self._board_cache_value: dict | None = None
        # Audit8 L7: singleflight -- one fold at a time; concurrent
        # readers after a source change wait and then take the
        # cached value instead of every one refolding + reverifying.
        self._board_fold_lock = threading.Lock()
        # Operator/test overrides for rate-limit presets, per surface.
        self.rate_rules = dict(rate_rules or {})
        self._closed = False
        # Board sources (ledger.jsonl + open-books.jsonl). Defaults to
        # the public/ directory shipped beside the package; tests and
        # deployments may point it elsewhere. Missing files make the
        # board honestly unavailable, never zero-by-default.
        self.public_dir = (Path(public_dir) if public_dir is not None
                           else DEFAULT_PUBLIC_DIR)
        self.config: Config = load_or_create_config(data_dir, host=host,
                                                    port=port)
        self.data_dir = Path(data_dir)
        self.db_path = self.data_dir / "gharbase.db"
        self.backups_dir = self.data_dir / "backups"
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir = self.data_dir / "reports"
        self.heartbeat_seconds = heartbeat_seconds
        self.sse_reauthorize_seconds = sse_reauthorize_seconds
        self.sse_max_subscribers_per_user = sse_max_subscribers_per_user
        self._auth_config = auth_config
        # Task 117: injectable for tests (fake transport/resolver,
        # no real external call ever in the suite).
        self._webhook_transport = webhook_transport
        self._webhook_resolver = webhook_resolver
        self._max_file_bytes = max_file_bytes
        self.max_backup_upload_bytes = max_backup_upload_bytes
        # Trusted-proxy mode forces Secure cookies: the proxy
        # terminates TLS, so the browser side is HTTPS even though
        # this socket is plain HTTP on loopback.
        self.secure_cookies = bool(secure_cookies or tls_cert
                                   or self.trusted_proxy)

        # Auth and app tables share one SQLite file (separate connections,
        # WAL): one snapshot in the backup covers both consistently.
        self.auth = AuthService(str(self.db_path), auth_config)
        self.tables = TableAPI(str(self.db_path))
        self.storage = UploadJail(self.data_dir / "storage",
                                  served_dirs=[DASHBOARD_DIR],
                                  max_file_bytes=max_file_bytes)
        # Audit H2: the public-bind gate reads the AUTH store (an admin
        # with a strong password), never a config flag. Refuse before
        # opening any socket; close what we opened on refusal.
        try:
            validate_bind(self.config,
                          has_strong_admin=self.auth.has_strong_admin())
        except Exception:
            self.auth.close()
            self.tables.close()
            self.storage.close()
            raise
        self.bus = EventBus(
            max_subscribers_per_user=sse_max_subscribers_per_user)
        # Task 33 wiring: audit log, rate limiter, API keys, persistent jobs.
        self.audit = AuditLog(str(self.data_dir / "audit.db"))
        self.limiter = RateLimiter(str(self.data_dir / "rate.db"))
        self.api_keys = ApiKeyService(str(self.db_path),
                                      audit_fn=self._api_key_audit)
        self.jobs = JobQueue(str(self.data_dir / "jobs.db"))
        # Task 93: email/OTP. Default transport is the local outbox
        # (nothing leaves the machine); SMTP only via GHARBASE_* env,
        # credentials env-only, misconfiguration fails closed here.
        self._email_env = dict(os.environ) if email_env is None \
            else dict(email_env)
        _env = self._email_env
        self.email_otp = EmailOtpService(
            self.data_dir / "email.db",
            transport_from_env(_env, self.data_dir / "outbox"),
            secret=self.config.secret,
            sender=(_env.get("GHARBASE_EMAIL_FROM")
                    or "gharbase" + "@" + "localhost").strip(),
            audit_fn=self._email_audit)
        # Task 117: webhook outbox. No endpoint configured = no
        # outbound call ever; GHARBASE_WEBHOOKS_DISABLED=1 turns
        # the whole surface off (offline promise kill switch).
        self.webhooks = WebhookService(
            self.data_dir / "webhooks.db",
            server_secret=self.config.secret,
            audit_fn=self._webhook_audit,
            transport=webhook_transport,
            resolver=webhook_resolver,
            enabled=os.environ.get(
                "GHARBASE_WEBHOOKS_DISABLED", "") != "1",
            # Audit4 M4: delivery-time hidden-column recheck.
            hidden_fields_fn=lambda table: self._hidden_fields(table))
        self.scheduler = Scheduler(self.jobs)
        # Task 109: hooks. Operator-code registration only (app.hooks
        # .register in the embedding process); no route/dashboard/DB
        # path can supply hook code. Empty by default.
        self.hooks = HookRegistry(audit_fn=self._hook_audit)
        self._register_jobs()
        # Serialises mutations against eviction (Audit14 pattern):
        # credential mints / eviction acts hold it across
        # revalidate + act, so the two serialise. Audit22 auth
        # M3: it also carries the restore fence (see
        # _FencedWriteLock) -- writes during restore staging
        # refuse typed instead of being discarded by the swap.
        self._write_lock = _FencedWriteLock()
        # Audit21 auth M1: backup-family serialisation (create /
        # encrypted create / verify / restore) lives on its OWN
        # lock. A snapshot or verify scales with DB/archive size
        # and used to hold _write_lock for the whole copy, so a
        # same-instance eviction (logout-all / password change /
        # MFA disable / deactivate) queued unbounded behind a
        # scheduled backup while stolen sessions kept reading.
        # The SQLite online-backup snapshot is consistent without
        # _write_lock, a payload file changed mid-copy fails the
        # backup loudly (backup.py hash-then-write check), and
        # the HTTP routes revalidate the actor briefly under
        # _write_lock before AND after the long act (post-act
        # guard + undo, Audit19 M2 / Audit20 L2 shape), so
        # eviction is never blocked by the copy and an admin
        # evicted during it gets nothing. Lock order wherever
        # both are held: _backup_lock -> _write_lock.
        self._backup_lock = threading.RLock()
        # Audit23 auth M1/M2: restore-window state, live only
        # while the fence is up (set/cleared in
        # restore_uploaded_backup, serialised by _backup_lock).
        # _restore_acting_admin_id: eviction against this admin
        # still lands during staging and aborts the swap at the
        # pre-swap recheck; eviction against anyone else refuses
        # typed instead of being acknowledged then reverted.
        # _restore_generation: bumped when a restore starts, so
        # a login that was in flight across the fence can refuse
        # instead of minting against the pre-swap tree.
        # _restore_audit_queue: audit entries for acts allowed
        # during staging (backup download, logout, eviction)
        # whose originals land in the doomed pre-swap audit.db;
        # replayed into the restored audit.db inside the swap,
        # discarded if the restore aborts (originals stay live).
        # _restore_pending_reports: scheduled-report payloads
        # deferred during staging, re-enqueued after the fence
        # lowers (jobs.db itself is swapped, so an enqueue
        # during staging would be discarded with the old tree).
        self._restore_acting_admin_id = None
        self._restore_generation = 0
        self._restore_swapped = False
        self._restore_audit_queue: list[dict] = []
        self._restore_pending_reports: list[dict] = []
        self._restore_accepting_deferrals = False
        self._restore_state_lock = threading.Lock()
        self.started_at = time.monotonic()
        self._background_started = False

        handler = _make_handler(self)
        self.server = _Server((self.config.host, self.config.port), handler)
        if tls_cert:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(tls_cert, tls_key)
            self.server.socket = ctx.wrap_socket(self.server.socket,
                                                 server_side=True)
        self._thread: threading.Thread | None = None

    def board(self) -> dict:
        """Honest board, cached on source content (Audit2 M15, Audit4 M4/M6).

        Folding + hash-verifying the full ledger/books on every
        unauthenticated request is a CPU sink that grows toward
        10,000 entries. The cache key is a content hash of ledger +
        open-books + HEAD-ANCHORS (existence included), so anchor-only
        tampering and same-size/same-mtime edits rebuild and
        re-verify before a number is shown. The fold runs OUTSIDE the
        cache lock so one rebuild never queues every reader behind it.
        Callers get a deep copy so nobody can mutate the cached truth.
        """
        import copy as _copy
        key = []
        for name in ("ledger.jsonl", "open-books.jsonl",
                     "HEAD-ANCHORS.json"):
            path = self.public_dir / name
            try:
                if path.is_symlink() or not path.is_file():
                    key.append(("absent-or-symlink", name))
                    continue
                # Audit7 L11: stat-size gate BEFORE hashing -- a
                # bloated source was SHA-256ed whole on every
                # unauthenticated request before board.py's 64 MiB
                # cap ever applied. Oversized keys on size only;
                # build_board then refuses it honestly.
                size = path.stat().st_size
                if size > 64 * 1024 * 1024:
                    key.append(("oversized", name, size))
                    continue
                digest = hashlib.sha256()
                with open(path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        digest.update(chunk)
                key.append(digest.hexdigest())
            except OSError:
                key.append(None)
        key = tuple(key)
        with self._board_cache_lock:
            if self._board_cache_value is not None \
                    and key == self._board_cache_key:
                return _copy.deepcopy(self._board_cache_value)
        # Audit8 L7 singleflight: cache hits never wait; on a miss
        # exactly one reader folds (outside the cache lock, M6) and
        # the rest re-check the cache once it lands. A reader whose
        # key differs (source changed again mid-fold) folds next,
        # sequentially -- folds never run in parallel.
        # Lazily create the fold lock under the cache lock so an
        # app object built without __init__ (tests) still works.
        with self._board_cache_lock:
            fold_lock = getattr(self, "_board_fold_lock", None)
            if fold_lock is None:
                fold_lock = self._board_fold_lock = threading.Lock()
        with fold_lock:
            with self._board_cache_lock:
                if self._board_cache_value is not None \
                        and key == self._board_cache_key:
                    return _copy.deepcopy(self._board_cache_value)
            value = build_board(self.public_dir)
            with self._board_cache_lock:
                self._board_cache_value = value
                self._board_cache_key = key
                return _copy.deepcopy(value)

    def public_doc(self, filename: str) -> bytes | None:
        """Verified public doc bytes, or None (Audit5 M2).

        Served only when the file is byte-identical to a fresh
        regeneration from the hash-chain-verified ledger/open-books
        (board.verified_public_doc); marker presence is not proof.
        None maps to the existing 503 public_doc_unavailable.
        """
        return verified_public_doc(self.public_dir, filename)

    def disk_low(self, threshold_bytes: int = 200 * 1024 * 1024) -> bool:
        """True when the data disk has <200 MB free (doctor FAIL line).

        Unknown (stat fails) reports False: health must never invent a
        warning it cannot measure.
        """
        try:
            return shutil.disk_usage(self.data_dir).free < threshold_bytes
        except OSError:
            return False

    # -- lifecycle ---------------------------------------------------------
    @property
    def host(self) -> str:
        return self.server.server_address[0]

    @property
    def port(self) -> int:
        return self.server.server_address[1]

    @property
    def url(self) -> str:
        if self.trusted_proxy:
            # Public address is the proxy's domain, not the loopback
            # bind the proxy forwards to.
            return f"https://{self.allowed_hosts[0]}"
        scheme = "https" if self.secure_cookies else "http"
        return f"{scheme}://{self.host}:{self.port}"

    @property
    def uptime_seconds(self) -> float:
        return round(time.monotonic() - self.started_at, 3)

    def start(self) -> None:
        """Serve in a background thread (tests, embedding)."""
        self._thread = threading.Thread(target=self.server.serve_forever,
                                        kwargs={"poll_interval": 0.05},
                                        daemon=True, name="gharbase-http")
        self._thread.start()

    def start_background(self) -> None:
        """Job worker + scheduler (serve() calls this; tests opt in)."""
        if self._background_started:
            return
        self.jobs.start_worker()
        # ensure_* (not add_*): persisted schedules keep their next_run
        # across restarts instead of being re-armed or duplicated.
        # Audit20 L3: one shared system-schedule definition
        # (scheduler.SYSTEM_INTERVAL_SCHEDULES), also used by
        # backup restore validation.
        for _name, _job, _seconds in SYSTEM_INTERVAL_SCHEDULES:
            self.scheduler.ensure_interval(_name, _job, _seconds)
        self.scheduler.start()
        self._background_started = True

    def stop(self) -> None:
        if self._background_started:
            self.scheduler.stop()
            self.jobs.stop_worker()
            self._background_started = False
        self.server.shutdown()
        self.server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.jobs.close()  # stops worker, releases owner lock; rows persist
        self.webhooks.close()
        self.email_otp.close()
        self.api_keys.close()
        self.limiter.close()
        self.audit.close()
        self.auth.close()
        self.tables.close()
        self.storage.close()

    # -- audit + rate limiting (Task 33) ------------------------------------
    def audit_event(self, actor: str, action: str, result: str,
                    target: str = "", details: dict | None = None) -> None:
        """Append to the hash-chained audit log. Never raises into the
        request path: a broken audit DB is logged loudly instead (the
        honest limit is stated in the module docstring)."""
        ctx = _AUDIT_CTX.get()
        try:
            self.audit.append(actor=actor or "anonymous", action=action,
                              result=result, target=target,
                              ip=ctx.get("ip", ""),
                              request_id=ctx.get("rid"),
                              details=details or {})
        except Exception:
            log.exception("audit append failed action=%s", action)

    def audit_event_surviving_restore(
            self, actor: str, action: str, result: str,
            target: str = "", details: dict | None = None) -> None:
        """Audit23 auth M2: audit an act that is allowed during
        restore staging (backup download, logout/logout-all,
        eviction). The entry is written normally; while the
        fence is up and the swap has not happened yet it is
        also queued, because the original lands in the pre-swap
        audit.db the swap discards. The queue is replayed into
        the restored audit.db inside the swap (original
        timestamp/ip/request-id kept, details marked
        during_restore) and discarded on abort, when the
        original is still live -- exactly one live entry either
        way. The write-lock hold serialises the queue decision
        against the swap, so an act finishing after the swap
        audits straight into the live log and never queues."""
        ctx = _AUDIT_CTX.get()
        with self._write_lock.exempt():
            with self._write_lock:
                self.audit_event(actor, action, result,
                                 target=target, details=details)
                if self._write_lock.fence_active \
                        and not self._restore_swapped:
                    if len(self._restore_audit_queue) < 10000:
                        self._restore_audit_queue.append({
                            "actor": actor, "action": action,
                            "result": result, "target": target,
                            "details": dict(details or {}),
                            "ip": ctx.get("ip", ""),
                            "request_id": ctx.get("rid"),
                            "timestamp": time.time()})
                    else:
                        log.error(
                            "restore audit queue full; entry for "
                            "action=%s may be lost in the swap",
                            action)

    def _replay_restore_audit_queue(self) -> int:
        """Replay queued staging-window audit entries into the
        restored audit.db. Caller holds _write_lock inside the
        swap, services already reopened on the new tree."""
        queued = self._restore_audit_queue
        self._restore_audit_queue = []
        for entry in queued:
            try:
                self.audit.append(
                    actor=entry["actor"], action=entry["action"],
                    result=entry["result"], target=entry["target"],
                    ip=entry["ip"],
                    request_id=entry["request_id"],
                    details={**entry["details"],
                             "during_restore": True},
                    timestamp=entry["timestamp"])
            except Exception:
                log.exception(
                    "restore audit replay failed action=%s",
                    entry["action"])
        return len(queued)

    def _check_eviction_fence(self, target_id) -> None:
        """Audit23 auth M1: a revertable eviction act (deactivate,
        change-password, MFA disable, MFA reset) during restore
        staging refuses typed 503 -- the swap would silently
        undo an acknowledged act. The one exception is the
        restoring admin: evicting them must land, because the
        pre-swap recheck then aborts the restore and the act
        survives. Caller holds _write_lock, so the check and
        the act serialise against the fence rising / the swap."""
        if self._write_lock.fence_active \
                and target_id != self._restore_acting_admin_id:
            raise restore_in_progress_error()

    def _check_login_fence(self, generation: int) -> None:
        """Audit23 auth M2: refuse a login/MFA-login that
        completes while the fence is up, or that was in flight
        across a restore starting (generation moved) -- its
        session/throttle/audit writes would land in the
        pre-swap tree and be discarded. Nothing is minted or
        acknowledged; the client retries after the restore."""
        if self._write_lock.fence_active \
                or generation != self._restore_generation:
            raise restore_in_progress_error()

    def _defer_report_for_restore(self, payload: dict) -> bool:
        """Queue a scheduled-report payload for re-enqueue once
        the restore finishes. False when no restore is accepting
        deferrals any more (it finished between the fence hit
        and here): the caller then simply runs the report."""
        with self._restore_state_lock:
            if not self._restore_accepting_deferrals:
                return False
            if len(self._restore_pending_reports) < 100:
                self._restore_pending_reports.append(dict(payload))
            else:
                log.error("restore report deferral queue full; "
                          "scheduled report dropped")
            return True

    def _drain_deferred_reports(self) -> None:
        """Re-enqueue deferred scheduled reports into the live
        (post-swap or post-abort) jobs.db. Called with the
        fence already lowered, so a worker picking one up runs
        it instead of deferring again."""
        with self._restore_state_lock:
            self._restore_accepting_deferrals = False
            pending = self._restore_pending_reports
            self._restore_pending_reports = []
        for payload in pending:
            try:
                self.jobs.enqueue(REPORT_SCHEDULE_JOB, payload)
            except Exception:
                log.exception("deferred report re-enqueue failed")

    def _actor_label_for_id(self, actor_id) -> str:
        """Audit9 L7: one actor identity everywhere -- the user's
        email, as session routes already record. API-key events
        carried only the numeric id and were logged as ``user:{id}``,
        so the same person appeared under two identities in the log.
        Resolve id -> email; an unknown/non-numeric id (deleted user,
        standalone label) keeps the ``user:{id}`` fallback rather
        than inventing an identity."""
        text = str(actor_id) if actor_id is not None else ""
        if text.isascii() and text.isdigit() and len(text) <= 18:
            try:
                user = self.auth.get_user(int(text))
            except Exception:
                user = None
            if user is not None:
                return user["email"]
        return f"user:{actor_id}"

    def _hook_audit(self, result: dict) -> None:
        # Task 109: result carries no row contents by construction.
        status = result.get("status", "error")
        self.audit_event(
            "system:hooks", "hook.dispatch",
            "success" if status == "ok" else "error",
            target=f"table:{result.get('table', '')}",
            details={"hook": result.get("hook"),
                     "event": result.get("event"),
                     "row_id": result.get("row_id"),
                     "status": status,
                     "actor": result.get("actor", ""),
                     "depth": result.get("depth", 0),
                     "error_type": result.get("error_type"),
                     "duration_ms": result.get("duration_ms")})

    def _email_audit(self, event: dict) -> None:
        # Task 93: event carries no code/body/address by construction.
        self.audit_event("system:email", event.get("event", "email"),
                         event.get("result", "success"),
                         details={"purpose": event.get("purpose", ""),
                                  "transport": event.get("transport", "")})

    def _webhook_audit(self, event: dict) -> None:
        # Task 117: event carries host/event/table/status only --
        # never URL query, payload, row values or secret (by
        # construction in webhooks.py; audit redactor is belt+braces).
        action = event.get("event", "webhook")
        details = {k: event[k] for k in
                   ("host", "table", "delivery_event", "attempt",
                    "status_code", "error", "reason", "pending_dropped",
                    "dropped", "outcome", "next_attempt_at")
                   if k in event}
        self.audit_event(event.get("actor") or "system:webhooks",
                         action, event.get("result", "success"),
                         target=str(event.get("endpoint_id", "")),
                         details=details)

    def _api_key_audit(self, event: dict) -> None:
        action = {"api_key.created": "api_key.create",
                  "api_key.revoked": "api_key.revoke",
                  "api_key.rotated": "api_key.create",
                  # Audit2 H1: a refused dead-key rotate is audited as
                  # denied, never dressed up as a successful create.
                  "api_key.rotate_denied": "api_key.rotate"}.get(
                      event.get("event"), "api_key.create")
        self.audit_event(
            self._actor_label_for_id(event.get("actor_id")), action,
            event.get("result", "success"),
            target=str(event.get("key_id", "")),
            details={"event": event.get("event"),
                     "owner_id": event.get("owner_id"),
                     "prefix": event.get("prefix"),
                     "scopes": event.get("scopes")})

    def rate_check(self, surface: str, *, ip: str | None = None,
                   user_id=None) -> None:
        """Consume one rate-limit slot or raise 429. Fail CLOSED (503) if
        the limiter itself errors: never silently unlimited."""
        # Audit4 L3: app-local public-surface rules (see
        # _PUBLIC_RATE_RULES); an explicit per-surface override wins,
        # then a legacy api_anon override as the per-bucket limit.
        rule = self.rate_rules.get(surface)
        if rule is None and surface in _PUBLIC_RATE_RULES:
            rule = self.rate_rules.get(
                "api_anon", _PUBLIC_RATE_RULES[surface])
        try:
            decision = self.limiter.check_request(
                surface, ip=ip, user_id=user_id, rule=rule)
        except Exception as exc:
            # Task 56: a full disk makes the limiter DB unwritable and
            # (fail-closed) blocks every request. Say DISK FULL in
            # Hindi, not "try again shortly" -- waiting fixes nothing.
            if is_disk_full_error(exc):
                log.warning("rate limiter blocked by full disk "
                            "surface=%s", surface)
                raise disk_full_error() from None
            log.exception("rate limiter error surface=%s", surface)
            raise _err(503, "rate_limiter_unavailable",
                       "Rate limiter unavailable; try again shortly.") from None
        if not decision.allowed:
            raise _err(429, "rate_limited",
                       "Too many requests. Thoda ruko, phir try karo.",
                       headers=decision.headers())

    def issue_setup_token_if_needed(self) -> str | None:
        """One-time first-admin token for the local console, or None."""
        if self.auth.needs_first_admin_setup():
            return self.auth.issue_first_admin_setup_token()
        return None

    # -- jobs (admin-registered in code only; never user-named code) -------
    def _register_jobs(self) -> None:
        self.jobs.register("sessions.cleanup",
                           lambda payload: {
                               "removed":
                                   self.auth.cleanup_expired_sessions(),
                               # Audit5 L5: throttle rows prune hourly too.
                               "throttle_pruned":
                                   self.auth.prune_login_throttle()})
        self.jobs.register("backup.create",
                           lambda payload: self.create_backup_file(
                               actor="system:job"))
        # Task 87: scheduled backup. Payload carries only the retention
        # count -- never a password (see backup_schedule_status).
        self.jobs.register(BACKUP_SCHEDULE_JOB,
                           lambda payload: self.run_scheduled_backup(payload))
        # Task 118: scheduled Hindi summary report. Payload carries
        # only cadence/retention/delivery flag -- never a recipient
        # address (resolved to the first active admin at run time).
        self.jobs.register(REPORT_SCHEDULE_JOB,
                           lambda payload: self.run_scheduled_report(payload))
        self.jobs.register("rate_limit.prune",
                           lambda payload: {"pruned": self.limiter.prune()})
        self.jobs.register("email_otp.prune",
                           lambda payload: self.email_otp.prune())
        # Task 117: outbox drain. Payload is empty by design -- the
        # delivery rows themselves are the queue (webhooks.db).
        self.jobs.register("webhooks.deliver",
                           lambda payload: self.webhooks.deliver_due())
        self.jobs.register("webhooks.prune",
                           lambda payload: self.webhooks.prune())

    # -- backup --------------------------------------------------------------
    def _checkpoint(self, db_file: Path) -> None:
        # Flush WAL into the main file so the storage metadata DB (copied as
        # a regular file) is consistent; gharbase.db itself is snapshotted
        # through the SQLite backup API inside create_backup.
        conn = sqlite3.connect(str(db_file))
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()

    def _prune_manual_backups(self, keep_name: str) -> int:
        """Newest-20 cap for manual backups (see create_backup_file
        for the trust rules). Returns files pruned."""
        horizon = datetime.now(timezone.utc) + timedelta(days=2)
        horizon_stamp = horizon.strftime("%Y%m%d")
        made = []
        for q in self.backups_dir.glob("gharbase-backup-*.zip"):
            if _SCHEDULED_BACKUP_NAME_RE.match(q.name) \
                    or _SAFETY_BACKUP_NAME_RE.match(q.name) \
                    or not _BACKUP_NAME_RE.match(q.name) \
                    or q.is_symlink() or not q.is_file():
                continue
            stamp = q.name[len("gharbase-backup-"):-len(".zip")]
            if q.name != keep_name and (
                    stamp[:8] > horizon_stamp
                    or q.stat().st_mtime > horizon.timestamp()):
                continue
            made.append(q)
        made.sort(key=lambda q: q.name)
        made.sort(key=lambda q: q.name == keep_name)
        manual_pruned = 0
        for old in made[:-20] if len(made) > 20 else []:
            try:
                old.unlink()
                manual_pruned += 1
            except OSError:
                pass
        return manual_pruned

    def _finalize_backup_create(self, pending: dict) -> None:
        """Audit20 auth L2: the destructive/audited tail of a
        backup create -- manual retention prune + the
        backup.create SUCCESS audit row. Split from creation so
        the HTTP routes can run it only AFTER the post-create
        actor guard passes (inside that guard, so an eviction
        cannot interleave between the recheck and the prune):
        an admin evicted cross-instance during creation is
        refused 401 and the new file deleted, with no oldest
        backups pruned and no success row for a refused create.
        System/scheduled/safety callers finalize immediately
        inside create_*_backup_file, as before.
        Audit21 auth M1: prune + audit run under _backup_lock
        (re-entrant for system callers already holding it), so a
        deferred HTTP finalize cannot prune a file another
        backup-family act is verifying/restoring; the HTTP route
        takes _backup_lock before _write_lock for this call
        (the one lock order)."""
        with self._backup_lock:
            self._finalize_backup_create_locked(pending)

    def _finalize_backup_create_locked(self, pending: dict) -> None:
        if pending["encrypted"]:
            self.audit_event(
                pending["actor"], "backup.create", "success",
                target=pending["name"],
                details={"file_count": pending["file_count"],
                         "total_bytes": pending["total_bytes"],
                         "encrypted": True,
                         **pending.get("skipped",
                                       _backup_skipped_summary({}))})
            return
        manual_pruned = (self._prune_manual_backups(pending["name"])
                         if pending["manual"] else 0)
        self.audit_event(
            pending["actor"], "backup.create", "success",
            target=pending["name"],
            details={"file_count": pending["file_count"],
                     "total_bytes": pending["total_bytes"],
                     "encrypted": False,
                     "scheduled": pending["scheduled"],
                     "retention_pruned": manual_pruned,
                     "pruned_count": len(pending["pruned"]),
                     "prune_errors": pending["prune_errors"],
                     **pending.get("skipped",
                                   _backup_skipped_summary({}))})

    def create_backup_file(self, actor: str = "system", *,
                           scheduled: bool = False,
                           safety: bool = False,
                           retention: int | None = None,
                           defer_finalize: bool = False) -> dict:
        pruned: list[str] = []
        prune_errors: list[str] = []
        try:
            # Audit21 auth M1: _backup_lock, NOT _write_lock --
            # the snapshot scales with DB size and must not queue
            # same-instance eviction behind it (see __init__).
            with self._backup_lock:
                self._checkpoint_all()
                stamp = datetime.now(timezone.utc).strftime(
                    "%Y%m%dT%H%M%S.%fZ")
                prefix = ("gharbase-backup-scheduled-" if scheduled
                          else "gharbase-backup-safety-" if safety
                          else "gharbase-backup-")
                name = f"{prefix}{stamp}.zip"
                manifest = create_backup(self.data_dir, self.db_path,
                                         self.backups_dir / name,
                                         exclude=BACKUP_EXCLUDES)
                if scheduled and retention is not None:
                    pruned, prune_errors = self._prune_scheduled_backups(
                        retention, keep_name=name)
        except Exception:
            self.audit_event(actor, "backup.create", "error",
                             details={"scheduled": scheduled})
            raise
        # Audit2 Low 19 + Task 87 retention, scoped so neither
        # overrides the other: scheduled backups are governed only
        # by the admin-chosen schedule retention (1-100, pruned
        # above); other server-made (manual) backups are capped at
        # the newest 20 so repeated creation cannot fill the disk.
        # Encrypted/safety/pre-restore files are never touched here.
        # Audit3: a scheduled run must never prune manual/safety
        # backups; the manual newest-20 cap applies only when a
        # manual backup is created, and safety files are excluded.
        # Audit8 L9: same trust rules as scheduled retention --
        # only own-pattern regular files, ordered by the name
        # timestamp, and future-dated files (planted
        # gharbase-backup-9999...zip, or future mtime) neither count
        # toward the newest 20 nor get pruned, so they cannot
        # displace legitimate backups. The just-made file is kept
        # within the 20 even under clock skew.
        # Audit20 auth L2: prune + success audit live in
        # _finalize_backup_create; defer_finalize (HTTP manual
        # route) runs them only after the post-create guard.
        skipped = _backup_skipped_summary(manifest)  # Audit23 L2
        pending = {"actor": actor, "name": name,
                   "file_count": manifest["file_count"],
                   "total_bytes": manifest["total_bytes"],
                   "encrypted": False, "scheduled": scheduled,
                   "manual": not (scheduled or safety),
                   "pruned": pruned, "prune_errors": prune_errors,
                   "skipped": skipped}
        if not defer_finalize:
            self._finalize_backup_create(pending)
        result = {"filename": name, "file_count": manifest["file_count"],
                  "total_bytes": manifest["total_bytes"],
                  "created_at": manifest["created_at"],
                  "encrypted": False, "scheduled": scheduled,
                  **skipped, **BACKUP_WARNING}
        if scheduled:
            result["retention"] = retention
            result["pruned"] = pruned
            result["prune_errors"] = prune_errors
        if defer_finalize:
            # Internal hand-off to the route, popped there before
            # the response is built; never client-visible.
            result["_pending_finalize"] = pending
        return result

    # -- backup schedule (Task 87) ---------------------------------------
    # The schedule row in jobs.db is the single source of truth: it
    # survives restarts and travels inside backups like every other
    # schedule. Scheduled backups are PLAIN on purpose: encrypting
    # them would need the password stored on this machine, and a
    # password stored beside the data defeats the encryption. The
    # dashboard says so in Hindi before the admin enables anything;
    # password-encrypted backup stays a manual, opt-in action.
    def _prune_scheduled_backups(self, retention: int, *,
                                 keep_name: str | None = None):
        """Delete oldest scheduled backups beyond ``retention``.

        Only ``gharbase-backup-scheduled-*.zip`` files are candidates:
        manual, safety, pre-restore and encrypted backups are never
        pruned. Returns (pruned_names, error_names)."""
        # Audit7 L10 shape: order by the name timestamp, not mtime,
        # and leave future-dated files (planted/clock-skewed) out of
        # retention entirely so they cannot displace legit copies.
        horizon = datetime.now(timezone.utc) + timedelta(days=2)
        horizon_stamp = horizon.strftime("%Y%m%d")
        files = []
        for p in self.backups_dir.glob("*.zip"):
            if not _SCHEDULED_BACKUP_NAME_RE.match(p.name) \
                    or not p.is_file() or p.is_symlink():
                continue
            stamp = p.name[len("gharbase-backup-scheduled-"):]
            if p.name != keep_name and (
                    stamp[:8] > horizon_stamp
                    or p.stat().st_mtime > horizon.timestamp()):
                continue
            files.append(p)
        files.sort(key=lambda p: p.name)
        if keep_name:  # clock skew must never delete the just-made file
            files.sort(key=lambda p: p.name == keep_name)
        excess = files[:-retention] if len(files) > retention else []
        pruned, errors = [], []
        for path in excess:
            try:
                path.unlink()
                pruned.append(path.name)
            except OSError:
                log.exception("scheduled backup prune failed file=%s",
                              path.name)
                errors.append(path.name)
        return pruned, errors

    @staticmethod
    def _validate_retention(value) -> int:
        if isinstance(value, bool) or not isinstance(value, int) \
                or not (1 <= value <= BACKUP_RETENTION_MAX):
            raise _err(400, "backup_schedule_invalid",
                       "Retention must be a whole number from 1 to "
                       f"{BACKUP_RETENTION_MAX}.")
        return value

    def run_scheduled_backup(self, payload: dict | None) -> dict:
        """Job body for backup.scheduled. A tampered payload (e.g. from
        a restored jobs.db) fails loudly instead of pruning wrongly."""
        payload = payload or {}
        retention = payload.get("retention", BACKUP_RETENTION_DEFAULT)
        if isinstance(retention, bool) or not isinstance(retention, int) \
                or not (1 <= retention <= BACKUP_RETENTION_MAX):
            raise ValueError(
                f"invalid scheduled-backup retention {retention!r}")
        result = self.create_backup_file(actor="system:schedule",
                                         scheduled=True,
                                         retention=retention)
        if result["prune_errors"]:
            # Backup exists but retention failed: fail the job so the
            # failure is visible in status, not buried in a result.
            raise OSError("scheduled backup created but old backups "
                          "could not be pruned: "
                          + ", ".join(result["prune_errors"]))
        return result

    def _backup_schedule_row(self) -> dict | None:
        # Internal read for the admin-only schedule status: the
        # payload is the schedule settings themselves, so opt in
        # explicitly (Audit2 Low 8 redacts payloads by default).
        for sched in self.scheduler.list_schedules(include_payload=True):
            if sched["name"] == BACKUP_SCHEDULE_NAME:
                return sched
        return None

    def backup_schedule_status(self) -> dict:
        row = self._backup_schedule_row()
        payload = (row or {}).get("payload") or {}
        cadence = payload.get("cadence") or (
            "weekly" if row and row["interval_seconds"] else "daily")
        retention = payload.get("retention", BACKUP_RETENTION_DEFAULT)
        if isinstance(retention, bool) or not isinstance(retention, int):
            retention = BACKUP_RETENTION_DEFAULT
        files = sorted(
            (p for p in self.backups_dir.glob("*.zip")
             if _SCHEDULED_BACKUP_NAME_RE.match(p.name) and p.is_file()),
            key=lambda p: (p.stat().st_mtime, p.name))
        last_backup = None
        if files:
            newest = files[-1]
            stat = newest.stat()
            last_backup = {
                "filename": newest.name,
                "size_bytes": stat.st_size,
                "created_at": datetime.fromtimestamp(
                    stat.st_mtime, timezone.utc).isoformat(),
            }
        runs = [j for j in self.jobs.list_jobs(limit=200)
                if j["name"] == BACKUP_SCHEDULE_JOB]
        failures = [
            {"id": j["id"], "status": j["status"],
             "attempts": j["attempts"],
             "finished_at": j["finished_at"],
             "last_error": j["last_error"]}
            for j in runs
            if j["status"] == "dead"
            or (j["last_error"] and j["status"] != "done")][:5]
        last_run = None
        if runs:
            j = runs[0]
            last_run = {"id": j["id"], "status": j["status"],
                        "attempts": j["attempts"],
                        "created_at": j["created_at"],
                        "finished_at": j["finished_at"],
                        "last_error": j["last_error"]}
        enabled = bool(row and row["enabled"])
        return {
            "enabled": enabled,
            "cadence": cadence,
            "daily_at": payload.get("daily_at")
                        or (row or {}).get("daily_at") or "02:30",
            "weekday": payload.get("weekday", 0),
            "retention": retention,
            "next_run": row["next_run"] if enabled else None,
            "last_fired": (row or {}).get("last_fired"),
            "last_backup": last_backup,
            "scheduled_count": len(files),
            "scheduled_total_bytes": sum(p.stat().st_size for p in files),
            "last_run": last_run,
            "recent_failures": failures,
            "encrypted": False,
            **BACKUP_WARNING,
            "note_hi": ("Schedule वाला backup password से encrypted "
                        "नहीं होता: password machine पर रखना पड़ेगा, "
                        "और रखा हुआ password encryption को बेकार कर "
                        "देता है। Encrypted backup ऊपर से खुद बनाओ।"),
            "note_hinglish": ("Schedule wala backup password se "
                              "encrypted nahi hota: password machine "
                              "par rakhna padega, aur rakha hua "
                              "password encryption ko bekaar kar deta "
                              "hai. Encrypted backup upar se khud "
                              "banao."),
            "note_en": ("Scheduled backups are not password-encrypted: "
                        "the password would have to be stored on this "
                        "machine, which defeats the encryption. Make "
                        "encrypted backups manually above."),
        }

    def set_backup_schedule(self, settings: dict, *,
                            actor: str = "admin") -> dict:
        """Create/replace/disable the backup schedule (admin only at
        the HTTP layer). Retention pruning applies on save too, so
        lowering the count takes effect immediately and visibly."""
        if not isinstance(settings, dict):
            raise _err(400, "backup_schedule_invalid",
                       "Schedule settings must be an object.")
        # Fuzz round 37 (Task 532): an unknown key (a typo like
        # "time" for "daily_at") was silently ignored and the
        # schedule saved at the default time. Refuse typed;
        # never echo the key (it can be huge).
        if set(settings) - {"enabled", "cadence", "daily_at",
                            "weekday", "retention"}:
            raise _err(400, "backup_schedule_invalid",
                       "Schedule settings me ajnabi (unknown) "
                       "field hai.")
        enabled = settings.get("enabled")
        if not isinstance(enabled, bool):
            raise _err(400, "backup_schedule_invalid",
                       "enabled must be true or false.")
        cadence = settings.get("cadence", "daily")
        if cadence not in ("daily", "weekly"):
            raise _err(400, "backup_schedule_invalid",
                       "cadence must be 'daily' or 'weekly'.")
        daily_at = settings.get("daily_at", "02:30")
        # Fuzz round 8 (Task 352): a non-string daily_at (123, list)
        # crashed the regex with TypeError instead of the typed 400.
        match = _DAILY_AT_RE.match(daily_at) \
            if isinstance(daily_at, str) else None
        if not match:
            raise _err(400, "backup_schedule_invalid",
                       "daily_at must be 'HH:MM' 24h, e.g. '02:30'.")
        weekday = settings.get("weekday", 0)
        if isinstance(weekday, bool) or not isinstance(weekday, int) \
                or not (0 <= weekday <= 6):
            raise _err(400, "backup_schedule_invalid",
                       "weekday must be 0 (Monday) to 6 (Sunday).")
        retention = self._validate_retention(
            settings.get("retention", BACKUP_RETENTION_DEFAULT))
        payload = {"retention": retention, "cadence": cadence,
                   "daily_at": daily_at, "weekday": weekday}
        try:
            if self._backup_schedule_row() is not None:
                self.scheduler.remove_schedule(BACKUP_SCHEDULE_NAME)
            if cadence == "daily":
                self.scheduler.add_daily(
                    BACKUP_SCHEDULE_NAME, BACKUP_SCHEDULE_JOB, daily_at,
                    payload, start_at=datetime.now().astimezone())
            else:
                # Weekly = 7-day interval anchored so the first run is
                # the next chosen weekday at the chosen local time.
                now = datetime.now().astimezone()
                first = now.replace(hour=int(match.group(1)),
                                    minute=int(match.group(2)),
                                    second=0, microsecond=0)
                first += timedelta(days=(weekday - now.weekday()) % 7)
                if first <= now:
                    first += timedelta(days=7)
                self.scheduler.add_interval(
                    BACKUP_SCHEDULE_NAME, BACKUP_SCHEDULE_JOB,
                    7 * 24 * 3600, payload,
                    start_at=first - timedelta(days=7))
            if not enabled:
                self.scheduler.set_enabled(BACKUP_SCHEDULE_NAME, False)
        except SchedulerError as exc:
            raise _err(400, "backup_schedule_invalid", str(exc)) from exc
        with self._write_lock:
            pruned, prune_errors = self._prune_scheduled_backups(retention)
        self.audit_event(actor, "backup.schedule", "success",
                         target=BACKUP_SCHEDULE_NAME,
                         details={**payload, "enabled": enabled,
                                  "pruned_count": len(pruned),
                                  "prune_errors": prune_errors})
        status = self.backup_schedule_status()
        status["pruned"] = pruned
        status["prune_errors"] = prune_errors
        return status

    def run_backup_schedule_now(self, *, actor: str = "admin") -> dict:
        """Enqueue one scheduled-style backup immediately (same job,
        same retention), whether or not the schedule is enabled."""
        status = self.backup_schedule_status()
        job_id = self.jobs.enqueue(
            BACKUP_SCHEDULE_JOB, {"retention": status["retention"],
                                  "cadence": status["cadence"],
                                  "daily_at": status["daily_at"],
                                  "weekday": status["weekday"],
                                  "manual": True})
        self.audit_event(actor, "backup.schedule.run", "success",
                         target=f"job:{job_id}",
                         details={"retention": status["retention"]})
        return {"job_id": job_id, "schedule": status}

    # -- scheduled Hindi summary reports (Task 118) --------------------
    # Aggregates only (gharbase/reports.py): counts, new/updated rows,
    # backup status. No row contents, emails, file names or owner ids
    # ever enter a report, its audit entry, or the job result. The
    # schedule row in jobs.db is the source of truth, like backups.
    # Delivery is dashboard + optional LOCAL outbox .eml; a report is
    # never sent over SMTP by itself, even if SMTP is configured.
    def _report_schedule_row(self) -> dict | None:
        for sched in self.scheduler.list_schedules(include_payload=True):
            if sched["name"] == REPORT_SCHEDULE_NAME:
                return sched
        return None

    @staticmethod
    def _validate_report_settings(settings) -> dict:
        if not isinstance(settings, dict):
            raise _err(400, "report_schedule_invalid",
                       "Report settings must be an object.")
        # Fuzz round 37 (Task 532): unknown keys refuse typed
        # (see set_backup_schedule); never echo the key.
        # "manual" rides the run-now job payload through this
        # same validator; it is not a schedule setting.
        if set(settings) - {"enabled", "cadence", "daily_at",
                            "weekday", "retention",
                            "deliver_outbox", "manual"}:
            raise _err(400, "report_schedule_invalid",
                       "Report settings me ajnabi (unknown) "
                       "field hai.")
        enabled = settings.get("enabled")
        if not isinstance(enabled, bool):
            raise _err(400, "report_schedule_invalid",
                       "enabled must be true or false.")
        cadence = settings.get("cadence", "daily")
        if cadence not in ("daily", "weekly"):
            raise _err(400, "report_schedule_invalid",
                       "cadence must be 'daily' or 'weekly'.")
        daily_at = settings.get("daily_at", "08:00")
        if not isinstance(daily_at, str) \
                or not _DAILY_AT_RE.match(daily_at):
            raise _err(400, "report_schedule_invalid",
                       "daily_at must be 'HH:MM' 24h, e.g. '08:00'.")
        weekday = settings.get("weekday", 0)
        if isinstance(weekday, bool) or not isinstance(weekday, int) \
                or not (0 <= weekday <= 6):
            raise _err(400, "report_schedule_invalid",
                       "weekday must be 0 (Monday) to 6 (Sunday).")
        retention = settings.get("retention", REPORT_RETENTION_DEFAULT)
        if isinstance(retention, bool) or not isinstance(retention, int) \
                or not (1 <= retention <= REPORT_RETENTION_MAX):
            raise _err(400, "report_schedule_invalid",
                       "Retention must be a whole number from 1 to "
                       f"{REPORT_RETENTION_MAX}.")
        deliver = settings.get("deliver_outbox", False)
        if not isinstance(deliver, bool):
            raise _err(400, "report_schedule_invalid",
                       "deliver_outbox must be true or false.")
        return {"enabled": enabled, "cadence": cadence,
                "daily_at": daily_at, "weekday": weekday,
                "retention": retention, "deliver_outbox": deliver}

    def report_schedule_status(self) -> dict:
        row = self._report_schedule_row()
        payload = (row or {}).get("payload") or {}
        cadence = payload.get("cadence") or (
            "weekly" if row and row["interval_seconds"] else "daily")
        retention = payload.get("retention", REPORT_RETENTION_DEFAULT)
        if isinstance(retention, bool) or not isinstance(retention, int) \
                or not (1 <= retention <= REPORT_RETENTION_MAX):
            retention = REPORT_RETENTION_DEFAULT
        history = list_reports(self.reports_dir)
        latest = read_report(self.reports_dir, history[0]["filename"]) \
            if history else None
        runs = [j for j in self.jobs.list_jobs(limit=200)
                if j["name"] == REPORT_SCHEDULE_JOB]
        failures = [
            {"id": j["id"], "status": j["status"],
             "attempts": j["attempts"],
             "finished_at": j["finished_at"],
             "last_error": j["last_error"]}
            for j in runs
            if j["status"] == "dead"
            or (j["last_error"] and j["status"] != "done")][:5]
        enabled = bool(row and row["enabled"])
        return {
            "enabled": enabled,
            "cadence": cadence,
            "daily_at": payload.get("daily_at")
                        or (row or {}).get("daily_at") or "08:00",
            "weekday": payload.get("weekday", 0),
            "retention": retention,
            "deliver_outbox": bool(payload.get("deliver_outbox")),
            "next_run": row["next_run"] if enabled else None,
            "last_fired": (row or {}).get("last_fired"),
            "latest": latest,
            "history": history,
            "recent_failures": failures,
            "aggregates_only": True,
            "note_hi": ("Report में सिर्फ़ गिनती होती है — किसी row का "
                        "data, email या फ़ाइल का नाम नहीं। Report इसी "
                        "machine पर रहती है (dashboard, और चाहो तो "
                        "local outbox); अपने-आप बाहर email नहीं जाती।"),
            "note_hinglish": ("Report me sirf ginti hoti hai — kisi row "
                              "ka data, email ya file ka naam nahi. "
                              "Report isi machine par rehti hai "
                              "(dashboard, aur chaho to local outbox); "
                              "apne-aap bahar email nahi jati."),
            "note_en": ("The report holds counts only — no row data, "
                        "emails or file names. It stays on this machine "
                        "(dashboard, optionally the local outbox); it "
                        "is never emailed out by itself."),
        }

    def set_report_schedule(self, settings: dict, *,
                            actor: str = "admin") -> dict:
        clean = self._validate_report_settings(settings)
        payload = {k: clean[k] for k in
                   ("cadence", "daily_at", "weekday", "retention",
                    "deliver_outbox")}
        match = _DAILY_AT_RE.match(clean["daily_at"])
        try:
            if self._report_schedule_row() is not None:
                self.scheduler.remove_schedule(REPORT_SCHEDULE_NAME)
            if clean["cadence"] == "daily":
                self.scheduler.add_daily(
                    REPORT_SCHEDULE_NAME, REPORT_SCHEDULE_JOB,
                    clean["daily_at"], payload,
                    start_at=datetime.now().astimezone())
            else:
                now = datetime.now().astimezone()
                first = now.replace(hour=int(match.group(1)),
                                    minute=int(match.group(2)),
                                    second=0, microsecond=0)
                first += timedelta(
                    days=(clean["weekday"] - now.weekday()) % 7)
                if first <= now:
                    first += timedelta(days=7)
                self.scheduler.add_interval(
                    REPORT_SCHEDULE_NAME, REPORT_SCHEDULE_JOB,
                    7 * 24 * 3600, payload,
                    start_at=first - timedelta(days=7))
            if not clean["enabled"]:
                self.scheduler.set_enabled(REPORT_SCHEDULE_NAME, False)
        except SchedulerError as exc:
            raise _err(400, "report_schedule_invalid", str(exc)) from exc
        with self._write_lock:
            pruned = prune_reports(self.reports_dir, clean["retention"])
        self.audit_event(actor, "report.schedule", "success",
                         target=REPORT_SCHEDULE_NAME,
                         details={**payload, "enabled": clean["enabled"],
                                  "pruned_count": len(pruned)})
        status = self.report_schedule_status()
        status["pruned"] = pruned
        return status

    def run_scheduled_report(self, payload: dict | None) -> dict:
        """Job body for report.scheduled. A tampered payload (e.g.
        from a restored jobs.db) fails loudly, never guesses.

        Audit23 auth M2: during restore staging this defers --
        the payload is re-enqueued once the restore finishes
        (see _defer_report_for_restore) and the job completes
        with a deferred result instead of failing raw on the
        fence and burning its retry/dead-letter budget."""
        payload = payload or {}
        clean = self._validate_report_settings(
            {"enabled": True, **payload})
        for attempt in (1, 2):
            try:
                if self._write_lock.fence_active:
                    raise restore_in_progress_error()
                report = build_report(
                    data_dir=self.data_dir, db_path=self.db_path,
                    cadence=clean["cadence"],
                    backup_status=self.backup_schedule_status())
                # Write + outbox delivery + audit under one
                # write-lock hold: the fence cannot rise in
                # between, so a report acknowledged here is
                # never half-discarded by a swap (file in the
                # old tree, audit/delivery lost).
                with self._write_lock:
                    written = write_report(
                        self.reports_dir, report,
                        retention=clean["retention"])
                    delivered = False
                    if clean["deliver_outbox"]:
                        admins = [u for u in self.auth.list_users()
                                  if u["role"] == "admin"
                                  and u["is_active"]]
                        if admins:
                            sender = (
                                self._email_env.get(
                                    "GHARBASE_EMAIL_FROM")
                                or "gharbase" + "@"
                                + "localhost").strip()
                            OutboxTransport(
                                self.data_dir / "outbox").send(
                                outbox_message(
                                    sender=sender,
                                    to=admins[0]["email"],
                                    report=report))
                            delivered = True
                            # Audit4 L5: report outbox copies
                            # follow retention too (OTP mail in
                            # the same outbox is untouched).
                            prune_report_outbox(
                                self.data_dir / "outbox",
                                clean["retention"])
                    result = {
                        "filename": written["filename"],
                        "cadence": clean["cadence"],
                        "generated_at": report["generated_at"],
                        "totals": report["totals"],
                        "delivered_outbox": delivered,
                        "pruned_count": len(written["pruned"]),
                    }
                    self.audit_event(
                        "system:schedule", "report.create",
                        "success", target=written["filename"],
                        details={
                            "cadence": clean["cadence"],
                            "tables": report["totals"]["tables"],
                            "new_rows":
                                report["totals"]["new_rows"],
                            "delivered_outbox": delivered})
                return result
            except ApiError as exc:
                if exc.code != "restore_in_progress":
                    raise
                if self._defer_report_for_restore(
                        {k: clean[k] for k in
                         ("cadence", "daily_at", "weekday",
                          "retention", "deliver_outbox")}):
                    return {"deferred": True,
                            "reason": "restore_in_progress",
                            "cadence": clean["cadence"]}
                if attempt == 2:
                    raise
                # The restore finished between the fence hit
                # and the deferral attempt: run it now.
        raise restore_in_progress_error()  # pragma: no cover

    def run_report_schedule_now(self, *, actor: str = "admin") -> dict:
        status = self.report_schedule_status()
        # Audit4 L5: dedupe -- a queued/running report job already
        # covers this click; 15 rapid run-nows queue one job, not 15
        # (and write one audit entry, not 15).
        with self._write_lock:
            for job in self.jobs.list_jobs(limit=200):
                if job["name"] == REPORT_SCHEDULE_JOB and \
                        job["status"] in ("queued", "running"):
                    return {"job_id": job["id"], "deduped": True,
                            "schedule": status}
            job_id = self.jobs.enqueue(
                REPORT_SCHEDULE_JOB,
                {"cadence": status["cadence"],
                 "daily_at": status["daily_at"],
                 "weekday": status["weekday"],
                 "retention": status["retention"],
                 "deliver_outbox": status["deliver_outbox"],
                 "manual": True})
        self.audit_event(actor, "report.schedule.run", "success",
                         target=f"job:{job_id}",
                         details={"cadence": status["cadence"]})
        return {"job_id": job_id, "deduped": False,
                "schedule": status}

    def _checkpoint_all(self) -> None:
        self._checkpoint(self.db_path)
        self._checkpoint(self.data_dir / "storage" / "metadata.sqlite3")
        for extra in ("audit.db", "jobs.db"):
            path = self.data_dir / extra
            if path.is_file():
                self._checkpoint(path)

    def create_encrypted_backup_file(self, password, actor: str = "system",
                                     *, defer_finalize: bool = False) -> dict:
        """Task 66: opt-in encrypted backup beside the plain ones.

        Fail-closed: weak password / missing libsodium refuse BEFORE any
        file is written; there is never a silent plaintext fallback.
        The password is used for the KDF only -- never stored or logged.
        """
        if not isinstance(password, str) or len(password) < 12:
            raise _err(400, "backup_password_weak",
                       "Backup password must be at least 12 characters "
                       "(not only spaces, one repeated character, or "
                       "a common password). A lost password means a "
                       "lost backup; there is no recovery.")
        try:
            # Audit21 auth M1: _backup_lock, not _write_lock
            # (see create_backup_file).
            with self._backup_lock:
                self._checkpoint_all()
                stamp = datetime.now(timezone.utc).strftime(
                    "%Y%m%dT%H%M%S.%fZ")
                name = f"gharbase-backup-{stamp}.gbenc"
                info = create_encrypted_backup(
                    self.data_dir, self.db_path, self.backups_dir / name,
                    password, exclude=BACKUP_EXCLUDES)
        except EncryptedBackupUnavailable as exc:
            self.audit_event(actor, "backup.create", "error",
                             details={"encrypted": True,
                                      "reason": "libsodium_unavailable"})
            raise _err(503, "backup_encryption_unavailable",
                       "Encrypted backup unavailable on this machine: "
                       "libsodium not found. No plaintext backup was "
                       "written instead.") from exc
        except EncryptedBackupError as exc:
            self.audit_event(actor, "backup.create", "error",
                             details={"encrypted": True})
            raise _err(400, "backup_password_weak", str(exc)) from exc
        except Exception:
            self.audit_event(actor, "backup.create", "error",
                             details={"encrypted": True})
            raise
        # Audit20 auth L2: same deferred success-audit shape as
        # the plain route (no prune here, but a refused create
        # must not record success either).
        skipped = _backup_skipped_summary(info)  # Audit23 L2
        pending = {"actor": actor, "name": name,
                   "file_count": info["manifest_file_count"],
                   "total_bytes": info["manifest_total_bytes"],
                   "encrypted": True, "skipped": skipped}
        if not defer_finalize:
            self._finalize_backup_create(pending)
        result = {"filename": name,
                  "file_count": info["manifest_file_count"],
                  "total_bytes": info["manifest_total_bytes"],
                  "encrypted": True, **skipped, **ENC_BACKUP_NOTE}
        if defer_finalize:
            result["_pending_finalize"] = pending
        return result

    def _decrypt_if_encrypted(self, path, password):
        """(plain_path, encrypted, temp_to_delete) for an uploaded backup.

        Encrypted uploads (GBENC1 magic) need the password; decrypt to a
        0600 temp under restore-tmp/ and let the existing verify/restore
        path run on the plain ZIP. Wrong password / missing libsodium
        refuse cleanly in Hindi; nothing else has been touched yet.
        """
        path = Path(path)
        with open(path, "rb") as fh:
            magic = fh.read(len(ENC_BACKUP_MAGIC))
        if magic != ENC_BACKUP_MAGIC:
            return path, False, None
        if not password:
            raise _err(400, "backup_password_required",
                       "This is an encrypted backup; send its password "
                       "in the X-Backup-Password header.")
        tmp_dir = self.data_dir / "restore-tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix="decrypted-", suffix=".zip",
                                    dir=str(tmp_dir))
        os.close(fd)
        plain = Path(name)
        try:
            os.chmod(plain, 0o600)
            decrypt_backup_file(path, plain, password)
        except WrongPasswordError as exc:
            plain.unlink(missing_ok=True)
            raise _err(400, "backup_password_wrong",
                       "Wrong password or tampered backup; nothing was "
                       "restored or changed.") from exc
        except EncryptedBackupUnavailable as exc:
            plain.unlink(missing_ok=True)
            raise _err(503, "backup_encryption_unavailable",
                       "Encrypted backup unavailable on this machine: "
                       "libsodium not found. Nothing was changed.") from exc
        except EncryptedBackupError as exc:
            plain.unlink(missing_ok=True)
            raise _err(400, "backup_invalid", str(exc)) from exc
        return plain, True, plain

    def verify_backup_file(self, filename: str, password=None) -> dict:
        # Audit21 auth M1: decrypt + verify scale with archive
        # size; _backup_lock serialises against prune/restore
        # without queueing eviction behind the read.
        with self._backup_lock:
            path = self._backup_path(filename)
            plain, encrypted, temp = self._decrypt_if_encrypted(
                path, password)
            try:
                summary = self._backup_summary(verify_backup(plain))
            finally:
                if temp is not None:
                    temp.unlink(missing_ok=True)
            if encrypted:
                summary = {**summary, "encrypted": True,
                           **ENC_BACKUP_NOTE}
            return {"filename": filename, **summary}

    @staticmethod
    def _backup_summary(manifest: dict) -> dict:
        # Audit2 M17: warn BEFORE restore that no API key survives it,
        # so the admin is not surprised afterwards.
        # Fuzz11: a poisoned manifest (restored/hand-crafted archive)
        # must refuse typed, not KeyError/AttributeError into a 500,
        # and counts must be bounded ints, created_at a bounded str.
        database = manifest.get("database") if isinstance(
            manifest, dict) else None
        row_counts = database.get("row_counts", {}) if isinstance(
            database, dict) else None
        if not isinstance(manifest, dict) \
                or isinstance(manifest.get("file_count"), bool) \
                or not isinstance(manifest.get("file_count"), int) \
                or not (0 <= manifest["file_count"] <= 10 ** 7) \
                or isinstance(manifest.get("total_bytes"), bool) \
                or not isinstance(manifest.get("total_bytes"), int) \
                or not (0 <= manifest["total_bytes"] <= 2 ** 63 - 1) \
                or not isinstance(manifest.get("created_at"), str) \
                or len(manifest["created_at"]) > 64 \
                or not isinstance(row_counts, dict) \
                or len(row_counts) > 10000 \
                or any(not isinstance(k, str) or len(k) > 128
                       or isinstance(v, bool)
                       or not isinstance(v, int)
                       or not (0 <= v <= 2 ** 63 - 1)
                       for k, v in row_counts.items()):
            raise _err(400, "backup_invalid",
                       "Backup manifest shape sahi nahi hai.")
        try:
            manifest["created_at"].encode("utf-8")
            for _k in row_counts:
                _k.encode("utf-8")
        except UnicodeEncodeError:
            raise _err(400, "backup_invalid",
                       "Backup manifest shape sahi nahi hai.") from None
        return {"ok": True,
                "file_count": manifest["file_count"],
                "total_bytes": manifest["total_bytes"],
                "created_at": manifest["created_at"],
                "encrypted": False,
                "database_row_counts": row_counts,
                "api_keys_revoked_on_restore": True,
                "mfa_recovery_codes_revoked_on_restore": True,
                **MFA_RESTORE_WARNING,
                "note_hi": ("Restore par purane login session aur saari "
                            "API keys band ho jayengi; baad me nayi keys "
                            "banani hongi."),
                "note_hinglish": ("Restore par purane login session aur "
                                  "saari API keys band ho jayengi; baad "
                                  "me nayi keys banani hongi."),
                "note_en": ("Restore revokes old login sessions and all "
                            "API keys; create fresh keys afterwards."),
                **BACKUP_WARNING}

    def _check_restorable(self, manifest: dict) -> None:
        """Refuse archives that must never be swapped into the live data.

        A hand-crafted (or include_secrets) archive could carry
        config.json and replace the server secret, or write into
        backups/. Verify-before-restore includes this shape check.
        """
        database = manifest.get("database") or {}
        if database.get("restore_path") != "gharbase.db":
            raise _err(400, "backup_invalid",
                       "Backup has no GharBase database to restore.")
        if (database.get("row_counts") or {}).get("users", 0) < 1:
            raise _err(400, "backup_invalid",
                       "Backup database has no users; restoring it would "
                       "lock everyone out.")
        for entry in manifest.get("files", []):
            rel = entry.get("restore_path", "")
            # Audit5 M1: judge the canonical spelling. "./config.json"
            # and "./backups/x" name the same targets as the plain
            # paths; a "." or empty segment must not slip the
            # preserved-path check below (verify_backup refuses such
            # spellings too -- defence in depth). ".." never restores.
            parts = [p for p in str(rel).split("/") if p not in ("", ".")]
            if ".." in parts:
                raise _err(400, "backup_invalid",
                           f"Backup contains a path restore must never "
                           f"replace: {rel}")
            rel = "/".join(parts)
            # Task 68: old CLI archives may carry rate.db / *.lock /
            # sidecars. restore_backup hash-verifies then ignores
            # them, so they never reach the live tree -- allow the
            # archive instead of refusing a restorable backup.
            if is_runtime_restore_path(rel):
                continue
            # Audit8 M2: CONFIG.JSON / Backups/x are the preserved
            # paths on case-insensitive filesystems.
            top = fold_restore_path(rel).split("/", 1)[0]
            if top in RESTORE_PRESERVED:
                raise _err(400, "backup_invalid",
                           f"Backup contains a path restore must never "
                           f"replace: {rel}")

    def verify_uploaded_backup(self, zip_path: str | Path,
                               password=None) -> dict:
        """Verify an uploaded archive; summary only, nothing changes.

        Encrypted uploads are decrypted (password required) and the
        plain ZIP is verified exactly as before.
        """
        # Audit21 auth M1: see verify_backup_file.
        with self._backup_lock:
            plain, encrypted, temp = self._decrypt_if_encrypted(
                zip_path, password)
            try:
                try:
                    manifest = verify_backup(plain)
                except BackupError as exc:
                    raise _err(
                        400, "backup_invalid",
                        f"Backup verification failed: {exc}") from exc
                self._check_restorable(manifest)
                summary = self._backup_summary(manifest)
            finally:
                if temp is not None:
                    temp.unlink(missing_ok=True)
            if encrypted:
                summary = {**summary, "encrypted": True,
                           **ENC_BACKUP_NOTE}
            return summary

    def _close_services(self) -> None:
        # Task 41 merge: Task 38 closed auth/tables/storage around the
        # restore swap; the Task 33 services hold audit.db / jobs.db /
        # rate.db / gharbase.db open too, so they must close and reopen
        # on the swapped tree or they would keep writing to the
        # pre-restore copies under backups/. Scheduler/worker threads
        # are stopped by the caller before this runs.
        for name in ("jobs", "api_keys", "limiter", "audit",
                     "auth", "tables", "storage", "email_otp",
                     "webhooks"):
            service = getattr(self, name, None)
            if service is None:
                continue
            try:
                service.close()
            except Exception:
                pass

    def _open_services(self) -> None:
        self.auth = AuthService(str(self.db_path), self._auth_config)
        self.tables = TableAPI(str(self.db_path))
        self.storage = UploadJail(self.data_dir / "storage",
                                  served_dirs=[DASHBOARD_DIR],
                                  max_file_bytes=self._max_file_bytes)
        self.audit = AuditLog(str(self.data_dir / "audit.db"))
        # rate.db is not backed up: a fresh limiter here is the designed
        # "budgets reset on restore" behaviour, not data loss.
        self.limiter = RateLimiter(str(self.data_dir / "rate.db"))
        self.api_keys = ApiKeyService(str(self.db_path),
                                      audit_fn=self._api_key_audit)
        self.jobs = JobQueue(str(self.data_dir / "jobs.db"))
        # Task 93: email/OTP. Default transport is the local outbox
        # (nothing leaves the machine); SMTP only via GHARBASE_* env,
        # credentials env-only, misconfiguration fails closed here.
        _env = self._email_env
        self.email_otp = EmailOtpService(
            self.data_dir / "email.db",
            transport_from_env(_env, self.data_dir / "outbox"),
            secret=self.config.secret,
            sender=(_env.get("GHARBASE_EMAIL_FROM")
                    or "gharbase" + "@" + "localhost").strip(),
            audit_fn=self._email_audit)
        # Task 117: webhooks.db is not backed up, so this is a
        # fresh empty outbox after restore -- endpoints must be
        # re-created deliberately (like API keys, Audit2 M17).
        self.webhooks = WebhookService(
            self.data_dir / "webhooks.db",
            server_secret=self.config.secret,
            audit_fn=self._webhook_audit,
            transport=self._webhook_transport,
            resolver=self._webhook_resolver,
            enabled=os.environ.get(
                "GHARBASE_WEBHOOKS_DISABLED", "") != "1",
            hidden_fields_fn=lambda table: self._hidden_fields(table))
        self.scheduler = Scheduler(self.jobs)
        self._register_jobs()
        # Re-arm the system schedules if the restored jobs.db predates
        # them; ensure_* keeps persisted next_run otherwise.
        for _name, _job, _seconds in SYSTEM_INTERVAL_SCHEDULES:
            self.scheduler.ensure_interval(_name, _job, _seconds)

    def restore_uploaded_backup(self, zip_path: str | Path, *,
                                admin_id=None, password=None,
                                pre_swap_check=None) -> dict:
        """Restore a verified upload over the live data. Never silent.

        Order is the safety story: (1) verify the archive fully --
        a tampered archive is refused before anything is touched;
        (2) take a safety backup of the current live data;
        (3) extract to staging (hashes + DB integrity re-checked,
        restored sessions revoked); (4) only then swap, keeping the
        pre-restore live tree under backups/pre-restore-<stamp>/.
        config.json and backups/ are preserved, so the server secret
        and earlier backups survive. On swap failure the old tree is
        moved back. The admin must log in again afterwards.
        """
        # Audit21 auth M1: decrypt + verify + safety +
        # staging run under _backup_lock, never _write_lock;
        # only the swap itself takes _write_lock (below).
        # Audit22 auth M3: the restore fence is up for the whole
        # staging window, so other sessions' writes refuse typed
        # 503 instead of being acknowledged then discarded by
        # the swap. Eviction routes and reads stay exempt (see
        # _FencedWriteLock); this thread is exempt throughout.
        # Audit23 auth M1/M2: publish the restore-window state
        # (acting admin, generation, audit/deferral queues)
        # before the fence rises, and clear it after the fence
        # lowers on every outcome -- swap, abort, or failure.
        with self._backup_lock, self._write_lock.exempt():
            acting_id = None
            if isinstance(admin_id, int) \
                    and not isinstance(admin_id, bool):
                acting_id = admin_id
            with self._restore_state_lock:
                self._restore_acting_admin_id = acting_id
                self._restore_generation += 1
                self._restore_swapped = False
                self._restore_audit_queue = []
                self._restore_pending_reports = []
                self._restore_accepting_deferrals = True
            self._write_lock.raise_fence()
            try:
                plain_path, was_encrypted, decrypt_temp = \
                    self._decrypt_if_encrypted(zip_path, password)
                try:
                    return self._restore_plain_upload(
                        plain_path, admin_id=admin_id,
                        was_encrypted=was_encrypted,
                        pre_swap_check=pre_swap_check)
                finally:
                    if decrypt_temp is not None:
                        decrypt_temp.unlink(missing_ok=True)
            finally:
                self._write_lock.lower_fence()
                # Audit queue: replayed inside a successful
                # swap; on abort/failure the originals are
                # still live, so the queue is simply dropped.
                # Deferred reports re-enqueue into whichever
                # jobs.db is live now, fence already down.
                with self._write_lock:
                    self._restore_audit_queue = []
                    self._restore_acting_admin_id = None
                    self._restore_swapped = False
                self._drain_deferred_reports()

    def _restore_plain_upload(self, zip_path, *, admin_id=None,
                              was_encrypted=False,
                              pre_swap_check=None) -> dict:
        with self._backup_lock:  # Audit21 auth M1 (see above)
            summary = self.verify_uploaded_backup(zip_path)
            if was_encrypted:
                summary = {**summary, "encrypted": True,
                           **ENC_BACKUP_NOTE}
            # Audit9 L7: resolve the acting admin's email BEFORE the
            # swap -- after it, the same numeric id may be a different
            # person in the restored DB, and the audit actor must say
            # who actually restored, in the same email form as every
            # other route.
            actor_label = (self._actor_label_for_id(admin_id)
                           if admin_id else "admin")
            safety = self.create_backup_file(
                actor=actor_label,
                safety=True)
            stamp = datetime.now(timezone.utc).strftime(
                "%Y%m%dT%H%M%S.%fZ")
            staging_parent = self.data_dir / "restore-tmp"
            staging_parent.mkdir(parents=True, exist_ok=True)
            staging = staging_parent / f"staged-{stamp}"
            try:
                report = restore_with_session_revoke(zip_path, staging)
            except BackupError as exc:
                shutil.rmtree(staging, ignore_errors=True)
                raise _err(400, "backup_invalid",
                           f"Backup verification failed: {exc}") from exc
            except BaseException:
                # Audit10 platform M1: staging cleanup on ANY
                # failure, not only BackupError -- a raw error must
                # never leave a staged tree with unrevoked
                # credential material under restore-tmp/.
                shutil.rmtree(staging, ignore_errors=True)
                raise
            # Audit21 auth M1: verify / safety backup / staging
            # extract above ran without _write_lock, so eviction
            # was never queued behind them. Only the swap --
            # close services, move trees, reopen -- takes
            # _write_lock, and the acting admin is rechecked
            # inside it immediately before the swap
            # (pre_swap_check: session + admin + proved hash +
            # cross-instance guard, supplied by the route), so
            # an eviction during the long verify/stage aborts
            # the restore before anything live moves; staging
            # and the safety backup are removed, nothing swapped.
            swap_started = False
            try:
                with self._write_lock:
                    if pre_swap_check is not None:
                        pre_swap_check()
                    swap_started = True
                    trash = self.backups_dir / f"pre-restore-{stamp}"
                    trash.mkdir(parents=True)
                    was_background = self._background_started
                    if was_background:
                        self.scheduler.stop()
                        self.jobs.stop_worker()
                    moved_old: list[str] = []
                    moved_new: list[str] = []
                    try:
                        self._close_services()
                        for entry in sorted(self.data_dir.iterdir()):
                            if fold_restore_path(entry.name) \
                                    in RESTORE_PRESERVED:
                                continue
                            os.replace(entry, trash / entry.name)
                            moved_old.append(entry.name)
                        for entry in sorted(staging.iterdir()):
                            if fold_restore_path(entry.name) \
                                    in RESTORE_PRESERVED:
                                raise RuntimeError(
                                    "staged restore entry collides with a "
                                    "preserved path")
                            os.replace(entry, self.data_dir / entry.name)
                            moved_new.append(entry.name)
                        staging.rmdir()
                        self._open_services()
                        if not is_loopback_host(self.config.host) and \
                                not self.auth.has_strong_admin():
                            raise RuntimeError(
                                "restored data has no strong admin for a "
                                "non-loopback bind")
                        # Audit23 auth M2: the swap has landed;
                        # replay staging-window audit entries
                        # (e.g. a backup download) into the
                        # restored audit.db, still under
                        # _write_lock so a late act cannot queue
                        # behind the drain. _restore_swapped
                        # tells later acts to audit live only.
                        self._restore_swapped = True
                        self._replay_restore_audit_queue()
                    except Exception as exc:
                        # Roll back: drop the half-swapped new tree, put the
                        # old tree back, reopen on it. Never leave a mix.
                        self._close_services()
                        for name in moved_new:
                            target = self.data_dir / name
                            if target.is_dir():
                                shutil.rmtree(target, ignore_errors=True)
                            else:
                                target.unlink(missing_ok=True)
                        for name in moved_old:
                            os.replace(trash / name, self.data_dir / name)
                        shutil.rmtree(staging, ignore_errors=True)
                        self._open_services()
                        log.exception("restore swap failed, rolled back")
                        raise _err(500, "restore_failed",
                                   "Restore failed mid-swap; previous data was "
                                   "put back.") from exc
                    finally:
                        if was_background:
                            self.jobs.start_worker()
                            self.scheduler.start()
            except ApiError:
                if not swap_started:
                    # Pre-swap refusal only: a swap failure keeps
                    # its safety backup (see rollback above).
                    shutil.rmtree(staging, ignore_errors=True)
                    (self.backups_dir
                     / safety["filename"]).unlink(missing_ok=True)
                raise
            # Audit3 L10: pre-restore copy must not retain live OTP
            # material, and older copies are pruned (keep newest 1).
            for secret_name in ("email.db", "email.db-wal",
                                "email.db-shm", "outbox"):
                target = trash / secret_name
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target, ignore_errors=True)
                elif target.exists() or target.is_symlink():
                    target.unlink(missing_ok=True)
            for old in sorted(self.backups_dir.glob("pre-restore-*")):
                if old != trash and old.is_dir() and not old.is_symlink():
                    shutil.rmtree(old, ignore_errors=True)
            self.audit_event(
                actor_label,
                "backup.restore", "success",
                target=safety["filename"],
                details={"via": "upload", "created_at": summary["created_at"],
                         "pre_restore_copy": f"backups/{trash.name}",
                         "sessions_revoked": True,
                         # detail key is keys_revoked, not
                         # api_keys_revoked: the audit redactor hides
                         # api[_-]?key-shaped detail names.
                         "keys_revoked":
                             report.get("api_keys_revoked", 0)})
            log.info("backup restore done admin_id=%s created_at=%s "
                     "files=%s safety_backup=%s pre_restore=%s",
                     admin_id, summary["created_at"],
                     summary["file_count"], safety["filename"],
                     trash.name)
            return {"restored": True,
                    "created_at": summary["created_at"],
                    "file_count": summary["file_count"],
                    "total_bytes": summary["total_bytes"],
                    "database_row_counts": report.get("row_counts", {}),
                    "safety_backup": safety["filename"],
                    "pre_restore_copy": f"backups/{trash.name}",
                    "sessions_revoked": True,
                    "api_keys_revoked": report.get("api_keys_revoked", 0),
                    "mfa_enrolments_restored":
                        report.get("mfa_enrolments_restored", 0),
                    "mfa_recovery_codes_revoked":
                        report.get("mfa_recovery_codes_revoked", 0),
                    **MFA_RESTORE_WARNING,
                    "note_hi": ("Purane session aur saari API keys band "
                                "kar di gayi hain; nayi keys banani "
                                "hongi."),
                    "note_hinglish": ("Purane session aur saari API keys "
                                      "band kar di gayi hain; nayi keys "
                                      "banani hongi."),
                    "note_en": ("Old sessions and all API keys were "
                                "revoked; create fresh keys."),
                    "login_required": True,
                    "encrypted": was_encrypted,
                    **(ENC_BACKUP_NOTE if was_encrypted
                       else BACKUP_WARNING)}

    def restore_backup_file(self, filename: str, actor: str,
                            password=None,
                            post_restore_check=None) -> dict:
        """Restore into data/restored/<stem>-<stamp>/ — never over live
        data. Restored sessions/setup tokens are revoked (see
        restore_with_session_revoke)."""
        # Audit21 auth M1: decrypt + extract scale with archive
        # size; _backup_lock, not _write_lock.
        with self._backup_lock:
            path = self._backup_path(filename)
            plain, encrypted, temp = self._decrypt_if_encrypted(path, password)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
            dest = self.data_dir / "restored" / f"{path.stem}-{stamp}"
            try:
                report = restore_with_session_revoke(plain, dest)
            except Exception:
                # Audit10 platform M1: no half-restored tree with
                # unrevoked credentials left under restored/.
                clear_restored_destination(dest, existed_before=False)
                self.audit_event(actor, "backup.restore", "error",
                                 target=filename)
                raise
            finally:
                if temp is not None:
                    temp.unlink(missing_ok=True)
            if post_restore_check is not None:
                # Audit21 auth M1: the extract ran without
                # _write_lock; the route rechecks the acting
                # admin here, BEFORE the success audit, so an
                # admin evicted during the extract gets no
                # restored tree and no success row.
                try:
                    post_restore_check()
                except BaseException:
                    clear_restored_destination(
                        dest, existed_before=False)
                    self.audit_event(actor, "backup.restore",
                                     "error", target=filename)
                    raise
            self.audit_event(actor, "backup.restore", "success",
                             target=filename,
                             details={"restored_to": f"restored/{dest.name}",
                                      "files_restored": report["files_restored"],
                                      "sessions_revoked": True,
                                      "keys_revoked":
                                          report.get("api_keys_revoked", 0)})
            return {"filename": filename, "encrypted": encrypted,
                    "restored_to": f"restored/{dest.name}",
                    "files_restored": report["files_restored"],
                    "total_bytes": report["total_bytes"],
                    "sessions_revoked": True,
                    "api_keys_revoked": report.get("api_keys_revoked", 0),
                    "mfa_enrolments_restored":
                        report.get("mfa_enrolments_restored", 0),
                    "mfa_recovery_codes_revoked":
                        report.get("mfa_recovery_codes_revoked", 0),
                    **MFA_RESTORE_WARNING,
                    "note_en": ("Restored beside the live data, not over it. "
                                "Old sessions and all API keys were revoked."),
                    "note_hinglish": ("Live data ke bagal me restore hua, upar "
                                      "nahi. Purane session aur saari API "
                                      "keys band kar di gayi."),
                    "note_hi": ("Live data ke bagal me restore hua, upar "
                                "nahi. Purane session aur saari API keys "
                                "band kar di gayi.")}

    def _backup_path(self, filename: str) -> Path:
        if not (_BACKUP_NAME_RE.match(filename or "")
                or _ENC_BACKUP_NAME_RE.match(filename or "")):
            raise _err(404, "not_found", "Backup not found.")
        path = (self.backups_dir / filename).resolve()
        if path.parent != self.backups_dir.resolve() or not path.is_file():
            raise _err(404, "not_found", "Backup not found.")
        return path

    # -- auth helpers ---------------------------------------------------------
    def csrf_token(self, session_token: str) -> str:
        return hmac.new(self.config.secret.encode("utf-8"),
                        ("csrf:" + session_token).encode("utf-8"),
                        hashlib.sha256).hexdigest()

    def actor_for_user(self, user: dict) -> Actor:
        """Actor ONLY from the authenticated session's user row."""
        role = "admin" if user["role"] == "admin" else "member"
        return Actor(user_id=str(user["id"]), role=role)

    def publish_row_event(self, table: str, event_type: str, row: dict,
                          actor: str = "",
                          defer_deliver_job: bool = False) -> dict:
        """Publish the writer's row view; each subscription's transform
        (see sse_event_filter) redacts it for that subscriber before
        delivery, so an admin-written row cannot leak hidden columns
        or a foreign owner_id to members (Task 74, audit H2)."""
        data = {"table": table, "row": row}
        owner = row.get("owner_id")
        try:
            self.bus.publish(f"table.{table}", data, event_type)
            if owner:
                self.bus.publish(f"table.{table}.owner.{owner}", data,
                                 event_type)
        except (RealtimeError, RecursionError):
            # Audit7 data-M5: a legal wide row (>64 KiB payload) was
            # silently dropped, leaving SSE subscribers stale with
            # no signal. Publish a redacted stub through the same
            # per-subscriber filter instead: id (+owner for the
            # filter) and truncated=True, so clients refetch the
            # row. Hooks/webhooks below still get the full row.
            stub_row = {"id": row.get("id"), "truncated": True}
            if owner:
                stub_row["owner_id"] = owner
            stub = {"table": table, "row": stub_row}
            try:
                self.bus.publish(f"table.{table}", stub, event_type)
                if owner:
                    self.bus.publish(
                        f"table.{table}.owner.{owner}", stub, event_type)
            except (RealtimeError, RecursionError):
                log.warning("row event publish failed for table %s",
                            table)
        # Task 109: after-commit hooks, failure-isolated; dispatch
        # never raises and a hook failure never undoes the write.
        self.hooks.dispatch(table, event_type, row, actor=actor)
        # Task 117: webhook outbox enqueue. Only configured fields
        # leave, hidden columns stripped even if configured; a
        # webhook failure must never fail the row write itself.
        result = {"enqueued": 0, "dropped": 0}
        try:
            if self.webhooks.has_enabled_endpoints():
                hidden = self._hidden_fields(table)
                result = self.webhooks.enqueue_event(
                    table, event_type, row, hidden_fields=hidden)
                if result["enqueued"] and not defer_deliver_job:
                    self.enqueue_webhook_deliver_job()
        except Exception:
            log.exception("webhook enqueue failed for table %s", table)
        return result

    def publish_rows_bulk(self, table: str, event_type: str,
                          rows: list, actor: str = "") -> int:
        """Audit6 L7: publish many row events (CSV import) with the
        webhook deliver job deferred and enqueued ONCE, like the
        delete-effects path (Audit4 M2) -- not one deliver job per
        imported row. Returns total webhook deliveries enqueued."""
        enqueued = 0
        for row in rows:
            result = self.publish_row_event(
                table, event_type, row, actor=actor,
                defer_deliver_job=True)
            enqueued += result.get("enqueued", 0)
        if enqueued:
            self.enqueue_webhook_deliver_job()
        return enqueued

    def enqueue_webhook_deliver_job(self) -> None:
        """One deliver job; the 30s scheduler drain is backstop.
        Audit4 M2: bulk paths defer and call this once."""
        try:
            self.jobs.enqueue("webhooks.deliver", {})
        except Exception:
            log.warning("webhook deliver job enqueue failed")

    def _hidden_fields(self, table: str) -> set:
        """Hidden column names for webhook filtering. Fail closed:
        if the table cannot be described, every field is hidden
        (payload then carries only the row id)."""
        try:
            desc = self.tables.describe_table(
                table, Actor(user_id="system", role="admin"))
            return {c["name"] for c in desc["columns"] if c["hidden"]}
        except Exception:
            return {"*"}


    def sse_event_filter(self, table: str, user_id: int):
        """Build the per-subscriber SSE filter for one user + table.

        Evaluated at publish time against CURRENT state: the user's
        live role/active flag and the table's current permissions and
        columns. Returns the event redacted exactly as _row_to_dict
        would render the row for this user (hidden columns omitted
        for non-admins, owner_id only for admin/own row), or None to
        withhold it (permission gone, owner-only row of someone else,
        user deactivated). Fail closed on any doubt.
        """
        def _filter(event):
            data = event.data
            if not isinstance(data, dict) or data.get("table") != table:
                return None
            row = data.get("row")
            if not isinstance(row, dict):
                return None
            # Audit7 data L5 + Audit10 data L3: describe_table and
            # auth.get_user both ran per subscriber per event in
            # the writer thread. Memoise per event object (describe
            # per actor class, user per user id; owner_only
            # filtering below is still per subscriber). Holding the
            # event ref prevents id() reuse; a new event replaces
            # the memo, so role/active/permission changes apply
            # from the next event.
            memo = getattr(self, "_sse_desc_memo", None)
            if memo is None or memo[0] is not event:
                memo = (event, {}, {})
                self._sse_desc_memo = memo
            if user_id in memo[2]:
                user = memo[2][user_id]
            else:
                user = self.auth.get_user(user_id)
                memo[2][user_id] = user
            if user is None or not user["is_active"]:
                return None
            actor = self.actor_for_user(user)
            cache_key = (table, actor.role)
            if cache_key in memo[1]:
                desc = memo[1][cache_key]
                if desc is None:
                    return None
            else:
                try:
                    desc = self.tables.describe_table(table, actor)
                except Exception:
                    memo[1][cache_key] = None
                    return None  # read permission gone / table gone
                memo[1][cache_key] = desc
            owner = row.get("owner_id")
            if desc["owner_only"] and not actor.is_admin:
                if owner is None or str(owner) != actor.user_id:
                    return None
            # "truncated" is the Audit7 data-M5 oversize stub flag;
            # it carries no row contents, only "refetch this id".
            # Audit8 data-M4: honour it ONLY on a real stub shape --
            # a hidden user column named "truncated" must not leak.
            allowed = {"id", "created_at", "updated_at"}
            if row.get("truncated") is True and set(row) <= {
                    "id", "owner_id", "truncated"}:
                allowed.add("truncated")
            allowed.update(col["name"] for col in desc["columns"])
            if actor.is_admin or (owner is not None
                                  and str(owner) == actor.user_id):
                allowed.add("owner_id")
            redacted = {k: v for k, v in row.items() if k in allowed}
            if redacted == row:
                return event
            return _dc_replace(event,
                               data={"table": table, "row": redacted})
        return _filter

    def sse_reauthorize(self, table: str, topic: str, user_id: int,
                        session_token: str | None) -> bool:
        """Periodic stream reauthorization (Task 74, audit M16): the
        session must still be valid for the same user, the user still
        active, read permission still held, and the subscribed topic
        still the right one under current owner-only rules (a flip
        closes the stream; the client reconnects and re-checks)."""
        if not session_token:
            return False
        user = self.auth.validate_session(session_token)
        if user is None or user["id"] != user_id or not user["is_active"]:
            return False
        actor = self.actor_for_user(user)
        try:
            desc = self.tables.describe_table(table, actor)
        except Exception:
            return False
        expected = (f"table.{table}" if actor.is_admin
                    or not desc["owner_only"]
                    else f"table.{table}.owner.{actor.user_id}")
        return expected == topic


def restore_with_session_revoke(zip_path: str | Path,
                                dest_dir: str | Path) -> dict:
    """Restore into a fresh dir, then kill restored credentials.

    A backup contains session hashes and API-key hashes; restoring
    must not resurrect old logins or old keys. Sessions/setup tokens
    are deleted and **every restored API key is revoked** (Audit2
    M17: restoring a backup taken before a key was revoked must not
    make that raw key validate again — revocation means revocation,
    so the safest default is that no key survives a restore; owners
    create fresh keys afterwards, a deliberate audited act).
    Passwords keep working (admin logs in fresh). config.json is
    not in the backup, so the restored install generates a new secret.
    The report gains ``api_keys_revoked`` (count newly revoked) and
    ``sessions_revoked`` so every restore summary can say so.
    """
    # Audit10 platform M1: schema-variant-safe revocation via the
    # one shared path (backup.revoke_restored_credentials_detailed:
    # existence-checked tables/columns, per-table commits, API keys
    # first, sqlite failures wrapped as BackupError). The old inline
    # DELETE FROM sessions/setup_tokens raised a raw OperationalError
    # on a legacy/hand-made DB and left the destination behind with
    # unrevoked API keys. On ANY failure after extraction the
    # destination tree is removed -- unrevoked credential material
    # is never left in staging/destination.
    # Audit16 platform M1 (same pattern as encrypted_backup):
    # validate the destination is fresh/empty BEFORE restoring,
    # and only clear a destination this call actually extracted
    # into. The old code wrapped restore_backup in the same try as
    # revocation, so a non-empty destination refused by
    # restore_backup was then emptied by the failure handler --
    # data loss on a refusal that wrote nothing. restore_backup
    # re-validates, so a destination filled concurrently also
    # refuses untouched; a post-extraction revocation failure
    # still clears the tree this call created.
    dest = Path(dest_dir)
    if dest.is_symlink():
        raise BackupError(
            f"restore destination is a symlink, refusing: {dest}")
    dest_existed = dest.exists()
    if dest_existed:
        if not dest.is_dir():
            raise BackupError(
                f"restore destination is not a directory: {dest}")
        if any(dest.iterdir()):
            raise BackupError(
                "restore destination is not empty, refusing to "
                f"overwrite: {dest}")
    extracted = False
    try:
        report = restore_backup(zip_path, dest_dir)
        extracted = True
        db_file = (Path(report["database_path"])
                   if report.get("database_path")
                   else Path(dest_dir) / "gharbase.db")
        counts = {"api_keys_revoked": 0,
                  "mfa_recovery_codes_revoked": 0,
                  "mfa_enrolments_restored": 0}
        if db_file.is_file():
            counts = revoke_restored_credentials_detailed(db_file)
    except BaseException:
        if extracted:
            clear_restored_destination(dest_dir, dest_existed)
        raise
    keys_revoked = counts["api_keys_revoked"]
    mfa_codes_revoked = counts["mfa_recovery_codes_revoked"]
    mfa_enrolments = counts["mfa_enrolments_restored"]
    report["sessions_revoked"] = True
    report["api_keys_revoked"] = keys_revoked
    report["mfa_enrolments_restored"] = mfa_enrolments
    report["mfa_recovery_codes_revoked"] = mfa_codes_revoked
    report.update(MFA_RESTORE_WARNING)
    audit_file = Path(dest_dir) / "audit.db"
    if audit_file.is_file():
        try:
            restored_log = AuditLog(str(audit_file))
            try:
                restored_log.append(
                    actor="cli", action="backup.restore",
                    result="success", target=Path(zip_path).name,
                    details={"sessions_revoked": True,
                             "keys_revoked": keys_revoked,
                             "mfa_codes_revoked": mfa_codes_revoked})
            finally:
                restored_log.close()
        except Exception:
            log.exception("could not audit restore into restored audit.db")
    return report


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64



class _BoundedBodyReader:
    """Stream exactly Content-Length bytes from the socket (Task 53).

    storage.store() pulls 256 KiB chunks through this, so an upload is
    never buffered whole in RAM. Early EOF is a clean 400, and every
    byte consumed is reported back so the error path knows how much
    body is still unread (for the clean-413 drain in _fail).
    """

    def __init__(self, rfile, length, on_consume):
        self._rfile = rfile
        self._remaining = length
        self._on_consume = on_consume

    def read(self, size=-1):
        if self._remaining <= 0:
            return b""
        if size is None or size < 0:
            size = self._remaining
        chunk = self._rfile.read(min(size, self._remaining))
        if not chunk:
            raise _err(400, "bad_request", "Request body incomplete.")
        self._remaining -= len(chunk)
        self._on_consume(len(chunk))
        return chunk


_CONTENT_LENGTH_RE = re.compile(r"^(0|[1-9][0-9]*)\Z")


def _strict_content_length(raw):
    """Audit2 Low 15: only plain decimal digits. int() also accepts
    ``1_0``, ``+10`` and surrounding junk shapes proxies may parse
    differently -- refuse them all. Returns int or None if malformed."""
    if raw is None:
        return 0
    if type(raw) is not str:
        return None
    try:
        text = raw.strip()
    except Exception:
        return None
    # Fuzz11: a 5000-digit header matched the regex and int() raised
    # ValueError (int max-str-digits) into a 500. 19 digits covers
    # every real body; longer is malformed, refused as 400.
    if len(text) > 19 or not _CONTENT_LENGTH_RE.match(text):
        return None
    return int(text)


def _make_handler(app: GharBaseApp):
    cfg = app.config

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "GharBase"  # Audit2 Low 13: no version banner
        sys_version = ""
        timeout = cfg.request_timeout_seconds
        # Task 141 (load v2 Nagle floor): responses are written as a
        # header block then a body write; with Nagle on, the small body
        # segment waits for the client's delayed ACK, putting a ~100 ms
        # floor under every keep-alive request (even /health) while
        # fresh connections answered in ~7 ms. StreamRequestHandler
        # .setup() turns this into TCP_NODELAY on each accepted
        # connection (TLS sockets included). Interactive request/
        # response traffic is exactly what NODELAY is for; bulk writes
        # (backup download, SSE frames) are large or infrequent enough
        # that segment coalescing buys nothing here.
        disable_nagle_algorithm = True

        def version_string(self):
            return self.server_version

        def log_message(self, fmt, *args):  # silence default (leaks query)
            pass

        # -- plumbing -------------------------------------------------------
        def _log(self, status, started):
            path = urlsplit(self.path).path  # path only, never query/secrets
            log.info("%s %s %s %.1fms rid=%s", self.command, path, status,
                     (time.monotonic() - started) * 1000, self._rid)

        # -- keep-alive drain-or-close (Task 42) ---------------------------
        # self._pending_body: bytes of this request's body not yet read
        # (int), 0 when fully consumed/absent, or None when the length is
        # unknowable (chunked, bad/duplicate Content-Length, short read).
        # Set per request in _dispatch; _read_body keeps it current.
        _pending_body: int | None = 0

        def _drain_cap(self) -> int:
            return cfg.max_body_bytes

        def _discard(self, count: int, exact: bool = True) -> bool:
            """Read and throw away body bytes, bounded in time. With
            ``exact``, read precisely ``count`` bytes (False if the
            client sent less / stalled / vanished). Without it, discard
            up to ``count`` bytes until EOF or a short idle timeout --
            used when the body length is unknowable."""
            remaining = count
            try:
                self.connection.settimeout(
                    min(cfg.request_timeout_seconds,
                        5.0 if exact else 1.0))
                while remaining > 0:
                    if exact:
                        chunk = self.rfile.read(min(65536, remaining))
                    else:
                        chunk = self.rfile.read1(min(65536, remaining))
                    if not chunk:
                        return not exact
                    remaining -= len(chunk)
                return True
            except (OSError, TimeoutError):
                return not exact
            finally:
                try:
                    self.connection.settimeout(cfg.request_timeout_seconds)
                except OSError:
                    pass

        def _lingering_close(self) -> None:
            """Close without poisoning or RST-clobbering the response just
            sent: shutdown the write side (client sees the response, then
            EOF), discard a bounded amount of whatever body bytes remain
            so the final close is a FIN, not a RST that could make the
            client discard the error response. Leftover bytes are thrown
            away, never parsed as a request."""
            self.close_connection = True
            try:
                self.wfile.flush()
            except OSError:
                pass
            try:
                self.connection.shutdown(socket.SHUT_WR)
            except OSError:
                return
            pending = self._pending_body
            # Known length: discard exactly it (capped). Unknown length
            # (chunked/garbage): discard up to the cap until EOF/timeout.
            budget = self._drain_cap() * 16
            if pending is not None:
                budget = min(pending, budget)
                if budget > 0:
                    self._discard(budget, exact=True)
            elif budget > 0:
                self._discard(budget, exact=False)
            self._pending_body = 0

        def _send(self, status, body: bytes, content_type, started,
                  extra_headers=None, head_only=False,
                  chunk_revalidate=None):
            # Audit20 auth M1: with chunk_revalidate (long
            # disclosures: exports, audit export, guarded JSON),
            # the body goes out in bounded 64 KiB slices with a
            # fresh actor revalidation before the headers and
            # before every slice, and NO write lock / guard held
            # across the send -- a slow or trickling reader can
            # no longer block cross-instance eviction, and an
            # eviction committed mid-send aborts the body short
            # of Content-Length (connection closed, nothing
            # further disclosed; bytes already in flight before
            # the eviction cannot be recalled, exactly the file-
            # download pattern). Returns bytes actually sent;
            # a pre-header revalidation refusal raises ApiError
            # cleanly (nothing sent), a mid-send refusal returns
            # short instead of raising into a half-sent response.
            # Audit2 M14: HEAD must never carry a body, on ANY route
            # (ok/fail/static/download-error alike). Enforced here,
            # centrally, so no route can forget it: Content-Length
            # still describes the body a GET would have returned, but
            # zero body bytes are written, keeping keep-alive aligned.
            if getattr(self, "command", None) == "HEAD":
                head_only = True
            if chunk_revalidate is not None and body \
                    and not head_only:
                chunk_revalidate()
            pending = self._pending_body
            drainable = (not self.close_connection
                         and pending is not None
                         and 0 < pending <= self._drain_cap())
            if pending is None or (pending or 0) > self._drain_cap():
                # Body cannot be safely drained: close, and say so.
                self.close_connection = True
            self.send_response(status)
            sent = set()
            for name, value in (extra_headers or {}).items():
                self.send_header(name, value)
                sent.add(name.lower())
            for name, value in SECURITY_HEADERS.items():
                if name.lower() not in sent:
                    self.send_header(name, value)
            if "content-type" not in sent:
                self.send_header("Content-Type", content_type)
            if "content-length" not in sent:
                self.send_header("Content-Length", str(len(body)))
            if self.close_connection and "connection" not in sent:
                self.send_header("Connection", "close")
            self.send_header("X-Request-Id", self._rid)
            self.end_headers()
            sent_bytes = 0
            if not head_only and body:
                if chunk_revalidate is None:
                    self.wfile.write(body)
                    sent_bytes = len(body)
                else:
                    for off in range(0, len(body), 64 * 1024):
                        try:
                            chunk_revalidate()
                        except (ApiError, PermissionDenied) as exc:
                            # Evicted mid-send: close short of
                            # Content-Length, never pad, never
                            # keep-alive past the abort. Audit21
                            # auth L6: a mid-send ROLE change raises
                            # PermissionDenied (not ApiError); it
                            # must abort the same clean way, never
                            # escape to dispatch and append a second
                            # HTTP response to the truncated body.
                            self.close_connection = True
                            self._log(getattr(exc, "status", 403),
                                      started)
                            return sent_bytes
                        piece = body[off:off + 64 * 1024]
                        self.wfile.write(piece)
                        sent_bytes += len(piece)
            self._log(status, started)
            # Body was never read (early error / route that ignores it):
            # drain it now so the next request on this connection parses
            # cleanly, or close lingeringly so nothing is misparsed.
            if drainable:
                if self._discard(pending):
                    self._pending_body = 0
                else:
                    self._lingering_close()
            elif self.close_connection and pending != 0:
                self._lingering_close()
            return sent_bytes

        def send_error(self, code, message=None, explain=None):
            # Parse-level failure (garbage request line, unknown method,
            # bad version/headers): the byte stream can no longer be
            # trusted to align with request boundaries, so always close.
            # JSON envelope + Connection: close, never stdlib HTML, and
            # no internals leaked. Any unread body is discarded, not
            # parsed as the next request.
            self.close_connection = True
            if not hasattr(self, "_rid"):
                self._rid = secrets.token_hex(8)
            self._pending_body = None
            # stdlib leaves request_version="HTTP/0.9" when the request
            # line itself is garbage, which suppresses all headers in
            # send_response; force HTTP/1.1 so the client gets a real
            # status line + Connection: close.
            if getattr(self, "request_version", None) in (None, "HTTP/0.9"):
                self.request_version = "HTTP/1.1"
            self._headers_buffer = []
            body = json.dumps({"ok": False, "error": {
                "code": "bad_request",
                "message_en": "Bad request.",
                "message_hinglish": "Request samajh nahi aayi.",
            }}, ensure_ascii=False).encode("utf-8")
            try:
                self.send_response(code)
                for name, value in SECURITY_HEADERS.items():
                    self.send_header(name, value)
                self.send_header("Content-Type",
                                 "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.send_header("X-Request-Id", self._rid)
                self.end_headers()
                if getattr(self, "command", None) != "HEAD":
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            self._lingering_close()

        def _send_json(self, status, payload, started, extra_headers=None,
                       head_only=False, chunk_revalidate=None):
            try:
                # Audit6 data-M1: never emit NaN/Infinity (invalid
                # JSON strict parsers reject), whatever the payload.
                body = json.dumps(payload, ensure_ascii=False,
                                  allow_nan=False).encode("utf-8")
            except (ValueError, TypeError):
                body = json.dumps({"ok": False, "error": {
                    "code": "internal",
                    "message_en": "Internal error.",
                    "message_hinglish": "Andar kuch gadbar hui.",
                    "message_hi": "अंदर कुछ गड़बड़ हुई।",
                }}, ensure_ascii=False).encode("utf-8")
                status = 500
            return self._send(
                status, body, "application/json; charset=utf-8",
                started, extra_headers, head_only,
                chunk_revalidate=chunk_revalidate)

        def _revalidate_read_identity(self, identity=None) -> None:
            """Audit20 auth L1: post-computation revalidation for a
            plain authenticated GET/HEAD read. _require_user /
            _require_admin / the API-key branch of _actor record
            the identity the request authenticated as; before the
            computed payload is disclosed (centrally, in _ok --
            every plain read returns through it: rows list incl.
            search_hi, reference-options, audit query/verify,
            table list/describe/row-get/force-preview, files list,
            reports/jobs/webhooks detail+list, users list,
            api-keys list, backup list/schedule status, quota,
            auth/me, MFA status, admin health detail) the session
            or key is rechecked on fresh rows. A cross-instance
            eviction (logout-all / password change / deactivation
            / key revocation / role change) committed during the
            computation therefore refuses 401 instead of disclosing
            after eviction -- the export/file-download/audit-export
            per-page pattern, extended to the next-shape reads.
            Read-only (AuthService.recheck_actor_read): no write
            transaction, eviction is never blocked behind a read.
            Mutating routes record nothing (their acts already
            revalidate inside their own transactions/guards), and
            error responses (_fail) never pass through here."""
            if identity is None:
                identity = getattr(self, "_read_identity", None)
            if identity is None:
                return
            try:
                app.auth.recheck_actor_read(
                    identity["user_id"],
                    actor_session_token=identity["token"],
                    actor_key_id=identity["key_id"],
                    require_admin=identity["admin"],
                    expected_role=identity["role"])
            except ActorEvicted:
                # Shape from the recorded identity, not _key_scopes
                # (which a prior keep-alive request may have left).
                if identity["key_id"] is not None:
                    raise _err(401, "invalid_api_key",
                               "Invalid API key.") from None
                raise _err(401, "unauthenticated",
                           "Login required.", "Pehle login karo.") from None

        def _ok(self, status, data, started, extra_headers=None,
                chunk_revalidate=None):
            # Audit20 auth L1: see _revalidate_read_identity. The
            # record is consumed first so a refusal (handled by
            # _dispatch -> _fail) can never re-enter here.
            identity = getattr(self, "_read_identity", None)
            if identity is not None:
                self._read_identity = None
                self._revalidate_read_identity(identity)
            return self._send_json(
                status, {"ok": True, "data": data}, started,
                extra_headers, chunk_revalidate=chunk_revalidate)

        def _fail(self, exc: ApiError, started, extra_headers=None):
            headers = {**exc.headers, **(extra_headers or {})}
            # Drain-or-close for any unread body is central in _send
            # (Task 42 _pending_body); Task 53's separate _unread_body
            # drain was removed at the v4 merge so the body is drained
            # exactly once. _send's lingering close still gives an
            # over-cap uploader the clean JSON error, not a reset.
            self._send_json(exc.status, {"ok": False, "error": {
                "code": exc.code, "message_hi": exc.message_hi,
                "message_hinglish": exc.message_hinglish,
                "message_en": exc.message_en,
            }}, started, headers)
        def _headers_too_large(self) -> bool:
            total = sum(len(k) + len(v) + 4 for k, v in self.headers.items())
            return total > cfg.max_header_bytes

        def _read_body(self, cap: int) -> bytes:
            if self.headers.get("Transfer-Encoding"):
                self._pending_body = None  # unknowable: close in _send
                raise _err(400, "bad_request",
                           "Chunked request bodies are not supported.")
            raw = self.headers.get("Content-Length")
            if raw is None:
                self._pending_body = 0
                return b""
            length = _strict_content_length(raw)
            if length is None:
                self._pending_body = None
                raise _err(400, "bad_request", "Bad Content-Length.")
            if length > cap:
                # Nothing read yet: _pending_body still holds the full
                # length, so _send drains (if within cap) or closes
                # cleanly with Connection: close.
                raise _err(413, "body_too_large", "Request body too large.",
                           "Data bahut bada hai.")
            body = self.rfile.read(length) if length else b""
            if len(body) != length:
                self._pending_body = None  # stream no longer aligned
                raise _err(400, "bad_request", "Request body incomplete.")
            self._pending_body = 0
            return body

        def _content_length(self, cap: int) -> int:
            """Validated Content-Length for a streamed body (Task 53).

            Raises the same errors _read_body does, before any body
            byte is consumed; _fail drains the refused body so the
            client still gets a clean 413 while it is sending.
            """
            if self.headers.get("Transfer-Encoding"):
                raise _err(400, "bad_request",
                           "Chunked request bodies are not supported.")
            raw = self.headers.get("Content-Length")
            if raw is None:
                return 0
            length = _strict_content_length(raw)
            if length is None:
                raise _err(400, "bad_request", "Bad Content-Length.")
            if length > cap:
                raise _err(413, "body_too_large", "Request body too large.",
                           "Data bahut bada hai.")
            return length

        def _read_upload_to_tempfile(self, cap: int) -> Path:
            """Stream a raw ZIP body to a 0600 temp file under restore-tmp/.

            The name is generated here, never client-supplied. Caller
            deletes the file. Size cap enforced while streaming.
            """
            if self.headers.get("Transfer-Encoding"):
                raise _err(400, "bad_request",
                           "Chunked request bodies are not supported.")
            if not _media_type_ok(
                    self.headers.get("Content-Type"),
                    ("application/zip", "application/octet-stream",
                     "application/x-zip-compressed")):
                raise _err(415, "bad_content_type",
                           "Backup upload must be application/zip.")
            raw = self.headers.get("Content-Length")
            parsed = _strict_content_length(raw) if raw is not None else None
            length = parsed if parsed is not None else -1
            if length <= 0:
                raise _err(400, "bad_request",
                           "Backup upload needs a Content-Length body.")
            if length > cap:
                raise _err(413, "body_too_large",
                           "Backup file too large for this server.")
            # Task 42 tracking: this streamed read bypasses _read_body,
            # so keep _pending_body truthful here too -- full length
            # until consumed, 0 on success, None if stream misaligns.
            self._pending_body = length
            tmp_dir = app.data_dir / "restore-tmp"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            fd, name = tempfile.mkstemp(prefix="upload-", suffix=".zip",
                                        dir=str(tmp_dir))
            path = Path(name)
            try:
                remaining = length
                with os.fdopen(fd, "wb") as out:
                    while remaining > 0:
                        chunk = self.rfile.read(min(1024 * 1024, remaining))
                        if not chunk:
                            self._pending_body = None
                            raise _err(400, "bad_request",
                                       "Request body incomplete.")
                        out.write(chunk)
                        remaining -= len(chunk)
                        self._pending_body = remaining
            except BaseException:
                path.unlink(missing_ok=True)
                raise
            return path

        def _read_json(self) -> dict:
            # Audit21 auth L8: media types are case-insensitive
            # (RFC 9110) -- Application/JSON is application/json.
            # Fuzz round 44: parameters are judged, not ignored
            # (see _media_type_ok).
            if not _media_type_ok(
                    self.headers.get("Content-Type"),
                    ("application/json",), charset_utf8=True):
                raise _err(415, "bad_content_type",
                           "Content-Type must be application/json.")
            body = self._read_body(cfg.max_body_bytes)
            if not body:
                return {}
            try:
                payload = json.loads(
                    body.decode("utf-8"),
                    parse_constant=_reject_json_constant,
                    object_pairs_hook=_no_duplicate_keys)
            except (ValueError, UnicodeDecodeError, RecursionError):
                raise _err(400, "bad_json",
                           "Request body is not valid JSON.") from None
            if not isinstance(payload, dict):
                raise _err(400, "bad_json", "JSON body must be an object.")
            return payload

        def _read_optional_json(self) -> dict:
            """JSON body if one was sent, else {} (Audit7 M1: DELETE /
            rotate gained an optional step-up password body; existing
            no-body callers keep working). Audit21 auth L8:
            Content-Length: 0 with no Content-Type (common HTTP
            clients) is the no-body shape, not a 415."""
            raw = self.headers.get("Content-Length")
            if not raw:
                return {}
            if not self.headers.get("Transfer-Encoding") \
                    and _strict_content_length(raw) == 0:
                return {}
            return self._read_json()

        # -- session / CSRF ---------------------------------------------------
        def _session_token(self) -> str | None:
            # Audit2 Low 1: in secure mode ONLY the __Host- cookie is
            # honoured (accepting the plain name defeats __Host-
            # overwrite protection); duplicate session-cookie names in
            # one header are refused instead of last-wins.
            raw = self.headers.get("Cookie")
            if not raw:
                return None
            wanted = (SESSION_COOKIE_SECURE if app.secure_cookies
                      else SESSION_COOKIE)
            values = []
            for part in raw.split(";"):
                name, sep, value = part.strip().partition("=")
                if sep and name.strip() == wanted:
                    values.append(value.strip().strip('"'))
            if len(values) != 1 or not values[0]:
                return None
            return values[0]

        def _charge_auth_failure(self) -> None:
            """Audit6 L2: failed auth attempts are rated per IP
            (auth_failure preset). Charged ONLY on failure, so a
            valid caller behind the same NAT is never locked out
            by a prober; past the cap the failure answer is 429."""
            app.rate_check("auth_failure", ip=self._client_ip())

        def _require_user(self) -> tuple[dict, str]:
            token = self._session_token()
            user = app.auth.validate_session(token) if token else None
            if user is None:
                self._charge_auth_failure()
                raise _err(401, "unauthenticated",
                           "Login required.", "Pehle login karo.")
            if self.command in ("GET", "HEAD"):
                # Audit20 auth L1: identity for the post-compute
                # revalidation in _ok (admin flag raised by
                # _require_admin where the route needs it).
                self._read_identity = {
                    "user_id": user["id"], "role": user["role"],
                    "admin": False, "token": token, "key_id": None}
            return user, token

        def _charge_authz_failure(self, user: dict, action: str,
                                  reason: str) -> None:
            """Audit12 M3: an authenticated 403 (admin gate / CSRF)
            spends the per-user authz_failure bucket and leaves a
            capped denied-audit row. Previously both refusals were
            unrated and unaudited -- a member (or stolen member
            session) could probe admin routes / guess CSRF tokens
            at full speed with no trail. Charged ONLY on refusal;
            past the bucket the answer is 429, and the audit append
            stays under the Audit7 M2 denied-audit cap."""
            self._audit_denied_capped(
                user["email"], action, "denied",
                details={"reason": reason, "method": self.command},
                user_id=user["id"])
            app.rate_check("authz_failure", ip=self._client_ip(),
                           user_id=user["id"])

        def _require_admin(self) -> tuple[dict, str]:
            user, token = self._require_user()
            if user["role"] != "admin":
                self._charge_authz_failure(user, "auth.forbidden",
                                           "admin_only")
                raise _err(403, "forbidden", "Admin only.",
                           "Ye sirf admin kar sakta hai.")
            identity = getattr(self, "_read_identity", None)
            if identity is not None:
                identity["admin"] = True
            return user, token

        def _denied_audit_allowed(self, action: str,
                                  user_id=None) -> bool:
            """Audit7 M2: denied-audit appends are capped per IP +
            action (denied_audit preset, 5/10min). Unauthenticated
            junk (login/MFA 429s, reports/webhooks 401s) previously
            appended one hash-chained row per request, unrated --
            disk-fill / dilution. First denials still record; past
            the cap the append is skipped and the original refusal
            surfaces unchanged. Limiter failure also skips the
            append rather than masking the refusal."""
            rule = app.rate_rules.get("denied_audit") or Rule(
                limit=5, window_seconds=10 * 60)
            try:
                decision = app.limiter.check_request(
                    f"denied_audit.{action}", ip=self._client_ip(),
                    user_id=user_id, rule=rule)
            except Exception:
                return False
            return decision.allowed

        def _audit_denied_capped(self, actor: str, action: str,
                                 result: str, target: str = "",
                                 details: dict | None = None,
                                 user_id=None) -> None:
            if self._denied_audit_allowed(action, user_id=user_id):
                app.audit_event(actor, action, result, target=target,
                                details=details or {})

        @staticmethod
        def _account_fp(email) -> dict:
            """Audit9 L7: correlation label for a failed login/setup
            WITHOUT recording the attacker-supplied address. The
            actor is "anonymous" (nobody authenticated; the supplied
            email may be a victim's or pure fiction, and as actor it
            forged attribution on the incident card). Details carry
            only a truncated SHA-256 fingerprint of the cleaned
            label, so repeated probes against one account still
            group together. Key is ``account_fp``, not ``*_hash`` --
            the audit redactor hides hash-named detail values."""
            if not isinstance(email, str) or not email.strip():
                return {}
            label = "".join(
                ch if ord(ch) >= 0x20
                and not (0x7f <= ord(ch) <= 0x9f) else " "
                for ch in email.strip().lower())[:128].strip()
            if not label:
                return {}
            return {"account_fp": hashlib.sha256(
                label.encode("utf-8", "surrogatepass")
            ).hexdigest()[:16]}

        def _password_header(self, name: str):
            """Password from ``name`` or its ``name-B64`` encoded form
            (Audit11 L3). None when neither header is present; the
            -B64 form wins when present, malformed encoding -> ""
            (wrong-password shape, fail closed)."""
            encoded = self.headers.get(name + "-B64")
            if encoded is not None:
                return _decode_b64_password_header(encoded)
            return self.headers.get(name)

        def _charge_best_effort(self, surface: str,
                                user: dict) -> None:
            """Audit13 L1: charge a rate bucket WITHOUT gating the
            act. Used after a proof attempt (failed or succeeded) on
            incident-response surfaces: the spend is recorded so
            failure spam still fills the guessing budget, but a
            correct proof is never refused because an attacker (or a
            stolen session) burned the bucket with empty/wrong
            proofs first -- the Audit11 L1 password-change pattern,
            extended to deactivate/backup/MFA."""
            try:
                app.rate_check(surface, ip=self._client_ip(),
                               user_id=user["id"])
            except ApiError:
                pass  # bucket full: the proof outcome stands

        @staticmethod
        def _sse_session_key(token) -> str | None:
            """Audit18 auth L3: opaque SSE identity for one session --
            SHA-256 of the token (the same digest auth stores), never
            the raw token in the bus."""
            if not isinstance(token, str) or not token:
                return None
            return hashlib.sha256(
                token.encode("utf-8", "surrogatepass")).hexdigest()

        def _rotated_session_headers(self, user: dict, new_token):
            """Audit18 auth L2: Set-Cookie for a rotated acting
            session (MFA confirm/disable/regenerate), or a cleared
            cookie when no live session earned a replacement. The
            caller adds the matching csrf_token to the JSON body."""
            if not new_token:
                return {"Set-Cookie": clear_cookie_header(
                    secure=app.secure_cookies)}
            ttl = (app.auth.config.admin_session_ttl_seconds
                   if user["role"] == "admin"
                   else app.auth.config.session_ttl_seconds)
            return {"Set-Cookie": session_cookie_header(
                new_token, secure=app.secure_cookies,
                max_age=int(ttl))}

        def _revalidate_session_locked(self, token, user: dict,
                                       *, admin: bool = False) -> dict:
            """Audit14 auth M1: caller holds app._write_lock (the same
            lock password change / deactivation hold while revoking
            sessions + API keys). Re-check the acting session on
            fresh state INSIDE that lock, immediately before a
            credential mint, so a request that authenticated (and
            even step-up-proved the old password) before an eviction
            cannot mint after it: either the mint serialises before
            the eviction (and the eviction then revokes what it
            minted) or it sees the dead session / new password and
            is refused. Returns the fresh user row."""
            fresh = app.auth.validate_session(token) if token else None
            if fresh is None or fresh["id"] != user["id"] \
                    or (admin and fresh["role"] != "admin"):
                raise _err(401, "unauthenticated",
                           "Login required.", "Pehle login karo.")
            return fresh

        def _revalidate_actor_locked(self, user: dict,
                                     *, admin: bool = False) -> dict:
            """Audit15 auth M2: _revalidate_session_locked for routes
            that resolve the caller through _actor (webhooks, backup,
            table permissions), which returns no token. Session
            callers revalidate the cookie session; API-key callers
            (table permissions only) revalidate that the key itself
            is still live -- password change / deactivation revoke
            keys under the same _write_lock, so a key revoked by an
            eviction that serialised first refuses here instead of
            widening on stale proof. Caller holds app._write_lock.
            Returns the fresh user row."""
            if getattr(self, "_key_scopes", None) is not None:
                key_id = getattr(self, "_key_id", None)
                try:
                    info = app.api_keys.get_key(
                        KeyActor(user_id=str(user["id"]),
                                 is_admin=True), key_id)
                except Exception:
                    raise _err(401, "invalid_api_key",
                               "Invalid API key.") from None
                fresh = app.auth.get_user(user["id"])
                if info.revoked_at is not None \
                        or info.is_expired(time.time()) \
                        or fresh is None or not fresh["is_active"] \
                        or (admin and fresh["role"] != "admin"):
                    raise _err(401, "invalid_api_key",
                               "Invalid API key.")
                return fresh
            return self._revalidate_session_locked(
                self._session_token(), user, admin=admin)

        def _revalidate_actor_fresh_locked(self, user: dict, actor):
            """Audit17 auth M1: _revalidate_actor_locked plus a fresh
            table Actor for session callers, for the non-step-up
            mutating routes (table/row/import/file) that authenticated
            before the body read. Caller holds app._write_lock across
            this revalidation AND the act, so an eviction (logout-all /
            password change / deactivation, which revoke sessions and
            API keys under the same lock) either serialises first --
            and this refuses 401 -- or after the act, and then revokes
            the credential that performed it. An admin actor must
            still be admin on fresh state (the Audit15 permissions
            pattern); a key actor's scopes are unchanged, only its
            liveness/owner are rechecked. Returns (fresh_user, actor).
            """
            fresh = self._revalidate_actor_locked(
                user, admin=(actor.role == "admin"))
            if getattr(self, "_key_scopes", None) is None:
                actor = app.actor_for_user(fresh)
            return fresh, actor

        def _revalidate_read_actor_locked(self, user: dict, actor):
            """Audit18 auth M1: fresh-state revalidation for a long
            READ (table export paging). Caller holds app._write_lock.
            Session/key liveness is rechecked exactly as for
            mutations, so logout-all / password change / deactivation
            / key revocation that serialised first refuses the next
            page (and the final send) instead of the export running
            to completion on the snapshot actor. A session actor
            whose role changed mid-export aborts (PermissionDenied):
            pages already materialised under the old role must not
            be disclosed under the new one -- retry as the new role.
            A key actor keeps its scopes, but an admin-scoped key
            actor still requires an admin owner on fresh state."""
            key_caller = getattr(self, "_key_scopes", None) is not None
            fresh = self._revalidate_actor_locked(
                user, admin=(key_caller and actor.role == "admin"))
            if not key_caller:
                fresh_actor = app.actor_for_user(fresh)
                if fresh_actor.role != actor.role:
                    raise PermissionDenied(
                        "role changed during export; retry")
                actor = fresh_actor
            return fresh, actor

        def _revalidate_read_actor(self, user: dict, actor):
            """_revalidate_read_actor_locked under a brief
            _write_lock hold (per export page: eviction routes take
            the same lock, so each page either serialises before an
            eviction or refuses after it; paging itself stays
            lock-free so eviction is never blocked by a long read)."""
            with app._write_lock:
                return self._revalidate_read_actor_locked(user, actor)

        def _require_step_up(self, user: dict, body: dict, action: str,
                             target: str = "",
                             details: dict | None = None,
                             supplied: str | None = None,
                             failure_surface: str | None = None) -> dict:
            """Audit7 M1 + Audit8 M1 + Audit9 L6: one shared
            password step-up for every act a stolen admin session
            could use to persist, lock responders out, destroy or
            exfiltrate (user creation any role, cross-owner /
            admin-scoped / never-expiring key mint or rotate,
            cross-owner key revoke, deactivate / activate of ANY
            user, backup restore upload/file, backup download,
            webhook create / url-or-scope change / re-enable /
            delete / rotate-secret / test, table-permission
            widening, audit-log export). Session + CSRF alone never
            suffices; the acting admin's own current password is
            required and a failed attempt is audited as denied
            (capped, Audit8 L2). The password rides in the JSON
            body's ``admin_password`` or, on routes with no JSON
            body (DELETE, GET export/download, restore-from-upload
            binary), the X-Admin-Password header (or its
            X-Admin-Password-B64 base64url-UTF-8 form, Audit11 L3,
            for non-Latin-1 passwords); ``supplied``
            carries it explicitly where the caller already read it
            from the header. Returns the verified user snapshot
            (internal only -- it carries the password hash the proof
            checked, which Audit18 auth M2 rechecks inside the
            act's own transaction; never log or audit it)."""
            # Only admin_password: on user-create, "password" is the
            # NEW user's password and must never double as step-up.
            if supplied is None:
                supplied = self._password_header("X-Admin-Password")
                if supplied is None:
                    supplied = body.get("admin_password", "")
            try:
                return app.auth.verify_user_password(
                    user["id"], supplied, ip=self._client_ip())
            except Exception:
                # Audit8 L2: through the denied-audit cap, like
                # every other denied append (Audit7 M2).
                self._audit_denied_capped(
                    user["email"], action, "denied", target=target,
                    details={**(details or {}),
                             "reason": "step_up_failed"},
                    user_id=user["id"])
                # Audit13 L1: the failed proof spends the guessing
                # bucket after the fact (never pre-charged, so a
                # burned bucket cannot block a correct proof).
                if failure_surface is not None:
                    self._charge_best_effort(failure_surface, user)
                raise

        def _guard_identity(self, user: dict, *, admin: bool = False,
                            password_hash=None):
            """Audit19 auth M1/M2: the acting credential to recheck
            inside an act's write transaction -- session token for
            session callers, key id for API-key callers, plus the
            password hash a step-up proof verified (proof
            freshness) where the act needed one."""
            if getattr(self, "_key_scopes", None) is not None:
                return {"actor_user_id": user["id"],
                        "actor_session_token": None,
                        "actor_key_id": getattr(self, "_key_id", None),
                        "actor_password_hash": password_hash,
                        "require_admin": admin}
            return {"actor_user_id": user["id"],
                    "actor_session_token": self._session_token(),
                    "actor_key_id": None,
                    "actor_password_hash": password_hash,
                    "require_admin": admin}

        def _evicted_error(self):
            if getattr(self, "_key_scopes", None) is not None:
                return _err(401, "invalid_api_key",
                            "Invalid API key.")
            return _err(401, "unauthenticated",
                        "Login required.", "Pehle login karo.")

        def _actor_guard_callback(self, user: dict, *,
                                  admin: bool = False,
                                  password_hash=None):
            """Audit19 auth M1/M2: callback for main-DB acts
            (tables / api-keys services sharing gharbase.db). The
            act service invokes it on ITS connection inside its
            BEGIN IMMEDIATE, immediately before its write, so the
            recheck and the write serialise together against a
            cross-instance eviction."""
            identity = self._guard_identity(
                user, admin=admin, password_hash=password_hash)

            def _guard(conn):
                # Audit22 auth M3: restore fence at act time, for
                # requests that passed dispatch before it rose.
                app._write_lock.check_fence()
                try:
                    app.auth.recheck_actor_on_conn(conn, **identity)
                except ActorEvicted:
                    raise self._evicted_error() from None
            return _guard

        @contextlib.contextmanager
        def _actor_write_guard(self, user: dict, *,
                               admin: bool = False,
                               password_hash=None):
            """Audit19 auth M1/M2: guard for acts writing outside
            gharbase.db (webhooks/jobs/audit/files/sends). Holds
            the auth DB write lock across the act after rechecking
            the actor inside it (see AuthService.actor_write_guard);
            refusal is the plain 401 shape, nothing acts."""
            identity = self._guard_identity(
                user, admin=admin, password_hash=password_hash)
            # Audit22 auth M3: restore fence at act time.
            app._write_lock.check_fence()
            try:
                with app.auth.actor_write_guard(**identity):
                    yield
            except ActorEvicted:
                raise self._evicted_error() from None

        def _chunk_revalidator(self, user: dict, *,
                               admin: bool = False,
                               password_hash=None,
                               expected_role=None):
            """Audit20 auth M1: per-chunk fresh revalidation for a
            long disclosure sent WITHOUT the guard/write lock
            (see _send chunk_revalidate). Same identity the guard
            would judge -- session or API key, active, admin
            where required, proved password hash still current
            -- read fresh cross-instance each chunk; refusal is
            the plain 401 shape. expected_role additionally
            aborts a session export whose role changed mid-send
            (Audit18 auth M1 role-change rule)."""
            identity = self._guard_identity(
                user, admin=admin, password_hash=password_hash)

            def _revalidate():
                try:
                    fresh = app.auth.revalidate_actor(**identity)
                except ActorEvicted:
                    raise self._evicted_error() from None
                if expected_role is not None \
                        and getattr(self, "_key_scopes", None) is None \
                        and fresh["role"] != expected_role:
                    raise PermissionDenied(
                        "role changed during export; retry")
                return fresh
            return _revalidate

        def _key_eviction_hook(self, owner_id, actor):
            """Audit20 auth M2: (hook, state) for a credential
            act -- the hook revokes the owner's API keys on the
            act transaction's connection (count + infos captured
            in state), so act + key eviction commit or roll back
            together. After the act returns (committed), call
            _finish_key_eviction(state, actor) for the count and
            the deferred per-key audit."""
            state = {"infos": []}

            def _hook(conn):
                state["infos"] = \
                    app.api_keys.revoke_all_for_owner_on_conn(
                        conn, str(owner_id), actor)
            return _hook, state

        def _finish_key_eviction(self, state, actor) -> int:
            infos = state.get("infos") or []
            if infos:
                app.api_keys.emit_revoked(infos, actor)
            return len(infos)

        def _audit_denied(self, action: str, reason: str,
                          target: str = "") -> None:
            """Audit4 L4: one denied entry per refused admin-route /
            SSRF / force / picker-scope attempt. Actor + route class
            + reason class only -- never URL, query or secret.
            Audit7 M2: appends capped per IP + action."""
            actor = "anonymous"
            token = self._session_token()
            user = app.auth.validate_session(token) if token else None
            if user is not None:
                actor = user["email"]
            elif self.headers.get("Authorization"):
                actor = "api_key"
            self._audit_denied_capped(
                actor, action, "denied", target=target,
                details={"reason": reason, "method": self.command},
                user_id=user["id"] if user is not None else None)

        # -- trusted proxy (Task 34; proxy.py has the design) ----------
        def _peer_ip(self) -> str:
            return self.client_address[0]

        def _client_ip(self) -> str:
            """Throttling/session IP. Forwarded headers count only in
            trusted-proxy mode from a loopback peer (proxy.py)."""
            return resolve_client_ip(self._peer_ip(), self.headers,
                                     trusted_proxy=app.trusted_proxy)

        def _via_trusted_proxy(self) -> bool:
            return app.trusted_proxy and is_loopback_peer(self._peer_ip())

        def _check_host(self) -> None:
            host_header = (self.headers.get("Host") or "").strip()
            if not host_header:
                raise _err(400, "bad_request", "Host header required.")
            hostname, _port = split_host_port(host_header)
            if hostname is None:
                raise _err(403, "host_not_allowed",
                           "Host header is malformed.")
            if app.trusted_proxy:
                # Domain Host from the same-machine proxy is the whole
                # point; anything not allowlisted (DNS-rebinding names
                # included) is still refused, on any bind.
                if not host_allowed(host_header, app.allowed_hosts):
                    raise _err(403, "host_not_allowed",
                               "Host header is not an allowed host.")
                return
            if is_loopback_host(cfg.host):
                # Audit14 L4: one shared loopback normaliser, so
                # localhost. / expanded ::1 / 127.0.0.2 spellings
                # judge identically here, in proxy.host_allowed
                # and in the bind gate.
                if normalise_loopback_host(hostname) is None:
                    raise _err(403, "host_not_allowed",
                               "Host header is not a loopback name.")
            elif cfg.host not in ("0.0.0.0", "::") and \
                    hostname != split_host_port(cfg.host)[0] and \
                    normalise_loopback_host(hostname) is None:
                raise _err(403, "host_not_allowed",
                           "Host header does not match this server.")

        def _check_cross_site_signals(self) -> None:
            """Audit38 auth L2: fetch-metadata / referer
            cross-site signals, consulted only on the
            session-issuing setup/login/MFA endpoints and
            only when Origin is absent (a present Origin
            is judged by _check_origin alone; cross-Origin
            already refuses 403 csrf). A browser form POST
            normally sends Origin, so this closes the
            narrower login-CSRF / session-overwrite shape
            from clients that omit it. Either signal
            refuses: Sec-Fetch-Site cross-site (any
            duplicate instance, comma-joined token, case
            or surrounding spacing) or a Referer whose
            host is not the Host host (scheme-relative
            and userinfo spellings included; a non-http(s)
            absolute Referer is not a dashboard page).
            Same-origin/same-site/none/bogus Sec-Fetch-Site
            and same-host (any port), relative or absent
            Referer pass, so the dashboard (same-origin
            fetch, no-referrer policy) and non-browser
            clients sending neither signal keep working.
            Same 403 csrf shape as the Origin refusal."""
            for value in self.headers.get_all(
                    "Sec-Fetch-Site") or []:
                tokens = [token.strip().lower()
                          for token in value.split(",")]
                if "cross-site" in tokens:
                    raise _err(403, "csrf",
                               "Cross-site request refused.")
            host_name, _host_port = split_host_port(
                self.headers.get("Host") or "")
            for value in self.headers.get_all(
                    "Referer") or []:
                referer = value.strip()
                if not referer:
                    continue
                try:
                    split = urlsplit(referer)
                except ValueError:
                    # e.g. an unterminated IPv6 literal:
                    # a malformed Referer is refused, never
                    # a 500.
                    raise _err(403, "csrf",
                               "Cross-site request refused.")
                if split.scheme in ("http", "https") or (
                        not split.scheme and split.netloc):
                    ref_host, _ref_port = split_host_port(
                        split.netloc)
                    if ref_host is None or \
                            ref_host != host_name:
                        raise _err(
                            403, "csrf",
                            "Cross-site request refused.")
                elif split.scheme or "://" in referer:
                    raise _err(403, "csrf",
                               "Cross-site request refused.")
                # A relative Referer names this host by
                # construction; it passes.

        def _check_origin(self, *,
                          cross_site_signals: bool = False
                          ) -> None:
            origin = self.headers.get("Origin")
            if not origin:
                if cross_site_signals:
                    self._check_cross_site_signals()
                return
            try:
                split = urlsplit(origin)
            except ValueError:
                # Unterminated IPv6 literal etc.: refuse
                # typed, never a 500 (same shape as the
                # Referer guard above).
                raise _err(403, "csrf",
                           "Cross-origin request refused.")
            origin_host, origin_port = split_host_port(split.netloc)
            host_name, host_port = split_host_port(
                self.headers.get("Host") or "")
            # Same host, and ports compatible: an explicit Origin port
            # must equal the Host port or the scheme default (proxy
            # forwards Host: domain, browser sends Origin https://domain).
            default_port = {"https": 443, "http": 80}.get(split.scheme)
            # Effective ports must agree (missing = scheme default).
            port_ok = (origin_port or default_port) == \
                (host_port or default_port)
            if split.scheme not in ("http", "https") \
                    or origin_host is None or origin_host != host_name \
                    or not port_ok:
                raise _err(403, "csrf", "Cross-origin request refused.")
            if self._via_trusted_proxy() and \
                    normalise_loopback_host(host_name) is None:
                # Arrived through the TLS proxy for the public domain:
                # the browser side must be HTTPS, and the proxy's own
                # X-Forwarded-Proto (when sent) must agree.
                proto = resolve_forwarded_proto(
                    self._peer_ip(), self.headers, trusted_proxy=True)
                if split.scheme != "https" or proto == "http":
                    raise _err(403, "csrf",
                               "HTTPS origin required behind the proxy.")

        def _check_origin_rated(
                self, action: str, *,
                cross_site_signals: bool = False) -> None:
            """Audit13 L3: a cross-origin refusal is rated + audited.
            Unauthenticated refusals (login/setup/MFA, or a dead
            session on a GET export/download) used to be an unrated,
            unaudited 403 oracle -- 80 cross-origin logins, zero 429,
            zero audit rows. Now: capped denied-audit row, then the
            auth_failure bucket (charged only on failure, Audit6 L2);
            past its cap the answer is 429. An authenticated session
            spends authz_failure instead (Audit12 M3 pattern), so the
            refusal is attributed to the session owner. Audit38
            auth L2 cross-site-signal refusals on the
            session-issuing endpoints share this path, audited
            with reason cross_site; they spend neither the
            login/signup/MFA budget nor the challenge/code,
            because the check runs before any of those."""
            try:
                self._check_origin(
                    cross_site_signals=cross_site_signals)
            except ApiError:
                _cross_site = cross_site_signals and not \
                    self.headers.get("Origin")
                token = self._session_token()
                user = app.auth.validate_session(token) if token \
                    else None
                if user is not None:
                    self._charge_authz_failure(
                        user, action,
                        "cross_site" if _cross_site
                        else "origin")
                else:
                    self._audit_denied_capped(
                        "anonymous", action, "denied",
                        details={
                            "reason": "cross_site"
                            if _cross_site
                            else "cross_origin",
                            "method": self.command})
                    app.rate_check("auth_failure",
                                   ip=self._client_ip())
                raise

        def _check_csrf(self, session_token: str) -> None:
            # Audit12 M3: origin AND token refusals on an
            # authenticated session are rated + audited (see
            # _charge_authz_failure); the session owner is resolved
            # only on the refusal path, so valid requests pay no
            # extra lookup. An unresolvable token keeps the plain
            # 403 (the route's _require_user already refused it).
            try:
                self._check_origin()
            except ApiError:
                user = app.auth.validate_session(session_token) \
                    if session_token else None
                if user is not None:
                    self._charge_authz_failure(user, "auth.csrf",
                                               "origin")
                raise
            sent = self.headers.get("X-CSRF-Token") or ""
            # Audit5 L1: compare as bytes -- a non-ASCII header value
            # must be a clean 403, not a compare_digest TypeError 500.
            if not hmac.compare_digest(
                    sent.encode("utf-8", "surrogatepass"),
                    app.csrf_token(session_token).encode("ascii")):
                user = app.auth.validate_session(session_token) \
                    if session_token else None
                if user is not None:
                    self._charge_authz_failure(user, "auth.csrf",
                                               "token")
                raise _err(403, "csrf",
                           "Missing or wrong X-CSRF-Token header.")

        def _login_response(self, started, user, token, ttl, status=200):
            cookie = session_cookie_header(
                token, secure=app.secure_cookies, max_age=int(ttl))
            self._ok(status, {"user": user,
                              "csrf_token": app.csrf_token(token)},
                     started, {"Set-Cookie": cookie})

        # -- routing ------------------------------------------------------------
        def _dispatch(self, head_only=False):
            self._read_identity = None  # Audit20 auth L1, per request
            # Audit28 auth M1: API-key identity is per-request too.
            # A handler instance is reused across keep-alive requests
            # (and a reverse proxy may pool one backend connection
            # across clients), so a previous request's verified key
            # must never be read as this request's credential by
            # _guard_identity / _evicted_error / the revalidators --
            # session-only routes (_api_keys_route via _require_user,
            # never _actor) otherwise mint/revoke/rotate against the
            # stale key id and refuse 401 invalid_api_key.
            self._key_scopes = None
            self._key_id = None
            # Audit22 auth M3: restore-fence exemption is
            # per-request; never leak it across keep-alive reuse.
            app._write_lock.set_exempt(False)
            started = time.monotonic()
            self._rid = secrets.token_hex(8)
            _AUDIT_CTX.set({"ip": self._client_ip(), "rid": self._rid})
            # Task 42: how many body bytes are still unread? Unknown
            # (None) for chunked / duplicate / unparseable lengths --
            # those connections are closed after the response, never
            # reused with bytes left to misparse.
            if self.headers.get("Transfer-Encoding") or \
                    len(self.headers.get_all("Content-Length") or []) > 1:
                self._pending_body = None
            else:
                raw_length = self.headers.get("Content-Length")
                self._pending_body = _strict_content_length(raw_length)
            try:
                if self._headers_too_large():
                    raise _err(431, "headers_too_large",
                               "Request headers too large.")
                # Audit M5: duplicate Content-Length = smuggling shape.
                if len(self.headers.get_all("Content-Length") or []) > 1:
                    self.close_connection = True
                    raise _err(400, "bad_request",
                               "Duplicate Content-Length refused.")
                # Duplicate Host/Origin = proxy/app disagreement shape.
                # Audit2 Low 1/15: same for Authorization/Cookie/
                # X-CSRF-Token/Content-Type (first/last-wins ambiguity).
                # Audit11 L5: the step-up / confirm / filename headers
                # were first-wins -- same disagreement shape (which
                # password proof did the proxy see?), refuse duplicates
                # of those too, including the -B64 encoded forms.
                # Audit20 auth L3: X-Forwarded-For/-Proto too -- in
                # trusted-proxy mode a client-seeded second instance
                # otherwise wins client-IP/proto identity over the
                # proxy-appended first instance (proxy.py also
                # distrusts duplicates as a backstop).
                for name in ("Host", "Origin", "Authorization", "Cookie",
                             "X-CSRF-Token", "Content-Type",
                             "X-Admin-Password", "X-Admin-Password-B64",
                             "X-Backup-Password", "X-Backup-Password-B64",
                             "X-Confirm-Restore", "X-Filename",
                             "X-Forwarded-For", "X-Forwarded-Proto"):
                    if len(self.headers.get_all(name) or []) > 1:
                        self.close_connection = True
                        raise _err(400, "bad_request",
                                   f"Duplicate {name} refused.")
                if self.headers.get("Content-Length") is not None and \
                        _strict_content_length(
                            self.headers.get("Content-Length")) is None:
                    self.close_connection = True
                    raise _err(400, "bad_request", "Bad Content-Length.")
                # Audit2 Low 16: absolute-form URLs, doubled slashes and
                # encoded separators route differently here than at a
                # proxy ACL -- refuse the shapes outright. Audit4 L6:
                # read the target from the raw request line, because
                # BaseHTTPRequestHandler silently collapses a leading
                # "//" in self.path to "/" before we ever see it --
                # exactly the canonicalisation the audit flagged.
                raw_target = self.path or ""
                try:
                    _line_parts = self.raw_requestline.decode(
                        "iso-8859-1").split()
                except Exception:
                    _line_parts = []
                if len(_line_parts) >= 2:
                    raw_target = _line_parts[1]
                raw_path = raw_target.split("?", 1)[0]
                lowered_path = raw_path.lower()
                if "://" in raw_target or "//" in raw_path or \
                        "%2f" in lowered_path or "%5c" in lowered_path or \
                        "\\" in raw_path:
                    self.close_connection = True
                    if "public" in lowered_path:
                        # Audit4 L5/L6: shape-probing the public docs
                        # spends the probing budget, not unrated.
                        app.rate_check("public_probe",
                                       ip=self._client_ip())
                    raise _err(400, "bad_request",
                               "Request path shape refused.")
                # Host-header / DNS-rebinding check (audit blocker 2):
                # on a loopback bind, only loopback Host names are served.
                self._check_host()
                # Audit M5: a body on GET/HEAD is never consumed and
                # the connection must not be reused (smuggling shape).
                # _send adds Connection: close + lingering close.
                if self.command in ("GET", "HEAD") and \
                        (_strict_content_length(
                            self.headers.get("Content-Length")) or 0) != 0:
                    self.close_connection = True
                split = urlsplit(self.path)
                path = unquote(split.path)
                # Fuzz round 42: blank values (?limit=, ?force=,
                # ?bogus=) were dropped by parse_qs and silently
                # became defaults; keep them so validators refuse.
                query = parse_qs(split.query, keep_blank_values=True)
                method = self.command
                parts = [p for p in path.split("/") if p != ""]
                mutating = method in ("POST", "PATCH", "PUT", "DELETE")

                # Audit4 L6: %-encoded spellings of a known public
                # path (or anything under /public/) must not
                # canonicalise into the allowlisted doc -- a proxy ACL
                # and this app would disagree on what was requested.
                # Refuse the shape outright (400), charged to the
                # probing budget. Double-slash/backslash/%2f/%5c are
                # already refused above for every path. %-encoding
                # elsewhere (e.g. table names) is untouched.
                if "%" in raw_path and (
                        path in _PUBLIC_KNOWN_METHODS
                        or raw_path.startswith("/public/")
                        or path.startswith("/public/")):
                    app.rate_check("public_probe", ip=self._client_ip())
                    raise _err(400, "bad_request",
                               "Encoded public path refused; use the "
                               "literal path.")
                if method == "OPTIONS":
                    # CORS deny-by-default: no Access-Control-* ever.
                    # Audit4 L5: known public paths still say what
                    # they do allow; probing is charged either way.
                    app.rate_check("public_probe", ip=self._client_ip())
                    if path in _PUBLIC_KNOWN_METHODS:
                        raise _err(
                            405, "method_not_allowed",
                            "Cross-origin access is not enabled.",
                            headers={"Allow": ", ".join(
                                _PUBLIC_KNOWN_METHODS[path])})
                    raise _err(405, "method_not_allowed",
                               "Cross-origin access is not enabled.")

                # Dashboard shell + health + board + docs + setup
                # status (public, no data). Audit2 M15: unauthenticated
                # surfaces are rate-limited so they cannot be an
                # unrated CPU sink on a public bind. Audit4 L3: each
                # surface has its OWN 60/min/IP bucket (see
                # _PUBLIC_RATE_RULES), so one surface's traffic -- or
                # one NAT-mate -- cannot lock out the rest. Audit4 L5:
                # a wrong method on a known path is 405 + Allow,
                # charged to the probing bucket, not the surface's.
                if path in _PUBLIC_KNOWN_METHODS:
                    allowed = _PUBLIC_KNOWN_METHODS[path]
                    if method not in allowed:
                        app.rate_check("public_probe",
                                       ip=self._client_ip())
                        raise _err(
                            405, "method_not_allowed",
                            "Method not allowed on this path.",
                            headers={"Allow": ", ".join(allowed)})
                    if path in _STATIC:
                        surface = "public_shell"
                    elif path in _PUBLIC_DOCS or \
                            path == "/api/v1/board":
                        surface = "public_board_docs"
                    elif path in ("/health", "/api/v1/health"):
                        surface = "public_health"
                    else:  # /api/v1/setup/status, isolated (L3)
                        surface = "setup_status"
                    app.rate_check(surface, ip=self._client_ip())
                # Fuzz round 43 (Task 604): query parameters on
                # API routes that take none were silently ignored
                # (?status=dead on jobs, ?enabled=true on
                # webhooks, ?next= on login, ?bogus= on health/
                # me/quota/backup/reports) -- the caller believed
                # a filter/option ran that never did. Empty query
                # segments (&&, trailing &) were dropped too.
                # Only the routes that really read query
                # parameters keep them; their own unknown-key
                # checks still run downstream.
                if parts[:2] == ["api", "v1"] and split.query:
                    _rest_q = parts[2:]
                    _query_route = (
                        (method == "GET" and (
                            _rest_q == ["events"]
                            or _rest_q == ["api-keys"]
                            or _rest_q == ["audit"]
                            or _rest_q == ["files"]
                            or (len(_rest_q) == 3
                                and _rest_q[0] == "tables"
                                and _rest_q[2] == "rows")
                            or (len(_rest_q) == 4
                                and _rest_q[0] == "tables"
                                and _rest_q[2]
                                == "reference-options")))
                        or (method == "POST"
                            and _rest_q == ["files"])
                        or (method == "DELETE"
                            and len(_rest_q) == 4
                            and _rest_q[0] == "tables"
                            and _rest_q[2] == "rows"))
                    if not _query_route or "" in \
                            split.query.split("&"):
                        raise _err(
                            400, "validation",
                            "Is route par query parameter "
                            "nahi chalta.")
                # Fuzz round 45 (Task 628): semantic request
                # headers were silently ignored on API routes --
                # Content-Encoding: gzip/br with a plain body was
                # accepted and parsed as-is (a proxy/WAF that
                # decompresses disagrees on the same bytes),
                # X-HTTP-Method-Override: DELETE on a POST still
                # inserted, X-Original-URL/X-Rewrite-URL were
                # dropped, and conditional headers on mutating
                # routes (If-Match/If-Unmodified-Since with a
                # stale value) still mutated/deleted -- the
                # caller's precondition never ran. Refuse the
                # shapes instead of ignoring them; identity
                # encoding and GET/HEAD conditionals (board/doc
                # ETag revalidation) keep working.
                if parts[:2] == ["api", "v1"]:
                    _enc = self.headers.get_all(
                        "Content-Encoding") or []
                    if _enc:
                        _tokens = [t.strip().lower()
                                   for v in _enc
                                   for t in v.split(",")]
                        if _tokens != ["identity"]:
                            raise _err(
                                415, "bad_content_type",
                                "Content-Encoding nahi chalta; "
                                "body seedha bhejo.")
                    for _name in ("X-HTTP-Method-Override",
                                  "X-Method-Override",
                                  "X-HTTP-Method",
                                  "X-Original-URL",
                                  "X-Rewrite-URL"):
                        if self.headers.get_all(_name):
                            raise _err(
                                400, "bad_request",
                                f"{_name} header nahi chalta.")
                    if mutating:
                        for _name in ("If-Match", "If-None-Match",
                                      "If-Modified-Since",
                                      "If-Unmodified-Since",
                                      "If-Range"):
                            if self.headers.get_all(_name):
                                raise _err(
                                    400, "bad_request",
                                    "Conditional header "
                                    f"{_name} is route par "
                                    "nahi chalta.")
                    # Fuzz round 46 (Task 640): preference /
                    # idempotency / range / alternate-credential
                    # headers were silently ignored too --
                    # Prefer: tx=rollback still landed the row,
                    # the same Idempotency-Key inserted twice,
                    # Range got a full 200, and a junk X-Api-Key
                    # beside a valid session still wrote (only
                    # Authorization: Bearer is honoured). Refuse
                    # the shapes instead of ignoring them.
                    for _name in ("Prefer", "Range",
                                  "X-Api-Key", "Api-Key",
                                  "X-Auth-Token"):
                        if self.headers.get_all(_name):
                            raise _err(
                                400, "bad_request",
                                f"{_name} header nahi chalta.")
                    if mutating and self.headers.get_all(
                            "Idempotency-Key"):
                        raise _err(
                            400, "bad_request",
                            "Idempotency-Key header nahi chalta.")
                    # Fuzz round 47 (Task 652): integrity /
                    # precondition / protocol-negotiation
                    # headers were silently ignored too -- a
                    # wrong Content-Digest still landed the
                    # row (caller believed the body was
                    # verified), WebDAV If/Lock-Token/
                    # Destination preconditions never ran,
                    # Upgrade/TE/Trailer negotiated nothing,
                    # and Expect: banana was accepted (only
                    # 100-continue means anything here).
                    # Authorization beside a session was
                    # refused on _actor routes but ignored on
                    # session-only routes (auth/me, api-keys
                    # answered 200) -- keys work on table
                    # routes only, everywhere else refuse.
                    for _name in ("Content-Digest",
                                  "Repr-Digest", "Digest",
                                  "Content-MD5",
                                  "Want-Content-Digest",
                                  "Want-Repr-Digest",
                                  "If", "Lock-Token",
                                  "Destination", "Depth",
                                  "Overwrite", "Timeout",
                                  "Upgrade", "TE", "Trailer"):
                        if self.headers.get_all(_name):
                            raise _err(
                                400, "bad_request",
                                f"{_name} header nahi chalta.")
                    _expect = self.headers.get_all("Expect") or []
                    if _expect and [v.strip().lower()
                                     for v in _expect] != \
                            ["100-continue"]:
                        raise _err(
                            400, "bad_request",
                            "Expect header nahi chalta; sirf "
                            "100-continue chalta hai.")
                    if self.headers.get("Authorization") \
                            is not None and not (
                                len(parts) >= 3
                                and parts[2] == "tables"):
                        self._charge_auth_failure()
                        raise _err(
                            403, "api_key_not_allowed_here",
                            "API keys work on table routes "
                            "only; login session chahiye "
                            "yahan.")
                # Audit35 auth-L1: the fuzz48/49 refusal
                # (fuzz50 joined it at merge v118;
                # fuzz51 joined it in Task 700;
                # fuzz52 joins it in Task 712)
                # below used to sit inside the /api/v1
                # dispatch, so GET /health and the static
                # shell returned 200 with the same headers
                # silently ignored -- admin /health served
                # full detail under a Signature header the
                # caller believed was checked. The refusal
                # now runs above the static/health/public
                # dispatch, so a refused header is 400 on
                # every route (an unknown path with one is
                # 400 too; a plain unknown path stays 404,
                # and OPTIONS / wrong-method refusals above
                # keep their 405 -- no route answers 200
                # ignoring these headers). The refused set
                # is fuzz48+49+50+51+52 plus the
                # Audit36/37 auth-L1 identity set
                # (Task 711) and the Audit38 auth-L1 set
                # (Task 723): normal browser
                # headers (Accept/-Encoding/-Language,
                # If-None-Match revalidation, SSE
                # Last-Event-ID) are not in it and keep
                # working on the shell and the API alike.
                # Fuzz round 48 (Task 664): version /
                # signature / representation-metadata /
                # negotiation / preflight headers were
                # silently ignored too -- X-API-Version:
                # 999 still got the v1 shape, a junk
                # Signature / Proxy-Authorization /
                # X-CSRFToken beside a session was never
                # checked (caller believed it was),
                # Content-Location/-Language/-Disposition
                # declared a representation that was not
                # stored, Accept-Datetime asked for a
                # past version and got the present, and
                # CORS-preflight / WebSocket-handshake
                # headers on a plain request negotiated
                # nothing. Underscore header names
                # (X_Api_Key) too: proxies/CGI layers
                # drop or hyphen-normalise them, so the
                # app and the layer in front disagree on
                # which credential/proof was sent.
                # Refuse the shapes instead of ignoring
                # them. Accept/-Encoding/-Language stay
                # advisory (browsers send them).
                for _name in ("X-API-Version",
                              "API-Version",
                              "Accept-Version",
                              "X-Version",
                              "Content-Version", "Version",
                              "Signature",
                              "Signature-Input",
                              "Proxy-Authorization",
                              "X-Authorization",
                              "X-CSRFToken",
                              "X-XSRF-Token",
                              "Content-Language",
                              "Content-Location",
                              "Content-Disposition",
                              "Accept-Datetime",
                              "Accept-Patch",
                              "Accept-Post",
                              "A-IM", "IM", "Delta-Base",
                              "Access-Control-Request-Method",
                              "Access-Control-Request-Headers",
                              "Sec-WebSocket-Key",
                              "Sec-WebSocket-Version",
                              "Sec-WebSocket-Protocol",
                              "Sec-WebSocket-Extensions"):
                    if self.headers.get_all(_name):
                        raise _err(
                            400, "bad_request",
                            f"{_name} header nahi chalta.")
                for _name in self.headers.keys():
                    if "_" in _name:
                        raise _err(
                            400, "bad_request",
                            "Underscore wala header naam "
                            "nahi chalta; hyphen use karo.")
                # Fuzz round 49 (Task 676): dry-run /
                # tenant-scope / identity-assertion /
                # alternate-token / field-filter /
                # transfer-semantic headers were
                # silently ignored too -- X-Dry-Run:
                # true still landed the row (caller
                # believed nothing was written),
                # X-Tenant-Id scoped nothing, a junk
                # X-Remote-User / X-On-Behalf-Of /
                # X-User-Role identity claim was
                # dropped, apikey / X-Access-Token /
                # DPoP / X-Signature beside a session
                # was never checked, X-Filter /
                # X-Limit / X-Fields / X-Format
                # filtered/paginated/shaped nothing,
                # and Content-Transfer-Encoding:
                # base64 on a plain body was parsed
                # as-is (a gateway that decodes
                # disagrees on the same bytes) while
                # Early-Data marked a replayable
                # 0-RTT write. Refuse the shapes
                # instead of ignoring them.
                for _name in ("X-Dry-Run", "Dry-Run",
                              "X-Validate-Only",
                              "X-Test-Mode", "X-Sandbox",
                              "X-Tenant-Id", "X-Tenant",
                              "X-Workspace-Id",
                              "X-Org-Id", "X-Project-Id",
                              "X-App-Id",
                              "X-Application-Id",
                              "X-Remote-User",
                              "X-Auth-Request-User",
                              "X-Authenticated-User",
                              "X-On-Behalf-Of",
                              "On-Behalf-Of",
                              "X-Impersonate-User",
                              "X-User-Role", "X-Role",
                              "apikey", "X-Access-Token",
                              "X-Session-Token",
                              "X-Api-Token", "DPoP",
                              "X-Signature",
                              "X-Hub-Signature-256",
                              "X-Filter", "X-Sort",
                              "X-Limit", "X-Offset",
                              "X-Cursor", "X-Fields",
                              "Field-Mask", "X-Format",
                              "Content-Transfer-Encoding",
                              "MIME-Version", "Early-Data",
                              "X-Early-Data", "Cookie2",
                              "Set-Cookie"):
                    if self.headers.get_all(_name):
                        raise _err(
                            400, "bad_request",
                            f"{_name} header nahi chalta.")
                # Fuzz round 50 (Task 688): async-schedule /
                # retention-TTL / privacy-encrypt /
                # callback-notify / concurrency-lock /
                # audit-reason-consistency / force-bypass
                # headers were silently ignored too --
                # X-Async / X-Run-At still landed the row
                # immediately (caller believed it was
                # deferred), X-TTL / X-Auto-Delete never
                # expired anything, X-Encrypt / X-Redact
                # stored the plain value, X-Callback-Url
                # was never called, X-Expected-Version
                # checked nothing, X-Audit-Reason was
                # recorded nowhere, X-Consistency /
                # X-Region pinned nothing, and
                # X-Soft-Delete / X-Skip-Validation /
                # X-Force changed no semantics. Refuse
                # the shapes instead of ignoring them.
                # Cache-Control / Pragma / Priority /
                # X-Timezone / X-Locale stay advisory
                # (browsers and proxies send them).
                for _name in ("X-Async", "X-Background",
                              "X-Queue", "X-Delay",
                              "X-Schedule", "X-Run-At",
                              "X-Process-At",
                              "X-TTL", "X-Expires",
                              "X-Retention", "X-Auto-Delete",
                              "X-Expire-After",
                              "X-Encrypt", "X-Encrypted",
                              "X-Privacy", "X-Redact",
                              "X-Anonymize", "X-Private",
                              "X-Notify", "X-Webhook-Url",
                              "X-Callback-Url", "X-Callback",
                              "X-Notify-Url",
                              "X-Lock", "X-If-Version",
                              "X-Expected-Version",
                              "X-Row-Version",
                              "X-Optimistic-Lock",
                              "X-Reason", "X-Audit-Reason",
                              "X-Change-Reason", "X-Comment",
                              "X-Note", "X-Consistency",
                              "X-Read-Concern",
                              "X-Write-Concern",
                              "X-Transaction-Id", "X-Atomic",
                              "X-Region",
                              "X-Force", "X-Force-Delete",
                              "X-Soft-Delete",
                              "X-Hard-Delete", "X-Confirm",
                              "X-Skip-Validation", "X-Bypass",
                              "X-Admin-Override", "X-Sudo"):
                    if self.headers.get_all(_name):
                        raise _err(
                            400, "bad_request",
                            f"{_name} header nahi chalta.")
                # Fuzz round 51 (Task 700): search-page /
                # ownership / priority-SLA / workflow-
                # approval / plan-quota / feature-flag /
                # cache-semantic headers were silently
                # ignored too -- X-Search / X-Page
                # searched and paged nothing, X-Owner /
                # X-Created-By assigned nobody (the row
                # still belongs to the session user),
                # X-Priority / X-Deadline queued and
                # escalated nothing, X-Approval /
                # X-State approved and transitioned
                # nothing, X-Plan / X-Quota raised no
                # limit, X-Feature-Flag / X-Variant
                # enabled no variant, and X-No-Cache /
                # X-Refresh revalidated nothing (plain
                # Cache-Control stays advisory; the
                # X- spelling claims semantics this
                # server does not run). Refuse the
                # shapes instead of ignoring them.
                for _name in ("X-Search", "X-Query",
                              "X-Keyword", "X-Full-Text",
                              "X-Match", "X-Contains",
                              "X-Page", "X-Per-Page",
                              "X-Page-Size",
                              "X-Owner", "X-Owner-Id",
                              "X-Assignee", "X-Created-By",
                              "X-Updated-By", "X-Actor",
                              "X-Actor-Id",
                              "X-Priority", "X-Urgency",
                              "X-SLA", "X-Deadline",
                              "X-Due-Date", "X-Escalate",
                              "X-Approval", "X-Approved-By",
                              "X-Workflow", "X-State",
                              "X-Status", "X-Stage",
                              "X-Transition",
                              "X-Plan", "X-Quota",
                              "X-Rate-Limit", "X-Usage",
                              "X-Billing", "X-Entitlement",
                              "X-Feature", "X-Feature-Flag",
                              "X-Flag", "X-Experiment",
                              "X-Variant", "X-Bucket",
                              "X-Cache", "X-Cache-Control",
                              "X-No-Cache", "X-Refresh",
                              "X-Revalidate", "X-Stale"):
                    if self.headers.get_all(_name):
                        raise _err(
                            400, "bad_request",
                            f"{_name} header nahi chalta.")
                # Audit37 auth L1 (+ still-open Audit36
                # auth L1, Task 711): the next-next
                # proxy/IdP/mTLS identity-assertion
                # headers were silently ignored --
                # Authentik / Authelia / oauth2-proxy /
                # Keycloak gatekeeper / Pomerium / ALB /
                # GCP IAP / Azure EasyAuth / Cloudflare
                # service tokens / Envoy XFCC and the
                # generic X-User / X-Roles / X-Groups /
                # X-Jwt / X-Session-Id / X-Otp spellings
                # asserted a user, role, tenant or token
                # this server never checked (admin-me
                # answered 200 role=admin; no bypass --
                # anon stayed 401, member 403). Same
                # caller-belief ambiguity as fuzz49.
                # X-Actor / X-Actor-Id already refuse in
                # the fuzz51 tuple above; X-Auth-Token /
                # Api-Key refused only inside /api/v1
                # (fuzz46) and join the hoisted block
                # here so every route refuses. The
                # dashboard sends X-CSRF-Token, never
                # X-Csrf / X-Xsrf. Accept / -Encoding /
                # -Language, forwarding (X-Forwarded-For
                # / -Proto, Forwarded), tracing
                # (Traceparent / X-Request-Id) and SSE
                # Last-Event-ID stay advisory / held.
                for _name in ("X-Authentik-Username", "X-Authentik-Email",
                              "X-Authentik-Groups", "X-Authentik-Uid",
                              "Remote-Groups", "Remote-Email",
                              "Remote-Name", "X-Forwarded-Groups",
                              "X-Forwarded-Preferred-Username",
                              "X-Auth-Request-Groups",
                              "X-Auth-Request-Access-Token",
                              "X-Auth-Request-Redirect", "X-Auth-Subject",
                              "X-Auth-Userid", "X-Auth-Username",
                              "X-Auth-Email", "X-Auth-Roles",
                              "X-Auth-Groups", "X-Pomerium-Claim-Email",
                              "X-Pomerium-Jwt-Assertion",
                              "X-Amzn-Oidc-Accesstoken",
                              "X-Goog-Iap-Jwt-Assertion",
                              "X-Goog-Authenticated-User-Id",
                              "X-MS-Client-Principal",
                              "X-MS-Client-Principal-Id",
                              "X-MS-Client-Principal-Name",
                              "X-MS-Token-Aad-Id-Token",
                              "Cf-Access-Client-Id",
                              "Cf-Access-Client-Secret",
                              "X-Forwarded-Tls-Client-Cert",
                              "X-Forwarded-Client-Cert",
                              "X-SSL-Client-S-DN", "X-SSL-Client-I-DN",
                              "X-Client-Certificate", "Ssl-Client-Verify",
                              "X-Spiffe-Id", "X-Client-DN",
                              "X-Cert-Subject", "X-User", "X-Username",
                              "X-User-Email", "X-Email", "X-Uid",
                              "X-User-Uuid", "X-Subject", "X-Sub",
                              "X-Principal", "X-Principal-Id", "X-Identity",
                              "X-Real-User", "X-Original-User",
                              "X-Effective-User", "X-Proxy-User",
                              "X-Behalf-Of", "X-Impersonated-User",
                              "X-Switch-User", "X-Login-As", "X-View-As",
                              "X-Delegated", "X-Acting-User", "X-Acting-As",
                              "X-Roles", "X-User-Roles", "X-Groups",
                              "X-Group", "X-Permissions", "X-Scope",
                              "X-Scopes", "X-Is-Staff", "X-Is-Superuser",
                              "X-Superuser", "X-Staff", "X-Admin-User",
                              "X-Privilege", "X-Access-Level",
                              "X-Clearance", "X-Is-Verified", "X-Verified",
                              "X-Authenticated", "X-Auth-Verified",
                              "X-Trusted", "X-Internal",
                              "X-Internal-Request", "X-Tenant-Name",
                              "X-Tenant-Code", "X-Organization-Id",
                              "X-Organisation-Id", "X-Org", "X-Workspace",
                              "X-Account-Id", "X-Customer-Id",
                              "X-Company-Id", "X-Team-Id", "X-Project",
                              "X-Namespace", "X-Schema", "X-Database",
                              "X-Shop-Id", "X-Store-Id", "X-Auth",
                              "X-Auth-Token", "X-Jwt", "X-Bearer",
                              "X-Bearer-Token", "X-Refresh-Token",
                              "X-Id-Token", "X-Oidc-Token", "X-Sso-Token",
                              "Api-Key", "X-Key", "X-Secret",
                              "X-Shared-Secret", "X-Service-Token",
                              "X-Internal-Token", "X-Session",
                              "X-Session-Id", "X-Cookie", "X-Login",
                              "X-Csrf", "X-Xsrf", "X-Otp", "X-Mfa-Code",
                              "X-Step-Up", "X-Stepup", "Remote-User",
                              "X-User-Id", "X-Forwarded-User",
                              "X-Forwarded-Email", "X-Auth-User",
                              "X-Auth-Request-Email",
                              "Cf-Access-Jwt-Assertion",
                              "Cf-Access-Authenticated-User-Email",
                              "X-Amzn-Oidc-Identity", "X-Amzn-Oidc-Data",
                              "X-Goog-Authenticated-User-Email",
                              "X-SSL-Client-Verify", "X-SSL-Client-DN",
                              "X-Client-Cert", "Client-Cert", "X-DPoP",
                              "X-Client-Id", "X-Admin", "X-Is-Admin",
                              "X-Impersonate", "X-Act-As",
                              "X-Delegated-User"):
                    if self.headers.get_all(_name):
                        raise _err(
                            400, "bad_request",
                            f"{_name} header nahi chalta.")
                # Audit38 auth L1 (Task 723): the
                # next-next-next identity-assertion
                # headers were silently ignored too --
                # Kong/Tyk/Apigee/Gravitee/Zuplo
                # consumer identity, Tailscale/NetBird/
                # ZeroTier, Shibboleth/SAML/CAS/OIDC,
                # Clerk/Auth0/Firebase/Supabase/WorkOS/
                # Stytch/Cognito, Vault/Consul/Nomad/
                # k8s/service-mesh, the bare token
                # carriers (Authentication, Auth, Token,
                # Bearer, Access-Token, X-Password,
                # X-Totp-Code, X-Passkey class) and the
                # generic X-User-Name / X-Employee-Id /
                # X-Role-Id / X-Permission /
                # X-Authorities / X-Claims /
                # X-Forwarded-Username/Roles/Subject /
                # X-Admin-Token / X-Master-Key /
                # X-Service-Account spellings asserted a
                # user, role or token this server never
                # checked (admin-me and admin /health
                # answered 200; no bypass -- anon stayed
                # 401, member 403). X-Device-Id already
                # refuses in the fuzz52 tuple below and
                # is repeated here so the Audit38 set
                # stays whole. The dashboard sends
                # X-CSRF-Token, never the bare
                # Csrf-Token; Accept, X-Request-Id,
                # Traceparent, X-Forwarded-For and the
                # advisory/tracing/client-hints/SSE
                # held classes stay passing.
                for _name in ("X-Consumer-Id", "X-Consumer-Username",
                              "X-Consumer-Custom-Id",
                              "X-Credential-Identifier",
                              "X-Authenticated-Scope", "X-Tyk-Api-Key",
                              "X-Apigee-User", "X-Gravitee-User",
                              "X-Zuplo-User", "Tailscale-User-Login",
                              "Tailscale-User-Name",
                              "Tailscale-User-Profile-Pic",
                              "X-Tailscale-User", "X-Netbird-User",
                              "X-Zerotier-Identity",
                              "Shib-Identity-Provider",
                              "Shib-Session-Id", "X-Shib-Identity",
                              "Eppn", "Persistent-Id",
                              "X-Saml-Assertion", "X-Saml-Subject",
                              "X-Cas-User", "X-Oidc-Claim-Sub",
                              "X-Oidc-Claim-Email", "Oidc-Claim-Sub",
                              "X-Clerk-User-Id", "X-Clerk-Session-Id",
                              "X-Auth0-User", "X-Firebase-Uid",
                              "X-Supabase-User", "X-Workos-User",
                              "X-Stytch-User", "X-Cognito-Identity-Id",
                              "X-Amz-Security-Token",
                              "X-Amz-Identity-Id", "X-Vault-Token",
                              "X-Vault-Namespace", "X-Consul-Token",
                              "X-Nomad-Token",
                              "X-Kubernetes-Service-Account",
                              "L5d-Client-Id", "X-Envoy-Peer-Metadata",
                              "X-Istio-Identity", "X-Spiffe-Svid",
                              "X-Svid", "Authentication",
                              "Authorisation", "Auth", "Token",
                              "Bearer", "Access-Token", "Id-Token",
                              "Refresh-Token", "Session-Token",
                              "Csrf-Token", "X-Basic-Auth",
                              "X-Password", "X-Pin", "X-Passcode",
                              "X-One-Time-Code", "X-Verification-Code",
                              "X-Recovery-Code", "X-Backup-Code",
                              "X-Totp", "X-Totp-Code", "X-Webauthn",
                              "X-Passkey", "X-Biometric", "X-User-Name",
                              "X-Display-Name", "X-Full-Name",
                              "X-First-Name", "X-Last-Name", "X-Phone",
                              "X-Mobile", "X-Employee-Id", "X-Staff-Id",
                              "X-Member-Id", "X-Member", "X-Customer",
                              "X-Tenant-Email", "X-Role-Id",
                              "X-Role-Name", "X-Permission",
                              "X-Authorities", "X-Claims",
                              "X-Claim-Sub", "X-Claim-Email",
                              "X-Department", "X-Branch-Id", "X-Shop",
                              "X-Store", "X-Business-Id", "X-Seller-Id",
                              "X-Vendor-Id", "X-Device-Id",
                              "X-Fingerprint", "X-Trusted-User",
                              "X-Verified-User", "X-Logged-In",
                              "X-Is-Authenticated", "X-Auth-Type",
                              "X-Auth-Method", "X-Login-Email",
                              "X-Login-Id", "X-Account",
                              "X-Account-Email", "X-Profile-Id",
                              "X-Person-Id", "X-Contact-Id",
                              "X-External-Id", "X-Remote-Email-Address",
                              "X-Authenticated-Email",
                              "X-Forwarded-Preferred-User",
                              "X-Forwarded-Username",
                              "X-Forwarded-Roles",
                              "X-Forwarded-Subject",
                              "X-Proxy-Remote-User",
                              "X-Original-Remote-User", "X-Behalf",
                              "X-Delegation", "X-Grant", "X-Consent",
                              "X-Admin-Token", "X-Root", "X-Is-Root",
                              "X-Owner-Token", "X-Master-Key",
                              "X-Service-Account", "X-Service-Identity",
                              "X-Workload-Identity", "X-Machine-Id",
                              "X-Host-Id"):
                    if self.headers.get_all(_name):
                        raise _err(
                            400, "bad_request",
                            f"{_name} header nahi chalta.")
                # Fuzz round 52 (Task 712): visibility-
                # share / money-payment / geo-device /
                # import-export / tags-labels / notify-
                # channel / attribution-source headers
                # were silently ignored too --
                # X-Visibility / X-Share-With shared
                # nothing (the row stayed private to
                # its owner), X-Amount / X-Payment
                # charged and invoiced nothing,
                # X-Latitude / X-Device-Id located and
                # identified nothing, X-Export /
                # X-Snapshot exported and snapshotted
                # nothing, X-Tags / X-Category tagged
                # nothing, X-Channel / X-Email-To sent
                # nothing, and X-Source / X-Campaign
                # attributed nothing. Refuse the
                # shapes instead of ignoring them.
                for _name in ("X-Visibility", "X-Public",
                              "X-Share", "X-Share-With",
                              "X-Shared-With",
                              "X-Permissions", "X-Acl",
                              "X-Amount", "X-Currency",
                              "X-Payment",
                              "X-Payment-Method",
                              "X-Invoice", "X-Price",
                              "X-Total",
                              "X-Latitude", "X-Longitude",
                              "X-Location", "X-Geo",
                              "X-Device", "X-Device-Id",
                              "X-Device-Type",
                              "X-Export",
                              "X-Export-Format",
                              "X-Import", "X-Import-Mode",
                              "X-Snapshot", "X-Archive",
                              "X-Backup",
                              "X-Tags", "X-Tag",
                              "X-Labels", "X-Label",
                              "X-Category", "X-Group",
                              "X-Folder",
                              "X-Channel", "X-Email-To",
                              "X-Sms-To", "X-Push",
                              "X-Recipient",
                              "X-Recipients", "X-Alert",
                              "X-Source", "X-Campaign",
                              "X-Referrer", "X-Utm-Source",
                              "X-Utm-Campaign",
                              "X-Attribution",
                              "X-Tracking"):
                    if self.headers.get_all(_name):
                        raise _err(
                            400, "bad_request",
                            f"{_name} header nahi chalta.")
                # Fuzz round 53 (Task 724): translation /
                # print-render / clone-merge / pin-
                # favourite / reaction-rating / relation-
                # link / order-position headers were
                # silently ignored too -- X-Language /
                # X-Translate translated nothing,
                # X-Print / X-Pdf printed and rendered
                # nothing, X-Clone / X-Merge duplicated
                # and merged nothing, X-Pin / X-Favorite
                # pinned and favourited nothing,
                # X-Reaction / X-Rating reacted and
                # rated nothing, X-Parent / X-Link
                # linked nothing, and X-Order /
                # X-Position reordered nothing. Refuse
                # the shapes instead of ignoring them.
                for _name in ("X-Language", "X-Translate",
                              "X-Translation",
                              "X-Target-Language",
                              "X-Source-Language",
                              "X-Language-Code", "X-Dialect",
                              "X-Print", "X-Print-Format",
                              "X-Pdf", "X-Render",
                              "X-Render-Mode", "X-Template",
                              "X-Layout",
                              "X-Duplicate", "X-Clone",
                              "X-Copy-From", "X-Merge",
                              "X-Merge-With", "X-Split",
                              "X-Move-To",
                              "X-Pin", "X-Pinned", "X-Star",
                              "X-Starred", "X-Favorite",
                              "X-Favourite", "X-Bookmark",
                              "X-Reaction", "X-Like",
                              "X-Vote", "X-Rating",
                              "X-Review", "X-Feedback",
                              "X-Reply",
                              "X-Parent", "X-Parent-Id",
                              "X-Related", "X-Related-To",
                              "X-Link", "X-Linked-To",
                              "X-Reference",
                              "X-Order", "X-Position",
                              "X-Sequence", "X-Rank",
                              "X-Sort-Order",
                              "X-Display-Order", "X-Index"):
                    if self.headers.get_all(_name):
                        raise _err(
                            400, "bad_request",
                            f"{_name} header nahi chalta.")
                if method in ("GET", "HEAD") and path in _STATIC:
                    filename, ctype = _STATIC[path]
                    data = (DASHBOARD_DIR / filename).read_bytes()
                    return self._send(200, data, ctype, started,
                                      head_only=head_only)
                if method in ("GET", "HEAD") and path in _PUBLIC_DOCS:
                    data = app.public_doc(_PUBLIC_DOCS[path])
                    if data is None:
                        raise _err(503, "public_doc_unavailable",
                                   "Public document is stale or "
                                   "unavailable — numbers are not "
                                   "shown rather than wrong ones.",
                                   "Ye public kagaz purana ya uplabdh "
                                   "nahi hai — galat number nahi "
                                   "dikhaya jayega.",
                                   "ये public काग़ज़ पुराना या उपलब्ध "
                                   "नहीं है — ग़लत नंबर नहीं दिखाया "
                                   "जाएगा।")
                    # Audit4 L4/L7: strong content-hash ETag +
                    # If-None-Match 304, and the markdown is an
                    # attachment under its fixed allowlisted filename
                    # (never a user-supplied name), not inline content
                    # a browser might sniff/render in this origin.
                    # Cache-Control stays no-store deliberately (the
                    # SECURITY_HEADERS default, restated here): these
                    # docs are the live honesty proof, so no shared or
                    # browser cache may keep serving a stale copy --
                    # the ETag only saves re-sending bytes on an
                    # explicit revalidation, it grants no storage.
                    etag = _public_doc_etag(data)
                    disposition = (
                        'attachment; filename="'
                        + _PUBLIC_DOCS[path] + '"')
                    if _if_none_match_matches(
                            self.headers.get_all("If-None-Match"),
                            etag):
                        # 304 carries no body; Content-Length, when
                        # sent, must be the would-be 200 length
                        # (RFC 9110), so state it explicitly.
                        return self._send(
                            304, b"", "text/markdown; charset=utf-8",
                            started,
                            {"ETag": etag,
                             "Cache-Control": "no-store",
                             "Content-Disposition": disposition,
                             "Content-Length": str(len(data))},
                            head_only=True)
                    return self._send(
                        200, data, "text/markdown; charset=utf-8",
                        started,
                        {"ETag": etag,
                         "Cache-Control": "no-store",
                         "Content-Disposition": disposition},
                        head_only=head_only)
                if method in ("GET", "HEAD") and path in ("/health",
                                                          "/api/v1/health"):
                    # Audit2 Low 13: unauthenticated health is a bare
                    # liveness answer. Version/uptime/bind/jobs/audit/
                    # disk detail is admin-only. needs_setup lives on
                    # /api/v1/setup/status (the setup flow's own route).
                    health = {"status": "ok", "service": "gharbase"}
                    token = self._session_token()
                    user = (app.auth.validate_session(token)
                            if token else None)
                    if user is not None and user["role"] == "admin":
                        # Audit20 auth L1: admin health detail is a
                        # plain read too; _ok revalidates before
                        # disclosing it.
                        self._read_identity = {
                            "user_id": user["id"], "role": user["role"],
                            "admin": True, "token": token,
                            "key_id": None}
                        health.update({
                            "version": __version__,
                            "uptime_seconds": app.uptime_seconds,
                            "bind": ("loopback"
                                     if is_loopback_host(cfg.host)
                                     else "public"),
                            "trusted_proxy": app.trusted_proxy,
                            "needs_setup":
                                app.auth.needs_first_admin_setup(),
                            "jobs_registered": app.jobs.registered_names(),
                            "jobs": app.jobs.counts(),
                            "jobs_recovered": app.jobs.recovery_report(),
                            "jobs_zombie_threads": app.jobs.zombie_count(),
                            "hooks_registered": app.hooks.registered_names(),
                            "hooks": app.hooks.stats(),
                            "audit_events": app.audit.count(),
                            "webhooks": app.webhooks.counts(),
                            "disk_low": app.disk_low(),
                        })
                    return self._ok(200, health, started)
                if method in ("GET", "HEAD") and path == "/api/v1/board":
                    # Generated from the hash-chained public files;
                    # cached on source mtime/size (Audit2 M15), any
                    # source change rebuilds + re-verifies. Unavailable
                    # (nulls + reason) if missing/corrupt — never invented.
                    return self._ok(200, app.board(), started)
                if path == "/api/v1/setup/status":
                    # GET only (405 + Allow above for anything else);
                    # its own setup_status bucket (Audit4 L3), already
                    # charged in the known-public gate.
                    return self._ok(200, {
                        "needs_setup": app.auth.needs_first_admin_setup()},
                        started)

                if parts[:2] != ["api", "v1"]:
                    # Audit4 L5: non-allowlisted probing (including
                    # /public/<anything-else>) spends the probing
                    # budget instead of being an unrated 404 oracle.
                    app.rate_check("public_probe", ip=self._client_ip())
                    raise _err(404, "not_found", "Route not found.",
                               "Ye rasta nahi mila.")
                rest = parts[2:]

                # Audit22 auth M3: restore fence. While a
                # restore-from-upload is staging, mutating routes
                # refuse typed 503 before any body/auth work --
                # the swap would silently discard an acknowledged
                # write. Reads (GET/HEAD) and eviction routes
                # stay exempt at dispatch: eviction must never
                # queue behind a restore (Audit21 M1). Audit23
                # auth M1: the revertable eviction acts
                # (change-password, MFA disable, deactivate,
                # reset-mfa) then refuse typed at act time
                # inside _write_lock unless they target the
                # restoring admin (whose eviction aborts the
                # swap); logout/logout-all always land. The
                # write-lock fence + actor-guard checks below
                # close the slow-body race for requests that
                # passed this gate before the fence rose, and
                # login/MFA-login check the fence explicitly
                # (Audit23 auth M2: they take neither lock).
                _eviction_route = rest in (
                    ["auth", "logout"], ["auth", "logout-all"],
                    ["auth", "change-password"],
                    ["auth", "mfa", "disable"]) or (
                    len(rest) == 4 and rest[:2] == ["auth", "users"]
                    and rest[3] in ("deactivate", "reset-mfa"))
                if method in ("GET", "HEAD") or _eviction_route:
                    app._write_lock.set_exempt(True)
                elif mutating and app._write_lock.fence_active:
                    raise restore_in_progress_error()

                # ---- setup / auth (no session yet: Origin check only) ----
                if rest == ["setup"] and method == "POST":
                    self._check_origin_rated(
                        "user.create",
                        cross_site_signals=True)  # Audit38 L2
                    body = self._read_json()
                    # Audit2 Low 5: junk setup POSTs must not burn the
                    # signup budget and lock the owner out for an hour.
                    # Spend it only when the real token is presented
                    # (still before the scrypt hash).
                    _token_ok = app.auth.setup_token_valid(
                        body.get("setup_token", ""))
                    # Audit12 L1: a valid token + weak password (or
                    # malformed email) must not burn the 5/hour signup
                    # bucket -- five typos locked setup past the
                    # token's own 1h TTL. Policy is judged first
                    # (only for the real token, so junk gets no
                    # oracle); a policy refusal spends the junk
                    # bucket instead, and create_first_admin below
                    # still raises the proper error/audit path with
                    # no scrypt burned.
                    if _token_ok:
                        _refuse_unknown_keys(
                            body,
                            {"email", "password", "setup_token"},
                            "Setup")
                    _policy_ok = _token_ok and not \
                        app.auth.first_admin_setup_problems(
                            body.get("email", ""),
                            body.get("password", ""))
                    if _policy_ok:
                        app.rate_check("signup", ip=self._client_ip())
                    else:
                        # Audit6 M2: unauthenticated junk is rated on
                        # its own bucket before any audit row is
                        # written; the owner's valid-token budget
                        # ("signup") is untouched.
                        app.rate_check("setup_junk",
                                       ip=self._client_ip())
                    try:
                        with app._write_lock:
                            user = app.auth.create_first_admin(
                                body.get("email", ""), body.get("password", ""),
                                body.get("setup_token", ""))
                            token = app.auth.create_session(
                                user["id"], ip=self._client_ip(),
                                user_agent=self.headers.get("User-Agent", ""))
                    except Exception:
                        # Audit6 M2: post-setup junk (setup already
                        # complete, token invalid) is not audited at
                        # full fidelity -- it would only dilute the
                        # real setup events. Pre-setup failures and
                        # valid-token failures still audit.
                        if _token_ok or \
                                app.auth.needs_first_admin_setup():
                            # Audit9 L7: anonymous actor + label
                            # fingerprint, capped like other denied
                            # appends -- never the supplied email.
                            self._audit_denied_capped(
                                "anonymous",
                                "user.create", "failure",
                                details={"via": "setup",
                                         **self._account_fp(
                                             body.get("email", ""))})
                        raise
                    app.audit_event(user["email"], "user.create", "success",
                                    target=f"user:{user['id']}",
                                    details={"via": "setup", "role": "admin"})
                    app.audit_event(user["email"], "auth.login", "success",
                                    details={"via": "setup"})
                    ttl = app.auth.config.admin_session_ttl_seconds
                    return self._login_response(started, user, token, ttl,
                                                status=201)
                if rest == ["auth", "login"] and method == "POST":
                    self._check_origin_rated(
                        "auth.login",
                        cross_site_signals=True)  # Audit38 L2
                    body = self._read_json()
                    # Fuzz round 41: {"remember_me": true} was
                    # discarded -- no such session exists.
                    _refuse_unknown_keys(
                        body, {"email", "password"}, "Login")
                    # Audit23 auth M2: login takes neither the
                    # write lock nor an actor guard, so a
                    # slow-body login that passed dispatch before
                    # the fence rose minted a session against the
                    # pre-swap tree (throttle/audit discarded).
                    # Refuse typed at act time, and again after
                    # authenticate() if a restore started while
                    # the scrypt verify ran.
                    _login_generation = app._restore_generation
                    app._check_login_fence(_login_generation)
                    email = body.get("email", "")
                    # Audit9 L7: failure actor is "anonymous", never
                    # the attacker-supplied email; details carry only
                    # its fingerprint (see _account_fp).
                    fp_details = self._account_fp(email)
                    # Task 27: rate limit BEFORE authenticate() runs the
                    # scrypt verify. Audit2 M3: IP bucket only here --
                    # a per-account HTTP bucket let any attacker lock
                    # the victim out from everywhere. Account-level
                    # protection is auth's throttle (IP+account at 10,
                    # account-only at 30, honest backoff + probe).
                    try:
                        app.rate_check("login", ip=self._client_ip())
                    except ApiError:
                        # Audit7 M2: capped -- junk past the login
                        # bucket must not append one audit row each.
                        self._audit_denied_capped(
                            "anonymous", "auth.login", "denied",
                            details={"reason": "rate_limited",
                                     **fp_details})
                        raise
                    try:
                        result = app.auth.authenticate(
                            email, body.get("password", ""),
                            ip=self._client_ip(),
                            user_agent=self.headers.get("User-Agent", ""))
                    except ServerBusy:
                        # Audit9 L7: capped like every other
                        # unauthenticated failure append.
                        self._audit_denied_capped(
                            "anonymous", "auth.login", "denied",
                            details={"reason": "server_busy",
                                     **fp_details})
                        raise
                    except (InvalidCredentials, RateLimited):
                        # Audit9 L7: login failures were the last
                        # uncapped unauthenticated append -- one
                        # hash-chained row per guess. Now under the
                        # denied-audit cap (first failures per
                        # IP+action still record).
                        self._audit_denied_capped(
                            "anonymous", "auth.login", "failure",
                            details=fp_details)
                        raise
                    # Audit23 auth M2 (see above): a restore that
                    # started during authenticate() means this
                    # session/challenge belongs to the pre-swap
                    # tree -- refuse instead of acknowledging it.
                    app._check_login_fence(_login_generation)
                    if result.get("mfa_required"):
                        # Task 92: password correct, NO session yet.
                        # The challenge token is not a cookie and
                        # grants nothing except one second-step try
                        # window (attempt-capped, short-lived).
                        app.audit_event(
                            result["user"]["email"], "auth.login",
                            "challenge",
                            target=f"user:{result['user']['id']}",
                            details={"stage": "mfa_second_step"})
                        return self._ok(200, {
                            "mfa_required": True,
                            "challenge_token": result["challenge_token"],
                            "expires_at": result["expires_at"],
                            "message_hi": (
                                "Password सही है। अब authenticator app "
                                "का 6-अंक वाला code डालो।"),
                            "message_hinglish": (
                                "Password sahi hai. Ab authenticator "
                                "app ka 6-ank wala code dalo."),
                        }, started, {"Set-Cookie": clear_cookie_header(
                            secure=app.secure_cookies)})  # Audit3 L2
                    app.audit_event(result["user"]["email"], "auth.login",
                                    "success",
                                    target=f"user:{result['user']['id']}")
                    ttl = result["expires_at"] - time.time()
                    return self._login_response(
                        started, result["user"], result["session_token"], ttl)
                if rest == ["auth", "login", "mfa"] and method == "POST":
                    # Task 92 second step. No session yet: Origin check
                    # + mfa rate preset + per-challenge attempt cap.
                    # Audit12 M2: only a LIVE challenge spends the
                    # per-user "mfa" budget (keyed per user + IP-user,
                    # never a shared aggregate IP bucket); junk /
                    # expired / wrong-IP tokens spend the separate
                    # per-IP "mfa_junk" probing bucket, so a NAT-mate
                    # cannot lock a victim out of MFA completion with
                    # unauthenticated junk.
                    self._check_origin_rated(
                        "auth.mfa",
                        cross_site_signals=True)  # Audit38 L2
                    body = self._read_json()
                    _refuse_unknown_keys(
                        body, {"challenge_token", "code"}, "Login")
                    # Audit23 auth M2: same act-time fence as
                    # password login -- a slow-body MFA completion
                    # must not burn challenge attempts / mint a
                    # session against the pre-swap tree.
                    _login_generation = app._restore_generation
                    app._check_login_fence(_login_generation)
                    _mfa_uid = app.auth.mfa_challenge_user_id(
                        body.get("challenge_token", ""),
                        ip=self._client_ip())
                    try:
                        if _mfa_uid is not None:
                            app.rate_check("mfa", ip=self._client_ip(),
                                           user_id=_mfa_uid)
                        else:
                            app.rate_check("mfa_junk",
                                           ip=self._client_ip())
                    except ApiError:
                        self._audit_denied_capped(
                            "anonymous", "auth.mfa", "denied",
                            details={"reason": "rate_limited"})
                        raise
                    try:
                        result = app.auth.complete_mfa_login(
                            body.get("challenge_token", ""),
                            body.get("code", ""),
                            ip=self._client_ip(),
                            user_agent=self.headers.get("User-Agent", ""))
                    except InvalidMfaCode:
                        # Audit9 L7: capped (was one row per guess).
                        self._audit_denied_capped(
                            "anonymous", "auth.mfa", "failure")
                        raise
                    # Audit23 auth M2 (see above).
                    app._check_login_fence(_login_generation)
                    app.audit_event(
                        result["user"]["email"], "auth.login", "success",
                        target=f"user:{result['user']['id']}",
                        details={"mfa_method": result["mfa_method"]})
                    if result["mfa_method"] == "recovery":
                        app.audit_event(
                            result["user"]["email"],
                            "auth.mfa_recovery_used", "success",
                            target=f"user:{result['user']['id']}",
                            details={"note": "one recovery code spent; "
                                             "check remaining count"})
                    ttl = result["expires_at"] - time.time()
                    return self._login_response(
                        started, result["user"], result["session_token"], ttl)
                if rest == ["auth", "me"] and method == "GET":
                    user, token = self._require_user()
                    app.rate_check("api_user", ip=self._client_ip(), user_id=user["id"])  # Audit3 V-1
                    return self._ok(200, {"user": user,
                                          "csrf_token": app.csrf_token(token)},
                                    started)
                if rest == ["auth", "logout"] and method == "POST":
                    user, token = self._require_user()
                    self._check_csrf(token)
                    # Fuzz round 41: {"all": true} was discarded
                    # and only this session died -- the caller
                    # believed every session was revoked.
                    _refuse_unknown_keys(
                        self._read_optional_json(), set(), "Logout")
                    # Audit14 auth M1: eviction under _write_lock, so
                    # it serialises with credential mints holding
                    # the same lock across revalidate+step-up+mint.
                    with app._write_lock:
                        app.auth.revoke_session(token)
                        # Audit18 auth L3: this session's SSE streams
                        # end now, not at the 30 s reauthorization.
                        app.bus.close_session_key(
                            self._sse_session_key(token))
                    app.audit_event_surviving_restore(
                        user["email"], "auth.logout", "success",
                        target=f"user:{user['id']}")
                    return self._ok(200, {"logged_out": True}, started,
                                    {"Set-Cookie": clear_cookie_header(
                                        secure=app.secure_cookies)})
                # ---- credential rotation / eviction (Audit2 M2) ----
                if rest == ["auth", "change-password"] and method == "POST":
                    user, token = self._require_user()
                    self._check_csrf(token)
                    body = self._read_json()
                    # Fuzz round 41: {"keep_sessions": true} was
                    # discarded; eviction is not optional here.
                    _refuse_unknown_keys(
                        body, {"current_password", "new_password"},
                        "Password change")
                    # Audit11 L1: NO pre-charge here. This used to
                    # spend credential_change before the proof, so a
                    # stolen session could burn that bucket with
                    # empty/wrong proofs elsewhere and then block
                    # the real admin's password change (the eviction
                    # act) for up to an hour. A correct current
                    # password must always get through; guessing is
                    # bounded by auth's step-up lockout (Audit9 M2,
                    # change_password draws on it), and a FAILED
                    # proof charges credential_change after the fact
                    # so failure spam still spends the guessing
                    # budget -- it just can never gate a success.
                    try:
                        with app._write_lock:
                            # Audit17 auth M1: revalidate the acting
                            # session inside the lock, before the
                            # password proof/act. A slow-body request
                            # authenticated before a logout-all /
                            # password-change eviction must not change
                            # the password after it, current-password
                            # proof or not (the MFA-route pattern).
                            user = self._revalidate_session_locked(
                                token, user)
                            # Audit23 auth M1: refuse typed during
                            # restore staging (the swap would
                            # revert this change), unless this is
                            # the restoring admin, whose eviction
                            # aborts the swap instead.
                            app._check_eviction_fence(user["id"])
                            # Audit20 auth M2: keys are credentials
                            # too, revoked INSIDE the change
                            # transaction -- no second commit that
                            # can fail with the password changed
                            # and keys live.
                            _key_actor = KeyActor(
                                user_id=str(user["id"]),
                                is_admin=user["role"] == "admin")
                            _hook, _kstate = self._key_eviction_hook(
                                user["id"], _key_actor)
                            new_token = app.auth.change_password(
                                user["id"], body.get("current_password", ""),
                                body.get("new_password", ""),
                                keep_session_token=token,
                                ip=self._client_ip(),
                                user_agent=self.headers.get("User-Agent", ""),
                                key_eviction_hook=_hook)
                            keys_revoked = self._finish_key_eviction(
                                _kstate, _key_actor)
                            # Audit18 auth L3: every old session is
                            # evicted, so its SSE streams end inside
                            # this lock hold (the rotated session
                            # reconnects under its fresh cookie).
                            app.bus.close_owner(str(user["id"]))
                    except StepUpFailed:
                        try:
                            app.rate_check(
                                "credential_change",
                                ip=self._client_ip(),
                                user_id=user["id"])
                        except ApiError:
                            pass  # bucket full: original 401 stands
                        raise
                    app.audit_event_surviving_restore(
                        user["email"], "auth.password_change",
                        "success", target=f"user:{user['id']}",
                        details={"api_keys_revoked": keys_revoked})
                    ttl = (app.auth.config.admin_session_ttl_seconds
                           if user["role"] == "admin"
                           else app.auth.config.session_ttl_seconds)
                    if new_token:
                        # Session rotated: old cookie is dead, this
                        # response carries the fresh one + CSRF token.
                        return self._ok(200, {
                            "password_changed": True,
                            "api_keys_revoked": keys_revoked,
                            "csrf_token": app.csrf_token(new_token),
                            "warning_hinglish":
                                "Sab purane session aur API keys band "
                                "ho gaye. Nayi key chahiye to dobara "
                                "banao.",
                        }, started, {"Set-Cookie": session_cookie_header(
                            new_token, secure=app.secure_cookies,
                            max_age=int(ttl))})
                    return self._ok(200, {
                        "password_changed": True,
                        "api_keys_revoked": keys_revoked,
                        "login_required": True,
                    }, started, {"Set-Cookie": clear_cookie_header(
                        secure=app.secure_cookies)})
                if rest == ["auth", "logout-all"] and method == "POST":
                    user, token = self._require_user()
                    # Audit16 auth L2: remember when this request
                    # authenticated (auth clock = session created_at
                    # clock); only sessions from before then die.
                    authenticated_at = app.auth.now()
                    self._check_csrf(token)
                    _refuse_unknown_keys(
                        self._read_optional_json(), set(), "Logout")
                    # Audit11 L1: own eviction bucket, NOT
                    # credential_change -- a burned guessing bucket
                    # must never block evicting a stolen session.
                    # This bucket cannot be burned cheaply: every
                    # logout-all revokes the caller's session too,
                    # so repeat charges need fresh logins.
                    app.rate_check("credential_eviction",
                                   ip=self._client_ip(),
                                   user_id=user["id"])
                    with app._write_lock:
                        # Audit16 auth L2: revoke only sessions that
                        # existed when this request authenticated. A
                        # logout-all paused while a password change
                        # evicted it must not kill the fresh rotated
                        # responder session minted after that moment;
                        # everything older still dies, so a serialised
                        # eviction after another act still completes.
                        removed = app.auth.revoke_all_sessions(
                            user["id"],
                            created_before=authenticated_at)
                        # Audit18 auth L3: evicted sessions' SSE
                        # streams end now (see change-password).
                        # A stream subscribed by a session minted
                        # after authenticated_at (the Audit16 L2
                        # survivor) also closes -- fail closed, it
                        # reconnects; no post-eviction row leaks.
                        app.bus.close_owner(str(user["id"]))
                    app.audit_event_surviving_restore(
                        user["email"], "auth.logout_all", "success",
                        target=f"user:{user['id']}",
                        details={"sessions_revoked": removed})
                    return self._ok(200, {"logged_out": True,
                                          "sessions_revoked": removed},
                                    started,
                                    {"Set-Cookie": clear_cookie_header(
                                        secure=app.secure_cookies)})
                # ---- TOTP MFA management (Task 92) ----
                # Session + CSRF on every mutation; credential_change
                # is charged after the proof attempt (Audit13 L1),
                # never pre-charged. Enrol/disable/regenerate need
                # the account password (and a code where MFA is live),
                # so a stolen session alone cannot move the second
                # factor. Secrets/codes are shown once, never audited.
                if rest == ["auth", "mfa", "status"] and method == "GET":
                    user, token = self._require_user()
                    app.rate_check("api_user", ip=self._client_ip(), user_id=user["id"])  # Audit3 V-1
                    return self._ok(200, app.auth.mfa_status(user["id"]),
                                    started)
                if rest == ["auth", "mfa", "enrol"] and method == "POST":
                    user, token = self._require_user()
                    self._check_csrf(token)
                    body = self._read_json()
                    _refuse_unknown_keys(body, {"password"}, "MFA")
                    # Audit13 L1: no pre-charge -- credential_change
                    # is spent best-effort AFTER the proof attempt
                    # (below), so wrong proofs elsewhere cannot burn
                    # the bucket and block this act with a correct
                    # password/code.
                    try:
                        with app._write_lock:
                            # Audit15 auth M2: revalidate inside
                            # the lock -- an evicted session enrols
                            # nothing, password proof or not.
                            user = self._revalidate_session_locked(
                                token, user)
                            enrolment = app.auth.begin_mfa_enrolment(
                                user["id"], body.get("password", ""),
                                keep_session_token=token,
                                ip=self._client_ip())
                    except Exception:
                        self._charge_best_effort(
                            "credential_change", user)
                        app.audit_event(user["email"], "auth.mfa_enrol",
                                        "failure",
                                        target=f"user:{user['id']}")
                        raise
                    self._charge_best_effort(
                        "credential_change", user)
                    app.audit_event(user["email"], "auth.mfa_enrol",
                                    "challenge",
                                    target=f"user:{user['id']}",
                                    details={"stage": "pending_confirm"})
                    return self._ok(200, enrolment, started)
                if rest == ["auth", "mfa", "confirm"] and method == "POST":
                    user, token = self._require_user()
                    self._check_csrf(token)
                    body = self._read_json()
                    _refuse_unknown_keys(body, {"password", "code"}, "MFA")
                    # Audit13 L1: no pre-charge -- credential_change
                    # is spent best-effort AFTER the proof attempt
                    # (below), so wrong proofs elsewhere cannot burn
                    # the bucket and block this act with a correct
                    # password/code.
                    try:
                        with app._write_lock:
                            # Audit15 auth M2: see enrol above.
                            user = self._revalidate_session_locked(
                                token, user)
                            # Audit17 auth L1 + Audit20 auth M2:
                            # a key minted by a stolen session
                            # must not outlive the upgrade, and
                            # the confirm cannot land with keys
                            # live -- revoked inside the confirm
                            # transaction. A failed confirm
                            # revokes nothing.
                            _key_actor = KeyActor(
                                user_id=str(user["id"]),
                                is_admin=user["role"] == "admin")
                            _hook, _kstate = self._key_eviction_hook(
                                user["id"], _key_actor)
                            confirmed = app.auth.confirm_mfa_enrolment(
                                user["id"], body.get("code", ""),
                                password=body.get("password", ""),
                                keep_session_token=token,
                                ip=self._client_ip(),
                                user_agent=self.headers.get(
                                    "User-Agent", ""),
                                key_eviction_hook=_hook)
                            keys_revoked = self._finish_key_eviction(
                                _kstate, _key_actor)
                            # Audit18 auth L3: old sessions evicted;
                            # their SSE streams end in this hold.
                            app.bus.close_owner(str(user["id"]))
                            confirmed["api_keys_revoked"] = keys_revoked
                            if keys_revoked:
                                confirmed["warning_hinglish"] += (
                                    " Aapki purani saari API keys bhi "
                                    "band ho gayi hain -- nayi key "
                                    "chahiye to dobara banao.")
                    except Exception:
                        self._charge_best_effort(
                            "credential_change", user)
                        app.audit_event(user["email"], "auth.mfa_enrol",
                                        "failure",
                                        target=f"user:{user['id']}",
                                        details={"stage": "confirm"})
                        raise
                    self._charge_best_effort(
                        "credential_change", user)
                    app.audit_event(user["email"], "auth.mfa_enrol",
                                    "success",
                                    target=f"user:{user['id']}",
                                    details={"other_sessions_revoked":
                                             True,
                                             "api_keys_revoked":
                                             keys_revoked})
                    # Audit18 auth L2: the kept session rotated --
                    # fresh cookie + CSRF; the raw token never rides
                    # in the JSON body.
                    new_token = confirmed.pop("session_token", None)
                    if new_token:
                        confirmed["csrf_token"] = \
                            app.csrf_token(new_token)
                    else:
                        confirmed["login_required"] = True
                    return self._ok(
                        200, confirmed, started,
                        self._rotated_session_headers(user, new_token))
                if rest == ["auth", "mfa", "disable"] and method == "POST":
                    user, token = self._require_user()
                    self._check_csrf(token)
                    body = self._read_json()
                    _refuse_unknown_keys(body, {"password", "code"}, "MFA")
                    # Audit13 L1: no pre-charge -- credential_change
                    # is spent best-effort AFTER the proof attempt
                    # (below), so wrong proofs elsewhere cannot burn
                    # the bucket and block this act with a correct
                    # password/code.
                    try:
                        with app._write_lock:
                            # Audit15 auth M2: see enrol above --
                            # an evicted session cannot strip MFA.
                            user = self._revalidate_session_locked(
                                token, user)
                            # Audit23 auth M1: see change-password.
                            app._check_eviction_fence(user["id"])
                            # Audit21 auth L1: API keys die inside
                            # the disable transaction, like
                            # confirm/regenerate.
                            _key_actor = KeyActor(
                                user_id=str(user["id"]),
                                is_admin=user["role"] == "admin")
                            _hook, _kstate = self._key_eviction_hook(
                                user["id"], _key_actor)
                            new_token = app.auth.disable_mfa(
                                user["id"], body.get("password", ""),
                                body.get("code", ""),
                                keep_session_token=token,
                                ip=self._client_ip(),
                                user_agent=self.headers.get(
                                    "User-Agent", ""),
                                key_eviction_hook=_hook)
                            keys_revoked = self._finish_key_eviction(
                                _kstate, _key_actor)
                            # Audit18 auth L3 (see confirm).
                            app.bus.close_owner(str(user["id"]))
                    except ApiError as exc:
                        # Audit23 auth M1: a fence refusal is not
                        # a failed proof -- no bucket charge, no
                        # failure audit (it would be discarded
                        # by the swap anyway).
                        if exc.code == "restore_in_progress":
                            raise
                        self._charge_best_effort(
                            "credential_change", user)
                        app.audit_event(user["email"], "auth.mfa_disable",
                                        "failure",
                                        target=f"user:{user['id']}")
                        raise
                    except Exception:
                        self._charge_best_effort(
                            "credential_change", user)
                        app.audit_event(user["email"], "auth.mfa_disable",
                                        "failure",
                                        target=f"user:{user['id']}")
                        raise
                    self._charge_best_effort(
                        "credential_change", user)
                    app.audit_event_surviving_restore(
                        user["email"], "auth.mfa_disable", "success",
                        target=f"user:{user['id']}",
                        details={"api_keys_revoked": keys_revoked})
                    # Audit18 auth L2: rotated cookie + CSRF (above).
                    payload = {"enabled": False,
                               "api_keys_revoked": keys_revoked}
                    if new_token:
                        payload["csrf_token"] = \
                            app.csrf_token(new_token)
                    else:
                        payload["login_required"] = True
                    return self._ok(
                        200, payload, started,
                        self._rotated_session_headers(user, new_token))
                if rest == ["auth", "mfa", "recovery-codes"] \
                        and method == "POST":
                    user, token = self._require_user()
                    self._check_csrf(token)
                    body = self._read_json()
                    _refuse_unknown_keys(
                        body, {"password", "code"}, "MFA")
                    # Audit13 L1: no pre-charge (see enrol above);
                    # charged best-effort after the proof attempt.
                    try:
                        with app._write_lock:
                            # Audit15 auth M2: revalidate inside
                            # the lock -- fresh recovery codes are
                            # never delivered to an evicted session.
                            user = self._revalidate_session_locked(
                                token, user)
                            # Audit12 L3: keep only this session;
                            # other sessions + challenges evict.
                            # Audit17 auth L1 + Audit20 auth M2:
                            # regeneration is an eviction act, so
                            # API keys die inside its transaction.
                            _key_actor = KeyActor(
                                user_id=str(user["id"]),
                                is_admin=user["role"] == "admin")
                            _hook, _kstate = self._key_eviction_hook(
                                user["id"], _key_actor)
                            codes = app.auth.regenerate_recovery_codes(
                                user["id"], body.get("password", ""),
                                body.get("code", ""),
                                keep_session_token=token,
                                ip=self._client_ip(),
                                user_agent=self.headers.get(
                                    "User-Agent", ""),
                                key_eviction_hook=_hook)
                            keys_revoked = self._finish_key_eviction(
                                _kstate, _key_actor)
                            # Audit18 auth L3 (see confirm).
                            app.bus.close_owner(str(user["id"]))
                    except Exception:
                        self._charge_best_effort(
                            "credential_change", user)
                        app.audit_event(
                            user["email"],
                            "auth.mfa_recovery_regenerate", "failure",
                            target=f"user:{user['id']}")
                        raise
                    self._charge_best_effort(
                        "credential_change", user)
                    app.audit_event(
                        user["email"], "auth.mfa_recovery_regenerate",
                        "success", target=f"user:{user['id']}",
                        details={"old_codes_revoked": True,
                                 "other_sessions_revoked": True,
                                 "api_keys_revoked": keys_revoked})
                    return self._ok(200, {
                        "recovery_codes": codes,
                        "api_keys_revoked": keys_revoked,
                        "warning_hinglish": (
                            "Purane saare recovery codes band ho gaye. "
                            "Ye naye codes sirf ek baar dikh rahe hain "
                            "-- kagaz par likhkar surakshit rakho."
                            + (" Aapki purani saari API keys bhi band "
                               "ho gayi hain -- nayi key chahiye to "
                               "dobara banao."
                               if keys_revoked else "")),
                        # Audit18 auth L2: rotated cookie + CSRF.
                        **({"csrf_token": app.csrf_token(
                                codes.session_token)}
                           if getattr(codes, "session_token", None)
                           else {"login_required": True}),
                    }, started, self._rotated_session_headers(
                        user, getattr(codes, "session_token", None)))
                if len(rest) == 4 and rest[:2] == ["auth", "users"] \
                        and rest[3] == "reset-mfa" and method == "POST":
                    # Admin rescue: phone + recovery codes both lost.
                    # Audit3 M2: acting admin password step-up always;
                    # self-reset also needs a valid MFA/recovery code.
                    user, token = self._require_admin()
                    self._check_csrf(token)
                    body = self._read_json()
                    _refuse_unknown_keys(
                        body, {"password", "code"}, "MFA reset")
                    # Audit13 L1: no pre-charge (see enrol above);
                    # charged best-effort after the proof attempt.
                    # Audit26 auth L6: canonical id segment only
                    # (no +2 / " 2" / Devanagari / 02 aliases).
                    target_id = _plain_id_segment(rest[2])
                    if target_id is None:
                        raise _err(404, "not_found",
                                   "User not found.")
                    target = app.auth.get_user(target_id)
                    if target is None:
                        raise _err(404, "not_found", "User not found.")
                    try:
                        with app._write_lock:
                            # Audit15 auth M2: revalidate the
                            # acting admin inside the lock, and
                            # revoke the target's keys in the SAME
                            # hold (was a second lock acquisition
                            # an eviction could interleave with).
                            user = self._revalidate_session_locked(
                                token, user, admin=True)
                            # Audit23 auth M1: see change-password
                            # (target is the user whose MFA would
                            # silently return after the swap).
                            app._check_eviction_fence(target_id)
                            # Audit7 L1 + Audit20 auth M2: MFA
                            # reset is a credential-eviction act
                            # -- target API keys die inside its
                            # transaction.
                            _key_actor = KeyActor(
                                user_id=str(user["id"]), is_admin=True)
                            _hook, _kstate = self._key_eviction_hook(
                                target_id, _key_actor)
                            existed = app.auth.admin_reset_mfa(
                                target_id, admin_id=user["id"],
                                admin_password=body.get("password", ""),
                                code=body.get("code"),
                                admin_session_token=token,
                                admin_ip=self._client_ip(),
                                key_eviction_hook=_hook)
                            keys_revoked = self._finish_key_eviction(
                                _kstate, _key_actor)
                            # Audit18 auth L3: target sessions are
                            # revoked; their SSE streams end now.
                            app.bus.close_owner(str(target_id))
                    except ApiError as exc:
                        # Audit23 auth M1: fence refusal is not
                        # a failed proof (see MFA disable).
                        if exc.code == "restore_in_progress":
                            raise
                        self._charge_best_effort(
                            "credential_change", user)
                        app.audit_event(
                            user["email"], "auth.mfa_admin_reset",
                            "failure", target=f"user:{target_id}")
                        raise
                    except Exception:
                        self._charge_best_effort(
                            "credential_change", user)
                        app.audit_event(
                            user["email"], "auth.mfa_admin_reset",
                            "failure", target=f"user:{target_id}")
                        raise
                    self._charge_best_effort(
                        "credential_change", user)
                    app.audit_event_surviving_restore(
                        user["email"], "auth.mfa_admin_reset",
                        "success",
                        target=f"user:{target_id}",
                        details={"had_mfa": existed,
                                 "sessions_revoked": True,
                                 "api_keys_revoked": keys_revoked,
                                 "note": "password unchanged; user "
                                         "re-enrols MFA after login"})
                    return self._ok(200, {"mfa_reset": True,
                                          "had_mfa": existed,
                                          "api_keys_revoked": keys_revoked},
                                    started)
                if rest == ["auth", "users"] and method == "GET":
                    user, token = self._require_admin()
                    app.rate_check("api_user", ip=self._client_ip(), user_id=user["id"])  # Audit3 V-1
                    return self._ok(200, {"users": app.auth.list_users()},
                                    started)
                if len(rest) == 4 and rest[:2] == ["auth", "users"] \
                        and rest[3] in ("deactivate", "activate") \
                        and method == "POST":
                    user, token = self._require_admin()
                    self._check_csrf(token)
                    body = self._read_optional_json()
                    # Fuzz round 41: {"force": true} / {"enable":
                    # true} were discarded and the act ran anyway.
                    _refuse_unknown_keys(
                        body, {"admin_password"}, "User action")
                    # Audit13 L1: no pre-charge. Deactivate is the
                    # incident-response act itself -- a bucket burned
                    # by empty/wrong step-ups on user-create must
                    # never block it with the correct password. The
                    # proof failure spends credential_change after
                    # the fact; success spends it best-effort.
                    # Audit26 auth L6: canonical id segment only
                    # (no +2 / " 2" / Devanagari / 02 aliases).
                    target_id = _plain_id_segment(rest[2])
                    if target_id is None:
                        raise _err(404, "not_found",
                                   "User not found.")
                    target = app.auth.get_user(target_id)
                    if target is None:
                        raise _err(404, "not_found", "User not found.")
                    # Audit15 auth M2: revalidate + step-up + act
                    # all inside _write_lock (the Audit14 pattern).
                    # The step-up used to run before/outside the
                    # lock, so a request that proved the password
                    # and then paused still deactivated/activated
                    # after the acting session was evicted.
                    keys_revoked = 0
                    with app._write_lock:
                        user = self._revalidate_session_locked(
                            token, user, admin=True)
                        # Audit23 auth M1: deactivate during
                        # restore staging refuses typed (the swap
                        # would reactivate the member), unless
                        # the target is the restoring admin,
                        # whose eviction aborts the swap.
                        # Activate needs no check here: it is not
                        # dispatch-exempt, so this lock acquire
                        # already refused under the fence.
                        if rest[3] == "deactivate":
                            app._check_eviction_fence(target_id)
                        target = app.auth.get_user(target_id)
                        if target is None:
                            raise _err(404, "not_found",
                                       "User not found.")
                        _proof = None
                        if not (rest[3] == "deactivate"
                                and target_id == user["id"]):
                            # Audit7 M1 (admin targets) + Audit9 L6
                            # (every target): locking out / reviving
                            # ANY user -- sessions + API keys revoked
                            # on deactivate, login restored on
                            # activate -- needs the acting admin's
                            # password, not just a (possibly stolen)
                            # session. Self-deactivate is refused
                            # outright below and performs no act, so
                            # it needs no step-up to refuse.
                            _proof = self._require_step_up(
                                user, body, f"user.{rest[3]}",
                                target=f"user:{target_id}",
                                failure_surface="credential_change")
                            self._charge_best_effort(
                                "credential_change", user)
                        if rest[3] == "deactivate":
                            if target_id == user["id"]:
                                raise _err(
                                    400, "validation",
                                    "You cannot deactivate yourself.",
                                    "Khud ko band nahi kar sakte.")
                            # Audit11 L4 + Audit19 auth L1: the
                            # last-admin rule is judged inside
                            # set_user_active's BEGIN IMMEDIATE
                            # (after the actor recheck, so an
                            # evicted actor gets 401, not 409),
                            # atomically with the deactivation
                            # across instances too.
                            # Audit19 auth M1/L1: actor + proved
                            # hash rechecked, and the last-admin
                            # count re-judged, inside the act's
                            # BEGIN IMMEDIATE (set_user_active).
                            # Audit20 auth M2: keys revoked
                            # inside the deactivation
                            # transaction -- it cannot land
                            # with keys live for a later
                            # reactivation to revive.
                            _key_actor = KeyActor(
                                user_id=str(user["id"]), is_admin=True)
                            _hook, _kstate = self._key_eviction_hook(
                                target_id, _key_actor)
                            updated = app.auth.set_user_active(
                                target_id, False,
                                key_eviction_hook=_hook,
                                actor_user_id=user["id"],
                                actor_session_token=token,
                                actor_password_hash=(
                                    _proof["password_hash"]
                                    if _proof else None))
                            keys_revoked = self._finish_key_eviction(
                                _kstate, _key_actor)
                            # Audit18 auth L3 (see reset-mfa).
                            app.bus.close_owner(str(target_id))
                        else:
                            # Audit20 auth M2: reactivation also
                            # kills any keys that survived a
                            # pre-fix half-applied deactivation,
                            # in the same transaction (auth only
                            # invokes the hook on an inactive-to-
                            # active transition).
                            _key_actor = KeyActor(
                                user_id=str(user["id"]), is_admin=True)
                            _hook, _kstate = self._key_eviction_hook(
                                target_id, _key_actor)
                            updated = app.auth.set_user_active(
                                target_id, True,
                                key_eviction_hook=_hook,
                                actor_user_id=user["id"],
                                actor_session_token=token,
                                actor_password_hash=(
                                    _proof["password_hash"]
                                    if _proof else None))
                            keys_revoked = self._finish_key_eviction(
                                _kstate, _key_actor)
                    if rest[3] == "deactivate":
                        app.audit_event_surviving_restore(
                            user["email"], "user.deactivate",
                            "success", target=f"user:{target_id}",
                            details={"api_keys_revoked":
                                     keys_revoked})
                        return self._ok(200, {
                            "user": updated,
                            "api_keys_revoked": keys_revoked}, started)
                    app.audit_event(
                        user["email"], "user.activate", "success",
                        target=f"user:{target_id}",
                        details={"note":
                                 "sessions and api keys stay "
                                 "revoked; user logs in fresh",
                                 "api_keys_revoked": keys_revoked})
                    return self._ok(200, {"user": updated}, started)
                if rest == ["auth", "users"] and method == "POST":
                    user, token = self._require_admin()
                    self._check_csrf(token)
                    body = self._read_json()
                    _refuse_unknown_keys(
                        body,
                        {"email", "password", "role",
                         "admin_password"},
                        "User create")
                    role = body.get("role", "user")
                    # Audit6 M1 + Audit7 M1: user creation of ANY
                    # role is a credential act -- rate it like
                    # deactivate/activate, and minting any login
                    # (admin or member) needs the acting admin's
                    # own password (step-up), so a stolen admin
                    # session cannot persist past password change /
                    # logout-all by planting a fresh login.
                    # Audit13 L1: proof FIRST, then the hard bucket
                    # charge -- a failed proof spends the bucket
                    # after the fact (failure_surface) instead of
                    # pre-burning it, and user-create (not an
                    # incident-response act) stays churn-limited on
                    # success exactly as before.
                    # Audit14 auth M1: revalidate + step-up + rate +
                    # create all inside _write_lock (password change
                    # holds it while evicting). Proof-first ordering
                    # (Audit13 L1) is unchanged within the lock.
                    with app._write_lock:
                        user = self._revalidate_session_locked(
                            token, user, admin=True)
                        _proof = self._require_step_up(
                            user, body, "user.create",
                            details={"role": role
                                     if isinstance(role, str)
                                     else "invalid"},
                            failure_surface="credential_change")
                        app.rate_check("credential_change",
                                       ip=self._client_ip(),
                                       user_id=user["id"])
                        # Audit18 auth M2: name the acting admin +
                        # session + proved password hash, so
                        # create_user rechecks all three inside its
                        # BEGIN IMMEDIATE after the new-user hash --
                        # an admin evicted cross-instance in that
                        # window plants nobody.
                        created = app.auth.create_user(
                            body.get("email", ""), body.get("password", ""),
                            role=role, actor_user_id=user["id"],
                            actor_session_token=token,
                            actor_password_hash=_proof["password_hash"])
                    app.audit_event(user["email"], "user.create", "success",
                                    target=f"user:{created['id']}",
                                    details={"role": created["role"]})
                    return self._ok(201, {"user": created}, started)

                # ---- table-data quota (Task 248, session only) ----
                if rest == ["quota"] and method == "GET":
                    user, actor = self._actor(mutating=False)
                    return self._ok(
                        200, {"quota": app.tables.usage_summary(actor)},
                        started)

                # ---- tables ----
                if rest and rest[0] == "tables":
                    return self._tables_route(rest, method, query, started)

                # ---- files ----
                if rest and rest[0] == "files":
                    return self._files_route(rest, method, query, started)

                # ---- realtime SSE ----
                if rest == ["events"] and method == "GET":
                    return self._events_route(query, started)

                # ---- backup ----
                if rest and rest[0] == "backup":
                    return self._backup_route(rest, method, started)

                # ---- scheduled summary reports (admin only) ----
                if rest and rest[0] == "reports":
                    return self._reports_route(rest, method, started)

                # ---- jobs (enqueue admin-registered names only) ----
                if rest and rest[0] == "jobs":
                    return self._jobs_route(rest, method, started)

                # ---- API keys (session-managed; keys act on tables) ----
                if rest and rest[0] == "api-keys":
                    return self._api_keys_route(rest, method, query, started)

                # ---- webhooks (admin only; Task 117) ----
                if rest and rest[0] == "webhooks":
                    return self._webhooks_route(rest, method, started)

                # ---- audit log (admin only) ----
                if rest and rest[0] == "audit":
                    return self._audit_route(rest, method, query, started)

                if mutating:  # enforce size cap even on unknown routes
                    self._read_body(cfg.max_body_bytes)
                # Audit4 L5: unknown /api/v1/* probing is charged to
                # the probing budget too, not an unrated 404.
                app.rate_check("public_probe", ip=self._client_ip())
                raise _err(404, "not_found", "Route not found.",
                           "Ye rasta nahi mila.")
            except ApiError as exc:
                self._fail(exc, started)
            except RateLimited as exc:
                self._fail(_err(429, "rate_limited", str(exc)), started,
                           {"Retry-After": str(int(exc.retry_after_seconds) + 1)})
            except ServerBusy as exc:
                # Task 59: scrypt queue full. Honest 503, identical for
                # known/unknown/malformed identifiers (no leak).
                self._fail(_err(503, "server_busy", str(exc)), started,
                           {"Retry-After": str(exc.retry_after_seconds)})
            except InvalidMfaCode as exc:
                self._fail(_err(401, "mfa_invalid", str(exc)), started)
            except MfaAlreadyEnabled as exc:
                self._fail(_err(409, "mfa_already_enabled", str(exc)),
                           started)
            except MfaNotEnabled as exc:
                self._fail(_err(409, "mfa_not_enabled", str(exc)), started)
            except LastAdminRefused as exc:
                self._fail(_err(409, "conflict", str(exc)), started)
            except StepUpFailed:
                # Task 293: in-session password proof failed; the
                # session is still alive. Distinct code (still 401)
                # so clients never mistake this for a dead session
                # and bounce a logged-in admin to the login page.
                self._fail(_err(
                    401, "step_up_failed",
                    "Confirmation password is wrong. You are still "
                    "logged in -- try again with the correct "
                    "password."), started)
            except InvalidCredentials as exc:
                self._fail(_err(401, "invalid_credentials", str(exc)), started)
            except PasswordPolicyError as exc:
                self._fail(_err(400, "password_policy",
                                "; ".join(exc.problems)), started)
            except (SetupAlreadyComplete, UserAlreadyExists,
                    LastAdminError) as exc:
                # Audit19 auth L1: LastAdminError is the atomic
                # in-transaction recheck (set_user_active) refusing
                # a stale-count deactivation cross-instance; same
                # 409 conflict shape as the pre-check above.
                self._fail(_err(409, "conflict", str(exc)), started)
            except AuthError as exc:
                self._fail(_err(400, "auth_error", str(exc)), started)
            except InvalidApiKey:
                self._fail(_err(401, "invalid_api_key",
                                "Invalid API key."), started)
            except KeyNotLive as exc:
                self._fail(_err(409, f"api_key_{exc.reason}", str(exc)),
                           started)
            except ScopeDenied as exc:
                self._fail(_err(403, "scope_denied", str(exc)), started)
            except KeyServerBusy as exc:
                # Audit21 auth L5: mint/rotate/revoke BEGIN
                # IMMEDIATE past the retry deadline -- honest
                # retryable 503, never a raw locked 500. Caught
                # before KeyRateLimited (its parent class).
                self._fail(_err(503, "server_busy", str(exc)), started,
                           {"Retry-After":
                            str(int(exc.retry_after) + 1)})
            except KeyRateLimited as exc:
                self._fail(_err(429, "rate_limited", str(exc)), started,
                           {"Retry-After": str(int(exc.retry_after) + 1)})
            except KeyPermissionDenied as exc:
                self._fail(_err(403, "forbidden", str(exc)), started)
            except KeyNotFound as exc:
                self._fail(_err(404, "not_found", str(exc)), started)
            except KeyValidation as exc:
                self._fail(_err(400, "validation", str(exc)), started)
            except PermissionDenied as exc:
                self._fail(_err(403, "forbidden", str(exc)), started)
            except (NotFound, StorageNotFound) as exc:
                self._fail(_err(404, "not_found", str(exc)), started)
            except ConflictError as exc:
                # Task 156: Hindi-first for the two delete refusals
                # the dashboard surfaces; other conflicts keep the
                # server message as before.
                msg = str(exc)
                if "required references still point here" in msg:
                    detail = msg[msg.find("("):] if "(" in msg else ""
                    self._fail(_err(
                        409, "conflict", msg,
                        hinglish="Zaroori sambandh abhi bhi jude hain "
                                 + detail + " — pehle un rows ko "
                                 "badlo ya mitao, kuch nahi badla gaya.",
                        hi="ज़रूरी संबंध अभी भी जुड़े हैं " + detail +
                           " — पहले उन rows को बदलो या मिटाओ, "
                           "कुछ नहीं बदला गया।"), started)
                elif "still referenced by other rows" in msg:
                    self._fail(_err(
                        409, "conflict", msg,
                        hinglish="Ye row dusri rows se judi hai; pehle "
                                 "vo sambandh hatao.",
                        hi="ये row दूसरी rows से जुड़ी है; पहले वह "
                           "संबंध हटाओ।"), started)
                else:
                    self._fail(_err(409, "conflict", msg), started)
            except (QuotaExceededError, TableQuotaExceeded) as exc:
                self._fail(_err(413, "quota_exceeded", str(exc)), started)
            except (TableValidation, StorageValidation) as exc:
                self._fail(_err(400, "validation", str(exc)), started)
            except BackupError as exc:
                self._fail(_err(400, "backup_invalid", str(exc)), started)
            except WebhookNotFound as exc:
                self._fail(_err(404, exc.code, str(exc)), started)
            except WebhookError as exc:
                status = {"webhook_quota": 409,
                          "webhook_disabled": 403}.get(exc.code, 400)
                self._fail(_err(status, exc.code, str(exc)), started)
            except (StorageError, JobError, RealtimeError) as exc:
                self._fail(_err(400, "bad_request", str(exc)), started)
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                self.close_connection = True
            except MemoryError:
                # Task 56: old laptop, RAM full (e.g. scrypt login).
                # 503 + Hindi guidance; building this small response
                # may itself fail, hence the guard.
                log.warning("memory full rid=%s",
                            getattr(self, "_rid", "?"))
                try:
                    self._fail(_err(503, "memory_full",
                                    "Server is out of memory. Close "
                                    "other programs, then try again."),
                               started)
                except Exception:
                    self.close_connection = True
            except Exception as exc:  # never leak stack traces/paths
                if is_disk_full_error(exc):
                    log.warning("disk full rid=%s path=%s",
                                getattr(self, "_rid", "?"),
                                urlsplit(self.path).path)
                    try:
                        self._fail(disk_full_error(), started)
                    except Exception:
                        self.close_connection = True
                    return
                log.exception("internal error rid=%s",
                              getattr(self, "_rid", "?"))
                try:
                    self._fail(_err(500, "internal",
                                    "Internal server error.",
                                    "Server me gadbar hui."), started)
                except Exception:
                    self.close_connection = True

        # -- sub-routers ------------------------------------------------------
        def _actor(self, mutating: bool, admin: bool = False,
                   key_action: str | None = None,
                   key_table: str | None = None):
            """Resolve the caller: session cookie, or (table routes only)
            an API key from the Authorization header.

            Keys are accepted ONLY as ``Authorization: Bearer gb_...`` —
            never from the query string or body. ``key_action``/``key_table``
            name the scope this route needs; verify() enforces scope and
            the per-key rate limit. The table Actor is built from the
            key owner's user row, capped by the key's scopes: admin only
            if the owner is admin AND the key holds an admin scope for
            this table (global for table creation). Table permission
            rules still apply on top of the scope ceiling.
            """
            # Audit28 auth M1 (defensive, beside the _dispatch reset):
            # a failed/junk Bearer attempt must not leave a previous
            # request's key identity in place either -- clear first,
            # then only a successful verify below sets it again.
            self._key_scopes = None
            self._key_id = None
            auth_header = self.headers.get("Authorization")
            if auth_header is not None:
                if key_action is None:
                    self._charge_auth_failure()  # Audit6 L2
                    raise _err(403, "api_key_not_allowed_here",
                               "API keys work on table routes only; "
                               "login session chahiye yahan.")
                scheme, _, raw_key = auth_header.partition(" ")
                if scheme.lower() != "bearer" or not raw_key.strip():
                    self._charge_auth_failure()  # Audit6 L2
                    raise _err(401, "invalid_api_key", "Invalid API key.")
                try:
                    info = app.api_keys.verify(raw_key.strip(),
                                               action=key_action,
                                               table=key_table)
                except (InvalidApiKey, ScopeDenied):
                    # Audit6 L2: invalid-key and scope-denied probes
                    # spend the per-IP auth-failure budget too (the
                    # per-key budget is spent inside verify()).
                    self._charge_auth_failure()
                    raise
                try:
                    owner = app.auth.get_user(int(info.owner_id))
                except (TypeError, ValueError):
                    owner = None
                if owner is None or not owner["is_active"]:
                    self._charge_auth_failure()  # Audit6 L2
                    raise _err(401, "invalid_api_key", "Invalid API key.")
                self._key_scopes = info.scopes  # Audit3 R-1
                self._key_id = info.id  # Audit15 M2 revalidation
                is_admin = (owner["role"] == "admin"
                            and has_scope(info.scopes, "admin", key_table))
                actor = Actor(user_id=str(owner["id"]),
                              role="admin" if is_admin else "member")
                if self.command in ("GET", "HEAD"):
                    # Audit20 auth L1: key reads revalidate the key
                    # (live, owner active, admin owner where the
                    # actor is admin) before disclosure in _ok.
                    # Owner role itself is not pinned: the key's
                    # scopes cap the actor either way.
                    self._read_identity = {
                        "user_id": owner["id"], "role": None,
                        "admin": is_admin, "token": None,
                        "key_id": info.id}
                return owner, actor
            self._key_scopes = None
            self._key_id = None
            user, token = (self._require_admin() if admin
                           else self._require_user())
            if mutating:
                self._check_csrf(token)
            app.rate_check("api_user", ip=self._client_ip(),
                           user_id=user["id"])
            return user, app.actor_for_user(user)

        def _require_key_read_targets(self, name, actor, only_columns=None):
            """Audit3 R-1: an API key must hold read scope on every
            reference TARGET table it touches, not just the source.
            Session callers (no key scopes) are unaffected."""
            scopes = getattr(self, "_key_scopes", None)
            if scopes is None:
                return
            try:
                desc = app.tables.describe_table(name, actor)
            except Exception:
                return  # main path will raise the real error
            for col in desc["columns"]:
                if col["type"] != "reference" or not col.get("references"):
                    continue
                if only_columns is not None and col["name"] not in only_columns:
                    continue
                if not has_scope(scopes, "read", col["references"]):
                    raise _err(403, "scope_denied",
                               "API key ko linked table padhne ki "
                               "ijazat nahi hai.")

        def _tables_route(self, rest, method, query, started):
            # /tables
            if len(rest) == 1 and method == "GET":
                # Key needs a global read scope to list tables.
                user, actor = self._actor(mutating=False, key_action="read")
                return self._ok(200, {"tables": app.tables.list_tables(actor)},
                                started)
            if len(rest) == 1 and method == "POST":
                # Key needs a global admin scope to create tables.
                user, actor = self._actor(mutating=True, key_action="admin")
                body = self._read_json()
                _refuse_unknown_keys(body, {"name", "columns"},
                                     "Table create")
                with app._write_lock:
                    # Audit17 auth M1: session/key revalidated on
                    # fresh state inside the lock (see helper).
                    user, actor = self._revalidate_actor_fresh_locked(
                        user, actor)
                    desc = app.tables.create_table(
                        body.get("name"), body.get("columns") or [], actor,
                        actor_guard=self._actor_guard_callback(
                            user, admin=(actor.role == "admin")))
                app.audit_event(user["email"], "table.create", "success",
                                target=f"table:{desc['name']}")  # Audit3 V-3
                return self._ok(201, {"table": desc}, started)
            if len(rest) >= 2:
                name = rest[1]
                if len(rest) == 2 and method == "GET":
                    user, actor = self._actor(mutating=False,
                                              key_action="read",
                                              key_table=name)
                    return self._ok(200, {"table": app.tables.describe_table(
                        name, actor)}, started)
                if len(rest) == 3 and rest[2] == "permissions" \
                        and method == "PATCH":
                    user, actor = self._actor(mutating=True,
                                              key_action="admin",
                                              key_table=name)
                    body = self._read_json()
                    # Fuzz round 39 (Task 556): a typo'd key
                    # ("readrule") was a silent no-op 200 with a
                    # permission.change audit row -- the admin
                    # believed the table was narrowed/widened.
                    _refuse_unknown_keys(
                        body,
                        {"read_rule", "write_rule", "owner_only",
                         "admin_password"},
                        "Permissions")
                    # Audit8 M1: WIDENING (read/write rule more
                    # permissive, or owner_only True -> False)
                    # opens private data to more actors -- a stolen
                    # admin session (or admin key) must not do it
                    # alone; the acting admin's own password is
                    # required. Narrowing / no-op stays session-only
                    # so closing a table is never blocked. Invalid
                    # rule values fall through to set_permissions'
                    # own validation error, not a step-up prompt.
                    def _wider(new_rule, cur_rule):
                        return (isinstance(new_rule, str)
                                and new_rule in TABLE_RULES
                                and cur_rule in TABLE_RULES
                                and TABLE_RULES.index(new_rule)
                                > TABLE_RULES.index(cur_rule))
                    # Audit11 auth-M1: judge + apply atomically.
                    # Judging widening against rules read outside
                    # the write lock let a session-only no-op PATCH
                    # (judged against the old, wide rules) land
                    # after a concurrent narrowing and silently
                    # re-widen with no password.
                    # Audit15 auth M2: the password proof now also
                    # runs INSIDE the lock, after revalidating the
                    # acting session/key -- previously the proof
                    # ran outside and a request paused after proving
                    # still widened after its session/key was
                    # evicted. One hold now covers revalidate +
                    # judge + step-up + apply, so no narrowing or
                    # eviction can interleave at all.
                    with app._write_lock:
                        user = self._revalidate_actor_locked(
                            user, admin=(actor.role == "admin"))
                        if getattr(self, "_key_scopes", None) is None:
                            actor = app.actor_for_user(user)
                        _cur = app.tables.describe_table(name, actor)
                        _widening = (
                            _wider(body.get("read_rule"),
                                   _cur["read_rule"])
                            or _wider(body.get("write_rule"),
                                      _cur["write_rule"])
                            or (body.get("owner_only") is False
                                and _cur["owner_only"]))
                        _proof = None
                        if _widening and actor.role == "admin":
                            _proof = self._require_step_up(
                                user, body, "permission.change",
                                target=f"table:{name}",
                                details={"widening": True})
                        # Non-admin actors fall through to
                        # set_permissions' 403, never a step-up
                        # prompt their password cannot satisfy.
                        # Audit19 auth M1: actor (+ proved hash
                        # where widening) rechecked and widening
                        # re-judged on fresh meta inside the
                        # act's BEGIN IMMEDIATE.
                        desc = app.tables.set_permissions(
                            name, actor,
                            read_rule=body.get("read_rule"),
                            write_rule=body.get("write_rule"),
                            owner_only=body.get("owner_only"),
                            actor_guard=self._actor_guard_callback(
                                user,
                                admin=(actor.role == "admin"),
                                password_hash=(
                                    _proof["password_hash"]
                                    if _proof else None)),
                            widening_proved=_proof is not None)
                    # Task 74 (audit M16): established SSE streams for
                    # this table end now; clients reconnect through
                    # the subscribe-time check under the new rules.
                    app.bus.close_topic_prefix(f"table.{name}")
                    app.audit_event(
                        user["email"], "permission.change", "success",
                        target=f"table:{name}",
                        details={"read_rule": desc["read_rule"],
                                 "write_rule": desc["write_rule"],
                                 "owner_only": desc["owner_only"]})
                    return self._ok(200, {"table": desc}, started)
                if len(rest) == 4 and rest[2] == "reference-options" \
                        and method == "GET":
                    # Task 110: picker options, permission-filtered.
                    # Audit3 R-1: key needs read scope on target too;
                    # origin-checked and audited like other exports.
                    self._check_origin_rated("reference.options")
                    user, actor = self._actor(mutating=False,
                                              key_action="read",
                                              key_table=name)
                    try:
                        self._require_key_read_targets(
                            name, actor, only_columns={rest[3]})
                    except ApiError:
                        self._audit_denied(
                            "reference.options", "scope_denied",
                            target=f"table:{name}")
                        raise
                    app.rate_check("reference_options",
                                   ip=self._client_ip(),
                                   user_id=user["id"])  # Audit4 L6
                    _refuse_unknown_query(
                        query, {"limit", "q", "selected"},
                        "Reference options")
                    selected_raw = (query.get("selected") or [None])[0]
                    try:
                        result = app.tables.reference_options(
                            name, rest[3], actor,
                            limit=_int_query(query, "limit", 100),
                            query=(query.get("q") or [None])[0],
                            selected=(None if selected_raw is None else
                                      _int_query(query, "selected", 0)))
                    except PermissionDenied:
                        self._audit_denied(
                            "reference.options", "forbidden",
                            target=f"table:{name}")
                        raise
                    self._revalidate_read_identity()  # Audit20 L1
                    app.audit_event(
                        user["email"], "reference.options", "success",
                        target=f"table:{name}",
                        details={"column": rest[3],
                                 "references": result.get("references"),
                                 "options": len(result.get("options", []))})
                    return self._ok(200, result, started)
                if len(rest) == 3 and rest[2] == "export" and method == "GET":
                    self._check_origin_rated("data.export")  # Audit2 Low 12
                    user, actor = self._actor(mutating=False,
                                              key_action="read",
                                              key_table=name)
                    # Fuzz round 42: ?limit=1 silently exported
                    # everything.
                    _refuse_unknown_query(query, set(), "Export")
                    # Audit12 L2: judge table read permission BEFORE
                    # charging csv_export -- denied key exports used
                    # to burn the owner's session export budget
                    # (30/hour) without reading anything. The probe
                    # is still rated upstream (per-key budget in
                    # verify / api_user for sessions) and denied
                    # attempts still audit. The bucket stays
                    # per-owner aggregate for exports that pass, so
                    # many keys cannot multiply the export ceiling.
                    try:
                        app.tables.describe_table(name, actor)
                    except PermissionDenied:
                        # Audit26 auth L5: export audit rows must
                        # survive a restore swap (see below).
                        app.audit_event_surviving_restore(
                            user["email"], "data.export",
                            "denied", target=f"table:{name}")
                        raise
                    app.rate_check("csv_export", ip=self._client_ip(),
                                   user_id=user["id"])  # Audit3 V-2
                    # Audit6 data-M3: page through rows encoding one
                    # at a time under a byte budget; never materialise
                    # 10,000 full rows before a cap applies.
                    total, cursor = 0, None
                    chunks: list[bytes] = []
                    size = 0
                    exported = 0
                    try:
                        while exported < EXPORT_MAX_ROWS:
                            # Audit18 auth M1: revalidate the
                            # session/key on fresh state before every
                            # page (see helper) -- an eviction during
                            # paging aborts the export, it does not
                            # disclose the remaining pages.
                            user, actor = self._revalidate_read_actor(
                                user, actor)
                            # Keyset paging: deep exports stay index seeks
                            # and concurrent inserts cannot shift pages.
                            # Audit13 data-L8: count once, on
                            # the first page; later pages skip
                            # the full-table recount.
                            page = app.tables.list_rows(
                                name, actor, limit=100, cursor=cursor,
                                skip_total=cursor is not None)
                            if page["total"] is not None:
                                total = page["total"]
                            stop = False
                            for row in page["rows"]:
                                if exported >= EXPORT_MAX_ROWS:
                                    stop = True
                                    break
                                encoded = json.dumps(
                                    row, ensure_ascii=False,
                                    allow_nan=False).encode("utf-8")
                                extra = len(encoded) + (1 if chunks else 0)
                                if size + extra > EXPORT_MAX_BYTES:
                                    stop = True
                                    break
                                chunks.append(encoded)
                                size += extra
                                exported += 1
                            cursor = page["next_cursor"]
                            if stop or cursor is None or not page["rows"]:
                                break
                    except (PermissionDenied, ApiError):
                        app.audit_event_surviving_restore(
                            user["email"], "data.export",
                            "denied", target=f"table:{name}")
                        raise
                    truncated = total > exported
                    body = (
                        b'{"ok": true, "data": {"table": '
                        + json.dumps(name, ensure_ascii=False).encode()
                        + b', "rows": [' + b",".join(chunks)
                        + b'], "total": ' + str(total).encode()
                        + b', "exported_rows": ' + str(exported).encode()
                        + b', "truncated": '
                        + (b"true" if truncated else b"false") + b"}}")
                    # Audit18 auth M1: final revalidation AFTER
                    # paging (the last page may have been read
                    # across an eviction). Audit20 auth M1: the
                    # send itself holds NO write lock/guard -- it
                    # goes out in bounded chunks with fresh
                    # revalidation per chunk, so a slow reader
                    # cannot block cross-instance eviction and an
                    # eviction mid-send aborts the body short.
                    try:
                        with app._write_lock:
                            user, actor = \
                                self._revalidate_read_actor_locked(
                                    user, actor)
                        _revalidate = self._chunk_revalidator(
                            user, admin=(
                                getattr(self, "_key_scopes",
                                        None) is not None
                                and actor.role == "admin"),
                            expected_role=user["role"])
                        sent = self._send(
                            200, body,
                            "application/json; charset=utf-8",
                            started, chunk_revalidate=_revalidate)
                    except (PermissionDenied, ApiError):
                        app.audit_event_surviving_restore(
                            user["email"], "data.export",
                            "denied", target=f"table:{name}")
                        raise
                    if self.command == "HEAD" or sent == len(body):
                        app.audit_event_surviving_restore(
                            user["email"], "data.export", "success",
                            target=f"table:{name}",
                            details={"rows_exported": exported,
                                     "total": total,
                                     "truncated": truncated})
                    else:
                        app.audit_event_surviving_restore(
                            user["email"], "data.export", "denied",
                            target=f"table:{name}",
                            details={"rows_exported": exported,
                                     "total": total,
                                     "truncated": truncated,
                                     "bytes_sent": sent,
                                     "complete": False})
                    return None

                if len(rest) == 3 and rest[2] == "export.csv" \
                        and method == "GET":
                    # Task 103 CSV export: same actor/read path as the
                    # JSON export above, so permissions, owner-only
                    # filtering and hidden-column redaction are
                    # identical. Every cell is formula-safe (Task 95
                    # contract); caps surface in headers + audit,
                    # never as a silently short file.
                    self._check_origin_rated("data.export")  # Audit2 Low 12
                    user, actor = self._actor(mutating=False,
                                              key_action="read",
                                              key_table=name)
                    # Fuzz round 42: ?filter=... silently exported
                    # everything.
                    _refuse_unknown_query(query, set(), "CSV export")
                    # Audit12 L2: csv_export is charged inside the
                    # try below, after describe + first page prove
                    # read permission -- denied exports must not
                    # burn the owner's session export budget.
                    # Audit6 data-M3: render_csv consumes a lazy
                    # page generator and stops pulling pages once
                    # its byte/row cap is hit.
                    state = {"total": 0, "user": user, "actor": actor}

                    def _export_pages():
                        cursor = None
                        seen = 0
                        while seen < EXPORT_MAX_ROWS:
                            # Audit18 auth M1: per-page revalidation,
                            # as the JSON export above.
                            state["user"], state["actor"] = \
                                self._revalidate_read_actor(
                                    state["user"], state["actor"])
                            page = app.tables.list_rows(
                                name, state["actor"], limit=100,
                                cursor=cursor,
                                skip_total=cursor is not None)
                            if page["total"] is not None:
                                state["total"] = page["total"]
                            for row in page["rows"]:
                                seen += 1
                                yield row
                            cursor = page["next_cursor"]
                            if cursor is None or not page["rows"]:
                                break

                    try:
                        desc = app.tables.describe_table(name, actor)
                        # Fetch page 1 eagerly so permission errors
                        # surface here, not inside the renderer.
                        pages = _export_pages()
                        first = next(pages, None)
                        # Permission proven; now spend the export
                        # budget (Audit12 L2, see above).
                        app.rate_check("csv_export",
                                       ip=self._client_ip(),
                                       user_id=user["id"])
                        rendered = render_csv(
                            export_columns(desc["columns"],
                                           is_admin=actor.is_admin),
                            _chain_first(first, pages))
                        total = state["total"]
                        user, actor = state["user"], state["actor"]
                    except (PermissionDenied, ApiError):
                        app.audit_event_surviving_restore(
                            state["user"]["email"], "data.export",
                            "denied", target=f"table:{name}",
                            details={"format": "csv"})
                        raise
                    truncated = bool(rendered["truncated"]
                                     or total > rendered["exported_rows"])
                    safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", name)
                    # Audit18 auth M1: final revalidation after
                    # rendering. Audit20 auth M1: chunked send
                    # outside lock/guard (see JSON export above).
                    try:
                        with app._write_lock:
                            user, actor = \
                                self._revalidate_read_actor_locked(
                                    user, actor)
                        _revalidate = self._chunk_revalidator(
                            user, admin=(
                                getattr(self, "_key_scopes",
                                        None) is not None
                                and actor.role == "admin"),
                            expected_role=user["role"])
                        sent = self._send(
                            200, rendered["body"],
                            "text/csv; charset=utf-8", started,
                            {"Content-Disposition":
                                 f'attachment; '
                                 f'filename="{safe_name}.csv"',
                             "X-GharBase-Exported-Rows":
                                 str(rendered["exported_rows"]),
                             "X-GharBase-Total-Rows": str(total),
                             "X-GharBase-Truncated":
                                 "true" if truncated else "false"},
                            chunk_revalidate=_revalidate)
                    except (PermissionDenied, ApiError):
                        app.audit_event_surviving_restore(
                            user["email"], "data.export",
                            "denied", target=f"table:{name}",
                            details={"format": "csv"})
                        raise
                    _complete = (self.command == "HEAD"
                                 or sent == len(rendered["body"]))
                    app.audit_event_surviving_restore(
                        user["email"], "data.export",
                        "success" if _complete else "denied",
                        target=f"table:{name}",
                        details={"format": "csv",
                                 "rows_exported":
                                     rendered["exported_rows"],
                                 "total": total,
                                 "truncated": truncated,
                                 **({} if _complete else
                                    {"bytes_sent": sent,
                                     "complete": False})})
                    return None

                if len(rest) in (3, 4) and rest[2] == "import" \
                        and method == "POST" \
                        and (len(rest) == 3 or rest[3] == "preview"):
                    # Task 95 CSV import: the file must already be in
                    # the caller's upload jail (formula/UTF-8 checks
                    # ran at upload). Preview is a dry-run (mapping +
                    # per-row errors, nothing written); import inserts
                    # through TableAPI so permission/owner rules are
                    # the normal write path. Read permission is needed
                    # to see columns, write permission to insert -- a
                    # write-only drop-box actor cannot import.
                    preview_only = len(rest) == 4
                    user, actor = self._actor(
                        mutating=True, key_action="write",
                        key_table=name)
                    app.rate_check("csv_import", ip=self._client_ip(),
                                   user_id=user["id"])
                    body = self._read_json()
                    # Fuzz round 39 (Task 556): unknown keys
                    # ("mod", "mappng") silently fell back to
                    # default mode / auto mapping.
                    _refuse_unknown_keys(
                        body, {"mode", "file_id", "mapping"},
                        "CSV import")
                    mode = body.get("mode") or "all_or_nothing"
                    if mode not in ("all_or_nothing", "skip_errors"):
                        raise _err(400, "validation",
                                   "mode must be all_or_nothing or "
                                   "skip_errors.")
                    try:
                        desc = app.tables.describe_table(name, actor)
                    except PermissionDenied:
                        app.audit_event(user["email"], "data.import",
                                        "denied", target=f"table:{name}")
                        raise
                    file_id = body.get("file_id")
                    if not isinstance(file_id, str) or not file_id:
                        raise _err(400, "validation",
                                   "file_id is required (upload the "
                                   ".csv first).")
                    record = app.storage.get(str(user["id"]), file_id)
                    if record.extension != ".csv":
                        raise _err(
                            400, "csv_not_csv",
                            "Import needs a .csv file; this upload is "
                            f"{record.extension}.")
                    if record.size > MAX_IMPORT_BYTES:
                        raise _err(
                            413, "csv_too_large",
                            "CSV file is too large for import "
                            "(max 5 MiB). Split it into smaller files.")
                    data = app.storage.read_bytes(str(user["id"]),
                                                  file_id)
                    try:
                        plan = preview_csv(data, desc["columns"],
                                           body.get("mapping"))
                    except CsvImportError as exc:
                        raise _err(400, exc.code, exc.message_en,
                                   exc.message_hinglish,
                                   exc.message_hi) from None
                    # Audit5 M5: an API key importing reference
                    # values must hold read scope on the target
                    # table(s) actually mapped, on preview AND
                    # execute -- otherwise insert errors probe
                    # target-row existence the key cannot read.
                    self._require_key_read_targets(
                        name, actor,
                        only_columns={v for v in
                                      plan["mapping"].values() if v})
                    public = {k: v for k, v in plan.items()
                              if k != "valid_rows"}
                    public["table"] = name
                    public["file_id"] = file_id
                    if preview_only:
                        # Audit17 auth M1: preview discloses the
                        # mapping/plan, so revalidate inside the
                        # lock before returning it, exactly like
                        # the execute path below.
                        with app._write_lock:
                            user, actor = \
                                self._revalidate_actor_fresh_locked(
                                    user, actor)
                        # Audit20 auth M1: chunked disclosure
                        # outside lock/guard, revalidated per
                        # chunk (was: guard held across send).
                        return self._ok(
                            200, {"import": public}, started,
                            chunk_revalidate=self._chunk_revalidator(
                                user, admin=(actor.role == "admin")))
                    errors = list(plan["errors"])
                    error_count = plan["error_count"]
                    # Audit7 data-M1/M3: track ids only, never the
                    # full imported rows (wide defaults made the
                    # retained list the memory peak). Landed rows
                    # are fetched + published one at a time, so a
                    # quota stop mid-import has already published +
                    # can audit exactly what landed -- never a 413
                    # that implies nothing landed while rows did.
                    imported_ids: list[int] = []
                    _evicted = None
                    quota_exceeded = False
                    not_attempted = 0
                    webhook_enqueued = 0

                    def _publish_imported(row: dict) -> None:
                        nonlocal webhook_enqueued
                        result = app.publish_row_event(
                            name, "row.created", row,
                            actor=str(user["id"]),
                            defer_deliver_job=True)
                        webhook_enqueued += result.get("enqueued", 0)

                    if mode == "all_or_nothing" and error_count:
                        # Audit18 auth L1: this return discloses the
                        # same mapping/plan/per-row errors as preview,
                        # so it revalidates inside the lock exactly
                        # like preview/execute -- an evicted session
                        # or key gets 401, not the plan.
                        with app._write_lock:
                            user, actor = \
                                self._revalidate_actor_fresh_locked(
                                    user, actor)
                        app.audit_event(
                            user["email"], "data.import", "error",
                            target=f"table:{name}",
                            details={"mode": mode, "imported": 0,
                                     "errors": error_count,
                                     "total_rows": plan["total_rows"]})
                        public.update({"mode": mode, "imported": 0,
                                       "imported_ids": []})
                        return self._ok(
                            200, {"import": public}, started,
                            chunk_revalidate=self._chunk_revalidator(
                                user, admin=(actor.role == "admin")))
                    try:
                        with app._write_lock:
                            # Audit17 auth M1: revalidate session/key
                            # inside the lock before any row lands.
                            user, actor = \
                                self._revalidate_actor_fresh_locked(
                                    user, actor)
                            if mode == "all_or_nothing":
                                receipts = app.tables.insert_many(
                                    name,
                                    [row for _ln, row
                                     in plan["valid_rows"]],
                                    actor, return_ids_only=True,
                                    actor_guard=(
                                        self._actor_guard_callback(
                                            user, admin=(
                                                actor.role
                                                == "admin"))))
                                imported_ids = [r["id"]
                                                for r in receipts]
                            else:
                                valid = plan["valid_rows"]
                                for index, (line, row) in enumerate(valid):
                                    try:
                                        landed = app.tables.insert(
                                            name, row, actor,
                                            actor_guard=(
                                                self
                                                ._actor_guard_callback(
                                                    user, admin=(
                                                        actor.role
                                                        == "admin"))))
                                    except ApiError as exc:
                                        # Audit19 auth M2: evicted
                                        # cross-instance mid-import.
                                        # Rows already landed stay
                                        # (published/audited below);
                                        # no further row lands and
                                        # the plan is not disclosed.
                                        _evicted = exc
                                        not_attempted = \
                                            len(valid) - index
                                        break
                                    except TableQuotaExceeded as exc:
                                        # Stop at the cap: earlier rows
                                        # landed and are published
                                        # below; the rest were not
                                        # attempted. Report partial
                                        # honestly instead of 413.
                                        quota_exceeded = True
                                        not_attempted = \
                                            len(valid) - index
                                        error_count += 1
                                        if len(errors) < 100:
                                            errors.append({
                                                "row": line,
                                                "header": None,
                                                "column": None,
                                                "value": None,
                                                "message_en": str(exc),
                                                "message_hi":
                                                    "जगह की सीमा (quota) "
                                                    "पूरी हो गई; इससे "
                                                    "पहले वाली rows "
                                                    "import हो चुकी हैं, "
                                                    "बाकी नहीं हुईं। "
                                                    "पुराना data मिटाकर "
                                                    "या admin से बोलकर "
                                                    "बाकी rows फिर "
                                                    "import करो।"})
                                        break
                                    except (ConflictError,
                                            TableValidation) as exc:
                                        error_count += 1
                                        if len(errors) < 100:
                                            errors.append({
                                                "row": line,
                                                "header": None,
                                                "column": None,
                                                "value": None,
                                                "message_en": str(exc),
                                                "message_hi":
                                                    "ये row import "
                                                    "नहीं हुई: unique "
                                                    "column की value "
                                                    "पहले से है या data "
                                                    "सही नहीं है।"})
                                    else:
                                        imported_ids.append(landed["id"])
                    except ConflictError:
                        # all_or_nothing: insert_many rolled back.
                        error_count += 1
                        errors.append({
                            "row": None, "header": None, "column": None,
                            "value": None,
                            "message_en": "A unique column value "
                                          "already exists; nothing "
                                          "was imported (whole batch "
                                          "rolled back).",
                            "message_hi": "Unique column की एक value "
                                          "पहले से है; कुछ भी import "
                                          "नहीं हुआ (पूरा batch वापस "
                                          "लिया गया)।"})
                        app.audit_event(
                            user["email"], "data.import", "error",
                            target=f"table:{name}",
                            details={"mode": mode, "imported": 0,
                                     "errors": error_count,
                                     "total_rows": plan["total_rows"]})
                        public.update({"mode": mode, "imported": 0,
                                       "imported_ids": [],
                                       "errors": errors,
                                       "error_count": error_count})
                        # Audit18 auth L1: same disclosure, same
                        # revalidation (the insert ran under the
                        # lock, but a cross-instance eviction can
                        # land before this return).
                        with app._write_lock:
                            user, actor = \
                                self._revalidate_actor_fresh_locked(
                                    user, actor)
                        return self._ok(
                            200, {"import": public}, started,
                            chunk_revalidate=self._chunk_revalidator(
                                user, admin=(actor.role == "admin")))
                    except PermissionDenied:
                        app.audit_event(user["email"], "data.import",
                                        "denied", target=f"table:{name}")
                        raise
                    # Fetch + publish one row at a time (M3, both
                    # modes), outside the write lock; a quota-stopped
                    # import publishes exactly what landed (M1).
                    for row_id in imported_ids:
                        try:
                            landed = app.tables.get(name, row_id, actor)
                        except Exception:
                            landed = {"id": row_id}
                        _publish_imported(landed)
                    if webhook_enqueued:
                        app.enqueue_webhook_deliver_job()
                    app.audit_event(
                        user["email"], "data.import",
                        "success" if imported_ids or not quota_exceeded
                        else "error",
                        target=f"table:{name}",
                        details={"mode": mode,
                                 "imported": len(imported_ids),
                                 "errors": error_count,
                                 "total_rows": plan["total_rows"],
                                 "quota_exceeded": quota_exceeded,
                                 "not_attempted": not_attempted})
                    public.update({
                        "mode": mode, "imported": len(imported_ids),
                        "imported_ids": imported_ids,
                        "errors": errors, "error_count": error_count,
                        "quota_exceeded": quota_exceeded,
                        "not_attempted": not_attempted})
                    # Audit18 auth L1: rows already landed stay
                    # landed (audited above), but the plan/errors
                    # are not disclosed to a session evicted during
                    # the publish loop.
                    if _evicted is not None:
                        raise _evicted
                    with app._write_lock:
                        user, actor = \
                            self._revalidate_actor_fresh_locked(
                                user, actor)
                    return self._ok(
                        200, {"import": public}, started,
                        chunk_revalidate=self._chunk_revalidator(
                            user, admin=(actor.role == "admin")))
                if len(rest) == 3 and rest[2] == "rows" and method == "GET":
                    user, actor = self._actor(mutating=False,
                                              key_action="read",
                                              key_table=name)
                    _refuse_unknown_query(
                        query,
                        {"limit", "offset", "sort", "filter",
                         "cursor"}, "Rows")
                    limit = _int_query(query, "limit", 50)
                    offset = _int_query(query, "offset", 0)
                    sort = (query.get("sort") or [None])[0]
                    filters = []
                    for raw in query.get("filter", []):
                        bits = raw.split(":", 2)
                        if len(bits) != 3:
                            raise _err(400, "validation",
                                       "filter must be column:op:value")
                        try:
                            value = json.loads(
                                bits[2],
                                parse_constant=_reject_json_constant,
                                object_pairs_hook=_no_duplicate_keys)
                        except (ValueError, RecursionError):
                            value = bits[2]
                        filters.append((bits[0], bits[1], value))
                    if any(f[1] == "search_hi" for f in filters):
                        app.rate_check("search_hi",
                                       ip=self._client_ip(),
                                       user_id=user["id"])
                    result = app.tables.list_rows(
                        name, actor, filters=filters or None, sort=sort,
                        limit=limit, offset=offset,
                        cursor=(query.get("cursor") or [None])[0])
                    return self._ok(200, result, started)
                if len(rest) == 3 and rest[2] == "rows" and method == "POST":
                    user, actor = self._actor(mutating=True,
                                              key_action="write",
                                              key_table=name)
                    body = self._read_json()
                    self._require_key_read_targets(
                        name, actor,
                        only_columns=set(body) if isinstance(body, dict)
                        else None)
                    with app._write_lock:
                        # Audit17 auth M1: revalidate session/key
                        # inside the lock before the insert.
                        user, actor = \
                            self._revalidate_actor_fresh_locked(
                                user, actor)
                        row = app.tables.insert(
                            name, body, actor,
                            actor_guard=self._actor_guard_callback(
                                user, admin=(actor.role == "admin")))
                    app.publish_row_event(name, "row.created", row, actor=str(user["id"]))
                    return self._ok(201, {"row": row}, started)
                if len(rest) == 5 and rest[2] == "rows" \
                        and rest[4] == "force-preview" \
                        and method == "GET":
                    # Audit4 L8: admin-only impact preview, counts
                    # only, mutates nothing, audited.
                    user, actor = self._actor(mutating=False,
                                              key_action="read",
                                              key_table=name)
                    if getattr(self, "_key_scopes", None) is not None \
                            or not actor.is_admin:
                        self._audit_denied(
                            "row.force_preview", "not_admin",
                            target=f"table:{name}")
                        raise PermissionDenied(
                            "only an admin can preview force-delete")
                    preview = app.tables.force_delete_preview(
                        name, _row_id(rest[3]), actor)
                    self._revalidate_read_identity()  # Audit20 L1
                    app.audit_event(
                        user["email"], "row.force_preview", "success",
                        target=f"table:{name}",
                        details={
                            "row_id": preview["id"],
                            "references_nullified":
                                preview["references_nullified"],
                            "required_tables":
                                sorted(preview["required_counts"])})
                    return self._ok(200, {"preview": preview}, started)
                if len(rest) == 4 and rest[2] == "rows":
                    row_id = _row_id(rest[3])
                    if method == "GET":
                        user, actor = self._actor(mutating=False,
                                                  key_action="read",
                                                  key_table=name)
                        return self._ok(200, {"row": app.tables.get(
                            name, row_id, actor)}, started)
                    if method == "PATCH":
                        user, actor = self._actor(mutating=True,
                                                  key_action="write",
                                                  key_table=name)
                        body = self._read_json()
                        self._require_key_read_targets(
                            name, actor,
                            only_columns=set(body)
                            if isinstance(body, dict) else None)
                        with app._write_lock:
                            # Audit17 auth M1: see row insert.
                            user, actor = \
                                self._revalidate_actor_fresh_locked(
                                    user, actor)
                            row = app.tables.update(
                                name, row_id, body, actor,
                                actor_guard=self._actor_guard_callback(
                                    user,
                                    admin=(actor.role == "admin")))
                        app.publish_row_event(name, "row.updated", row, actor=str(user["id"]))
                        return self._ok(200, {"row": row}, started)
                    if method == "DELETE":
                        user, actor = self._actor(mutating=True,
                                                  key_action="write",
                                                  key_table=name)
                        # Fuzz round 41: ?forc=true and a JSON
                        # {"force": true} body were both discarded
                        # and a normal delete ran; force=yes also
                        # silently meant non-force.
                        _refuse_unknown_keys(
                            self._read_optional_json(), set(),
                            "Row delete")
                        _refuse_unknown_query(
                            query, {"force"}, "Row delete")
                        _force_raw = (query.get("force")
                                      or [None])[0]
                        if _force_raw not in (None, "1", "true",
                                              "0", "false"):
                            raise _err(
                                400, "validation",
                                "force must be 1, true, 0 or false.")
                        # Audit3 M10: admin force-delete (?force=1)
                        # nullifies nullable restrict references.
                        # API keys never force: session admin only.
                        force = _force_raw in ("1", "true")
                        if force and getattr(self, "_key_scopes", None) is not None:
                            self._audit_denied(
                                "row.force_delete", "api_key",
                                target=f"table:{name}")
                            raise PermissionDenied(
                                "API keys cannot force-delete")
                        with app._write_lock:
                            # Audit17 auth M1: see row insert --
                            # revalidate before reading/deleting.
                            user, actor = \
                                self._revalidate_actor_fresh_locked(
                                    user, actor)
                            try:
                                existing = app.tables.get(
                                    name, row_id, actor)
                            except PermissionDenied:
                                # Audit2 M5: write-only (drop-box)
                                # actor deleting their own row: no
                                # contents to publish, minimal event.
                                existing = {"id": row_id}
                            effects = []
                            try:
                                app.tables.delete(
                                    name, row_id, actor,
                                    effects_out=effects, force=force,
                                    actor_guard=(
                                        self._actor_guard_callback(
                                            user, admin=(
                                                actor.role
                                                == "admin"))))
                            except PermissionDenied:
                                if force:  # Audit4 L4
                                    self._audit_denied(
                                        "row.force_delete", "not_admin",
                                        target=f"table:{name}")
                                raise
                            except ConflictError:
                                # Audit3 R-2: refusal audited for
                                # admin (generic error to deleter).
                                app.audit_event(
                                    user["email"], "row.delete_refused",
                                    "denied", target=f"table:{name}",
                                    details={"row_id": row_id,
                                             "reason": "referenced",
                                             "force": force})
                                raise
                            if force:
                                forced = [e for e in effects
                                          if e.get("action") ==
                                          "force_nullified"]
                                app.audit_event(
                                    user["email"], "row.force_delete",
                                    "success", target=f"table:{name}",
                                    details={
                                        "row_id": row_id,
                                        "references_nullified": sum(
                                            e.get("count", 1)
                                            for e in forced),
                                        "tables": sorted(
                                            {e["table"]
                                             for e in forced})})
                        app.publish_row_event(name, "row.deleted", existing, actor=str(user["id"]))
                        # Audit3 R-3: set_null children are visible.
                        # Audit4 M2: effects are bounded (sample +
                        # one summary per group); publish with the
                        # deliver job deferred so one delete
                        # enqueues O(1) jobs, not one per child.
                        webhook_enqueued = 0
                        for eff in effects:
                            if eff.get("row_id") is None:
                                child_row = {
                                    "id": None, "bulk": True,
                                    "bulk_count": eff.get("count", 0),
                                    eff["column"]: None}
                            else:
                                child_row = {
                                    "id": eff["row_id"],
                                    "owner_id": eff["owner_id"],
                                    eff["column"]: None}
                            published = app.publish_row_event(
                                eff["table"], "row.updated", child_row,
                                actor=str(user["id"]),
                                defer_deliver_job=True)
                            webhook_enqueued += published.get(
                                "enqueued", 0)
                        if webhook_enqueued:
                            app.enqueue_webhook_deliver_job()
                        nulled = [e for e in effects
                                  if e.get("action", "set_null") ==
                                  "set_null"]
                        if nulled:
                            app.audit_event(
                                user["email"], "row.set_null", "success",
                                target=f"table:{name}",
                                details={"row_id": row_id,
                                         "children_nulled": sum(
                                             e.get("count", 1)
                                             for e in nulled),
                                         "tables": sorted(
                                             {e["table"]
                                              for e in nulled})})

                        # Audit11 data-L6: non-admins get counts
                        # only for children they may read; exact
                        # totals stay in the audit log / admin
                        # force path. effects_published/truncated
                        # must not oracle other owners either.
                        # Audit14 L1: judge the ACTOR, not the
                        # account role -- an admin-owned write-only
                        # API key is a member actor (admin only with
                        # an admin scope for this table) and must not
                        # inherit the owner's exact totals.
                        if actor.is_admin:
                            visible_effects = effects
                            children_nullified = sum(
                                e.get("count", 1) for e in effects)
                        else:
                            visible_effects = [
                                e for e in effects
                                if e.get("visible_count", 0) > 0]
                            children_nullified = sum(
                                e.get("visible_count", 0)
                                for e in effects)
                        result = {"deleted": True, "id": row_id,
                                  "children_nullified":
                                      children_nullified,
                                  "effects_published":
                                      len(visible_effects),
                                  "effects_truncated": any(
                                      e.get("truncated")
                                      for e in visible_effects)}
                        if force:
                            # Task 156: dashboard shows the audit
                            # facts (same numbers audit-logged).
                            forced = [e for e in effects
                                      if e.get("action") ==
                                      "force_nullified"]
                            result["force"] = True
                            result["references_nullified"] = sum(
                                e.get("count", 1) for e in forced)
                            result["tables"] = sorted(
                                {e["table"] for e in forced})
                        return self._ok(200, result, started)
            raise _err(404, "not_found", "Route not found.")

        def _files_route(self, rest, method, query, started):
            if len(rest) == 1 and method == "POST":
                user, actor = self._actor(mutating=True)
                # Fuzz round 42: ?overwrite=true was ignored.
                _refuse_unknown_query(query, {"filename"}, "Upload")
                # Upload preset checked before the body is read/stored.
                app.rate_check("upload", ip=self._client_ip(),
                               user_id=user["id"])
                filename = (query.get("filename") or [None])[0] \
                    or self.headers.get("X-Filename")
                if not filename:
                    raise _err(400, "validation",
                               "filename query parameter is required.")
                # Task 53: stream socket -> jail in chunks, never whole
                # in RAM, and do NOT hold the app write lock: storage
                # reserves quota under its own brief lock and streams
                # lock-free (M2), so concurrent uploads and other
                # mutations no longer queue behind one big file.
                length = self._content_length(app.storage.max_file_bytes)

                def _consumed(count):
                    # Keep Task 42's _pending_body truthful while
                    # streaming, else _send would drain/close a
                    # healthy connection after a successful upload.
                    if self._pending_body is not None:
                        self._pending_body = max(
                            0, self._pending_body - count)

                # Audit17 auth M1: streaming stays lock-free (Task
                # 53), but the commit must not land after an
                # eviction that completed while the body streamed.
                # storage.store enters this guard immediately before
                # its commit section and holds it across the commit:
                # revalidate the session inside _write_lock there, so
                # either the file commits before the eviction
                # serialises, or the dead session refuses and no
                # stored file is left behind.
                @contextlib.contextmanager
                def _commit_guard():
                    # Audit19 auth M2: revalidate fresh, then hold
                    # the cross-instance guard across the commit --
                    # an eviction committed on another instance
                    # while the body streamed refuses here and no
                    # stored file is left behind; one arriving
                    # during the commit waits behind the guard.
                    with app._write_lock:
                        self._revalidate_actor_locked(user)
                        with self._actor_write_guard(user):
                            yield

                record = app.storage.store(
                    str(user["id"]), filename,
                    _BoundedBodyReader(self.rfile, length, _consumed),
                    expected_size=length, commit_guard=_commit_guard)
                return self._ok(201, {"file": _file_dict(record)}, started)
            if len(rest) == 1 and method == "GET":
                user, actor = self._actor(mutating=False)
                # Fuzz round 42: ?limt=1 returned the default page.
                _refuse_unknown_query(
                    query, {"limit", "offset"}, "Files")
                records = app.storage.list_files(
                    str(user["id"]),
                    limit=_int_query(query, "limit", 100),
                    offset=_int_query(query, "offset", 0))
                return self._ok(200, {"files": [_file_dict(r)
                                                for r in records]}, started)
            if len(rest) == 3 and rest[2] == "preview" and method == "GET":
                _refuse_unknown_query(query, set(), "File preview")
                # Task 94: header-only preview metadata, owner-only
                # (same NotFound for "not yours" as download), session
                # only like every file route. Nothing is decoded.
                self._check_origin_rated("file.preview")
                user, actor = self._actor(mutating=False)
                app.rate_check("file_preview", ip=self._client_ip(),
                               user_id=user["id"])  # Audit7 data L7
                record, handle = app.storage.open_stream(
                    str(user["id"]), rest[1])
                with handle:
                    preview = preview_metadata(record, handle)
                # Audit18 auth M1 (same shape, bounded scan): an
                # eviction during the preview scan refuses the
                # metadata instead of disclosing it after.
                with app._write_lock:
                    user = self._revalidate_actor_locked(user)
                return self._ok(
                    200, {"preview": preview}, started,
                    chunk_revalidate=self._chunk_revalidator(user))
            if len(rest) == 2 and method == "GET":
                # Fuzz round 42: ?inline=1 was ignored.
                _refuse_unknown_query(query, set(), "File download")
                self._check_origin_rated("file.download")  # Audit2 Low 12
                user, actor = self._actor(mutating=False)
                info = app.storage.serving_info(str(user["id"]), rest[1])
                # Task 53: stream from disk; file size is not RAM size.
                _record, handle = app.storage.open_stream(
                    str(user["id"]), rest[1])
                with handle:
                    # Audit18 auth M1: revalidate before the first
                    # byte (an eviction during serving_info/open
                    # refuses with a clean 401, no headers sent),
                    # then before EVERY chunk inside _write_lock.
                    # Logout-all / password change / deactivation
                    # mid-stream therefore aborts the download: the
                    # connection closes short of Content-Length and
                    # no further chunk is read or written. Bytes
                    # already in kernel/client buffers before the
                    # eviction cannot be recalled -- the abort bounds
                    # disclosure to those plus at most the one chunk
                    # whose write was in flight, unlike the old
                    # copyfileobj stream that ran to completion.
                    # (Backup download instead holds the lock across
                    # the whole stream; a user file download must not
                    # block eviction behind a slow reader, so it
                    # revalidates per chunk and aborts.)
                    with app._write_lock:
                        user = self._revalidate_actor_locked(user)
                    self.send_response(200)
                    sent = set()
                    for name, value in info.headers.items():
                        self.send_header(name, value)
                        sent.add(name.lower())
                    for name, value in SECURITY_HEADERS.items():
                        if name.lower() not in sent:
                            self.send_header(name, value)
                    self.send_header("X-Request-Id", self._rid)
                    self.end_headers()
                    aborted = False
                    while True:
                        chunk = handle.read(64 * 1024)
                        if not chunk:
                            break
                        try:
                            with app._write_lock:
                                user = self._revalidate_actor_locked(
                                    user)
                        except ApiError:
                            aborted = True
                            break
                        self.wfile.write(chunk)
                    if aborted:
                        # Headers (200 + Content-Length) are already
                        # out; closing short is the honest abort --
                        # never pad, never keep-alive past it.
                        self.close_connection = True
                        self._log(401, started)
                        return None
                self._log(200, started)
                return None
            if len(rest) == 2 and method == "DELETE":
                user, actor = self._actor(mutating=True)
                _refuse_unknown_query(query, set(), "File delete")
                # Fuzz round 42: a {"force": true} body was read
                # and discarded; this route takes no body at all.
                if self._read_body(cfg.max_body_bytes):
                    raise _err(400, "validation",
                               "File delete me body nahi chalta.")
                with app._write_lock:
                    # Audit17 auth M1: revalidate inside the lock
                    # before the delete. Audit19 auth M2: the
                    # cross-instance guard is held across the
                    # delete itself.
                    user, actor = self._revalidate_actor_fresh_locked(
                        user, actor)
                    with self._actor_write_guard(
                            user, admin=(actor.role == "admin")):
                        app.storage.delete(str(user["id"]), rest[1])
                app.audit_event(user["email"], "file.delete", "success",
                                target=f"file:{rest[1]}")  # Audit3 V-3
                return self._ok(200, {"deleted": True, "id": rest[1]},
                                started)
            raise _err(404, "not_found", "Route not found.")

        def _events_route(self, query, started):
            user, actor = self._actor(mutating=False)
            _refuse_unknown_query(query, {"table"}, "Events")
            table = (query.get("table") or [None])[0]
            if not table:
                raise _err(400, "validation",
                           "table query parameter is required.")
            session_token = self._session_token()
            # Audit18 auth L3: revalidate + permission-check +
            # subscribe inside _write_lock -- the same lock every
            # eviction route holds while revoking sessions and
            # closing this owner's streams. A subscribe therefore
            # serialises either before the eviction (and the
            # eviction then closes it) or after it (and the dead
            # session refuses here), never slipping in between and
            # streaming post-eviction rows until reauthorization.
            with app._write_lock:
                user, actor = self._revalidate_actor_fresh_locked(
                    user, actor)
                # Audit19 auth M2: subscribe under the
                # cross-instance guard (brief; the stream itself
                # reauthorizes on its interval, and a cross-
                # instance eviction cannot close this process's
                # bus -- see REPORT limits).
                with self._actor_write_guard(
                        user, admin=(actor.role == "admin")):
                    # Permission check BEFORE subscribing (deny
                    # by default): describe_table raises
                    # PermissionDenied/NotFound as appropriate.
                    desc = app.tables.describe_table(table, actor)
                    if actor.is_admin or not desc["owner_only"]:
                        topic = f"table.{table}"
                    else:
                        topic = f"table.{table}.owner.{actor.user_id}"
                    # Task 74 (audit H2/M16): per-user cap with an honest
                    # refusal, and a per-subscriber filter so this
                    # stream can only ever carry rows as THIS user may
                    # see them.
                    try:
                        sub = app.bus.subscribe(
                            topic, owner_key=str(user["id"]),
                            transform=app.sse_event_filter(
                                table, user["id"]),
                            session_key=self._sse_session_key(
                                session_token))
                    except RealtimeError as exc:
                        if "cap reached" in str(exc):
                            raise _err(
                                429, "too_many_streams",
                                "Too many live streams open at once. Close "
                                "some and try again.",
                                headers={"Retry-After": "30"}) from exc
                        raise
            self.send_response(200)
            for name, value in SECURITY_HEADERS.items():
                if name != "Cache-Control":
                    self.send_header(name, value)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            # Stream owns the connection until it ends, then it closes.
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("X-Request-Id", self._rid)
            self.end_headers()
            self._log(200, started)
            try:
                self.wfile.write(b": connected\n\n")
                self.wfile.flush()
                for frame in sub.stream(
                        heartbeat_seconds=app.heartbeat_seconds,
                        reauthorize=lambda: app.sse_reauthorize(
                            table, topic, user["id"], session_token),
                        reauthorize_seconds=app.sse_reauthorize_seconds):
                    self.wfile.write(frame.encode("utf-8"))
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, TimeoutError,
                    OSError):
                pass
            finally:
                sub.close()
                self.close_connection = True

        def _reports_route(self, rest, method, started):
            try:
                return self._reports_route_inner(rest, method, started)
            except ApiError as exc:
                if exc.status in (401, 403):  # Audit4 L4
                    self._audit_denied("report.access", exc.code,
                                       target="reports")
                raise

        def _reports_route_inner(self, rest, method, started):
            # Task 118: aggregates-only Hindi summary. Every route is
            # admin-session only; API keys never reach here (the
            # _actor admin gate refuses key auth on non-table routes).
            if rest == ["reports"] and method == "GET":
                user, actor = self._actor(mutating=False, admin=True)
                return self._ok(
                    200, {"schedule": app.report_schedule_status()},
                    started)
            if rest == ["reports", "schedule"] and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                body = self._read_json()
                # Audit10 auth L1: disabling scheduled reports or
                # lowering retention (which prunes report history
                # immediately on save) is a destructive act a stolen
                # session must not do alone -- mirror of the Audit9
                # M3 backup-schedule rule. Enabling / raising
                # retention stays session-only. Ill-typed values
                # fall through to the 400 validation in
                # set_report_schedule and change nothing.
                # Audit16 auth M2: the Audit15 pattern -- hold
                # _write_lock across revalidation + destructive
                # judgement + step-up + rate charge + apply, so a
                # request judged non-destructive (or proved on the
                # old password) before a concurrent enable/raise or
                # eviction cannot disable/prune after it: either it
                # serialises first, or it re-judges/revalidates on
                # fresh state and the step-up (or dead session)
                # refuses it.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    _ret = body.get("retention",
                                    REPORT_RETENTION_DEFAULT)

                    def _judge_report_destructive():
                        _status = app.report_schedule_status()
                        _has_row = (app._report_schedule_row()
                                    is not None)
                        # Audit16 auth L1: uncapped count too.
                        _history_count = max(
                            len(_status["history"]),
                            count_reports(app.reports_dir))
                        return (
                            (body.get("enabled") is False
                             and _status["enabled"])
                            or (_status["enabled"]
                                and _status["cadence"] == "daily"
                                and body.get("cadence") == "weekly")
                            # Audit29 auth L1: retiming an enabled
                            # schedule so its next run moves later
                            # (weekday/daily_at) is weakening too.
                            or _schedule_retiming_postpones(
                                _status, body,
                                default_daily_at="08:00")
                            or (_has_row
                                and body.get("deliver_outbox") is True
                                and not _status["deliver_outbox"])
                            or (isinstance(_ret, int)
                                and not isinstance(_ret, bool)
                                and 1 <= _ret <= REPORT_RETENTION_MAX
                                and ((_has_row
                                      and _ret
                                      < _status["retention"])
                                     or _ret < _history_count)))
                    # Audit18 auth L4: weakening cadence daily ->
                    # weekly on a live schedule, or turning
                    # deliver_outbox on for an existing schedule,
                    # is destructive too -- a stolen session must
                    # not cut report frequency 7x or start outbox
                    # delivery alone. First creation / strengthening
                    # (weekly -> daily, deliver off) stays
                    # session-only, like enabling.
                    _destructive = _judge_report_destructive()
                    _proof = None
                    if _destructive:
                        # Audit13 L1 pattern: proof before bucket
                        # charge.
                        _proof = self._require_step_up(
                            user, body, "report.schedule",
                            target=REPORT_SCHEDULE_NAME,
                            details={"enabled": body.get("enabled"),
                                     "cadence": body.get("cadence"),
                                     "daily_at": body.get("daily_at"),
                                     "weekday": body.get("weekday"),
                                     "deliver_outbox":
                                         body.get("deliver_outbox"),
                                     "retention": _ret},
                            failure_surface="report_manage")
                    app.rate_check("report_manage",
                                   ip=self._client_ip(),
                                   user_id=user["id"])  # Audit4 L5
                    body.pop("admin_password", None)
                    # Audit19 auth M1: guard across re-judgement +
                    # apply. A schedule enabled/raised on another
                    # instance since the first judgement makes
                    # this destructive now: unproved, it refuses
                    # instead of disabling/pruning session-only.
                    with self._actor_write_guard(
                            user, admin=True,
                            password_hash=(
                                _proof["password_hash"]
                                if _proof else None)):
                        if _proof is None and \
                                _judge_report_destructive():
                            raise _err(
                                401, "step_up_failed",
                                "Confirmation password is wrong. "
                                "You are still logged in -- try "
                                "again with the correct password.")
                        schedule = app.set_report_schedule(
                            body, actor=user["email"])
                return self._ok(200, {"schedule": schedule}, started)
            if rest == ["reports", "schedule", "run"] \
                    and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                app.rate_check("report_manage", ip=self._client_ip(),
                               user_id=user["id"])  # Audit4 L5
                # Fuzz round 41: {"deliver_outbox": false} was
                # discarded and the stored schedule ran as-is.
                _refuse_unknown_keys(
                    self._read_optional_json(), set(), "Report run")
                # Audit17 auth M1: revalidate the admin session
                # inside _write_lock across the enqueue.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    with self._actor_write_guard(user, admin=True):
                        result = app.run_report_schedule_now(
                            actor=user["email"])
                return self._ok(202, result, started)
            if len(rest) == 2 and method == "GET":
                user, actor = self._actor(mutating=False, admin=True)
                report = read_report(app.reports_dir, rest[1])
                if report is None:
                    raise _err(404, "not_found", "Report not found.")
                return self._ok(200, {"report": report}, started)
            raise _err(404, "not_found", "Route not found.")

        def _backup_route(self, rest, method, started):
            def _create_guarded(user, make):
                """Audit21 auth M1: backup create without holding
                _write_lock across the snapshot. Revalidate the
                admin briefly under _write_lock, run the long
                create under _backup_lock only (eviction routes
                take _write_lock, so logout-all / password change
                / deactivate proceed during the copy), then
                revalidate + cross-instance guard + deferred
                finalize (Audit19 M2 / Audit20 L2) briefly under
                _backup_lock -> _write_lock: an admin evicted
                during creation gets no backup -- the new file
                is deleted, nothing pruned, no success audit."""
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                with app._backup_lock:
                    backup = make(user)
                    pending = backup.pop("_pending_finalize", None)
                    try:
                        with app._write_lock:
                            user = self._revalidate_actor_locked(
                                user, admin=True)
                            with self._actor_write_guard(
                                    user, admin=True):
                                if pending is not None:
                                    app._finalize_backup_create(
                                        pending)
                    except ApiError:
                        (app.backups_dir
                         / backup["filename"]).unlink(
                             missing_ok=True)
                        raise
                return backup

            def _verify_guarded(user, make):
                """Audit21 auth M1: verify without holding
                _write_lock across the archive read (decrypt +
                hash-verify scale with size). Brief revalidate
                before, long verify under _backup_lock inside
                the app method, brief revalidate + guard after:
                an admin evicted during the verify receives no
                summary (401), and eviction itself never queues
                behind the read."""
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                result = make(user)
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    with self._actor_write_guard(
                            user, admin=True):
                        pass
                return user, result

            if len(rest) == 1 and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                app.rate_check("backup_manage", ip=self._client_ip(),
                               user_id=user["id"])  # Audit7 M6
                # Fuzz round 39 (Task 556): {"encrypt": true} was
                # discarded and a PLAIN backup created -- the
                # caller believed it encrypted. No keys are
                # accepted here; encrypted is its own route.
                _refuse_unknown_keys(
                    self._read_optional_json(), set(), "Backup")
                backup = _create_guarded(
                    user,
                    lambda u: app.create_backup_file(
                        actor=u["email"], defer_finalize=True))
                return self._ok(201, {"backup": backup}, started)
            if rest == ["backup", "encrypted"] and method == "POST":
                # Task 66: opt-in encrypted backup. Password in the JSON
                # body (never a query string, never logged); weak
                # password / missing libsodium refuse before any write.
                user, actor = self._actor(mutating=True, admin=True)
                app.rate_check("backup_manage", ip=self._client_ip(),
                               user_id=user["id"])  # Audit7 M6
                body = self._read_json()
                _refuse_unknown_keys(body, {"password"},
                                     "Encrypted backup")
                backup = _create_guarded(
                    user,
                    lambda u: app.create_encrypted_backup_file(
                        body.get("password"), actor=u["email"],
                        defer_finalize=True))
                return self._ok(201, {"backup": backup}, started)
            if len(rest) == 1 and method == "GET":
                user, actor = self._actor(mutating=False, admin=True)
                names = sorted(p.name for p in app.backups_dir.glob("*.zip"))
                enc_names = sorted(
                    p.name for p in app.backups_dir.glob("*.gbenc"))
                status = libsodium_status()
                return self._ok(200, {"backups": names,
                                      "encrypted_backups": enc_names,
                                      "schedule":
                                          app.backup_schedule_status(),
                                      "encrypted": False,
                                      "encryption_available":
                                          status["available"],
                                      "encryption_note_hi":
                                          ENC_BACKUP_NOTE["warning_hi"],
                                      "encryption_note_hinglish":
                                          ENC_BACKUP_NOTE["warning_hinglish"],
                                      "encryption_note_en":
                                          ENC_BACKUP_NOTE["warning_en"],
                                      **BACKUP_WARNING}, started)
            # Task 87: backup schedule (admin only). GET = status
            # (last/next/failures), POST = save settings, POST run =
            # enqueue one scheduled-style backup now.
            if rest == ["backup", "schedule"] and method == "GET":
                user, actor = self._actor(mutating=False, admin=True)
                return self._ok(
                    200, {"schedule": app.backup_schedule_status()},
                    started)
            if rest == ["backup", "schedule"] and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                body = self._read_json()
                # Audit9 M3: disabling scheduled backups or lowering
                # retention (which prunes immediately on save) is a
                # destructive act a stolen session must not do alone.
                # Enabling / raising retention stays session-only.
                # Ill-typed values fall through to the 400 validation
                # in set_backup_schedule and change nothing.
                # Audit16 auth M2: the Audit15 pattern -- hold
                # _write_lock across revalidation + destructive
                # judgement + step-up + rate charge + apply, so a
                # request judged non-destructive (or proved on the
                # old password) before a concurrent enable/raise or
                # eviction cannot silently stop future backups or
                # prune history after it.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    _ret = body.get("retention",
                                    BACKUP_RETENTION_DEFAULT)

                    def _judge_backup_destructive():
                        _status = app.backup_schedule_status()
                        _has_row = (app._backup_schedule_row()
                                    is not None)
                        return (
                            (body.get("enabled") is False
                             and _status["enabled"])
                            or (_status["enabled"]
                                and _status["cadence"] == "daily"
                                and body.get("cadence") == "weekly")
                            # Audit29 auth L1: retiming an enabled
                            # schedule so its next run moves later
                            # (weekday/daily_at) is weakening too.
                            or _schedule_retiming_postpones(
                                _status, body,
                                default_daily_at="02:30")
                            or (isinstance(_ret, int)
                                and not isinstance(_ret, bool)
                                and 1 <= _ret <= BACKUP_RETENTION_MAX
                                and ((_has_row
                                      and _ret
                                      < _status["retention"])
                                     or _ret
                                     < _status["scheduled_count"])))
                    # Audit18 auth L4: daily -> weekly on a live
                    # schedule is the Audit9 M3 harm in weaker form
                    # (future backups cut 7x by a stolen session);
                    # first creation / weekly -> daily stays
                    # session-only, like enabling.
                    _destructive = _judge_backup_destructive()
                    _proof = None
                    if _destructive:
                        # Audit13 L1: proof before any bucket charge;
                        # a failed proof spends backup_proof, never
                        # the backup_manage bucket that gates
                        # creating a backup.
                        _proof = self._require_step_up(
                            user, body, "backup.schedule",
                            target=BACKUP_SCHEDULE_NAME,
                            details={"enabled": body.get("enabled"),
                                     "cadence": body.get("cadence"),
                                     "daily_at": body.get("daily_at"),
                                     "weekday": body.get("weekday"),
                                     "retention": _ret},
                            failure_surface="backup_proof")
                    app.rate_check("backup_manage",
                                   ip=self._client_ip(),
                                   user_id=user["id"])  # Audit7 M6
                    body.pop("admin_password", None)
                    # Audit19 auth M1: guard across re-judgement +
                    # apply (see report schedule).
                    with self._actor_write_guard(
                            user, admin=True,
                            password_hash=(
                                _proof["password_hash"]
                                if _proof else None)):
                        if _proof is None and \
                                _judge_backup_destructive():
                            raise _err(
                                401, "step_up_failed",
                                "Confirmation password is wrong. "
                                "You are still logged in -- try "
                                "again with the correct password.")
                        schedule = app.set_backup_schedule(
                            body, actor=user["email"])
                return self._ok(200, {"schedule": schedule}, started)
            if rest == ["backup", "schedule", "run"] \
                    and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                app.rate_check("backup_manage", ip=self._client_ip(),
                               user_id=user["id"])  # Audit7 M6
                # Fuzz round 41: {"retention": 1} was discarded
                # and pruning used the stored retention.
                _refuse_unknown_keys(
                    self._read_optional_json(), set(), "Backup run")
                # Audit17 auth M1: revalidate inside _write_lock
                # across the enqueue.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    with self._actor_write_guard(user, admin=True):
                        result = app.run_backup_schedule_now(
                            actor=user["email"])
                return self._ok(202, result, started)
            # Restore-from-upload: verify first (nothing changes), then
            # restore only with the explicit confirmation header.
            if rest == ["backup", "restore", "verify"] and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                app.rate_check("backup_manage", ip=self._client_ip(),
                               user_id=user["id"])  # Audit7 M6
                upload = self._read_upload_to_tempfile(
                    app.max_backup_upload_bytes)
                try:
                    # Audit17 auth M1 + Audit21 auth M1: revalidate
                    # before/after, verify itself without
                    # _write_lock (see _verify_guarded).
                    user, summary = _verify_guarded(
                        user,
                        lambda u: app.verify_uploaded_backup(
                            upload,
                            password=self._password_header(
                                "X-Backup-Password")))
                finally:
                    upload.unlink(missing_ok=True)
                log.info("backup restore verify ok admin_id=%s "
                         "created_at=%s files=%s rid=%s",
                         user["id"], summary["created_at"],
                         summary["file_count"], self._rid)
                return self._ok(
                    200, {"backup": summary}, started,
                    chunk_revalidate=self._chunk_revalidator(
                        user, admin=True))
            if rest == ["backup", "restore"] and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                # Audit13 L1: no backup_manage pre-charge -- restore
                # is incident recovery; failed proofs spend the
                # separate backup_proof bucket after the fact and a
                # correct proof is never bucket-gated.
                if self.headers.get("X-Confirm-Restore") != \
                        RESTORE_CONFIRMATION:
                    # Refuse before reading the (possibly huge) body.
                    self._charge_best_effort("backup_proof", user)
                    self.close_connection = True
                    raise _err(409, "confirmation_required",
                               "Restore needs header X-Confirm-Restore: "
                               "RESTORE. Nothing was changed.")
                # Audit8 M1: restore replaces ALL data with an
                # attacker-chosen DB whose admin password the
                # attacker knows -- persistence past session/key
                # revocation. The acting admin's own password
                # (X-Admin-Password header; binary body, like
                # X-Backup-Password) is required, checked BEFORE
                # the possibly huge upload is read.
                self._require_step_up(
                    user, {}, "backup.restore",
                    supplied=self._password_header("X-Admin-Password") or "",
                    failure_surface="backup_proof")
                self._charge_best_effort("backup_proof", user)
                upload = self._read_upload_to_tempfile(
                    app.max_backup_upload_bytes)
                try:
                    # Audit15 auth M2: the pre-upload proof above
                    # only gates reading the body. Revalidate the
                    # session AND re-prove the password briefly
                    # inside _write_lock after the upload read;
                    # an eviction during the upload refuses here.
                    with app._write_lock:
                        user = self._revalidate_actor_locked(
                            user, admin=True)
                        _proof = self._require_step_up(
                            user, {}, "backup.restore",
                            supplied=self._password_header(
                                "X-Admin-Password") or "",
                            failure_surface="backup_proof")
                        with self._actor_write_guard(
                                user, admin=True,
                                password_hash=_proof["password_hash"]):
                            pass
                    # Audit21 auth M1: decrypt / verify / safety
                    # backup / staging extract now run under
                    # _backup_lock only, so same-instance
                    # eviction proceeds during them; the acting
                    # admin is rechecked (session + admin +
                    # proved hash + cross-instance guard) inside
                    # _write_lock immediately before the swap
                    # (pre_swap_check), and only the swap itself
                    # holds _write_lock. The guard is released
                    # for the swap: restore replaces the DB file
                    # the guard locks (multi-instance restore
                    # limit, as before).
                    def _pre_swap():
                        self._revalidate_actor_locked(
                            user, admin=True)
                        with self._actor_write_guard(
                                user, admin=True,
                                password_hash=_proof["password_hash"]):
                            pass
                    result = app.restore_uploaded_backup(
                        upload, admin_id=user["id"],
                        password=self._password_header(
                            "X-Backup-Password"),
                        pre_swap_check=_pre_swap)
                    # Audit18 auth L3: restore revokes every
                    # session; every SSE stream ends with them.
                    app.bus.close_all()
                finally:
                    upload.unlink(missing_ok=True)
                return self._ok(200, {"restore": result}, started,
                                {"Set-Cookie": clear_cookie_header(
                                    secure=app.secure_cookies)})
            if len(rest) == 3 and rest[2] == "verify" and method == "GET":
                user, actor = self._actor(mutating=False, admin=True)
                app.rate_check("backup_manage", ip=self._client_ip(),
                               user_id=user["id"])  # Audit7 M6
                # Audit17 auth M1 + Audit21 auth M1: see
                # _verify_guarded.
                user, backup = _verify_guarded(
                    user, lambda u: app.verify_backup_file(rest[1]))
                return self._ok(
                    200, {"backup": backup}, started,
                    chunk_revalidate=self._chunk_revalidator(
                        user, admin=True))
            if len(rest) == 3 and rest[2] == "verify" and method == "POST":
                # Encrypted file verify: password in JSON body.
                user, actor = self._actor(mutating=True, admin=True)
                app.rate_check("backup_manage", ip=self._client_ip(),
                               user_id=user["id"])  # Audit7 M6
                body = self._read_json()
                _refuse_unknown_keys(body, {"password"}, "Backup")
                user, backup = _verify_guarded(
                    user,
                    lambda u: app.verify_backup_file(
                        rest[1], password=body.get("password")))
                return self._ok(
                    200, {"backup": backup}, started,
                    chunk_revalidate=self._chunk_revalidator(
                        user, admin=True))
            if len(rest) == 3 and rest[2] == "restore" and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                body = self._read_json()
                _refuse_unknown_keys(
                    body, {"password", "admin_password"}, "Backup")
                # Audit8 M1: step-up (admin_password; the body's
                # "password" is the encrypted-backup password and
                # must never double as step-up). Audit13 L1:
                # failed proof -> backup_proof bucket; correct
                # proof never gated by a burned bucket.
                # Audit21 auth M1: revalidate + step-up + guard
                # briefly under _write_lock, then the long
                # decrypt/extract under _backup_lock only, with
                # the acting admin rechecked before the success
                # audit (post_restore_check): an admin evicted
                # during the extract gets no restored tree.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    _proof = self._require_step_up(
                        user, body, "backup.restore", target=rest[1],
                        failure_surface="backup_proof")
                    self._charge_best_effort("backup_proof", user)
                    with self._actor_write_guard(
                            user, admin=True,
                            password_hash=_proof["password_hash"]):
                        pass

                def _post_restore():
                    with app._write_lock:
                        self._revalidate_actor_locked(
                            user, admin=True)
                        with self._actor_write_guard(
                                user, admin=True,
                                password_hash=_proof["password_hash"]):
                            pass
                restored = app.restore_backup_file(
                    rest[1], actor=user["email"],
                    password=body.get("password"),
                    post_restore_check=_post_restore)
                return self._ok(201, {"restore": restored},
                                started)
            if len(rest) == 3 and rest[2] == "download" and method == "GET":
                self._check_origin_rated("backup.download")  # Audit2 Low 12
                user, actor = self._actor(mutating=False, admin=True)
                # Audit8 M1+L1: a plain backup is the whole DB --
                # download needs the acting admin's own password
                # (X-Admin-Password header; GET has no body). A
                # cross-site top-level navigation (SameSite=Lax
                # cookie) can set neither, so it can no longer force
                # repeated full-backup downloads. Audit13 L1: the
                # old backup_manage pre-charge let wrong-password
                # downloads burn the bucket and block creating a
                # backup; failed proofs now spend the separate
                # backup_proof bucket after the fact, and a correct
                # proof is never bucket-gated.
                # Audit15 auth M2: revalidate + step-up inside
                # _write_lock. Audit20 auth M1: the stream holds
                # NO lock/guard -- bounded chunks with fresh
                # revalidation (session + admin + proved hash)
                # per chunk, so a slow reader cannot block
                # cross-instance eviction and an eviction
                # mid-stream aborts the download short.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    _proof = self._require_step_up(
                        user, {}, "backup.download", target=rest[1],
                        supplied=self._password_header(
                            "X-Admin-Password") or "",
                        failure_surface="backup_proof")
                    self._charge_best_effort("backup_proof", user)
                    # _backup_path is the jail: strict name pattern,
                    # resolved parent must be backups/ itself
                    # (symlink escape denied).
                    path = app._backup_path(rest[1])
                return self._send_backup_download(
                    path, user, started,
                    self._chunk_revalidator(
                        user, admin=True,
                        password_hash=_proof["password_hash"]))
            raise _err(404, "not_found", "Route not found.")

        def _send_backup_download(self, path, user, started,
                                  revalidate=None):
            # Audit7 L12: open ONCE with O_NOFOLLOW and fstat the fd.
            # The old stat-then-open-by-path let a local swap to a
            # symlink between jail check and open serve the target,
            # and a size change mid-send broke Content-Length.
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK
                             | getattr(os, "O_NOFOLLOW", 0))
            except OSError:
                raise _err(404, "not_found", "Backup not found.") \
                    from None
            try:
                fst = os.fstat(fd)
                if not _stat.S_ISREG(fst.st_mode):
                    raise _err(404, "not_found", "Backup not found.")
                size = fst.st_size
                if revalidate is not None:
                    # Clean 401 before headers if evicted since
                    # the proof (Audit20 auth M1).
                    revalidate()
                self._stream_backup_download(fd, path, user, started,
                                             size, revalidate)
            finally:
                os.close(fd)

        def _stream_backup_download(self, fd, path, user, started,
                                    size, revalidate=None):
            self.send_response(200)
            for name, value in SECURITY_HEADERS.items():
                self.send_header(name, value)
            encrypted = path.name.endswith(".gbenc")
            self.send_header("Content-Type",
                             "application/octet-stream" if encrypted
                             else "application/zip")
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{path.name}"')
            self.send_header("Content-Length", str(size))
            # Honest labelling on the wire (ASCII-only header values).
            self.send_header("X-GharBase-Backup-Encrypted",
                             "true" if encrypted else "false")
            self.send_header(
                "X-GharBase-Warning",
                "Encrypted with your password: a lost password means a "
                "lost backup, there is no recovery" if encrypted else
                "NOT encrypted: whoever has this file has the whole data")
            self.send_header("X-Request-Id", self._rid)
            self.end_headers()
            # Stream exactly the fstat size from the already-open fd:
            # growth after open is not sent, shrink ends the body
            # short and closes the connection honestly.
            sent = 0
            result = "success"
            try:
                remaining = size
                while remaining > 0:
                    # Audit20 auth M1: bounded chunk, fresh
                    # revalidation before each -- eviction
                    # mid-stream aborts short of Content-Length.
                    if revalidate is not None:
                        try:
                            revalidate()
                        except (ApiError, PermissionDenied):
                            # Audit21 auth L6: same clean abort.
                            self.close_connection = True
                            result = "denied"
                            break
                    chunk = os.read(fd, min(64 * 1024, remaining))
                    if not chunk:
                        self.close_connection = True
                        result = "error"
                        break
                    self.wfile.write(chunk)
                    sent += len(chunk)
                    remaining -= len(chunk)
            except OSError:
                result = "error"
                raise
            finally:
                # Audit7 L12: a backup download is data leaving the
                # machine -- it belongs in the hash-chained audit
                # log (who/which/how many bytes), not only log.info.
                # Audit23 auth M2: a download during restore
                # staging must leave a live audit entry after
                # the swap, not one in the discarded tree.
                app.audit_event_surviving_restore(
                    user["email"], "backup.download", result,
                    target=path.name,
                    details={"bytes": sent, "size": size,
                             "encrypted": path.name.endswith(".gbenc")})
                log.info("backup download admin_id=%s filename=%s "
                         "bytes=%s rid=%s", user["id"], path.name,
                         sent, self._rid)
            self._log(401 if result == "denied" else 200, started)

        def _jobs_route(self, rest, method, started):
            if len(rest) == 1 and method == "GET":
                # Task 62 dashboard list: admin-only, read-only. Jobs,
                # counts, registered names, schedules and the zombie
                # (timed-out but still running) count in one call.
                # Payloads/results are omitted from list snapshots.
                user, actor = self._actor(mutating=False, admin=True)
                schedules = []
                for sched in app.scheduler.list_schedules():
                    sched = dict(sched)
                    sched.pop("payload", None)
                    schedules.append(sched)
                return self._ok(200, {
                    "jobs": app.jobs.list_jobs(),
                    "counts": app.jobs.counts(),
                    "registered": app.jobs.registered_names(),
                    "schedules": schedules,
                    "zombie_count": app.jobs.zombie_count(),
                    "recovered": app.jobs.recovery_report(),
                }, started)
            if len(rest) == 2 and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                app.rate_check("job_manage", ip=self._client_ip(),
                               user_id=user["id"])  # Audit7 M6
                # Audit11 L2: backup acts via the jobs route spend
                # the same backup_manage bucket as the backup route
                # itself -- job_manage alone (30/min) let a stolen
                # session churn/prune manual backups far faster
                # than POST /backup allows (10/hour).
                # Audit13 L1: backup_manage is charged AFTER any
                # step-up judgement below, so a failed proof on a
                # destructive backup.scheduled enqueue spends
                # backup_proof instead of burning the bucket that
                # gates creating a backup.
                body = self._read_json()
                # Fuzz round 40 (Task 568): unknown payload keys
                # were silently ignored -- {"encrypt": true} on
                # backup.create made a PLAIN backup, a
                # "retension" typo pruned at the default count.
                # Refuse typed per registered kind; internal
                # scheduler/run-now payloads carry only these.
                if isinstance(body, dict):
                    _job_allowed = {
                        BACKUP_SCHEDULE_JOB: {
                            "retention", "cadence", "daily_at",
                            "weekday", "enabled", "manual",
                            "admin_password"},
                        REPORT_SCHEDULE_JOB: {
                            "retention", "cadence", "daily_at",
                            "weekday", "enabled", "manual",
                            "deliver_outbox", "admin_password"},
                    }.get(rest[1], {"admin_password"})
                    _refuse_unknown_keys(body, _job_allowed, "Job")
                # Audit16 auth M2: the Audit15 pattern for the
                # jobs route -- hold _write_lock across actor
                # revalidation + destructive judgement + step-up
                # + backup_manage charge + enqueue, so a proof on
                # the old password (or a non-destructive judgement
                # against since-raised retention) cannot enqueue a
                # destructive job after eviction / a concurrent
                # raise. job_manage above stays pre-lock (its pause
                # window is covered by the revalidation inside);
                # the body read also stays outside the lock.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    if rest[1] == "backup.create" \
                            and isinstance(body, dict):
                        # Never let a step-up password ride into jobs.db.
                        body.pop("admin_password", None)

                    def _job_step_up_need():
                        """(action, target, details, surface) if
                        enqueueing this job is destructive on
                        CURRENT state, else None. Audit9 M3 /
                        Audit10 auth L1: backup.scheduled /
                        report.scheduled with lowered retention
                        prunes on run (full judgement incl.
                        scheduled_count / uncapped history count /
                        has-row nuance; ill-typed values fall
                        through to the job's own validation and
                        prune nothing). Audit18 auth L4:
                        deliver_outbox flip via payload. Audit12
                        L11: webhooks.deliver forces delivery;
                        prunes/cleanup delete history -- a stolen
                        session alone must not enqueue them.
                        Scheduled/internal enqueues bypass this
                        route; backup.create keeps its bucket-only
                        judgement."""
                        if rest[1] == BACKUP_SCHEDULE_JOB:
                            _status = app.backup_schedule_status()
                            _ret = body.get(
                                "retention",
                                BACKUP_RETENTION_DEFAULT) \
                                if isinstance(body, dict) else None
                            _has_row = (app._backup_schedule_row()
                                        is not None)
                            if (isinstance(_ret, int)
                                    and not isinstance(_ret, bool)
                                    and 1 <= _ret
                                    <= BACKUP_RETENTION_MAX
                                    and ((_has_row
                                          and _ret
                                          < _status["retention"])
                                         or _ret
                                         < _status[
                                             "scheduled_count"])):
                                return ("backup.schedule",
                                        BACKUP_SCHEDULE_NAME,
                                        {"retention": _ret,
                                         "via": "job_enqueue"},
                                        "backup_proof")
                            return None
                        if rest[1] == REPORT_SCHEDULE_JOB:
                            _status = app.report_schedule_status()
                            _ret = body.get(
                                "retention",
                                REPORT_RETENTION_DEFAULT) \
                                if isinstance(body, dict) else None
                            _history_count = max(
                                len(_status["history"]),
                                count_reports(app.reports_dir))
                            _deliver_flip = (
                                isinstance(body, dict)
                                and body.get("deliver_outbox") is True
                                and not _status["deliver_outbox"])
                            if (isinstance(_ret, int)
                                    and not isinstance(_ret, bool)
                                    and (_ret < _status["retention"]
                                         or _ret < _history_count)) \
                                    or _deliver_flip:
                                return ("report.schedule",
                                        REPORT_SCHEDULE_NAME,
                                        {"retention": _ret,
                                         "deliver_outbox":
                                             body.get("deliver_outbox")
                                             if isinstance(body, dict)
                                             else None,
                                         "via": "job_enqueue"},
                                        "report_manage")
                            return None
                        if rest[1] in ("webhooks.deliver",
                                       "webhooks.prune",
                                       "email_otp.prune",
                                       "rate_limit.prune",
                                       "sessions.cleanup"):
                            return ("job.enqueue",
                                    f"job:{rest[1]}",
                                    {"name": rest[1],
                                     "via": "job_enqueue"}, None)
                        return None

                    _need = _job_step_up_need()
                    _proof = None
                    if _need is not None:
                        _proof = self._require_step_up(
                            user,
                            body if isinstance(body, dict) else {},
                            _need[0], target=_need[1],
                            details=_need[2],
                            failure_surface=_need[3])
                    # Never let a step-up password ride into jobs.db,
                    # whatever kind was enqueued (Audit13 L2: all
                    # kinds; jobs._validate_payload also refuses a
                    # nested copy).
                    if isinstance(body, dict):
                        body.pop("admin_password", None)
                    if rest[1] in ("backup.create",
                                   BACKUP_SCHEDULE_JOB):
                        app.rate_check("backup_manage",
                                       ip=self._client_ip(),
                                       user_id=user["id"])
                    # Audit19 auth M1: guard across re-judgement +
                    # enqueue. Retention raised / schedule enabled
                    # on another instance since the first judgement
                    # makes this destructive now: unproved, it
                    # refuses instead of enqueueing a prune
                    # session-only; an evicted actor enqueues
                    # nothing at all.
                    with self._actor_write_guard(
                            user, admin=True,
                            password_hash=(
                                _proof["password_hash"]
                                if _proof else None)):
                        if _proof is None and \
                                _job_step_up_need() is not None:
                            raise _err(
                                401, "step_up_failed",
                                "Confirmation password is wrong. "
                                "You are still logged in -- try "
                                "again with the correct password.")
                        job_id = app.jobs.enqueue(
                            rest[1], body)  # registered only
                app.audit_event(user["email"], "job.create", "success",
                                target=f"job:{job_id}",
                                details={"name": rest[1]})
                return self._ok(202, {"job_id": job_id, "name": rest[1]},
                                started)
            if len(rest) == 2 and method == "GET":
                user, actor = self._actor(mutating=False, admin=True)
                # Audit26 auth L6: canonical id segment only.
                job_id = _plain_id_segment(rest[1])
                if job_id is None:
                    raise _err(404, "not_found", "Job not found.")
                # Admin-only route (checked above): payload explicit.
                snap = app.jobs.get(job_id, include_payload=True)
                if snap is None:
                    raise _err(404, "not_found", "Job not found.")
                return self._ok(200, {"job": snap}, started)
            raise _err(404, "not_found", "Route not found.")

        def _api_keys_route(self, rest, method, query, started):
            """Session-managed keys. Raw key shown exactly once (create /
            rotate response); list/get return metadata only.

            Audit2 M1: mutations are rate-limited per user + IP, so a
            stolen session cannot churn keys at machine speed."""
            if len(rest) == 1 and method == "POST":
                user, token = self._require_user()
                self._check_csrf(token)
                body = self._read_json()
                _refuse_unknown_keys(
                    body,
                    {"name", "scopes", "ttl_seconds",
                     "rate_limit_per_minute", "owner_id",
                     "admin_password"},
                    "API key create")
                app.rate_check("api_key_manage", ip=self._client_ip(),
                               user_id=user["id"])
                # Audit14 auth M1: hold _write_lock across session
                # revalidation + step-up judgement/proof + mint.
                # Password change holds the same lock while revoking
                # sessions+keys, so an in-flight mint on old-password
                # proof either lands before eviction (and is revoked
                # by it) or is refused after it -- never survives it.
                # Session-only own keys revalidate too: a dead
                # session mints nothing, step-up or not.
                with app._write_lock:
                    user = self._revalidate_session_locked(token, user)
                    kwargs = {}
                    if "ttl_seconds" in body:
                        kwargs["ttl_seconds"] = body["ttl_seconds"]
                    if "rate_limit_per_minute" in body:
                        kwargs["rate_limit_per_minute"] = \
                            body["rate_limit_per_minute"]
                    if body.get("owner_id") is not None:
                        kwargs["owner_id"] = str(body["owner_id"])
                    # Audit7 M1: cross-owner, admin-scoped, or
                    # never-expiring keys are persistence credentials --
                    # minting one needs the acting user's own password,
                    # not just a (possibly stolen) session. Own finite
                    # read/write keys stay session-only.
                    # Audit9 M1: judge the CANONICAL scopes, not the raw
                    # spelling -- "admin", "ADMIN:*" and " admin " all
                    # canonicalise to admin:* and used to slip past a raw
                    # startswith check. Invalid scopes mint nothing
                    # (create_key re-validates), so they need no step-up.
                    # A finite TTL past the member cap (365 days) is
                    # effectively immortal, so it needs step-up too.
                    _scopes = body.get("scopes") or []
                    try:
                        _canonical = normalize_scopes(_scopes) \
                            if isinstance(_scopes, (list, tuple)) else ()
                    except Exception:
                        _canonical = ()
                    _admin_scoped = any(sc.startswith("admin:")
                                        for sc in _canonical)
                    _cross_owner = body.get("owner_id") is not None \
                        and str(body["owner_id"]).lstrip("0") \
                        != str(user["id"])
                    _ttl = body.get("ttl_seconds")
                    _never = "ttl_seconds" in body and _ttl is None
                    _long_lived = isinstance(_ttl, (int, float)) \
                        and not isinstance(_ttl, bool) \
                        and _ttl > MEMBER_MAX_TTL_SECONDS
                    # Audit12 M1: a rate past the member ceiling is a
                    # throughput credential -- a stolen admin session
                    # minted own write keys at 10,000/min session-only.
                    # Invalid rate shapes fall through to create_key's
                    # validation, like invalid scopes.
                    _rate = body.get("rate_limit_per_minute")
                    _high_rate = isinstance(_rate, int) \
                        and not isinstance(_rate, bool) \
                        and _rate > MEMBER_MAX_RATE_LIMIT_PER_MINUTE
                    _proof = None
                    if user["role"] == "admin" and (
                            _admin_scoped or _cross_owner or _never
                            or _long_lived or _high_rate):
                        # Members get the api_keys caps refusal (400)
                        # instead: their password could never authorise
                        # an admin-scoped / cross-owner / immortal /
                        # high-rate key.
                        _proof = self._require_step_up(
                            user, body, "api_key.create",
                            details={"cross_owner": bool(_cross_owner),
                                     "admin_scoped": bool(_admin_scoped),
                                     "never_expires": bool(_never),
                                     "long_lived": bool(_long_lived),
                                     "high_rate": bool(_high_rate)})
                    # Audit15 L1 (same shape, other entry point): an
                    # admin minting for a 30-digit owner_id reached
                    # create_key's owner-exists check, whose int()
                    # bind overflowed SQLite (500). A digit owner
                    # past the signed-64-bit user-id range is simply
                    # no existing user -- the same 400 create_key
                    # gives a merely-unknown owner. Judged AFTER the
                    # step-up above, and admin-only (a member's
                    # cross-owner mint already refuses 403 inside
                    # create_key before that check), so no refusal
                    # shape or ordering changes.
                    _owner_raw = kwargs.get("owner_id")
                    if user["role"] == "admin" and isinstance(
                            _owner_raw, str):
                        _owner_digits = _owner_raw.strip()
                        if _owner_digits.isascii() \
                                and _owner_digits.isdigit():
                            _owner_canon = _owner_digits.lstrip("0")
                            if len(_owner_canon) > 19 or (
                                    len(_owner_canon) == 19
                                    and _owner_canon
                                    > "9223372036854775807"):
                                raise _err(
                                    400, "validation",
                                    "owner_id must be an existing "
                                    "active user")
                    # Audit19 auth M1: actor (+ proved hash for
                    # sensitive mints) rechecked inside the mint's
                    # BEGIN IMMEDIATE -- no permanent admin key
                    # planted after a cross-instance eviction.
                    created = app.api_keys.create_key(
                        KeyActor(user_id=str(user["id"]),
                                 is_admin=user["role"] == "admin"),
                        body.get("name", ""), body.get("scopes") or [],
                        actor_guard=self._actor_guard_callback(
                            user, admin=(user["role"] == "admin"),
                            password_hash=(
                                _proof["password_hash"]
                                if _proof else None)),
                        **kwargs)
                return self._ok(201, {
                    "api_key": _key_info_dict(created.info),
                    "raw_key": created.raw_key,
                    "warning_en": "Shown once only. Copy it now; it "
                                  "cannot be shown again.",
                    "warning_hinglish": "Sirf ek baar dikhegi. Abhi copy "
                                        "kar lo; dobara nahi milegi.",
                }, started)
            if len(rest) == 1 and method == "GET":
                user, token = self._require_user()
                app.rate_check("api_user", ip=self._client_ip(), user_id=user["id"])  # Audit3 V-1
                _refuse_unknown_query(
                    query, {"owner_id"}, "API keys")
                owner_id = (query.get("owner_id") or [None])[0]
                infos = app.api_keys.list_keys(
                    KeyActor(user_id=str(user["id"]),
                             is_admin=user["role"] == "admin"),
                    owner_id=owner_id)
                return self._ok(200, {"api_keys": [_key_info_dict(i)
                                                   for i in infos]}, started)
            if len(rest) == 2 and method == "DELETE":
                user, token = self._require_user()
                self._check_csrf(token)
                body = self._read_optional_json()
                # Fuzz round 40: {"ttl_seconds": 60} on rotate
                # was ignored and the old expiry preserved.
                _refuse_unknown_keys(body, {"admin_password"},
                                     "API key")
                app.rate_check("api_key_manage", ip=self._client_ip(),
                               user_id=user["id"])
                # Audit7 M1: revoking ANOTHER owner's key (locking
                # a responder admin out) needs step-up; own keys
                # stay session-only (defensive revocation).
                # Audit15 auth M2: revalidate + fresh key judgement
                # + step-up + revoke inside _write_lock, so an
                # evicted session revokes nothing (cross-owner or
                # own) on stale proof.
                with app._write_lock:
                    user = self._revalidate_session_locked(token, user)
                    _existing = app.api_keys.get_key(
                        KeyActor(user_id=str(user["id"]),
                                 is_admin=user["role"] == "admin"),
                        rest[1])
                    _proof = None
                    if str(_existing.owner_id) != str(user["id"]):
                        _proof = self._require_step_up(
                            user, body, "api_key.revoke",
                            target=f"key:{rest[1]}")
                    info = app.api_keys.revoke_key(
                        KeyActor(user_id=str(user["id"]),
                                 is_admin=user["role"] == "admin"),
                        rest[1],
                        actor_guard=self._actor_guard_callback(
                            user, admin=(user["role"] == "admin"),
                            password_hash=(
                                _proof["password_hash"]
                                if _proof else None)))
                return self._ok(200, {"api_key": _key_info_dict(info)},
                                started)
            if len(rest) == 3 and rest[2] == "rotate" and method == "POST":
                user, token = self._require_user()
                self._check_csrf(token)
                body = self._read_optional_json()
                # Fuzz round 40: {"ttl_seconds": 60} on rotate
                # was ignored and the old expiry preserved.
                _refuse_unknown_keys(body, {"admin_password"},
                                     "API key")
                app.rate_check("api_key_manage", ip=self._client_ip(),
                               user_id=user["id"])
                # Audit14 auth M1: same serialisation as create --
                # revalidate + fresh key judgement + step-up +
                # rotate-mint inside _write_lock, so rotation on
                # old-password proof cannot survive eviction.
                with app._write_lock:
                    user = self._revalidate_session_locked(token, user)
                    # Audit7 M1: rotating a cross-owner, admin-scoped,
                    # or never-expiring key mints a fresh persistence
                    # credential -- step-up required.
                    _existing = app.api_keys.get_key(
                        KeyActor(user_id=str(user["id"]),
                                 is_admin=user["role"] == "admin"), rest[1])
                    # Audit9 M1: stored scopes are canonical already; a
                    # remaining life past the member cap is effectively
                    # immortal and needs step-up like never-expiring.
                    # Audit12 M1: same for a stored rate past the member
                    # ceiling when the actor is an admin (rotation
                    # preserves it; a member actor's rotation clamps it
                    # to the ceiling in rotate_key, so no step-up there).
                    # Audit21 auth L7(c): a poisoned stored expiry
                    # ('never' TEXT) or rate must fail closed into
                    # the step-up judgement, never TypeError -> 500
                    # on the subtraction/comparison. rotate_key
                    # then refuses the dead key typed (KeyNotLive).
                    _exp = _existing.expires_at
                    _exp_sensitive = (
                        _exp is None
                        or isinstance(_exp, bool)
                        or not isinstance(_exp, (int, float))
                        or (isinstance(_exp, float)
                            and not math.isfinite(_exp))
                        or _exp - time.time()
                        > MEMBER_MAX_TTL_SECONDS)
                    _rate = _existing.rate_limit_per_minute
                    _rate_sensitive = (
                        isinstance(_rate, bool)
                        or not isinstance(_rate, int)
                        or _rate > MEMBER_MAX_RATE_LIMIT_PER_MINUTE)
                    _proof = None
                    if str(_existing.owner_id) != str(user["id"]) \
                            or any(sc.startswith("admin:")
                                   for sc in _existing.scopes) \
                            or _exp_sensitive \
                            or (user["role"] == "admin"
                                and _rate_sensitive):
                        _proof = self._require_step_up(
                            user, body, "api_key.rotate",
                            target=f"key:{rest[1]}")
                    created = app.api_keys.rotate_key(
                        KeyActor(user_id=str(user["id"]),
                             is_admin=user["role"] == "admin"),
                        rest[1],
                        actor_guard=self._actor_guard_callback(
                            user, admin=(user["role"] == "admin"),
                            password_hash=(
                                _proof["password_hash"]
                                if _proof else None)))
                return self._ok(201, {
                    "api_key": _key_info_dict(created.info),
                    "raw_key": created.raw_key,
                    "warning_en": "Shown once only. Old key is revoked.",
                    "warning_hinglish": "Sirf ek baar dikhegi. Purani key "
                                        "band ho gayi.",
                }, started)
            raise _err(404, "not_found", "Route not found.")

        def _webhooks_route(self, rest, method, started):
            try:
                return self._webhooks_route_inner(rest, method, started)
            except ApiError as exc:
                if exc.status in (401, 403):  # Audit4 L4
                    self._audit_denied("webhook.access", exc.code,
                                       target="webhooks")
                raise
            except WebhookError as exc:
                # Audit4 L4: SSRF/invalid-URL refusals audited (code
                # only, never the URL/query). 404s are not denials.
                if exc.code != "webhook_not_found":
                    self._audit_denied("webhook.access", exc.code,
                                       target="webhooks")
                raise

        def _webhooks_route_inner(self, rest, method, started):
            """Admin-only webhook management (Task 117). Session only:
            API keys never reach here (_actor without key_action
            refuses Bearer). Signing secret is shown exactly once on
            create/rotate; list/detail never carry it or payloads."""
            if len(rest) == 1 and method == "GET":
                user, actor = self._actor(mutating=False, admin=True)
                return self._ok(200, {
                    "webhooks": app.webhooks.list_endpoints(),
                    "counts": app.webhooks.counts()}, started)
            if len(rest) == 1 and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                body = self._read_json()
                # Fuzz round 39 (Task 556): "event" typo saved
                # with ALL events, "enable": false typo saved
                # ENABLED -- broader exfil than chosen.
                _refuse_unknown_keys(
                    body,
                    {"name", "url", "events", "tables", "fields",
                     "enabled", "admin_password"},
                    "Webhook")
                app.rate_check("webhook_manage", ip=self._client_ip(),
                               user_id=user["id"])
                # Audit8 M1: a webhook is a future-data exfil
                # endpoint -- creating one needs the acting
                # admin's own password, not a stolen session.
                # Audit15 auth M2: revalidate + step-up + create
                # inside _write_lock -- a request paused after
                # proving the old password no longer mints an
                # enabled endpoint after eviction/password change.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    _proof = self._require_step_up(
                        user, body, "webhook.create")
                    # Audit19 auth M1: guard across the act
                    # (webhooks.db write; eviction waits behind it
                    # or already committed and refuses here).
                    with self._actor_write_guard(
                            user, admin=True,
                            password_hash=_proof["password_hash"]):
                        endpoint, secret = \
                            app.webhooks.create_endpoint(
                            body.get("name", ""), body.get("url", ""),
                            events=body.get("events"),
                            tables=body.get("tables"),
                            fields=body.get("fields"),
                            # Audit4 L3: honoured at insert, never briefly on.
                            enabled=body.get("enabled", True),
                            actor=user["email"])
                return self._ok(201, {
                    "webhook": endpoint,
                    "signing_secret": secret,
                    "warning_en": "Shown once only. Copy it now; "
                                  "the receiver needs it to verify "
                                  "signatures. It cannot be shown "
                                  "again.",
                    "warning_hinglish": "Sirf ek baar dikhega. Abhi "
                                        "copy kar lo; receiver ko "
                                        "signature jaanchne ke liye "
                                        "chahiye. Dobara nahi dikhega.",
                    "warning_hi": "सिर्फ़ एक बार दिखेगा। अभी copy कर "
                                  "लो; receiver को signature जाँचने "
                                  "के लिए चाहिए। दोबारा नहीं दिखेगा।",
                }, started)
            if len(rest) == 2 and method == "GET":
                user, actor = self._actor(mutating=False, admin=True)
                return self._ok(200, {
                    "webhook": app.webhooks.get_endpoint(rest[1]),
                    "deliveries": app.webhooks.list_deliveries(rest[1]),
                }, started)
            if len(rest) == 2 and method == "PATCH":
                user, actor = self._actor(mutating=True, admin=True)
                body = self._read_json()
                # Fuzz round 39 (Task 556): "enable": false was
                # a silent no-op 200 -- endpoint stayed enabled
                # while the admin believed it disabled.
                _refuse_unknown_keys(
                    body,
                    {"name", "url", "events", "tables", "fields",
                     "enabled", "admin_password"},
                    "Webhook")
                app.rate_check("webhook_manage", ip=self._client_ip(),
                               user_id=user["id"])
                allowed = {k: body[k] for k in
                           ("name", "url", "events", "tables",
                            "fields", "enabled") if k in body}
                # Audit8 M1: changing where data goes (url), what
                # leaves (events/tables/fields), or switching an
                # endpoint back on needs step-up. Rename-only and
                # disable stay session-only (closing the tap is
                # never blocked).
                # Audit15 auth M2: revalidate (+ step-up where
                # required) + update inside _write_lock; even
                # rename/disable refuse an evicted session.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    _proof = None
                    if (any(k in allowed for k in
                            ("url", "events", "tables", "fields"))
                            or allowed.get("enabled") is True):
                        _proof = self._require_step_up(
                            user, body, "webhook.update",
                            target=f"webhook:{rest[1]}")
                    with self._actor_write_guard(
                            user, admin=True,
                            password_hash=(
                                _proof["password_hash"]
                                if _proof else None)):
                        updated = app.webhooks.update_endpoint(
                            rest[1], actor=user["email"], **allowed)
                return self._ok(200, {"webhook": updated}, started)
            if len(rest) == 2 and method == "DELETE":
                user, actor = self._actor(mutating=True, admin=True)
                body = self._read_optional_json()
                _refuse_unknown_keys(body, {"admin_password"},
                                     "Webhook")
                app.rate_check("webhook_manage", ip=self._client_ip(),
                               user_id=user["id"])
                # Audit9 L6: deleting an endpoint destroys the
                # delivery history/config a responder may need --
                # step-up (admin_password body or X-Admin-Password
                # header), like create. (PATCH disable stays
                # session-only: closing the tap is never blocked.)
                # Audit15 auth M2: revalidate + step-up + delete
                # inside _write_lock.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    _proof = self._require_step_up(
                        user, body, "webhook.delete",
                        target=f"webhook:{rest[1]}")
                    with self._actor_write_guard(
                            user, admin=True,
                            password_hash=_proof["password_hash"]):
                        deleted = app.webhooks.delete_endpoint(
                            rest[1], actor=user["email"])
                return self._ok(200, deleted, started)
            if len(rest) == 3 and rest[2] == "rotate-secret" \
                    and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                body = self._read_optional_json()
                _refuse_unknown_keys(body, {"admin_password"},
                                     "Webhook")
                app.rate_check("webhook_manage", ip=self._client_ip(),
                               user_id=user["id"])
                # Audit9 L6: rotation mints a shown-once secret and
                # kills the old one -- step-up, not session-only.
                # Audit15 auth M2: revalidate + step-up + rotate
                # inside _write_lock -- the shown-once secret is
                # never minted for an evicted session.
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    _proof = self._require_step_up(
                        user, body, "webhook.rotate",
                        target=f"webhook:{rest[1]}")
                    with self._actor_write_guard(
                            user, admin=True,
                            password_hash=_proof["password_hash"]):
                        endpoint, secret = \
                            app.webhooks.rotate_secret(
                                rest[1], actor=user["email"])
                return self._ok(200, {
                    "webhook": endpoint, "signing_secret": secret,
                    "warning_en": "Shown once only. The old secret "
                                  "stopped working immediately.",
                    "warning_hinglish": "Sirf ek baar dikhega. "
                                        "Purana secret turant band "
                                        "ho gaya.",
                    "warning_hi": "सिर्फ़ एक बार दिखेगा। पुराना "
                                  "secret तुरंत बंद हो गया।",
                }, started)
            if len(rest) == 3 and rest[2] == "test" and method == "POST":
                user, actor = self._actor(mutating=True, admin=True)
                body = self._read_optional_json()
                _refuse_unknown_keys(body, {"admin_password"},
                                     "Webhook")
                app.rate_check("webhook_manage", ip=self._client_ip(),
                               user_id=user["id"])
                # Audit9 L6: a test ping makes the server call an
                # admin-chosen URL on demand -- step-up, so a stolen
                # session cannot use it as an SSRF-ish oracle.
                # Audit15 auth M2: revalidate + step-up + enqueue
                # inside _write_lock/guard, so an evicted session
                # cannot make the server call the endpoint on
                # stale proof. Audit20 auth M1: the one bounded
                # network attempt (up to the 15 s attempt
                # deadline) runs OUTSIDE lock/guard -- holding
                # them blocked cross-instance eviction past
                # busy_timeout. The result is disclosed only
                # after a fresh revalidation; an eviction during
                # the attempt refuses the result (the ping itself
                # was authorised at enqueue and cannot be
                # recalled).
                with app._write_lock:
                    user = self._revalidate_actor_locked(
                        user, admin=True)
                    _proof = self._require_step_up(
                        user, body, "webhook.test",
                        target=f"webhook:{rest[1]}")
                    with self._actor_write_guard(
                            user, admin=True,
                            password_hash=_proof["password_hash"]):
                        delivery_id = app.webhooks.enqueue_test(
                            rest[1], actor=user["email"])
                # One bounded attempt now so the admin sees the
                # result; failures stay in the outbox for retry.
                result = app.webhooks.deliver_one(delivery_id)
                return self._ok(
                    202, {"delivery": result}, started,
                    chunk_revalidate=self._chunk_revalidator(
                        user, admin=True,
                        password_hash=_proof["password_hash"]))
            raise _err(404, "not_found", "Route not found.")


        def _audit_route(self, rest, method, query, started):
            """Admin-only audit query/export. Role comes from the session,
            never from client input."""
            if len(rest) == 1 and method == "GET":
                user, token = self._require_admin()
                app.rate_check("api_user", ip=self._client_ip(), user_id=user["id"])  # Audit3 V-1
                # Fuzz round 41: ?actoin=... returned the
                # unfiltered log the caller never asked for.
                _refuse_unknown_query(
                    query, {"action", "result", "limit", "offset"},
                    "Audit")
                page = app.audit.query(
                    caller_role=user["role"],
                    action=(query.get("action") or [None])[0],
                    result=(query.get("result") or [None])[0],
                    limit=_int_query(query, "limit", 50),
                    offset=_int_query(query, "offset", 0))
                return self._ok(200, page, started)
            if len(rest) == 2 and rest[1] == "export" and method == "GET":
                self._check_origin_rated("audit.export")  # Audit2 Low 12
                user, token = self._require_admin()
                # Fuzz round 41: export takes no filter at all;
                # ?action=... silently exported everything.
                _refuse_unknown_query(query, set(), "Audit export")
                app.rate_check("csv_export", ip=self._client_ip(), user_id=user["id"])  # Audit3 V-1 export cap
                # Audit9 L6: the full audit log leaving the machine
                # is exfiltration-shaped -- step-up via the
                # X-Admin-Password header (GET has no body), like
                # backup download. Query/verify stay session-only.
                # Audit15 auth M2: revalidate + step-up inside
                # _write_lock. Audit20 auth M1: generation and
                # the send run OUTSIDE lock/guard (holding them
                # blocked cross-instance eviction past
                # busy_timeout); the chunked send revalidates
                # session + admin + proved hash before the
                # headers and every chunk, so an eviction after
                # the proof -- during generation or mid-send --
                # discloses nothing further. (export_json's own
                # success audit row is appended before
                # generation, as before. Audit26 auth L5: that
                # row is written through
                # audit_event_surviving_restore, so an export
                # during restore staging is queued to survive
                # the swap instead of landing in the discarded
                # pre-swap tree -- still exactly one row.)
                with app._write_lock:
                    user = self._revalidate_session_locked(
                        token, user, admin=True)
                    _proof = self._require_step_up(
                        user, {}, "audit.export",
                        supplied=self._password_header(
                            "X-Admin-Password") or "")
                _revalidate = self._chunk_revalidator(
                    user, admin=True,
                    password_hash=_proof["password_hash"])
                _revalidate()
                blob = app.audit.export_json(
                    caller_role=user["role"], actor=user["email"],
                    audit_hook=app.audit_event_surviving_restore)
                return self._send(
                    200, blob.encode("utf-8"),
                    "application/json; charset=utf-8", started,
                    {"Content-Disposition":
                     'attachment; '
                     'filename="gharbase-audit.json"'},
                    chunk_revalidate=_revalidate)
            if len(rest) == 2 and rest[1] == "verify" and method == "GET":
                user, token = self._require_admin()
                _refuse_unknown_query(query, set(), "Audit verify")
                app.rate_check("csv_export", ip=self._client_ip(), user_id=user["id"])  # Audit3 V-1 chain-scan cap
                result = app.audit.verify_chain()
                return self._ok(200, {"ok": result.ok,
                                      "checked": result.checked,
                                      "head_hash": result.head_hash,
                                      "reason": result.reason}, started)
            raise _err(404, "not_found", "Route not found.")

        do_GET = lambda self: self._dispatch()          # noqa: E731
        do_HEAD = lambda self: self._dispatch(head_only=True)  # noqa: E731
        do_POST = lambda self: self._dispatch()         # noqa: E731
        do_PUT = lambda self: self._dispatch()          # noqa: E731
        do_PATCH = lambda self: self._dispatch()        # noqa: E731
        do_DELETE = lambda self: self._dispatch()       # noqa: E731
        do_OPTIONS = lambda self: self._dispatch()      # noqa: E731

    return Handler


def _plain_non_negative_int(raw) -> int | None:
    """Fuzz11: only plain decimal digits, like _strict_content_length.
    int() also accepts ``1_0``, ``+5``, ``-3``, surrounding space and
    non-string shapes -- refuse them all, bounded to SQLite range."""
    # Fuzz round 33: exact str only -- a hostile subclass raised
    # raw from len()/isdigit() on the query/row-id path.
    if type(raw) is not str or not raw or len(raw) > 19 \
            or not raw.isascii() or not raw.isdigit():
        return None
    value = int(raw)
    return value if value <= 2 ** 63 - 1 else None


def _int_query(query: dict, key: str, default: int) -> int:
    # Fuzz round 17: an absurd key interpolated into the error
    # (surrogate/huge message) and an absurd default returned as-is.
    label = key if type(key) is str and key and len(key) <= 64 \
        and all(not 0xD800 <= ord(c) <= 0xDFFF for c in key) else "value"
    if isinstance(default, bool) or not isinstance(default, int) \
            or not 0 <= default <= 2 ** 63 - 1:
        raise _err(400, "validation", f"{label} must be an integer.")
    if type(query) is not dict or type(key) is not str:
        raise _err(400, "validation", f"{label} must be an integer.")
    # Fuzz round 33: hostile dict/list subclasses raised raw
    # from get()/truthiness/indexing; a bad query shape is the
    # same typed 400 as any other bad integer.
    try:
        values = query.get(key)
        if not values:
            return default
        if type(values) not in (list, tuple):
            raise _err(400, "validation",
                       f"{label} must be an integer.")
        raw = values[0]
    except ApiError:
        raise
    except Exception:
        raise _err(400, "validation",
                   f"{label} must be an integer.") from None
    if raw is None:
        return default
    value = _plain_non_negative_int(raw)
    if value is None:
        raise _err(400, "validation", f"{label} must be an integer.")
    return value


def _plain_id_segment(raw) -> int | None:
    """Audit26 auth L6: a user/job id path segment in canonical
    form only. _plain_non_negative_int already refuses the
    int() aliases (+2, " 2", Devanagari digit, 2_0); the
    round-trip check also refuses leading-zero spellings
    (02), which proxies/ACLs may route differently. None
    means the caller answers its usual typed 404."""
    value = _plain_non_negative_int(raw)
    if value is None or raw != str(value):
        return None
    return value


def _row_id(raw: str) -> int:
    value = _plain_non_negative_int(raw)
    if value is None:
        raise _err(404, "not_found", "Row not found.")
    return value


def _dict_cap(cap, ceiling: int):
    """Fuzz round 31 (Task 484): an absurd cap (None/str/list/
    NaN/bool/negative/10**400) crashed the sanitisers raw or
    silently disabled the bound; it sanitises to None (refuse)."""
    if isinstance(cap, bool) or not isinstance(cap, int) \
            or not 0 <= cap <= ceiling:
        return None
    return cap


def _dict_text(value, cap: int = 512):
    # Fuzz round 22: poisoned record fields (surrogate / 100k-char
    # name, NaN timestamp, huge-int id) went verbatim into the
    # JSON response and crashed or bloated encoding there.
    cap = _dict_cap(cap, 65536)
    if cap is None or not isinstance(value, str) or len(value) > cap:
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value


def _dict_int(value, cap: int = 10 ** 15):
    # Merge v58 fix: real ApiKeyInfo id/owner_id are digit
    # strings ("2"), so an int-only judge nulled every minted
    # key id (404 on rotate/revoke). Digit strings within the
    # cap pass through unchanged; absurd shapes still None.
    cap = _dict_cap(cap, 10 ** 18)
    if cap is None:
        return None
    if isinstance(value, str):
        if value.isascii() and value.isdigit() and len(value) <= 19 \
                and int(value) <= cap:
            return value
        return None
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 0 <= value <= cap:
        return None
    return value


def _dict_id(value):
    # Real key ids are 32-hex text; bounded text or a bounded
    # int passes, absurd shapes sanitise to None.
    if isinstance(value, str):
        return _dict_text(value, 128)
    return _dict_int(value)


def _dict_time(value):
    # Merge v58 fix: real ApiKeyInfo timestamps are floats, so
    # a text-only judge nulled them all. Finite bounded numbers
    # and short text pass; NaN/inf/absurd still None.
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if value == value and abs(value) <= 10 ** 12 \
            else None
    return _dict_text(value, 64)


def _key_info_dict(info) -> dict:
    """Key metadata only — never the raw key or its hash."""
    scopes = getattr(info, "scopes", None)
    # Fuzz round 31: an evil list subclass whose slicing raises
    # must sanitise to no scopes, never crash the response.
    try:
        scope_items = list(scopes[:64]) \
            if isinstance(scopes, (list, tuple)) else []
    except Exception:
        scope_items = []
    clean_scopes = [scope for scope in scope_items
                    if _dict_text(scope, 128) is not None]
    return {"id": _dict_id(getattr(info, "id", None)),
            "owner_id": _dict_int(getattr(info, "owner_id", None)),
            "name": _dict_text(getattr(info, "name", None)),
            "prefix": _dict_text(getattr(info, "prefix", None), 128),
            "scopes": clean_scopes,
            "created_at": _dict_time(getattr(info, "created_at", None)),
            "expires_at": _dict_time(getattr(info, "expires_at", None)),
            "revoked_at": _dict_time(getattr(info, "revoked_at", None)),
            "last_used_at": _dict_time(getattr(info, "last_used_at", None)),
            "rate_limit_per_minute": _dict_int(
                getattr(info, "rate_limit_per_minute", None), 10 ** 9)}


def _file_dict(record) -> dict:
    return {"id": _dict_text(getattr(record, "id", None), 128),
            "original_name": _dict_text(
                getattr(record, "original_name", None)),
            "extension": _dict_text(
                getattr(record, "extension", None), 32),
            "content_type": _dict_text(
                getattr(record, "content_type", None), 128),
            "size": _dict_int(getattr(record, "size", None)),
            "sha256": _dict_text(getattr(record, "sha256", None), 128),
            "created_at": _dict_text(
                getattr(record, "created_at", None), 64)}


def serve(data_dir: str | Path = "./data", *, host: str | None = None,
          port: int | None = None, secure_cookies: bool = False,
          tls_cert: str | None = None, tls_key: str | None = None,
          trusted_proxy: bool = False, allowed_hosts=(),
          allow_unsafe_proxy_bind: bool = False,
          public_dir: str | Path | None = None) -> None:
    """Blocking one-command start. Setup token printed locally, once."""
    app = GharBaseApp(data_dir, host=host or "127.0.0.1",
                      port=8765 if port is None else port,
                      secure_cookies=secure_cookies,
                      tls_cert=tls_cert, tls_key=tls_key,
                      trusted_proxy=trusted_proxy,
                      allowed_hosts=allowed_hosts,
                      allow_unsafe_proxy_bind=allow_unsafe_proxy_bind,
                      public_dir=public_dir)
    token = app.issue_setup_token_if_needed()
    print(f"GharBase {__version__} chal raha hai / running: {app.url}/",
          flush=True)
    if token:
        print("Pehla admin banana hai / first-admin setup:", flush=True)
        print(f"  Setup token (sirf yahi dikhega / shown only here): {token}",
              flush=True)
        print(f"  POST {app.url}/api/v1/setup "
              '{"email": "...", "password": "...", "setup_token": "..."}',
              flush=True)
    if app.trusted_proxy:
        print("Trusted-proxy mode ON: allowed host "
              + ", ".join(app.allowed_hosts)
              + " (proxy isi machine par hona chahiye; Secure cookie "
              "majboori se ON hai).", flush=True)
        if not is_loopback_host(app.config.host):
            # Reachable only via explicit --allow-unsafe-proxy-bind
            # (Audit2 M4: the default is refusal in the constructor).
            print("CHETAVNI / WARNING: --allow-unsafe-proxy-bind diya "
                  "gaya hai aur bind loopback nahi hai. Port firewall se "
                  "band rakhna TUMHARI zimmedari hai, warna koi proxy ko "
                  "bypass karke seedha plain HTTP par aa sakta hai aur "
                  "session chura sakta hai.")
    elif not is_loopback_host(app.config.host):
        print("CHETAVNI / WARNING: ye bind loopback nahi hai — LAN/public se "
              "pahunch sakta hai. HTTPS ke bina password raste me padha ja "
              "sakta hai.")
        if app.config.host in ("0.0.0.0", "::"):
            # Audit2 Low 14: wildcard bind cannot pin one Host name, so
            # the DNS-rebinding Host defence does not apply here.
            print("CHETAVNI / WARNING: wildcard bind (0.0.0.0/::) par Host "
                  "check seemit hai — koi bhi Host naam chalega. Sirf "
                  "bharosemand LAN par rakho, ya --trusted-proxy + "
                  "--allowed-host ke saath chalao.")
    print("Band karne ke liye Ctrl+C / press Ctrl+C to stop.", flush=True)
    app.start_background()
    try:
        app.server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nBand ho raha hai / shutting down…")
    finally:
        if app._background_started:
            app.scheduler.stop()
            app.jobs.stop_worker()
        app.server.server_close()
        app.close()  # jobs/api-keys/limiter/audit/auth/tables/storage
