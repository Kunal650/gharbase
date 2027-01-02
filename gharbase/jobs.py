"""GharBase background jobs: SQLite-persistent queue, retries, dead-letter.

Wave 4 Task 29. Adapted from Wave 2 Task 14 ``jobs.py`` (in-process
engine); the public surface (register / enqueue / get / dead_letter /
counts / process_due / start_worker / stop_worker) is kept so the
integration app can swap engines, but every state change is now
committed to SQLite before it is acted on, so a restart loses nothing:

- enqueue() inserts a ``queued`` row and commits before returning.
- process_due() claims a job by committing ``status='running'`` with
  ``attempts`` already incremented BEFORE the function runs. If the
  process dies mid-job, the row is still ``running`` on next open.
- Crash recovery (on open): a ``running`` row returns to ``queued``
  due immediately, with the crashed attempt counted. If that attempt
  exhausted the retry budget (attempts > max_retries) it goes straight
  to dead-letter instead of looping forever.
- Failure commits the retry (status/run_at backoff/last_error) or the
  dead-letter row; success commits ``done``. Dead-letter rows survive
  restart and are never rerun or silently discarded.

Security rules (unchanged from Task 14 / Wave 1 Task 5 section 3.10):
- Job functions are registered in code by the admin/platform only
  (``register``). Callers enqueue a *registered name* + JSON payload.
  There is no shell, no eval/exec, and no way for user input (or a row
  in the database) to name code to run: an unregistered name is
  rejected at enqueue, and a persisted job whose name is not
  re-registered after restart stays visibly ``queued`` (never executed,
  never dropped) until the admin registers it again.
- Queue size, payload size, retries and backoff are all capped.
- Errors are recorded as "TypeName: message" (truncated); payloads are
  data passed to the registered function, never executed.
- Stored rows are revalidated at claim time (Audit5 M3): the database
  is not trusted just because enqueue validated once. A claimed row
  whose payload is not a size-capped JSON object, whose
  timeout/retries/attempts are not sane numbers, is dead-lettered
  with the reason and never raises out of process_due or blocks the
  healthy jobs behind it. Stored timeout/max_retries can only ever
  *lower* the registered caps (effective = min(stored, registered)):
  a poisoned 86400s timeout / 999999 retries is clamped to what the
  admin registered in code, never honoured.

Honest limits (documented, not hidden):
- Per-attempt timeout is a wall-time cap enforced by joining a daemon
  thread. A Python thread cannot be forcibly killed, so a timed-out
  job's thread may keep running (and may still produce side effects)
  until it returns. Audit M4 bounds that: the zombie thread is tracked,
  the same job is NOT retried while its zombie is alive (no concurrent
  duplicate execution), at most ``max_zombie_threads`` zombies may exist
  before the queue stops starting new work, and ``zombie_count()`` /
  ``zombie_running`` make them visible. Audit2 M6: zombie tracking is
  process-wide per database path, so close()+reopen in the same
  process (e.g. the restore service-reopen path) adopts the still-live
  zombies instead of running a retry concurrently with them; a real
  process restart has no zombies by definition. Audit17 platform M2:
  the same adoption now covers a NON-timeout attempt still executing
  when close() returns (worker join is bounded, so backup restore
  could reopen and crash-recover a running row into a concurrent
  duplicate). In-flight attempts are tracked process-wide per DB
  path from claim to outcome recording; a reopened queue adopts a
  running row whose attempt is still live in this process (no
  recovery, no claim) until that attempt finishes, records its
  outcome if the DB file is still the same file, and only then may
  the row be recovered/claimed -- exactly once, never concurrently.
  A real process restart has no in-flight registry, so crash
  recovery there is unchanged (at-least-once). Registered functions are
  closures, so a killable subprocess pool is not possible without
  changing the registration contract; hard CPU/memory caps remain a
  future task. Job functions must still be idempotent.
- Delivery is AT-LEAST-ONCE, not exactly-once. A job that finished its
  side effect but crashed before ``done`` was committed will run
  again after recovery. Job functions must be idempotent.
- Single owner: one live process may own a jobs database. Opening a
  second queue on the same file while the first is alive raises
  JobError (advisory file lock on the resolved real path, so a
  symlink alias of the database or its directory cannot bypass it
  -- Audit5 L11), because crash recovery on open
  assumes any ``running`` row belongs to a dead process. GharBase is
  single-process by design (Wave 3); this makes the assumption loud
  instead of corrupting state silently.
- The database file is only as durable as the disk: WAL +
  synchronous=FULL means committed rows survive process death and OS
  crash as far as the filesystem honours fsync. It is not encrypted;
  payloads should not carry secrets.
"""

from __future__ import annotations

import base64
import binascii
import html
import html.entities
import json
import math
import logging
import os
import re
import sqlite3
import threading
import time
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote as _unquote
from typing import Any, Callable, Optional

# Audit28 platform L6: html.unescape only changes text
# when an entity-shaped candidate can resolve -- numeric
# (&#115; / &#x73;), named-with-semicolon (&amp;), or a
# semicolon-less HTML5 name (&amp, &not in &notit;).
# Long query text (&a=b&a=b...) has none, so the
# per-& unescape pass skips whole. Exact necessary
# condition, differential-tested; no budget lowered.
_ENTITY_GATE_RE = re.compile(
    r"&(?:#[0-9]|#[xX][0-9a-fA-F]"
    r"|[A-Za-z][A-Za-z0-9]{1,31};"
    r"|(?:Aacute|Agrave|Atilde|Ccedil|Eacute|Egrave|Iacute|Igrave|Ntilde|Oacute|Ograve|Oslash|Otilde|Uacute|Ugrave|Yacute|aacute|agrave|atilde|brvbar|ccedil|curren|divide|eacute|egrave|frac12|frac14|frac34|iacute|igrave|iquest|middot|ntilde|oacute|ograve|oslash|otilde|plusmn|uacute|ugrave|yacute|AElig|Acirc|Aring|Ecirc|Icirc|Ocirc|THORN|Ucirc|acirc|acute|aelig|aring|cedil|ecirc|icirc|iexcl|laquo|micro|ocirc|pound|raquo|szlig|thorn|times|ucirc|Auml|COPY|Euml|Iuml|Ouml|QUOT|Uuml|auml|cent|copy|euml|iuml|macr|nbsp|ordf|ordm|ouml|para|quot|sect|sup1|sup2|sup3|uuml|yuml|AMP|ETH|REG|amp|deg|eth|not|reg|shy|uml|yen|GT|LT|gt|lt))")


try:
    from .identity import chmod_sqlite_files, prepare_private_sqlite
except ImportError:  # standalone module use (copied out of the package)
    from identity import chmod_sqlite_files, prepare_private_sqlite

log = logging.getLogger("gharbase.jobs")

# Audit2 M6: process-wide zombie registry, keyed by absolute db path.
# close() releases the owner flock while a timed-out thread may still
# run; reopening the same DB in this process must adopt those zombies
# or the retry would execute concurrently with its own zombie.
_PROCESS_ZOMBIES: dict[str, dict[int, threading.Thread]] = {}
_PROCESS_ZOMBIES_LOCK = threading.Lock()

# Audit17 platform M2: process-wide in-flight attempt registry,
# keyed by canonical db path then job id, value an opaque token
# identifying the one live attempt. Registered at claim, released
# only after the attempt's outcome recording has been attempted
# (finally-path, so handler/recording exceptions cannot leak an
# entry). close() may return while an attempt is still executing
# (bounded worker join; a direct process_due() thread is not joined
# at all); reopening the same path in this process adopts the
# running row instead of crash-recovering it into a concurrent
# duplicate. A different process has an empty registry, so real
# crash recovery is unchanged. Guarded by the same lock as the
# zombie registry so claim/recovery snapshots are consistent.
_PROCESS_INFLIGHT: dict[str, dict[int, object]] = {}


def _canonical_db_path(db_path: str) -> str:
    """Audit5 L11: one canonical name per database file.

    ``realpath`` resolves symlinked files AND symlinked parent
    directories (and relative spellings), so the owner lock, the
    zombie registry and the SQLite connection all key on the same
    path however the caller spelled it. Before this, opening the
    same jobs.db through a symlink alias took a DIFFERENT
    ``<alias>.lock`` and bypassed the single-owner lock entirely.
    (Hardlink aliases still spell two realpaths -- documented
    residual; symlink aliases, the reported finding, are closed.)"""
    # Fuzz round 16 (Task 424): absurd paths refuse typed --
    # empty used to canonicalise to the cwd, bytes returned a
    # bytes path that broke the lock/registry keying, and a
    # surrogate path raised raw UnicodeEncodeError.
    # Merge v52 fix: shipped callers pass pathlib.Path; accept
    # os.PathLike (str-valued) while bytes/absurd still refuse.
    if isinstance(db_path, os.PathLike):
        db_path = os.fspath(db_path)
    if not isinstance(db_path, str) or not db_path \
            or len(db_path) > 4096 or "\x00" in db_path:
        raise JobError(
            f"jobs database path is invalid "
            f"({type(db_path).__name__})")
    try:
        db_path.encode("utf-8")
    except UnicodeEncodeError:
        raise JobError("jobs database path is not encodable") \
            from None
    if db_path == ":memory:":
        return db_path
    return os.path.realpath(os.path.abspath(db_path))


def _zombie_registry_for(db_path: str) -> dict[int, threading.Thread]:
    if db_path == ":memory:":
        return {}  # each in-memory DB is its own world; never shared
    key = _canonical_db_path(db_path)
    with _PROCESS_ZOMBIES_LOCK:
        return _PROCESS_ZOMBIES.setdefault(key, {})


def _inflight_registry_for(db_path: str) -> dict[int, object]:
    """Audit17 M2: shared per-path in-flight registry (see above).
    In-memory queues get a private dict: reopening ":memory:" is a
    different, empty database, so there is nothing to adopt."""
    if db_path == ":memory:":
        return {}
    key = _canonical_db_path(db_path)
    with _PROCESS_ZOMBIES_LOCK:
        return _PROCESS_INFLIGHT.setdefault(key, {})


def _db_file_identity(db_path: str):
    """(st_dev, st_ino) of the DB file, or None. Audit17 M2: an
    attempt finishing after close() may record its outcome through
    a fresh connection ONLY if the file at the path is still the
    file it claimed from -- after a backup-restore swap the path
    names a different file, and writing the pre-restore outcome
    into the restored row (same id) would corrupt restored state;
    the adopting queue's deferred recovery handles that row."""
    if db_path == ":memory:":
        return None
    # Fuzz round 28 (Task 472): absurd path shapes leaked
    # TypeError/UnicodeEncodeError; no identity is the safe
    # answer (the outcome is then never recorded blindly).
    if not isinstance(db_path, (str, os.PathLike)):
        return None
    try:
        text = os.fspath(db_path)
    except Exception:
        return None
    if not isinstance(text, str) or not text or len(text) > 4096:
        return None
    try:
        text.encode("utf-8")
        st = os.stat(text)
    except (OSError, UnicodeEncodeError):
        return None
    return (st.st_dev, st.st_ino)

_NAME_RE = re.compile(r"^[a-z][a-z0-9_.\-]{0,127}\Z")

DEFAULT_MAX_QUEUE = 1000
DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024
DEFAULT_TIMEOUT_SECONDS = 60.0
MAX_TIMEOUT_SECONDS = 3600.0
DEFAULT_MAX_RETRIES = 3
MAX_RETRIES_CAP = 10
DEFAULT_BACKOFF_BASE_SECONDS = 5.0
DEFAULT_BACKOFF_CAP_SECONDS = 900.0
# Audit7 L8: a one-off delay beyond a year is a parked-forever trap
# (delay_seconds=1.79e308), not a schedule -- recurring work belongs
# to the scheduler. Payload cap ceiling likewise.
MAX_DELAY_SECONDS = 366 * 86400.0
MAX_PAYLOAD_BYTES_LIMIT = 16 * 1024 * 1024
# Audit13 L7: max_done_rows=10**30 overflowed SQLite's LIMIT
# binding on every process_due retention pass. A million kept
# done rows is already far beyond an old-laptop queue.
MAX_DONE_ROWS_LIMIT = 1_000_000

SCHEMA_VERSION = 1

JobFunc = Callable[[dict], Any]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT    NOT NULL,
    payload_json    TEXT    NOT NULL,
    status          TEXT    NOT NULL CHECK (status IN ('queued','running','done','dead')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    max_retries     INTEGER NOT NULL,
    timeout_seconds REAL    NOT NULL,
    run_at          REAL    NOT NULL,
    created_at      REAL    NOT NULL,
    finished_at     REAL,
    last_error      TEXT,
    result_json     TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_due ON jobs (status, run_at, id);
CREATE INDEX IF NOT EXISTS idx_jobs_due_name ON jobs (status, name, run_at, id);
CREATE TABLE IF NOT EXISTS schedules (
    name             TEXT PRIMARY KEY,
    job_name         TEXT    NOT NULL,
    payload_json     TEXT    NOT NULL,
    interval_seconds REAL,
    daily_at         TEXT,
    enabled          INTEGER NOT NULL DEFAULT 1,
    next_run         TEXT,
    last_fired       TEXT,
    created_at       REAL    NOT NULL
);
"""

# Audit9 M1: inspection/claim paths must not materialise payload_json /
# result_json (up to the 64 KiB cap each) for rows they do not return.
# Only a claimed job (one row) and an explicit include_payload snapshot
# fetch the JSON columns.
_SNAPSHOT_COLS = ("id, name, status, attempts, max_retries, "
                  "timeout_seconds, run_at, created_at, finished_at, "
                  "last_error")
_SNAPSHOT_COLS_WITH_PAYLOAD = _SNAPSHOT_COLS + ", payload_json, result_json"
# Audit11 L3: dead_letter() materialised every dead row with its
# full last_error (a poisoned/restored jobs.db: 200 rows x 100 KB
# errors = 20 MB in the admin view). Rows are capped like
# list_jobs and last_error is substr-truncated in SQL to the same
# 500 chars the failure paths themselves store.
# Audit13 L6: list_jobs() had the same hole (2M-char poisoned
# name/last_error returned verbatim) and dead_letter's name was
# unbounded too. List/dead views substr every text column in SQL
# (name to the 128-char registration cap, status to 32); get()
# by id keeps the full single-row snapshot.
_DEAD_LETTER_ERROR_CHARS = 500
_SNAPSHOT_COLS_LIST = (
    "id, substr(name, 1, 128) AS name, "
    "substr(status, 1, 32) AS status, attempts, max_retries, "
    "timeout_seconds, run_at, created_at, finished_at, "
    f"substr(last_error, 1, {_DEAD_LETTER_ERROR_CHARS}) AS last_error")
_SNAPSHOT_COLS_DEAD = _SNAPSHOT_COLS_LIST
_SNAPSHOT_COLS_DEAD_WITH_PAYLOAD = \
    _SNAPSHOT_COLS_DEAD + ", payload_json, result_json"


def _short_job_name(value) -> str:
    """Bounded encodable repr for errors (fuzz round 20)."""
    try:
        text = repr(value)
    except Exception:
        text = "<unprintable>"
    return text.encode("utf-8", "replace").decode("utf-8")[:80]


# Audit16 platform L1: the payload secret-key refusal was an
# exact-match on "admin_password", so Admin_Password,
# admin-password, password, step_up_password and a nested api_key
# all enqueued and persisted into jobs.db (unencrypted). The check
# is now case/separator-insensitive at any depth: a key is a
# credential field when its final name segment (camelCase and
# [_-.] separators split, trailing digits / value-style suffixes
# ignored) is a credential noun, or a credential pair
# (api_key, recovery_code, seed_phrase, pass_word, ...), or the
# separator-free form ends with a credential noun
# (adminpassword, clientsecret). Metadata keys whose credential
# word is not final (token_count, password_policy, secret-ish)
# stay allowed: they name counts/policies, not credential values,
# and registered jobs carry only such fields.
_CREDENTIAL_FINAL_SEGMENTS = frozenset({
    "password", "passwords", "passwd", "passphrase", "passphrases",
    "pwd", "secret", "secrets", "token", "tokens", "credential",
    "credentials", "authorization", "cookie", "cookies", "otp",
    "totp", "cvv", "auth", "bearer", "session", "pin",
    # Audit18 platform L4: the Audit17/18 credential names the
    # payload check missed (mnemonic/private/seed/dsn/csrf/jwt/
    # refresh/mfa/key as the final segment hold the credential
    # itself, mirroring audit_log._is_sensitive_key). Metadata
    # with the word non-final (seed_count, csrf_enabled) stays
    # allowed, like token_count before.
    "mnemonic", "private", "seed", "dsn", "csrf", "xsrf", "jwt",
    "refresh", "mfa", "key",
    # Audit19 platform L2: passkey / PKCE code_verifier hold the
    # credential itself (passkey_id / verifier_count metadata,
    # with the word non-final, stays allowed like token_count).
    "passkey", "passkeys", "verifier",
    # Audit21 platform L3: keyfile/passcode/keystore/keypair
    # as the final segment hold the credential itself
    # (keystore_type / passcode_policy metadata, word
    # non-final, stays allowed like token_count).
    "keyfile", "keyfiles", "passcode", "passcodes",
    "keystore", "keystores", "keypair", "keypairs",
    # Audit23 platform M1 (names) + L3 overlap: nonce /
    # password_hint / vpa / aadhar / coordinates as the
    # final segment hold the value itself (nonce_value
    # strips its trailing "value" segment first).
    # Metadata neighbours (nonce_count, vpa_count) stay
    # allowed, like token_count before.
    "nonce", "hint", "vpa", "aadhar", "coordinates",
    "latlong",
    # Audit23 platform L3: nonce / password_hint / maiden /
    # vpa as the final segment hold the credential-adjacent
    # value itself (nonce_value reaches here via the trailing
    # "value" strip; nonce_count / hint_count metadata, word
    # non-final, stays allowed like token_count). vpa is the
    # UPI virtual payment address itself, not metadata.
    "nonce", "hint", "maiden", "vpa",
    # Audit24 platform M1: psk/wifi_psk, xprv, entropy,
    # iccid, msisdn as the final segment.
    "psk", "xprv", "entropy", "iccid", "msisdn",
    # Audit25 platform M2: mpin / sid / latitude /
    # longitude / gstin / ssn / salt / epic as the final
    # segment (metadata with the word non-final, e.g.
    # sid_count, stays allowed like token_count).
    "mpin", "sid", "latitude", "longitude", "gstin",
    "ssn", "salt", "epic",
    "ifsc", "maiden", "hmac", "webhook", "invite", "swift",
    # Audit26 platform M1: pat/creds/cred/iv/webauthn and
    # the PII final segments (email/mobile/phone/address/
    # balance/signature/...); metadata with the word
    # non-final (pat_count, email_type) stays allowed.
    "addr", "address", "balance", "caste", "cred", "creds",
    "ctc", "diagnosis", "dna", "email", "gaid", "hiv",
    "idfa", "iv", "marksheet", "micr", "mobile", "nonce",
    "pat", "phone", "prescription", "presigned", "religion", "sig",
    "signature", "vin", "webauthn",
})
_CREDENTIAL_PAIRS = frozenset({
    ("api", "key"), ("access", "key"), ("auth", "key"),
    ("private", "key"), ("signing", "key"), ("encryption", "key"),
    ("master", "key"), ("session", "key"), ("client", "key"),
    ("pass", "word"), ("pass", "phrase"), ("seed", "phrase"),
    ("recovery", "phrase"), ("recovery", "code"),
    ("mfa", "code"), ("otp", "code"), ("totp", "code"),
    ("pin", "code"), ("auth", "code"), ("password", "hash"),
    ("secret", "hash"), ("token", "hash"),
    # Audit18 platform L4: verification/reset/confirmation/
    # security/login/access/backup/invite/one-time/authenticator/
    # 2fa codes, security answer, backup phrase, key material,
    # magic link, session id, database url, connection string.
    ("verification", "code"), ("reset", "code"),
    ("confirmation", "code"), ("security", "code"),
    ("security", "answer"), ("login", "code"),
    ("access", "code"), ("backup", "code"),
    ("backup", "phrase"), ("invite", "code"),
    ("time", "code"), ("authenticator", "code"),
    ("2fa", "code"), ("key", "material"),
    ("magic", "link"), ("session", "id"),
    ("database", "url"), ("connection", "string"),
    # Audit19 platform L2.
    ("code", "verifier"),
    # Audit21 platform L3: *_words seed material, *_bytes
    # credential bytes, *_header auth material, *_file /
    # secret_path credential locations, *_pem key material,
    # credential/service-account JSON, pin_number. Metadata
    # neighbours (stop_words, file_bytes, header_count,
    # file_name, json_count) stay allowed: the pair, not the
    # final word alone, is the credential shape.
    ("seed", "words"), ("mnemonic", "words"),
    ("recovery", "words"),
    ("key", "bytes"), ("password", "bytes"),
    ("token", "bytes"), ("secret", "bytes"),
    ("auth", "header"), ("cookie", "header"),
    ("authorization", "header"),
    ("password", "file"), ("credentials", "file"),
    ("credential", "file"), ("token", "file"),
    ("secret", "file"), ("key", "file"),
    ("secret", "path"), ("password", "path"),
    ("token", "path"), ("credentials", "path"),
    ("key", "pem"),
    ("credential", "json"), ("credentials", "json"),
    ("pin", "number"),
    # Audit23 platform M1 pairs (account_no, mobile_no,
    # residential_address, nonce-adjacent PII names, ...).
    ("account", "no"), ("acct", "number"), ("acct", "no"),
    ("gst", "no"), ("mobile", "no"), ("mobile", "number"),
    ("phone", "no"), ("phone", "number"),
    ("contact", "number"), ("contact", "no"),
    ("whatsapp", "number"), ("whatsapp", "no"),
    ("email", "id"), ("mail", "id"),
    ("residential", "address"), ("permanent", "address"),
    ("current", "address"), ("home", "address"),
    ("payment", "address"), ("serial", "number"),
    ("serial", "no"), ("bank", "balance"),
    ("account", "balance"), ("wallet", "balance"),
    ("security", "q"), ("maiden", "name"),
    ("pet", "name"), ("first", "school"), ("lat", "long"),
    # Audit23 platform L3: security_q / maiden_name /
    # account_no / mobile_no shapes (the pair is the shape;
    # account_name / mobile_name / security_level stay
    # allowed), plus the Audit21-known db_pass class --
    # (db|user|database|admin, pass) only, so boarding_pass /
    # gate_pass stay allowed.
    ("security", "q"), ("security", "question"),
    ("maiden", "name"),
    ("account", "no"), ("account", "number"),
    ("acct", "no"), ("acct", "number"),
    ("mobile", "no"), ("mobile", "number"),
    ("db", "pass"), ("user", "pass"),
    ("database", "pass"), ("admin", "pass"),
    # Audit24 platform M1 pairs.
    ("chain", "code"), ("encryption", "material"),
    ("national", "id"), ("cif", "number"),
    ("loan", "account"), ("policy", "number"),
    ("vehicle", "number"), ("chassis", "number"),
    ("epf", "number"), ("uan", "number"),
    ("esic", "number"), ("micr", "code"),
    ("dl", "no"), ("ration", "no"), ("sim", "number"),
    ("bluetooth", "address"), ("ip", "address"),
    ("tax", "number"), ("account", "value"),
    ("address", "value"), ("phone", "value"),
    ("email", "value"),
    # Audit25 platform M2 pairs.
    ("aadhaar", "number"), ("aadhaar", "no"),
    ("passport", "no"), ("passport", "number"),
    ("dl", "number"), ("voter", "id"),
    ("epic", "number"), ("epic", "no"), ("epic", "id"),
    ("office", "address"), ("billing", "address"),
    ("street", "address"), ("postal", "address"),
    ("mailing", "address"), ("shipping", "address"),
    ("delivery", "address"), ("date", "birth"),
    ("mac", "address"), ("routing", "number"),
    ("decryption", "key"), ("consumer", "key"),
    ("client", "key"), ("merchant", "salt"),
    ("salt", "key"), ("password", "hash"),
    ("security", "answer"), ("session", "id"),
    ("upi", "pin"),
    ("pan", "no"), ("voter", "card"), ("ifsc", "code"),
    ("mnemonic", "phrase"), ("wifi", "mac"),
    ("client", "id"), ("addr", "line"),
    ("otp", "number"), ("webhook", "url"),
    ("webhook", "endpoint"), ("ssh", "user"),
    # Audit26 platform M1 pairs (mother_name, credit_score,
    # pf_number, callback_url, login_pass, ...).
    ("aadhaar", "card"), ("abha", "id"), ("abha", "number"),
    ("account", "holder"), ("addr", "line1"), ("address", "line1"),
    ("admin", "user"), ("admission", "number"), ("admit", "card"),
    ("advertising", "id"), ("alternate", "email"), ("alternate", "mobile"),
    ("alternate", "number"), ("amqp", "url"), ("android", "id"),
    ("annual", "salary"), ("api", "value"), ("atm", "card"),
    ("available", "balance"), ("ayushman", "number"), ("backup", "email"),
    ("bare", "nonce"), ("beneficiary", "account"), ("beneficiary", "name"),
    ("bic", "code"), ("billing", "addr"), ("bitcoin", "address"),
    ("blood", "group"), ("blood", "pressure"), ("bluetooth", "id"),
    ("callback", "url"), ("card", "holder"), ("cert", "value"),
    ("certificate", "value"), ("chassis", "no"), ("cheque", "number"),
    ("cibil", "score"), ("cipher", "text"), ("claim", "number"),
    ("closing", "balance"), ("company", "email"), ("contact", "email"),
    ("correspondence", "address"), ("court", "case"), ("credential", "id"),
    ("credit", "limit"), ("credit", "score"), ("criminal", "record"),
    ("crypto", "wallet"), ("current", "addr"), ("current", "location"),
    ("cvv", "number"), ("db", "pass"), ("debit", "card"),
    ("decryption", "material"), ("delivery", "addr"), ("demand", "draft"),
    ("der", "value"), ("device", "imei"), ("device", "serial"),
    ("disability", "status"), ("disciplinary", "record"), ("dna", "profile"),
    ("email", "user"), ("emergency", "contact"), ("emergency", "number"),
    ("emi", "amount"), ("employee", "code"), ("encryption", "iv"),
    ("encryption", "salt"), ("engine", "number"), ("enrollment", "number"),
    ("esi", "no"), ("esi", "number"), ("ethereum", "address"),
    ("exact", "location"), ("expiry", "month"), ("expiry", "year"),
    ("face", "template"), ("father", "mobile"), ("father", "name"),
    ("fax", "number"), ("fingerprint", "value"), ("fir", "number"),
    ("flat", "number"), ("ftp", "user"), ("geo", "coordinates"),
    ("gift", "card"), ("github", "pat"), ("gst", "number"),
    ("guardian", "mobile"), ("guardian", "name"), ("hall", "ticket"),
    ("hardware", "id"), ("health", "card"), ("health", "id"),
    ("health", "record"), ("hiv", "status"), ("holder", "name"),
    ("home", "coordinates"), ("home", "phone"), ("house", "number"),
    ("iban", "number"), ("iccid", "number"), ("imei", "no"),
    ("imei", "number"), ("imsi", "number"), ("initialization", "vector"),
    ("insurance", "number"), ("ip", "addr"), ("ipsec", "psk"),
    ("ipv4", "address"), ("ipv6", "address"), ("iris", "template"),
    ("iv", "value"), ("key", "pair"), ("kyc", "number"),
    ("landline", "number"), ("live", "location"), ("loan", "amount"),
    ("login", "pass"), ("mail", "user"), ("mailing", "addr"),
    ("marital", "status"), ("master", "seed"), ("medical", "record"),
    ("mobile", "sim"), ("mongo", "uri"), ("monthly", "income"),
    ("mother", "mobile"), ("mother", "name"), ("msisdn", "number"),
    ("native", "address"), ("net", "worth"), ("nominee", "mobile"),
    ("nominee", "name"), ("office", "addr"), ("office", "email"),
    ("office", "phone"), ("opening", "balance"), ("package", "amount"),
    ("pan", "card"), ("password", "salt"),
    ("pat", "value"), ("payee", "name"), ("payment", "address"),
    ("pem", "value"), ("permanent", "addr"), ("personal", "email"),
    ("pf", "no"), ("pf", "number"), ("phone", "imei"),
    ("pin", "number"), ("plaintext", "value"), ("police", "record"),
    ("policy", "no"), ("postal", "addr"), ("postal", "code"),
    ("pregnancy", "status"), ("preshared", "key"), ("primary", "email"),
    ("primary", "number"), ("pwd", "value"), ("radius", "secret"),
    ("recovery", "email"), ("recovery", "phone"), ("redeem", "code"),
    ("redirect", "uri"), ("redis", "url"), ("rediscli", "auth"),
    ("reference", "number"), ("registered", "address"), ("registration", "number"),
    ("registration", "plate"), ("remember", "me"), ("residence", "address"),
    ("retina", "scan"), ("return", "url"), ("roll", "number"),
    ("root", "key"), ("salary", "amount"), ("secondary", "email"),
    ("secondary", "number"), ("seed", "key"), ("service", "account"),
    ("shipping", "addr"), ("signing", "material"), ("sim", "no"),
    ("smtp", "user"), ("spouse", "mobile"), ("spouse", "name"),
    ("staff", "id"), ("street", "addr"), ("sugar", "level"),
    ("tacacs", "key"), ("take", "home"), ("uan", "no"),
    ("uan", "number"), ("unlock", "code"), ("upi", "handle"),
    ("user", "email"), ("user", "pass"), ("user", "salt"),
    ("utr", "number"), ("vehicle", "registration"), ("vin", "number"),
    ("virtual", "address"), ("visa", "expiry"), ("visa", "number"),
    ("voice", "template"), ("voucher", "code"), ("webauthn", "id"),
    ("work", "email"), ("work", "phone"), ("zip", "code"),
})
_CREDENTIAL_SUFFIXES = (
    "password", "passphrase", "passwd", "secret", "apikey",
    "accesstoken", "authtoken", "refreshtoken", "sessiontoken",
    "privatekey", "accesskey", "authkey", "signingkey",
    "clientsecret", "credentials", "credential", "authorization",
    # Audit18 platform L4: separator-free spellings of the new
    # names (verificationcode, sessionid, databaseurl, ...).
    "verificationcode", "resetcode", "confirmationcode",
    "securitycode", "securityanswer", "logincode", "accesscode",
    "backupcode", "backupphrase", "invitecode", "onetimecode",
    "authenticatorcode", "mnemonic", "seedphrase",
    "recoveryphrase", "keymaterial", "magiclink", "sessionid",
    "databaseurl", "connectionstring",
    # Audit19 platform L2: separator-free spellings.
    "passkey", "codeverifier",
    # Audit21 platform L3: separator-free spellings (the
    # service_account_json triple is a suffix, not the
    # account_json pair, so bank_account_json stays allowed).
    "keyfile", "passcode", "keystore", "keypair",
    "seedwords", "mnemonicwords", "recoverywords",
    "secretkeybytes", "passwordbytes", "tokenbytes",
    "authheader", "cookieheader",
    "passwordfile", "credentialsfile", "tokenfile",
    "secretpath", "privatekeypem", "keypem",
    "credentialjson", "credentialsjson",
    "serviceaccountjson", "pinnumber",
    # Audit23 platform M1 separator-free spellings.
    "virtualpaymentaddress", "accountno", "acctnumber",
    "acctno", "aadhar", "gstno", "mobileno",
    "mobilenumber", "phoneno", "phonenumber",
    "contactnumber", "whatsappnumber", "emailid",
    "mailid", "residentialaddress", "permanentaddress",
    "currentaddress", "serialnumber", "noncevalue",
    "bankbalance", "accountbalance", "walletbalance",
    "securityq", "maidenname", "petname", "firstschool",
    "passwordhint", "coordinates", "latlong",
    # Audit23 platform L3 separator-free spellings. No bare
    # "nonce"/"hint"/"vpa" suffix: final-segment matching
    # covers nonce/password_hint/payee_vpa and camelCase
    # forms, and a bare suffix would eat lookalike words
    # (the "monkey" control for "key").
    "noncevalue", "passwordhint", "securityhint",
    "securityq", "securityquestion", "maidenname",
    "accountno", "accountnumber", "acctno", "acctnumber",
    "mobileno", "mobilenumber",
    "dbpass", "userpass", "databasepass", "adminpass",
    # Audit24 platform M1 separator-free spellings.
    "chaincode", "encryptionmaterial", "nationalid",
    "cifnumber", "loanaccount", "policynumber",
    "vehiclenumber", "chassisnumber", "epfnumber",
    "uannumber", "esicnumber", "micrcode", "dlno",
    "rationno", "simnumber", "bluetoothaddress",
    "ipaddress", "taxnumber", "accountvalue",
    "addressvalue", "phonevalue", "emailvalue",
    # Audit25 platform M2 separator-free spellings.
    "mpin", "aadhaarnumber", "aadhaarno", "passportno",
    "passportnumber", "dlnumber", "voterid",
    "epicnumber", "epicno", "officeaddress",
    "billingaddress", "streetaddress", "postaladdress",
    "mailingaddress", "shippingaddress",
    "deliveryaddress", "dateofbirth", "macaddress",
    "routingnumber", "decryptionkey", "consumerkey",
    "clientkey", "merchantsalt", "saltkey",
    "passwordhash", "securityanswer", "upipin",
    "latitude", "longitude", "gstin",
    # Audit26 platform M1 separator-free spellings.
    "aadhaarcard", "abhaid", "abhanumber", "accountholder",
    "address2", "addressline1", "addressline2", "addrline1",
    "adminuser", "admissionnumber", "admitcard", "advertisingid",
    "alternateemail", "alternatemobile", "alternatenumber", "amqpurl",
    "androidid", "annualsalary", "apivalue", "atmcard",
    "authkey", "availablebalance", "ayushmannumber", "backupemail",
    "barenonce", "beneficiaryaccount", "beneficiaryname", "biccode",
    "billingaddr", "bitcoinaddress", "bloodgroup", "bloodpressure",
    "bluetoothid", "callbackurl", "cardholder", "certificatevalue",
    "certvalue", "chassisno", "chequenumber", "cibilscore",
    "ciphertext", "claimnumber", "closingbalance", "companyemail",
    "contactemail", "correspondenceaddress", "courtcase", "credentialid",
    "creditcardnumber", "creditlimit", "creditscore", "criminalrecord",
    "cryptowallet", "currentaddr", "currentlocation", "cvvnumber",
    "dbpass", "debitcard", "decryptionmaterial", "deliveryaddr",
    "demanddraft", "dervalue", "deviceimei", "deviceserial",
    "diagnosis", "disabilitystatus", "disciplinaryrecord", "dnaprofile",
    "drivinglicencenumber", "drivinglicensenumber", "emailuser", "emergencycontact",
    "emergencynumber", "emiamount", "employeecode", "encryptioniv",
    "encryptionsalt", "enginenumber", "enrollmentnumber", "esinumber",
    "ethereumaddress", "exactlocation", "expirymonth", "expiryyear",
    "facetemplate", "fathermobile", "fathername", "faxnumber",
    "fingerprintvalue", "firnumber", "flatnumber", "ftpuser",
    "gcpserviceaccount", "geocoordinates", "giftcard", "giftcardnumber",
    "githubpat", "greencardnumber", "gstnumber", "guardianmobile",
    "guardianname", "hallticket", "hardwareid", "healthcard",
    "healthid", "healthrecord", "hivstatus", "holdername",
    "homecoordinates", "homephone", "housenumber", "ibannumber",
    "iccidnumber", "imeino", "imeinumber", "imsinumber",
    "initializationvector", "insurancenumber", "ipaddr", "ipsecpsk",
    "ipv4address", "ipv6address", "iristemplate", "ivvalue",
    "keypair", "kycnumber", "landlinenumber", "livelocation",
    "loanamount", "loginpass", "mailingaddr", "mailuser",
    "maritalstatus", "marksheet", "masterseed", "medicalrecord",
    "mobilesim", "mongouri", "monthlyincome", "mothermobile",
    "mothername", "msisdnnumber", "nativeaddress", "networth",
    "nextofkin", "nomineemobile", "nomineename", "officeaddr",
    "officeemail", "officephone", "openingbalance", "packageamount",
    "pancard", "passwordsalt", "patvalue",
    "payeename", "paymentaddress", "pemvalue", "permanentaddr",
    "personalemail", "pfnumber", "phoneimei", "pinnumber",
    "plaintextvalue", "policerecord", "policyno", "postaladdr",
    "postalcode", "pregnancystatus", "prescription", "presharedkey",
    "primaryemail", "primarynumber", "pwdvalue", "radiussecret",
    "rationcardnumber", "recoveryemail", "recoveryphone", "redeemcode",
    "redirecturi", "rediscliauth", "redisurl", "referencenumber",
    "registeredaddress", "registrationnumber", "registrationplate", "religion",
    "rememberme", "residenceaddress", "retinascan", "returnurl",
    "rollnumber", "rootkey", "salaryamount", "saltkey",
    "secondaryemail", "secondarynumber", "seedkey", "serviceaccount",
    "sharedaccesskey", "sharedaccesssignature", "shippingaddr", "signingmaterial",
    "smtpuser", "spousemobile", "spousename", "sshkeyvalue",
    "staffid", "streetaddr", "sugarlevel", "tacacskey",
    "takehome", "uannumber", "unlockcode", "upihandle",
    "useremail", "userpass", "usersalt", "utrnumber",
    "vehicleregistration", "vinnumber", "virtualaddress", "visaexpiry",
    "visanumber", "voicetemplate", "voteridcard", "vouchercode",
    "walletseedphrase", "webauthnid", "workemail", "workphone",
    "zipcode",
)
_CREDENTIAL_TRAILING_SEGMENTS = frozenset({
    "value", "values", "text", "string", "data",
})


# Audit27 platform M1: the next leak shapes -- biometric/
# health/Indian-ID/share names (retina_id, puk_code,
# shamir_share, child_name, service_role_value, ...),
# word/arrow/colon-variant/bracketed/spaced separators
# (password equal to / set to / value is, unicode arrows,
# (=) [:] [=], ,= ;=, /*=, + = ~ =), CSV/TSV/markdown-table
# header rows, HTML meta/input, /token/<value> URL paths,
# multipart field bodies, .pgpass/requirepass/db.auth/
# IDENTIFIED BY/aws-configure/ConvertTo-SecureString/
# ansible-vault/age/sops/XML-CDATA/markdown-link forms,
# oauth_verifier-class query names, pairing/device/user
# code headers, --access-key-class CLI space forms, the
# next distinct provider prefixes (jina_/phx_/tfp_/pul-/
# ddp_/fm1_/airtable-pat/hubspot/ATCTT/mailgun-key-/
# coinbase-apiKeys and lowered floors for xai-/gsk_/sbp_/
# npm_/AIza/SG./sntrys_/hf_/dckr_pat_/hvs./sk_live_/
# rzp_live_/re_/rk_live_ at the surfaces that lagged),
# and non-English password names (Hindi/Urdu/Arabic/
# Russian/Chinese/Japanese/Korean/Spanish/French/German/
# Portuguese/Italian/Turkish/Polish/Indic). Token-shaped
# values only where the name is ambiguous, so legit prose
# (password is required, --refresh required, token:
# expired) stays visible; already-redacted values never
# re-match, so redaction stays idempotent. The quoted
# arm flags secret-like values only (spaced digit
# groups, digit runs, spaceless digit/symbol values,
# long letters-only), so i18n label/prose values
# (dashboard app.js) stay clean.
_AUDIT27_NAMES = (
    'retina_id', 'palm_vein_template', 'gait_signature',
    'keystroke_dynamics', 'typing_biometric', 'ear_geometry', 'lip_print',
    'tongue_print', 'odor_signature', 'heartbeat_signature', 'eeg_profile',
    'ecg_profile', 'genome_sequence', 'genetic_marker',
    'chromosome_report', 'sperm_count', 'fertility_status',
    'menopause_status', 'dialysis_status', 'transplant_status',
    'organ_donor_status', 'vaccination_record', 'covid_status',
    'tb_status', 'hepatitis_status', 'cancer_stage',
    'mental_health_diagnosis', 'psychiatric_record', 'therapy_notes',
    'addiction_status', 'alcohol_use', 'smoking_status',
    'drug_test_result', 'bank_pin', 'upi_pin', 'atm_pin', 'card_pin',
    'sim_pin', 'puk_code', 'puk_number', 'unlock_pin', 'screen_lock_pin',
    'app_lock_pin', 'wallet_pin', 'transaction_pin', 'login_pin',
    'security_pin', 'master_pin', 'backup_pin', 'recovery_pin',
    'aadhaar_vid', 'virtual_id', 'vid_number', 'masked_aadhaar',
    'digilocker_id', 'mparivahan_id', 'parivahan_id', 'sarathi_id',
    'epfo_uan', 'esic_ip_number', 'ip_number', 'labour_card_number',
    'e_shram_number', 'eshram_uan', 'pmjay_id', 'pm_kisan_id',
    'kisan_credit_card', 'soil_health_card', 'fssai_number',
    'trade_licence_number', 'shop_act_number', 'gumasta_number',
    'udyam_number', 'udyam_registration', 'msme_number', 'iec_number',
    'import_export_code', 'din_number', 'director_id', 'cin_number',
    'llp_incorporation_number', 'tan_number', 'tin_number', 'vat_number',
    'excise_number', 'customs_number', 'boe_number',
    'shipping_bill_number', 'passport_file_number',
    'passport_booklet_number', 'oci_number', 'pio_number', 'frro_number',
    'visa_file_number', 'visa_sticker_number', 'work_permit_number',
    'residence_permit_number', 'asylum_number', 'refugee_number',
    'deportation_number', 'credit_card_cvv', 'card_cvv',
    'card_expiry_date', 'card_valid_thru', 'card_network', 'card_issuer',
    'bin_number', 'first6', 'last4', 'card_last4', 'account_last4',
    'mobile_last4', 'aadhaar_last4', 'pan_last4', 'crypto_private_seed',
    'wallet_private_seed', 'ethereum_private_seed', 'bitcoin_private_seed',
    'solana_private_seed', 'ledger_seed', 'trezor_seed',
    'hardware_wallet_seed', 'shamir_share', 'recovery_share', 'seed_share',
    'key_share', 'secret_share', 'threshold_share', 'oauth_client_id',
    'oauth_client_secret_value', 'oidc_client_secret',
    'saml_private_material', 'saml_signing_material',
    'jwt_signing_material', 'jwt_verification_material',
    'session_signing_material', 'cookie_signing_material',
    'csrf_signing_material', 'webhook_signing_material',
    'api_signing_material', 'request_signing_material',
    'database_connection_password', 'db_connection_password',
    'connection_password', 'conn_password', 'jdbc_password',
    'odbc_password', 'dsn_password', 'ldap_bind_password',
    'ldap_admin_password', 'radius_shared_secret_value',
    'tacacs_shared_secret_value', 'snmp_community_string',
    'snmp_auth_password', 'snmp_priv_password',
    'ipsec_pre_shared_material', 'ike_pre_shared_material',
    'wifi_passphrase_value', 'wpa_passphrase_value',
    'hotspot_passphrase_value', 'bluetooth_pairing_code', 'pairing_pin',
    'pairing_password', 'device_pairing_code', 'totp_backup_code',
    'mfa_backup_code', 'recovery_code_value', 'backup_code_value',
    'one_time_code_value', 'verification_pin_value', 'otp_pin_value',
    'sms_code_value', 'email_code_value', 'magic_code_value',
    'login_code_value', 'signin_code_value', 'salary_account_number',
    'salary_account', 'salary_bank_account', 'payroll_account_number',
    'pf_account_number', 'ppf_account_number', 'nps_account_number',
    'nps_pran', 'pran_number', 'demat_account_number', 'demat_id',
    'trading_account_number', 'client_code_value', 'folio_number',
    'mutual_fund_folio', 'insurance_policy_number', 'health_policy_number',
    'life_policy_number', 'vehicle_policy_number', 'claim_id_value',
    'exact_gps_latitude', 'exact_gps_longitude', 'home_latitude',
    'home_longitude', 'office_latitude', 'office_longitude',
    'live_latitude', 'live_longitude', 'device_latitude',
    'device_longitude', 'photo_latitude', 'photo_longitude', 'child_name',
    'child_dob', 'child_school', 'minor_name', 'minor_dob',
    'student_aadhaar', 'student_mobile', 'parent_aadhaar', 'parent_mobile',
    'spouse_aadhaar', 'spouse_pan', 'father_aadhaar', 'mother_aadhaar',
    'nominee_aadhaar', 'guardian_aadhaar', 'password_hint_value',
    'security_answer_value', 'security_question_answer',
    'mother_maiden_value', 'maiden_value', 'first_school_value',
    'pet_name_value', 'childhood_street_value',
    'ssh_host_private_material', 'tls_private_material',
    'ssl_private_material', 'x509_private_material', 'pkcs8_material',
    'pkcs12_password_value', 'keystore_pin', 'truststore_pin',
    'cacerts_password', 'aws_secret_access_material',
    'azure_client_secret_value', 'gcp_private_material',
    'firebase_private_material', 'supabase_service_role_value',
    'service_role_value', 'anon_key_value', 'publishable_key_value',
    'restricted_key_value', 'live_secret_value', 'test_secret_value',
    'prod_secret_value', 'production_secret_value',
    'bearer_credential_value', 'session_credential_value',
    'auth_credential_value', 'login_credential_value',
    'user_credential_value', 'admin_credential_value',
    'root_credential_value', 'master_credential_value',
    'refresh_credential_value', 'access_credential_value',
    'id_credential_value', 'api_credential_value',
    'client_credential_value', 'merchant_credential_value',
    'payment_credential_value', 'access_key', 'secret_key', 'auth_key',
    'session_key', 'private_token', 'bearer', 'jwt_token', 'refresh_key',
    'signing_token', 'webhook_token', 'otp_token', 'reset_code',
    'magic_token', 'login_token', 'sso_token', 'oauth_token',
    'oauth_verifier', 'code_verifier_value', 'challenge_value',
    'verifier_value', 'saml_token', 'assertion_value', 'ticket_value',
    'service_ticket', 'proxy_ticket', 'refresh_credential',
    'access_credential', 'session_credential', 'auth_credential',
    'login_credential', 'api_credential', 'client_credential',
    'merchant_credential', 'payment_credential', 'voter_id', 'ration_card',
    'abha_id', 'ayushman_id', 'pf_number', 'uan_number', 'esi_number',
    'salary_amount', 'credit_score', 'blood_group', 'mother_name',
    'father_name', 'spouse_name', 'nominee_name', 'exact_latitude',
    'pairing_code', 'security_answer', 'wallet_seed', 'bearer_token',
    'jwt', 'refresh', 'otp_code', 'reset_token', 'magic_link', 'aadhaar',
    'pan', 'passport', 'salary', 'database_password', 'db_password',
    'redis_password', 'mongo_password', 'smtp_password', 'ftp_password',
    'ssh_password', 'sudo_password', 'root_password', 'admin_password',
    'wifi_password', 'hotspot_password', 'bluetooth_pin', 'private_key',
    'refresh_token', 'id_token', 'otp', 'pin', 'cvv', 'api_secret',
    'signing_key_value', 'device_code', 'user_code', 'verification_code',
    'credential', 'credentials', 'sshpass', 'aws_secret_access_key',
    'service_role', 'anon_key', 'publishable_key', 'restricted_key',
    'key_file', 'access_token', 'auth_token', 'client_secret',
    'webhook_secret', 'signing_key', 'encryption_key', 'api_key',
)
_AUDIT27_NAME_SEGMENTS = frozenset(
    tuple(name.split("_")) for name in _AUDIT27_NAMES)
_AUDIT27_JOINED = frozenset(
    name.replace("_", "") for name in _AUDIT27_NAMES)
_AUDIT27_JOINED_LENGTHS = tuple(sorted(
    {len(name) for name in _AUDIT27_JOINED if len(name) >= 10}))
_AUDIT27_I18N_KEYS = frozenset(('contrasena', 'contraseña', 'gupt_shabd', 'guptshabd', 'haslo', 'hasło', 'mot_de_passe', 'motdepasse', 'paasword', 'parola_chiave', 'passwort', 'senha', 'sifre', 'şifre', 'пapoль', 'пароль', 'كلمة المرور', 'كلمة_المرور', 'پاس ورڈ', 'پاسورڈ', 'गपतशबद', 'गुप्तशब्द', 'पासवरड', 'पासवर्ड', 'পাসওয়ার্ড', 'পাসওযারড', 'ਪਾਸਵਰਡ', 'પાસવરડ', 'પાસવર્ડ', 'ପାସୱାରଡ', 'ପାସୱାର୍ଡ', 'கடவுசசொல', 'கடவுச்சொல்', 'పసవరడ', 'పాస్వర్డ్', 'పాస్\u200cవర్డ్', 'ಪಾಸವರಡ', 'ಪಾಸ್ವರ್ಡ್', 'ಪಾಸ್\u200cವರ್ಡ್', 'പാസവേഡ', 'പാസ്വേഡ്', 'പാസ്\u200cവേഡ്', '비밀번호', 'ハスワート', 'パスワード', '密码', '비밀번호'))

# Audit28+29+30+31+32+33+34+35+36+37 platform M1: next leak shapes across audit/
# scanner/board/jobs -- biometric/health/sensitive-attribute/
# Indian-ID names (Audit29: nostr nsec, *_macaroon,
# channel_backup, rh_factor/cd4/viral_load/hba1c/genotype,
# apaar/samagra/parivar, whistleblower/witness/victim,
# keytab, snmp_community, xprv/bip39, epic/ration/cibil/uan,
# gps/fingerprint/advertising ids, family mobiles), word/
# bracketed/symbol/arrow/CSV/semicolon/pipe separators,
# bare two-word names, /pass/- and /login/-class URL paths,
# leet names, k8s/JSON-array/Redis/MySQL/gh-actions and
# Audit29 command shapes (htpasswd, openssl passwd,
# rabbitmqctl, docker-secret/sudo echo pipe, ansible-vault,
# herestring secret create, az keyvault, bw, redis-cli -a,
# uppercase PASS/LOGIN, smbclient, net use, runas), query/
# header/CLI next sets, distinct provider prefixes, next
# i18n password names (space/underscore/joined spellings).
# One shared shape table, mirrored in the other three
# surfaces; keep the four copies byte-identical.
# Token-shaped values only in free text (digit+letter, digit
# run, date, or quoted secret-like), so legit prose and code
# idioms stay visible; dict/payload keys judge by name alone.
# Audit30 (Task 623): biometric/health/Indian-ID/lightning
# next names, dash/ZWSP/BOM/middle-dot/repeated-symbol and
# bracketed/quoted-holder separators, is-dash and ^~/`
# phrasings, /claim/-class paths, next command forms
# (psql/Redis-ACL/mongo/chpasswd/net-user/dscl/security/
# keytool/vercel-herestring/npm-authToken/consul/etcdctl/
# terraform-login/cmdkey/ipmitool), distinct provider
# prefixes (SG./AKIA/ASIA/lsv2_/secret-token-/AC/shpat_/
# shpss_/xkeysib-/ghp_/CFPAT-) and next i18n names.
# Audit31 (Task 635): health/genome/Indian-ID/crypto-
# extended/mandate/legal next names plus bare genome/ecg/
# kundli/cin/din/gstin/folio/demat/vin/udyam/fssai-class
# names (query/header/CLI), key-emoji/ZWJ/bidi-control/
# variation-selector/keycap and repeated-symbol separators
# without surrounding spaces, is-set-to and colon-the-
# value-is phrasings, password-prefix env names
# (PASSWORD_APP), pass-is/pass= forms, /genome/-class URL
# paths, next command forms (mkpasswd, passwd --stdin /
# gpasswd / smbpasswd echo pipes, pdbedit herestring,
# ldapmodify -w, sqlcmd -P, isql, drush user:password,
# vault login, pgbouncer quoted userlist pair), distinct
# provider prefixes (dp.st./dp.pt./hvs./hvr./fw_/sbp_/
# nfp_/cfut_/rnd_/ATATT3xFfGF0/sl./bpk-/xapp-/rk_live_/
# whsec_ plus shorter tails for the Audit31 set), next
# i18n names and the name_V underscore tail for every
# i18n name.
# Audit32 (Task 647): biometric/health-score/Indian-
# scheme/UTR-RRN/passkey next names, hyphenation-
# point/tag/deprecated-format/eye-shield-emoji and
# << >> <- =< separators, bracketed-holder colon,
# reversed drowssap, login-credentials/creds pair
# and pin/security/totp/2fa/mfa code phrasings,
# /pmjay/-class URL paths, next command forms
# (htpasswd -i / cryptsetup echo pipes, rar -hp,
# lftp -u user,value, bw unlock, ansible-vault
# --vault-password-file <(echo ...)), distinct
# provider prefixes (pscale_tkn_/pscale_pw_/
# secret test/live and tgp_v1_ shorter tails),
# next i18n names (incl. possessives) and the
# - . / | # @ ~ ; tails for every i18n name.
# Audit33 (Task 659): lab-value/health-score/
# Indian-scheme/demat/PUK/CC/draft-message and
# plural credential next names, supplemental/
# fullwidth punctuation, guillemet/curly-quote,
# control-char and next-emoji separators, bare
# symbol tails, password-slash and short
# api-key/token assignments, /eeg/-class URL
# paths, next command forms (doctl/sqlplus/
# mosquitto_pub/plink/pscp/ssh-keygen -N/
# rclone obscure/pdftk/xfreerdp/gpg passphrase/
# mount_smbfs/kinit echo pipe/net use), distinct
# provider prefixes with a short tail (GOCSPX-/
# glpat-/sq0atp-/shpca_/CFPAT-/xapt-/mxb_/fmu1-/
# NRAA-/xau_/pk-lf-/apify_api_/Mapbox JWT/ASIA/
# ABIA/age/Evernote) and generic-ish prefixes
# only with a long token tail (ck_/cs_/sdk-/mob-/
# live_/private_/nk-/pk./1000./v1.0-), next i18n
# names and the ! ? * + % $ & class tails for
# every i18n name.
# Audit34 (Task 671): imaging/lab-hormone/fertility/
# STD/addiction, scheme-loan/licence, portfolio/tax,
# history/diary, payslip/marks, deed/custody,
# PUK2/plural/camel next names, CJK-bracket/
# modifier-letter/letterlike/invisible-math
# separators, secret/auth/license-key code-is and
# value-is-the-password phrasings, . # @ _ - core
# tails, /mri/-class URL paths, next command forms
# (openssl -k, cargo login, mosquitto_sub/mqttx -P,
# ccrypt -K, ldappasswd, rpcclient -U, pdfcpu -upw,
# bw login, gopass insert echo pipe, authkey),
# distinct provider prefixes with a short tail
# (sq0idp-/shppa_/prj_live_sk_/fsq3/sgp_/alcht_/
# doo1_/AWS key-id prefixes) and structured
# Plivo/Intercom/DeepL/Salesforce/Asana/OVH shapes,
# next i18n names and the arrow/star/section class
# Audit35 (Task 683): PET/DEXA/endoscopy/genomic/
# fertility/mental-health/lab, scheme/licence,
# pension/tax-notice, history/discharge, legal/
# family names, passkey/WebAuthn/FIDO/PUK3 next
# names, variation-selector/musical/Braille/CJK-
# stroke/enclosed-ideographic separators, double
# emoji and spaced/repeated-symbol separators,
# the-code/key-is and value-is-the-passkey/auth-
# code phrasings, password++/--/__/?? tails,
# /pet-scan/-class URL paths, next command forms
# (age/minisign/signify/cosign/sops/op/gopass/
# keepassxc/bitwarden-class logins, keygen forms,
# bb/gcloud/linode/vultr/hcloud/swift/ceph/mc/
# borg/duplicacy/velero), distinct provider
# prefixes (dp.sa./hvb./pul-/sqa_/squ_/ico-),
# next i18n secret-code/access-code labels and
# held-name emoji/dingbat/star/section/supple-
# mental tails for every i18n name. Invented
# brand_ provider shapes stay unflagged, as
# before. Generic supplier/vendor/mentor/
# intern-class, public-geography and court/
# judge labels stay unflagged (shipped
# template fields; benign differential).
# Audit36 (Task 695): cone-beam/fluoroscopy/
# endoscopy-next, pathology/oncology markers,
# neuro scores, lab-next, ABHA/PMJAY/land-
# record, CIBIL/ESOP/cap-table, FIR/bail/
# custody, payslip and Form-16 certificates,
# search/call/chat history, TOTP-seed/
# recovery/unlock/seed-phrase/ICCID/IMEI
# names, combining/enclosing/CJK-symbol/
# fullwidth/pictograph/emoticon/transport/
# supplemental/VS-supplement separators and
# held-name pin/ticket/shape emoji tails,
# your-code/unlock-with/PIN phrasings,
# gleason/cibil-class paths, next commands
# (pass show, secret-tool, keychain find,
# vault/consul/etcdctl kv, curl -u, git
# credential, fly/railway/vercel/netlify/
# npm login class), distinct provider
# prefixes (xAI/Groq/Replicate/Fly/
# DigitalOcean/Notion/Linear/Jira/Sentry/
# PostHog/Infisical/1Password/Pinecone/E2B/
# Firecrawl/Tavily/Docker-PAT class), next
# i18n PIN/login/verification labels.
# survey_number stays unflagged (public
# land-parcel id, Audit30/33); the bare
# discord token.token.token shape stays
# unflagged (no distinct prefix).
# Audit37 (Task 707): elastography/fibroscan/
# physio-next, liquid-biopsy/germline,
# Charlson/Braden/Centor-class scores,
# cystatin/NGAL-class labs, ration-card and
# driving-licence/vehicle-RC/FASTag/e-way/
# Form-26AS, girdawari/khewat, Experian/
# NACH/CKYC, affidavit/arbitration/parole,
# marksheet/transcript, location/login/
# session history, security-key/YubiKey/
# duress/decoy/MAC/Android-ID names,
# IPA/Hebrew/Arabic/Syriac/Tibetan/Indic
# combining separators, entry-code and
# security-answer/access-number phrasings,
# fibroscan/experian-class paths, next
# commands (bw/op/doppler/infisical/
# chamber/heroku/gh/glab login class),
# distinct provider prefixes with a short
# tail (Google API/OAuth, Slack/Discord
# webhooks, AWS, GitHub, GitLab, npm, PyPI,
# NuGet, Buildkite, Harness, Brevo), next
# i18n hint/answer/access labels.
# Audit38 (Task 719): amnioscopy/cholangioscopy/
# electro-next, qSOFA/NEWS2/Rankin-class scores,
# suPAR/copeptin-class labs, APAAR/eShram/PM-KISAN/
# MGNREGA/DigiLocker, browsing/incognito/autofill/
# EXIF/healthkit, magic-link/trusted-device/
# captcha-answer, security-answer favourites,
# nominee/biometric-template names, Coptic/Grantha/
# Newa/Zanabazar-class combining and currency/
# Latin-1 symbol separators, tap-to-reveal/
# captcha-answer phrasings, amnioscopy/qSOFA-class
# paths, next commands (helm/oras/pulumi/oc/auth0/
# stripe-login class), distinct provider prefixes
# (SendGrid short tail, Resend, PubNub, Grafana,
# HubSpot, Slack-config, GitLab-CI, WakaTime,
# WooCommerce short tail), next i18n secret-answer/
# access labels. Bare sk<token>, reCAPTCHA 6L and
# Turnstile 0x4AAAA shapes stay unflagged (generic
# / public site-key shapes).
# tails for every i18n name. Deliberate benign
# exclusions (Audit34): router_id / modem_id /
# set_top_box / dth_id (home device labels),
# emp_id / badge_number (workplace labels, like
# Audit30), library_fine / meter_reading and the
# utility bill names (electricity/water/gas/
# broadband/mobile_bill) are lower-weight labels,
# not credential/PII names here; sb_publishable_
# (publishable key), generic hex and mailchimp
# -us1 suffix tokens stay unflagged, as before.
# Deliberate benign exclusions
# (Audit33): followers_list / following_list /
# liked_posts (public social lists), seat_number /
# centre_code / patent_number (public exam/patent
# labels) and plot_number / survey_number (public
# land-parcel ids, Audit30) stay unflagged;
# bare generic provider tokens (no prefix) and a
# one-char secret value in scanner/board free
# text stay unflagged (code idiom).
# Deliberate benign exclusions (Audit32): generic
# or short invented provider prefixes with no
# distinct shape (K2/QN-/bg_/co_/ms_/dg_/aai_/gl_/
# leo_/fal-/loops_/pm_/cio_/td_/miro_/dd_/pd_/og_/
# rb_/bs_/hb_/mp_/amp_/seg_/heap_/lr_/hj_ and bare
# dG9r/1//eyJ token starts) are not flagged, like
# earlier generic prefixes; customer_code /
# vendor_code are business labels in shipped
# templates, weight_kg / height_cm are parcel/
# product dimension labels, and instagram_handle /
# twitter_handle / linkedin_profile are public
# handles -- none is a credential/PII name here.
# Deliberate benign exclusions (Audit31): generic provider
# shapes with no distinct prefix (bare sk<token> Sanity
# shape, upstash_ word prefix) are not flagged, like the
# Audit30 generic prefixes; password metadata tails
# (password_policy/length/count/type/method/enabled/
# strength/age/expiry/format/pattern/rules) stay
# visible on board/jobs, and boarding_pass is not a
# credential payload key -- only
# pass-is/pass=/pass: token forms match. English
# name_<token> underscore tail is not a separator (code
# identifiers); the i18n underscore tail is, because i18n
# password names are not code identifiers here.
# Deliberate benign exclusions (Audit30): school_name /
# college_name / employer_name / job_title / designation /
# department / reporting_manager are workplace labels, not
# sensitive names; invented/generic provider prefixes
# (ck_/cs_/msg91_/cf_/phonepe_/paytm_/00/convex_/appwrite_/
# ghost_/wp_/exchange and messaging/AI vendor word prefixes)
# are not flagged. survey_number / plot_number
# (public land-parcel ids), isin_number (public security id)
# and denomination (currency denomination, public/prose)
# are not sensitive names; npub (public nostr key) and bare
# person labels (victim/informant/prisoner without _id) are
# not flagged. Generic hex/base58 tokens, invented provider
# prefixes and generic provider prefixes (cu_/sdk-/secret-/
# live_/KEY/fn/K2/account-/luma-) are not flagged; lowercase
# pass/login command prose is not flagged (uppercase
# PASS/LOGIN protocol forms are). Already-redacted values
# never re-match (idempotent).
_AUDIT28_NAMES = (
    'vein_pattern', 'vein_template', 'iris_code', 'face_embedding',
    'voice_embedding', 'fingerprint_template', 'palm_print',
    'retina_template', 'dna_sequence', 'blood_type', 'hiv_test_result',
    'hepatitis_b_status', 'syphilis_status', 'gonorrhea_status',
    'chlamydia_status', 'herpes_status', 'hpv_status', 'dengue_status',
    'malaria_status', 'typhoid_status', 'asthma_status', 'diabetes_status',
    'hypertension_status', 'epilepsy_status', 'autism_status',
    'adhd_status', 'depression_status', 'anxiety_status',
    'schizophrenia_status', 'bipolar_status', 'ptsd_status',
    'suicidal_ideation', 'self_harm_history', 'substance_use_history',
    'opioid_use', 'cannabis_use', 'tobacco_use', 'pregnancy_test_result',
    'abortion_history', 'infertility_treatment', 'ivf_status',
    'sperm_donor', 'egg_donor', 'surrogacy_status', 'organ_recipient',
    'bone_marrow_match', 'stem_cell_record', 'genetic_disorder',
    'carrier_status', 'thalassemia_status', 'sickle_cell_status',
    'hemophilia_status', 'sexual_orientation', 'gender_identity',
    'marital_history', 'divorce_status', 'domestic_violence_record',
    'abuse_history', 'caste_name', 'sub_caste', 'gotra_name',
    'religion_name', 'religious_affiliation', 'political_affiliation',
    'political_party', 'union_membership', 'criminal_charge',
    'arrest_record', 'conviction_record', 'probation_status',
    'parole_status', 'immigration_status', 'citizenship_status',
    'refugee_status', 'asylum_status', 'abha_address', 'health_account_id',
    'jan_dhan_account', 'pmjdy_account', 'kisan_card_number',
    'farmer_id_number', 'land_record_number', 'khata_number',
    'khasra_number', 'gata_number', 'property_tax_id',
    'electricity_consumer_number', 'electricity_account_number',
    'gas_consumer_number', 'lpg_consumer_number', 'water_consumer_number',
    'broadband_account_number', 'dth_account_number',
    'cable_account_number', 'consumer_number', 'customer_account_id',
    'subscriber_id_number', 'connection_number', 'meter_number',
    'smart_meter_id', 'birth_certificate_number',
    'death_certificate_number', 'marriage_certificate_number',
    'divorce_decree_number', 'adoption_record', 'caste_certificate_number',
    'income_certificate_number', 'domicile_certificate_number',
    'residence_certificate_number', 'migration_certificate_number',
    'transfer_certificate_number', 'school_leaving_certificate',
    'character_certificate', 'medical_certificate_number',
    'fitness_certificate', 'disability_certificate_number', 'udid_number',
    'unique_disability_id', 'vehicle_rc_number', 'rc_book_number',
    'registration_certificate_number', 'fitness_certificate_vehicle',
    'pollution_certificate_number', 'pucc_number',
    'insurance_certificate_number', 'permit_number',
    'national_permit_number', 'goods_permit_number', 'taxi_permit_number',
    'driving_school_licence', 'conductor_licence', 'imei2_number',
    'meid_number', 'esn_number', 'device_imei2', 'sim_serial_number',
    'iccid_number2', 'eim_number', 'eid_number', 'euicc_id', 'mac_address',
    'wifi_mac_address', 'bluetooth_mac_address', 'ethernet_mac_address',
    'device_mac_address', 'router_mac_address', 'bank_customer_id',
    'customer_information_file', 'cif_id', 'ucic_number',
    'customer_id_number', 'relationship_number', 'client_id_number',
    'investor_id_number', 'trading_client_id', 'dp_id_number',
    'depository_participant_id', 'beneficiary_id_number',
    'demat_client_id', 'security_id_number', 'credit_card_last4',
    'debit_card_last4', 'card_bin_number', 'card_first6',
    'card_last4_digits', 'masked_card_number', 'masked_account_number',
    'masked_pan', 'masked_mobile', 'masked_email', 'private_exponent',
    'signing_exponent', 'decryption_exponent', 'rsa_private_exponent',
    'ec_private_scalar', 'dsa_private_value', 'ed25519_seed',
    'x25519_private_value', 'curve25519_secret', 'noise_private_value',
    'wireguard_private_value', 'wg_private_value', 'ssh_private_value',
    'gpg_private_value', 'pgp_private_value', 'age_secret_value',
    'age_identity_value', 'minisign_secret_value', 'signify_secret_value',
    'master_key_value', 'root_key_value', 'data_key_value',
    'data_encryption_key_value', 'key_encryption_key_value',
    'wrapped_key_value', 'unwrapped_key_value', 'derived_key_value',
    'session_key_value', 'ephemeral_key_value', 'static_key_value',
    'pre_shared_value', 'shared_secret_value', 'dh_shared_value',
    'ecdh_shared_value', 'handshake_secret_value', 'traffic_secret_value',
    'exporter_secret_value', 'resumption_secret_value', 'psk_value',
    'ticket_key_value', 'pass_phrase_value', 'secret_phrase_value',
    'recovery_phrase_value', 'mnemonic_phrase_value', 'seed_phrase_value',
    'backup_phrase_value', 'wallet_phrase_value', 'private_phrase_value',
    'auth_cookie_value', 'session_cookie_value', 'remember_cookie_value',
    'login_cookie_value', 'csrf_cookie_value', 'xsrf_cookie_value',
    'remember_token_value', 'persistent_token_value', 'device_token_value',
    'push_token_value', 'fcm_token_value', 'apns_token_value',
    'notification_token_value', 'verification_token_value',
    'password_reset_token_value', 'reset_password_token_value',
    'email_verification_token_value', 'phone_verification_token_value',
    'activation_token_value', 'invitation_token_value',
    'invite_token_value', 'share_token_value', 'download_token_value',
    'upload_token_value', 'presigned_token_value', 'signed_token_value',
    'totp_secret_value', 'mfa_secret_value', 'two_factor_secret_value',
    'authenticator_secret_value', 'otp_secret_value', 'seed_secret_value',
    'shared_otp_value', 'hotp_secret_value', 'salary_slip_number',
    'payslip_number', 'payroll_id_number', 'employee_salary_value',
    'gross_salary_value', 'net_salary_value', 'basic_salary_value',
    'hra_value', 'allowance_value', 'deduction_value',
    'provident_fund_value', 'gratuity_value', 'pension_amount_value',
    'retirement_amount_value', 'loan_account_value', 'home_loan_number',
    'personal_loan_number', 'car_loan_number', 'education_loan_number',
    'gold_loan_number', 'mortgage_account_number', 'credit_line_number',
    'overdraft_account_number', 'cash_credit_number',
    'working_capital_number', 'child_aadhaar', 'child_pan',
    'child_passport', 'minor_aadhaar', 'student_pan', 'student_passport',
    'parent_pan', 'father_pan', 'mother_pan', 'nominee_pan',
    'guardian_pan', 'spouse_mobile_number', 'child_mobile_number',
    'minor_mobile_number', 'exact_address_value', 'full_address_value',
    'complete_address_value', 'residential_detail',
    'present_address_detail', 'permanent_address_detail',
    'correspondence_detail', 'gps_coordinate_value',
    'geo_coordinate_value', 'location_coordinate_value', 'latitude_value',
    'longitude_value', 'lat_value', 'long_value', 'lng_value',
    'coordinates_value', 'photo_id_number', 'identity_proof_number',
    'address_proof_number', 'age_proof_number', 'income_proof_number',
    'residence_proof_number', 'fingerprint_id', 'iris_id', 'face_id_value',
    'voice_id_value', 'palm_id', 'retina_value', 'gait_id', 'keystroke_id',
    'typing_id', 'heartbeat_id', 'odor_id', 'lip_id', 'tongue_id',
    'ear_id', 'health_insurance_id', 'medical_insurance_id',
    'life_insurance_id', 'vehicle_insurance_id', 'travel_insurance_id',
    'home_insurance_id', 'policy_holder_id', 'insured_id_number',
    'blood_donor_id', 'organ_donor_id', 'bone_marrow_donor_id',
    'stem_cell_donor_id', 'sperm_donor_id', 'egg_donor_id', 'passphrase',
    'secret_phrase', 'seed_phrase', 'master_key', 'root_key', 'data_key',
    'csrf_token', 'xsrf_token', 'session_cookie', 'remember_token',
    'verification_token', 'reset_password_token', 'totp_secret',
    'mfa_secret', 'domicile_number', 'aws_access_key_id',
    'aws_secret_access_key', 'abha', 'khata', 'khasra', 'domicile', 'udid',
    'pucc', 'cif', 'rc_number', 'birth_certificate', 'caste_certificate',
    'income_certificate', 'masked_card', 'hiv_status', 'api_key',
    'access_key', 'private_key', 'client_secret', 'auth_token',
    'access_token', 'refresh_token', 'session_token', 'bearer_token',
    'password_value', 'secret_value', 'token_value',
    # Audit29 platform M1 names (see header comment).
    'nostr_nsec', 'nostr_private', 'xprv', 'extended_private',
    'bip39_phrase', 'hd_seed', 'solana_private', 'aptos_private',
    'sui_private', 'ton_mnemonic', 'cosmos_mnemonic',
    'polkadot_mnemonic', 'monero_spend_key', 'monero_view_key',
    'zcash_spending_key', 'lightning_macaroon', 'lnd_macaroon',
    'admin_macaroon', 'invoice_macaroon', 'readonly_macaroon',
    'channel_backup', 'static_channel_backup', 'hsm_pin',
    'yubikey_pin', 'piv_pin', 'fido_pin', 'smartcard_pin', 'sim_pin2',
    'puk_number', 'blood_group', 'rh_factor', 'cd4_count',
    'viral_load', 'hba1c', 'fasting_glucose', 'diagnosis_code',
    'icd10_code', 'prescription', 'medication_list', 'allergy_list',
    'vaccination_record', 'mental_health_record', 'therapy_notes',
    'counselling_notes', 'disability_percentage', 'genotype',
    'genome_sequence', 'ancestry_result', 'dna_marker',
    'chromosome_result', 'blood_pressure', 'ecg_report', 'mri_report',
    'biopsy_result', 'covid_test_result', 'dengue_antigen',
    'epic_number', 'voter_epic', 'ration_card_number',
    'bpl_card_number', 'aay_card_number', 'mnrega_job_card',
    'nrega_job_card', 'kisan_credit_card', 'soil_health_card',
    'pm_kisan_id', 'apaar_id', 'abc_id', 'digilocker_id', 'samagra_id',
    'parivar_id', 'family_id_number', 'jan_aadhaar', 'bhamashah_id',
    'ladli_behna_id', 'ews_certificate', 'obc_certificate',
    'sc_certificate', 'st_certificate', 'minority_certificate',
    'senior_citizen_card', 'widow_pension', 'chassis_number',
    'engine_number', 'vin_number', 'fastag_id', 'etc_tag',
    'imsi_number', 'msisdn', 'upi_id', 'vpa_id', 'upi_pin', 'mpin',
    'atm_pin', 'card_pin', 'netbanking_id', 'crn_number', 'urn_number',
    'cibil_score', 'credit_score', 'pf_uan', 'uan_number',
    'esic_number', 'epf_number', 'nps_pran', 'pran_number',
    'ppf_account', 'ssy_account', 'folio_number', 'mutual_fund_folio',
    'passport_file_number', 'visa_number', 'oci_number', 'tan_number',
    'din_number', 'cin_number', 'udyam_number', 'msme_number',
    'iec_number', 'fssai_number', 'drug_licence', 'trade_licence',
    'gumasta_number', 'sexual_history', 'contraceptive_use',
    'menstrual_history', 'fertility_status', 'dating_profile',
    'affair_history', 'virginity_status', 'circumcision_status',
    'tribe_name', 'clan_name', 'sect_name', 'political_donation',
    'protest_record', 'strike_record', 'whistleblower_id',
    'witness_protection', 'informant_id', 'victim_id', 'survivor_id',
    'fir_number', 'chargesheet_number', 'prisoner_id', 'undertrial_id',
    'home_gps', 'live_location', 'realtime_location', 'current_gps',
    'device_location', 'cell_tower_id', 'lac_cid', 'advertising_id',
    'idfa', 'gaid', 'android_id', 'device_fingerprint',
    'browser_fingerprint', 'canvas_fingerprint', 'audio_fingerprint',
    'device_serial', 'motherboard_serial', 'bios_serial',
    'disk_serial', 'webhook_signing', 'jwt_signing', 'hmac_key',
    'encryption_password', 'archive_password', 'zip_password',
    'pdf_password', 'excel_password', 'bios_password', 'grub_password',
    'luks_passphrase', 'bitlocker_key', 'filevault_key',
    'recovery_key', 'backup_code', 'backup_codes', 'scratch_code',
    'emergency_code', 'one_time_code', 'verification_code',
    'login_code', 'magic_link', 'passkey', 'webauthn_credential',
    'saml_assertion', 'id_token', 'bearer', 'basic_auth', 'ntlm_hash',
    'lm_hash', 'kerberos_ticket', 'keytab', 'radius_secret',
    'tacacs_secret', 'snmp_community', 'community_string', 'ipsec_psk',
    'wifi_psk', 'wpa_key', 'hotspot_password', 'router_password',
    'broadband_password', 'pppoe_password', 'wife_aadhaar',
    'husband_pan', 'daughter_aadhaar', 'son_pan', 'brother_pan',
    'sister_aadhaar', 'father_mobile', 'mother_mobile', 'wife_mobile',
    'husband_mobile', 'emergency_contact_number', 'nominee_mobile',
    'guardian_mobile', 'doctor_mobile', 'nsec', 'macaroon', 'imsi',
    'uan', 'epic', 'chassis', 'apaar', 'samagra', 'parivar',
    'whistleblower', 'cibil', 'counseling_notes',
    # Audit30 platform M1 names (see header comment).
    'retina_scan', 'iris_template', 'voiceprint', 'gait_pattern',
    'sperm_count', 'pregnancy_test', 'tb_status', 'psychiatric_diagnosis',
    'suicide_risk', 'addiction_record', 'abortion_record', 'ivf_record',
    'donor_id', 'organ_donor', 'blood_donor', 'abha_id', 'abha_number',
    'health_id', 'ayushman_card', 'pmjay_id', 'e_shram_card',
    'labour_card', 'aadhaar_vid', 'vid_number', 'virtual_id',
    'masked_aadhaar', 'itr_password', 'gst_password', 'epfo_password',
    'digilocker_pin', 'csc_id', 'dl_number', 'driving_licence_number',
    'challan_number', 'descriptor', 'output_descriptor', 'cosigner',
    'multisig_descriptor', 'session_key', 'ephemeral_key', 'signing_key',
    'revocation_key', 'walletconnect_uri', 'lnurl', 'bolt11', 'preimage',
    'payment_hash', 'r_hash', 'channel_id', 'caste', 'gotra', 'religion',
    'mother_tongue', 'marital_status', 'divorce_record', 'orphan_status',
    'latitude', 'longitude', 'geo_coordinates', 'home_address',
    'permanent_address', 'current_address', 'work_address',
    'school_address', 'salary', 'annual_income', 'bank_balance',
    'loan_amount', 'emi_amount', 'credit_limit', 'debit_card_number',
    'card_expiry', 'cardholder_name', 'swift_code', 'iban',
    'wallet_address', 'imei', 'meid', 'iccid', 'eid', 'sim_serial',
    'bluetooth_address', 'wifi_mac', 'patient_id', 'hospital_id',
    'insurance_policy_number', 'policy_number', 'claim_number',
    'loan_account_number', 'demat_id', 'totp_seed', 'hotp_counter',
    'mnemonic_phrase', 'private_seed', 'master_seed', 'root_seed',
    'recovery_phrase', 'backup_phrase', 'wallet_phrase', 'paper_wallet',
    'brain_wallet', 'cold_wallet', 'hot_wallet', 'exchange_api',
    'exchange_secret', 'trading_api', 'withdrawal_whitelist',
    'deposit_address', 'withdrawal_address', 'kyc_status', 'kyc_document',
    'source_of_funds', 'beneficial_owner', 'director_id', 'shareholder_id',
    'partner_id', 'proprietor_id', 'authorised_signatory',
    'specimen_signature', 'thumb_impression', 'left_thumb', 'right_index',
    'ear_print', 'lip_print', 'keystroke_dynamics', 'typing_pattern',
    'mouse_pattern', 'behaviour_profile', 'location_history',
    'travel_history', 'call_history', 'sms_history', 'chat_history',
    'browser_history', 'search_history', 'purchase_history',
    'viewing_history', 'listening_history', 'reading_history',
    'menstrual_cycle', 'ovulation_date', 'last_period',
    'expected_delivery', 'fertility_window', 'contraceptive_method',
    'pronouns', 'deadname', 'maiden_name', 'spouse_name', 'partner_name',
    'children_names', 'appraisal_rating', 'performance_rating',
    'disciplinary_record', 'termination_reason', 'resignation_reason',
    'notice_period', 'last_working_day', 'uan_epf', 'eps_number',
    'gratuity_amount', 'pension_amount', 'superannuation', 'nps_tier1',
    'ppf_balance', 'epf_balance', 'pf_balance', 'bank_ifsc', 'branch_code',
    'micr_code', 'customer_id', 'cif_number', 'crn_cif', 'account_holder',
    'joint_holder', 'nominee_name', 'nominee_relation', 'guardian_name',
    'emergency_contact', 'blood_relation', 'family_member', 'household_id',
    'census_id', 'enumeration_block', 'survey_id', 'beneficiary_id',
    'ration_shop_id', 'fair_price_shop', 'anganwadi_id', 'asha_worker_id',
    'anganwadi_worker', 'midday_meal_id', 'scholarship_id', 'student_id',
    'roll_number', 'admission_number', 'hall_ticket', 'exam_centre',
    'result_rank', 'percentile_score', 'grade_point', 'cgpa', 'sgpa',
    'attendance_percentage', 'library_card', 'hostel_room', 'mess_card',
    'bus_pass', 'metro_card', 'smart_card', 'toll_tag', 'parking_tag',
    'access_card', 'visitor_pass', 'gate_pass', 'entry_pass', 'exit_pass',
    'hiv', 'vid', 'retina', 'walletconnect',
    # Audit31 platform M1 names (see header comment).
    'chromosome_karyotype', 'ecg_trace', 'eeg_trace', 'heart_rhythm',
    'dental_record', 'sclera_pattern', 'odor_profile', 'blood_sugar',
    'cholesterol_level', 'treatment_plan', 'prescription_list',
    'surgery_record', 'discharge_summary', 'mental_health_status',
    'tumor_marker', 'surrogacy_record', 'adoption_status',
    'foster_status', 'widow_status', 'orphan_certificate',
    'transgender_id', 'divyang_id', 'pmay_id', 'ujjwala_id',
    'ladli_id', 'kanya_id', 'widow_pension_id', 'old_age_pension_id',
    'domicile_certificate', 'tribe_certificate', 'loan_default_status',
    'cheque_bounce_count', 'overdraft_limit', 'fd_amount', 'rd_amount',
    'sip_amount', 'demat_holding', 'trading_account_id',
    'margin_amount', 'collateral_value', 'xpub', 'ypub', 'zpub',
    'derivation_path', 'taproot_address', 'inscription_id',
    'bolt12_offer', 'bolt12', 'blinded_path', 'node_pubkey', 'channel_point',
    'funding_txid', 'commitment_txid', 'form16_amount', 'tds_amount',
    'gratuity_id', 'pension_id', 'precise_location', 'gps_coordinates',
    'wifi_ssid', 'vendor_id', 'idfv', 'contact_list', 'friend_list',
    'follower_list', 'blocked_list', 'mute_list', 'report_history',
    'appeal_history', 'spouse_dob', 'marriage_date', 'divorce_date',
    'passport_expiry', 'birth_place', 'birth_time', 'kundli_chart',
    'horoscope_chart', 'manglik_status', 'blood_group_certificate',
    'organ_donation_status', 'bank_mandate_id', 'nach_mandate',
    'upi_mandate_id', 'autopay_mandate', 'emandate_id',
    'insurance_claim_amount', 'premium_amount', 'sum_assured',
    'nominee_dob', 'policy_holder_dob', 'registration_certificate',
    'pollution_certificate', 'route_permit', 'national_permit',
    'drug_licence_number', 'llpin', 'gstin_number',
    'customs_broker_id', 'school_admission_id',
    'university_enrollment', 'thesis_title', 'dissertation_id',
    'court_case_number', 'bail_number', 'summons_number',
    'legal_notice_number', 'property_survey_number', 'mutation_number',
    'registry_number', 'deed_number', 'will_number', 'probate_number',
    'succession_certificate', 'legal_heir_certificate', 'dna_profile',
    'genome', 'ecg', 'eeg', 'allergy', 'vaccination', 'diagnosis',
    'kundli', 'horoscope', 'cin', 'din', 'gstin', 'folio', 'demat',
    'vin', 'udyam', 'fssai',
    # Audit32 platform M1 names (see header comment).
    'palm_vein_pattern', 'ear_geometry', 'lip_pattern',
    'mouse_dynamics', 'gait_signature', 'face_geometry',
    'voice_spectrogram', 'sleep_apnea_index', 'snoring_index',
    'pregnancy_status', 'testosterone_level', 'thyroid_level',
    'vitamin_d_level', 'blood_donation_record', 'dialysis_schedule',
    'insulin_dose', 'seizure_history', 'migraine_history',
    'depression_score', 'anxiety_score', 'phq9_score', 'gad7_score',
    'iq_score', 'personality_profile', 'caste_category',
    'household_income', 'monthly_expense', 'rent_amount',
    'credit_utilization', 'loan_outstanding', 'gold_loan_amount',
    'vehicle_loan_amount', 'education_loan_amount', 'home_loan_amount',
    'ayushman_id', 'health_id_number', 'cowin_id', 'umang_id',
    'parivahan_id', 'sarathi_id', 'vahan_id', 'eshram_id', 'pmjdy_id',
    'atal_pension_id', 'sukanya_account', 'scss_account',
    'water_connection_number', 'gas_connection_number',
    'school_udise_code', 'board_roll_number', 'admit_card_number',
    'hostel_allotment', 'multisig_policy', 'timelock_hash',
    'hashlock_value', 'shamir_share', 'slip39_share',
    'social_recovery_guardian', 'guardian_address',
    'passkey_credential', 'fido_credential', 'attestation_object',
    'authenticator_data', 'credential_public_key',
    'close_friends_list', 'story_viewers', 'profile_visitors',
    'watch_history', 'deleted_messages', 'archived_chats',
    'notification_history', 'cheque_number', 'demand_draft_number',
    'neft_utr', 'rtgs_utr', 'imps_rrn', 'upi_rrn',
    'transaction_reference', 'arn_number', 'chargeback_id',
    'dispute_id', 'refund_id', 'settlement_id', 'payout_id',
    'device_serial_number', 'ethernet_mac', 'iccid_number',
    'msisdn_number', 'subscriber_id', 'blood_oxygen_level',
    'spo2_level', 'pulse_rate', 'respiratory_rate', 'body_temperature',
    'bmi_value', 'waist_circumference', 'hip_circumference',
    'neck_circumference', 'father_dob', 'mother_dob', 'sibling_dob',
    'guardian_dob', 'alternate_mobile_number', 'whatsapp_number',
    'telegram_id', 'signal_id', 'employee_id_number',
    'staff_id_number', 'contractor_id_number', 'supplier_gstin',
    'buyer_gstin', 'seller_gstin', 'transporter_id',
    'eway_bill_number', 'lorry_receipt_number', 'bilty_number',
    'consignment_number', 'airway_bill_number',
    'bill_of_lading_number', 'shipping_bill_number',
    'customs_duty_amount', 'excise_duty_amount', 'stamp_duty_amount',
    'registration_fee_amount', 'court_fee_amount',
    'advocate_id_number', 'notary_id_number', 'stamp_vendor_id',
    'house_tax_id', 'water_tax_id', 'professional_tax_id',
    'entertainment_tax_id', 'eway_bill', 'property_tax', 'pin_code',
    'security_code', 'totp_code', '2fa_code', 'mfa_code',
    'login_credentials', 'creds',
    # Audit33 platform M1 names (see header comment).
    'brainwave_pattern', 'emg_trace', 'heart_rate_variability',
    'hrv_value', 'blood_glucose', 'triglyceride_level',
    'creatinine_level', 'hemoglobin_level', 'platelet_count',
    'wbc_count', 'urine_report', 'stool_report',
    'immunization_record', 'prescription_history',
    'mental_health_score', 'stress_score', 'burnout_score',
    'sleep_score', 'calorie_intake', 'exome_data',
    'ancestry_percentage', 'haplogroup', 'bone_marrow_type',
    'pm_vishwakarma_id', 'pm_svanidhi_id', 'pmegp_id',
    'mudra_loan_id', 'stand_up_india_id', 'startup_india_id',
    'fssai_license', 'shop_act_license', 'trade_license_number',
    'labour_license', 'epfo_id', 'pmfby_id', 'crop_insurance_id',
    'nrega_id', 'adoption_id', 'trademark_number', 'demat_account',
    'dp_id', 'trading_account', 'mortgage_account', 'vpa_address',
    'ctc_amount', 'bonus_amount', 'salary_amount',
    'account_balance', 'geofence_history', 'ip_history',
    'blocked_users', 'muted_users', 'saved_posts',
    'draft_messages', 'unsent_messages', 'voice_notes',
    'screen_recordings', 'clipboard_history', 'browsing_history',
    'download_history', 'app_usage', 'screen_time',
    'notification_content', 'pip_status', 'warning_letter',
    'exit_interview', 'background_verification',
    'police_verification', 'medical_fitness',
    'alcohol_test_result', 'marks_obtained', 'percentage_obtained',
    'rank_obtained', 'answer_sheet', 'omr_sheet',
    'hall_ticket_number', 'case_number', 'cnr_number',
    'court_case_id', 'bail_amount', 'surety_name', 'witness_name',
    'accused_name', 'complainant_name', 'son_dob', 'daughter_dob',
    'first_pet_name', 'childhood_street', 'secret_answer',
    'hint_answer', 'puc_number', 'jamabandi_number', 'fard_number',
    'pin1_code', 'puk1_code', 'pwd_hash', 'pass_hash', 'auth_cred',
    'login_cred', 'secret_ans', 'sec_answer', 'dob_value',
    'ssn_value', 'cc_number', 'expiry_date', 'valid_thru',
    'smtp_pass', 'passwords', 'api_keys', 'access_tokens',
    'secrets', 'private_keys', 'seed_phrases', 'otp_codes',
    'pin_codes', 'card_number', 'social_security_number',
    'cvv_code',
    # Audit34 platform M1 names (see header comment).
    'mri_scan', 'ct_scan', 'xray_report', 'ultrasound_report',
    'biopsy_report', 'endoscopy_report', 'mammogram', 'pap_smear',
    'semen_analysis', 'period_date', 'std_status', 'addiction_history',
    'rehab_history', 'eq_score', 'body_fat_percentage',
    'oxygen_saturation', 'peak_flow', 'fev1_value', 'gfr_value',
    'egfr_value', 'ldl_level', 'hdl_level', 'tsh_level', 't3_level',
    't4_level', 'ferritin_level', 'iron_level', 'calcium_level',
    'sodium_level', 'potassium_level', 'urea_level', 'bilirubin_level',
    'sgpt_level', 'sgot_level', 'psa_level', 'ca125_level', 'beta_hcg',
    'progesterone_level', 'estrogen_level', 'cortisol_level',
    'insulin_level', 'random_glucose', 'urine_sugar', 'ketone_level',
    'rna_sequence', 'gene_mutation', 'brca_status', 'tissue_type',
    'hla_type', 'face_template', 'voice_template', 'apy_id', 'pmjjby_id',
    'pmsby_id', 'kcc_number', 'crop_loan_id', 'tractor_loan_id',
    'gold_loan_id', 'home_loan_id', 'personal_loan_id',
    'education_loan_id', 'vehicle_loan_id', 'business_loan_id',
    'artisan_card', 'weaver_id', 'fisherman_id', 'farmer_id',
    'land_record_id', 'girdawari_number', 'naksha_number', 'llp_number',
    'iec_code', 'import_export_code', 'ad_code', 'lut_number',
    'drug_license', 'pharmacy_license', 'medical_license',
    'nursing_license', 'advocate_id', 'bar_council_id', 'ca_membership',
    'cs_membership', 'architect_license', 'contractor_license',
    'electrical_license', 'learner_license', 'pilot_license',
    'seafarer_id', 'cdc_number', 'oci_card_number', 'frro_id',
    'foreigner_id', 'client_code', 'broker_id', 'sub_broker_id',
    'nism_id', 'sebi_id', 'nav_value', 'units_held', 'portfolio_value',
    'holdings_value', 'profit_loss', 'capital_gains', 'dividend_amount',
    'interest_income', 'rental_income', 'business_income',
    'agricultural_income', 'taxable_income', 'tax_payable',
    'refund_amount', 'advance_tax', 'gst_payable', 'input_credit',
    'einvoice_number', 'irn_number', 'order_history', 'payment_history',
    'transaction_history', 'message_history', 'email_history',
    'medical_history', 'family_history', 'criminal_history',
    'employment_history', 'education_history', 'address_history',
    'password_history', 'login_history', 'session_history',
    'device_history', 'starred_messages', 'close_friends', 'diary_entry',
    'journal_entry', 'personal_notes', 'itr_number', 'employee_id',
    'staff_id', 'attendance_record', 'leave_balance', 'leave_history',
    'overtime_hours', 'shift_schedule', 'promotion_letter',
    'increment_amount', 'variable_pay', 'fixed_pay', 'gross_pay',
    'net_pay', 'pf_number', 'retirement_date', 'joining_date',
    'relieving_date', 'bond_amount', 'enrollment_number',
    'registration_number', 'marksheet_number', 'transcript_number',
    'degree_certificate', 'diploma_number', 'backlog_subjects',
    'internal_marks', 'external_marks', 'practical_marks', 'viva_marks',
    'lawyer_name', 'advocate_name', 'petitioner_name', 'respondent_name',
    'victim_name', 'minor_name', 'sentence_duration', 'jail_id',
    'remand_date', 'hearing_date', 'judgment_copy', 'affidavit_number',
    'will_content', 'power_of_attorney', 'poa_number', 'trust_deed',
    'gift_deed', 'lease_deed', 'rent_agreement', 'mortgage_deed',
    'brother_dob', 'sister_dob', 'husband_dob', 'wife_dob',
    'partner_dob', 'anniversary_date', 'wedding_date', 'custody_status',
    'alimony_amount', 'maintenance_amount', 'child_name', 'minor_dob',
    'next_of_kin', 'community_certificate', 'nativity_certificate',
    'bonafide_certificate', 'transfer_certificate',
    'leaving_certificate', 'tc_number', 'vehicle_owner', 'owner_name',
    'insurance_expiry', 'pollution_expiry', 'fitness_expiry',
    'tourist_permit', 'goods_permit', 'taxi_permit', 'sim_number',
    'ip_address', 'ipv6_address', 'passwd', 'pass_word', 'secret_key_id',
    'access_key_id', 'secret_access_key', 'aws_secret', 'azure_secret',
    'gcp_key', 'service_account_key_id', 'client_id', 'client_key',
    'consumer_key', 'consumer_secret', 'decryption_password',
    'keystore_pass', 'truststore_password', 'wallet_password',
    'wallet_pin', 'atm_code', 'sim_pin', 'puk2_code', 'pin2_code',
    'recovery_code', 'otp_value', 'totp_value', 'two_factor_code',
    'auth_code', 'confirmation_code', 'reset_code', 'reset_token',
    'activation_code', 'invite_code', 'gift_card_number',
    'gift_card_pin', 'voucher_code', 'license_key', 'product_key',
    'activation_key', 'serial_key', 'passcodes', 'pins', 'otps', 'totps',
    'tokens', 'refresh_tokens', 'session_tokens', 'auth_tokens',
    'bearer_tokens', 'ssh_key', 'ssh_keys', 'gpg_key', 'pgp_key',
    'signing_keys', 'encryption_keys', 'master_keys', 'recovery_codes',
    'seed_words', 'mnemonic_words', 'private_key_id', 'heart_rate',
    'vitamin_b12_level', 'form16_number', 'secret_code', 'p_word',
    'puk2', 'otp_hash', 'pin_hash', 'api_key_hash',
    # Audit35 platform M1 names.
    'pet_scan', 'dexa_scan', 'doppler_report', 'angiogram_report',
    'colonoscopy_report', 'gastroscopy_report', 'bronchoscopy_report',
    'laparoscopy_report', 'arthroscopy_report', 'cystoscopy_report',
    'hysteroscopy_report', 'myelogram_report', 'discogram_report',
    'venogram_report', 'lymphangiogram_report', 'sialogram_report',
    'dacryocystogram_report', 'fistulogram_report', 'sinogram_report',
    'pyelogram_report', 'urogram_report', 'cystogram_report',
    'hysterosalpingogram_report', 'mammography_report',
    'thermography_report', 'elastography_report', 'echogram_report',
    'sonogram_report', 'cardiotocogram_report', 'spirometry_report',
    'audiogram_report', 'tympanogram_report', 'perimetry_report',
    'pachymetry_report', 'gonioscopy_report', 'fundoscopy_report',
    'slit_lamp_report', 'dental_chart', 'periodontal_chart',
    'orthodontic_record', 'implant_record', 'crown_record',
    'root_canal_record', 'extraction_record', 'amniocentesis_report',
    'chorionic_villus_report', 'nipt_report', 'karyotype_report',
    'microarray_report', 'exome_report', 'genome_report',
    'pharmacogenomic_report', 'nutrigenomic_report', 'microbiome_report',
    'metabolomics_report', 'proteomics_report', 'lipidomics_report',
    'glycomics_report', 'epigenetic_age', 'telomere_length',
    'mitochondrial_dna', 'y_chromosome', 'haplogroup_value',
    'ancestry_composition', 'sperm_morphology', 'sperm_motility',
    'sperm_vitality', 'semen_volume', 'semen_ph', 'ovarian_reserve',
    'antral_follicle_count', 'endometrial_thickness', 'cervical_length',
    'fetal_weight', 'fetal_heart_rate', 'nuchal_translucency',
    'nasal_bone', 'ductus_venosus', 'gestational_age',
    'expected_delivery_date', 'last_menstrual_period', 'mania_score',
    'psychosis_score', 'ocd_score', 'eating_disorder_score',
    'insomnia_score', 'sleep_apnea_score', 'narcolepsy_status',
    'restless_leg_status', 'migraine_frequency', 'seizure_frequency',
    'tremor_score', 'parkinson_score', 'als_score', 'ms_relapse_count',
    'stroke_risk_score', 'dementia_score', 'alzheimer_score',
    'parkinson_risk', 'grip_strength', 'gait_speed', 'balance_score',
    'frailty_score', 'sarcopenia_score', 'bone_density', 't_score',
    'z_score', 'muscle_mass', 'visceral_fat', 'subcutaneous_fat',
    'resting_heart_rate', 'vo2_max', 'lactate_threshold', 'blood_lactate',
    'blood_ketone', 'blood_ammonia', 'blood_osmolality', 'anion_gap',
    'base_excess', 'bicarbonate_level', 'chloride_level',
    'magnesium_level', 'phosphate_level', 'zinc_level', 'copper_level',
    'selenium_level', 'chromium_level', 'manganese_level', 'lead_level',
    'mercury_level', 'arsenic_level', 'cadmium_level', 'aluminium_level',
    'homocysteine_level', 'crp_level', 'esr_value', 'procalcitonin_level',
    'd_dimer_level', 'troponin_level', 'bnp_level', 'nt_probnp_level',
    'ck_mb_level', 'myoglobin_level', 'lipase_level', 'amylase_level',
    'albumin_level', 'globulin_level', 'total_protein', 'prealbumin_level',
    'transferrin_level', 'tibc_value', 'uibc_value', 'saturation_index',
    'reticulocyte_count', 'rbc_count', 'hematocrit_value', 'mcv_value',
    'mch_value', 'mchc_value', 'rdw_value', 'mpv_value',
    'neutrophil_count', 'lymphocyte_count', 'monocyte_count',
    'eosinophil_count', 'basophil_count', 'blast_count', 'atypical_cells',
    'urine_protein', 'urine_glucose', 'urine_ketone', 'urine_blood',
    'urine_ph', 'urine_specific_gravity', 'stool_occult_blood',
    'stool_culture', 'sputum_culture', 'blood_culture', 'wound_culture',
    'csf_protein', 'csf_glucose', 'csf_cell_count', 'pleural_fluid',
    'ascitic_fluid', 'synovial_fluid', 'anti_ccp_level', 'ana_titer',
    'anti_dsdna_level', 'rf_factor', 'complement_c3', 'complement_c4',
    'ige_level', 'igg_level', 'iga_level', 'igm_level', 'ige_specific',
    'allergen_panel', 'hbsag_status', 'anti_hbs_level', 'hbeag_status',
    'hbv_dna_level', 'hcv_rna_level', 'hiv_viral_load', 'cd8_count',
    'hiv_genotype', 'tb_culture', 'tb_pcr', 'dengue_ns1',
    'malaria_parasite_count', 'widal_titer', 'dengue_igg', 'dengue_igm',
    'chikungunya_igm', 'leptospira_igm', 'scrub_typhus_igm',
    'brucella_titer', 'syphilis_titer', 'vdrl_titer', 'tpha_result',
    'hiv_elisa', 'hiv_western_blot', 'pm_suraksha_id', 'pm_jeevan_id',
    'pm_vaya_id', 'pm_shram_id', 'e_shram_id', 'udyog_aadhaar',
    'dpiit_number', 'trade_license', 'factory_license', 'boiler_license',
    'explosives_license', 'petroleum_license', 'arms_license',
    'liquor_license', 'excise_license', 'entertainment_license',
    'cinema_license', 'theatre_license', 'hotel_license',
    'restaurant_license', 'lodging_license', 'nursing_home_license',
    'clinic_registration', 'hospital_registration', 'diagnostic_centre_id',
    'blood_bank_license', 'organ_transplant_id', 'surrogacy_clinic_id',
    'art_clinic_id', 'ivf_centre_id', 'de_addiction_centre_id',
    'mental_health_establishment_id', 'cooperative_society_id',
    'society_registration', 'trust_registration', 'ngo_registration',
    'fcra_number', 'csr_number', 'section8_number', 'producer_company_id',
    'nidhi_company_id', 'chit_fund_id', 'nidhi_id', 'microfinance_id',
    'nbfc_id', 'hfc_id', 'arc_id', 'sebi_registration', 'amfi_number',
    'euin_number', 'ria_number', 'research_analyst_id',
    'investment_adviser_id', 'stock_broker_id', 'clearing_member_id',
    'custodian_id', 'registrar_id', 'debenture_trustee_id',
    'merchant_banker_id', 'credit_rating_id', 'insurance_broker_id',
    'insurance_agent_id', 'surveyor_license', 'tpa_id',
    'health_insurer_id', 'general_insurer_id', 'life_insurer_id',
    'reinsurance_id', 'pension_fund_id', 'apy_pran', 'epf_uan',
    'esi_number', 'family_pension', 'commuted_pension', 'dearness_relief',
    'arrears_amount', 'ex_gratia_amount', 'voluntary_retirement_amount',
    'golden_handshake', 'severance_amount', 'notice_pay',
    'encashment_amount', 'leave_encashment', 'medical_reimbursement',
    'travel_allowance', 'house_rent_allowance', 'dearness_allowance',
    'conveyance_allowance', 'special_allowance',
    'city_compensatory_allowance', 'washing_allowance',
    'uniform_allowance', 'risk_allowance', 'hardship_allowance',
    'field_allowance', 'deputation_allowance', 'officiating_pay',
    'personal_pay', 'stagnation_increment', 'annual_increment',
    'performance_bonus', 'productivity_bonus', 'festival_advance',
    'salary_advance', 'loan_recovery', 'pf_deduction', 'esi_deduction',
    'professional_tax', 'labour_welfare_fund', 'income_tax_deduction',
    'tds_deduction', 'surcharge_amount', 'cess_amount', 'rebate_amount',
    'relief_amount', 'exemption_amount', 'deduction_amount',
    'chapter_vi_a_deduction', 'section_80c_amount', 'section_80d_amount',
    'hra_exemption', 'lta_exemption', 'standard_deduction',
    'professional_receipts', 'business_turnover', 'gross_receipts',
    'net_profit', 'gross_profit', 'operating_profit', 'ebitda_value',
    'depreciation_amount', 'amortisation_amount', 'impairment_amount',
    'provision_amount', 'contingent_liability',
    'related_party_transaction', 'director_remuneration',
    'auditor_remuneration', 'secretarial_audit', 'cost_audit',
    'internal_audit', 'statutory_audit', 'tax_audit', 'gst_audit',
    'gst_return', 'gst_notice', 'gst_demand', 'income_tax_notice',
    'income_tax_demand', 'scrutiny_notice', 'reassessment_notice',
    'appeal_number', 'tribunal_case_number', 'consumer_case_number',
    'arbitration_case_number', 'mediation_case_number',
    'lok_adalat_case_number', 'vakalatnama_number', 'notarised_document',
    'registration_fee', 'circle_rate', 'guideline_value', 'market_value',
    'stamp_value', 'sale_consideration', 'agreement_value', 'token_amount',
    'booking_amount', 'maintenance_charges', 'society_charges',
    'parking_charges', 'club_charges', 'property_tax_amount',
    'water_tax_amount', 'sewerage_tax_amount', 'fire_tax_amount',
    'advertisement_tax_amount', 'entertainment_tax_amount',
    'luxury_tax_amount', 'entry_tax_amount', 'octroi_amount',
    'toll_amount', 'congestion_charge', 'fastag_balance', 'fastag_number',
    'etc_tag_number', 'vehicle_challan_number', 'traffic_challan_number',
    'e_challan_number', 'court_challan_number', 'driving_test_result',
    'learner_test_result', 'fitness_certificate_number',
    'insurance_claim_number', 'claim_amount', 'claim_settlement',
    'claim_rejection_reason', 'no_claim_bonus', 'idv_value',
    'insured_declared_value', 'renewal_premium', 'policy_expiry_date',
    'policy_start_date', 'policy_term', 'sum_insured', 'deductible_amount',
    'copay_amount', 'room_rent_limit', 'waiting_period',
    'pre_existing_disease', 'exclusion_list', 'upload_history',
    'print_history', 'scan_history', 'copy_history', 'paste_history',
    'commute_history', 'workout_history', 'diet_history', 'meal_history',
    'sleep_history', 'mood_history', 'symptom_history',
    'medication_history', 'vaccination_history', 'allergy_history',
    'surgery_history', 'hospitalisation_history', 'referral_letter',
    'lab_history', 'radiology_history', 'dental_history', 'eye_history',
    'hearing_history', 'vision_history', 'spectacle_power',
    'contact_lens_power', 'hearing_aid_setting', 'prosthetic_record',
    'orthotic_record', 'wheelchair_record', 'mobility_aid',
    'caregiver_name', 'attendant_name', 'home_nurse_name',
    'physiotherapist_name', 'dietitian_name', 'psychologist_name',
    'psychiatrist_name', 'counsellor_name', 'social_worker_name',
    'case_manager_name', 'probation_officer_name', 'parole_officer_name',
    'investigating_officer_name', 'station_house_officer',
    'public_prosecutor_name', 'defence_counsel_name', 'amicus_name',
    
    'registrar_name', 'convict_name', 'undertrial_name', 'guarantor_name',
    'beneficiary_name', 'assignee_name', 'licensor_name', 'licensee_name',
    'franchisor_name', 'franchisee_name', 
    
    
    
    
    
    
    
    
    
    'electoral_roll_number', 'voter_serial_number',
    'polling_station_number', 'assembly_constituency',
    'parliamentary_constituency', 
    
    
    'household_number', 'family_id', 'ration_card_member_id',
    'job_card_number', 'mgnrega_id', 'pmay_g_id', 'pmay_u_id',
    'lpg_distributor_code', 'subsidy_amount', 'dbt_amount',
    'scholarship_amount', 'fellowship_amount', 'stipend_amount',
    'honorarium_amount', 'sitting_fee', 'appearance_fee',
    'consultation_fee', 'retainer_fee', 'success_fee', 'contingency_fee',
    'referral_fee', 'commission_amount', 'brokerage_amount',
    'royalty_amount', 'licence_fee', 'franchise_fee', 'admission_fee',
    'tuition_fee', 'examination_fee', 'hostel_fee', 'mess_fee',
    'transport_fee', 'library_fee', 'laboratory_fee', 'sports_fee',
    'development_fee', 'caution_deposit', 'security_deposit',
    'earnest_money', 'performance_guarantee', 'bank_guarantee',
    'letter_of_credit', 'bill_of_lading', 'bill_of_entry_number',
    'igst_amount', 'cgst_amount', 'sgst_amount', 'utgst_amount',
    'cess_on_imports', 'anti_dumping_duty', 'safeguard_duty',
    'countervailing_duty', 'export_incentive', 'duty_drawback',
    'rodtep_amount', 'meis_amount', 'foreign_remittance',
    'inward_remittance', 'outward_remittance', 'swift_code_value',
    'iban_number', 'sort_code', 'routing_number', 'transit_number',
    'ifsc_code_value', 'customer_id_value', 'account_holder_name',
    'joint_holder_name', 'mandate_number', 'standing_instruction_id',
    'auto_debit_id', 'nach_mandate_number', 'ecs_mandate_number',
    'cheque_amount', 'pay_order_number', 'bankers_cheque_number',
    'travelers_cheque_number', 'gift_cheque_number', 'meal_voucher_number',
    'fuel_card_number', 'fleet_card_number', 'corporate_card_number',
    'business_card_number', 'credit_card_number', 'prepaid_card_number',
    'virtual_card_number', 'add_on_card_number',
    'supplementary_card_number', 'card_expiry_date', 'card_issue_date',
    'card_block_reason', 'card_limit', 'cash_limit', 'drawing_power',
    'stock_statement', 'book_debt_statement', 'receivable_ageing',
    'payable_ageing', 'inventory_value', 'stock_value', 'work_in_progress',
    'finished_goods_value', 'raw_material_value', 'stores_value',
    'spares_value', 'scrap_value', 'fixed_asset_value',
    'intangible_asset_value', 'goodwill_value', 'brand_value',
    'patent_value', 'trademark_value', 'copyright_value', 'design_value',
    'geographical_indication', 'plant_variety_id',
    'semiconductor_layout_id', 'integrated_circuit_id', 'layout_design_id',
    'industrial_design_id', 'trade_secret_value', 'know_how_value',
    'technical_know_how', 'source_code_value', 'algorithm_value',
    'model_weights', 'dataset_value', 'training_data_value',
    'validation_data_value', 'test_data_value', 'prompt_history',
    'chat_transcript', 'voice_transcript', 'call_transcript',
    'meeting_transcript', 'interview_transcript', 'deposition_transcript',
    'confession_statement', 'dying_declaration', 'witness_statement',
    'victim_statement', 'accused_statement', 'complainant_statement',
    'medical_opinion', 'postmortem_report', 'viscera_report',
    'forensic_report', 'ballistic_report', 'fingerprint_report',
    'handwriting_report', 'dna_report', 'narco_analysis_report',
    'polygraph_report', 'brain_mapping_report', 'lie_detector_result',
    'voice_stress_result', 'eye_tracking_result', 'gait_analysis_result',
    'facial_recognition_result', 'iris_recognition_result',
    'palm_recognition_result', 'vein_recognition_result',
    'ear_recognition_result', 'odor_signature', 'breath_signature',
    'heart_signature', 'eeg_pattern', 'meg_pattern', 'fnirs_pattern',
    'pet_pattern', 'spect_pattern', 'fmri_pattern', 'dt_pattern',
    'diffusion_pattern', 'perfusion_pattern', 'angiography_pattern',
    'venography_pattern', 'lymphography_pattern', 'myelography_pattern',
    'discography_pattern', 'arthrography_pattern', 'sialography_pattern',
    'dacryocystography_pattern', 'fistulography_pattern',
    'sinography_pattern', 'pyelography_pattern', 'urography_pattern',
    'cystography_pattern', 'hsg_pattern', 'mammography_pattern',
    'thermography_pattern', 'elastography_pattern', 'echography_pattern',
    'sonography_pattern', 'cardiotocography_pattern', 'spirometry_pattern',
    'audiometry_pattern', 'tympanometry_pattern', 'perimetry_pattern',
    'pachymetry_pattern', 'gonioscopy_pattern', 'fundoscopy_pattern',
    'passphrases', 'passphrase_hash', 'passkey_id',
    'passkey_credential_id', 'webauthn_credential_id',
    'fido_credential_id', 'assertion_signature', 'client_data_json',
    'public_key_credential_id', 'user_handle', 'resident_key_id',
    'discoverable_credential_id', 'platform_authenticator_id',
    'roaming_authenticator_id', 'security_key_id', 'hardware_token_id',
    'smart_card_id', 'piv_card_id', 'cac_card_id', 'yubikey_id',
    'titan_key_id', 'feitian_key_id', 'solokey_id', 'nitrokey_id',
    'onlykey_id', 'trezor_id', 'ledger_device_id', 'keepkey_id',
    'coldcard_id', 'bitbox_id', 'jade_device_id', 'passport_device_id',
    'seed_signer_id', 'foundation_device_id', 'blockstream_jade_id',
    'fido2_code', 'u2f_code', 'ctap_code', 'puk3_code', 'puk4_code',
    'puk3', 'puk4', 'otp_code', 'gift_card', 'biometric_template',
    'webauthn', 'fido_code', 'u2f', 'ctap', 'access_code', 'secret_word',
    'auth_code_value',
    'tax_notice',
    # Audit36 platform M1 names.
    'spect_scan', 'pet_ct_scan', 'pet_mri_scan', 'cbct_scan',
    'cone_beam_scan', 'fluoroscopy_report', 'defecography_report',
    'manometry_report', 'ph_monitoring_report', 'impedance_report',
    'capsule_endoscopy', 'enteroscopy_report', 'proctoscopy_report',
    'sigmoidoscopy_report', 'laryngoscopy_report', 'nasendoscopy_report',
    'otoscopy_report', 'dermoscopy_report', 'trichoscopy_report',
    'capillaroscopy_report', 'colposcopy_report', 'anoscopy_report',
    'ureteroscopy_report', 'nephroscopy_report', 'thoracoscopy_report',
    'mediastinoscopy_report', 'pericardioscopy_report', 'fetoscopy_report',
    'embryoscopy_report', 'histopathology_report', 'cytopathology_report',
    'immunohistochemistry_report', 'flow_cytometry_report',
    'fish_test_result', 'pcr_test_result', 'culture_sensitivity',
    'gram_stain_result', 'afb_stain_result', 'biopsy_site',
    'margin_status', 'gleason_score', 'tnm_stage', 'tumor_grade',
    'ki67_index', 'her2_status', 'er_status', 'pr_status', 'pdl1_score',
    'egfr_mutation', 'alk_rearrangement', 'braf_mutation', 'kras_mutation',
    'lynch_screen', 'eeg_report', 'emg_report', 'nerve_conduction',
    'evoked_potential', 'mmse_score', 'moca_score', 'adhd_rating',
    'autism_screen', 'ptsd_score', 'gad_score', 'phq_score',
    'epworth_score', 'stop_bang_score', 'fall_risk_score', 'pain_score',
    'glasgow_coma_score', 'nihss_score', 'barthel_index', 'apgar_score',
    'bishop_score', 'meld_score', 'child_pugh_score', 'sofa_score',
    'apache_score', 'qsofa_score', 'news2_score', 'curb65_score',
    'wells_score', 'chadsvasc_score', 'hasbled_score', 'framingham_risk',
    'ascvd_risk', 'transferrin_saturation', 'ldh_level', 'aldolase_level',
    'ggt_level', 'alp_level', 'ag_ratio', 'inr_value', 'aptt_value',
    'fibrinogen_level', 'anti_ccp_value', 'immunoglobulin_level',
    'free_light_chain', 'beta2_microglobulin', 'cea_level', 'ca199_level',
    'ca153_level', 'afp_level', 'psa_total', 'psa_free', 'beta_hcg_level',
    'prolactin_level', 'estradiol_level', 'lh_level', 'fsh_level',
    'amh_level', 'dhea_level', 'acth_level', 'aldosterone_level',
    'renin_level', 'pth_level', 'folate_level', 'ivf_cycle_count',
    'embryo_grade', 'blastocyst_grade', 'egg_count', 'follicle_size',
    'lining_thickness', 'dating_scan', 'anomaly_scan', 'growth_scan',
    'nt_scan', 'triple_marker', 'quadruple_marker', 'quad_screen',
    'harmony_test', 'cghs_card', 'echs_card', 'jan_aadhaar_id',
    'pmkisan_id', 'fasal_bima_id', 'khatauni_record', 'jamabandi_record',
    'mutation_record', 'sale_deed_number', 'gift_deed_number',
    'partition_deed', 'will_deed_number', 'rent_agreement_id',
    'lease_deed_number', 'encumbrance_certificate', 'patta_number',
    'chitta_record', 'adangal_record', 'rtc_record', 'pahani_record',
    'saat_bara_record', 'fard_record', 'credit_report', 'loan_account',
    'foreclosure_amount', 'prepayment_amount', 'moratorium_months',
    'restructuring_status', 'npa_status', 'sarfaesi_notice',
    'drt_case_number', 'insolvency_case', 'liquidation_status',
    'debenture_holding', 'preference_shares', 'sweat_equity', 'esop_grant',
    'vesting_schedule', 'cap_table', 'valuation_report',
    'due_diligence_report', 'term_sheet', 'shareholder_agreement',
    'founders_agreement', 'vesting_cliff', 'remand_order', 'bail_order',
    'anticipatory_bail', 'warrant_number', 'proclamation_order',
    'attachment_order', 'decree_number', 'execution_petition',
    'injunction_order', 'stay_order', 'contempt_case', 'defamation_case',
    'divorce_petition', 'custody_order', 'maintenance_order', 'dowry_case',
    'consumer_complaint', 'rera_complaint', 'labour_dispute',
    'offer_letter', 'appointment_letter', 'relieving_letter',
    'experience_letter', 'payslip_amount', 'salary_slip',
    'form12bb_amount', 'pf_passbook', 'esi_card_number',
    'full_final_settlement', 'notice_period_days', 'non_compete_clause',
    'disability_certificate', 'death_certificate', 'marriage_certificate',
    'divorce_decree', 'probate_order', 'gaming_history', 'keystroke_log',
    'incognito_history', 'voice_history', 'assistant_history',
    'completion_history', 'unlock_code', 'master_password',
    'vault_password', 'keystore_password', 'encryption_key',
    'decryption_key', 'wallet_seed', 'keyfile_path', 'keytab_file',
    'ssh_certificate', 'host_key', 'fingerprint_hash',
    'platform_authenticator', 'roaming_authenticator',
    'attestation_statement', 'rp_id_hash', 'cose_key', 'aaguid_value',
    'imei_number', 'totp2_code', 'otp3_code', 'pin3_code', 'puk5_code',
    'fido3_code', 'webauthn2_code', 'passkey2_id', 'biometric3_template',
    'face_id2_template', 'touch_id2_template', 'voiceprint2_template',
    'iris2_template', 'retina2_template', 'palm2_template',
    'gait2_template', 'keystroke2_template', 'signature2_template',
    'handwriting2_template', 'dna2_profile', 'pet_ct', 'gleason', 'fir',
    'payslip', 'form16', 'emg', 'mmse', 'meld', 'sofa', 'ferritin', 'psa',
    'ivf', 'embryo', 'ayushman', 'pmjay', 'kisan_credit', 'sale_deed',
    'encumbrance', 'emi', 'esop', 'chargesheet', 'bail', 'custody',
    'alimony', 'income', 'your_code', 'use_code', 'my_pin', 'code_word',
    'codeword', 'verification_pin', 'access_pin', 'unlock_pin',
    'secret_pin', 'one_time_pin', 'temporary_pin', 'temp_code',
    'sign_in_code', 'auth_pin', 'security_pin', 'door_pin', 'gate_pin',
    'alarm_pin', 'safe_pin', 'vault_pin', 'locker_pin', 'upi_code',
    'card_code', 'sim_code', 'phone_code', 'device_code', 'puk_code',
    'puk5', 'pin1', 'pin2', 'pin3',
    # Audit37 platform M1 names.
    'fibroscan_score', 'shear_wave_velocity', 'videostroboscopy_report',
    'pleuroscopy_report', 'plethysmography_report',
    'polysomnography_report', 'actigraphy_report', 'pupillometry_report',
    'keratometry_report', 'corneal_topography', 'audiometry_report',
    'tympanometry_report', 'vestibular_test', 'caloric_test',
    'urodynamics_report', 'cystometry_report', 'uroflowmetry_report',
    'frozen_section_report', 'touch_imprint_report', 'cell_block_report',
    'liquid_biopsy_report', 'circulating_tumor_dna',
    'microsatellite_instability', 'tumor_mutational_burden',
    'homologous_recombination_score', 'germline_panel', 'somatic_panel',
    'hla_typing', 'crossmatch_result', 'coombs_test', 'antibody_screen',
    'charlson_index', 'katz_adl_score', 'lawton_iadl_score',
    'malnutrition_score', 'braden_score', 'morse_fall_score',
    'centor_score', 'feverpain_score', 'alvarado_score',
    'appendicitis_score', 'perc_rule', 'geneva_score', 'pesi_score',
    'heart_score', 'grace_score', 'timi_score', 'killip_class',
    'forrester_class', 'cystatin_c_level', 'ngal_level', 'kim1_level',
    'lipoprotein_a_level', 'apolipoprotein_b', 'galectin3_level',
    'osteocalcin_level', 'ctx_level', 'p1np_level', 'semen_motility',
    'semen_morphology', 'dna_fragmentation_index', 'acrosome_reaction',
    'oocyte_count', 'polar_body_grade', 'endometrial_receptivity',
    'pgt_a_result', 'pgt_m_result', 'mosaicism_percent',
    'itr_acknowledgement', 'form26as_amount', 'ais_statement',
    'tis_statement', 'labour_card_number', 'svanidhi_id', 'bhu_naksha_id',
    'girdawari_record', 'khewat_number', 'dag_number', 'porcha_record',
    'parcha_record', 'rs_khatian', 'cs_khatian', 'dakhil_kharij',
    'aks_shajra', 'tatima_record', 'field_book_record', 'experian_score',
    'equifax_score', 'crif_score', 'transunion_score',
    'credit_utilisation', 'hard_inquiry_count', 'debt_to_income_ratio',
    'foir_percent', 'bank_statement', 'account_aggregator_consent',
    'nach_mandate_id', 'ecs_mandate_id', 'ach_return_count', 'ckyc_number',
    'video_kyc_status', 're_kyc_status', 'risk_profile', 'fatca_status',
    'pep_status', 'sanctions_screen', 'aml_alert_id', 'vakalatnama_id',
    'legal_notice_id', 'arbitration_case', 'mediation_case',
    'lok_adalat_case', 'consent_decree', 'ex_parte_order',
    'interim_relief', 'regular_bail', 'default_bail', 'parole_order',
    'furlough_order', 'probation_order', 'juvenile_case', 'pocso_case',
    'ndps_case', 'joining_letter', 'probation_confirmation',
    'increment_letter', 'show_cause_notice', 'charge_memo',
    'suspension_order', 'termination_letter', 'retrenchment_notice',
    'vrs_amount', 'lta_amount', 'form16a_amount', 'form16b_amount',
    'tds_certificate', 'migration_certificate', 'provisional_certificate',
    'transcript_id', 'conduct_certificate', 'gap_certificate',
    'medium_certificate', 'study_certificate', 'ex_serviceman_id',
    'sports_quota_id', 'maps_timeline', 'youtube_history',
    'spotify_history', 'netflix_history', 'delivery_history',
    'wifi_history', 'bluetooth_history', 'bookmark_history', 'dns_history',
    'vpn_history', 'yubikey_serial', 'push_approval_id',
    'number_matching_code', 'biometric_unlock', 'face_unlock_id',
    'pattern_lock', 'gesture_password', 'picture_password', 'duress_code',
    'panic_code', 'wipe_code', 'decoy_password', 'hidden_volume_password',
    'idfa_value', 'idfv_value', 'gaid_value', 'build_fingerprint',
    'bootloader_status', 'verified_boot_status', 'play_integrity_verdict',
    'elastography', 'fibroscan', 'spirometry', 'polysomnography',
    'audiometry', 'urodynamics', 'liquid_biopsy', 'charlson', 'frailty',
    'cystatin', 'homocysteine', 'lipoprotein', 'ration_card',
    'driving_licence', 'vehicle_rc', 'fastag', 'itr_ack', 'form26as',
    'jan_dhan', 'mudra_loan', 'girdawari', 'khewat', 'experian', 'equifax',
    'ckyc', 'video_kyc', 'fatca', 'affidavit', 'arbitration', 'lok_adalat',
    'parole', 'appraisal', 'marksheet', 'transcript', 'bonafide',
    'security_key', 'hardware_token', 'yubikey', 'entry_code', 'gate_code',
    'door_code', 'alarm_code', 'safe_code', 'locker_code', 'vault_code',
    'verification_number', 'access_number', 'entry_number',
    'unlock_number', 'login_number', 'secret_number', 'private_number',
    'personal_number', 'magic_number', 'lucky_number', 'code_number',
    'pin_number', 'otp_number', 'pass_number', 'key_number',
    'password_hint', 'security_answer', 'mother_maiden_name', 'birth_city',
    'favourite_colour', 'favorite_color',
    # Audit38 platform M1 names.
    'amnioscopy_report', 'cholangioscopy_report',
    'confocal_microscopy_report', 'optical_coherence_tomography',
    'electroretinogram_report', 'brainstem_auditory_response',
    'electromyography_report', 'electroencephalogram_report',
    'magnetoencephalography_report', 'transcranial_doppler_report',
    'carotid_duplex_report', 'ankle_brachial_index', 'toe_brachial_index',
    'pulse_wave_velocity', 'flow_mediated_dilation',
    'coronary_calcium_score', 'fractional_flow_reserve',
    'intravascular_ultrasound_report', 'lymphangiography_report',
    'hysterosalpingography_report', 'impedance_phmetry_report',
    'urea_breath_test', 'hydrogen_breath_test', 'lactose_intolerance_test',
    'sweat_chloride_level', 'newborn_screen_result',
    'tandem_mass_spectrometry', 'fish_panel_result', 'whole_exome_report',
    'rna_sequencing_report', 'methylation_profile', 'resistome_report',
    'virome_report', 'antenatal_record', 'postnatal_record',
    'menopause_status', 'andropause_status', 'puberty_stage',
    'growth_chart_record', 'developmental_screen_result',
    'adhd_screen_result', 'depression_screen_result',
    'anxiety_screen_result', 'alcohol_use_history',
    'gambling_disorder_status', 'mews_score', 'pews_score', 'saps_score',
    'rankin_score', 'supar_level', 'gdf15_level', 'copeptin_level',
    'presepsin_level', 'mr_proadm_level', 'strem1_level',
    'factory_licence_number', 'annuity_policy_number',
    'mediclaim_policy_number', 'fertilizer_subsidy_id',
    'irrigation_connection_id', 'borewell_registration_id',
    'electricity_connection_id', 'lpg_connection_id', 'awas_yojana_id',
    'samriddhi_account_id', 'posh_case_id', 'child_visitation_order',
    'inheritance_record', 'eshram_number', 'vishwakarma_id', 'lakhpati_id',
    'mgnrega_job_card', 'nfsa_ration_id', 'onorc_transaction_id',
    'cpgrams_grievance_id', 'digilocker_document_id', 'umang_service_id',
    'abc_credit_id', 'college_admission_id', 'entrance_exam_roll',
    'ncc_certificate_id', 'nss_certificate_id', 'muster_roll_id',
    'duty_roster_id', 'bank_account_statement', 'passbook_entry',
    'bhim_upi_id', 'kisan_loan_id', 'standup_india_id', 'esim_profile_id',
    'battery_health_status', 'autofill_history', 'saved_payment_method',
    'exif_gps_location', 'healthkit_record', 'fitness_record',
    'sleep_record', 'heart_rate_record', 'step_count_record',
    'workout_record', 'menstrual_record', 'cycle_tracking_record',
    'widevine_device_id', 'drm_device_id', 'netflix_esn_id',
    'tpm_endorsement_key', 'secure_enclave_id', 'key_attestation_record',
    'safetynet_verdict', 'magic_link_token', 'email_login_link',
    'sms_login_code', 'voice_login_code', 'whatsapp_login_code',
    'trusted_device_id', 'remembered_device_id', 'recovery_email_id',
    'recovery_phone_id', 'captcha_answer', 'challenge_answer',
    'recovery_answer', 'secret_question_answer', 'childhood_nickname',
    'first_school_name', 'first_teacher_name', 'favourite_book_title',
    'favourite_movie_title', 'favourite_song_title', 'favourite_food_name',
    'favourite_pet_name', 'favourite_teacher_name',
    'childhood_street_name', 'birth_hospital_name', 'grandmother_name',
    'grandfather_name', 'school_friend_name', 'college_friend_name',
    'best_friend_name', 'nickname_value', 'pet_name_value',
    'street_grew_up', 'city_born_name', 'town_born_name',
    'village_born_name', 'district_born_name', 'state_born_name',
    'country_born_name', 'hospital_born_name', 'mother_birth_name',
    'father_birth_name', 'sibling_name_value', 'spouse_birth_name',
    'wedding_city_name', 'wedding_date_value', 'anniversary_date_value',
    'engagement_date_value', 'first_job_company', 'first_salary_amount',
    'first_boss_name', 'first_colleague_name', 'dream_job_title',
    'childhood_dream_value', 'favourite_subject_name',
    'favourite_sport_name', 'favourite_team_name', 'favourite_player_name',
    'favourite_actor_name', 'favourite_singer_name',
    'favourite_author_name', 'favourite_poet_name', 'favourite_game_name',
    'favourite_cartoon_name', 'favourite_toy_name',
    'favourite_holiday_place', 'honeymoon_destination_value',
    'travel_dream_place', 'bucket_list_item', 'life_goal_value',
    'personal_motto_value', 'lucky_charm_value', 'superstition_value',
    'phobia_value', 'allergy_record', 'organ_donation_pledge',
    'eye_donation_pledge', 'body_donation_pledge', 'living_will_record',
    'advance_directive_record', 'do_not_resuscitate_order',
    'power_of_attorney_health', 'healthcare_proxy_id',
    'nominee_name_value', 'nominee_relation_value',
    'nominee_share_percent', 'authorized_signatory_name',
    'specimen_signature_record', 'thumb_impression_record',
    'left_thumb_impression', 'right_thumb_impression',
    'fingerprint_card_id', 'palm_print_card_id', 'iris_scan_card_id',
    'retina_scan_card_id', 'voice_print_card_id',
    'face_recognition_template', 'gait_recognition_template',
    'vein_recognition_template', 'ear_shape_template',
    'lip_movement_template', 'keystroke_dynamics_template',
    'mouse_movement_template', 'touch_dynamics_template',
    'signature_dynamics_template', 'amnioscopy', 'cholangioscopy',
    'confocal_microscopy', 'electroretinogram', 'electromyography',
    'electroencephalogram', 'magnetoencephalography',
    'transcranial_doppler', 'carotid_duplex', 'ankle_brachial',
    'pulse_wave', 'coronary_calcium', 'fractional_flow',
    'lymphangiography', 'hysterosalpingography', 'impedance_phmetry',
    'urea_breath', 'sweat_chloride', 'newborn_screen', 'whole_exome',
    'rna_sequencing', 'methylation', 'resistome', 'virome', 'antenatal',
    'postnatal', 'menopause', 'growth_chart', 'developmental_screen',
    'adhd_screen', 'depression_screen', 'anxiety_screen', 'alcohol_use',
    'gambling_disorder', 'qsofa', 'news2', 'mews', 'pews', 'apache',
    'saps', 'nihss', 'rankin', 'barthel', 'moca', 'phq9', 'gad7', 'supar',
    'gdf15', 'copeptin', 'presepsin', 'factory_licence', 'annuity',
    'mediclaim', 'fertilizer_subsidy', 'borewell', 'eshram', 'pm_kisan',
    'vishwakarma', 'lakhpati', 'mgnrega', 'nfsa', 'onorc', 'cpgrams',
    'digilocker', 'umang', 'incognito', 'autofill', 'exif_gps',
    'healthkit', 'widevine', 'drm_device', 'netflix_esn', 'trusted_device',
    'first_school', 'favourite_book', 'grandmother', 'favourite_movie',
    'favourite_song', 'favourite_food', 'favourite_pet',
    'favourite_teacher', 'first_teacher', 'grandfather', 'secret_question',
    'city_born', 'hospital_born', 'temporary_code', 'authentication_code',
    'entry_pin', 'captcha',
    # Audit39 platform M1 names.
    'onychoscopy_report', 'sialendoscopy_report', 'dacryoendoscopy_report',
    'ventriculoscopy_report', 'neuroendoscopy_report', 'sinoscopy_report',
    'choledochoscopy_report', 'pancreatoscopy_report',
    'capsule_endoscopy_report', 'videodermoscopy_report',
    'reflectance_confocal_report', 'line_field_oct_report',
    'photoacoustic_imaging_report', 'diffuse_optical_tomography',
    'electrical_impedance_tomography', 'shear_wave_elastography',
    'acoustic_radiation_force_report', 'magnetic_resonance_elastography',
    'contrast_ultrasound_report', 'microbubble_ultrasound_report',
    'intravascular_oct_report', 'near_infrared_spectroscopy',
    'functional_nirs_report', 'electrocorticography_report',
    'stereoelectroencephalography_report',
    'somatosensory_evoked_potential', 'visual_evoked_potential',
    'auditory_evoked_potential', 'motor_evoked_potential',
    'nerve_conduction_study', 'repetitive_nerve_stimulation',
    'single_fiber_emg_report', 'quantitative_sensory_testing',
    'autonomic_function_test', 'tilt_table_test', 'valsalva_result',
    'deep_breathing_test', 'sudomotor_test', 'thermoregulatory_sweat_test',
    'quantitative_sudomotor_test', 'skin_biopsy_report',
    'punch_biopsy_report', 'shave_biopsy_report',
    'excisional_biopsy_report', 'core_needle_biopsy',
    'fine_needle_aspiration', 'bone_marrow_biopsy', 'liver_biopsy_report',
    'kidney_biopsy_report', 'lung_biopsy_report', 'pleural_biopsy_report',
    'lymph_node_biopsy', 'sentinel_node_biopsy',
    'immunofluorescence_report', 'cytogenetics_report',
    'chromosomal_microarray', 'whole_genome_report',
    'pharmacogenomics_report', 'nutrigenomics_report',
    'epigenomics_report', 'transcriptomics_report', 'mycobiome_report',
    'archaeome_report', 'phageome_report', 'mods_score', 'lods_score',
    'pim3_score', 'prism_score', 'pelod_score', 'snappe_score',
    'crib_score', 'aldrete_score', 'padss_score', 'ramsay_score',
    'rass_score', 'cam_icu_result', 'icdsc_score', 'bps_score',
    'cpot_score', 'flacc_score', 'oswestry_score', 'womac_score',
    'koos_score', 'hoos_score', 'dash_score', 'quickdash_score',
    'ases_score', 'oxford_knee_score', 'harris_hip_score', 'sf36_score',
    'eq5d_score', 'whoqol_score', 'promis_score', 'phq2_score',
    'phq4_score', 'phq8_score', 'phq15_score', 'gad2_score', 'mdq_score',
    'asrs_score', 'aq10_score', 'mchat_score', 'cars2_score',
    'ados2_score', 'wisc_score', 'wais_score', 'wppsi_score',
    'bayley_score', 'vineland_score', 'griffiths_score', 'asq3_score',
    'apolipoprotein_b_level', 'ceramide_score', 'zonulin_level',
    'fecal_calprotectin', 'fecal_lactoferrin', 'fecal_elastase',
    'bile_acid_level', 'fibrotest_score', 'actitest_score',
    'steatotest_score', 'elf_score', 'fib4_score', 'apri_score',
    'bard_score', 'nafld_score', 'pm_surya_ghar_id', 'pm_mudra_loan_id',
    'pmkvy_id', 'ddu_gky_id', 'nrlm_id', 'shg_member_id', 'jlg_member_id',
    'pm_fasal_bima_id', 'pm_aasha_id', 'pm_jay_id', 'ayushman_card_id',
    'jan_aushadhi_id', 'pm_poshan_id', 'icds_beneficiary_id',
    'poshan_tracker_id', 'rch_id', 'anmol_id', 'nikshay_id',
    'udid_card_number', 'divyangjan_id', 'swavlamban_id', 'pm_daksh_id',
    'pm_yasasvi_id', 'pm_shri_id', 'diksha_id', 'swayam_id', 'nad_id',
    'parivesh_id', 'bhoomi_record_id', 'call_recording_file',
    'voicemail_transcript', 'sms_backup_file', 'chat_backup_file',
    'whatsapp_backup_file', 'signal_backup_file', 'telegram_backup_file',
    'browser_bookmarks', 'reading_list_saved', 'saved_passwords_list',
    'password_vault_backup', 'authenticator_backup', 'ssh_agent_key',
    'gpg_keyring_id', 'keychain_backup_file', 'wallet_seed_phrase',
    'screen_recording_file', 'keystroke_log_file', 'mouse_log_file',
    'touch_log_file', 'app_usage_history', 'screen_time_history',
    'download_history_file', 'search_history_file', 'watch_history_file',
    'listen_history_file', 'read_history_file', 'purchase_history_file',
    'travel_history_file', 'medical_history_file', 'family_history_file',
    'social_history_file', 'substance_history_file', 'first_car_model',
    'first_phone_number', 'first_computer_name', 'first_email_address',
    'first_username_value', 'favourite_colour_name',
    'favourite_color_name', 'favourite_number_value',
    'favourite_animal_name', 'favourite_flower_name',
    'favourite_season_name', 'favourite_drink_name',
    'favourite_restaurant_name', 'favourite_city_name',
    'favourite_country_name', 'favourite_language_name',
    'childhood_hero_name', 'childhood_friend_name', 'first_crush_name',
    'wedding_song_title', 'wedding_venue_name', 'mother_birthplace_name',
    'father_birthplace_name', 'parents_anniversary_date',
    'sibling_birthday_date', 'pet_birthday_date',
    'favourite_icecream_flavour', 'favourite_chocolate_name',
    'favourite_snack_name', 'favourite_breakfast_name', 'dream_car_model',
    'dream_house_place', 'lucky_number_value', 'lucky_colour_name',
    'unlucky_number_value', 'zodiac_sign_value', 'star_sign_value',
    'birth_time_value', 'birth_weight_value', 'birth_length_value',
    'eye_colour_value', 'hair_colour_value', 'shoe_size_value',
    'ring_size_value', 'adoption_record_id', 'surrogacy_record_id',
    'guardianship_order_id', 'conservatorship_order_id',
    'emancipation_order_id', 'name_change_order_id',
    'gender_change_record_id', 'marriage_certificate_id',
    'divorce_decree_id', 'annulment_order_id', 'prenuptial_agreement_id',
    'postnuptial_agreement_id', 'cohabitation_agreement_id',
    'domestic_partnership_id', 'civil_union_id', 'separation_agreement_id',
    'parenting_plan_id', 'visitation_schedule_id', 'support_order_id',
    'maintenance_order_id', 'restraining_order_id', 'protection_order_id',
    'bail_bond_id', 'probation_order_id', 'expungement_order_id',
    'sealed_record_id', 'juvenile_record_id', 'foster_care_record_id',
    'kinship_care_id', 'respite_care_id', 'hospice_record_id',
    'palliative_care_id', 'rehabilitation_record_id', 'detox_record_id',
    'methadone_record_id', 'suboxone_record_id', 'naloxone_record_id',
    'capillaroscopy', 'dermoscopy', 'trichoscopy', 'fetoscopy',
    'mediastinoscopy', 'choledochoscopy', 'pancreatoscopy', 'enteroscopy',
    'photoacoustic', 'electrocorticography', 'tilt_table', 'skin_biopsy',
    'bone_marrow', 'flow_cytometry', 'karyotype', 'whole_genome',
    'pharmacogenomics', 'microbiome', 'mods', 'pim3', 'prism', 'pelod',
    'apgar', 'bishop', 'aldrete', 'rass', 'flacc', 'oswestry', 'womac',
    'dash', 'eq5d', 'whoqol', 'phq2', 'gad2', 'mdq', 'asrs', 'mchat',
    'wisc', 'wais', 'zonulin', 'calprotectin', 'fibrotest', 'elf', 'fib4',
    'pm_surya_ghar', 'pm_svanidhi', 'pm_mudra', 'pmegp', 'pmkvy', 'nrlm',
    'jan_aushadhi', 'pm_poshan', 'anganwadi', 'poshan_tracker', 'nikshay',
    'cowin', 'pm_daksh', 'pm_yasasvi', 'diksha', 'swayam',
    'call_recording', 'voicemail', 'sms_backup', 'chat_backup',
    'whatsapp_backup', 'saved_passwords', 'password_vault', 'fido',
    'screen_recording', 'first_car', 'first_phone', 'favourite_animal',
    'childhood_hero', 'wedding_song', 'mother_birthplace', 'zodiac_sign',
    'eye_colour', 'guardianship_order', 'prenuptial_agreement',
    'restraining_order', 'foster_care', 'hospice_record', 'detox_record',
    'first_email', 'favourite_color', 'favourite_number',
    'favourite_flower', 'favourite_season', 'favourite_drink',
    'favourite_restaurant', 'favourite_city', 'favourite_country',
    'favourite_language', 'childhood_friend', 'first_crush',
    'wedding_venue', 'father_birthplace', 'parents_anniversary',
    'sibling_birthday', 'pet_birthday', 'dream_car', 'dream_house',
    'lucky_colour', 'unlucky_number', 'star_sign', 'birth_weight',
    'birth_length', 'hair_colour', 'shoe_size', 'ring_size',
    'safe_combination', 'locker_combination', 'vault_combination',
    'combination_lock', 'dial_combination', 'private_code',
    'confidential_code', 'sensitive_code', 'disposable_code',
    'single_use_code', 'notification', 'authenticator', 'clipboard',
    'adoption', 'guardianship', 'conservatorship', 'emancipation',
    'annulment', 'prenuptial', 'postnuptial', 'cohabitation',
    'domestic_partnership', 'civil_union', 'separation', 'parenting_plan',
    'visitation_schedule', 'support_order', 'protection_order',
    'bail_bond', 'probation', 'expungement', 'sealed_record',
    'juvenile_record', 'kinship_care', 'respite_care', 'hospice',
    'palliative_care', 'rehabilitation', 'detox', 'methadone', 'suboxone',
    'naloxone',
)
_AUDIT28_I18N = (
    'कूटशब्द', 'गुप्त कोड', 'خفیہ کوڈ', 'كلمة السر', 'رمز عبور', 'پټنوم',
    'গোপন কোড', 'ரகசிய குறியீடு', 'రహస్య కోడ్', 'ರಹಸ್ಯ ಕೋಡ್', 'രഹസ്യ കോഡ്',
    'गुप्तशब्द', 'ગુપ્ત શબ્દ', 'ਗੁਪਤ ਸ਼ਬਦ', 'ଗୁପ୍ତ ଶବ୍ଦ', 'গোপন শব্দ',
    'गुप्त शब्द', 'මුරපදය', 'စကားဝှက်', 'ពាក្យសម្ងាត់', 'ລະຫັດຜ່ານ',
    'รหัสผ่าน', 'mật_khẩu', 'kata_sandi', 'kata_laluan', 'password_ng',
    'nenosiri', 'kalmar_sirri', 'ọrọ_igbaniwọle', 'okwuntughe', 'የይለፍ_ቃል',
    'erayga_sirta', 'mot_de_passe_secret', 'clave_secreta',
    'senha_secreta', 'geheimwort', 'wachtwoord', 'lösenord', 'passord',
    'adgangskode', 'salasana', 'lykilorð', 'pasfhocal', 'cyfrinair',
    'pasahitza', 'contrasenya', 'contrasinal', 'heslo', 'heslo_tajne',
    'jelszó', 'parolă', 'парола', 'лозинка', 'lozinka', 'geslo',
    'лозинка_тајна', 'fjalëkalimi', 'κωδικός', 'գաղտնաբառ', 'პაროლი',
    'şifrə', 'құпия_сөз', 'maxfiy_soz', 'сыр_сөз', 'калимаи_махфӣ',
    'parol_gizlin', 'нууц_үг', 'གསང་ཚིག', 'གསང་བའི་ཚིག', 'סיסמה',
    'פּאַראָל', 'password_sigriet', 'parool', 'parole', 'slaptažodis',
    # Audit29 platform M1 i18n names.
    'कूट शब्द', 'संकेत शब्द', 'रहस्य शब्द', 'ಗುಪ್ತಪದ', 'രഹസ്യവാക്ക്',
    'ଗୋପନ ଶବ୍ଦ', 'கடவுச்சொல்', 'రహస్యపదం', 'lihim na salita',
    'kalmar sirri', 'ọrọ igbaniwọle', 'okwu nzuzo', 'የይለፍ ቃል',
    'erayga sirta', 'igama lokungena', 'igama lokugqitha',
    'tenimiafina', "ñe'ẽñemi", 'facal-faire', 'fjalëkalim', 'hasło',
    'пароль', 'mot de passe', 'contraseña', 'senha', "parola d'ordine",
    'şifre', 'сырсөз', 'калимаи махфӣ', 'پټ نوم', 'ڳجهو لفظ', 'şîfre',
    'كلمة المرور', 'серсүз', 'кистэлэҥ тыл', 'нюуса үгэ',
    'مەخپىي نومۇر', 'kata kunci', 'frasa laluan', 'salitang lihim',
    'izwi eliyimfihlo', 'phasewete',
    # Audit30 platform M1 i18n names.
    'পাছৱৰ্ড', 'پاس ورڈ', 'پاسورڊ', 'गोप्य शब्द', 'خفیہ لفظ', 'گذرواژه',
    'መሕለፊ ቃል', 'nywila', 'izwi rakavanzika', 'mawu achinsinsi',
    "ekigambo ky'ekyama", "ijambo ry'ibanga", 'kupuhipa', 'upu faataga',
    'ʻōlelo huna', 'isissutissaq', 'beassansátni', 'loyniorð', 'ger-kuzh',
    'ger-tremen', 'fockle-fillee', 'senhal', 'peraule clâf', 'pled-clav',
    'κωδικός πρόσβασης', 'συνθηματικό', 'wachtwurd', 'wagwoord',
    'pasvorto', 'passwuert', 'parola', 'parol', 'құпия сөз', 'сыр сөз',
    'গোপনীয় শব্দ', 'অভিজ্ঞান শব্দ', 'রহস্য শব্দ', 'গুপ্ত শব্দ',
    'गोपनीय शब्द', 'संकेताक्षर', 'കടവുചൊല്ല്', 'ரகசிய சொல்', 'రహస్య పదం',
    'ಗುಪ್ತ ಶಬ್ದ', 'මුර පදය', 'လျှို့ဝှက်စကား', 'ລະຫັດລັບ', 'รหัสลับ',
    'mật khẩu', 'kata sandi', 'kata laluan', 'salitang-panlihim',
    'password ng lihim', 'lihim na password', 'sandi rahasia',
    'frasa rahasia',
    # Audit31 platform M1 i18n names.
    'focal faire', 'ҡайла дош', 'نهێنی وشە', 'गुप्य शब्द',
    'খুপ্ত শব্দ', 'ଗୋପନୀୟ ଶବ୍ଦ', 'രഹസ്യ വാക്ക്', 'இரகசிய வார்த்தை',
    'రహస్య పదము', 'ಗುಪ್ತ ಪದ', 'mật mã', 'kupu huna', 'isissutissaaq',
    'ger kuzh', 'ger tremen', 'fockle fille', 'pled clav',
    'ktien buhrieh', 'thuruk thu', 'ꯑꯔꯣꯟꯕ ꯋꯥꯍꯩ', 'गुप्त सोदोब',
    'ᱥᱚᱨᱟᱥ ᱠᱟᱛᱷᱟ', 'രഹസ്യപദം', 'இரகசியம்', 'kennwort', 'passwort',
    'haslo',
    # Audit32 platform M1 i18n names.
    'गुप्तपदम्', 'परवलीचा शब्द', 'गुप्त उतर', 'गुप್ತ ಪಾತೆರ',
    'ọ̀rọ̀ ìgbaniwọlé', 'erayga sirta ah', 'jecha icciitii', 'ቃል ምስጢር',
    'iphasiwedi', 'igama lokugqithisa', 'izwi repasiwedhi',
    'pakasqa simi', "ñe'ẽ ñemi", 'imantata aru', 'tlahtolli ichtac',
    'lea fufuu', 'vosa vuni', 'parau huna', 'tok hait', 'gupt shabd',
    'rahasya shabd', 'khufiya lafz', 'gopon shobdo',
    'rahasiya varthai', 'guptha padam', 'rahasyapadam',
    'gupt shabd hai', 'mera password', 'मेरा पासवर्ड',
    'मेरा गुप्त शब्द', 'আমার পাসওয়ার্ড', 'என் கடவுச்சொல்',
    'నా పాస్\u200cవర్డ్', 'ನನ್ನ ಪಾಸ್\u200cವರ್ಡ್',
    'എന്റെ പാസ്\u200cവേഡ്', 'ਮੇਰਾ ਪਾਸਵਰਡ', 'મારો પાસવર્ડ',
    'ମୋ ପାସୱାର୍ଡ', 'මගේ මුරපදය', 'میرا پاس ورڈ', 'زما پټ نوم',
    'رمز عبور من', 'كلمة سري', 'סיסמתי', 'мой пароль', 'мій пароль',
    'моя парола', 'moje heslo', 'moje geslo', 'moja lozinka',
    'moj password', 'mon mot de passe', 'mi contraseña', 'minha senha',
    'mein Passwort', 'mijn wachtwoord', 'mitt lösenord', 'mit passord',
    'min adgangskode', 'salasanani', 'minu parool', 'mana parole',
    'mano slaptažodis', 'jelszavam', 'parola mea',
    # Audit33 platform M1 i18n names.
    'पासवर्ड', 'ꯄꯥꯁꯋꯥꯔꯗ', 'ᱯᱟᱥᱣᱚᱨᱰ', 'گپت شبد', 'गुप्त बात',
    'ཁ་བྱང་', '𑄛𑄧𑄥𑄧𑄇𑄴𑄘𑄴', 'ka ktien jar jar', 'pulong sekreto',
    'liafuan segredu', 'tembung sandhi', 'kecap akses',
    'kato sandi', 'Passwuert', 'kelma sigrieta', 'parolla secreta',
    'fockle arree', 'ger tremena', '密码', 'パスワード', '비밀번호',
    'нууц үг', 'پارول', 'gizlin söz', "maxfiy so'z", 'сер һүҙ',
    'чажыт сөс', "upu fa'alilolilo", 'gupt shabda',
    'gopniya shabd', 'rahasya vaakya', 'khufiya kalam',
    'poshida lafz', 'chhupa shabd', 'tala chabi', 'kunji shabd',
    'pravesh shabd', 'suraksha code', 'gupt code', 'niji code',
    'baat bu wér', 'nyagbe ɣaɣla', 'asɛm a ɛyɛ ahinta',
    # Audit34 platform M1 i18n names.
    'ଗୋପ୍ତ ଶବ୍ଦ', 'ପାସୱାର୍ଡ', 'ਪਾਸਵਰਡ', 'પાસવર્ડ', 'ಪಾಸ್\u200cವರ್ಡ್',
    'പാസ്\u200cവേഡ്', 'పాస్\u200cవర్డ్', 'ரகசிய வார்த்தை', 'পাসওয়ার্ড',
    'རྒྱུད་སྔགས', 'རಹಸ್ಯ', 'රහස් වචනය', 'پټ ټکی', 'کلمه رمز',
    'وشەی نهێنی', 'вăрттăн сăмах', 'ereyga sirta ah', 'jecha iccitii',
    'awal uffer', 'awal n tuffra', 'sao a nalimed', 'garudo lav',
    'peraule segrete', 'passwoord', 'hesło', 'gopniya baat',
    # Audit35 platform M1 i18n names.
    'रहस्य कोड', 'गोपनीय कोड', 'निजी कोड', 'सुरक्षा कोड', 'प्रवेश कोड',
    'पहचान कोड', 'निजी शब्द', 'सुरक्षा शब्द', 'प्रवेश शब्द', 'রহস্য কোড',
    'গোপনীয় কোড', 'ব্যক্তিগত কোড', 'নিরাপত্তা কোড', 'மறை குறியீடு',
    'தனிப்பட்ட குறியீடு', 'பாதுகாப்பு குறியீடு', 'గోప్య కోడ్',
    'వ్యక్తిగత కోడ్', 'భద్రతా కోడ్', 'ಗೋಪ್ಯ ಕೋಡ್', 'ವೈಯಕ್ತಿಕ ಕೋಡ್',
    'ಭದ್ರತಾ ಕೋಡ್', 'ഗോപ്യ കോഡ്', 'വ്യക്തിഗത കോഡ്', 'സുരക്ഷാ കോഡ്',
    'ગુપ્ત કોડ', 'રહસ્ય કોડ', 'ગોપનીય કોડ', 'વ્યક્તિગત કોડ', 'સુરક્ષા કોડ',
    'ਗੁਪਤ ਕੋਡ', 'ਰਹੱਸ ਕੋਡ', 'ਗੋਪਨੀ ਕੋਡ', 'ਨਿੱਜੀ ਕੋਡ', 'ਸੁਰੱਖਿਆ ਕੋਡ',
    'ଗୋପ୍ତ କୋଡ୍', 'ରହସ୍ୟ କୋଡ୍', 'ଗୋପନୀୟ କୋଡ୍', 'ବ୍ୟକ୍ତିଗତ କୋଡ୍',
    'ব্যক্তিগত শব্দ', 'மறை சொல்', 'தனிப்பட்ட சொல்', 'பாதுகாப்பு சொல்',
    'గోప్య పదం', 'వ్యక్తిగత పదం', 'భద్రతా పదం', 'ರಹಸ್ಯ ಪದ', 'ಗೋಪ್ಯ ಪದ',
    'ವೈಯಕ್ತಿಕ ಪದ', 'ಭದ್ರತಾ ಪದ', 'ഗോപ്യ വാക്ക്', 'വ്യക്തിഗത വാക്ക്',
    'സുരക്ഷാ വാക്ക്', 'રહસ્ય શબ્દ', 'ગોપનીય શબ્દ', 'વ્યક્તિગત શબ્દ',
    'ਰਹੱਸ ਸ਼ਬਦ', 'ਗੋਪਨੀ ਸ਼ਬਦ', 'ਨਿੱਜੀ ਸ਼ਬਦ', 'ରହସ୍ୟ ଶବ୍ଦ', 'mot secret',
    'code secret', 'mot de code', 'clé secrète', "code d'accès",
    'palabra secreta', 'código secreto', 'clave secreta',
    'código de acceso', 'palavra secreta', 'chave secreta',
    'código de acesso', 'geheimes Wort', 'geheimer Code', 'Geheimcode',
    'Zugangscode', 'Sicherheitscode', 'parola segreta', 'codice segreto',
    'chiave segreta', 'codice di accesso', 'geheim woord', 'geheime code',
    'toegangscode', 'veiligheidscode', 'hemligt ord', 'hemlig kod',
    'åtkomstkod', 'säkerhetskod', 'hemmeligt ord', 'hemmelig kode',
    'sikkerhedskode', 'salainen sana', 'salainen koodi', 'pääsykoodi',
    'turvakoodi', 'hemmelig ord', 'tilgangskode', 'sikkerhetskode',
    'leyniorð', 'leynikóði', 'aðgangskóði', 'öryggiskóði', 'rúnfhocal',
    'cód rúnda', 'eochair rúnda', 'cód rochtana', 'gair gyfrinachol',
    'cod cyfrinachol', 'allwedd gyfrinachol', 'facal dìomhair',
    'còd dìomhair', 'iuchair dhìomhair', 'ger yezh', 'kod kuzh',
    "alc'hwez kuzh", 'kod mont tre', 'hitza sekretua', 'kode sekretua',
    'gako sekretua', 'sarbide kodea', 'paraula secreta', 'codi secret',
    'clau secreta', "codi d'accés", 'tajna riječ', 'tajni kod',
    'tajni ključ', 'pristupni kod', 'tajna reč', 'tajna beseda',
    'tajna koda', 'dostopna koda', 'tajné slovo', 'tajný kód',
    'tajný klíč', 'přístupový kód', 'tajný kľúč', 'prístupový kód',
    'tajne słowo', 'tajny kod', 'tajny klucz', 'kod dostępu', 'titkos szó',
    'titkos kód', 'titkos kulcs', 'hozzáférési kód', 'cuvânt secret',
    'cod secret', 'cheie secretă', 'cod de acces', 'тайное слово',
    'тайный код', 'тайный ключ', 'код доступа', 'таємне слово',
    'таємний код', 'таємний ключ', 'код доступу', 'тайна дума', 'таен код',
    'таен ключ', 'код за достъп', 'тајна реч', 'тајни код', 'тајни кључ',
    'код за пристап', 'slaptas kodas', 'slaptas raktas', 'prieigos kodas',
    'slepenais kods', 'slepenā atslēga', 'pieejas kods', 'salasõna',
    'salajane kood', 'salajane võti', 'juurdepääsukood', 'μυστική λέξη',
    'μυστικός κωδικός', 'μυστικό κλειδί', 'gizli kelime', 'gizli kod',
    'gizli anahtar', 'erişim kodu', 'كلمة سرية', 'رمز سري', 'مفتاح سري',
    'رمز الوصول', 'מילה סודית', 'קוד סודי', 'מפתח סודי', 'קוד גישה',
    'کلمه مخفی', 'کد مخفی', 'کلید مخفی', 'کد دسترسی', 'خفيه کلمه',
    'خفيه کوډ', 'خفيه کیلي', 'د لاسرسي کوډ', 'خفیہ چابی', 'رسائی کوڈ',
    '秘密の言葉', '秘密のコード', '秘密の鍵', 'アクセスコード', '秘密词', '秘密代码', '秘密钥匙', '访问代码',
    '秘密詞', '秘密代碼', '秘密鑰匙', '存取代碼', '비밀 단어', '비밀 코드', '비밀 열쇠', '접근 코드',
    'từ bí mật', 'mã bí mật', 'khóa bí mật', 'mã truy cập', 'คำลับ',
    'กุญแจลับ', 'รหัสเข้าถึง', 'kata rahasia', 'kode rahasia',
    'kunci rahasia', 'kode akses', 'kodigong lihim', 'susing lihim',
    'kodigong pag-access', 'neno la siri', 'msimbo wa siri',
    'ufunguo wa siri', 'msimbo wa kufikia', 'lambar sirri',
    'mabudin sirri', 'lambar shiga', 'ọ̀rọ̀ ìkọ̀kọ̀', 'kóòdù ìkọ̀kọ̀',
    'kọ́kọ́rọ́ ìkọ̀kọ̀', 'koodu nzuzo', 'igodo nzuzo', 'koodu ohere',
    'igama eliyimfihlo', 'ikhodi eyimfihlo', 'ukhiye oyimfihlo',
    'lebitso la lekunutu', 'khoutu ea lekunutu', 'senotlolo sa lekunutu',
    'isihluthulelo esiyimfihlo',
    'geheimes wort', 'geheimer code', 'geheimcode',
    'zugangscode', 'sicherheitscode',
    # Audit36 platform M1 i18n names.
    '秘密pin', '機密pin',
    'गुप्त पिन', 'प्रवेश पिन', 'लॉगिन कोड', 'सत्यापन कोड', 'एक बार का कोड',
    'अनलॉक कोड', 'গোপন পিন', 'লগইন কোড', 'যাচাই কোড', 'রகசிய பின்',
    'உள்நுழைவு குறியீடு', 'சரிபார்ப்பு குறியீடு', 'రహస్య పిన్',
    'లాగిన్ కోడ్', 'ధృవీకరణ కోడ్', 'ರಹಸ್ಯ ಪಿನ್', 'ಲಾಗಿನ್ ಕೋಡ್',
    'ಪರಿಶೀಲನೆ ಕೋಡ್', 'രഹസ്യ പിൻ', 'ലോഗിൻ കോഡ്', 'സ്ഥിരീകരണ കോഡ്',
    'ગુપ્ત પિન', 'લૉગિન કોડ', 'ચકાસણી કોડ', 'ਗੁਪਤ ਪਿਨ', 'ਲੌਗਇਨ ਕੋਡ',
    'ਤਸਦੀਕ ਕੋਡ', 'ଗୁପ୍ତ ପିନ୍', 'ଲଗଇନ୍ କୋଡ୍', 'ଯାଞ୍ଚ କୋଡ୍',
    'গোপন পিন নম্বৰ', "লগইন ক'ড", 'خفیہ پن', 'لاگ ان کوڈ', 'تصدیقی کوڈ',
    'गुप्त पिन क्रमांक', 'प्रवेश संकेत', 'पडताळणी संकेत',
    'गोप्य संकेतशब्द', 'प्रवेशशब्द', 'संकेतशब्द', 'rahasya code',
    'mera code', 'mera pin', 'gopon code', 'ragasiya kuriyidu',
    'rahasya sanketam', 'gupt sanket', 'khufiya code', 'gopya code',
    'rahasya pada', 'gupt pada', 'pravesh code', 'sanket shabd',
    'código pin', 'código de acceso pin', 'pin secreto',
    'código de desbloqueo', 'code pin secret', 'code de déverrouillage',
    'geheime pin', 'entsperrcode', 'pin segreto', 'codice di sblocco',
    'pin secreto pt', 'código de desbloqueio', 'geheime pincode',
    'ontgrendelcode', 'hemlig pin', 'upplåsningskod', 'hemmelig pin',
    'oplåsningskode', 'salainen pin', 'avauskoodi', 'tajny pin',
    'kod odblokowania', 'tajný pin', 'odemykací kód', 'titkos pin',
    'feloldókód', 'pin secret ro', 'cod de deblocare', 'μυστικό pin',
    'κωδικός ξεκλειδώματος', 'gizli pin', 'kilit açma kodu',
    'секретный пин', 'код разблокировки', 'секретний пін',
    'код розблокування', 'тайный пин', 'код разблокировки be', 'таен пин',
    'код за отключване', 'тајни пин', 'код за откључавање', 'tajni pin',
    'kod za otključavanje', 'skrivni pin', 'koda za odklepanje',
    'slaptas pin', 'atrakinimo kodas', 'slepenais pin',
    'atbloķēšanas kods', 'salajane pin', 'avamis kood', 'rún pin',
    'opnunarkóði', 'pin rúnda', 'cód díghlasála', 'pin cyfrinachol',
    'cod datgloi', 'pin dìomhair', 'còd fosglaidh', 'pin dìomhair gd',
    'pin gyfrinachol', 'pin bí mật', 'mã mở khóa', 'pin rahasia',
    'kode buka kunci', 'pin lihim', 'kodigo sa pag-unlock', 'pin rahsia',
    'kod buka kunci', 'รหัสพินลับ', 'รหัสปลดล็อก', 'pin rahasia id',
    'mã pin bí mật', '秘密のピン', 'ロック解除コード', '비밀 핀', '잠금 해제 코드', '秘密PIN',
    '解锁码', '機密PIN', '解鎖碼', 'รหัสผ่านลับ', 'pin bí mật vn', 'kod rahsia',
    'kata laluan rahsia', 'nambari ya siri pin', 'msimbo wa kufungua',
    'pin ya siri', 'khoutu ea ho notlolla', 'pin ea lekunutu',
    'ikhodi yokuvula', 'iphini eyimfihlo', 'koodu yokuvula',
    'nọmba pin nzuzo', 'koodu imeghe', 'lambar pin sirri', 'lambar buɗewa',
    'pin ikọkọ', 'koodu ṣiṣi', 'pin aṣiri', 'nọmba aṣiri', 'pin sirri',
    'lambar sirri pin',
    # Audit37 platform M1 i18n names.
    'संकेत उत्तर', 'गुप्त उत्तर', 'प्रवेश संख्या', 'गुप्त संख्या',
    'खुफिया नंबर', 'গোপন উত্তর', 'প্রবেশ সংখ্যা', 'রகசிய பதில்',
    'நுழைவு எண்', 'రహస్య సమాధానం', 'ప్రవేశ సంఖ్య', 'ರಹಸ್ಯ ಉತ್ತರ',
    'ಪ್ರವೇಶ ಸಂಖ್ಯೆ', 'രഹസ്യ ഉത്തരം', 'പ്രവേശന നമ്പർ', 'ગુપ્ત જવાબ',
    'પ્રવેશ નંબર', 'ਗੁਪਤ ਜਵਾਬ', 'ਪ੍ਰਵੇਸ਼ ਨੰਬਰ', 'ଗୁପ୍ତ ଉତ୍ତର',
    'ପ୍ରବେଶ ସଂଖ୍ୟା', 'গোপন উত্তৰ', 'خفیہ جواب', 'داخلہ نمبر',
    'गुप्त उत्तर क्रमांक', 'प्रवेश क्रमांक', 'gupt uttar', 'rahasya uttar',
    'pravesh sankhya', 'khufiya number', 'gopon uttor', 'ragasiya badhil',
    'rahasya samadhanam', 'gupt jawaab', 'respuesta secreta',
    'número de acceso', 'réponse secrète', "numéro d'accès",
    'geheime Antwort', 'Zugangsnummer', 'risposta segreta',
    'numero di accesso', 'resposta secreta', 'número de acesso',
    'geheim antwoord', 'toegangsnummer', 'hemligt svar', 'åtkomstnummer',
    'hemmeligt svar', 'adgangsnummer', 'salainen vastaus', 'pääsynumero',
    'tajna odpowiedź', 'numer dostępu', 'tajná odpověď',
    'přístupové číslo', 'titkos válasz', 'hozzáférési szám',
    'răspuns secret', 'număr de acces', 'μυστική απάντηση',
    'αριθμός πρόσβασης', 'gizli cevap', 'erişim numarası',
    'секретный ответ', 'номер доступа', 'секретна відповідь',
    'номер доступу', 'таен отговор', 'номер за достъп', 'тајни одговор',
    'број приступа', 'tajni odgovor', 'broj pristupa', 'skrivni odgovor',
    'številka za dostop', 'slaptas atsakymas', 'prieigos numeris',
    'slepenā atbilde', 'pieejas numurs', 'salajane vastus',
    'juurdepääsu number', 'câu trả lời bí mật', 'số truy cập',
    'jawaban rahasia', 'nomor akses', 'lihim na sagot', 'numero ng access',
    'คำตอบลับ', 'หมายเลขเข้าใช้งาน', '秘密の答え', 'アクセス番号', '비밀 답변', '접근 번호',
    '秘密答案', '访问号码', '機密答案', '存取號碼', 'jibu la siri', 'nambari ya ufikiaji',
    'impendulo eyimfihlo', 'inombolo yokufinyelela', 'azịza nzuzo',
    'nọmba nnweta', 'amsar sirri', 'idahun aṣiri', 'nọmba iwọle',
    # Audit38 platform M1 i18n names.
    'गोप्य उत्तर', 'पहुँच नम्बर', 'රහස් පිළිතුර', 'ප්\u200dරවේශ අංකය',
    'ចម្លើយសម្ងាត់', 'លេខចូល', 'ຄຳຕອບລັບ', 'ໝາຍເລກເຂົ້າ', 'လျှို့ဝှက်အဖြေ',
    'ဝင်ရောက်နံပါတ်', 'ሚስጥራዊ መልስ', 'የመዳረሻ ቁጥር', 'jawaab sir ah',
    'lambarka gelitaanka', 'mhinduro yakavanzika', 'nhamba yekupinda',
    'valiny miafina', 'laharana fidirana', 'whakautu huna', 'tau uru',
    'ateb cyfrinachol', 'rhif mynediad', 'freagra rúnda',
    'uimhir rochtana', 'erantzun sekretua', 'sarbide zenbakia',
    'resposta secreta catalana', "número d'accés català",
    'tweġiba sigrieta', "numru ta' aċċess", 'leynilegt svar',
    'aðgangsnúmer', 'hemmelig svar', 'tilgangsnummer', 'përgjigje sekrete',
    'numri i hyrjes', 'таен одговор македонски',
    'број за пристап македонски', 'գաղտնի պատասխան', 'մուտքի համար',
    'საიდუმლო პასუხი', 'წვდომის ნომერი', 'gizli cavab', 'giriş nömrəsi',
    'құпия жауап', 'кіру нөмірі', 'maxfiy javob', 'kirish raqami',
    'жашыруун жооп', 'кирүү номери', 'ҷавоби махфӣ', 'рақами дастрасӣ',
    'нууц хариулт', 'нэвтрэх дугаар', 'پټ ځواب', 'د ننوتلو شمېره',
    'bersiva veşartî', 'hejmara gihîştinê', 'ڳجهو جواب', 'رسائي نمبر',
    'goponiya uttor', 'rahasyamaya samadhana', 'gupt jawaab bhojpuri',
    'pravesh number bhojpuri', 'gupt jawaab rajasthani',
    'pravesh number rajasthani', 'gupt jawaab garhwali',
    'pravesh number garhwali', 'awgrym cyfrinair', 'leid focal faire',
    'pasahitzaren iradokizuna', 'pista de contrasenya',
    'ħjiel tal-password', 'vísbending lykilorðs', 'passordhint',
    'këshillë fjalëkalimi', 'գաղտնաբառի հուշում', 'პაროლის მინიშნება',
    'parol ipucu azeri', 'құпия сөз кеңесі', "maxfiy so'z maslahati",
    'сырсөз кеңеши', 'ишораи рамз', 'нууц үгийн зөвлөгөө', 'د پټنوم نښه',
    'şîfreya veşartî',
    # Audit39 platform M1 i18n names.
    'pahiwatig ng password', 'petunjuk kata sandi', 'gợi ý mật khẩu',
    'หมายเลขเข้าถึง', 'คำใบ้รหัสผ่าน', 'གསང་བའི་ལན', 'འཛུལ་ཨང་',
    'གསང་ཨང་བརྡ་སྟོན', 'ސިއްރު ޖަވާބު', 'އެކްސެސް ނަންބަރު',
    'پاسخ محرمانه', 'شماره دسترسی', 'راهنمای رمز عبور', 'gizlin jogap',
    'giriş belgisi', 'яшерен җавап', 'керү номеры', 'йәшерен яуап',
    'инеү номеры', 'вăрттăн хурав', 'кĕрӳ номерĕ', 'кистэлэҥ хоруй',
    'киирии нүөмэрэ', 'нюуса харюу', 'орохо дугаар', 'къайла жоп',
    'чувала номер', 'сусæг дзуапп', 'бацæуæн номыр', 'амаӡа аҭак',
    'аҭалара аномер', 'געהיימער ענטפער', 'צוטריט נומער', 'garado atveto',
    'avipen numero', 'risposta secreta corsa', "numeru d'accessu corsu",
    'risposta segreta sarda', 'numeru de atzessu',
    'risposta sicreta siciliana', "nùmmiru d'accessu sicilianu",
    'rispueste segrete', 'numar di acès', 'resposta secreta romanscha',
    "numer d'access romansch", 'geheimen Äntwert', 'Zougangsnummer',
    'geheime antwurd', 'tagongsnummer', 'geheime antwoord',
    'toegangsnommer', 'freagairt dhìomhair', 'àireamh inntrigidh',
    'ansoor follit', 'earroo roie', 'gorthyp kevrin', 'niver hedhas',
    'respont kuzh', 'niverenn moned', 'resposta secreta galega',
    'número de acceso galego', 'respuesta secreta asturiana',
    "númberu d'accesu", 'respuesta secreta aragonesa',
    "numero d'acceso aragonés", 'responsa secreta occitana',
    "numèro d'accès occitan", 'amsa sirri', 'idahun ikoko', 'nọmba nbanye',
    'tontu bu sutura', 'limu dugg', 'jaabi gundo', 'donko nimɔrɔ',
    'ŋuɖoɖo ɣaɣla', 'mɔɖeɖe xexlẽme', 'mmuaeɛ kokoam',
    'nɔma a wode hyɛn mu', 'jaabawol sirru', 'limoore naatgol',
    'ምስጢራዊ መልሲ', 'ቁጽሪ መእተዊ', 'deebii iccitii', 'lakkoofsa seensaa',
    'dwoko mopondo', 'namba mar donjo', 'macokio ma hitho',
    'namba ya kuingira', 'enkilikuanai esipata', 'namba e nkiti',
    'impendulo eyimfihlo zulu', 'impendulo eyimfihlo xhosa',
    'inombolo yokufikelela', 'karabo ea sephiri', 'nomoro ea phihlello',
    'karabo ya sephiri', 'nomoro ya phitlhelelo', 'yankho lachinsinsi',
    'nambala yolowera', "igisubizo cy'ibanga", 'nimero yo kwinjira',
    "inyishu y'ibanga", 'inomero yo kwinjira', "okuddamu okw'ekyama",
    "ennamba y'okuyingira", 'pakasqa kutichiy', 'yaykuy yupay',
    'imantata jaysu', 'mantäwi jakhu', 'ñembohovái ñemi', 'papapy oike',
)
def _audit28_i18n_variant(name):
    # Scanner/board normalisation strips combining
    # marks; judge that spelling too.
    return "".join(
        ch for ch in unicodedata.normalize("NFD", name)
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf"))


_AUDIT28_I18N_ALL = tuple(dict.fromkeys(
    list(_AUDIT28_I18N)
    + [_audit28_i18n_variant(name) for name in _AUDIT28_I18N]
    # Audit29: underscore and joined spellings of multiword
    # i18n names (kata_kunci / katakunci) judge like the
    # spaced spelling, mark-stripped copies included.
    + [name.replace(" ", "_") for name in _AUDIT28_I18N]
    + [name.replace(" ", "") for name in _AUDIT28_I18N]
    + [_audit28_i18n_variant(name).replace(" ", "_")
       for name in _AUDIT28_I18N]
    + [_audit28_i18n_variant(name).replace(" ", "")
       for name in _AUDIT28_I18N]))
_AUDIT28_I18N_SET = frozenset(
    name.casefold() for name in _AUDIT28_I18N_ALL)
_AUDIT28_NAME_SEGMENTS = frozenset(
    tuple(name.split("_")) for name in _AUDIT28_NAMES)
_AUDIT28_JOINED = frozenset(
    name.replace("_", "") for name in _AUDIT28_NAMES)
_AUDIT28_CORE_JOINED = frozenset({
    "password", "passwd", "passphrase", "secret", "token",
    "credential", "credentials", "mnemonic", "apikey",
    "privatekey", "accesstoken", "authtoken", "clientsecret",
    "session", "cookie", "bearer", "signature",
    "authorization", "seedphrase", "secretphrase",
    "recoveryphrase", "backupphrase", "passcode", "otp",
    "pin", "cvv", "auth", "key",
    # Audit32: reversed password spellings.
    "drowssap", "dwssap",
    # Audit34: digit-tailed pwd1/pass1 judge
    # like the plain short name (boarding_pass
    # stays visible: no segment tuple).
    "pwd", "pass"})
_AUDIT28_JOINED_LENGTHS = tuple(sorted(
    {len(name) for name in _AUDIT28_JOINED if len(name) >= 6}))
_AUDIT28_CORE_JOINED_LENGTHS = tuple(sorted(
    {len(name) for name in _AUDIT28_CORE_JOINED
     if len(name) >= 6}))
_AUDIT28_LEET = str.maketrans({
    "4": "a", "5": "s", "0": "o", "3": "e", "1": "i",
    "7": "t", "@": "a", "$": "s"})


def _audit28_segments(raw):
    # Audit29 L6: ASCII is a fixed point of NFKC/NFD and
    # carries no Mn/Me/Cf marks; skip the per-char strip.
    if raw.isascii():
        folded = raw
    else:
        folded = unicodedata.normalize("NFKC", raw)
        folded = "".join(
            ch for ch in unicodedata.normalize("NFD", folded)
            if unicodedata.category(ch)
            not in ("Mn", "Me", "Cf"))
    spaced = re.sub(
        r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])",
        "_", folded)
    return [seg for seg in re.split(
        r"[^A-Za-z0-9]+", spaced.casefold()) if seg]


_AUDIT28_NAME_HIT_CACHE = {}


def _audit28_name_hit(raw):
    # Audit33 L5: dense repeated names (password=... x200)
    # re-judged the same name per occurrence. The verdict
    # is a pure function of the name; memoize, capped.
    if isinstance(raw, str) and raw in _AUDIT28_NAME_HIT_CACHE:
        return _AUDIT28_NAME_HIT_CACHE[raw]
    result = _audit28_name_hit_uncached(raw)
    if isinstance(raw, str) and len(raw) <= 256:
        if len(_AUDIT28_NAME_HIT_CACHE) >= 4096:
            _AUDIT28_NAME_HIT_CACHE.clear()
        _AUDIT28_NAME_HIT_CACHE[raw] = result
    return result


def _audit28_name_hit_uncached(raw):
    if not isinstance(raw, str) or not raw:
        return False
    if raw.strip().casefold() in _AUDIT28_I18N_SET:
        return True
    segments = _audit28_segments(raw)
    if not segments:
        return False
    if len(segments) > 1 and segments[0] == "x":
        segments = segments[1:]
    orig = list(segments)
    # Judge every trailing-strip stage: community_string_value
    # must hit community_string before string itself is
    # stripped as a metadata tail.
    variants = [list(segments)]
    while segments and re.fullmatch(
            r"value\d*|values|text|string|data", segments[-1]):
        segments.pop()
        variants.append(list(segments))
    if not segments:
        return False
    # Audit29 platform L6: suffix lookups bounded by the
    # name-table lengths (segment tuples 1-4, joined
    # names <=26) -- a long key paid O(n^2) tuple/slice
    # building here (deterministic slow shape).  Every
    # trailing-strip variant is still judged (611).
    for segs in variants:
        if any(tuple(segs[-n:]) in _AUDIT28_NAME_SEGMENTS
               for n in (1, 2, 3, 4) if n <= len(segs)):
            return True
    # Audit33: digit-tailed spellings (password1,
    # token2) judge like the plain name.
    # Audit35: digit-strip every trailing-strip
    # variant too (portfolio2_value must judge as
    # portfolio_value before value is popped).
    for _variant35 in variants:
        _stripped33 = [seg.rstrip("0123456789") or seg
                       for seg in _variant35]
        if _stripped33 != _variant35 and (
                any(tuple(_stripped33[at:])
                    in _AUDIT28_NAME_SEGMENTS
                    for at in range(len(_stripped33)))
                or "".join(_stripped33) in _AUDIT28_JOINED
                or "".join(_stripped33)
                in _AUDIT28_CORE_JOINED):
            return True
    # Audit31: short password-prefix env names
    # (PASSWORD_APP) are the credential, whatever the
    # suffix names; metadata tails (policy/length/
    # count/...) and absurd-length suffixes are not.
    if 1 < len(segments) <= 4 and all(
            len(seg) <= 32 for seg in segments) and \
            segments[0] in (
                "password", "passwd", "passphrase") and \
            segments[1] not in (
                "policy", "length", "count", "type",
                "method", "enabled", "required",
                "strength", "age", "expiry", "format",
                "pattern", "rule", "rules", "min", "max",
                "attempts", "attempt", "retries",
                "timeout", "ttl", "score", "meter",
                "label", "field", "visibility"):
        return True
    # Audit29: "password for admin is ..." -- a sensitive
    # prefix, then for/of + holder, is still the credential
    # name (the candidate regex captures the whole phrase).
    for at in range(1, len(segments)):
        if segments[at] in ("for", "of") and (
                tuple(segments[:at]) in _AUDIT28_NAME_SEGMENTS
                or "".join(segments[:at]) in _AUDIT28_JOINED
                or "".join(segments[:at])
                in _AUDIT28_CORE_JOINED):
            return True
    joined = "".join(segments)
    if joined in _AUDIT28_JOINED or joined in _AUDIT28_CORE_JOINED:
        return True
    if any(joined[-at:] in _AUDIT28_JOINED
           for at in _AUDIT28_JOINED_LENGTHS
           if at <= len(joined)):
        return True
    if any(joined[-at:] in _AUDIT28_CORE_JOINED
           for at in _AUDIT28_CORE_JOINED_LENGTHS
           if at <= len(joined)):
        return True
    leet = joined.translate(_AUDIT28_LEET)
    return leet != joined and leet in _AUDIT28_CORE_JOINED


_AUDIT28_VALUE = (
    r"(?:\"(?=[^\"\r\n|()<>[\]{}|\\]{0,128}?\d)"
    r"[^\"\r\n|()<>[\]{}|\\]{8,128}\""
    r"|'(?=[^'\r\n|()<>[\]{}|\\]{0,128}?\d)"
    r"[^'\r\n|()<>[\]{}|\\]{8,128}'"
    r"|\"[A-Za-z]{16,128}\"|'[A-Za-z]{16,128}'"
    r"|\d{4}-\d{2}-\d{2}(?!\d)"
    r"|(?=[A-Za-z0-9_.\-+/=~]{0,128}?\d)"
    r"(?=[A-Za-z0-9_.\-+/=~]{0,128}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-+/=~]{7,127}"
    r"|\d{4,}(?!\d))")
_AUDIT28_SEP = (
    r"(?:\s+(?:known\s+as|recorded\s+as|given\s+as|"
    r"entered\s+as|typed\s+as|chosen\s+as|changed\s+to|"
    r"reset\s+to|defaults\s+to|stored\s+as|kept\s+as|"
    r"saved\s+as|noted\s+as|listed\s+as|written\s+as|"
    r"printed\s+as|displayed\s+as|has\s+been\s+set\s+to|"
    r"is\s+currently|is\s+set\s+to|equals\s+to|"
    r"equates\s+to|equal\s+to|"
    r"set\s+to|reads\s+as|shown\s+as|appears\s+as|"
    r"listed\s+below|belongs\s+to|belonging\s+to|"
    r"i\.e\.|viz\.|namely|being|currently|matches|"
    r"value\s+is|reads|shows|contains|holds|stored|"
    r"is|was|equals)(?:\s*[:=\-])?\s+"
    r"|\s+\(value\)\s*(?:[:=]\s*)?"
    r"|[ \t]*-[ \t]*is[ \t]*-[ \t]*"
    r"|\s+(?:\(is\)|\[is\]|\{is\}|<is>|\*\*is\*\*|\*is\*|"
    r"_is_|`is`|'is'|\"is\")\s+"
    r"|\s+(?:\(|\[|\{|<|\*\*|\*|_|`|'|\")"
    r"(?:is|\[REDACTED\])"
    r"(?:\)|\]|\}|>|\*\*|\*|_|`|'|\")\s+"
    r"|\s*(?:<<|>>|<>|><|\|\||&&|\?\?|--|__|\*\*|##|@@|"
    r"\$\$|%%|\^\^|\+\+|//|\\\\|=>|->|-->|::|===|!==|==|"
    r"=~|:~|~=|=/|/=|==:|:=|:==|:-:|-:|:-|=:=|:-=|=-:|"
    r"\.:\.|:.:|\|:\||=\|=|<->|<=>|<=|>=|<==|==>|<--)\s+"
    r"|\s*[\u2190-\u2bff]\s*"
    r"|\s*[\u02d0\u205b-\u205e\u2e2c-\u2e7f]\s*"
    r"|\s*[:=\uff1a\uff1d]\s*"
    r"|[\"']?\s*[,;|]\s*[\"']?"
    r"|[ \t]*[$%&\]\)\}\>'\"`][ \t]+"
    r"|[ \t]+[$%&\]\)\}\>'\"`~|/\\@#\^&*+\-_. ,;!?()\[\]{}<>][ \t]*"
    r"|[\r\n\v\f\x85\u2028\u2029]+"
    # Audit30: dash variants / middle dot / ZWSP / BOM,
    # repeated-symbol runs, colon-or-equals plus dash,
    # double equals, bracketed/quoted holder between name
    # and value, and bare ^ ~ ` separators.
    r"|[ \t]*[\u2010-\u2015\u2212\uff0d\u1806\u00b7"
    r"\u2026\u200b\ufeff]+[ \t]*"
    r"|[ \t]*(?:_{3,}|-{3,}|\*{3,}|#{3,}|\u00b7{2,})[ \t]*"
    r"|[ \t]*[:=][\u2010-\u2015][ \t]*"
    r"|\s*=(?:[ \t]*=)+[ \t]*"
    r"|\s+(?:\(|\[|\{|<)[A-Za-z][A-Za-z0-9_.\-]{0,31}"
    # Audit32: bracketed holder plus colon/equals
    # (password (admin): value).
    r"(?:\)|\]|\}|>)[ \t]*[:=]?[ \t]+"
    r"|\s+[\"'`][A-Za-z][A-Za-z0-9_.\-]{0,31}[\"'`][ \t]*[:=]?[ \t]+"
    r"|[\^~`]"
    # Audit31: key/lock emoji, division/broken-bar/bullet/
    # fullwidth-underscore/fraction-slash/macron/overline,
    # ZWJ/ZWNJ/word-joiner/bidi-control/variation-selector/
    # keycap invisibles, repeated-symbol runs without
    # surrounding spaces, colon-the-value-is, and the
    # markdown-strikethrough holder tail (~~name~~ value).
    r"|[ \t]*[\U0001f511\U0001f510\U0001f512"
    r"\U0001f5dd\u00f7\u00a6\u2022\uff3f\u2044"
    r"\u00af\u203e]+[ \t]*"
    r"|[ \t]*[\u200c\u200d\u200e\u200f\u2060\u180e"
    r"\u034f\u061c\u2066-\u2069\u202a-\u202e\ufe0f"
    r"\u20e3]+[ \t]*"
    r"|[ \t]*(?:<--|===>|==>|-:-|_:_|=\|=|\|:\|"
    r"|; ;|, ,|//+|\\+|\|\||&&|@@|##|%%|\^\^"
    # Audit32: << >> <- =< without spaces.
    r"|~~|``|''|\"\"|<<|>>|<-|=<)[ \t]*"
    r"|[ \t]*:[ \t]*the[ \t]+value[ \t]+is[ \t]+"
    # Audit32: hyphenation point / katakana and
    # halfwidth middle dots / one-dot leader /
    # multiplication / asterism / double asterisk /
    # soft hyphen / deprecated format chars /
    # interlinear annotation / object replacement /
    # modifier-letter and runic punctuation, tag
    # characters, and shield/eye emoji separators.
    r"|[ \t]*[\u2027\u30fb\uff65\u2024\u00d7\u2042"
    r"\u2051\u00ad\u206a-\u206f\ufff9-\ufffb\ufffc"
    r"\u02f8-\u02ff\u16eb]+[ \t]*"
    r"|[ \t]*[\U000e0000-\U000e007f]+[ \t]*"
    r"|[ \t]*(?:\U0001f6e1|\U0001f441)\ufe0f?[ \t]*"
    # Audit33: supplemental/fullwidth punctuation,
    # guillemets/curly quotes, control chars, next
    # emoji, ;; ** and guillemet-equals separators,
    # and bare symbol tails (! ? * + % $ & class).
    r"|[ \t]*[\u2043\u2053\u2055\u2056\u2058-\u205a"
    r"\u2e00-\u2e2b\u3001\u3002\uff01\uff03-\uff06"
    r"\uff0a\uff0b\uff1f\uff20\u00a7\u00b6\u2020"
    r"\u2021\u2030\u203b\u203c\u2047-\u2049\u00ab"
    r"\u00bb\u2039\u203a\u2018\u2019\u201c\u201d"
    r"\u02d7\u058a\ufffd\x00-\x08\x0e-\x1f\x7f]+[ \t]*"
    r"|[ \t]*(?:\U0001f50f|\U0001f513|\U0001f9ff"
    r"|\U0001f9ec|\U0001fa78|\U0001f4b3|\U0001f3e6"
    r"|\U0001f4f1|\U0001faaa)\ufe0f?[ \t]*"
    r"|[ \t]*(?:;;|\*\*|\u00ab=|=\u00bb)[ \t]*"
    r"|[!?*+%$&^()\[\]{}<>'\"`\\][ \t]*"
    # Audit34: CJK brackets, inverted/diaeresis/ring,
    # modifier-letter and letterlike separators,
    # Arabic format marks, invisible math operators,
    # next emoji and repeated-symbol runs.
    r"|[ \t]*[\u3008-\u3011\u3014-\u301f\uff62-\uff65"
    r"\u00a1\u00a8\u02da\u02b0-\u02f7\u1d2c-\u1d6a"
    r"\u2100-\u218f\u061d\u0890\u08e2\u2061-\u2064]+[ \t]*"
    r"|[ \t]*(?:\U0001f6ab|\U0001f48e|\U0001f489"
    r"|\U0001f3e5|\U0001f4b0|\U0001d11e)\ufe0f?[ \t]*"
    r"|[ \t]*(?:\|\|\|+|&&&+|@@@+|\.\.\.\.+|~~~+"
    r"|\^\^\^+|%%%+|\$\$\$+|!!!+|\?\?\?+|,,+|!!"
    r"|::::+)[ \t]*"
    # Audit35: variation selectors, musical symbols,
    # Braille, CJK strokes, modifier tone letters,
    # mahjong/domino/cards, enclosed ideographic,
    # specials and deprecated-format separators,
    # double emoji, repeated ;/+ and ++/??/--/__
    # runs, spaced repeated symbols, doubled low
    # quotes and next supplemental punctuation.
    r"|[ \t]*[\ufe00-\ufe0f\U0001d165-\U0001d1ad"
    r"\u2800-\u28ff\u31c0-\u31ef\ua700-\ua71f"
    r"\U0001f000-\U0001f0ff\U0001f200-\U0001f25f"
    r"\ufff0-\uffff\u2065\ua4fe\ua4ff\ua673-\ua67a"
    r"\U00010a50-\U00010a5f\u201e\u201a]+[ \t]*"
    r"|[ \t]*(?:\U0001f50f|\U0001f513|\U0001f6e1"
    r"|\u26a0|\u26d4|\U0001f6ab|\U0001f480"
    r"|\u2620|\U0001f441|\U0001f440|\U0001f9e0"
    r"|\U0001f489|\U0001f3e5|\U0001f4b0"
    r"|\U0001f4b3|\U0001f3e6|\U0001f4f1"
    r"|\U0001f4bb|\U0001f511|\U0001f5dd"
    r"|\U0001f510|\U0001f512|\U0001f9ec"
    r"|\U0001faaa)\ufe0f?"
    r"(?:\U0001f50f|\U0001f513|\U0001f6e1"
    r"|\u26a0|\u26d4|\U0001f6ab|\U0001f480"
    r"|\u2620|\U0001f441|\U0001f440|\U0001f9e0"
    r"|\U0001f489|\U0001f3e5|\U0001f4b0"
    r"|\U0001f4b3|\U0001f3e6|\U0001f4f1"
    r"|\U0001f4bb|\U0001f511|\U0001f5dd"
    r"|\U0001f510|\U0001f512|\U0001f9ec"
    r"|\U0001faaa)\ufe0f?[ \t]*"
    r"|[ \t]*(?:;;;+|\+\+\++|\+\+|\?\?|--|__)[ \t]*"
    r"|[ \t]+(?:[|&@.~^%$!?][ \t]+){2,}"
    r"|[ \t]*[\u10a5\u2017\u2023\u2030-\u205f]+[ \t]*"
    r"|[ \t]*(?:\U0001f480|\U0001f440|\U0001f9e0"
    r"|\U0001f4bb|\u2620|\u26a0|\u26d4)\ufe0f?[ \t]*"
    # Audit36: combining/enclosing/CJK-symbol/
    # fullwidth/musical-combining/pictograph/
    # emoticon/transport/supplemental/symbols-ext/
    # VS-supplement separators, doubled symbol and
    # emoji tails (held-name pin/ticket/shape
    # class), and next ASCII operator pairs.
    r"|[ \t]*[\u0300-\u036f\u20d0-\u20ff"
    r"\u3000-\u303f\uff01-\uff60"
    r"\U0001d165-\U0001d1ff\U0001f000-\U0001faff"
    r"\U000e0100-\U000e01ef\u2190-\u2bff]+[ \t]*"
    r"|[ \t]*(?:\*=|/=|/\||:\||<<-|<>|><|\|/"
    r"|\|:)[ \t]*"
    # Audit37: IPA/Hebrew/Arabic/Syriac/
    # Tibetan/Indic combining, format and
    # tag separators.
    r"|[ \t]*[\u0250-\u02ff\u0483-\u048f\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670-\u0677\u06d6-\u06df\u0711\u0730-\u074a\u07a6-\u07b1\u07eb-\u07f3\u0816-\u0828\u0859-\u085b\u08e3-\u08ff\u0900-\u0902\u093a-\u093c\u0941-\u0948\u09c1-\u09c4\u0a51\u0ac1-\u0ac5\u0b01-\u0b03\u0bc0-\u0bc2\u0c3e-\u0c44\u0c81-\u0c83\u0d01-\u0d03\u0dca\u0e31-\u0e3a\u0eb1-\u0eb8\u0f71-\u0f84\u1039-\u103a\u17c6-\u17d3\u1ab0-\u1abf\u1dc0-\u1dff\ufe00-\ufe0f\ufe20-\ufe2f\ufff0-\ufff8\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u034f\u061c\u180e\U0001bca0-\U0001bca3\U0001d173-\U0001d182\U000e0020-\U000e007f]+[ \t]*"
    # Audit38: Coptic/Grantha/Newa/Zanabazar-class
    # combining, currency and Latin-1 symbols.
    r"|[ \t]*[\u20d0-\u20ff\u2cef-\u2cff\u2d7f\ua66f\ua67c\ua69e-\ua69f\ua6f0-\ua6f1\ua8e0-\ua8f1\ua926-\ua92d\ua947-\ua951\ua9e5\uaa29-\uaa2e\uaab0\uaaec-\uaaed\ufb1e\ufff9-\ufffb\U000101fd\U000102e0\U00010376-\U0001037a\U00010a01-\U00010a0c\U00010a38-\U00010a3a\U00010ae5-\U00010ae6\U00010d24-\U00010d27\U00010eab\U00010f46-\U00010f50\U00011001\U00011038-\U00011045\U00011070-\U00011074\U000110b3-\U000110b6\U000110b9-\U000110ba\U00011100-\U00011102\U00011127-\U0001112b\U00011173\U00011180-\U00011181\U000111b6-\U000111be\U000111c2-\U000111c5\U0001122f-\U00011231\U00011234-\U00011236\U000112df\U000112e3-\U000112e9\U00011300-\U00011303\U0001133c\U00011366-\U0001136c\U00011370-\U00011374\U00011438-\U0001143e\U00011442-\U00011444\U00011446\U0001145e\U000114b3-\U000114b8\U000114c2-\U000114c3\U000115b2-\U000115b5\U000115dc-\U000115dd\U00011633-\U0001163a\U0001163d\U000116ab\U000116ad\U000116b5\U0001171d\U00011722-\U00011725\U0001182f-\U00011836\U00011839-\U0001183a\U0001193b-\U0001193c\U00011943\U000119d4-\U000119d7\U000119e0\U00011a01-\U00011a0a\U00011a33-\U00011a38\U00011a47\U00011a51-\U00011a59\U00011a8a-\U00011a96\U00011a98-\U00011a99\U00011c30-\U00011c36\U00011c38-\U00011c3d\U00011c3f\U00011c92-\U00011ca7\U00011caa-\U00011cb0\U00011d31-\U00011d36\U00011d3a-\U00011d3c\U00011d3f-\U00011d45\U00011d47\U00011d90-\U00011d91\U00011d95\U00011ef3-\U00011ef4\U00016af0-\U00016af4\U00016b30-\U00016b36\U00016f8f-\U00016f92\U00016fe4\U0001bc9d-\U0001bc9e\U0001d167-\U0001d169\U0001d242-\U0001d244\U0001da00-\U0001da36\U0001e000-\U0001e006\U000e0100-\U000e01ef\u00a2-\u00bf\u20a0-\u20bf]+[ \t]*"
    # Audit39: Arabic-Quranic/Devanagari-stress/
    # Indic-sign/Vedic/Batak/Lepcha/Tai-Tham/
    # Cyrillic-ext-A combining, runic/ogham and
    # Grantha-letter separators, keycap and
    # ZWJ-sequence tails (combined class so a
    # sequence is consumed whole).
    r"|[ \t]*(?:[0-9#*]\ufe0f?\u20e3|["
    r"\u0483-\u0489\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ec\u0711\u0730-\u074a"
    r"\u07a6-\u07b1\u07eb-\u07f3\u0816-\u0828\u0859-\u085b\u08e2\u0900-\u0902\u093a-\u093c"
    r"\u0941-\u0948\u0951-\u0957\u0962-\u0963\u0981-\u0983\u09c1-\u09c4\u09fe\u0a01-\u0a03\u0a3c"
    r"\u0a51\u0a70-\u0a71\u0a81-\u0a83\u0abc\u0ac1-\u0ac5\u0b01-\u0b03\u0b3c\u0b41-\u0b44"
    r"\u0b81-\u0b82\u0bc0\u0c00-\u0c04\u0c3e-\u0c44\u0c81-\u0c83\u0cbc\u0d00-\u0d03\u0d41-\u0d44"
    r"\u0d81-\u0d83\u0dca\u0e31\u0e34-\u0e3a\u0e47-\u0e4e\u0eb1\u0eb4-\u0ebc\u0ec8-\u0ecc"
    r"\u0f18-\u0f19\u0f35\u0f71-\u0f7e\u0f81-\u0f84\u102d-\u1030\u1039-\u103a\u1058-\u1059"
    r"\u135d-\u135f\u1680-\u16ff\u1712-\u1714\u1732-\u1734\u1752-\u1753\u1772-\u1773"
    r"\u17b4-\u17b5\u17c6\u180b-\u180d\u18a9\u1920-\u1922\u1930-\u1931\u1a17-\u1a18\u1a55-\u1a5d"
    r"\u1ab0-\u1abf\u1b00-\u1b03\u1b34-\u1b3a\u1b80-\u1b81\u1ba2-\u1ba7\u1be6-\u1bf1"
    r"\u1c2c-\u1c33\u1cd0-\u1ce0\u1ce2-\u1cf4\u2100-\u218f\u2de0-\u2dff\u302a-\u302e"
    r"\u3099-\u309a\ua806\ua80b\ua825-\ua826\ua8c4-\ua8c5\ua9b3\ua9c0\uaa31-\uaa32\uaa43\uaa4c"
    r"\uaa7c\uaac1\uaaf6\uabe5\uabed\ufe00-\ufe0f\ufe20-\ufe2f\U00011360-\U0001137f"
    r"\U0001f3fb-\U0001f3ff\U000e0020-\U000e007f"
    r"\U0001f000-\U0001faff\u2600-\u27bf\ua802\u200c\u200d\ufe0f\u20e3])+[ \t]*"
    r"|[ \t]+)")


_AUDIT28_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?P<name>[A-Za-z][A-Za-z0-9@$_.\-]{0,63}"
    r"(?:[ ][A-Za-z][A-Za-z0-9_\-]{0,31}){0,3}?)"
    r"(?P<sep>" + _AUDIT28_SEP + r")"
    r"(?P<value>" + _AUDIT28_VALUE + r")",
    re.IGNORECASE)
_AUDIT28_CLI_RE = re.compile(
    r"(?<![\w-])--(?P<name>[A-Za-z][A-Za-z0-9_\-]{0,63})"
    r"(?:=|:|[ \t]+)(?P<value>" + _AUDIT28_VALUE + r")",
    re.IGNORECASE)
_AUDIT28_I18N_RE = re.compile(
    r"(?P<name>" + "|".join(
        re.escape(name) for name in sorted(
            _AUDIT28_I18N_ALL, key=len, reverse=True)) + r")"
    # Audit31: name_V underscore tail judges like =/space.
    # Audit32: - . / | # @ ~ ; tails likewise.
    r"(?:\s*[:=\uff1d]\s*|[ \t]+|_[ \t]*"
    # Audit33: ! ? * + % $ & class tails, brackets,
    # quotes, fullwidth equals, em/en dash, locks.
    r"|[|./#@~;\-!?*+%$&^()\[\]{}<>,.'\"`\\"
    r"\u2013\u2014][ \t]*"
    r"|[ \t]*\U0001f510\ufe0f?[ \t]*"
    r"|[ \t]*\U0001f5dd\ufe0f?[ \t]*"
    # Audit34: lock-with-pen/DNA/arrow/star/section
    # class tails for every i18n name.
    r"|[ \t]*(?:\U0001f50f|\U0001f9ec|\u2192|\u21d2"
    r"|\u2605|\u2726|\u00a7|\u00b6|\u2020|\u2030"
    r"|\u203b|\u2043|\u2e00|\uff01|\uff1f|\u2014"
    r")\ufe0f?[ \t]*"
    # Audit35: held-name emoji/dingbat/star/section/
    # supplemental tails for every i18n name.
    r"|[ \t]*[\u2190-\u2bff\u00a7\u00b6\u2017\u2020"
    r"\u2021\u2023\u2030-\u205f\u2060-\u2067"
    r"\ufe00-\ufe0f]+"
    r"\ufe0f?[ \t]*"
    r"|[ \t]*(?:\U0001f50f|\U0001f513|\U0001f6e1"
    r"|\u26a0|\u26d4|\U0001f6ab|\U0001f480|\u2620"
    r"|\U0001f441|\U0001f440|\U0001f9e0|\U0001f489"
    r"|\U0001f3e5|\U0001f4b0|\U0001f4b3|\U0001f3e6"
    r"|\U0001f4f1|\U0001f4bb|\U0001f511|\U0001f5dd"
    r"|\U0001f510|\U0001f512|\U0001f9ec|\U0001faaa)"
    r"\ufe0f?(?:\U0001f511|\U0001f5dd)?\ufe0f?[ \t]*"
    # Audit36: combining/enclosing/CJK-symbol/
    # fullwidth/emoji/shape tails for every i18n
    # name (held-name pin/ticket/shape class).
    r"|[ \t]*[\u0300-\u036f\u20d0-\u20ff"
    r"\u3000-\u303f\uff01-\uff60"
    r"\U0001d165-\U0001d1ff\U0001f000-\U0001faff"
    r"\U000e0100-\U000e01ef\u2190-\u2bff]+[ \t]*"
    # Audit37: combining/format tails for every
    # i18n name (same class as the separator).
    r"|[ \t]*[\u0250-\u02ff\u0483-\u048f\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670-\u0677\u06d6-\u06df\u0711\u0730-\u074a\u07a6-\u07b1\u07eb-\u07f3\u0816-\u0828\u0859-\u085b\u08e3-\u08ff\u0900-\u0902\u093a-\u093c\u0941-\u0948\u09c1-\u09c4\u0a51\u0ac1-\u0ac5\u0b01-\u0b03\u0bc0-\u0bc2\u0c3e-\u0c44\u0c81-\u0c83\u0d01-\u0d03\u0dca\u0e31-\u0e3a\u0eb1-\u0eb8\u0f71-\u0f84\u1039-\u103a\u17c6-\u17d3\u1ab0-\u1abf\u1dc0-\u1dff\ufe00-\ufe0f\ufe20-\ufe2f\ufff0-\ufff8\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u034f\u061c\u180e\U0001bca0-\U0001bca3\U0001d173-\U0001d182\U000e0020-\U000e007f]+[ \t]*"
    # Audit38: combining/symbol tails (same class).
    r"|[ \t]*[\u20d0-\u20ff\u2cef-\u2cff\u2d7f\ua66f\ua67c\ua69e-\ua69f\ua6f0-\ua6f1\ua8e0-\ua8f1\ua926-\ua92d\ua947-\ua951\ua9e5\uaa29-\uaa2e\uaab0\uaaec-\uaaed\ufb1e\ufff9-\ufffb\U000101fd\U000102e0\U00010376-\U0001037a\U00010a01-\U00010a0c\U00010a38-\U00010a3a\U00010ae5-\U00010ae6\U00010d24-\U00010d27\U00010eab\U00010f46-\U00010f50\U00011001\U00011038-\U00011045\U00011070-\U00011074\U000110b3-\U000110b6\U000110b9-\U000110ba\U00011100-\U00011102\U00011127-\U0001112b\U00011173\U00011180-\U00011181\U000111b6-\U000111be\U000111c2-\U000111c5\U0001122f-\U00011231\U00011234-\U00011236\U000112df\U000112e3-\U000112e9\U00011300-\U00011303\U0001133c\U00011366-\U0001136c\U00011370-\U00011374\U00011438-\U0001143e\U00011442-\U00011444\U00011446\U0001145e\U000114b3-\U000114b8\U000114c2-\U000114c3\U000115b2-\U000115b5\U000115dc-\U000115dd\U00011633-\U0001163a\U0001163d\U000116ab\U000116ad\U000116b5\U0001171d\U00011722-\U00011725\U0001182f-\U00011836\U00011839-\U0001183a\U0001193b-\U0001193c\U00011943\U000119d4-\U000119d7\U000119e0\U00011a01-\U00011a0a\U00011a33-\U00011a38\U00011a47\U00011a51-\U00011a59\U00011a8a-\U00011a96\U00011a98-\U00011a99\U00011c30-\U00011c36\U00011c38-\U00011c3d\U00011c3f\U00011c92-\U00011ca7\U00011caa-\U00011cb0\U00011d31-\U00011d36\U00011d3a-\U00011d3c\U00011d3f-\U00011d45\U00011d47\U00011d90-\U00011d91\U00011d95\U00011ef3-\U00011ef4\U00016af0-\U00016af4\U00016b30-\U00016b36\U00016f8f-\U00016f92\U00016fe4\U0001bc9d-\U0001bc9e\U0001d167-\U0001d169\U0001d242-\U0001d244\U0001da00-\U0001da36\U0001e000-\U0001e006\U000e0100-\U000e01ef\u00a2-\u00bf\u20a0-\u20bf]+[ \t]*"
    # Audit39: same combining/runic/Grantha/
    # keycap/ZWJ tails for every i18n name.
    r"|[ \t]*(?:[0-9#*]\ufe0f?\u20e3|["
    r"\u0483-\u0489\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ec\u0711\u0730-\u074a"
    r"\u07a6-\u07b1\u07eb-\u07f3\u0816-\u0828\u0859-\u085b\u08e2\u0900-\u0902\u093a-\u093c"
    r"\u0941-\u0948\u0951-\u0957\u0962-\u0963\u0981-\u0983\u09c1-\u09c4\u09fe\u0a01-\u0a03\u0a3c"
    r"\u0a51\u0a70-\u0a71\u0a81-\u0a83\u0abc\u0ac1-\u0ac5\u0b01-\u0b03\u0b3c\u0b41-\u0b44"
    r"\u0b81-\u0b82\u0bc0\u0c00-\u0c04\u0c3e-\u0c44\u0c81-\u0c83\u0cbc\u0d00-\u0d03\u0d41-\u0d44"
    r"\u0d81-\u0d83\u0dca\u0e31\u0e34-\u0e3a\u0e47-\u0e4e\u0eb1\u0eb4-\u0ebc\u0ec8-\u0ecc"
    r"\u0f18-\u0f19\u0f35\u0f71-\u0f7e\u0f81-\u0f84\u102d-\u1030\u1039-\u103a\u1058-\u1059"
    r"\u135d-\u135f\u1680-\u16ff\u1712-\u1714\u1732-\u1734\u1752-\u1753\u1772-\u1773"
    r"\u17b4-\u17b5\u17c6\u180b-\u180d\u18a9\u1920-\u1922\u1930-\u1931\u1a17-\u1a18\u1a55-\u1a5d"
    r"\u1ab0-\u1abf\u1b00-\u1b03\u1b34-\u1b3a\u1b80-\u1b81\u1ba2-\u1ba7\u1be6-\u1bf1"
    r"\u1c2c-\u1c33\u1cd0-\u1ce0\u1ce2-\u1cf4\u2100-\u218f\u2de0-\u2dff\u302a-\u302e"
    r"\u3099-\u309a\ua806\ua80b\ua825-\ua826\ua8c4-\ua8c5\ua9b3\ua9c0\uaa31-\uaa32\uaa43\uaa4c"
    r"\uaa7c\uaac1\uaaf6\uabe5\uabed\ufe00-\ufe0f\ufe20-\ufe2f\U00011360-\U0001137f"
    r"\U0001f3fb-\U0001f3ff\U000e0020-\U000e007f"
    r"\U0001f000-\U0001faff\u2600-\u27bf\ua802\u200c\u200d\ufe0f\u20e3])+[ \t]*)"
    r"(?P<value>" + _AUDIT28_VALUE + r")",
    re.IGNORECASE)
_AUDIT28_PROVIDER_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"csk-|e2b_|fal_|bb_live_|secret-(?:test|live)-|"
    r"lin_oauth_|HRKU-|NRAL-|glc_|phc_|cfk_|npg_|"
    r"gho_|ghu_|ghs_|ghr_|sk_|key_|pk_(?!live_|test_)|ck-|ak-|as-|"
    r"ATTA|ATBB|glsoat-|glrt-|gldt-|NRJS-|xaat-|sec-c-|"
    r"E21AA|AQEx|APP_USR-|rpa_|SCWSECRET-|CG-|sq0atp-|sq0csp-|"
    # Audit30 distinct provider prefixes (uppercase-only
    # where the prefix is a common letter run).
    r"(?-i:AKIA|ASIA|CFPAT-)|lsv2_|secret-token-|shpat_|"
    r"shpss_|xkeysib-|ghp_)"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_\-]{15,127}"
    r"|(?<![A-Za-z0-9_])pat"
    r"(?:[A-Za-z0-9]{14}\.[A-Za-z0-9]{16,127}"
    r"|(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])[A-Za-z0-9]{16,127})"
    r"|(?<![A-Za-z0-9_])access_token\$production\$"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)[A-Za-z0-9_\-]{7,127}"
    r"|(?<![A-Za-z0-9_])mfa\."
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)[A-Za-z0-9_\-]{16,127}"
    r"|(?<![A-Za-z0-9_])EAAB?"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)[A-Za-z0-9_\-]{24,255}"
    r"|(?<![A-Za-z0-9_])oauth:"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)[A-Za-z0-9_\-]{16,127}"
    r"|(?<![A-Za-z0-9_])u\+"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9_\-]{16,127}"
    r"|(?<![A-Za-z0-9_])FQoGZXIvYXdzE"
    r"[A-Za-z0-9+/=_\-]{16,255}"
    r"|(?<![A-Za-z0-9_])[0-9a-f]{32}-us\d{1,2}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9_])sig="
    r"(?=[A-Za-z0-9%+/=_\-]{0,128}?\d)"
    r"[A-Za-z0-9%+/=_\-]{16,255}"
    # Audit30: SendGrid SG. and Twilio AC bare tokens.
    r"|(?<![A-Za-z0-9_])(?-i:SG)\."
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{15,127}"
    r"|(?<![A-Za-z0-9_])(?-i:AC)"
    r"(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])[A-Za-z0-9]{16,127}"
    # Audit31 distinct provider prefixes; the tail is
    # shorter than the main arm because these prefixes
    # are themselves distinctive (dp.st./hvs./sbp_/nfp_/
    # cfut_/rk_live_/whsec_ class). Generic sk<token>
    # and upstash_ word prefixes stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:dp\.(?:st|pt)\.|hvs\.|hvr\.|"
    r"fw_|csk-|ak-|as-|rpa_|sbp_|nfp_|cfut_|rnd_|HRKU-|"
    r"gldt-|glsoat-|ATATT3xFfGF0|bpk-|xapp-|rk_live_|"
    # Audit32 distinct prefixes, same short tail:
    # PlanetScale, Stytch secret-test/live (the
    # main arm tail was one char too long), and
    # Together tgp_v1_. Generic prefixes stay out.
    r"whsec_|SCWSECRET-|oauth:|pscale_(?:tkn|pw)_|"
    r"secret-(?:test|live)-|tgp_v1_)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])sl\."
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{15,127}"
    # Audit33 distinct provider prefixes, short
    # tail (the main arm tail was one char too
    # long): Google OAuth, GitLab, Square,
    # Shopify, Contentful, Axiom, Mixedbread,
    # Fastmail, New Relic, Xata, Langfuse public,
    # Apify, Mapbox JWT, AWS session ids, age.
    r"|(?<![A-Za-z0-9_])(?:(?-i:GOCSPX-|CFPAT-"
    r"|NRAA-|ASIA|ABIA|AGE-SECRET-KEY-1)|glpat-"
    r"|glptt-|sq0atp-|sq0csp-|shpat_|shpca_"
    r"|shpss_|xaat-|xapt-|mxb_|fmu1-|xau_|pk-lf-"
    r"|apify_api_|(?:sk|pk)\.eyJ)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit33 generic-ish prefixes only with a
    # long token tail (WooCommerce/LaunchDarkly/
    # Nomic/LocationIQ/Zoho/Cloudflare-origin);
    # short generic shapes stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:ck_|cs_|sdk-|mob-"
    r"|live_|private_|nk-|pk\.|1000\.|v1\.0-)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{23,127}"
    # Audit34 distinct provider prefixes, short
    # tail: Square/Shopify/Radar/Foursquare/
    # Sourcegraph/Alchemy/DigitalOcean OAuth and
    # AWS key-id prefixes; structured Plivo/
    # Intercom/DeepL/Salesforce/Asana/OVH shapes
    # only with a long token body. Publishable
    # and generic tokens stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:sq0idp-|shppa_"
    r"|prj_live_sk_|fsq3|sgp_|alcht_|doo1_"
    r"|(?-i:AGPA|AIDA|AIPA|ANPA|ANVA|APKA"
    r"|AROA|ASCA))"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])(?-i:MA|AK)"
    r"(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9]{29,127}"
    r"|(?<![A-Za-z0-9_])dG9r"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{29,127}"
    r"|(?<![A-Za-z0-9_])1/"
    r"(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9]{29,127}"
    r"|(?<![A-Za-z0-9_])"
    r"(?=[A-Za-z0-9]{0,96}?\d)"
    r"(?=[A-Za-z0-9]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9]{30,127}:fx(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9_])(?-i:00D)"
    r"[A-Za-z0-9]{12,64}!AQ[A-Za-z0-9]{8,127}"
    # Audit35 distinct provider prefixes, short
    # tail: Doppler service-account, Vault batch,
    # Pulumi, Sonar and Infracost. Invented brand_
    # shapes stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:dp\.sa\.|hvb\.|pul-"
    r"|sqa_|squ_|ico-)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit36 distinct provider prefixes, short
    # tail: GitHub fine-grained PAT, Anthropic,
    # Langfuse secret, xAI, Groq, Replicate, Fly,
    # DigitalOcean, Notion, Linear, ClickUp
    # (pk_live_/pk_test_ publishable stay out),
    # Jira/Bitbucket, Sentry, PostHog,
    # LaunchDarkly, Flagsmith, Infisical,
    # 1Password, Mapbox secret, Pinecone,
    # Daytona, E2B, Firecrawl, Tavily, Brave,
    # Docker PAT, Databricks, dbt, Twilio key
    # and Mailgun. The bare discord
    # token.token.token shape stays unflagged.
    r"|(?<![A-Za-z0-9_])(?:github_pat_|sk-ant-"
    r"|sk-lf-|xai-|gsk_|r8_|fo1_|do[por]_v1_"
    r"|ntn_|lin_api_|pk_(?!live_|test_)|ATATT"
    r"|ATCTT|sntrys_|phx_|sdk-|ser\.|st\."
    r"|ops_ey|sk\.ey|pcsk_|dtn_|e2b_|fc-"
    r"|tvly-|(?-i:BSA|SK)|dckr_pat_|dapi"
    r"|dbtc_|key-)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit37 distinct provider prefixes, short
    # tail (the main arm tail was one char too
    # long): Google API/OAuth, Slack/Discord
    # webhook URLs, AWS access/session, GitHub
    # classic/OAuth/server/refresh, GitLab
    # runner/SOAT, npm, PyPI, NuGet, Buildkite,
    # Harness pat. and Brevo.
    r"|(?<![A-Za-z0-9_])(?:(?-i:AIzaSy|AKIA|ASIA)"
    r"|ya29\.|ghp_|gho_|ghs_|ghr_|glrt-|glsoat-"
    r"|npm_|pypi-|oy2|bkua_|xkeysib-)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])https://hooks\.slack\.com"
    r"/services/T[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])https://discord\.com/api"
    r"/webhooks/\d{1,32}/"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit38 distinct provider prefixes, short
    # tail: SendGrid (main SG. arm tail one char
    # too long), Resend, PubNub, Grafana, HubSpot,
    # Slack config, GitLab CI/CD, WakaTime and
    # WooCommerce (long-tail arm too long).
    r"|(?<![A-Za-z0-9_])(?:(?-i:SG)\.|re_|pub-c-"
    r"|sub-c-|glsa_|pat-|xoxe-|glcbt-|waka_|ck_|cs_|ghu_)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])pat\."
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    # Audit39 distinct provider prefixes, short
    # tail (main arm tail one char too long):
    # Voyage, Jina, fal, Facebook, Alibaba,
    # Tencent, Oracle, AWS session, Roboflow,
    # Typeform, Dropbox, Runway, BlackForest.
    # Generic/invented brand_ shapes (dg_/aai_/
    # msg91_/leo_/zoom_-class), KEY/eyJ/A and
    # sk-/sk_ generic shapes stay unflagged.
    r"|(?<![A-Za-z0-9_])(?:pa-|jina_|fal_"
    r"|(?-i:EAA|LTAI|AKID|FQoGZXIv)|ocid1\."
    r"|rf_|tfp_|sl\.|key_|bfl_)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_.\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_.\-]{7,127}"
    r"|(?<![A-Za-z0-9_])\d{8,10}:"
    r"(?=[A-Za-z0-9_\-]{0,96}?\d)"
    r"(?=[A-Za-z0-9_\-]{0,96}?[A-Za-z])"
    r"[A-Za-z0-9][A-Za-z0-9_\-]{7,127}"
    # Audit33 Evernote structured token.
    r"|(?<![A-Za-z0-9_])S=s1:[A-Za-z0-9:=]{0,64}?"
    r":H=[A-Za-z0-9]{8,127}",
    re.IGNORECASE)


_AUDIT28_STRUCTURED_RES = tuple(re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"(?:://[^\s/]{1,253}"
        r"|[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}"
        r"|(?<![A-Za-z0-9_.\-]))"
        r"/(?:pass|key|verify|magic|invite|token|secret|"
        r"auth|session|reset|otp|pin|code|credential|"
        r"private|seed|mnemonic|passphrase|api-key|"
        r"access-token|refresh-token|reset-token|"
        r"magic-link|invite-code|login|signin|signup|"
        r"activate|confirm|recover|unlock|access|download|"
        r"share|callback|webhook|oauth|sso|saml|mfa|2fa|"
        r"totp|backup-code|recovery-key|passkey|macaroon|"
        r"nsec|upi-pin|"
        # Audit30 /claim/-class path words.
        r"cookie|account|admin|profile|enroll|join|claim|"
        r"redeem|gift|voucher|coupon|ticket|booking|order|"
        r"invoice|receipt|file|media|photo|video|record|"
        r"patient|medical|aadhaar|pan|visa|licence|result|"
        r"salary|payslip|bank|upi|wallet|backup|restore|"
        r"export|import|sync|pair|device|imei|sim|abha|vid|"
        r"hiv|caste|lnurl|retina|dashboard|settings|register|"
        r"document|statement|passbook|passport|certificate|"
        r"marksheet|latitude|religion|descriptor|preimage|"
        r"voiceprint|"
        # Audit31 /genome/-class path words.
        r"card|ifsc|micr|folio|demat|epf|uan|nps|ppf|"
        r"form16|itr|gstin|cin|din|llpin|udyam|msme|"
        r"fssai|drug-licence|trade-licence|birth|death|"
        r"marriage|divorce|will|deed|fir|court|bail|"
        r"summons|dna|genome|ecg|prescription|discharge|"
        r"vaccination|allergy|diagnosis|xpub|bolt12|"
        r"kundli|horoscope|chassis|engine|vin|khata|"
        r"khasra|mutation|registry|probate|succession|"
        r"nach|mandate|emandate|"
        # Audit32 /pmjay/-class path words.
        r"pmjay|ayushman|eshram|pmkisan|jan-dhan|"
        r"sukanya|scholarship|admit-card|roll-number|"
        r"mac-address|iccid|imsi|msisdn|iris|"
        r"fingerprint|menstrual|pregnancy|abortion|"
        r"ivf|dialysis|insulin|seizure|depression|"
        r"anxiety|political|sexual-orientation|"
        r"household-income|emi|cheque|utr|rrn|"
        r"chargeback|dispute|refund|payout|settlement|"
        r"webauthn|shamir|guardian|search-history|"
        r"watch-history|location-history|call-history|"
        r"chat-history|spo2|bmi|eway-bill|lorry-receipt|"
        r"consignment|airway-bill|customs-duty|"
        r"stamp-duty|property-tax|professional-tax|"
        # Audit33 /eeg/-class path words.
        r"eeg|brainwave|dental|glucose|hba1c|ctc|appraisal|disciplinary|witness|accused|fastag|challan|nominee|balance|pran|epfo|esi|apaar|samagra|mnrega|gps|drafts|maiden-name|spouse|marks|cgpa|hepatitis|medication|blood-group|haplogroup|ancestry|cholesterol|drug-test|chargesheet|engine-number|policy-number|overdraft|trade-license|job-card|soil-health|crop-insurance|live-location|coordinates|advertising-id|device-fingerprint|clipboard|screen-time|app-usage|download-history|blocked-users|voice-notes|security-answer|child-dob|percentile|hall-ticket|tongue-print|eeg-trace|vaccination-record|mri|ct-scan|xray|biopsy|mammogram|fertility|sexual-history|std|syphilis|addiction|rehab|suicide-risk|iq-score|blood-pressure|tsh|vitamin-d|ferritin|psa|rna|brca|hla|fingerprint-template|face-template|pm-kisan|atal-pension|kisan-credit|tan|iec|drug-license|bar-council|oci|portfolio|holdings|capital-gains|tds|deleted-messages|diary|journal|therapy-notes|employee-id|leave-balance|transcript|victim|prisoner|power-of-attorney|gift-deed|lease-deed|alimony|custody|caste-certificate|domicile|transfer-certificate|permit|ip-address|license-key|gift-card|recovery-code|blood-pressure-report|menstrual-cycle|pregnancy-test|iq-score-report|portfolio-value|taxable-income|visa-number|permit-number|"
        # Audit35 /pet-scan/-class path words.
        r"pet-scan|dexa|doppler|angiogram|colonoscopy|gastroscopy|"
        r"bronchoscopy|laparoscopy|arthroscopy|cystoscopy|"
        r"hysteroscopy|myelogram|venogram|urogram|cystogram|karyotype|"
        r"exome|microbiome|metabolomics|proteomics|telomere|"
        r"sperm-morphology|ovarian-reserve|fetal-weight|"
        r"depression-score|mania-score|psychosis-score|ocd-score|"
        r"insomnia-score|migraine|tremor|dementia|alzheimer|"
        r"grip-strength|gait-speed|frailty|bone-density|muscle-mass|"
        r"vo2-max|lactate|troponin|homocysteine|crp|esr|d-dimer|"
        r"allergen-panel|hbsag|hbv|hcv|hiv-viral-load|cd4|cd8|"
        r"tb-culture|dengue|malaria|widal|brucella|vdrl|e-shram|"
        r"factory-license|liquor-license|clinic-registration|"
        r"hospital-registration|blood-bank|fcra|csr|sebi|amfi|arn|"
        r"euin|gratuity|severance|notice-pay|encashment|lta|"
        r"gst-notice|tax-notice|appeal|tribunal|arbitration|"
        r"vakalatnama|affidavit|circle-rate|sale-consideration|"
        r"fitness-certificate|insurance-claim|claim-amount|"
        r"sum-assured|browser-history|clipboard-history|"
        r"workout-history|diet-history|sleep-history|mood-history|"
        r"symptom-history|medication-history|vaccination-history|"
        r"allergy-history|surgery-history|discharge-summary|referral|"
        r"lab-history|dental-history|eye-history|caregiver|attendant|"
        r"physiotherapist|psychologist|psychiatrist|counsellor|"
        r"complainant|convict|surety|guarantor|beneficiary|assignee|"
        r"licensor|licensee|franchisor|"
        r""
        r"electoral-roll|voter-serial|"
        r"polling-station|constituency|ration-card|mgnrega|pmay|"
        r"ujjwala|lpg|fellowship|stipend|honorarium|commission|"
        r"brokerage|royalty|franchise-fee|admission-fee|tuition-fee|"
        r"hostel-fee|mess-fee|transport-fee|caution-deposit|"
        r"security-deposit|earnest-money|bank-guarantee|"
        r"letter-of-credit|bill-of-lading|shipping-bill|bill-of-entry|"
        r"igst|cgst|sgst|export-incentive|duty-drawback|remittance|"
        r"swift|iban|sort-code|routing|cif|demand-draft|pay-order|"
        r"meal-voucher|fuel-card|fleet-card|debit-card|credit-card|"
        r"prepaid-card|virtual-card|card-expiry|card-limit|cash-limit|"
        r"inventory|stock-statement|receivable|payable|fixed-asset|"
        r"intangible|goodwill|patent|trademark|copyright|trade-secret|"
        r"source-code|model-weights|training-data|prompt-history|"
        r"chat-transcript|voice-transcript|call-transcript|"
        r"meeting-transcript|confession|dying-declaration|postmortem|"
        r"viscera|forensic|ballistic|handwriting|narco|polygraph|"
        r"brain-mapping|fido|attestation|authenticator|security-key|"
        r"hardware-token|smart-card|yubikey|trezor|ledger-device|"
        r"coldcard|bnp|ria|pension|hra|household|"
        # Audit36 /gleason/-class path words.
        r"spect-scan|spect-scan-report|pet-ct|pet-ct-report|gleason|"
        r"gleason-report|cibil|cibil-report|abha-report|khasra-report|"
        r"fir-report|payslip-report|form16-report|credit-report|"
        r"credit-report-report|eeg-report|emg|emg-report|mmse|"
        r"mmse-report|meld|meld-report|sofa|sofa-report|"
        r"ferritin-report|psa-report|beta-hcg|beta-hcg-report|"
        r"ivf-report|embryo|embryo-report|ayushman-report|"
        r"pmjay-report|kisan-credit-report|sale-deed|sale-deed-report|"
        r"encumbrance|encumbrance-report|loan-account|"
        r"loan-account-report|emi-report|esop|esop-report|cap-table|"
        r"cap-table-report|chargesheet-report|bail-report|"
        r"custody-report|alimony-report|domicile-report|caste-report|"
        r"income|income-report|birth-certificate|"
        r"birth-certificate-report|search-history-report|"
        r"call-history-report|chat-history-report|totp-seed|"
        r"totp-seed-report|recovery-code-report|unlock-code|"
        r"unlock-code-report|seed-phrase|seed-phrase-report|"
        r"iccid-report|imei-report|"
        # Audit37 /fibroscan/-class path words.
        r"elastography|elastography-report|fibroscan|fibroscan-report|"
        r"spirometry|spirometry-report|polysomnography|"
        r"polysomnography-report|audiometry|audiometry-report|"
        r"urodynamics|urodynamics-report|liquid-biopsy|"
        r"liquid-biopsy-report|germline-panel|germline-panel-report|"
        r"charlson|charlson-report|frailty-report|cystatin|"
        r"cystatin-report|homocysteine-report|lipoprotein|"
        r"lipoprotein-report|sperm-count|sperm-count-report|"
        r"ration-card-report|driving-licence|driving-licence-report|"
        r"vehicle-rc|vehicle-rc-report|fastag-report|eway-bill-report|"
        r"itr-ack|itr-ack-report|form26as|form26as-report|"
        r"jan-dhan-report|mudra-loan|mudra-loan-report|girdawari|"
        r"girdawari-report|khewat|khewat-report|dakhil-kharij|"
        r"dakhil-kharij-report|circle-rate-report|experian|"
        r"experian-report|equifax|equifax-report|nach-mandate|"
        r"nach-mandate-report|ckyc|ckyc-report|video-kyc|"
        r"video-kyc-report|fatca|fatca-report|pep-status|"
        r"pep-status-report|affidavit-report|power-of-attorney-report|"
        r"arbitration-report|lok-adalat|lok-adalat-report|parole|"
        r"parole-report|joining-letter|joining-letter-report|"
        r"appraisal-report|pip-status|pip-status-report|"
        r"warning-letter|warning-letter-report|marksheet-report|"
        r"transcript-report|bonafide|bonafide-report|"
        r"location-history-report|login-history|login-history-report|"
        r"session-history|session-history-report|security-key-report|"
        r"hardware-token-report|yubikey-report|duress-code|"
        r"duress-code-report|decoy-password|decoy-password-report|"
        r"mac-address-report|android-id|android-id-report|"
        r"advertising-id-report|device-serial|device-serial-report|"
        # Audit38 /amnioscopy/-class path words.
        r"amnioscopy|amnioscopy-report|cholangioscopy|cholangioscopy-report|confocal-microscopy|confocal-microscopy-report|electroretinogram|electroretinogram-report|electromyography|electromyography-report|electroencephalogram|electroencephalogram-report|magnetoencephalography|magnetoencephalography-report|transcranial-doppler|transcranial-doppler-report|carotid-duplex|carotid-duplex-report|ankle-brachial|ankle-brachial-report|pulse-wave|pulse-wave-report|coronary-calcium|coronary-calcium-report|fractional-flow|fractional-flow-report|lymphangiography|lymphangiography-report|hysterosalpingography|hysterosalpingography-report|impedance-phmetry|impedance-phmetry-report|urea-breath|urea-breath-report|sweat-chloride|sweat-chloride-report|newborn-screen|newborn-screen-report|whole-exome|whole-exome-report|rna-sequencing|rna-sequencing-report|methylation|methylation-report|resistome|resistome-report|virome|virome-report|antenatal|antenatal-report|postnatal|postnatal-report|menopause|menopause-report|growth-chart|growth-chart-report|developmental-screen|developmental-screen-report|adhd-screen|adhd-screen-report|depression-screen|depression-screen-report|anxiety-screen|anxiety-screen-report|alcohol-use|alcohol-use-report|gambling-disorder|gambling-disorder-report|qsofa|qsofa-report|news"
        r"2|news2-report|mews|mews-report|pews|pews-report|apache|apache-report|saps|saps-report|nihss|nihss-report|rankin|rankin-report|barthel|barthel-report|moca|moca-report|phq"
        r"9|phq9-report|gad"
        r"7|gad7-report|supar|supar-report|gdf1"
        r"5|gdf15-report|copeptin|copeptin-report|presepsin|presepsin-report|factory-licence|factory-licence-report|annuity|annuity-report|mediclaim|mediclaim-report|fertilizer-subsidy|fertilizer-subsidy-report|borewell|borewell-report|apaar|apaar-report|eshram|eshram-report|pm-kisan|pm-kisan-report|vishwakarma|vishwakarma-report|lakhpati|lakhpati-report|mgnrega|mgnrega-report|nfsa|nfsa-report|onorc|onorc-report|cpgrams|cpgrams-report|digilocker|digilocker-report|umang|umang-report|browsing-history|browsing-history-report|incognito|incognito-report|autofill|autofill-report|exif-gps|exif-gps-report|healthkit|healthkit-report|sleep-record|sleep-record-report|heart-rate|heart-rate-report|widevine|widevine-report|drm-device|drm-device-report|netflix-esn|netflix-esn-report|magic-link|magic-link-report|trusted-device|trusted-device-report|captcha-answer|captcha-answer-report|childhood-nickname|childhood-nickname-report|first-school|first-school-report|favourite-book|favourite-book-report|grandmother|grandmother-report|"
        # Audit39 /capillaroscopy/-class path words.
        r"capillaroscopy|capillaroscopy-report|dermoscopy|dermoscopy-report|trichoscopy|trichoscopy-report|fetoscopy|"
        r"fetoscopy-report|mediastinoscopy|mediastinoscopy-report|choledochoscopy|choledochoscopy-report|pancreatoscopy|"
        r"pancreatoscopy-report|enteroscopy|enteroscopy-report|photoacoustic|photoacoustic-report|electrocorticography|"
        r"electrocorticography-report|nerve-conduction|nerve-conduction-report|tilt-table|tilt-table-report|skin-biopsy|"
        r"skin-biopsy-report|bone-marrow|bone-marrow-report|flow-cytometry|flow-cytometry-report|karyotype|"
        r"karyotype-report|whole-genome|whole-genome-report|pharmacogenomics|pharmacogenomics-report|microbiome|"
        r"microbiome-report|sofa|sofa-report|mods|mods-report|pim"
        r"3|pim3-report|prism|prism-report|pelod|pelod-report|"
        r"apgar|apgar-report|bishop|bishop-report|aldrete|aldrete-report|rass|rass-report|flacc|flacc-report|oswestry|"
        r"oswestry-report|womac|womac-report|dash|dash-report|eq"
        r"5d|eq"
        r"5d-report|whoqol|whoqol-report|phq"
        r"2|phq2-report|"
        r"gad"
        r"2|gad2-report|mdq|mdq-report|asrs|asrs-report|mchat|mchat-report|wisc|wisc-report|wais|wais-report|"
        r"cystatin|cystatin-report|homocysteine|homocysteine-report|lipoprotein|lipoprotein-report|zonulin|"
        r"zonulin-report|calprotectin|calprotectin-report|fibrotest|fibrotest-report|elf|elf-report|fib"
        r"4|fib4-report|"
        r"pm-surya-ghar|pm-surya-ghar-report|pm-svanidhi|pm-svanidhi-report|pm-mudra|pm-mudra-report|pmegp|pmegp-report|"
        r"pmkvy|pmkvy-report|nrlm|nrlm-report|ayushman|ayushman-report|abha|abha-report|jan-aushadhi|"
        r"jan-aushadhi-report|pm-poshan|pm-poshan-report|anganwadi|anganwadi-report|poshan-tracker|"
        r"poshan-tracker-report|nikshay|nikshay-report|cowin|cowin-report|udid|udid-report|pm-daksh|pm-daksh-report|"
        r"pm-yasasvi|pm-yasasvi-report|diksha|diksha-report|swayam|swayam-report|notification-history|"
        r"notification-history-report|call-recording|call-recording-report|voicemail|voicemail-report|sms-backup|"
        r"sms-backup-report|chat-backup|chat-backup-report|whatsapp-backup|whatsapp-backup-report|browser-bookmarks|"
        r"browser-bookmarks-report|saved-passwords|saved-passwords-report|password-vault|password-vault-report|"
        r"authenticator-backup|authenticator-backup-report|passkey|passkey-report|webauthn|webauthn-report|fido|"
        r"fido-report|clipboard-history|clipboard-history-report|screen-recording|screen-recording-report|keystroke-log|"
        r"keystroke-log-report|search-history|search-history-report|watch-history|watch-history-report|first-car|"
        r"first-car-report|first-phone|first-phone-report|favourite-colour|favourite-colour-report|favourite-animal|"
        r"favourite-animal-report|childhood-hero|childhood-hero-report|wedding-song|wedding-song-report|"
        r"mother-birthplace|mother-birthplace-report|lucky-number|lucky-number-report|zodiac-sign|zodiac-sign-report|"
        r"birth-time|birth-time-report|eye-colour|eye-colour-report|adoption-record|adoption-record-report|"
        r"guardianship-order|guardianship-order-report|marriage-certificate|marriage-certificate-report|divorce-decree|"
        r"divorce-decree-report|prenuptial-agreement|prenuptial-agreement-report|restraining-order|"
        r"restraining-order-report|foster-care|foster-care-report|hospice-record|hospice-record-report|detox-record|"
        r"detox-record-report)"
        r"/(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\[\s*[\"'](?P<name>[A-Za-z][A-Za-z0-9_.\-]{0,63})"
        r"[\"']\s*,\s*(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])name\s*:\s*"
        r"(?P<name>[A-Za-z][A-Za-z0-9_.\-]{0,63})\s+"
        r"value\s*:\s*(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bSET\s+PASSWORD\b[^=\r\n]{0,64}=\s*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bAUTH[ \t]+(?:[A-Za-z0-9_.\-]{1,64}[ \t]+)?"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsecrets\.[A-Za-z0-9_]{1,64}\s*\}\}\s*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bAuthorization[ \t:]+(?:Basic|Bearer|Token)[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:ssh-keygen|zip|unzip)\b[^\r\n]{0,64}?"
        r"[ \t]-P[ \t]*(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bopenssl\b[^\r\n]{0,64}?[ \t]-pass[ \t]+pass:"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit29 command forms.
        r"\bhtpasswd\b(?:[ \t]+-[A-Za-z]+)?"
        r"(?:[ \t]+\S+){1,2}[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bopenssl[ \t]+passwd\b"
        r"(?:[ \t]+(?:-apr1|-1|-5|-6|-crypt|-md5|-sha256|"
        r"-sha512|-aixmd5))?(?:[ \t]+-salt[ \t]+\S+)?"
        r"[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brabbitmqctl[ \t]+(?:add_user|change_password)"
        r"[ \t]+\S+[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:echo|printf)[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")[ \t]*\)?[ \t]*\|[ \t]*"
        r"(?:sudo[ \t]+-S|docker[ \t]+secret|"
        r"pass[ \t]+insert|gopass[ \t]+insert|gcloud[ \t]+secrets|"
        r"az[ \t]+keyvault|kubectl\b[^\r\n]{0,32}?secret|"
        # Audit31 echo-pipe password setters.
        r"passwd\b[^\r\n]{0,32}?--stdin|gpasswd\b|"
        # Audit32 echo-pipe setters: htpasswd -i
        # reads the password from stdin, cryptsetup
        # open - likewise.
        r"smbpasswd\b|htpasswd\b[^\r\n]{0,32}?[ \t]-i\b|"
        r"cryptsetup\b|kinit\b)",
        r"\bansible-vault[ \t]+encrypt_string[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:gcloud[ \t]+secrets|pass[ \t]+insert|gopass[ \t]+insert|sudo|"
        r"docker[ \t]+secret|kubectl\b[^\r\n]{0,32}?secret|"
        r"pdbedit\b)"
        r"[^\r\n]{0,80}?<<<[ \t]*(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\baz[ \t]+keyvault[ \t]+secret[ \t]+set\b"
        r"[^\r\n]{0,96}?--value[= \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bbw[ \t]+create[ \t]+item[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bredis-cli\b[^\r\n]{0,64}?[ \t]"
        r"(?:-a[ \t]*|--pass[= \t]+)(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bPASS[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bLOGIN[ \t]+[A-Za-z0-9_.\-]{1,64}[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsmbclient\b[^\r\n]{0,96}?-U[ \t]*"
        r"[A-Za-z0-9_.\-\\]{1,64}%[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bnet[ \t]+use[ \t]+\S+[ \t]+"
        r"(?:\S+[ \t]+)?"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brunas\b[^\r\n]{0,64}?/user:\S+[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit30 command forms.
        r"<(?P<name>[A-Za-z][A-Za-z0-9_.\-]{0,63})>"
        r"(?P<value>" + _AUDIT28_VALUE + r")<",
        r"\\password[ \t]+\S+[ \t]*[\r\n]+[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bACL[ \t]+SETUSER\b[^\r\n]{0,64}?>"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bchangeUserPassword\s*\(\s*['\"][^'\"]{0,64}"
        r"['\"]\s*,\s*(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?P<value>" + _AUDIT28_VALUE + r")"
        r"[ \t]*\|[ \t]*chpasswd\b",
        r"\bnet[ \t]+user[ \t]+\S+[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bdscl\b[^\r\n]{0,64}?-passwd\b"
        r"(?:[ \t]+\S+)?[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bsecurity[ \t]+add-(?:generic|internet)-password"
        r"\b[^\r\n]{0,96}?-w[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\bkeytool\b[^\r\n]{0,96}?-(?:storepass|keypass)"
        r"[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bvercel[ \t]+env\b[^\r\n]{0,80}?<<<[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bnpm[ \t]+config[ \t]+set\b[^\r\n]{0,96}?"
        r"_authToken[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bconsul[ \t]+acl[ \t]+token[ \t]+create\b"
        r"[^\r\n]{0,96}?[ \t](?P<value>"
        + _AUDIT28_VALUE + r")",
        r"\betcdctl[ \t]+user[ \t]+add[ \t]+"
        r"[A-Za-z0-9_.\-]+:(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bterraform[ \t]+login[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcmdkey\b[^\r\n]{0,64}?/pass:"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bipmitool\b[^\r\n]{0,96}?[ \t]-P[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit31 command forms.
        r"\bmkpasswd\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bldap(?:modify|add|search|delete|whoami)\b"
        r"[^\r\n]{0,96}?[ \t]-w[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsqlcmd\b[^\r\n]{0,96}?[ \t](?-i:-P)[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bisql\b(?:[ \t]+-\S+)*[ \t]+\S+[ \t]+\S+"
        r"[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bdrush[ \t]+user[:-]password[ \t]+\S+[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bvault[ \t]+login[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # pgbouncer userlist quoted pair: "user" "value".
        r'(?<![A-Za-z0-9_])"[A-Za-z][A-Za-z0-9_.\-]{0,31}"'
        r"[ \t]+(?P<value>\"(?=[^\"\r\n]{0,128}?\d)"
        r"[^\"\r\n]{8,128}\")",
        # Audit31 pass-is/pass=/pass: token forms (bare
        # boarding_pass is not a credential key).
        r"(?<![A-Za-z0-9_])pass(?:[ \t]+is[ \t]+|"
        r"[ \t]*[:=][ \t]*)"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit31 chained echo: (echo V; echo V) | setter
        # -- the first echo is the same credential.
        r"\b(?:echo|printf)[ \t]+(?P<value>"
        + _AUDIT28_VALUE + r")[ \t]*;[^\r\n]{0,80}?\|"
        r"[ \t]*(?:passwd\b[^\r\n]{0,32}?--stdin|"
        r"gpasswd\b|smbpasswd\b|chpasswd\b|"
        r"sudo[ \t]+-S)",
        # Audit32 command/phrasing forms.
        r"\b(?:login[ \t]+credentials|credentials|"
        r"creds)\b[^\r\n]{0,16}?"
        r"(?:[:=]|[ \t]+(?:are|is)[ \t]+)[ \t]*"
        r"[A-Za-z0-9_.\-]{1,64}[ \t]*[/:][ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?:2fa|mfa|totp)"
        r"[ \t_\-]*code\b[ \t]*"
        r"(?:is[ \t]+|[:=][ \t]*)?"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brar\b[^\r\n]{0,64}?[ \t]-h?p[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\blftp\b[^\r\n]{0,96}?[ \t]-u[ \t]*"
        r"[A-Za-z0-9_.\-]{1,64},[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bbw[ \t]+unlock[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bansible-vault\b[^\r\n]{0,96}?"
        r"--vault-password-file[= \t]+<\([ \t]*"
        r"(?:echo|printf)[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit33 command/phrasing forms.
        r"\bdoctl\b[^\r\n]{0,64}?[ \t]-t[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsqlplus[ \t]+[A-Za-z0-9_.\-]+/"
        r"(?P<value>" + _AUDIT28_VALUE + r")@",
        r"\bmosquitto_pub\b[^\r\n]{0,96}?[ \t]-P[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:plink|pscp)\b[^\r\n]{0,64}?[ \t]-pw[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bssh-keygen\b[^\r\n]{0,64}?[ \t]-N[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brclone[ \t]+obscure[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bpdftk\b[^\r\n]{0,96}?"
        r"(?:user_pw|owner_pw)[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bxfreerdp\b[^\r\n]{0,96}?/p:"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bgpg\b[^\r\n]{0,96}?--passphrase"
        r"(?:-file[= \t]+<\(\s*(?:echo|printf)[ \t]+"
        r"|[= \t]+)(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bmount_smbfs[ \t]+//[A-Za-z0-9_.\-]+:"
        r"(?P<value>" + _AUDIT28_VALUE + r")@",
        r"(?<![A-Za-z0-9_])(?:password|passwd|"
        r"passphrase|secret|token|api[_-]?key)"
        r"[ \t]*/[ \t]*(?P<value>"
        + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?:api[_-]?key|"
        r"access[_-]?token|auth[_-]?token|token|"
        r"client[_-]?secret)[ \t]*[:=][ \t]*"
        r"(?P<value>(?=[A-Za-z0-9]{0,16}?\d)"
        r"(?=[A-Za-z0-9]{0,16}?[A-Za-z])"
        r"[A-Za-z0-9]{4,7}(?![A-Za-z0-9]))",
        # Audit34 command/phrasing forms.
        r"\bopenssl\b[^\r\n]{0,64}?[ \t]-k[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcargo[ \t]+login[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:mosquitto_sub|mqttx)\b[^\r\n]{0,96}?"
        r"[ \t]-P[ \t]*(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bccrypt\b[^\r\n]{0,64}?[ \t]-K[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bldappasswd\b[^\r\n]{0,96}?[ \t]-w[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bldappasswd\b[^\r\n]{0,96}?[ \t]-s[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brpcclient\b[^\r\n]{0,96}?-U[ \t]*"
        r"[A-Za-z0-9_.\-\\]{1,64}%"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bpdfcpu\b[^\r\n]{0,96}?[ \t]-(?:upw|opw)"
        r"[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bbw[ \t]+login[ \t]+\S+[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])authkey[ \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?:password|passwd|"
        r"passphrase|secret|token|api[_-]?key)"
        r"[.#@_-](?!(?:count|length|enabled|policy|"
        r"required|field|type|format|status|hint|"
        r"label|expiry|expires|version|algorithm|"
        r"method|mode|kind|strength)"
        r"(?:[.#@_\-=]|$|[^A-Za-z0-9]))"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+is[ \t]+(?:the|my|your|our)[ \t]+"
        r"(?:password|passwd|passphrase|secret|token|"
        r"pin|otp|api[_-]?key)\b",
        # Audit35 command/phrasing forms.
        r"\bthe[ \t]+(?:code|key)[ \t]+is[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+is[ \t]+(?:the|my|your|our)[ \t]+"
        r"(?:passkey|auth[ \t]+code|secret[ \t]+code|"
        r"access[ \t]+code|security[ \t]+code)\b",
        r"\b(?:age|rage)[ \t]+-p\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bminisign\b[^\r\n]{0,64}?"
        r"[ \t](?:-W|-G|-S|-s)\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsignify\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:cosign|notation)\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsops\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bop[ \t]+signin\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bgopass[ \t]+show\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bkeepassxc-cli\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:bitwarden|dashlane|nordpass|pass-cli|"
        r"dcli|lpass)\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:age-keygen|rage-keygen)\b"
        r"[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bbb[ \t]+auth\b[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bgcloud[ \t]+auth[ \t]+login\b"
        r"[^\r\n]{0,64}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:linode-cli|vultr-cli|hcloud)\b"
        r"[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bswift\b[^\r\n]{0,96}?[ \t]-K[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bceph[ \t]+auth\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\bmc[ \t]+alias[ \t]+set\b"
        r"[^\r\n]{0,128}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:borg|duplicacy)\b[^\r\n]{0,96}?"
        r"[ \t](?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:velero|ark)\b[^\r\n]{0,96}?"
        r"--secret-file[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit36 phrasing forms.
        r"\benter[ \t]+(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+as[ \t]+(?:the[ \t]+)?"
        r"(?:code|pin|otp|password)\b",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+is[ \t]+(?:the|my|your|our)[ \t]+"
        r"(?:code|codeword|code[ \t]+word)\b",
        r"\b(?:unlock|login|sign[ \t\-]in|"
        r"authenticate)[ \t]+with[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit36 command forms.
        r"\bpass[ \t]+(?:show|insert)\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:secret-tool[ \t]+lookup|"
        r"kwallet-query)\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsecurity[ \t]+find-(?:generic|internet)"
        r"-password\b[^\r\n]{0,96}?-w[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bvault[ \t]+(?:kv[ \t]+(?:get|read)|"
        r"read)\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bconsul[ \t]+kv[ \t]+get\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\betcdctl[ \t]+get\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bisql\b[^\r\n]{0,64}?[ \t]-P[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcurl\b[^\r\n]{0,96}?"
        r"(?:[ \t]-u[ \t]*|--user[= \t]+)"
        r"[A-Za-z0-9_.\-]{1,64}:[ \t]*"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bgit[ \t]+credential[ \t]+"
        r"(?:fill|approve|reject)\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:fly[ \t]+auth[ \t]+login|"
        r"railway[ \t]+login|vercel[ \t]+login|"
        r"netlify[ \t]+login|npm[ \t]+login|"
        r"gem[ \t]+signin|"
        r"apptainer[ \t]+remote[ \t]+login)\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bjarsigner\b[^\r\n]{0,96}?"
        r"-(?:storepass|keypass)[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brage\b[^\r\n]{0,64}?[ \t]-d\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:gocryptfs\b[^\r\n]{0,64}?-passfile|"
        r"encfs\b[^\r\n]{0,64}?--extpass|"
        r"cryfs\b[^\r\n]{0,64}?--password)[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:docker|podman)[ \t]+secret[ \t]+"
        r"create\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bansible-vault\b[^\r\n]{0,96}?"
        r"--vault-password-file[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bterraform\b[^\r\n]{0,96}?"
        r"-var[= \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:in-toto-sign|slsa-verifier)\b"
        r"[^\r\n]{0,96}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit37 phrasing forms.
        r"\bcode[ \t]+to[ \t]+unlock\b"
        r"[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:enter|type|key[ \t]+in|dial|press)"
        r"[ \t]+(?:the[ \t]+)?(?:code|pin|otp)\b"
        r"[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:your[ \t]+pin[ \t]+is|"
        r"pin[ \t]+for[ \t]+entry|"
        r"otp[ \t]+for[ \t]+payment|"
        r"code[ \t]+sent[ \t]+to[ \t]+you|"
        r"(?:do[ \t]+not[ \t]+)?share[ \t]+"
        r"(?:the[ \t]+)?(?:code|pin|otp)|"
        r"hint[ \t]+is|answer[ \t]+is|"
        r"the[ \t]+number[ \t]+is)\b"
        r"[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+is[ \t]+the[ \t]+number\b",
        r"\benter[ \t]+(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+to[ \t]+unlock\b",
        r"\buse[ \t]+(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+to[ \t]+(?:login|log[ \t]+in|"
        r"sign[ \t\-]in|unlock)\b",
        r"(?<![A-Za-z0-9_])(?P<value>" + _AUDIT28_VALUE
        + r")[ \t]+unlocks[ \t]+(?:it|this|the)\b",
        r"\b(?:open|access)[ \t]+with[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit37 command forms.
        r"\bbw[ \t]+get\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bop[ \t]+(?:read|item[ \t]+get)\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:doppler|infisical)[ \t]+secrets"
        r"[ \t]+get\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bchamber[ \t]+read\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bkpcli[ \t]+show\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bnomad[ \t]+var[ \t]+get\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:tsh|heroku|ibmcloud|argocd|tea|src|"
        r"coder|daytona|huggingface-cli|wandb|comet|"
        r"neptune|dagshub|roboflow|cohere|mistral|"
        r"together|fireworks|perplexity|elevenlabs|"
        r"deepgram|assemblyai|fal|runway|luma|pika|"
        r"algolia|typesense|qdrant|weaviate|milvus|"
        r"chroma|vespa|harness|spinnaker|argo|"
        r"waypoint|consul|nomad|crictl|supabase|"
        r"firebase|expo|eas|render)[ \t]+login\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcloudflared[ \t]+tunnel[ \t]+login\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bzerotier-cli[ \t]+join\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bnetbird[ \t]+up\b[^\r\n]{0,64}?"
        r"--setup-key[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\boci[ \t]+session[ \t]+authenticate\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:aliyun|tccli)[ \t]+configure\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bopenstack[ \t]+token[ \t]+issue\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\b(?:glab|gh)[ \t]+auth[ \t]+login\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bmodal[ \t]+token[ \t]+set\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\brunpodctl[ \t]+config\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bkaggle[ \t]+config[ \t]+set\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bdvc[ \t]+remote[ \t]+modify\b"
        r"[^\r\n]{0,96}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bmlflow[ \t]+server\b[^\r\n]{0,96}?"
        r"--app-name[= \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bclearml-init\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bultralytics[ \t]+settings\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bsnyk[ \t]+auth\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcodecov[ \t]+upload\b[^\r\n]{0,64}?"
        r"[ \t]-t[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bcircleci[ \t]+setup\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bpacker[ \t]+build\b[^\r\n]{0,96}?"
        r"-var[= \t]+(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bvagrant[ \t]+cloud[ \t]+auth"
        r"[ \t]+login\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\baws[ \t]+sso[ \t]+login\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\baz[ \t]+login\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\bdoctl[ \t]+auth[ \t]+init\b"
        r"[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit38 phrasing forms.
        r"\b(?:tap[ \t]+to[ \t]+reveal|copy[ \t]+this[ \t]+code"
        r"|valid[ \t]+for[ \t]+ten[ \t]+minutes"
        r"|expires[ \t]+in[ \t]+ten[ \t]+minutes|never[ \t]+share[ \t]+this"
        r"|your[ \t]+verification[ \t]+is|enter[ \t]+the[ \t]+digits"
        r"|six[ \t]+digit[ \t]+code|four[ \t]+digit[ \t]+pin[ \t]+is"
        r"|temporary[ \t]+password[ \t]+is"
        r"|one[ \t]+time[ \t]+password[ \t]+is|login[ \t]+with[ \t]+code"
        r"|confirm[ \t]+with[ \t]+code|authenticate[ \t]+with"
        r"|prove[ \t]+it[ \t]+is[ \t]+you|security[ \t]+check[ \t]+code"
        r"|captcha[ \t]+answer|challenge[ \t]+answer|recovery[ \t]+answer"
        r"|secret[ \t]+question[ \t]+answer|childhood[ \t]+nickname"
        r"|first[ \t]+school[ \t]+name|first[ \t]+teacher[ \t]+name"
        r"|favourite[ \t]+book|favourite[ \t]+movie|favourite[ \t]+song"
        r"|favourite[ \t]+food|favourite[ \t]+pet"
        r"|street[ \t]+you[ \t]+grew[ \t]+up"
        r"|city[ \t]+you[ \t]+were[ \t]+born"
        r"|hospital[ \t]+you[ \t]+were[ \t]+born|grandmother[ \t]+name"
        r"|your[ \t]+temporary[ \t]+code|your[ \t]+login[ \t]+code"
        r"|your[ \t]+verification[ \t]+code|your[ \t]+confirmation[ \t]+code"
        r"|your[ \t]+authentication[ \t]+code|your[ \t]+security[ \t]+code"
        r"|your[ \t]+access[ \t]+code|your[ \t]+entry[ \t]+pin"
        r"|your[ \t]+gate[ \t]+pin|your[ \t]+door[ \t]+pin"
        r"|your[ \t]+alarm[ \t]+pin|your[ \t]+safe[ \t]+pin"
        r"|your[ \t]+locker[ \t]+pin|your[ \t]+vault[ \t]+pin"
        r"|code[ \t]+for[ \t]+login|code[ \t]+for[ \t]+entry"
        r"|code[ \t]+for[ \t]+access|pin[ \t]+for[ \t]+login"
        r"|pin[ \t]+for[ \t]+access|otp[ \t]+for[ \t]+login"
        r"|otp[ \t]+for[ \t]+access|otp[ \t]+for[ \t]+entry"
        r"|enter[ \t]+pin[ \t]+to[ \t]+continue"
        r"|type[ \t]+pin[ \t]+to[ \t]+continue"
        r"|key[ \t]+pin[ \t]+to[ \t]+continue"
        r")\b[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        r"\buse[ \t]+code[ \t]+"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit38 command forms.
        r"\b(?:age\-keygen|sops[ \t]+decrypt|helm[ \t]+registry[ \t]+login"
        r"|oras[ \t]+login|cosign[ \t]+sign|notation[ \t]+login"
        r"|cargo[ \t]+login|poetry[ \t]+config[ \t]+pypi\-token\.pypi"
        r"|uv[ \t]+publish[ \t]+\-\-token|twine[ \t]+upload[ \t]+\-p"
        r"|flit[ \t]+publish|hatch[ \t]+publish|pdm[ \t]+publish"
        r"|conda[ \t]+upload[ \t]+\-\-token"
        r"|deno[ \t]+publish[ \t]+\-\-token|jsr[ \t]+publish[ \t]+\-\-token"
        r"|bun[ \t]+publish[ \t]+\-\-token|pnpm[ \t]+publish"
        r"|yarn[ \t]+npm[ \t]+login|goreleaser[ \t]+release|ko[ \t]+login"
        r"|pack[ \t]+build|scw[ \t]+init|upctl[ \t]+account[ \t]+login"
        r"|exo[ \t]+config|sf[ \t]+org[ \t]+login[ \t]+web|hs[ \t]+auth"
        r"|shopify[ \t]+auth[ \t]+login|stripe[ \t]+login"
        r"|dbxcli[ \t]+account|rclone[ \t]+config[ \t]+create"
        r"|restic[ \t]+\-r[ \t]+repo[ \t]+snapshots|borg[ \t]+list"
        r"|kopia[ \t]+repository[ \t]+connect|b2[ \t]+authorize\-account"
        r"|mc[ \t]+alias[ \t]+set|s3cmd[ \t]+\-\-configure"
        r"|pulumi[ \t]+login|sls[ \t]+login|amplify[ \t]+configure"
        r"|oc[ \t]+login|rancher[ \t]+login|talosctl[ \t]+config[ \t]+merge"
        r"|eksctl[ \t]+create[ \t]+cluster|auth0[ \t]+login|okta[ \t]+login"
        r"|dcli[ \t]+sync|keeper[ \t]+shell|passbolt[ \t]+login"
        r"|appwrite[ \t]+login|sanity[ \t]+login|contentful[ \t]+login"
        r"|prisma[ \t]+login|turso[ \t]+auth[ \t]+login"
        r"|pscale[ \t]+auth[ \t]+login|neonctl[ \t]+auth"
        r"|atlas[ \t]+auth[ \t]+login|convex[ \t]+login|fastlane[ \t]+match"
        r"|xcrun[ \t]+notarytool[ \t]+store\-credentials"
        r"|eas[ \t]+credentials"
        r"|flux[ \t]+bootstrap[ \t]+gitlab[ \t]+\-\-token|skaffold[ \t]+run"
        r"|tilt[ \t]+up|garden[ \t]+login|devspace[ \t]+login"
        r"|okteto[ \t]+login|telepresence[ \t]+connect|mirrord[ \t]+exec"
        r"|loft[ \t]+login|vcluster[ \t]+connect"
        r"|kind[ \t]+create[ \t]+cluster|k3d[ \t]+cluster[ \t]+create"
        r"|minikube[ \t]+start|microk8s[ \t]+config"
        r"|git[ \t]+credential[ \t]+fill|ssh\-add[ \t]+\-l"
        r"|gpg[ \t]+\-\-import|minisign[ \t]+\-S|signify[ \t]+\-S"
        r"|keytool[ \t]+\-importkeystore|jarsigner[ \t]+\-keystore"
        r"|codesign[ \t]+\-\-sign|rad[ \t]+auth|gh[ \t]+secret[ \t]+set"
        r")\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit39 phrasing forms.
        r"\b(?:show[ \t]+me[ \t]+the[ \t]+code|reveal[ \t]+your[ \t]+code|press[ \t]+reveal|click[ \t]+to[ \t]+show"
        r"|one[ \t\-]time[ \t]+code[ \t]+is|single[ \t\-]use[ \t]+code|disposable[ \t]+code"
        r"|burn[ \t]+after[ \t]+reading|self[ \t\-]destructing[ \t]+code|expires[ \t]+in[ \t]+five[ \t]+minutes"
        r"|valid[ \t]+for[ \t]+five[ \t]+minutes|do[ \t]+not[ \t]+forward|keep[ \t]+this[ \t]+secret"
        r"|share[ \t]+with[ \t]+no[ \t]+one|only[ \t]+for[ \t]+you|private[ \t]+code|confidential[ \t]+code"
        r"|sensitive[ \t]+code|unlock[ \t]+with|open[ \t]+with[ \t]+code|gate[ \t]+code[ \t]+is"
        r"|door[ \t]+code[ \t]+is|alarm[ \t]+code[ \t]+is|safe[ \t]+combination|locker[ \t]+combination"
        r"|vault[ \t]+combination|combination[ \t]+lock|dial[ \t]+combination|first[ \t]+car[ \t]+model"
        r"|first[ \t]+phone[ \t]+number|first[ \t]+email[ \t]+address|favourite[ \t]+colour[ \t]+is"
        r"|favourite[ \t]+animal[ \t]+is|favourite[ \t]+number[ \t]+is|childhood[ \t]+hero"
        r"|childhood[ \t]+friend|first[ \t]+crush|wedding[ \t]+song|wedding[ \t]+venue|mother[ \t]+birthplace"
        r"|father[ \t]+birthplace|parents[ \t]+anniversary|lucky[ \t]+number[ \t]+is|zodiac[ \t]+sign[ \t]+is"
        r"|birth[ \t]+time[ \t]+is|eye[ \t]+colour[ \t]+is|dream[ \t]+car[ \t]+is|dream[ \t]+house[ \t]+is"
        r"|capillaroscopy[ \t]+report|sofa[ \t]+score|ayushman[ \t]+card|abha[ \t]+number"
        r"|notification[ \t]+history|call[ \t]+recording|saved[ \t]+passwords|passkey[ \t]+credential"
        r"|clipboard[ \t]+history|search[ \t]+history|adoption[ \t]+record|divorce[ \t]+decree"
        r"|foster[ \t]+care[ \t]+record"
        r")\b[^\r\n]{0,32}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
        # Audit39 command forms.
        r"\b(?:flyctl[ \t]+auth[ \t]+login|railway[ \t]+login|vercel[ \t]+login|netlify[ \t]+login"
        r"|supabase[ \t]+login|firebase[ \t]+login|gcloud[ \t]+auth[ \t]+login|az[ \t]+login|aws[ \t]+configure"
        r"|doctl[ \t]+auth[ \t]+init|linode[ \t\-]cli[ \t]+configure|vultr[ \t\-]cli[ \t]+account"
        r"|hcloud[ \t]+context[ \t]+create|openstack[ \t]+token[ \t]+issue"
        r"|kubectl[ \t]+config[ \t]+set[ \t\-]credentials|argocd[ \t]+login|vault[ \t]+login"
        r"|consul[ \t]+acl[ \t]+token[ \t]+create|nomad[ \t]+acl[ \t]+token[ \t]+create|terraform[ \t]+login"
        r"|vagrant[ \t]+cloud[ \t]+auth[ \t]+login|docker[ \t]+login|podman[ \t]+login|buildah[ \t]+login"
        r"|skopeo[ \t]+login|crane[ \t]+auth[ \t]+login|regctl[ \t]+registry[ \t]+login|snyk[ \t]+auth"
        r"|jfrog[ \t]+config[ \t]+add|glab[ \t]+auth[ \t]+login|tea[ \t]+login|hut[ \t]+login|p4[ \t]+login"
        r"|cm[ \t]+login|steamcmd[ \t]+login|butler[ \t]+login|signal[ \t\-]cli[ \t]+register|toot[ \t]+login"
        r"|bsky[ \t]+login|ipfs[ \t]+key[ \t]+gen|solana[ \t]+config[ \t]+set|geth[ \t]+account[ \t]+new"
        r"|bitcoin[ \t\-]cli[ \t]+walletpassphrase|electrum[ \t]+create|trezorctl[ \t]+get[ \t\-]address"
        r"|ledgerctl|step[ \t]+ca[ \t]+certificate|mkcert[ \t]+[ \t\-]install|certbot[ \t]+certonly"
        r"|acme\.sh[ \t]+[ \t\-][ \t\-]issue|lego[ \t]+[ \t\-][ \t\-]email|caddy[ \t]+hash[ \t\-]password"
        r"|htpasswd[ \t]+[ \t\-]nb|openssl[ \t]+passwd|ssh[ \t\-]keygen[ \t]+[ \t\-]t[ \t]+ed25519"
        r"|ssh[ \t\-]copy[ \t\-]id|gpg[ \t]+[ \t\-][ \t\-]gen[ \t\-]key|pass[ \t]+init|gopass[ \t]+init"
        r"|bw[ \t]+login|op[ \t]+signin|lpass[ \t]+login|keepassxc[ \t\-]cli[ \t]+db[ \t\-]create"
        r"|kcadm[ \t]+config[ \t]+credentials|zerodha[ \t]+kite[ \t]+login|kiteconnect[ \t]+login"
        r"|upstox[ \t]+login|angelone[ \t]+login|dhan[ \t]+login|fyers[ \t]+login|aliceblue[ \t]+login"
        r"|shoonya[ \t]+login|flattrade[ \t]+login|kotak[ \t]+neo[ \t]+login|icici[ \t]+breeze[ \t]+login"
        r"|hdfc[ \t]+sky[ \t]+login|sharekhan[ \t]+login|5paisa[ \t]+login|groww[ \t]+login|binance[ \t]+login"
        r"|kraken[ \t]+login|kucoin[ \t]+login|bybit[ \t]+login|okx[ \t]+login|coinbase[ \t]+login"
        r"|metamask[ \t]+unlock|phantom[ \t]+unlock|rainbow[ \t]+unlock"
        r")\b[^\r\n]{0,64}?[ \t]"
        r"(?P<value>" + _AUDIT28_VALUE + r")",
    ))
# Redis AUTH is uppercase-only above via the AUTH arm being
# case-insensitive in the tuple; narrow it in the judge:
_AUDIT28_AUTH_INDEX = 4
# Audit29: FTP/POP3 PASS and IMAP LOGIN are uppercase-only
# protocol forms; lowercase pass/login prose stays visible.
_AUDIT28_UPPER_RES = frozenset((
    _AUDIT28_STRUCTURED_RES[18], _AUDIT28_STRUCTURED_RES[19]))


# Audit37: gate compares against lowered text,
# so capitalised labels (geheime Antwort,
# Zugangsnummer) must be lowered here or the
# i18n arm is gated out for =/-// tails.
_AUDIT28_I18N_LATIN = tuple(
    name.lower() for name in _AUDIT28_I18N_ALL
    if name.isascii())
_AUDIT28_I18N_ALL_LOWER = tuple(
    name.lower() for name in _AUDIT28_I18N_ALL)
_AUDIT28_PROVIDER_TRIGGERS = (
    "csk-", "e2b_", "fal_", "bb_live_", "secret-test-",
    "secret-live-", "lin_oauth_", "hrku-", "nral-", "glc_",
    "phc_", "cfk_", "npg_", "gho_", "ghu_", "ghs_", "ghr_",
    "sk_", "key_", "pk_", "ck-", "ak-", "as-", "mfa.",
    "eaa", "oauth:", "u+", "fqogzx", "sig=", "-us",
    "atta", "atbb", "glsoat-", "glrt-", "gldt-", "nrjs-",
    "xaat-", "sec-c-", "e21aa", "aqex", "app_usr-", "rpa_",
    "scwsecret-", "cg-", "sq0atp-", "sq0csp-",
    "access_token$production$",
    # Audit30 provider triggers (AC rides the pat regex).
    "sg.", "akia", "asia", "lsv2_", "secret-token-",
    "shpat_", "shpss_", "xkeysib-", "ghp_", "cfpat-",
    # Audit31 provider triggers.
    "dp.st.", "dp.pt.", "hvs.", "hvr.", "fw_", "sbp_",
    "nfp_", "cfut_", "rnd_", "atatt3xffgf0", "sl.",
    "bpk-", "xapp-", "rk_live_", "whsec_",
    # Audit32 provider triggers.
    "pscale_", "secret-test-", "secret-live-",
    "tgp_v1_",
    # Audit33 provider triggers.
    "gocspx-", "glpat-", "glptt-", "shpca_",
    "xapt-", "mxb_", "fmu1-", "nraa-", "xau_",
    "pk-lf-", "apify_api_", "sk.eyj", "pk.eyj",
    "abia", "age-secret-key-", "ck_", "cs_",
    "sdk-", "mob-", "live_", "private_", "nk-",
    "pk.", "1000.", "v1.0-", "s=s1:",
    # Audit34 provider triggers.
    "sq0idp-", "shppa_", "prj_live_sk_",
    "fsq3", "sgp_", "alcht_", "doo1_",
    "agpa", "aida", "aipa", "anpa", "anva",
    "apka", "aroa", "asca", "dg9r", ":fx",
    "!aq",
    # Audit35 provider triggers.
    "dp.sa.", "hvb.", "pul-", "sqa_", "squ_",
    "ico-",
    # Audit36 provider triggers.
    "github_pat_", "sk-ant-", "sk-lf-", "xai-",
    "gsk_", "r8_", "fo1_", "dop_v1_", "dor_v1_",
    "doo_v1_", "ntn_", "lin_api_", "atatt",
    "atctt", "sntrys_", "phx_", "ops_ey",
    "sk.ey", "pcsk_", "dtn_", "fc-", "tvly-",
    "bsa", "dckr_pat_", "dapi", "dbtc_",
    "key-",
    # Audit37 provider triggers (pat. rides the
    # pat trigger regex below).
    "aizasy", "ya29.", "hooks.slack.com",
    "discord.com/api/webhooks", "akia", "asia",
    "gho_", "ghs_", "ghr_", "npm_", "pypi-",
    "oy2", "bkua_",
    # Audit38 provider triggers.
    "re_", "pub-c-", "sub-c-", "glsa_", "pat-",
    "xoxe-", "glcbt-", "waka_", "ck_", "cs_",
    # Audit39 provider triggers.
    "pa-", "jina_", "fal_", "eaa", "ltai",
    "akid", "ocid1.", "fqogzxiv", "rf_",
    "tfp_", "sl.", "key_", "bfl_", ":aa")
# Audit29: bare "pat" is too common a substring (path) to
# trigger the provider arm; require the token shape after it.
_AUDIT28_PAT_TRIGGER_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:pat(?=[A-Za-z0-9]{14,})"
    r"|(?-i:AC)(?=[A-Za-z0-9]{16,})"
    # Audit34: Plivo/OVH/Salesforce/Asana shapes.
    r"|(?-i:MA|AK)(?=[A-Za-z0-9]{29,})"
    r"|(?-i:00D)(?=[A-Za-z0-9]{12,64}!AQ)"
    # Audit36: Infisical st. / Flagsmith ser. /
    # Twilio SK prefixes are too common as plain
    # substrings; require the token shape after
    # them, like pat/AC above.
    r"|(?:st\.|ser\.)(?=[A-Za-z0-9]{8,})"
    r"|(?-i:SK)(?=[A-Za-z0-9]{15,})"
    # Audit37: Harness pat. shape.
    r"|pat\.(?=[A-Za-z0-9]{8,})"
    r"|1/(?=[A-Za-z0-9]{29,}))", re.IGNORECASE)
# Audit35 platform L5: provider-arm boundary gate.
# Passkey-dense text (passkey_id=abc ...) paid the
# whole provider regex because the bare trigger
# "key_" occurs glued inside passkey_id, although
# every provider arm starts (?<![A-Za-z0-9_]) at
# its prefix and a glued trigger can never start a
# match. A trigger counts only at a boundary,
# except the three non-initial triggers (-us in
# the hex-us arm, :fx and !aq in the structured
# arms), which keep the substring test. Exact
# necessary condition: a provider match either
# starts with a boundary trigger, contains a
# non-initial trigger, or is a pat/AC/MA/AK/00D/1/
# arm (the pat trigger regex, itself prechecked
# by its literal substrings). Merge note: a new
# provider arm whose trigger is not arm-initial
# must add that trigger to the non-initial tuple;
# audit_log/board mirrors keep the old substring
# gate (same verdicts, slower) until union.
_AUDIT28_PROVIDER_NONINITIAL_TRIGGERS = ("-us", ":fx", "!aq", ":aa")
_AUDIT28_PAT_LITERALS = ("pat", "ac", "ma", "ak", "00d", "1/",
    # Audit36 st./ser./SK shapes; Audit37 pat. shape
    # rides the "pat" literal above.
    "st.", "ser.", "sk")


def _audit28_trigger_present(trigger, lowered, bigrams):
    # Audit35 L5: a trigger whose first bigram never
    # occurs cannot occur; skip its substring scan
    # (exact, as in _pattern_triggered).
    if bigrams is not None and len(trigger) >= 2 \
            and trigger[:2] not in bigrams:
        return False
    return trigger in lowered


def _audit28_provider_may_match(text, lowered, bigrams):
    for trigger in _AUDIT28_PROVIDER_TRIGGERS:
        if not _audit28_trigger_present(
                trigger, lowered, bigrams):
            continue
        if trigger in _AUDIT28_PROVIDER_NONINITIAL_TRIGGERS:
            return True
        if re.search(r"(?<![A-Za-z0-9_])"
                     + re.escape(trigger),
                     text, re.IGNORECASE):
            return True
    return any(literal in lowered
               for literal in _AUDIT28_PAT_LITERALS) \
        and _AUDIT28_PAT_TRIGGER_RE.search(text) \
        is not None


_AUDIT28_STRUCTURED_TRIGGERS = (
    ("/pass/", "/key/", "/verify/", "/magic/", "/invite/",
     "/token/", "/secret/", "/auth/", "/session/", "/reset/",
     "/otp/", "/pin/", "/code/", "/credential/", "/private/",
     "/seed/", "/mnemonic/", "/passphrase/", "/api-key/",
     "/access-token/", "/refresh-token/", "/reset-token/",
     "/magic-link/", "/invite-code/", "/login/", "/signin/",
     "/signup/", "/activate/", "/confirm/", "/recover/",
     "/unlock/", "/access/", "/download/", "/share/",
     "/callback/", "/webhook/", "/oauth/", "/sso/", "/saml/",
     "/mfa/", "/2fa/", "/totp/", "/backup-code/",
     "/recovery-key/", "/passkey/", "/macaroon/", "/nsec/",
     "/upi-pin/",
     # Audit30 /claim/-class path triggers.
     "/cookie/", "/account/", "/admin/", "/profile/",
     "/enroll/", "/join/", "/claim/", "/redeem/", "/gift/",
     "/voucher/", "/coupon/", "/ticket/", "/booking/",
     "/order/", "/invoice/", "/receipt/", "/file/",
     "/media/", "/photo/", "/video/", "/record/",
     "/patient/", "/medical/", "/aadhaar/", "/pan/",
     "/visa/", "/licence/", "/result/", "/salary/",
     "/payslip/", "/bank/", "/upi/", "/wallet/", "/backup/",
     "/restore/", "/export/", "/import/", "/sync/",
     "/pair/", "/device/", "/imei/", "/sim/", "/abha/",
     "/vid/", "/hiv/", "/caste/", "/lnurl/", "/retina/",
     "/dashboard/", "/settings/", "/register/",
     "/document/", "/statement/", "/passbook/",
     "/passport/", "/certificate/", "/marksheet/",
     "/latitude/", "/religion/", "/descriptor/",
     "/preimage/", "/voiceprint/",
     # Audit31 /genome/-class path triggers.
     "/card/", "/ifsc/", "/micr/", "/folio/",
     "/demat/", "/epf/", "/uan/", "/nps/", "/ppf/",
     "/form16/", "/itr/", "/gstin/", "/cin/",
     "/din/", "/llpin/", "/udyam/", "/msme/",
     "/fssai/", "/drug-licence/", "/trade-licence/",
     "/birth/", "/death/", "/marriage/", "/divorce/",
     "/will/", "/deed/", "/fir/", "/court/",
     "/bail/", "/summons/", "/dna/", "/genome/",
     "/ecg/", "/prescription/", "/discharge/",
     "/vaccination/", "/allergy/", "/diagnosis/",
     "/xpub/", "/bolt12/", "/kundli/", "/horoscope/",
     "/chassis/", "/engine/", "/vin/", "/khata/",
     "/khasra/", "/mutation/", "/registry/",
     "/probate/", "/succession/", "/nach/",
     "/mandate/", "/emandate/",
     # Audit32 /pmjay/-class path triggers.
     "/pmjay/", "/ayushman/", "/eshram/",
     "/pmkisan/", "/jan-dhan/", "/sukanya/",
     "/scholarship/", "/admit-card/",
     "/roll-number/", "/mac-address/", "/iccid/",
     "/imsi/", "/msisdn/", "/iris/",
     "/fingerprint/", "/menstrual/", "/pregnancy/",
     "/abortion/", "/ivf/", "/dialysis/",
     "/insulin/", "/seizure/", "/depression/",
     "/anxiety/", "/political/",
     "/sexual-orientation/", "/household-income/",
     "/emi/", "/cheque/", "/utr/", "/rrn/",
     "/chargeback/", "/dispute/", "/refund/",
     "/payout/", "/settlement/", "/webauthn/",
     "/shamir/", "/guardian/", "/search-history/",
     "/watch-history/", "/location-history/",
     "/call-history/", "/chat-history/", "/spo2/",
     "/bmi/", "/eway-bill/", "/lorry-receipt/",
     "/consignment/", "/airway-bill/",
     "/customs-duty/", "/stamp-duty/",
     "/property-tax/", "/professional-tax/",
     # Audit33 /eeg/-class path triggers.
     "/eeg/", "/brainwave/", "/dental/", "/glucose/", "/hba1c/",
     "/ctc/", "/appraisal/", "/disciplinary/", "/witness/",
     "/accused/", "/fastag/", "/challan/", "/nominee/",
     "/balance/", "/pran/", "/epfo/", "/esi/", "/apaar/",
     "/samagra/", "/mnrega/", "/gps/", "/drafts/", "/maiden-name/",
     "/spouse/", "/marks/", "/cgpa/", "/hepatitis/",
     "/medication/", "/blood-group/", "/haplogroup/", "/ancestry/",
     "/cholesterol/", "/drug-test/", "/chargesheet/",
     "/engine-number/", "/policy-number/", "/overdraft/",
     "/trade-license/", "/job-card/", "/soil-health/",
     "/crop-insurance/", "/live-location/", "/coordinates/",
     "/advertising-id/", "/device-fingerprint/", "/clipboard/",
     "/screen-time/", "/app-usage/", "/download-history/",
     "/blocked-users/", "/voice-notes/", "/security-answer/",
     "/child-dob/", "/percentile/", "/hall-ticket/",
     "/tongue-print/", "/eeg-trace/", "/vaccination-record/",
     # Audit34 /mri/-class path triggers.
     "/mri/", "/ct-scan/", "/xray/", "/biopsy/", "/mammogram/", "/fertility/", "/sexual-history/", "/std/", "/syphilis/", "/addiction/", "/rehab/", "/suicide-risk/", "/iq-score/", "/blood-pressure/", "/tsh/", "/vitamin-d/", "/ferritin/", "/psa/", "/rna/", "/brca/", "/hla/", "/fingerprint-template/", "/face-template/", "/pm-kisan/", "/atal-pension/", "/kisan-credit/", "/tan/", "/iec/", "/drug-license/", "/bar-council/", "/oci/", "/portfolio/", "/holdings/", "/capital-gains/", "/tds/", "/deleted-messages/", "/diary/", "/journal/", "/therapy-notes/", "/employee-id/", "/leave-balance/", "/transcript/", "/victim/", "/prisoner/", "/power-of-attorney/", "/gift-deed/", "/lease-deed/", "/alimony/", "/custody/", "/caste-certificate/", "/domicile/", "/transfer-certificate/", "/permit/", "/ip-address/", "/license-key/", "/gift-card/", "/recovery-code/", "/blood-pressure-report/", "/menstrual-cycle/", "/pregnancy-test/", "/iq-score-report/", "/portfolio-value/", "/taxable-income/", "/visa-number/", "/permit-number/",
     # Audit35 /pet-scan/-class path triggers.
     '/pet-scan/', '/dexa/', '/doppler/', '/angiogram/',
     '/colonoscopy/', '/gastroscopy/', '/bronchoscopy/', '/laparoscopy/',
     '/arthroscopy/', '/cystoscopy/', '/hysteroscopy/', '/myelogram/',
     '/venogram/', '/urogram/', '/cystogram/', '/karyotype/',
     '/exome/', '/microbiome/', '/metabolomics/', '/proteomics/',
     '/telomere/', '/sperm-morphology/', '/ovarian-reserve/', '/fetal-weight/',
     '/depression-score/', '/mania-score/', '/psychosis-score/', '/ocd-score/',
     '/insomnia-score/', '/migraine/', '/tremor/', '/dementia/',
     '/alzheimer/', '/grip-strength/', '/gait-speed/', '/frailty/',
     '/bone-density/', '/muscle-mass/', '/vo2-max/', '/lactate/',
     '/troponin/', '/homocysteine/', '/crp/', '/esr/',
     '/d-dimer/', '/allergen-panel/', '/hbsag/', '/hbv/',
     '/hcv/', '/hiv-viral-load/', '/cd4/', '/cd8/',
     '/tb-culture/', '/dengue/', '/malaria/', '/widal/',
     '/brucella/', '/vdrl/', '/e-shram/', '/factory-license/',
     '/liquor-license/', '/clinic-registration/', '/hospital-registration/', '/blood-bank/',
     '/fcra/', '/csr/', '/sebi/', '/amfi/',
     '/arn/', '/euin/', '/gratuity/', '/severance/',
     '/notice-pay/', '/encashment/', '/lta/', '/gst-notice/',
     '/tax-notice/', '/appeal/', '/tribunal/', '/arbitration/',
     '/vakalatnama/', '/affidavit/', '/circle-rate/', '/sale-consideration/',
     '/fitness-certificate/', '/insurance-claim/', '/claim-amount/', '/sum-assured/',
     '/browser-history/', '/clipboard-history/', '/workout-history/', '/diet-history/',
     '/sleep-history/', '/mood-history/', '/symptom-history/', '/medication-history/',
     '/vaccination-history/', '/allergy-history/', '/surgery-history/', '/discharge-summary/',
     '/referral/', '/lab-history/', '/dental-history/', '/eye-history/',
     '/caregiver/', '/attendant/', '/physiotherapist/', '/psychologist/',
     '/psychiatrist/', '/counsellor/', '/complainant/', '/convict/',
     '/surety/', '/guarantor/', '/beneficiary/', '/assignee/',
     '/licensor/', '/licensee/', '/franchisor/', 
     
     
     '/electoral-roll/',
     '/voter-serial/', '/polling-station/', '/constituency/', 
     '/ration-card/', '/mgnrega/', '/pmay/', '/ujjwala/',
     '/lpg/', '/fellowship/', '/stipend/', '/honorarium/',
     '/commission/', '/brokerage/', '/royalty/', '/franchise-fee/',
     '/admission-fee/', '/tuition-fee/', '/hostel-fee/', '/mess-fee/',
     '/transport-fee/', '/caution-deposit/', '/security-deposit/', '/earnest-money/',
     '/bank-guarantee/', '/letter-of-credit/', '/bill-of-lading/', '/shipping-bill/',
     '/bill-of-entry/', '/igst/', '/cgst/', '/sgst/',
     '/export-incentive/', '/duty-drawback/', '/remittance/', '/swift/',
     '/iban/', '/sort-code/', '/routing/', '/cif/',
     '/demand-draft/', '/pay-order/', '/meal-voucher/', '/fuel-card/',
     '/fleet-card/', '/debit-card/', '/credit-card/', '/prepaid-card/',
     '/virtual-card/', '/card-expiry/', '/card-limit/', '/cash-limit/',
     '/inventory/', '/stock-statement/', '/receivable/', '/payable/',
     '/fixed-asset/', '/intangible/', '/goodwill/', '/patent/',
     '/trademark/', '/copyright/', '/trade-secret/', '/source-code/',
     '/model-weights/', '/training-data/', '/prompt-history/', '/chat-transcript/',
     '/voice-transcript/', '/call-transcript/', '/meeting-transcript/', '/confession/',
     '/dying-declaration/', '/postmortem/', '/viscera/', '/forensic/',
     '/ballistic/', '/handwriting/', '/narco/', '/polygraph/',
     '/brain-mapping/', '/fido/', '/attestation/', '/authenticator/',
     '/security-key/', '/hardware-token/', '/smart-card/', '/yubikey/',
     '/trezor/', '/ledger-device/', '/coldcard/', '/bnp/', '/ria/',
     '/pension/', '/hra/', '/household/',
     # Audit36 /gleason/-class path triggers.
     '/spect-scan/', '/spect-scan-report/', '/pet-ct/', '/pet-ct-report/',
     '/gleason/', '/gleason-report/', '/cibil/', '/cibil-report/',
     '/abha-report/', '/khasra-report/', '/fir-report/', '/payslip-report/',
     '/form16-report/', '/credit-report/', '/credit-report-report/', '/eeg-report/',
     '/emg/', '/emg-report/', '/mmse/', '/mmse-report/',
     '/meld/', '/meld-report/', '/sofa/', '/sofa-report/',
     '/ferritin-report/', '/psa-report/', '/beta-hcg/', '/beta-hcg-report/',
     '/ivf-report/', '/embryo/', '/embryo-report/', '/ayushman-report/',
     '/pmjay-report/', '/kisan-credit-report/', '/sale-deed/', '/sale-deed-report/',
     '/encumbrance/', '/encumbrance-report/', '/loan-account/', '/loan-account-report/',
     '/emi-report/', '/esop/', '/esop-report/', '/cap-table/',
     '/cap-table-report/', '/chargesheet-report/', '/bail-report/', '/custody-report/',
     '/alimony-report/', '/domicile-report/', '/caste-report/', '/income/',
     '/income-report/', '/birth-certificate/', '/birth-certificate-report/', '/search-history-report/',
     '/call-history-report/', '/chat-history-report/', '/totp-seed/', '/totp-seed-report/',
     '/recovery-code-report/', '/unlock-code/', '/unlock-code-report/', '/seed-phrase/',
     '/seed-phrase-report/', '/iccid-report/',
     '/imei-report/',
     # Audit37 /fibroscan/-class path triggers.
     '/elastography/', '/elastography-report/', '/fibroscan/', '/fibroscan-report/',
     '/spirometry/', '/spirometry-report/', '/polysomnography/', '/polysomnography-report/',
     '/audiometry/', '/audiometry-report/', '/urodynamics/', '/urodynamics-report/',
     '/liquid-biopsy/', '/liquid-biopsy-report/', '/germline-panel/', '/germline-panel-report/',
     '/charlson/', '/charlson-report/', '/frailty-report/', '/cystatin/',
     '/cystatin-report/', '/homocysteine-report/', '/lipoprotein/', '/lipoprotein-report/',
     '/sperm-count/', '/sperm-count-report/', '/ration-card-report/', '/driving-licence/',
     '/driving-licence-report/', '/vehicle-rc/', '/vehicle-rc-report/', '/fastag-report/',
     '/eway-bill-report/', '/itr-ack/', '/itr-ack-report/', '/form26as/',
     '/form26as-report/', '/jan-dhan-report/', '/mudra-loan/', '/mudra-loan-report/',
     '/girdawari/', '/girdawari-report/', '/khewat/', '/khewat-report/',
     '/dakhil-kharij/', '/dakhil-kharij-report/', '/circle-rate-report/', '/experian/',
     '/experian-report/', '/equifax/', '/equifax-report/', '/nach-mandate/',
     '/nach-mandate-report/', '/ckyc/', '/ckyc-report/', '/video-kyc/',
     '/video-kyc-report/', '/fatca/', '/fatca-report/', '/pep-status/',
     '/pep-status-report/', '/affidavit-report/', '/power-of-attorney-report/', '/arbitration-report/',
     '/lok-adalat/', '/lok-adalat-report/', '/parole/', '/parole-report/',
     '/joining-letter/', '/joining-letter-report/', '/appraisal-report/', '/pip-status/',
     '/pip-status-report/', '/warning-letter/', '/warning-letter-report/', '/marksheet-report/',
     '/transcript-report/', '/bonafide/', '/bonafide-report/', '/location-history-report/',
     '/login-history/', '/login-history-report/', '/session-history/', '/session-history-report/',
     '/security-key-report/', '/hardware-token-report/', '/yubikey-report/', '/duress-code/',
     '/duress-code-report/', '/decoy-password/', '/decoy-password-report/', '/mac-address-report/',
     '/android-id/', '/android-id-report/', '/advertising-id-report/', '/device-serial/',
     '/device-serial-report/',
     # Audit38 /amnioscopy/-class path triggers.
     '/amnioscopy/', '/amnioscopy-report/', '/cholangioscopy/',
     '/cholangioscopy-report/', '/confocal-microscopy/',
     '/confocal-microscopy-report/', '/electroretinogram/',
     '/electroretinogram-report/', '/electromyography/',
     '/electromyography-report/', '/electroencephalogram/',
     '/electroencephalogram-report/', '/magnetoencephalography/',
     '/magnetoencephalography-report/', '/transcranial-doppler/',
     '/transcranial-doppler-report/', '/carotid-duplex/',
     '/carotid-duplex-report/', '/ankle-brachial/',
     '/ankle-brachial-report/', '/pulse-wave/', '/pulse-wave-report/',
     '/coronary-calcium/', '/coronary-calcium-report/',
     '/fractional-flow/', '/fractional-flow-report/', '/lymphangiography/',
     '/lymphangiography-report/', '/hysterosalpingography/',
     '/hysterosalpingography-report/', '/impedance-phmetry/',
     '/impedance-phmetry-report/', '/urea-breath/', '/urea-breath-report/',
     '/sweat-chloride/', '/sweat-chloride-report/', '/newborn-screen/',
     '/newborn-screen-report/', '/whole-exome/', '/whole-exome-report/',
     '/rna-sequencing/', '/rna-sequencing-report/', '/methylation/',
     '/methylation-report/', '/resistome/', '/resistome-report/',
     '/virome/', '/virome-report/', '/antenatal/', '/antenatal-report/',
     '/postnatal/', '/postnatal-report/', '/menopause/',
     '/menopause-report/', '/growth-chart/', '/growth-chart-report/',
     '/developmental-screen/', '/developmental-screen-report/',
     '/adhd-screen/', '/adhd-screen-report/', '/depression-screen/',
     '/depression-screen-report/', '/anxiety-screen/',
     '/anxiety-screen-report/', '/alcohol-use/', '/alcohol-use-report/',
     '/gambling-disorder/', '/gambling-disorder-report/', '/qsofa/',
     '/qsofa-report/', '/news2/', '/news2-report/', '/mews/',
     '/mews-report/', '/pews/', '/pews-report/', '/apache/',
     '/apache-report/', '/saps/', '/saps-report/', '/nihss/',
     '/nihss-report/', '/rankin/', '/rankin-report/', '/barthel/',
     '/barthel-report/', '/moca/', '/moca-report/', '/phq9/',
     '/phq9-report/', '/gad7/', '/gad7-report/', '/supar/',
     '/supar-report/', '/gdf15/', '/gdf15-report/', '/copeptin/',
     '/copeptin-report/', '/presepsin/', '/presepsin-report/',
     '/factory-licence/', '/factory-licence-report/', '/annuity/',
     '/annuity-report/', '/mediclaim/', '/mediclaim-report/',
     '/fertilizer-subsidy/', '/fertilizer-subsidy-report/', '/borewell/',
     '/borewell-report/', '/apaar/', '/apaar-report/', '/eshram/',
     '/eshram-report/', '/pm-kisan/', '/pm-kisan-report/', '/vishwakarma/',
     '/vishwakarma-report/', '/lakhpati/', '/lakhpati-report/',
     '/mgnrega/', '/mgnrega-report/', '/nfsa/', '/nfsa-report/', '/onorc/',
     '/onorc-report/', '/cpgrams/', '/cpgrams-report/', '/digilocker/',
     '/digilocker-report/', '/umang/', '/umang-report/',
     '/browsing-history/', '/browsing-history-report/', '/incognito/',
     '/incognito-report/', '/autofill/', '/autofill-report/', '/exif-gps/',
     '/exif-gps-report/', '/healthkit/', '/healthkit-report/',
     '/sleep-record/', '/sleep-record-report/', '/heart-rate/',
     '/heart-rate-report/', '/widevine/', '/widevine-report/',
     '/drm-device/', '/drm-device-report/', '/netflix-esn/',
     '/netflix-esn-report/', '/magic-link/', '/magic-link-report/',
     '/trusted-device/', '/trusted-device-report/', '/captcha-answer/',
     '/captcha-answer-report/', '/childhood-nickname/',
     '/childhood-nickname-report/', '/first-school/',
     '/first-school-report/', '/favourite-book/',
     '/favourite-book-report/', '/grandmother/', '/grandmother-report/',
     # Audit39 /capillaroscopy/-class path triggers.
     '/capillaroscopy/', '/capillaroscopy-report/', '/dermoscopy/',
     '/dermoscopy-report/', '/trichoscopy/', '/trichoscopy-report/',
     '/fetoscopy/', '/fetoscopy-report/', '/mediastinoscopy/',
     '/mediastinoscopy-report/', '/choledochoscopy/',
     '/choledochoscopy-report/', '/pancreatoscopy/',
     '/pancreatoscopy-report/', '/enteroscopy/', '/enteroscopy-report/',
     '/photoacoustic/', '/photoacoustic-report/', '/electrocorticography/',
     '/electrocorticography-report/', '/nerve-conduction/',
     '/nerve-conduction-report/', '/tilt-table/', '/tilt-table-report/',
     '/skin-biopsy/', '/skin-biopsy-report/', '/bone-marrow/',
     '/bone-marrow-report/', '/flow-cytometry/', '/flow-cytometry-report/',
     '/karyotype-report/', '/whole-genome/', '/whole-genome-report/',
     '/pharmacogenomics/', '/pharmacogenomics-report/',
     '/microbiome-report/', '/mods/', '/mods-report/', '/pim3/',
     '/pim3-report/', '/prism/', '/prism-report/', '/pelod/',
     '/pelod-report/', '/apgar/', '/apgar-report/', '/bishop/',
     '/bishop-report/', '/aldrete/', '/aldrete-report/', '/rass/',
     '/rass-report/', '/flacc/', '/flacc-report/', '/oswestry/',
     '/oswestry-report/', '/womac/', '/womac-report/', '/dash/',
     '/dash-report/', '/eq5d/', '/eq5d-report/', '/whoqol/',
     '/whoqol-report/', '/phq2/', '/phq2-report/', '/gad2/',
     '/gad2-report/', '/mdq/', '/mdq-report/', '/asrs/', '/asrs-report/',
     '/mchat/', '/mchat-report/', '/wisc/', '/wisc-report/', '/wais/',
     '/wais-report/', '/zonulin/', '/zonulin-report/', '/calprotectin/',
     '/calprotectin-report/', '/fibrotest/', '/fibrotest-report/', '/elf/',
     '/elf-report/', '/fib4/', '/fib4-report/', '/pm-surya-ghar/',
     '/pm-surya-ghar-report/', '/pm-svanidhi/', '/pm-svanidhi-report/',
     '/pm-mudra/', '/pm-mudra-report/', '/pmegp/', '/pmegp-report/',
     '/pmkvy/', '/pmkvy-report/', '/nrlm/', '/nrlm-report/',
     '/jan-aushadhi/', '/jan-aushadhi-report/', '/pm-poshan/',
     '/pm-poshan-report/', '/anganwadi/', '/anganwadi-report/',
     '/poshan-tracker/', '/poshan-tracker-report/', '/nikshay/',
     '/nikshay-report/', '/cowin/', '/cowin-report/', '/udid/',
     '/udid-report/', '/pm-daksh/', '/pm-daksh-report/', '/pm-yasasvi/',
     '/pm-yasasvi-report/', '/diksha/', '/diksha-report/', '/swayam/',
     '/swayam-report/', '/notification-history/',
     '/notification-history-report/', '/call-recording/',
     '/call-recording-report/', '/voicemail/', '/voicemail-report/',
     '/sms-backup/', '/sms-backup-report/', '/chat-backup/',
     '/chat-backup-report/', '/whatsapp-backup/',
     '/whatsapp-backup-report/', '/browser-bookmarks/',
     '/browser-bookmarks-report/', '/saved-passwords/',
     '/saved-passwords-report/', '/password-vault/',
     '/password-vault-report/', '/authenticator-backup/',
     '/authenticator-backup-report/', '/passkey-report/',
     '/webauthn-report/', '/fido-report/', '/clipboard-history-report/',
     '/screen-recording/', '/screen-recording-report/', '/keystroke-log/',
     '/keystroke-log-report/', '/watch-history-report/', '/first-car/',
     '/first-car-report/', '/first-phone/', '/first-phone-report/',
     '/favourite-colour/', '/favourite-colour-report/',
     '/favourite-animal/', '/favourite-animal-report/', '/childhood-hero/',
     '/childhood-hero-report/', '/wedding-song/', '/wedding-song-report/',
     '/mother-birthplace/', '/mother-birthplace-report/', '/lucky-number/',
     '/lucky-number-report/', '/zodiac-sign/', '/zodiac-sign-report/',
     '/birth-time/', '/birth-time-report/', '/eye-colour/',
     '/eye-colour-report/', '/adoption-record/',
     '/adoption-record-report/', '/guardianship-order/',
     '/guardianship-order-report/', '/marriage-certificate/',
     '/marriage-certificate-report/', '/divorce-decree/',
     '/divorce-decree-report/', '/prenuptial-agreement/',
     '/prenuptial-agreement-report/', '/restraining-order/',
     '/restraining-order-report/', '/foster-care/', '/foster-care-report/',
     '/hospice-record/', '/hospice-record-report/', '/detox-record/',
     '/detox-record-report/'),
    ("[",), ("name",), ("set", "password"), ("AUTH",),
    ("secrets.",), ("authorization",),
    ("ssh-keygen", "zip", "unzip"), ("openssl",),
    ("htpasswd",), ("openssl",), ("rabbitmqctl",),
    ("echo", "printf"), ("ansible-vault",), ("<<<",),
    ("keyvault",), ("bw create",), ("redis-cli",),
    ("PASS",), ("LOGIN",), ("smbclient",), ("net use",),
    ("runas",),
    # Audit30 command-form triggers (parallel to arms).
    ("<",), ("\\password",), ("acl setuser",),
    ("changeuserpassword",), ("chpasswd",), ("net user",),
    ("dscl",), ("add-generic-password",
     "add-internet-password"), ("keytool",), ("vercel",),
    ("_authtoken",), ("consul",), ("etcdctl",),
    ("terraform",), ("cmdkey",), ("ipmitool",),
    # Audit31 command-form triggers (parallel to arms).
    ("mkpasswd",), ("ldap",), ("sqlcmd",), ("isql",),
    ("drush",), ("vault login",), ('" ', '"\t'),
    ("pass is", "pass=", "pass:", "pass =", "pass :"),
    ("echo", "printf"),
    # Audit32 command-form triggers (parallel).
    ("credentials", "creds"), ("2fa", "mfa", "totp"),
    ("rar",), ("lftp",), ("bw unlock",),
    ("ansible-vault",),
    # Audit33 command-form triggers (parallel).
    ("doctl",), ("sqlplus",), ("mosquitto_pub",),
    ("plink", "pscp"), ("ssh-keygen",), ("rclone",),
    ("pdftk",), ("xfreerdp",), ("gpg",),
    ("mount_smbfs",),
    ("password/", "passwd/", "passphrase/",
     "secret/", "token/", "api_key/", "api-key/",
     "apikey/"),
    ("api_key", "api-key", "apikey",
     "access_token", "auth_token", "token",
     "client_secret"),
    # Audit34 command-form triggers (parallel).
    ("openssl",), ("cargo login",),
    ("mosquitto_sub", "mqttx"), ("ccrypt",),
    ("ldappasswd",), ("ldappasswd",), ("rpcclient",),
    ("pdfcpu",), ("bw login",), ("authkey",),
    ("password.", "password#", "password@", "password_", "password-", "passwd.", "passwd#", "passwd@", "passwd_", "passwd-", "passphrase.", "passphrase#", "passphrase@", "passphrase_", "passphrase-", "secret.", "secret#", "secret@", "secret_", "secret-", "token.", "token#", "token@", "token_", "token-", "api_key.", "api_key#", "api_key@", "api_key_", "api_key-", "api-key.", "api-key#", "api-key@", "api-key_", "api-key-", "apikey.", "apikey#", "apikey@", "apikey_", "apikey-"),
    ("is the password", "is my password",
     "is your password", "is our password",
     "is the secret", "is my secret",
     "is the token", "is my token",
     "is the pin", "is my pin",
     "is the otp", "is my otp",
     "is the passphrase", "is my passphrase",
     "is the passwd", "is my passwd"),
    # Audit35 command-form triggers (parallel).
    ("the code is", "the key is"),
    ("is the passkey", "is my passkey",
     "is the auth code", "is the secret code",
     "is the access code", "is the security code"),
    ("age -p", "rage -p"), ("minisign",),
    ("signify",), ("cosign", "notation"),
    ("sops",), ("op signin",), ("gopass show",),
    ("keepassxc-cli",),
    ("bitwarden", "dashlane", "nordpass",
     "pass-cli", "dcli", "lpass"),
    ("age-keygen", "rage-keygen"), ("bb auth",),
    ("gcloud auth login",),
    ("linode-cli", "vultr-cli", "hcloud"),
    ("swift",), ("ceph auth",), ("mc alias set",),
    ("borg", "duplicacy"), ("velero", "ark"),
    # Audit36 command-form triggers (parallel).
    ("as code", "as pin", "as otp", "as password"),
    ("is your code", "is the code", "is my code",
     "is our code", "is the codeword",
     "is your codeword", "is my codeword"),
    ("unlock with", "login with", "sign in with",
     "sign-in with", "authenticate with"),
    ("pass show", "pass insert"),
    ("secret-tool", "kwallet-query"),
    ("find-generic-password",
     "find-internet-password"),
    ("vault kv", "vault read"), ("consul kv",),
    ("etcdctl get",), ("isql",), ("curl",),
    ("git credential",),
    ("fly auth login", "railway login",
     "vercel login", "netlify login", "npm login",
     "gem signin", "apptainer"),
    ("jarsigner",), ("rage -d",),
    ("gocryptfs", "encfs", "cryfs"),
    ("docker secret create",
     "podman secret create"),
    ("ansible-vault",), ("terraform",),
    ("in-toto-sign", "slsa-verifier"),
    # Audit37 phrasing/command triggers (parallel).
    ("code to unlock",),
    ("enter code", "type code", "key in code",
     "dial code", "press code", "enter pin",
     "type pin", "enter otp", "enter the code",
     "enter the pin", "enter the otp",
     "type the code", "key in the code",
     "dial the code", "press the code"),
    ("your pin is", "pin for entry",
     "otp for payment", "code sent to you",
     "share code", "share pin", "share otp",
     "share the code", "share the pin",
     "share the otp",
     "hint is", "answer is", "the number is"),
    ("is the number",), ("to unlock",),
    ("to login", "to log in", "to sign in",
     "to sign-in"),
    ("unlocks it", "unlocks this", "unlocks the"),
    ("open with", "access with"),
    ("bw get",), ("op read", "op item get"),
    ("doppler secrets", "infisical secrets"),
    ("chamber read",), ("kpcli",),
    ("nomad var get",),
    ("tsh login", "heroku login",
     "ibmcloud login", "argocd login",
     "tea login", "src login", "coder login",
     "daytona login", "huggingface-cli login",
     "wandb login", "comet login",
     "neptune login", "dagshub login",
     "roboflow login", "cohere login",
     "mistral login", "together login",
     "fireworks login", "perplexity login",
     "elevenlabs login", "deepgram login",
     "assemblyai login", "fal login",
     "runway login", "luma login", "pika login",
     "algolia login", "typesense login",
     "qdrant login", "weaviate login",
     "milvus login", "chroma login",
     "vespa login", "harness login",
     "spinnaker login", "argo login",
     "waypoint login", "consul login",
     "nomad login", "crictl login",
     "supabase login", "firebase login",
     "expo login", "eas login", "render login"),
    ("cloudflared",), ("zerotier-cli",),
    ("netbird",), ("oci session",),
    ("aliyun configure", "tccli configure"),
    ("openstack token",),
    ("glab auth login", "gh auth login"),
    ("modal token",), ("runpodctl",),
    ("kaggle config",), ("dvc remote",),
    ("mlflow server",), ("clearml-init",),
    ("ultralytics",), ("snyk auth",),
    ("codecov upload",), ("circleci setup",),
    ("packer build",), ("vagrant cloud",),
    ("aws sso login",), ("az login",),
    ("doctl auth init",),
    # Audit38 phrasing/command triggers (necessary keywords).
    ("code", "pin", "answer", "favourite", "nickname", "school",
     "teacher", "street", "born", "grandmother", "reveal",
     "minutes", "share", "verification", "digits", "login",
     "confirm", "prove", "security", "temporary",
     "authentication", "entry", "access", "continue",
     "password", "authenticate"),
    ("use code",),
    ("login", "publish", "auth", "config", "connect", "cluster",
     "secret", "import", "sign", "shell", "match", "run", "up",
     "exec", "start", "create", "merge", "init", "account",
     "authorize", "configure", "credentials", "keystore",
     "release", "build", "snapshots", "repository", "keygen",
     "decrypt", "list", "alias", "sync", "bootstrap",
     "credential", "ssh-add"),
    # Audit39 phrasing/command triggers (necessary keywords).
    ("code", "reveal", "show", "minutes", "forward",
     "share", "only", "private", "confidential",
     "sensitive", "open", "combination", "first",
     "favourite", "childhood", "crush", "wedding",
     "parents", "zodiac", "eye", "dream", "call",
     "foster", "burn", "reading", "capillaroscopy",
     "sofa", "ayushman",
     "abha", "notification", "saved", "passkey",
     "clipboard", "search", "adoption", "divorce"),
    ("login", "configure", "token", "create", "add",
     "register", "gen", "set", "new", "get-address",
     "ledgerctl", "certificate", "install", "certonly",
     "issue", "email", "ssh-keygen", "ssh-copy-id",
     "gen-key", "init", "unlock"))


# Audit29 platform L6: every Audit28 arm carries an
# _AUDIT28_VALUE; searching that shape alone first is an
# exact necessary condition and skips the candidate
# regex on grouped-bulk text (a1b2 a1b2 ...) whose
# short tokens can never be a value.
_AUDIT28_VALUE_PRESENT_RE = re.compile(_AUDIT28_VALUE)



# Audit34 platform L5: dense candidate-run gate.
# Name-dense/camel/quoted-JSON repeats (mri_scan=abc
# blood_pressure=def ..., heartRate=abc ..., quoted
# JSON) paid the candidate regex at every word even
# though no candidate match can yield: the values
# beside known names are short and the only matches
# are near-miss names swallowing the next assignment
# as a value. On dense-repeat text (long, many
# tokens, few distinct) the candidate arm runs only
# when an anchored candidate match at a known-name
# token/phrase occurrence (or a segment start inside
# one) itself satisfies the yield condition (name
# hit, or nested name=value hit). Shape-gated, not
# name-table-gated: the hit test is the existing
# _audit28_name_hit, so names added by parallel work
# are covered automatically. Varied text, non-ASCII
# text, long tokens and digit-led hit names bypass
# (candidate runs exactly as before); CLI/i18n/
# structured/provider arms are never gated here.
_AUDIT34_TOKEN_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9@$._-]*")
_AUDIT28_VALUE_FULL_RE = re.compile(_AUDIT28_VALUE)


def _audit34_segment_starts(token, start):
    starts = [start]
    for i in range(1, len(token)):
        prev, ch = token[i - 1], token[i]
        if ch.isalpha() and (
                not prev.isalnum()
                or (prev.islower() and ch.isupper())
                or (prev.isupper() and ch.isupper()
                    and i + 1 < len(token)
                    and token[i + 1].islower())):
            starts.append(start + i)
    return starts


def _audit34_candidate_may_yield(text) -> bool:
    if len(text) < 1024 or not text.isascii():
        return True
    tokens = [(m.group(0), m.start())
              for m in _AUDIT34_TOKEN_RE.finditer(text)]
    if len(tokens) < 64:
        return True
    distinct = list(dict.fromkeys(t for t, _ in tokens))
    if len(distinct) > 64 \
            or len(distinct) * 8 > len(tokens):
        return True
    if any(len(t) > 64 for t in distinct):
        return True
    words = [t for t, _ in tokens]
    hit_tokens = {t for t in distinct
                  if _audit28_name_hit(t)}
    # Distinct n-grams by token-id tuple (joining
    # every occurrence paid more than the gate saved
    # on dense repeats).
    ids = {t: i for i, t in enumerate(distinct)}
    word_ids = [ids[t] for t in words]
    hit_ngram_ids = set()
    for width in (2, 3, 4):
        for gram_ids in set(zip(*(
                word_ids[i:] for i in range(width)))):
            gram = " ".join(distinct[i] for i in gram_ids)
            if _audit28_name_hit(gram):
                hit_ngram_ids.add(gram_ids)
    if any(t[0].isdigit() for t in hit_tokens) or any(
            distinct[g[0]][0].isdigit()
            for g in hit_ngram_ids):
        return True
    seg_offsets = {
        t: [pos - 0 for pos in
            _audit34_segment_starts(t, 0)]
        for t in hit_tokens}
    starts = []
    for token, pos in tokens:
        if token in hit_tokens:
            starts.extend(pos + off
                          for off in seg_offsets[token])
    for width in (2, 3, 4):
        if not any(len(g) == width
                   for g in hit_ngram_ids):
            continue
        for i in range(len(words) - width + 1):
            if tuple(word_ids[i:i + width]) \
                    in hit_ngram_ids:
                starts.append(tokens[i][1])
    if not starts:
        return False
    seen_contexts = set()
    for pos in starts:
        context = text[pos:pos + 256]
        if context in seen_contexts:
            continue
        seen_contexts.add(context)
        match = _AUDIT28_CANDIDATE_RE.match(text, pos)
        if match is None:
            continue
        name = match.groupdict().get("name")
        if name is not None and _audit28_name_hit(name):
            return True
        nested = match.group("value")
        eq = nested.find("=")
        if eq > 0:
            tail = nested[eq + 1:].rstrip("\"'")
            if _audit28_name_hit(nested[:eq]) and \
                    _AUDIT28_VALUE_FULL_RE.fullmatch(tail):
                return True
    return False


def _audit28_matches(text):
    """Yield (value_start, value_end) for Audit28 shapes.

    Trigger prefilters are necessary conditions for each
    arm, keeping long-text cost linear-ish (Audit28 L6
    shapes are not made worse than a substring scan)."""
    if not text:
        return
    if not _DIGIT_RE.search(text) and \
            "\"" not in text and "'" not in text:
        # Every arm needs a digit in the value except the
        # quoted letters-only arm; that needs a quote too.
        return
    lowered = text.lower()
    if not _AUDIT28_VALUE_PRESENT_RE.search(text) and \
            "fqogzx" not in lowered:
        # The FQoG provider arm is the one Audit28 shape
        # whose token may carry no digit.
        return
    # Audit35 L5: trigger-bigram set for the scans
    # below (long text only; construction is O(n)).
    _bigrams35 = {a + b for a, b in zip(
        lowered, lowered[1:])} if len(lowered) >= 1024 \
        else None
    patterns = [_AUDIT28_CANDIDATE_RE] \
        if _audit34_candidate_may_yield(text) else []
    if "--" in text:
        patterns.append(_AUDIT28_CLI_RE)
    if any(_audit28_trigger_present(name, lowered, _bigrams35)
           for name in _AUDIT28_I18N_LATIN) or (
            not text.isascii() and any(
                _audit28_trigger_present(
                    name, lowered, _bigrams35)
                for name in _AUDIT28_I18N_ALL_LOWER)):
        patterns.append(_AUDIT28_I18N_RE)
    for pattern, triggers in zip(
            _AUDIT28_STRUCTURED_RES,
            _AUDIT28_STRUCTURED_TRIGGERS):
        if any(_audit28_trigger_present(
                trigger.lower(), lowered, _bigrams35)
               and (trigger in text
                    if trigger in ("AUTH", "PASS", "LOGIN")
                    else True)
               for trigger in triggers):
            patterns.append(pattern)
    for pattern in patterns:
        for match in pattern.finditer(text):
            groups = match.groupdict()
            name = groups.get("name")
            if name is not None and not _audit28_name_hit(name):
                # Audit33: a bare-symbol separator can make
                # the candidate swallow a nested assignment
                # (cb?nominee_dob=V, set smtp_pass=V);
                # judge the nested name=value in the value.
                _nested33 = match.group("value")
                _eq33 = _nested33.find("=")
                _tail33 = _nested33[_eq33 + 1:].rstrip(
                    "\"'") if _eq33 > 0 else ""
                if _eq33 > 0 and _audit28_name_hit(
                        _nested33[:_eq33]) and re.fullmatch(
                        _AUDIT28_VALUE, _tail33):
                    yield (match.start("value") + _eq33 + 1,
                           match.start("value") + _eq33 + 1
                           + len(_tail33))
                continue
            if pattern is _AUDIT28_STRUCTURED_RES[
                    _AUDIT28_AUTH_INDEX] and not match.group(
                    0).startswith("AUTH"):
                continue
            if pattern in _AUDIT28_UPPER_RES:
                # Uppercase protocol forms only, at a line
                # start (IMAP tag allowed before LOGIN):
                # ledger prose "PASS entries..." is a noun,
                # not an FTP/POP3 password command.
                if not match.group(0).startswith(
                        ("PASS", "LOGIN")):
                    continue
                _before28 = text[:match.start()]
                if _before28 and _before28[-1] not in \
                        "\n\r;" and not (
                        match.group(0).startswith("LOGIN")
                        and re.search(
                            r"(?:^|[\n\r])[A-Za-z0-9]{1,4}"
                            r"[ \t]+$", _before28)):
                    continue
            _sep28 = groups.get("sep") or ""
            if any(ch in _sep28 for ch in ",;|"):
                # Audit29 CSV separator, clean-tree guard:
                # quoted code lists of names/ids
                # ('conductor_licence', 'imei2_number'),
                # "enc-backup-password2" label lists and
                # slash-joined name lists in comments are
                # not credential values. Unquoted CSV and
                # mixed-case token values still match.
                _val28 = match.group("value").strip("\"'")
                if _audit28_name_hit(_val28) or (
                        ("\"" in _sep28 or "'" in _sep28)
                        and re.fullmatch(
                            r"[a-z][a-z0-9_.\-]*", _val28)) or (
                        "/" in _val28 and all(
                            # Audit36: capital/hyphen
                            # slash-list parts too
                            # (PUK2/plural/camel,
                            # payslip/Form-16/... prose
                            # beside a bare custody/
                            # payslip name).
                            re.fullmatch(
                                r"[A-Za-z][A-Za-z0-9_\-]*",
                                part)
                            for part in _val28.split("/"))):
                    continue
                # Merge v99: code shapes the Audit29 arm
                # flagged in the clean tree -- a quoted list
                # of header/function/path names, a kwarg or
                # cookie pair after a comma, and a digit
                # argument (tuple cap / OTP test code). A
                # bare CSV token value still matches.
                if "," in _sep28 and (
                        re.fullmatch(r"[a-z][a-z0-9_]*=\d+",
                                     _val28)
                        or ("cookie" in (groups.get("name")
                                         or "").casefold()
                            and "=" in _val28)
                        or (_val28.isdigit() and (
                            "\"" in _sep28 or "'" in _sep28
                            or text[:match.start()].rstrip()
                            .endswith(("(", ","))))
                        or (_sep28.lstrip()[:1] in ("\"", "'")
                            and re.fullmatch(
                                r"\.?[A-Za-z][A-Za-z0-9_]*"
                                r"(?:[-/.][A-Za-z0-9_]+)+"
                                r"|[A-Za-z]+"
                                r"|[0-9a-f]+", _val28))):
                    continue
            # Merge v105: code shapes the Audit31 arm flagged
            # in the clean tree -- a membership test against a
            # charset literal (all(c in "01234567" ...), where
            # spaced "c in" joins to the CIN name), a quoted
            # slash path after a comma (password header label,
            # "/api/v1/..."), and a javascript:/data: URL value
            # (HYPERLINK test payload). Bare name=value and
            # bare CSV token values still match.
            _val105 = match.group("value").strip("\"'")
            if _val105.casefold().startswith(
                    ("javascript:", "data:text/")):
                continue
            # Audit33 clean-tree guard: a regex charset
            # class after a bracket separator
            # (secret_[A-Za-z0-9]{24,} in pattern tables)
            # is code, not a leaked token. A bare
            # name!token value still matches.
            if _sep28.strip() in ("[", "{", "(") and \
                    _val105.startswith(
                        ("A-Za-z", "a-zA-Z", "A-Z")):
                continue
            # Audit33: password%3D<value> is the encoded
            # assignment, judged by the decoded variant;
            # the bare % tail must not swallow it first.
            if _sep28.strip() == "%" and \
                    _val105[:2].casefold() in ("3d", "3a"):
                continue
            if (groups.get("name") or "").casefold().endswith(
                    " in") and re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]*|[0-9a-fA-F]+",
                    _val105) and (
                    "all(" in text[max(0, match.start() - 8):
                                   match.start()]
                    or "any(" in text[max(0, match.start() - 8):
                                   match.start()]
                    or re.match(r"\s+for\s",
                                text[match.end():])):
                continue
            if "," in _sep28 and _val105.startswith("/") and all(
                    # Merge v111: endpoint list entries may
                    # carry a plain query (audit?limit=50).
                    re.fullmatch(
                        r"[a-z0-9][a-z0-9_.\-]*"
                        r"(?:\?[A-Za-z0-9=]+)?", part)
                    for part in _val105.split("/") if part):
                continue
            if _sep28.strip() in ("&", "|", "+", "-", "_",
                                  ".", ",", ";") and re.match(
                    r"[A-Za-z]+20\d\d-\d\d-\d\d",
                    match.group("value")):
                # Prose category + date ("Auth & security"
                # then a date field), not a token value.
                continue
            # Merge v114: code/prose shapes the Audit34 arm
            # flagged in the clean tree -- ledger table rows
            # (PASS | 2026-12-27), import lists naming the
            # public secret helpers, encoding/algorithm names
            # in prose lists, and slash-joined provider
            # prefix lists. Bare name=value, bare CSV tokens
            # and non-date PASS values still match.
            if (groups.get("name") or "") == "PASS" and \
                    "|" in _sep28 and re.fullmatch(
                    r"20\d\d-\d\d-\d\d", _val105):
                continue
            if "," in _sep28 and _val105 in (
                    "generate_secret_b32", "decode_secret_b32",
                    "base32hex", "base64", "base32"):
                continue
            if re.fullmatch(r"SHA-\d+/SHA-\d+", _val105):
                continue
            if "/" in _val105 and all(
                    part.endswith(("-", "_"))
                    for part in _val105.split("/")):
                continue
            # Merge v96: function-call values are code, not
            # leaked tokens (key = base64.b64encode(...),
            # secret = decode_secret_b32(...)).
            if text[match.end("value"):match.end("value") + 1] == "(":
                continue
            if match.group("value").startswith("data-i18n"):
                continue
            yield match.start("value"), match.end("value")
    if _audit28_provider_may_match(
            text, lowered, _bigrams35):
        for match in _AUDIT28_PROVIDER_RE.finditer(text):
            yield match.start(), match.end()
def _audit28_scrub(text: str) -> str:
    spans = sorted(_audit28_matches(text))
    if not spans:
        return text
    out = []
    pos = 0
    for start, end in spans:
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append(_RESULT_REDACTED)
        pos = end
    out.append(text[pos:])
    return "".join(out)



# Fuzz round 25: Cyrillic/Greek lookalikes of ASCII letters
# (passw<o>rd with a Cyrillic o) split into harmless segments.
_CREDENTIAL_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h",
    "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0425": "X", "\u0423": "Y", "\u0406": "I",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o",
    "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u03ba": "k", "\u03bd": "v",
    "\u0391": "A", "\u0395": "E", "\u0399": "I", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    "\u039a": "K", "\u039d": "N",
    # Audit25 platform M2: small-caps / IPA lookalikes.
    "\u1d00": "a", "\u0299": "b", "\u1d04": "c", "\u1d05": "d",
    "\u1d07": "e", "\ua730": "f", "\u0262": "g", "\u029c": "h",
    "\u026a": "i", "\u1d0a": "j", "\u1d0b": "k", "\u029f": "l",
    "\u1d0d": "m", "\u0274": "n", "\u1d0f": "o", "\u1d18": "p",
    "\ua7af": "q", "\u0280": "r", "\ua731": "s", "\u1d1b": "t",
    "\u1d1c": "u", "\u1d20": "v", "\u1d21": "w", "\u028f": "y",
    "\u1d22": "z", "\u0251": "a", "\u0250": "a", "\u0259": "e",
    "\u025b": "e", "\u028a": "u", "\u028c": "a", "\u0254": "o",
    "\u00e6": "a", "\u00f0": "d", "\u03b8": "t", "\u0283": "s",
    "\u0292": "z", "\u014b": "n", "\u0263": "y", "\u03c6": "p",
    "\u03b2": "b", "\u0281": "r", "\u027e": "r", "\u026c": "l",
    "\u026e": "l", "\u0261": "g", "\u0266": "h", "\u02b0": "h",
    "\u02b7": "w", "\u02b2": "j", "\u02e1": "l", "\u207f": "n",
    "\u02e2": "s", "\u02e3": "x",
    # Audit26 platform M1: next script homoglyphs
    # (Armenian/Cherokee/Canadian/Lisu/Vai/Osmanya/
    # Adlam/Bamum/Coptic/Glagolitic/Tifinagh/Runic/
    # Ogham/Gothic/Deseret/Shavian/Osage/Warang/Miao/
    # Kayah/Rejang/Javanese/Balinese/Sundanese/
    # Buginese/Tagalog/Hanunoo/Buhid/Tagbanwa/Khmer/
    # Lao/Thai/Myanmar/Georgian lookalikes and
    # parenthesised letters) fold like the plain name.
    "\u0561": "a", "\u0585": "o", "\u0e01": "p", "\u0e81": "p",
    "\u1000": "p", "\u10a0": "p", "\u13a0": "d", "\u13a1": "r",
    "\u13aa": "a", "\u13be": "o", "\u13d4": "w", "\u13da": "s",
    "\u13e2": "p", "\u146d": "p", "\u1690": "p", "\u16a8": "p",
    "\u1700": "p", "\u1720": "p", "\u1740": "p", "\u1760": "p",
    "\u1780": "p", "\u1a00": "p", "\u1b05": "p", "\u1b98": "p",
    "\u249c": "a", "\u249d": "b", "\u249e": "c", "\u249f": "d",
    "\u24a0": "e", "\u24a1": "f", "\u24a2": "g", "\u24a3": "h",
    "\u24a4": "i", "\u24a5": "j", "\u24a6": "k", "\u24a7": "l",
    "\u24a8": "m", "\u24a9": "n", "\u24aa": "o", "\u24ab": "p",
    "\u24ac": "q", "\u24ad": "r", "\u24ae": "s", "\u24af": "t",
    "\u24b0": "u", "\u24b1": "v", "\u24b2": "w", "\u24b3": "x",
    "\u24b4": "y", "\u24b5": "z", "\u2c30": "p", "\u2ca3": "p",
    "\u2d30": "p", "\ua4df": "p", "\ua549": "p", "\ua6a0": "p",
    "\ua930": "p", "\ua960": "p", "\ua9b2": "p", "\U00010330": "p",
    "\U00010428": "p", "\U00010468": "p", "\U00010490": "p", "\U000104d8": "p",
    "\U000118a0": "p", "\U00016f00": "p", "\U0001e950": "p",
})


_KEY_INVISIBLE_RE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064"
    "\u2066-\u206f\ufeff\u00ad\u034f\u061c"
    "\u180b-\u180f\u17b4\u17b5\ufe00-\ufe0f"
    "\u115f\u1160\uffa0\u3164\u180e\u2800"
    "\U000e0100-\U000e01ef]")


def _is_credential_payload_key(key: str) -> bool:
    """True when a payload key names a credential value (L1)."""
    if not isinstance(key, str):
        return False
    # Fuzz round 25: the old key[:256] truncation let a padded key
    # ("x"*300 + "password", "password" + "_value"*100) evade --
    # the credential noun sat past the cut. The whole key is
    # judged (linear; the payload size cap bounds reachable keys),
    # after NFKC (fullwidth letters), confusable folding and
    # combining-mark stripping, so disguised spellings segment
    # like the plain one.
    # Audit26 platform M1: percent/entity/escape-encoded
    # key names decode before judging, like the string
    # scrub variant already did.
    decoded = key
    for _ in range(3):
        nxt = decoded
        if "&" in nxt and _ENTITY_GATE_RE.search(nxt):
            nxt = html.unescape(nxt)
        if "%" in nxt:
            nxt = _unquote(nxt)
        if nxt == decoded:
            break
        decoded = nxt
    def _esc(m):
        groups = m.groups()
        if groups[3] is not None or groups[4] is not None:
            code = int(groups[3] or groups[4], 8)
        else:
            code = int(next(g for g in groups[:3] if g), 16)
        return chr(code) if 0x20 <= code < 0x7F else m.group(0)
    for _ in range(3):
        nxt = _ESCAPE_DECODE_RE.sub(_esc, decoded)
        if nxt == decoded:
            break
        decoded = nxt
    # Audit29 L6: ASCII fixed point of every fold step
    # below (confusables/invisibles are non-ASCII sets).
    if decoded.isascii():
        folded = decoded
    else:
        folded = unicodedata.normalize(
            "NFKC", decoded.translate(_CREDENTIAL_CONFUSABLES))
        # Audit25 platform M2: invisible/filler inserts
        # in a key name (pass<U+2063>word) segment like
        # the plain spelling.
        folded = _KEY_INVISIBLE_RE.sub("", folded)
        folded = folded.translate(_CREDENTIAL_CONFUSABLES)
        folded = "".join(
            ch for ch in unicodedata.normalize("NFD", folded)
            if unicodedata.category(ch)
            not in ("Mn", "Me"))
    # Split camelCase humps, then any non-alphanumeric separator.
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])",
                    "_", folded)
    segments = [seg for seg in
                re.split(r"[^A-Za-z0-9]+", spaced.casefold()) if seg]
    segments = [seg.rstrip("0123456789") or seg for seg in segments]
    # Audit26 platform M1: non-ASCII-wildcard core name
    # (a core credential name with letters swapped for
    # non-ASCII lookalikes, at least three ASCII letters
    # matching in place; mirror of audit_log).
    _raw_joined = re.sub(r"[^0-9a-z\u0080-\uffff]+", "",
                         decoded.casefold())
    if not _raw_joined.isascii():
        for _core in ("password", "passwd", "passphrase",
                      "secret", "token", "credential",
                      "credentials", "mnemonic", "apikey",
                      "privatekey", "accesstoken", "authtoken",
                      "clientsecret", "session", "cookie",
                      "bearer", "signature", "authorization"):
            if len(_raw_joined) == len(_core) and sum(
                    1 for a, b in zip(_raw_joined, _core)
                    if a == b) >= 3 and all(
                    a == b or ord(a) > 127
                    for a, b in zip(_raw_joined, _core)):
                return True
    # Audit27 platform M1 names (see above): segment-suffix
    # / exact-joined match, trailing value/text/string/data
    # stripped, metadata tails (sperm_count_type) allowed;
    # non-English password names judge on the raw key.
    # Digit-keeping segments cover first6/last4.
    if decoded.strip().casefold() in _AUDIT27_I18N_KEYS:
        return True
    # Audit28 platform M1 names/i18n (see the shape table
    # above); metadata tails stay visible there.
    if _audit28_name_hit(decoded) \
            or _audit28_name_hit(folded):
        return True
    _segs27 = [seg for seg in re.split(
        r"[^A-Za-z0-9]+",
        re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])",
               "_", folded).casefold()) if seg]
    _orig27 = list(_segs27)
    while _segs27 and _segs27[-1] in (
            "value", "values", "text", "string", "data"):
        _segs27.pop()
    if _orig27 and tuple(_orig27) in _AUDIT27_NAME_SEGMENTS:
        return True
    # Audit29 platform L6: bounded suffix lookups (see
    # _audit28_name_hit); verdicts identical.
    _joined27 = "".join(_segs27)
    if _segs27 and (
            tuple(_segs27) in _AUDIT27_NAME_SEGMENTS
            or any(tuple(_segs27[-n:])
                   in _AUDIT27_NAME_SEGMENTS
                   for n in (1, 2, 3, 4)
                   if n < len(_segs27))
            or _joined27 in _AUDIT27_JOINED
            or any(_joined27[-at:] in _AUDIT27_JOINED
                   for at in _AUDIT27_JOINED_LENGTHS
                   if at <= len(_joined27))):
        return True
    # Audit18 platform L4: judge pairs/suffixes BEFORE stripping
    # value-style trailing segments -- "string" is itself a
    # trailing segment, so connection_string stripped to a bare
    # "connection" and slipped the pair check.
    if len(segments) >= 2 \
            and (segments[-2], segments[-1]) in _CREDENTIAL_PAIRS:
        return True
    joined_raw = "".join(segments)
    if joined_raw in ("passw0rd", "pssword", "passw",
                      "pasword", "passwrd"):
        return True
    if any(joined_raw.endswith(suffix)
           for suffix in _CREDENTIAL_SUFFIXES):
        return True
    # Audit26 platform M1: digit-tailed names judge on the
    # digit-keeping joined form too (address_line1).
    _joined_digits = re.sub(r"[^a-z0-9]+", "",
                            decoded.casefold())
    if any(_joined_digits.endswith(suffix)
           for suffix in _CREDENTIAL_SUFFIXES):
        return True
    while segments and (segments[-1].isdigit()
                        or segments[-1]
                        in _CREDENTIAL_TRAILING_SEGMENTS) \
            and not (len(segments) >= 2
                     and (segments[-2], segments[-1])
                     in _CREDENTIAL_PAIRS):
        segments.pop()
    if not segments:
        return False
    # Audit18 platform L4: a bare "code" key holds the code
    # itself; *_code metadata (status_code) is judged by its
    # pair above, not by this arm.
    if segments == ["code"]:
        return True
    # Audit33: a bare "pass" payload key holds the
    # credential itself; boarding_pass stays visible
    # (Audit31 deliberate exclusion).
    if segments == ["pass"]:
        return True
    if segments[-1] in _CREDENTIAL_FINAL_SEGMENTS:
        return True
    if len(segments) >= 2 \
            and (segments[-2], segments[-1]) in _CREDENTIAL_PAIRS:
        return True
    joined = "".join(segments)
    return any(joined.endswith(suffix)
               for suffix in _CREDENTIAL_SUFFIXES)


class JobError(ValueError):
    """Invalid registration/enqueue, a cap was exceeded, or the
    database is already owned by a live process."""


class JobTimeoutError(TimeoutError):
    """A job exceeded its wall-time cap."""


@dataclass
class _Registered:
    func: JobFunc
    timeout_seconds: float
    max_retries: int


def _acquire_owner_lock(db_path: str):
    """Advisory exclusive lock on ``<db_path>.lock``; returns the open
    file object to hold for the queue's lifetime, or None for
    in-memory databases / platforms without flock. Raises JobError if
    another live process already owns this database."""
    if db_path == ":memory:":
        return None
    # Audit5 L11: lock beside the RESOLVED database, and never
    # follow a symlinked lock file to somewhere else.
    lock_path = _canonical_db_path(db_path) + ".lock"
    try:
        fd = os.open(lock_path,
                     os.O_RDWR | os.O_CREAT
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as exc:
        raise JobError(
            f"jobs owner lock {lock_path!r} cannot be opened "
            f"({exc.strerror or exc}); refusing to open the queue "
            "without its single-owner lock"
        ) from exc
    fh = os.fdopen(fd, "a+")
    try:
        try:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError:  # Windows fallback
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError as exc:
        fh.close()
        raise JobError(
            f"jobs database {db_path!r} is already open by a live "
            "process; GharBase jobs are single-owner (close the other "
            "queue first)"
        ) from exc
    return fh


# Audit18 platform L4: handler results and error text were
# stored verbatim -- a result {"api_key": ..., "verification_
# code": "731905"} and an exception carrying a bare token both
# persisted into jobs.db (which is backed up). Results are
# screened recursively before encoding: credential-named keys
# redact whole, string values scrub credential assignments /
# header shapes / URI userinfo / provider prefixes. Error text
# additionally redacts long mixed letter+digit tokens (the bare
# secret-in-exception shape); ordinary prose and short ids stay.
_RESULT_REDACTED = "[REDACTED]"
_RESULT_STRING_PATTERNS = (
    # PEM block, whole
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----"
                r".*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----",
                re.DOTALL), _RESULT_REDACTED),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
     "Bearer " + _RESULT_REDACTED),
    # Audit19 platform L2: any auth scheme, not only Basic --
    # "Authorization: Token <18 chars>" survived because the
    # assignment arm ate the scheme word as the value and the
    # credential itself was under the bare-token floor.
    (re.compile(r"(?i)(authorization\s*[:=]\s*)"
                r"(?:(?:bearer|basic|token|digest|negotiate|ntlm|"
                # Audit26 platform M1: ApiKey and the other
                # scheme words the arm ate as the value.
                r"hmac|aws4-hmac-sha256|apikey|api[_-]?key|"
                r"oauth|signature)\s+)?[^\s,;\"']+"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(r"(?i)\b(?:cookie|set-cookie)\s*:\s*[^\r\n;]+"
                r"(?:;[^\r\n]*)?"),
     "Cookie: " + _RESULT_REDACTED),
    # URI userinfo password
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,31}://)"
                r"([^\s/@:\"'<>]{0,128}):([^\s/\"'<>]{1,256})@"),
     r"\1\2:" + _RESULT_REDACTED + "@"),
    # Audit27 platform M1 (see the name-set comment
    # above): name/separator, CLI, provider and
    # structured arms, mirroring jobs/scanner/board.
    (re.compile(
        '(?i)(?<![A-Za-z0-9])(?<!my_)((?:\\*\\*|__|`)?(?>(?:database[_ \\-]?connecti'
        'on[_ \\-]?password|supabase[_ \\-]?service[_ \\-]?role[_ \\-]?value|'
        'aws[_ \\-]?secret[_ \\-]?access[_ \\-]?material|radius[_ \\-]?shared'
        '[_ \\-]?secret[_ \\-]?value|tacacs[_ \\-]?shared[_ \\-]?secret[_ \\-]'
        '?value|azure[_ \\-]?client[_ \\-]?secret[_ \\-]?value|firebase[_ \\-'
        ']?private[_ \\-]?material|ipsec[_ \\-]?pre[_ \\-]?shared[_ \\-]?mate'
        'rial|jwt[_ \\-]?verification[_ \\-]?material|merchant[_ \\-]?creden'
        'tial[_ \\-]?value|oauth[_ \\-]?client[_ \\-]?secret[_ \\-]?value|ssh'
        '[_ \\-]?host[_ \\-]?private[_ \\-]?material|hotspot[_ \\-]?passphras'
        'e[_ \\-]?value|llp[_ \\-]?incorporation[_ \\-]?number|payment[_ \\-]'
        '?credential[_ \\-]?value|refresh[_ \\-]?credential[_ \\-]?value|req'
        'uest[_ \\-]?signing[_ \\-]?material|security[_ \\-]?question[_ \\-]?'
        'answer|session[_ \\-]?credential[_ \\-]?value|session[_ \\-]?signin'
        'g[_ \\-]?material|webhook[_ \\-]?signing[_ \\-]?material|access[_ \\'
        '-]?credential[_ \\-]?value|bearer[_ \\-]?credential[_ \\-]?value|cl'
        'ient[_ \\-]?credential[_ \\-]?value|cookie[_ \\-]?signing[_ \\-]?mat'
        'erial|ike[_ \\-]?pre[_ \\-]?shared[_ \\-]?material|insurance[_ \\-]?'
        'policy[_ \\-]?number|master[_ \\-]?credential[_ \\-]?value|mental[_'
        ' \\-]?health[_ \\-]?diagnosis|passport[_ \\-]?booklet[_ \\-]?number|'
        'production[_ \\-]?secret[_ \\-]?value|residence[_ \\-]?permit[_ \\-]'
        '?number|admin[_ \\-]?credential[_ \\-]?value|bluetooth[_ \\-]?pairi'
        'ng[_ \\-]?code|childhood[_ \\-]?street[_ \\-]?value|db[_ \\-]?connec'
        'tion[_ \\-]?password|login[_ \\-]?credential[_ \\-]?value|payroll[_'
        ' \\-]?account[_ \\-]?number|trading[_ \\-]?account[_ \\-]?number|ver'
        'ification[_ \\-]?pin[_ \\-]?value|auth[_ \\-]?credential[_ \\-]?valu'
        'e|aws[_ \\-]?secret[_ \\-]?access[_ \\-]?key|csrf[_ \\-]?signing[_ \\'
        '-]?material|ethereum[_ \\-]?private[_ \\-]?seed|pkcs12[_ \\-]?passw'
        'ord[_ \\-]?value|publishable[_ \\-]?key[_ \\-]?value|root[_ \\-]?cre'
        'dential[_ \\-]?value|salary[_ \\-]?account[_ \\-]?number|saml[_ \\-]'
        '?private[_ \\-]?material|saml[_ \\-]?signing[_ \\-]?material|securi'
        'ty[_ \\-]?answer[_ \\-]?value|snmp[_ \\-]?community[_ \\-]?string|us'
        'er[_ \\-]?credential[_ \\-]?value|vehicle[_ \\-]?policy[_ \\-]?numbe'
        'r|wifi[_ \\-]?passphrase[_ \\-]?value|x509[_ \\-]?private[_ \\-]?mat'
        'erial|api[_ \\-]?credential[_ \\-]?value|api[_ \\-]?signing[_ \\-]?m'
        'aterial|bitcoin[_ \\-]?private[_ \\-]?seed|demat[_ \\-]?account[_ \\'
        '-]?number|gcp[_ \\-]?private[_ \\-]?material|hardware[_ \\-]?wallet'
        '[_ \\-]?seed|health[_ \\-]?policy[_ \\-]?number|jwt[_ \\-]?signing[_'
        ' \\-]?material|passport[_ \\-]?file[_ \\-]?number|restricted[_ \\-]?'
        'key[_ \\-]?value|shipping[_ \\-]?bill[_ \\-]?number|ssl[_ \\-]?priva'
        'te[_ \\-]?material|tls[_ \\-]?private[_ \\-]?material|trade[_ \\-]?l'
        'icence[_ \\-]?number|wpa[_ \\-]?passphrase[_ \\-]?value|code[_ \\-]?'
        'verifier[_ \\-]?value|connection[_ \\-]?password|crypto[_ \\-]?priv'
        'ate[_ \\-]?seed|device[_ \\-]?pairing[_ \\-]?code|exact[_ \\-]?gps[_'
        ' \\-]?longitude|heartbeat[_ \\-]?signature|id[_ \\-]?credential[_ \\'
        '-]?value|ldap[_ \\-]?admin[_ \\-]?password|merchant[_ \\-]?credenti'
        'al|mother[_ \\-]?maiden[_ \\-]?value|one[_ \\-]?time[_ \\-]?code[_ \\'
        '-]?value|password[_ \\-]?hint[_ \\-]?value|recovery[_ \\-]?code[_ \\'
        '-]?value|salary[_ \\-]?bank[_ \\-]?account|solana[_ \\-]?private[_ '
        '\\-]?seed|visa[_ \\-]?sticker[_ \\-]?number|wallet[_ \\-]?private[_ '
        '\\-]?seed|deportation[_ \\-]?number|exact[_ \\-]?gps[_ \\-]?latitude'
        '|first[_ \\-]?school[_ \\-]?value|import[_ \\-]?export[_ \\-]?code|k'
        'eystroke[_ \\-]?dynamics|labour[_ \\-]?card[_ \\-]?number|ldap[_ \\-'
        ']?bind[_ \\-]?password|life[_ \\-]?policy[_ \\-]?number|nps[_ \\-]?a'
        'ccount[_ \\-]?number|oidc[_ \\-]?client[_ \\-]?secret|organ[_ \\-]?d'
        'onor[_ \\-]?status|palm[_ \\-]?vein[_ \\-]?template|payment[_ \\-]?c'
        'redential|ppf[_ \\-]?account[_ \\-]?number|psychiatric[_ \\-]?recor'
        'd|refresh[_ \\-]?credential|service[_ \\-]?role[_ \\-]?value|sessio'
        'n[_ \\-]?credential|snmp[_ \\-]?auth[_ \\-]?password|snmp[_ \\-]?pri'
        'v[_ \\-]?password|udyam[_ \\-]?registration|vaccination[_ \\-]?reco'
        'rd|work[_ \\-]?permit[_ \\-]?number|access[_ \\-]?credential|backup'
        '[_ \\-]?code[_ \\-]?value|chromosome[_ \\-]?report|client[_ \\-]?cod'
        'e[_ \\-]?value|client[_ \\-]?credential|database[_ \\-]?password|ki'
        'san[_ \\-]?credit[_ \\-]?card|live[_ \\-]?secret[_ \\-]?value|mutual'
        '[_ \\-]?fund[_ \\-]?folio|pf[_ \\-]?account[_ \\-]?number|prod[_ \\-]'
        '?secret[_ \\-]?value|signin[_ \\-]?code[_ \\-]?value|signing[_ \\-]?'
        'key[_ \\-]?value|test[_ \\-]?secret[_ \\-]?value|transplant[_ \\-]?s'
        'tatus|verification[_ \\-]?code|addiction[_ \\-]?status|cacerts[_ \\'
        '-]?password|card[_ \\-]?expiry[_ \\-]?date|device[_ \\-]?longitude|'
        'drug[_ \\-]?test[_ \\-]?result|email[_ \\-]?code[_ \\-]?value|fertil'
        'ity[_ \\-]?status|guardian[_ \\-]?aadhaar|hepatitis[_ \\-]?status|h'
        'otspot[_ \\-]?password|login[_ \\-]?code[_ \\-]?value|login[_ \\-]?c'
        'redential|magic[_ \\-]?code[_ \\-]?value|menopause[_ \\-]?status|of'
        'fice[_ \\-]?longitude|pairing[_ \\-]?password|soil[_ \\-]?health[_ '
        '\\-]?card|totp[_ \\-]?backup[_ \\-]?code|typing[_ \\-]?biometric|vis'
        'a[_ \\-]?file[_ \\-]?number|assertion[_ \\-]?value|auth[_ \\-]?crede'
        'ntial|card[_ \\-]?valid[_ \\-]?thru|challenge[_ \\-]?value|credit[_'
        ' \\-]?card[_ \\-]?cvv|device[_ \\-]?latitude|dialysis[_ \\-]?status|'
        'genome[_ \\-]?sequence|mfa[_ \\-]?backup[_ \\-]?code|nominee[_ \\-]?'
        'aadhaar|oauth[_ \\-]?client[_ \\-]?id|office[_ \\-]?latitude|photo['
        '_ \\-]?longitude|publishable[_ \\-]?key|screen[_ \\-]?lock[_ \\-]?pi'
        'n|security[_ \\-]?answer|shop[_ \\-]?act[_ \\-]?number|student[_ \\-'
        ']?aadhaar|threshold[_ \\-]?share|transaction[_ \\-]?pin|admin[_ \\-'
        ']?password|anon[_ \\-]?key[_ \\-]?value|api[_ \\-]?credential|claim'
        '[_ \\-]?id[_ \\-]?value|customs[_ \\-]?number|e[_ \\-]?shram[_ \\-]?n'
        'umber|encryption[_ \\-]?key|esic[_ \\-]?ip[_ \\-]?number|exact[_ \\-'
        ']?latitude|father[_ \\-]?aadhaar|gait[_ \\-]?signature|genetic[_ \\'
        '-]?marker|gumasta[_ \\-]?number|home[_ \\-]?longitude|live[_ \\-]?l'
        'ongitude|masked[_ \\-]?aadhaar|mongo[_ \\-]?password|mother[_ \\-]?'
        'aadhaar|oauth[_ \\-]?verifier|odor[_ \\-]?signature|parent[_ \\-]?a'
        'adhaar|pet[_ \\-]?name[_ \\-]?value|photo[_ \\-]?latitude|pkcs8[_ \\'
        '-]?material|recovery[_ \\-]?share|redis[_ \\-]?password|refugee[_ '
        '\\-]?number|restricted[_ \\-]?key|salary[_ \\-]?account|service[_ \\'
        '-]?ticket|smoking[_ \\-]?status|sms[_ \\-]?code[_ \\-]?value|spouse'
        '[_ \\-]?aadhaar|student[_ \\-]?mobile|truststore[_ \\-]?pin|verifie'
        'r[_ \\-]?value|webhook[_ \\-]?secret|aadhaar[_ \\-]?last4|account[_'
        ' \\-]?last4|asylum[_ \\-]?number|bluetooth[_ \\-]?pin|client[_ \\-]?'
        'secret|conn[_ \\-]?password|digilocker[_ \\-]?id|excise[_ \\-]?numb'
        'er|home[_ \\-]?latitude|jdbc[_ \\-]?password|live[_ \\-]?latitude|m'
        'parivahan[_ \\-]?id|odbc[_ \\-]?password|otp[_ \\-]?pin[_ \\-]?value'
        '|parent[_ \\-]?mobile|private[_ \\-]?token|refresh[_ \\-]?token|roo'
        't[_ \\-]?password|salary[_ \\-]?amount|signing[_ \\-]?token|smtp[_ '
        '\\-]?password|sudo[_ \\-]?password|therapy[_ \\-]?notes|webhook[_ \\'
        '-]?token|wifi[_ \\-]?password|access[_ \\-]?token|app[_ \\-]?lock[_'
        ' \\-]?pin|bearer[_ \\-]?token|cancer[_ \\-]?stage|card[_ \\-]?networ'
        'k|child[_ \\-]?school|covid[_ \\-]?status|credit[_ \\-]?score|dsn[_'
        ' \\-]?password|ear[_ \\-]?geometry|folio[_ \\-]?number|fssai[_ \\-]?'
        'number|ftp[_ \\-]?password|keystore[_ \\-]?pin|maiden[_ \\-]?value|'
        'mobile[_ \\-]?last4|nominee[_ \\-]?name|pairing[_ \\-]?code|parivah'
        'an[_ \\-]?id|proxy[_ \\-]?ticket|recovery[_ \\-]?pin|secret[_ \\-]?s'
        'hare|security[_ \\-]?pin|service[_ \\-]?role|shamir[_ \\-]?share|ss'
        'h[_ \\-]?password|ticket[_ \\-]?value|tongue[_ \\-]?print|udyam[_ \\'
        '-]?number|aadhaar[_ \\-]?vid|alcohol[_ \\-]?use|ayushman[_ \\-]?id|'
        'blood[_ \\-]?group|card[_ \\-]?issuer|credentials|db[_ \\-]?passwor'
        'd|device[_ \\-]?code|director[_ \\-]?id|ecg[_ \\-]?profile|eeg[_ \\-'
        ']?profile|father[_ \\-]?name|frro[_ \\-]?number|ledger[_ \\-]?seed|'
        'login[_ \\-]?token|magic[_ \\-]?token|mother[_ \\-]?name|msme[_ \\-]'
        '?number|oauth[_ \\-]?token|pairing[_ \\-]?pin|pm[_ \\-]?kisan[_ \\-]'
        '?id|pran[_ \\-]?number|private[_ \\-]?key|ration[_ \\-]?card|refres'
        'h[_ \\-]?key|reset[_ \\-]?token|session[_ \\-]?key|signing[_ \\-]?ke'
        'y|sperm[_ \\-]?count|spouse[_ \\-]?name|trezor[_ \\-]?seed|wallet[_'
        ' \\-]?seed|access[_ \\-]?key|api[_ \\-]?secret|auth[_ \\-]?token|bac'
        'kup[_ \\-]?pin|bin[_ \\-]?number|boe[_ \\-]?number|card[_ \\-]?last4'
        '|child[_ \\-]?name|cin[_ \\-]?number|credential|din[_ \\-]?number|e'
        'shram[_ \\-]?uan|esi[_ \\-]?number|iec[_ \\-]?number|magic[_ \\-]?li'
        'nk|master[_ \\-]?pin|minor[_ \\-]?name|oci[_ \\-]?number|pio[_ \\-]?'
        'number|puk[_ \\-]?number|reset[_ \\-]?code|saml[_ \\-]?token|sarath'
        'i[_ \\-]?id|secret[_ \\-]?key|seed[_ \\-]?share|spouse[_ \\-]?pan|ta'
        'n[_ \\-]?number|tin[_ \\-]?number|uan[_ \\-]?number|unlock[_ \\-]?pi'
        'n|vat[_ \\-]?number|vid[_ \\-]?number|virtual[_ \\-]?id|wallet[_ \\-'
        ']?pin|child[_ \\-]?dob|ip[_ \\-]?number|jwt[_ \\-]?token|key[_ \\-]?'
        'share|lip[_ \\-]?print|login[_ \\-]?pin|minor[_ \\-]?dob|otp[_ \\-]?'
        'token|pan[_ \\-]?last4|pf[_ \\-]?number|retina[_ \\-]?id|sso[_ \\-]?'
        'token|tb[_ \\-]?status|user[_ \\-]?code|anon[_ \\-]?key|auth[_ \\-]?'
        'key|bank[_ \\-]?pin|card[_ \\-]?cvv|card[_ \\-]?pin|demat[_ \\-]?id|'
        'epfo[_ \\-]?uan|id[_ \\-]?token|key[_ \\-]?file|nps[_ \\-]?pran|otp['
        '_ \\-]?code|passport|pmjay[_ \\-]?id|puk[_ \\-]?code|voter[_ \\-]?id'
        '|aadhaar|abha[_ \\-]?id|api[_ \\-]?key|atm[_ \\-]?pin|refresh|sim[_'
        ' \\-]?pin|sshpass|upi[_ \\-]?pin|bearer|first6|salary|last4|cvv|jw'
        't|otp|pan|pin)(?:[_ \\-]?(?:value|text|string|data))?|(?:verifica'
        'tion[_ \\-]?code|authorization|client[_ \\-]?secret|recovery[_ \\-]'
        '?code|credentials|private[_ \\-]?key|seed[_ \\-]?phrase|access[_ \\'
        '-]?key|credential|magic[_ \\-]?link|passphrase|reset[_ \\-]?code|a'
        'uth[_ \\-]?key|keystore|mnemonic|password|api[_ \\-]?key|passkey|s'
        'ession|bearer|cookie|passwd|secret|token|totp|cvv|otp|pin)|(?:pa'
        'rola_chiave|mot_de_passe|كلمة\\ المرور|كلمة_المرور|ಪಾಸ್\u200cವರ್ಡ್|পাস'
        'ওয়ার্ড|비밀번호|contraseña|motdepasse|contrasena|கடவுச்சொல்|g'
        'upt_shabd|పాస్\u200cవర్డ్|పాస్వర్డ్|ಪಾಸ್ವರ್ಡ್|கடவுசசொல|गुप्तशब्द|gup'
        'tshabd|പാസ്\u200cവേഡ്|passwort|paasword|পাসওযারড|ପାସୱାର୍ଡ|പാസ്വേഡ്|پا'
        'س\\ ورڈ|પાસવર્ડ|पासवर्ड|ପାସୱାରଡ|गपतशबद|پاسورڈ|пароль|ਪਾਸਵਰਡ|ಪಾಸವರ'
        'ಡ|പാസവേഡ|पासवरड|пapoль|પાસવરડ|パスワード|పసవరడ|hasło|haslo|senha|ハスワー'
        'ト|sifre|şifre|비밀번호|密码))(?![A-Za-z0-9])(?:\\*\\*|__|`)?(?:\\\\?[\'\\"`]'
        ')?(?:\\s+(?:equal\\s+to|set\\s+to|value\\s+is|is|was|equals)\\s+|\\s*('
        '?:⟶|⟹|⇒|⟾|⤳|↦|⇨|➔|➜|->>|:->|⦂|꞉|˸|∶∶|⁚|‥)\\s*|\\s*(?:\\(\\s*=\\s*\\)|\\'
        '[\\s*[:=]\\s*\\]|\\{\\s*=\\s*\\}|<<>>)\\s*|\\s*(?:,=|;=,|\\|=\\||\\|=|/\\*=|#=|@=|\\'
        '$=|%==|\\^==|&==|\\*==|…=|\\.\\.\\.=|\\.=\\.|\\.\\.)\\s*|\\s*[+\\-~!?/\\\\_]\\s'
        '+=\\s*|\\s*(?::\\s+is\\b\\s*|=\\s*is\\b\\s*|:=:\\s*|\\s*=\\s*:\\s*|\\s*:\\s*=\\'
        's*)|\\s*\\r?\\n\\s*|\\s*[:=]\\s*))(?!\\x5bREDACTED\\x5d)(?:\\d{4}-\\d{2}-\\'
        'd{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64'
        '}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}'
        '(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])(?:\\d{4}(?:[ ]\\d{4}){1,3}|\\d{4,}|'
        '(?=[^\\s\'\\"]{0,64}?\\d)[^\\s\'\\"]{8,}|[A-Za-z]{16,}|'
        '(?=[^\\s\'\\"]{0,64}?[!@#$%^&*~])[^\\s\'\\"]{8,})[\'\\"]|\\d{4,}(?!\\d)(?!\\s*[xX+*/]\\s*\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(?<![\\w-])(--(?>(?:connection[_-]?string|database[_-]?passwo'
        'rd|hotspot[_-]?password|screen[_-]?lock[_-]?pin|security[_-]?ans'
        'wer|admin[_-]?password|encryption[_-]?key|mongo[_-]?password|rec'
        'overy[_-]?share|redis[_-]?password|webhook[_-]?secret|bluetooth['
        '_-]?pin|client[_-]?secret|private[_-]?token|refresh[_-]?token|ro'
        'ot[_-]?password|signing[_-]?token|smtp[_-]?password|sudo[_-]?pas'
        'sword|webhook[_-]?token|wifi[_-]?password|access[_-]?token|app[_'
        '-]?lock[_-]?pin|bearer[_-]?token|database[_-]?url|ftp[_-]?passwo'
        'rd|pairing[_-]?code|secret[_-]?share|ssh[_-]?password|credential'
        's|db[_-]?password|login[_-]?token|oauth[_-]?token|private[_-]?ke'
        'y|reset[_-]?token|session[_-]?key|signing[_-]?key|wallet[_-]?see'
        'd|access[_-]?key|credential|magic[_-]?link|master[_-]?key|passph'
        'rase|secret[_-]?key|sso[_-]?token|auth[_-]?key|bank[_-]?pin|card'
        '[_-]?cvv|key[_-]?file|mnemonic|otp[_-]?code|passport|password|pu'
        'k[_-]?code|aadhaar|api[_-]?key|refresh|session|upi[_-]?pin|beare'
        'r|cookie|passwd|salary|secret|token|auth|seed|cvv|dsn|jwt|key|ot'
        'p|pan|pin))(?:=|:|\\s+))(?!\\x5bREDACTED\\x5d)(?:\\d{4}-\\d{2}-\\d{2}('
        '?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)'
        '(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\'
        'w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[^\'\\"\\r\\n]{4,}[\'\\"]|\\d{3,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '\\bjina_[A-Za-z0-9_\\-]{16,}|\\bphx_[A-Za-z0-9_\\-]{16,}|\\btfp_[A-Za'
        '-z0-9_\\-]{16,}|\\bpul-[A-Za-z0-9_\\-]{16,}|\\bddp_[A-Za-z0-9_\\-]{16'
        ',}|\\bfm1_[A-Za-z0-9_\\-]{16,}|\\bFlyV1\\s+fm1_[A-Za-z0-9_\\-]{12,}|\\'
        'bpat[A-Za-z0-9]{10,}\\.[A-Za-z0-9]{10,}|\\bpat-(?:na1|eu1|na2)-[A-'
        'Za-z0-9\\-]{12,}|\\bATCTT[A-Za-z0-9_\\-]{16,}|\\bkey-(?=[A-Za-z0-9]{'
        '0,64}?\\d)(?=[A-Za-z0-9]{0,64}?[A-Za-z])[A-Za-z0-9]{24,}\\b|\\borga'
        'nizations/[A-Za-z0-9_\\-]{8,}/apiKeys/[A-Za-z0-9_\\-]{8,}|\\bxai-[A'
        '-Za-z0-9_\\-]{16,}|\\bgsk_[A-Za-z0-9_\\-]{16,}|\\bsbp_[A-Za-z0-9]{16'
        ',}|\\bnpm_[A-Za-z0-9]{20,}|\\bAIza[0-9A-Za-z_\\-]{20,}|\\bSG\\.[A-Za-'
        'z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}|\\bsntrys_[A-Za-z0-9_\\-]{16,}|'
        '\\bhf_[A-Za-z0-9]{12,}|\\bdckr_pat_[A-Za-z0-9_\\-]{16,}|\\bhv[sbr]\\.'
        '[A-Za-z0-9_\\-]{16,}|\\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|\\brzp'
        '_(?:live|test)_[A-Za-z0-9]{12,}|\\bre_[A-Za-z0-9]{16,}\\b|\\bpplx-['
        'A-Za-z0-9]{12,}|\\blin_api_[A-Za-z0-9]{20,}|\\blsv2_(?:pt|sk)_[A-Z'
        'a-z0-9_\\-]{16,}|\\bdo[opr]_v1_[A-Za-z0-9_\\-]{16,}|\\bntn_[A-Za-z0-'
        '9]{20,}|\\bfigd_[A-Za-z0-9_\\-]{20,}|\\bsecret_[A-Za-z0-9]{24,}\\b|\\'
        'bxapp-[A-Za-z0-9\\-]{16,}\\b|https://(?:canary\\.|ptb\\.)?discord(?:'
        'app)?\\.com/api/webhooks/\\d{6,}/[A-Za-z0-9_\\-]{20,}|\\bpypi-[A-Za-'
        'z0-9_\\-]{16,}|\\bpa-[A-Za-z0-9]{20,}\\b|\\brnd_[A-Za-z0-9]{20,}|\\bp'
        'csk_[A-Za-z0-9_\\-]{20,}|\\bexa_[A-Za-z0-9_\\-]{16,}|\\bBSA(?=[A-Za-'
        'z0-9]{0,64}?\\d)[A-Za-z0-9]{24,}\\b|\\bprod:(?=[A-Za-z0-9_\\-]{0,64}'
        '?\\d)(?=[A-Za-z0-9_\\-]{0,64}?[A-Za-z])[A-Za-z0-9_\\-]{24,}\\b|\\bSK('
        '?=[A-Za-z0-9]{0,64}?\\d)(?=[A-Za-z0-9]{0,64}?[A-Za-z])[A-Za-z0-9]'
        '{24,}\\b|\\bNRAK-[A-Za-z0-9_\\-]{12,}'),
     _RESULT_REDACTED),
    (re.compile(
        '(?i)(<(?:meta|input)\\b[^>]{0,256}?\\b(?:name|id|type|property)\\s*'
        '=\\s*[\'\\"]?(?:[a-z0-9_\\-]{0,32}?(?:password|passwd|secret|token|o'
        'tp|pin|cvv|api[_-]?key|auth|session|credential))[\'\\"]?[^>]{0,256'
        '}?\\b(?:content|value)\\s*=\\s*[\'\\"])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4,}'
        '([\'\\"])'),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        '(?i)(<(?:meta|input)\\b[^>]{0,256}?\\b(?:content|value)\\s*=\\s*[\'\\"'
        '])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4,}([\'\\"][^>]{0,256}?\\b(?:name|id|t'
        'ype|property)\\s*=\\s*[\'\\"]?(?:[a-z0-9_\\-]{0,32}?(?:password|passw'
        'd|secret|token|otp|pin|cvv|api[_-]?key|auth|session|credential))'
        '[\'\\"]?)'),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        '(?i)(/(?:password|passwd|token|secret|api[_-]?key|auth|otp|pin|c'
        'vv|reset|magic[_-]?link|session|credential)/)(?:\\d{4}-\\d{2}-\\d{2'
        '}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+=.]{0,64}?\\'
        'd)(?=[A-Za-z0-9_\\-+=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+=.]{8,}(?!'
        '[\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(Content-Disposition:\\s*form-data;[^\\r\\n]{0,128}?\\bname\\s*=\\'
        's*[\'\\"]?(?:[a-z0-9_\\-]{0,32}?(?:password|passwd|secret|token|otp'
        '|pin|cvv|api[_-]?key|auth|session|credential|aadhaar|pan|passpor'
        't))[\'\\"]?[^\\r\\n]{0,128}?(?:\\r?\\n){2,}\\s*)(?:\\d{4}-\\d{2}-\\d{2}(?!'
        '\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?'
        '=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w('
        '])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '((?:^|[\\s\'\\"])(?:[A-Za-z][\\w.-]{0,63}|\\d{1,3}(?:\\.\\d{1,3}){3}):\\d{2,5}:[^\\s:\'\\"]{1,64}:[^\\s:\'\\"]{'
        '1,64}:)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?='
        '[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z]'
        ')[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"'
        ']|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\brequirepass\\s+)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}'
        '\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]'
        '{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_'
        '\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\bdb\\.auth\\s*\\(\\s*[\'\\"][^\'\\"]{1,64}[\'\\"]\\s*,\\s*[\'\\"])(?!\\x5'
        'bREDACTED\\x5d)[^\'\\"]{4,}([\'\\"])'),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        '(?i)(\\bIDENTIFIED\\s+BY\\s+[\'\\"])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4,}([\''
        '\\"])'),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        '(?i)(\\baws\\s+configure\\s+set\\s+(?:aws_secret_access_key|aws_acce'
        'ss_key_id|aws_session_token)\\s+)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d'
        '{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0'
        '-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"]['
        'A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(ConvertTo-SecureString\\s+[\'\\"])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4'
        ',}([\'\\"])'),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        '(\\$ANSIBLE_VAULT;[^\\r\\n]{0,64}\\r?\\n\\s*)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d'
        ')|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=['
        'A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])'
        '|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(age-encryption\\.org/v1[^\\r\\n]{0,128}\\r?\\n\\s*)(?:\\d{4}-\\d{2}-\\d{'
        '2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?'
        '\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?'
        '![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\bENC\\[[^\\]]{0,128}?data:)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{'
        '4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-'
        '9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"][A'
        '-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(<(?>(?:password|passwd|secret|token|otp|pin|cvv|api[_-]?key'
        '|auth|session|credential))>\\s*<!\\[CDATA\\[)(?!\\x5bREDACTED\\x5d)[^'
        '\\]]{4,}(\\]\\]>)'),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        '(?i)(\\[(?:password|passwd|secret|token|otp|pin|api[_-]?key|auth|'
        'session|credential|reset|magic[_-]?link)\\]\\([^)\\s]{0,256}?[?&#/='
        '])(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za'
        '-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Z'
        'a-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{'
        '4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\b(?:password|passwd|secret|token|api[_-]?key|auth|otp|pin)'
        '\\s*[:=]\\s*)(?:[0-9a-fA-F]{2}[ ]){7,}[0-9a-fA-F]{2}\\b'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\bxn--(?:password|secret|token|credential)-[a-z0-9]{2,}\\s*['
        ':=]\\s*)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?='
        '[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z]'
        ')[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"'
        ']|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\b(?:aws_secret_access_key|aws_session_token)\\s+)(?:\\d{4}-\\'
        'd{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.'
        ']{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/='
        '.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    # Audit23 platform M1: YAML block scalar / !!str tag
    # under a credential name; the bounded scalar after
    # the marker is the value (the assignment arm below
    # ate only the marker, leaving the secret).
    (re.compile(
        r"(?i)\b((?:[a-z0-9]+[_\-]?)?(?:password|passwd|pwd|secret|token|"
        r"api[_\-]?key|passphrase|mnemonic|vpa|"
        r"account[_\-]?no|mobile[_\-]?no|aadhar|"
        r"residential[_\-]?address|nonce[_\-]?value))"
        r"(\s*[:\uff1a]\s*(?:[|>][+-]?\d?|!!str)\s+)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?:'[^']*'|\"[^\"]*\"|\S+"
        r"(?:[ ](?![A-Za-z_][A-Za-z0-9_.\-]*[=:])\S+)"
        r"{0,11})"),
     r"\1\2" + _RESULT_REDACTED),
    # Audit24 platform M1: CLI flags (--password <v>, -p <v>),
    # curl -u user:<v> / --user, OAuth ?code=<v>, quoted /
    # space / Hinglish (password hai <v>, mera otp <v>) and
    # Devanagari name forms, triple-quoted, YAML-anchor and
    # brace values. Token-shaped values only (digit+letter
    # or quoted 8+), so "--password required", "-p 2222"
    # and "password is required" stay visible.
    (re.compile(
        r"(?i)(?<![\w-])(--(?:password|passwd|pwd|passphrase|"
        # Audit26 platform M1: next CLI flag names, space
        # and equals form (mirror of audit_log).
        r"secret|token|api[_-]?key|access[_-]?token|"
        r"auth[_-]?token|client[_-]?secret|private[_-]?key|"
        r"pin|mpin|cvv|otp|totp|session|cookie|credentials?|"
        r"key|auth|signature|signing[_-]?key|"
        r"encryption[_-]?key|master[_-]?key|pass|passcode|"
        r"code|mfa|seed|mnemonic|dsn|database[_-]?url|"
        r"connection[_-]?string|bearer|refresh[_-]?token|"
        r"id[_-]?token|webhook[_-]?secret|psk)"
        r"(?:=|\s+))(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])|\d{3,8}(?!\d))"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?<![\w-])(-p\s+)(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)(?<![\w-])((?:--user|-u)(?:=|\s+)"
        r"[^\s:'\"]{1,64}:)(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)([?&](?:code|auth[_-]?code|"
        r"authorization[_-]?code)=)"
        r"(?=[A-Za-z0-9_\-+=]{0,1024}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*"
        r"(?>::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])\s*)"
        r"(?:'{3}[^']{8,}'{3}|\"{3}[^\"]{8,}\"{3})"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*[:=]\s*"
        r"&[A-Za-z0-9_-]{1,64}\s+)"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*"
        r"(?>::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])\s*\$?\{\s*)"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))(\s*\})"),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)"
        r"(?:\s+(?:hai|tha|thi|\u0939\u0948)\s*[:=]?\s*|\s+))"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)(\b(?:mera|meri|apna|apni|uska|uski|tumhara|"
        r"tumhari)\s+(?:otp|totp|pin|password|passwd|token|"
        r"secret|psk)(?:\s+(?:hai|tha|thi|\u0939\u0948))?"
        r"\s*[:=]?\s*)(?:\d{4,8}\b|"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)(\b(?:otp|totp|pin)\s+(?:hai|\u0939\u0948)"
        r"\s*[:=]?\s*)\d{4,8}\b"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"((?:\u092a\u093e\u0938\u0935\u0930\u094d\u0921|"
        r"\u0913\u091f\u0940\u092a\u0940|"
        r"\u092a\u093f\u0928|\u091f\u094b\u0915\u0928|"
        r"\u0938\u0940\u0915\u094d\u0930\u0947\u091f|"
        r"\u0938\u093f\u0915\u094d\u0930\u0947\u091f)"
        r"(?:\s+(?:\u0939\u0948|hai))?\s*[:=]?\s*)"
        r"(?:\d{4,8}\b|(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + _RESULT_REDACTED),
    # Audit25 platform M2: attached CLI password
    # (mysql -p<value>, generic -p<token>), session/auth
    # query params, HTML input value, Hinglish ye-hai /
    # batao and Indic-script password names.
    (re.compile(
        r"(?i)(?<![\w-])(-p)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)(\b(?:mysql|mariadb|mysqldump|mysqladmin)\b"
        r"(?:\s+-\S+){0,8}?\s+-p)"
        r"(?!(?:required|mandatory|missing|invalid|"
        r"expired|empty|present|configured|enabled|"
        r"disabled)\b)"
        r"(?:[A-Za-z]{8,}(?![A-Za-z])|\d{8,}(?!\d)|"
        r"[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)([?&#;](?:auth|session|sid|key|signature|"
        r"secret|token|password|api[_-]?key|"
        r"access[_-]?token|session[_-]?id|code|otp|pin|"
        r"cvv|mpin)=)"
        r"(?:(?=[A-Za-z0-9_\-+/=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+/=]{8,}|[A-Za-z]{16,}|\d{8,})"
        r"(?![\w])"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)(<input\b[^>]{0,128}?\b(?:name|id|type)"
        r"\s*=\s*['\"]?(?:[a-z0-9_-]{0,32}?(?:password|"
        r"passwd|pwd|secret|token|otp|pin|mpin|cvv|"
        r"api[_-]?key|session[_-]?id|auth))['\"]?"
        r"[^>]{0,128}?\bvalue\s*=\s*['\"])"
        r"[^'\"]{4,}(['\"])"),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        r"(?i)(<input\b[^>]{0,128}?\bvalue\s*=\s*['\"])"
        r"[^'\"]{4,}"
        r"(['\"][^>]{0,128}?\b(?:name|id|type)\s*=\s*"
        r"['\"]?(?:[a-z0-9_-]{0,32}?(?:password|passwd|"
        r"pwd|secret|token|otp|pin|mpin|cvv|api[_-]?key|"
        r"session[_-]?id|auth))['\"]?)"),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        r"(?i)(\b(?:(?:mera|meri|apna|apni|uska|uski|"
        r"tumhara|tumhari)\s+)?(?:password|passwd|pwd|"
        r"secret|token|otp|totp|pin|mpin|psk)\s+"
        r"(?:(?:ye|yah|yeh)\s+)?(?:hai|tha|thi)"
        r"\s*[:=]?\s*)(?:\d{4,8}\b|"
        r"(?![\x5bREDACTED\x5d])(?:['\"][^'\"]{8,}['\"]|"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"(?i)(\b(?:password|passwd|pwd|secret|token|"
        r"otp|totp|pin|mpin|psk)\s+(?:batao|bataiye|"
        r"bata\s+do|dedo|de\s+do)\s*[:=]?\s*)"
        r"(?:\d{4,8}\b|(?![\x5bREDACTED\x5d])"
        r"(?:['\"][^'\"]{8,}['\"]|"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        r"((?:\u09aa\u09be\u09b8\u0993\u09df\u09be\u09b0\u09cd\u09a1|\u0b95\u0b9f\u0bb5\u0bc1\u0b9a\u0bcd\u0b9a\u0bca\u0bb2\u0bcd|\u0aaa\u0abe\u0ab8\u0ab5\u0ab0\u0acd\u0aa1|\u0a2a\u0a3e\u0a38\u0a35\u0a30\u0a21|\u0caa\u0cbe\u0cb8\u0ccd\u0cb5\u0cb0\u0ccd\u0ca1\u0ccd|\u0d2a\u0d3e\u0d38\u0d4d\u0d35\u0d47\u0d21\u0d4d|\u067e\u0627\u0633\s?\u0648\u0631\u0688|\u0c2a\u0c3e\u0c38\u0c4d\u0c35\u0c30\u0c4d\u0c21\u0c4d|\u0b2a\u0b3e\u0b38\u0b71\u0b3e\u0b30\u0b4d\u0b21)\s*(?:[:=]\s*)?)"
        r"(?:\d{4,8}\b|(?![\x5bREDACTED\x5d])"
        r"(?:['\"][^'\"]{8,}['\"]|"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+=]{8,}(?![\w(])))"),
     r"\1" + _RESULT_REDACTED),
    # Credential assignments (Audit17/18 names included).
    # Audit21 platform L3: a quoted JSON/dict name puts a
    # closing quote between name and colon
    # ({"password": "..."}), which the bare separator missed
    # and the value persisted verbatim; the separator arm
    # below allows that quote (optionally backslash-escaped,
    # for JSON embedded in a string). L3 key names join the
    # assignment names too. (Audit-log redaction's quoted
    # names are Audit21 M1, Task 515 -- not this scrubber.)
    (re.compile(
        # Audit23 platform M1+L3 union: specific L3 names
        # first (password_hint not eaten as password),
        # optional prefix segment from M1.
        r"(?i)\b((?:[a-z0-9]+[_\-]?)?(?:password[_\- ]?hint|"
        r"security[_\- ]?(?:q|question)|maiden[_\- ]?name|"
        r"nonce(?:[_\- ]?value)?|vpa|"
        r"account[_\- ]?(?:no|number)|acct[_\- ]?(?:no|number)|"
        r"mobile[_\- ]?(?:no|number)|"
        r"(?:db|user|database|admin)[_\- ]?pass|"
        r"password|passwd|pwd|pass[_\- ]?phrase|secret|"
        r"token|api[_\-]?key|access[_\-]?key|private[_\-]?key|"
        r"auth[_\-]?key|client[_\-]?secret|authorization|cookie|"
        r"session[_\-]?id|csrf|xsrf|jwt|mnemonic|seed[_\-]?phrase|"
        r"recovery[_\-]?phrase|backup[_\-]?phrase|dsn|"
        r"database[_\-]?url|connection[_\-]?string|"
        r"magic[_\-]?link|key[_\-]?material|passkey|"
        r"code[_\-]?verifier|aws[_\-]?secret[_\-]?access[_\-]?key|"
        r"(?:encryption|master|license|licence|signing|recovery)"
        r"[_\-]?key|"
        r"(?:verification|reset|confirmation|security|login|"
        r"access|backup|invite|one[_\-]?time|authenticator|"
        r"totp|otp|mfa|2fa|recovery|auth)[_\-]?code|otp|totp|"
        r"keyfile|passcode|keystore|keypair|"
        r"(?:seed|mnemonic|recovery)[_\- ]?words|"
        r"(?:secret[_\- ]?key|password|token|secret)"
        r"[_\- ]?bytes|"
        r"(?:auth|cookie|authorization)[_\- ]?header|"
        r"(?:password|credentials?|token|secret|key)"
        r"[_\- ]?file|"
        r"(?:secret|password|token|credentials?)"
        r"[_\- ]?path|"
        r"(?:private[_\- ]?key|key)[_\- ]?pem|"
        r"credentials?[_\- ]?json|"
        r"service[_\- ]?account[_\- ]?json|"
        r"pin[_\- ]?number|"
        # Audit23 platform M1 names + separators (=>, ->,
        # :=, ==, ::, fullwidth, YAML !!str tag).
        r"vpa|virtual[_\- ]?payment[_\- ]?address|"
        r"account[_\- ]?no|acct[_\- ]?(?:number|no)|"
        r"aadhar|gst[_\- ]?no|"
        r"mobile[_\- ]?(?:no|number)|"
        r"phone[_\- ]?(?:no|number)|"
        r"contact[_\- ]?(?:number|no)|"
        r"whatsapp[_\- ]?(?:number|no)|"
        r"email[_\- ]?id|mail[_\- ]?id|"
        r"(?:residential|permanent|current|home)"
        r"[_\- ]?address|coordinates|lat[_\- ]?long|"
        r"serial[_\- ]?(?:number|no)|"
        r"nonce(?:[_\- ]?value)?|"
        r"(?:bank|account|wallet)[_\- ]?balance|"
        r"security[_\- ]?q|maiden[_\- ]?name|"
        r"pet[_\- ]?name|first[_\- ]?school|"
        r"password[_\- ]?hint|"
        # Audit24 platform M1 names.
        r"(?:wifi[_\- ]?)?psk|xprv|chain[_\- ]?code|"
        r"entropy|encryption[_\- ]?material|iccid|msisdn|"
        r"national[_\- ]?id|cif[_\- ]?number|"
        r"loan[_\- ]?account|policy[_\- ]?number|"
        r"vehicle[_\- ]?number|chassis[_\- ]?number|"
        r"epf[_\- ]?number|uan[_\- ]?number|"
        r"esic[_\- ]?number|micr[_\- ]?code|dl[_\- ]?no|"
        r"ration[_\- ]?no|sim[_\- ]?number|"
        r"bluetooth[_\- ]?address|ip[_\- ]?address|"
        r"tax[_\- ]?number|"
        r"(?:account|address|phone|email)[_\- ]?value|"
        # Audit25 platform M2 names (short codes, session/
        # auth query names, Indian ID names, *_key/*_salt/
        # password_hash class, office/billing/street
        # address). Bare auth/session/signature/key/sid
        # are query-param shaped below, not assignment
        # names here, so "key: name" prose stays visible.
        r"otp|totp|pin|mpin|cvv2?|upi[_\- ]?pin|"
        r"session[_\- ]?id|aadhaar[_\- ]?(?:number|no)?|"
        r"passport[_\- ]?(?:no|number)|"
        r"dl[_\- ]?(?:number|no)|voter[_\- ]?id|"
        r"epic[_\- ]?(?:number|no|id)|"
        r"date[_\- ]?of[_\- ]?birth|latitude|longitude|"
        r"mac[_\- ]?address|gstin|ssn|"
        r"routing[_\- ]?number|decryption[_\- ]?key|"
        r"consumer[_\- ]?key|client[_\- ]?key|"
        r"merchant[_\- ]?salt|salt[_\- ]?key|"
        r"password[_\- ]?hash|security[_\- ]?answer|"
        r"(?:office|billing|street|postal|mailing|"
        r"shipping|delivery)[_\- ]?address|sid))"
        r"((?:\\?['\"`])?\s*"
        r"(?>::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])\s*"
        r"(?:!!str\s+)?)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?:'[^']*'|\"[^\"]*\"|\S+"
        r"(?:[ ](?=\S*\d)"
        r"(?![A-Za-z_][A-Za-z0-9_.\-]*[=:])\S+){0,7})"),
     r"\1\2" + _RESULT_REDACTED),
    # Audit23 platform M1: bracket params db[password]=
    # and prose name is/was <tokenlike> (password is
    # required stays visible: the value must be quoted
    # 8+ or digit+letter token-shaped).
    (re.compile(
        r"(?i)\b[a-z0-9_]+\[\s*['\"]?"
        r"(password|passwd|pwd|secret|token|api[_\-]?key|"
        r"vpa|account[_\-]?no|mobile[_\-]?no|aadhar|"
        r"residential[_\-]?address|nonce[_\-]?value)"
        r"['\"]?\s*\]\s*"
        r"(?>::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])\s*"
        r"(?!\x5bREDACTED\x5d)"
        r"(?:'[^']*'|\"[^\"]*\"|\S+)"),
     _RESULT_REDACTED),
    (re.compile(
        r"(?i)\b((?:[a-z0-9]+[_\-]?)?(?:password|passwd|pwd|secret|token|"
        r"api[_\-]?key|passphrase|mnemonic|vpa|"
        r"account[_\-]?no|mobile[_\-]?no|aadhar|"
        r"residential[_\-]?address|nonce[_\-]?value))"
        r"(\s+(?:is|was|equals)\s+)"
        r"(?:['\"][^'\"]{8,}['\"]"
        r"|(?=[A-Za-z0-9_\-+/=]*\d)"
        r"(?=[A-Za-z0-9_\-+/=]*[A-Za-z])"
        r"[A-Za-z0-9_\-+/=]{8,}(?![\w(]))"),
     r"\1\2" + _RESULT_REDACTED),
    # Audit23 platform M1: phrase-valued prose form
    # (mnemonic-is-alpha-bravo form); status words stay.
    (re.compile(
        r"(?i)\b(mnemonic|seed[ _\-]?phrase|"
        r"recovery[ _\-]?phrase|backup[ _\-]?phrase|"
        r"security[ _\-]?answer|passphrase|"
        r"(?:seed|recovery|backup)[ _\-]?words)"
        r"(\s+(?:is|was|equals)\s+)"
        r"(?!(?:required|mandatory|missing|invalid|"
        r"expired|empty|present|configured|enabled|"
        r"disabled|needed|optional|strict|unset)\b)"
        r"(?:[A-Za-z0-9]{2,} ){1,23}[A-Za-z0-9]{2,}"),
     r"\1\2" + _RESULT_REDACTED),
    # provider / own token prefixes, bare
    (re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
        r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
        r"|\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}\b"
        r"|\bgb_(?:live|test)_[A-Za-z0-9_.\-]{16,}"
        r"|\bwhsec_[A-Za-z0-9_\-]{16,}\b"
        r"|\b(?:lin_api|ntn|secret|figd)_[A-Za-z0-9_\-]{20,}\b"
        r"|\bPMAK-[A-Za-z0-9\-]{20,}\b"
        r"|\b(?:glrt|gldt|glpat)-[A-Za-z0-9_\-]{16,}\b"
        r"|\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"
        r"|\bxapp-[A-Za-z0-9\-]{16,}\b"
        r"|\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}"
        r"\.[A-Za-z0-9_\-]{4,}\b"
        # Audit19 platform L1/L2 provider + presigned shapes.
        r"|\bpplx-[A-Za-z0-9]{20,}\b|\br8_[A-Za-z0-9]{20,}\b"
        r"|\bsb_secret_[A-Za-z0-9_\-]{16,}\b"
        r"|\bya29\.[A-Za-z0-9_\-]{16,}\b"
        r"|\bEAA[A-Za-z0-9]{40,}\b|\bdapi[0-9a-fA-F]{32}\b"
        r"|\bHRKU-[0-9a-fA-F\-]{36}\b"
        r"|(?i:\b(?:X-Amz-Signature|X-Goog-Signature)"
        r"=[0-9a-f]{32,}\b)"
        r"|\bX-Amz-Security-Token=[A-Za-z0-9%+/=_\-]{32,}"
        r"|[?&]sig=(?:[A-Za-z0-9+/]|%[0-9A-Fa-f]{2}){24,}"
        r"(?:%3[dD]|=)?"
        # Audit21 platform L2 provider shapes (scanner/board
        # floors; a bare token in a result string persists
        # into jobs.db exactly like the shapes above).
        r"|\bcsk-[A-Za-z0-9]{32,}\b"
        r"|\btvly-(?:dev-)?[A-Za-z0-9]{24,}\b"
        r"|\bfc-[A-Za-z0-9]{24,}\b"
        r"|\blsv2_pt_[A-Za-z0-9_\-]{32,}\b"
        r"|\bpa-[A-Za-z0-9]{24,}\b"
        r"|\bjina_[A-Za-z0-9_\-]{32,}\b"
        r"|\bapify_api_[A-Za-z0-9]{24,}\b"
        r"|\bpcsk_[A-Za-z0-9_\-]{24,}\b"
        r"|\bsntrys_[A-Za-z0-9_\-]{32,}\b"
        r"|\bphx_[A-Za-z0-9_\-]{32,}\b"
        r"|\bCFPAT-[A-Za-z0-9_\-]{24,}\b"
        r"|\bpscale_tkn_[A-Za-z0-9_\-]{24,}\b"
        r"|\brnd_[A-Za-z0-9]{24,}\b"
        r"|\bnpg_[A-Za-z0-9]{12,}\b"
        # Audit23 platform M1 providers (Telegram non-AA +
        # bot URL, Zapier/IFTTT webhook URLs, Discord
        # bot/mfa., AWS AGPA/AIDA/..., PayPal, amzn.mws.,
        # doo/dor_v1_, pat-, sntrys_, glsa_, tvly-, fc-).
        r"|(?<!\d)\d{5,12}:(?:AA[A-Za-z0-9_\-]{20,}"
        r"|[A-Za-z0-9_\-]{30,}+)\b"
        r"|(?i:api\.telegram\.org/bot\d{5,12}:"
        r"[A-Za-z0-9_\-]+)"
        r"|https://hooks\.zapier\.com/hooks/catch/\d+/"
        r"[A-Za-z0-9_\-]{8,}\b"
        r"|https://maker\.ifttt\.com/trigger/[^\s\"'<>]+?"
        r"/with/key/[A-Za-z0-9_\-]{8,}\b"
        r"|\b[A-Za-z0-9_\-]{24,28}+\.[A-Za-z0-9_\-]{6}\."
        r"[A-Za-z0-9_\-]{27,38}+\b"
        r"|\bmfa\.[A-Za-z0-9_\-]{60,}+\b"
        r"|\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|"
        r"ANVA|APKA|AROA|ASCA)[0-9A-Z]{16}\b"
        r"|\baccess_token\$(?:production|sandbox)\$"
        r"[A-Za-z0-9_\-]{8,}\$[A-Za-z0-9_\-]{8,}\b"
        r"|\bamzn\.mws\.[A-Za-z0-9_\-]{16,}\b"
        r"|\bdo[opr]_v1_[A-Za-z0-9_\-]{16,}\b"
        r"|\bpat-[A-Za-z0-9]{24,}\b"
        r"|\bsntrys_[A-Za-z0-9_\-]{16,}\b"
        r"|\bglsa_[A-Za-z0-9_\-]{16,}\b"
        r"|\btvly-(?:dev-)?[A-Za-z0-9]{16,}\b"
        r"|\bfc-[A-Za-z0-9]{16,}\b"
        # Audit24 platform M1 providers (bcrypt/sha512crypt,
        # xprv, Brevo, Mailgun, Instagram, Teams webhook,
        # Google refresh, Shopify shppa_).
        r"|\$2[aby]\$\d{2}\$[./A-Za-z0-9]{40,}"
        r"|\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}"
        r"\$[./A-Za-z0-9]{40,}"
        r"|\bxprv[1-9A-HJ-NP-Za-km-z]{80,}"
        r"|\bxkeysib-[A-Za-z0-9_\-]{24,}"
        r"|\bkey-[0-9a-f]{32}\b"
        r"|\bIGQVJ[A-Za-z0-9_\-]{24,}"
        r"|(?i:(?:https?://)?outlook\.(?:office|office365)"
        r"\.com/webhook/[^\s\"'<>]+/IncomingWebhook/"
        r"[^\s\"'<>]+)"
        r"|\b1//0[A-Za-z0-9_\-]{16,}"
        r"|\bshppa_[A-Za-z0-9_\-]{16,}"
        # Audit25 platform M2 hashes + provider tokens.
        r"|\$argon2(?:id|i|d)\$v=\d+\$[^\s$]{1,32}"
        r"\$[A-Za-z0-9+/=_-]{8,}\$[A-Za-z0-9+/=_-]{8,}"
        r"|\$5\$(?:rounds(?:=|P)\d+\$)?[./A-Za-z0-9]{1,16}"
        r"\$[./A-Za-z0-9]{20,}"
        r"|\$1\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{10,}"
        r"|\$y\$[^\s$]{1,16}\$[^\s$]{1,64}"
        r"\$[./A-Za-z0-9]{10,}"
        r"|\$7\$[^\s$]{1,64}\$[./A-Za-z0-9]{10,}"
        r"|\$apr1\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{10,}"
        r"|\bpbkdf2_(?:sha256|sha1|sha512)\$\d+"
        r"\$[^\s$]{1,64}\$[A-Za-z0-9+/=_-]{10,}"
        r"|\bATATT3xFfGF0[A-Za-z0-9_-]{20,}"
        r"|\bnfp_[A-Za-z0-9_-]{20,}"
        r"|\bFlyV1\s+fo1_[A-Za-z0-9_-]{20,}"
        r"|\bfo1_[A-Za-z0-9_-]{24,}"
        r"|\bddo_[A-Za-z0-9_-]{20,}"
        r"|\bcfsk_(?:ma_)?(?:prod|test)_[A-Za-z0-9_-]{16,}"
        r"|\bpscale_(?:tkn|pw)_[A-Za-z0-9_-]{16,}"
        r"|\btr_(?:prod|dev)_[A-Za-z0-9_-]{16,}"
        r"|\bsignkey-(?:prod|dev|test)-[A-Za-z0-9_-]{16,}"
        r"|\bfw_(?=[A-Za-z0-9_-]{0,64}?\d)"
        r"(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])"
        r"[A-Za-z0-9_-]{20,}"
        r"|\blsv2_(?:pt|sk)_[A-Za-z0-9_-]{16,}"
        r"|\bAAAA[A-Za-z0-9_-]{6,}:"
        r"[A-Za-z0-9_-]*APA91b[A-Za-z0-9_-]{20,}"),
     _RESULT_REDACTED),
    (re.compile(
        r"(?i)(\b(?:account[_-]?key|shared[_-]?access[_-]?"
        r"(?:key|signature))\s*=\s*)"
        r"(?!\x5bREDACTED\x5d)[A-Za-z0-9+/=_-]{8,}"),
     r"\1" + _RESULT_REDACTED),
    # Audit26 platform M1: prefixed core names
    # (smtp_password, x_auth_token, totp_seed,
    # signed_cookie, webhook_endpoint, ...).
    (re.compile(
        '(?i)(\\b(?:(?:[a-z0-9]{1,32}[_-]){0,4}(?:password|passwd|secret|token|seed|cookie|psk'
        '|otp|pin|cvv|auth|session|signature|mnemonic|credential|bearer|jwt|csrf|xsrf|h'
        'mac|mac|iban|ifsc|pan|voter|maiden|webhook|addr)(?:[_-]?(?:value|text|number|code|no'
        '|addr|line|url|endpoint|key|secret|token|password|seed|cookie|psk|auth|session|signature'
        '|salt|hash|phrase|card|mac|user|id|material))*|(?:pan[_-]?no|voter[_-]?card|ifsc(?:[_-]?code)?|ma'
        'iden|mac[_-]?addr|wifi[_-]?mac|otp[_-]?number|key[_-]?value[_-]?text|key[_-]?material(?:[_-]?value)?|home[_-]?addr[_-]?l'
        'ine|webhook[_-]?(?:endpoint|url)|ssh[_-]?user|client[_-]?id[_-]?value|invite[_-]?value|a'
        'assword))(?:\\s*(?>(?:<<=|>>=|\\*\\*=|//=|\\?\\?=|\\|\\|=|&&=|!==|<=>|<->|-->|==>|->\\*|::=|:::|==='
        '|~=|!=|>=|<=|\\+=|\\.=|%=|\\^=|&=|\\|=|=~|=>|->|:=|==|::|[:=\\uff1a\\uff1d\\ufe55\\ufe66]))\\s*|\\s'
        '+(?:\\.\\.\\.|[\\|\\/\\\\@#\\!\\?~\\^\\*\\+\\-_;,\\.\\u2026\\u2014\\u2013\\u2212\\u221d\\u221e\\u2236-\\u224b\\'
        'u224c-\\u2265\\u2254-\\u225f\\u2a75])\\s+))(?!\\x5bREDACTED\\x5d)(?:(?=[A-Za-z0-9_\\-+/=]{0,128}'
        '?\\d)(?=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_'
        '\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    # Audit26 platform M1: *_key / *_key_value names
    # (shared_key, stripe_key, private_key_value, ...);
    # a prefix segment is required so a bare key= label
    # stays visible.
    (re.compile(
        r"(?i)(\b(?!(?:sort|primary|foreign|unique|index|"
        r"partition|cluster|shard)[_-]key\b)"
        r"(?:[a-z0-9]{1,32}[_-]){1,4}key"
        r"(?:[_-]value)?\s*(?>::=|:::|===|=>|->|:=|==|::|"
        r"[:=\uff1a\uff1d])\s*)"
        r"(?!\x5bREDACTED\x5d)"
        r"(?:(?=[A-Za-z0-9_\-+/=]{0,128}?\d)"
        r"(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])"
        r"[A-Za-z0-9_\-+/=]{8,}(?![\w(])"
        r"|['\"][A-Za-z0-9_\-+/=]{8,}['\"]|\d{6,}(?!\d))"),
     r"\1" + _RESULT_REDACTED),
    # Audit26 platform M1: the next name/separator/query/
    # header/CLI/connection/provider shapes, mirroring
    # audit_log. Token-shaped values only where the name
    # is ambiguous, so legit result prose stays visible;
    # already-redacted values never re-match.
    (re.compile(
        '(?i)(\\b(?:(?:shared[_-]?access[_-]?signature|correspondence[_-]?address|driving[_-]?lice'
        'nce[_-]?number|driving[_-]?license[_-]?number|initialization[_-]?vector|vehicle[_-]?regi'
        'stration|decryption[_-]?material|gcp[_-]?service[_-]?account|beneficiary[_-]?account|reg'
        'istration[_-]?number|disciplinary[_-]?record|wallet[_-]?seed[_-]?phrase|registered[_-]?a'
        'ddress|credit[_-]?card[_-]?number|registration[_-]?plate|ration[_-]?card[_-]?number|cert'
        'ificate[_-]?value|shared[_-]?access[_-]?key|fingerprint[_-]?value|emergency[_-]?contact|'
        'residence[_-]?address|disability[_-]?status|available[_-]?balance|enrollment[_-]?number|'
        'green[_-]?card[_-]?number|gift[_-]?card[_-]?number|signing[_-]?material|alternate[_-]?mo'
        'bile|pregnancy[_-]?status|beneficiary[_-]?name|ethereum[_-]?address|current[_-]?location'
        '|home[_-]?coordinates|reference[_-]?number|admission[_-]?number|insurance[_-]?number|eme'
        'rgency[_-]?number|alternate[_-]?number|secondary[_-]?number|plaintext[_-]?value|service['
        '_-]?account|encryption[_-]?salt|virtual[_-]?address|payment[_-]?address|bitcoin[_-]?addr'
        'ess|geo[_-]?coordinates|closing[_-]?balance|opening[_-]?balance|passport[_-]?expiry|alte'
        'rnate[_-]?email|secondary[_-]?email|ayushman[_-]?number|guardian[_-]?mobile|landline[_-]'
        '?number|criminal[_-]?record|voice[_-]?template|marital[_-]?status|native[_-]?address|add'
        'ress[_-]?line[_-]?1|address[_-]?line[_-]?2|medical[_-]?record|blood[_-]?pressure|account'
        '[_-]?holder|advertising[_-]?id|exact[_-]?location|monthly[_-]?income|package[_-]?amount|'
        'personal[_-]?email|recovery[_-]?email|recovery[_-]?phone|nominee[_-]?mobile|primary[_-]?'
        'number|permanent[_-]?addr|encryption[_-]?iv|credential[_-]?id|face[_-]?template|iris[_-]'
        '?template|preshared[_-]?key|radius[_-]?secret|password[_-]?salt|ssh[_-]?key[_-]?value|re'
        'discli[_-]?auth|guardian[_-]?name|address[_-]?line1|health[_-]?record|crypto[_-]?wallet|'
        'device[_-]?serial|live[_-]?location|salary[_-]?amount|annual[_-]?salary|cheque[_-]?numbe'
        'r|employee[_-]?code|engine[_-]?number|msisdn[_-]?number|contact[_-]?email|primary[_-]?em'
        'ail|company[_-]?email|voter[_-]?id[_-]?card|father[_-]?mobile|mother[_-]?mobile|spouse[_'
        '-]?mobile|shipping[_-]?addr|delivery[_-]?addr|police[_-]?record|callback[_-]?url|redirec'
        't[_-]?uri|voucher[_-]?code|nominee[_-]?name|credit[_-]?score|house[_-]?number|prescripti'
        'on|expiry[_-]?month|bluetooth[_-]?id|ipv4[_-]?address|ipv6[_-]?address|credit[_-]?limit|'
        'demand[_-]?draft|iccid[_-]?number|backup[_-]?email|office[_-]?email|aadhaar[_-]?card|cla'
        'im[_-]?number|office[_-]?phone|current[_-]?addr|billing[_-]?addr|mailing[_-]?addr|webaut'
        'hn[_-]?id|retina[_-]?scan|dna[_-]?profile|cipher[_-]?text|remember[_-]?me|unlock[_-]?cod'
        'e|redeem[_-]?code|master[_-]?seed|mother[_-]?name|father[_-]?name|spouse[_-]?name|blood['
        '_-]?group|cibil[_-]?score|next[_-]?of[_-]?kin|flat[_-]?number|postal[_-]?code|sugar[_-]?'
        'level|holder[_-]?name|iban[_-]?number|card[_-]?holder|expiry[_-]?year|hardware[_-]?id|lo'
        'an[_-]?amount|roll[_-]?number|hall[_-]?ticket|visa[_-]?number|visa[_-]?expiry|imei[_-]?n'
        'umber|imsi[_-]?number|device[_-]?imei|health[_-]?card|abha[_-]?number|office[_-]?addr|st'
        'reet[_-]?addr|postal[_-]?addr|github[_-]?pat|bare[_-]?nonce|cert[_-]?value|return[_-]?ur'
        'l|tacacs[_-]?key|login[_-]?pass|uan[_-]?number|esi[_-]?number|gst[_-]?number|kyc[_-]?num'
        'ber|addr[_-]?line1|hiv[_-]?status|payee[_-]?name|cvv[_-]?number|pin[_-]?number|debit[_-]'
        '?card|upi[_-]?handle|android[_-]?id|emi[_-]?amount|utr[_-]?number|admit[_-]?card|chassis'
        '[_-]?no|vin[_-]?number|mobile[_-]?sim|phone[_-]?imei|user[_-]?email|work[_-]?email|work['
        '_-]?phone|home[_-]?phone|fax[_-]?number|court[_-]?case|fir[_-]?number|admin[_-]?user|ema'
        'il[_-]?user|pat[_-]?value|pem[_-]?value|der[_-]?value|mongo[_-]?uri|redis[_-]?url|api[_-'
        ']?value|gift[_-]?card|ipsec[_-]?psk|user[_-]?pass|pwd[_-]?value|user[_-]?salt|net[_-]?wo'
        'rth|pf[_-]?number|diagnosis|take[_-]?home|marksheet|health[_-]?id|policy[_-]?no|smtp[_-]'
        '?user|mail[_-]?user|iv[_-]?value|key[_-]?pair|amqp[_-]?url|root[_-]?key|seed[_-]?key|rel'
        'igion|zip[_-]?code|bic[_-]?code|atm[_-]?card|staff[_-]?id|pan[_-]?card|address2|ftp[_-]?'
        'user|authkey|saltkey|db[_-]?pass|ip[_-]?addr|imei[_-]?no|abha[_-]?id|uan[_-]?no|esi[_-]?'
        'no|sim[_-]?no|nonce|creds|caste|pf[_-]?no|swift|cred|micr|gaid|idfa|ctc)|(?:password|pas'
        'swd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?s'
        'ecret|private[_-]?key|credentials?|creds|cred|otp|totp|pin|mpin|cvv|psk|session|cookie|b'
        'earer|signature|github[_-]?pat|pat)|(?:password|secret|token|auth|session|cookie|bearer|'
        'otp|pin|mpin|cvv|totp|jwt|csrf|xsrf|seed|invite|refresh|private|api|key|pwd|fingerprint|'
        'certificate|cert|pem|der|iv|pat|nonce)[_-]?value|[a-z0-9]{1,32}[_-]auth)(?:\\s*(?>(?:<<=|>>='
        '|\\*\\*=|//=|\\?\\?=|\\|\\|=|&&=|!==|<=>|<->|-->|==>|->\\*|::=|:::|===|~=|!=|>=|<=|\\+=|\\.=|%=|\\'
        '^=|&=|\\|=|=~|=:|=>|->|:=|==|::|[:=\\uff1a\\uff1d\\ufe55\\ufe66]))\\s*|\\s+(?:\\.\\.\\.|[\\|\\/\\\\@#\\!\\?~'
        '\\^\\*\\+\\-_;,\\.\\u2026\\u2014\\u2013\\u2212\\u221d\\u221e\\u2236-\\u224b\\u224c-\\u2265\\u2254-\\u225f'
        '\\u2a75])\\s+))(?!\\x5bREDACTED\\x5d)(?:(?=[A-Za-z0-9_\\-+/=]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=]{'
        '0,128}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!'
        '\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\b(?:(?:shared[_-]?access[_-]?signature|correspondence[_-]?address|driving[_-]?lice'
        'nce[_-]?number|driving[_-]?license[_-]?number|initialization[_-]?vector|vehicle[_-]?regi'
        'stration|decryption[_-]?material|gcp[_-]?service[_-]?account|beneficiary[_-]?account|reg'
        'istration[_-]?number|disciplinary[_-]?record|wallet[_-]?seed[_-]?phrase|registered[_-]?a'
        'ddress|credit[_-]?card[_-]?number|registration[_-]?plate|ration[_-]?card[_-]?number|cert'
        'ificate[_-]?value|shared[_-]?access[_-]?key|fingerprint[_-]?value|emergency[_-]?contact|'
        'residence[_-]?address|disability[_-]?status|available[_-]?balance|enrollment[_-]?number|'
        'green[_-]?card[_-]?number|gift[_-]?card[_-]?number|signing[_-]?material|alternate[_-]?mo'
        'bile|pregnancy[_-]?status|beneficiary[_-]?name|ethereum[_-]?address|current[_-]?location'
        '|home[_-]?coordinates|reference[_-]?number|admission[_-]?number|insurance[_-]?number|eme'
        'rgency[_-]?number|alternate[_-]?number|secondary[_-]?number|plaintext[_-]?value|service['
        '_-]?account|encryption[_-]?salt|virtual[_-]?address|payment[_-]?address|bitcoin[_-]?addr'
        'ess|geo[_-]?coordinates|closing[_-]?balance|opening[_-]?balance|passport[_-]?expiry|alte'
        'rnate[_-]?email|secondary[_-]?email|ayushman[_-]?number|guardian[_-]?mobile|landline[_-]'
        '?number|criminal[_-]?record|voice[_-]?template|marital[_-]?status|native[_-]?address|add'
        'ress[_-]?line[_-]?1|address[_-]?line[_-]?2|medical[_-]?record|blood[_-]?pressure|account'
        '[_-]?holder|advertising[_-]?id|exact[_-]?location|monthly[_-]?income|package[_-]?amount|'
        'personal[_-]?email|recovery[_-]?email|recovery[_-]?phone|nominee[_-]?mobile|primary[_-]?'
        'number|permanent[_-]?addr|encryption[_-]?iv|credential[_-]?id|face[_-]?template|iris[_-]'
        '?template|preshared[_-]?key|radius[_-]?secret|password[_-]?salt|ssh[_-]?key[_-]?value|re'
        'discli[_-]?auth|guardian[_-]?name|address[_-]?line1|health[_-]?record|crypto[_-]?wallet|'
        'device[_-]?serial|live[_-]?location|salary[_-]?amount|annual[_-]?salary|cheque[_-]?numbe'
        'r|employee[_-]?code|engine[_-]?number|msisdn[_-]?number|contact[_-]?email|primary[_-]?em'
        'ail|company[_-]?email|voter[_-]?id[_-]?card|father[_-]?mobile|mother[_-]?mobile|spouse[_'
        '-]?mobile|shipping[_-]?addr|delivery[_-]?addr|police[_-]?record|callback[_-]?url|redirec'
        't[_-]?uri|voucher[_-]?code|nominee[_-]?name|credit[_-]?score|house[_-]?number|prescripti'
        'on|expiry[_-]?month|bluetooth[_-]?id|ipv4[_-]?address|ipv6[_-]?address|credit[_-]?limit|'
        'demand[_-]?draft|iccid[_-]?number|backup[_-]?email|office[_-]?email|aadhaar[_-]?card|cla'
        'im[_-]?number|office[_-]?phone|current[_-]?addr|billing[_-]?addr|mailing[_-]?addr|webaut'
        'hn[_-]?id|retina[_-]?scan|dna[_-]?profile|cipher[_-]?text|remember[_-]?me|unlock[_-]?cod'
        'e|redeem[_-]?code|master[_-]?seed|mother[_-]?name|father[_-]?name|spouse[_-]?name|blood['
        '_-]?group|cibil[_-]?score|next[_-]?of[_-]?kin|flat[_-]?number|postal[_-]?code|sugar[_-]?'
        'level|holder[_-]?name|iban[_-]?number|card[_-]?holder|expiry[_-]?year|hardware[_-]?id|lo'
        'an[_-]?amount|roll[_-]?number|hall[_-]?ticket|visa[_-]?number|visa[_-]?expiry|imei[_-]?n'
        'umber|imsi[_-]?number|device[_-]?imei|health[_-]?card|abha[_-]?number|office[_-]?addr|st'
        'reet[_-]?addr|postal[_-]?addr|github[_-]?pat|bare[_-]?nonce|cert[_-]?value|return[_-]?ur'
        'l|tacacs[_-]?key|login[_-]?pass|uan[_-]?number|esi[_-]?number|gst[_-]?number|kyc[_-]?num'
        'ber|addr[_-]?line1|hiv[_-]?status|payee[_-]?name|cvv[_-]?number|pin[_-]?number|debit[_-]'
        '?card|upi[_-]?handle|android[_-]?id|emi[_-]?amount|utr[_-]?number|admit[_-]?card|chassis'
        '[_-]?no|vin[_-]?number|mobile[_-]?sim|phone[_-]?imei|user[_-]?email|work[_-]?email|work['
        '_-]?phone|home[_-]?phone|fax[_-]?number|court[_-]?case|fir[_-]?number|admin[_-]?user|ema'
        'il[_-]?user|pat[_-]?value|pem[_-]?value|der[_-]?value|mongo[_-]?uri|redis[_-]?url|api[_-'
        ']?value|gift[_-]?card|ipsec[_-]?psk|user[_-]?pass|pwd[_-]?value|user[_-]?salt|net[_-]?wo'
        'rth|pf[_-]?number|diagnosis|take[_-]?home|marksheet|health[_-]?id|policy[_-]?no|smtp[_-]'
        '?user|mail[_-]?user|iv[_-]?value|key[_-]?pair|amqp[_-]?url|root[_-]?key|seed[_-]?key|rel'
        'igion|zip[_-]?code|bic[_-]?code|atm[_-]?card|staff[_-]?id|pan[_-]?card|address2|ftp[_-]?'
        'user|authkey|saltkey|db[_-]?pass|ip[_-]?addr|imei[_-]?no|abha[_-]?id|uan[_-]?no|esi[_-]?'
        'no|sim[_-]?no|nonce|creds|caste|pf[_-]?no|swift|cred|micr|gaid|idfa|ctc)|(?:password|pas'
        'swd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?s'
        'ecret|private[_-]?key|credentials?|creds|cred|otp|totp|pin|mpin|cvv|psk|session|cookie|b'
        'earer|signature|github[_-]?pat|pat))\\s+[\\(\\[\\{<\\)\\]\\}]\\s*)(?!(?:\\x5b)?(?i:REDACTED)(?:\\x5d)?(?![A-Za-z0-9]))[^\\s&;\\"\'<>'
        '\\]\\)\\}]+(\\s*[\\)\\]\\}>])'),
     r"\1" + _RESULT_REDACTED + r"\2"),
    (re.compile(
        '(?i)(\\b(?:(?:shared[_-]?access[_-]?signature|correspondence[_-]?address|driving[_-]?lice'
        'nce[_-]?number|driving[_-]?license[_-]?number|initialization[_-]?vector|vehicle[_-]?regi'
        'stration|decryption[_-]?material|gcp[_-]?service[_-]?account|beneficiary[_-]?account|reg'
        'istration[_-]?number|disciplinary[_-]?record|wallet[_-]?seed[_-]?phrase|registered[_-]?a'
        'ddress|credit[_-]?card[_-]?number|registration[_-]?plate|ration[_-]?card[_-]?number|cert'
        'ificate[_-]?value|shared[_-]?access[_-]?key|fingerprint[_-]?value|emergency[_-]?contact|'
        'residence[_-]?address|disability[_-]?status|available[_-]?balance|enrollment[_-]?number|'
        'green[_-]?card[_-]?number|gift[_-]?card[_-]?number|signing[_-]?material|alternate[_-]?mo'
        'bile|pregnancy[_-]?status|beneficiary[_-]?name|ethereum[_-]?address|current[_-]?location'
        '|home[_-]?coordinates|reference[_-]?number|admission[_-]?number|insurance[_-]?number|eme'
        'rgency[_-]?number|alternate[_-]?number|secondary[_-]?number|plaintext[_-]?value|service['
        '_-]?account|encryption[_-]?salt|virtual[_-]?address|payment[_-]?address|bitcoin[_-]?addr'
        'ess|geo[_-]?coordinates|closing[_-]?balance|opening[_-]?balance|passport[_-]?expiry|alte'
        'rnate[_-]?email|secondary[_-]?email|ayushman[_-]?number|guardian[_-]?mobile|landline[_-]'
        '?number|criminal[_-]?record|voice[_-]?template|marital[_-]?status|native[_-]?address|add'
        'ress[_-]?line[_-]?1|address[_-]?line[_-]?2|medical[_-]?record|blood[_-]?pressure|account'
        '[_-]?holder|advertising[_-]?id|exact[_-]?location|monthly[_-]?income|package[_-]?amount|'
        'personal[_-]?email|recovery[_-]?email|recovery[_-]?phone|nominee[_-]?mobile|primary[_-]?'
        'number|permanent[_-]?addr|encryption[_-]?iv|credential[_-]?id|face[_-]?template|iris[_-]'
        '?template|preshared[_-]?key|radius[_-]?secret|password[_-]?salt|ssh[_-]?key[_-]?value|re'
        'discli[_-]?auth|guardian[_-]?name|address[_-]?line1|health[_-]?record|crypto[_-]?wallet|'
        'device[_-]?serial|live[_-]?location|salary[_-]?amount|annual[_-]?salary|cheque[_-]?numbe'
        'r|employee[_-]?code|engine[_-]?number|msisdn[_-]?number|contact[_-]?email|primary[_-]?em'
        'ail|company[_-]?email|voter[_-]?id[_-]?card|father[_-]?mobile|mother[_-]?mobile|spouse[_'
        '-]?mobile|shipping[_-]?addr|delivery[_-]?addr|police[_-]?record|callback[_-]?url|redirec'
        't[_-]?uri|voucher[_-]?code|nominee[_-]?name|credit[_-]?score|house[_-]?number|prescripti'
        'on|expiry[_-]?month|bluetooth[_-]?id|ipv4[_-]?address|ipv6[_-]?address|credit[_-]?limit|'
        'demand[_-]?draft|iccid[_-]?number|backup[_-]?email|office[_-]?email|aadhaar[_-]?card|cla'
        'im[_-]?number|office[_-]?phone|current[_-]?addr|billing[_-]?addr|mailing[_-]?addr|webaut'
        'hn[_-]?id|retina[_-]?scan|dna[_-]?profile|cipher[_-]?text|remember[_-]?me|unlock[_-]?cod'
        'e|redeem[_-]?code|master[_-]?seed|mother[_-]?name|father[_-]?name|spouse[_-]?name|blood['
        '_-]?group|cibil[_-]?score|next[_-]?of[_-]?kin|flat[_-]?number|postal[_-]?code|sugar[_-]?'
        'level|holder[_-]?name|iban[_-]?number|card[_-]?holder|expiry[_-]?year|hardware[_-]?id|lo'
        'an[_-]?amount|roll[_-]?number|hall[_-]?ticket|visa[_-]?number|visa[_-]?expiry|imei[_-]?n'
        'umber|imsi[_-]?number|device[_-]?imei|health[_-]?card|abha[_-]?number|office[_-]?addr|st'
        'reet[_-]?addr|postal[_-]?addr|github[_-]?pat|bare[_-]?nonce|cert[_-]?value|return[_-]?ur'
        'l|tacacs[_-]?key|login[_-]?pass|uan[_-]?number|esi[_-]?number|gst[_-]?number|kyc[_-]?num'
        'ber|addr[_-]?line1|hiv[_-]?status|payee[_-]?name|cvv[_-]?number|pin[_-]?number|debit[_-]'
        '?card|upi[_-]?handle|android[_-]?id|emi[_-]?amount|utr[_-]?number|admit[_-]?card|chassis'
        '[_-]?no|vin[_-]?number|mobile[_-]?sim|phone[_-]?imei|user[_-]?email|work[_-]?email|work['
        '_-]?phone|home[_-]?phone|fax[_-]?number|court[_-]?case|fir[_-]?number|admin[_-]?user|ema'
        'il[_-]?user|pat[_-]?value|pem[_-]?value|der[_-]?value|mongo[_-]?uri|redis[_-]?url|api[_-'
        ']?value|gift[_-]?card|ipsec[_-]?psk|user[_-]?pass|pwd[_-]?value|user[_-]?salt|net[_-]?wo'
        'rth|pf[_-]?number|diagnosis|take[_-]?home|marksheet|health[_-]?id|policy[_-]?no|smtp[_-]'
        '?user|mail[_-]?user|iv[_-]?value|key[_-]?pair|amqp[_-]?url|root[_-]?key|seed[_-]?key|rel'
        'igion|zip[_-]?code|bic[_-]?code|atm[_-]?card|staff[_-]?id|pan[_-]?card|address2|ftp[_-]?'
        'user|authkey|saltkey|db[_-]?pass|ip[_-]?addr|imei[_-]?no|abha[_-]?id|uan[_-]?no|esi[_-]?'
        'no|sim[_-]?no|nonce|creds|caste|pf[_-]?no|swift|cred|micr|gaid|idfa|ctc)|(?:password|pas'
        'swd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?s'
        'ecret|private[_-]?key|credentials?|creds|cred|otp|totp|pin|mpin|cvv|psk|session|cookie|b'
        'earer|signature|github[_-]?pat|pat))\\s+(?:\\*\\*|__|~~|`|\\"|\'))(?!\\x5bREDACTED\\x5d)[^\\s&;\\'
        '"\'<>`*~]+(?:\\*\\*|__|~~|`|\\"|\')?'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)([?&#;](?:(?:x-amz-security-token|connection[_-]?string|client[_-]?assertion|x-amz-c'
        'redential|x-goog-signature|activation[_-]?code|x-amz-signature|awsaccesskeyid|googleacce'
        'ssid|webhook[_-]?secret|authenticator|code[_-]?verifier|saml[_-]?response|serviceticket|'
        'database[_-]?url|pairing[_-]?code|coordinates|credentials|device[_-]?code|fingerprint|in'
        'vite[_-]?code|key-pair-id|signing[_-]?key|credential|magic[_-]?link|assertion|biometric|'
        'longitude|presigned|user[_-]?code|checksum|keystore|latitude|location|passport|entropy|e'
        'xpires|keyfile|latlong|passkey|refresh|session|signing|webhook|answer|digest|income|invi'
        'te|maiden|msisdn|pepper|phrase|policy|salary|ticket|wallet|birth|iccid|vault|words|auth|'
        'card|csrf|epic|hint|hmac|ifsc|imei|mpin|ntlm|seed|totp|xprv|xsrf|2fa|cvv|dek|dob|dsn|gps'
        '|jwt|kek|mac|mfa|otp|pan|pin|psk|sid|sig|ssh|upi|vpa))=)(?!\\x5bREDACTED\\x5d)(?:(?=[A-Za-'
        'z0-9_\\-+/=]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(]'
        ')|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\b(?:(?:x[_-]?(?:api[_-]?key|auth(?:[_-]?token)?|access[_-]?token|session[_-]?id|cs'
        'rf[_-]?token|signature|hub[_-]?signature(?:[_-]?\\d+)?|key|vault[_-]?token|consul[_-]?tok'
        'en|nomad[_-]?token|goog[_-]?channel[_-]?token)|(?:stripe|slack|twilio)[_-]?signature|api'
        '[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?toke'
        'n|bearer[_-]?token|client[_-]?secret|webhook[_-]?secret|signing[_-]?key|encryption[_-]?k'
        'ey|private[_-]?token|proxy[_-]?authorization|authorization))\\s*:\\s*(?:(?:bearer|basic|to'
        'ken|apikey|api[_-]?key|hmac|oauth|digest|negotiate|ntlm)\\s+)?)(?!\\x5bREDACTED\\x5d)(?:(?='
        '[A-Za-z0-9_\\-+/=,]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=,]{0,128}?[A-Za-z])[A-Za-z0-9_\\-+/=,]{8,}(?'
        '![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\b(?:ldapsearch|snmpwalk)\\b[^|;]{0,64}?\\s-(?:w|c|A)\\s+|\\bauth[_-]?user[_-]?pass\\s+)'
        '(?!\\x5bREDACTED\\x5d)(?:(?=[A-Za-z0-9_\\-+/=]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-'
        'z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\b[a-z][a-z0-9+.\\-]{0,31}://)(?=[A-Za-z0-9._~+/=-]{0,128}?\\d)(?=[A-Za-z0-9._~+/=-]{'
        '0,128}?[A-Za-z])[A-Za-z0-9._~+/=-]{12,}@'),
     r"\1" + _RESULT_REDACTED + "@"),
    (re.compile(
        '(?i)(\\b(?:(?:passwrd|passw0rd|p@ssw0rd|p@ssword|pasword|passw|cnffjbeq|frperg|gbxra|p[ .'
        '/\\u00b7\\u2022_\\-]a[ ./\\u00b7\\u2022_\\-]s[ ./\\u00b7\\u2022_\\-]s[ ./\\u00b7\\u2022_\\-]w[ ./\\u0'
        '0b7\\u2022_\\-]o[ ./\\u00b7\\u2022_\\-]r[ ./\\u00b7\\u2022_\\-]d|s[ ./\\u00b7\\u2022_\\-]e[ ./\\u00b'
        '7\\u2022_\\-]c[ ./\\u00b7\\u2022_\\-]r[ ./\\u00b7\\u2022_\\-]e[ ./\\u00b7\\u2022_\\-]t|t[ ./\\u00b7\\'
        'u2022_\\-]o[ ./\\u00b7\\u2022_\\-]k[ ./\\u00b7\\u2022_\\-]e[ ./\\u00b7\\u2022_\\-]n|pass[/.\\u00b7\\'
        'u2022 _-]word)|(?:[^\\x00-\\x7f\\s]assword|p[^\\x00-\\x7f\\s]ssword|pa[^\\x00-\\x7f\\s]sword|pas['
        '^\\x00-\\x7f\\s]word|pass[^\\x00-\\x7f\\s]ord|passw[^\\x00-\\x7f\\s]rd|passwo[^\\x00-\\x7f\\s]d|pass'
        'wor[^\\x00-\\x7f\\s]|[^\\x00-\\x7f\\s]ecret|s[^\\x00-\\x7f\\s]cret|se[^\\x00-\\x7f\\s]ret|sec[^\\x00-'
        '\\x7f\\s]et|secr[^\\x00-\\x7f\\s]t|secre[^\\x00-\\x7f\\s]|[^\\x00-\\x7f\\s]oken|t[^\\x00-\\x7f\\s]ken|'
        'to[^\\x00-\\x7f\\s]en|tok[^\\x00-\\x7f\\s]n|toke[^\\x00-\\x7f\\s]|[^\\x00-\\x7f\\s]redential|c[^\\x00'
        '-\\x7f\\s]edential|cr[^\\x00-\\x7f\\s]dential|cre[^\\x00-\\x7f\\s]ential|cred[^\\x00-\\x7f\\s]ntial'
        '|crede[^\\x00-\\x7f\\s]tial|creden[^\\x00-\\x7f\\s]ial|credent[^\\x00-\\x7f\\s]al|credenti[^\\x00-'
        '\\x7f\\s]l|credentia[^\\x00-\\x7f\\s]))(?:\\s*(?>(?:<<=|>>=|\\*\\*=|//=|\\?\\?=|\\|\\|=|&&=|!==|<=>|<->'
        '|-->|==>|->\\*|::=|:::|===|~=|!=|>=|<=|\\+=|\\.=|%=|\\^=|&=|\\|=|=~|=:|=>|->|:=|==|::|[:=\\uff1a\\'
        'uff1d\\ufe55\\ufe66]))\\s*|\\s+(?:\\.\\.\\.|[\\|\\/\\\\@#\\!\\?~\\^\\*\\+\\-_;,\\.\\u2026\\u2014\\u2013\\u2212\\'
        'u221d\\u221e\\u2236-\\u224b\\u224c-\\u2265\\u2254-\\u225f\\u2a75])\\s+))(?!\\x5bREDACTED\\x5d)(?:(?'
        '=[A-Za-z0-9_\\-+/=]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}('
        '?![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '(?i)(?:(?=[A-Za-z0-9_\\-+/=]{0,128}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\\-'
        '+/=]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))\\s*=\\s*(?:drowssap|terces'
        '|nekot)\\b'),
     _RESULT_REDACTED),
    (re.compile(
        '(?i)(\\b(?:(?:shared[_-]?access[_-]?signature|correspondence[_-]?address|driving[_-]?lice'
        'nce[_-]?number|driving[_-]?license[_-]?number|initialization[_-]?vector|vehicle[_-]?regi'
        'stration|decryption[_-]?material|gcp[_-]?service[_-]?account|beneficiary[_-]?account|reg'
        'istration[_-]?number|disciplinary[_-]?record|wallet[_-]?seed[_-]?phrase|registered[_-]?a'
        'ddress|credit[_-]?card[_-]?number|registration[_-]?plate|ration[_-]?card[_-]?number|cert'
        'ificate[_-]?value|shared[_-]?access[_-]?key|fingerprint[_-]?value|emergency[_-]?contact|'
        'residence[_-]?address|disability[_-]?status|available[_-]?balance|enrollment[_-]?number|'
        'green[_-]?card[_-]?number|gift[_-]?card[_-]?number|signing[_-]?material|alternate[_-]?mo'
        'bile|pregnancy[_-]?status|beneficiary[_-]?name|ethereum[_-]?address|current[_-]?location'
        '|home[_-]?coordinates|reference[_-]?number|admission[_-]?number|insurance[_-]?number|eme'
        'rgency[_-]?number|alternate[_-]?number|secondary[_-]?number|plaintext[_-]?value|service['
        '_-]?account|encryption[_-]?salt|virtual[_-]?address|payment[_-]?address|bitcoin[_-]?addr'
        'ess|geo[_-]?coordinates|closing[_-]?balance|opening[_-]?balance|passport[_-]?expiry|alte'
        'rnate[_-]?email|secondary[_-]?email|ayushman[_-]?number|guardian[_-]?mobile|landline[_-]'
        '?number|criminal[_-]?record|voice[_-]?template|marital[_-]?status|native[_-]?address|add'
        'ress[_-]?line[_-]?1|address[_-]?line[_-]?2|medical[_-]?record|blood[_-]?pressure|account'
        '[_-]?holder|advertising[_-]?id|exact[_-]?location|monthly[_-]?income|package[_-]?amount|'
        'personal[_-]?email|recovery[_-]?email|recovery[_-]?phone|nominee[_-]?mobile|primary[_-]?'
        'number|permanent[_-]?addr|encryption[_-]?iv|credential[_-]?id|face[_-]?template|iris[_-]'
        '?template|preshared[_-]?key|radius[_-]?secret|password[_-]?salt|ssh[_-]?key[_-]?value|re'
        'discli[_-]?auth|guardian[_-]?name|address[_-]?line1|health[_-]?record|crypto[_-]?wallet|'
        'device[_-]?serial|live[_-]?location|salary[_-]?amount|annual[_-]?salary|cheque[_-]?numbe'
        'r|employee[_-]?code|engine[_-]?number|msisdn[_-]?number|contact[_-]?email|primary[_-]?em'
        'ail|company[_-]?email|voter[_-]?id[_-]?card|father[_-]?mobile|mother[_-]?mobile|spouse[_'
        '-]?mobile|shipping[_-]?addr|delivery[_-]?addr|police[_-]?record|callback[_-]?url|redirec'
        't[_-]?uri|voucher[_-]?code|nominee[_-]?name|credit[_-]?score|house[_-]?number|prescripti'
        'on|expiry[_-]?month|bluetooth[_-]?id|ipv4[_-]?address|ipv6[_-]?address|credit[_-]?limit|'
        'demand[_-]?draft|iccid[_-]?number|backup[_-]?email|office[_-]?email|aadhaar[_-]?card|cla'
        'im[_-]?number|office[_-]?phone|current[_-]?addr|billing[_-]?addr|mailing[_-]?addr|webaut'
        'hn[_-]?id|retina[_-]?scan|dna[_-]?profile|cipher[_-]?text|remember[_-]?me|unlock[_-]?cod'
        'e|redeem[_-]?code|master[_-]?seed|mother[_-]?name|father[_-]?name|spouse[_-]?name|blood['
        '_-]?group|cibil[_-]?score|next[_-]?of[_-]?kin|flat[_-]?number|postal[_-]?code|sugar[_-]?'
        'level|holder[_-]?name|iban[_-]?number|card[_-]?holder|expiry[_-]?year|hardware[_-]?id|lo'
        'an[_-]?amount|roll[_-]?number|hall[_-]?ticket|visa[_-]?number|visa[_-]?expiry|imei[_-]?n'
        'umber|imsi[_-]?number|device[_-]?imei|health[_-]?card|abha[_-]?number|office[_-]?addr|st'
        'reet[_-]?addr|postal[_-]?addr|github[_-]?pat|bare[_-]?nonce|cert[_-]?value|return[_-]?ur'
        'l|tacacs[_-]?key|login[_-]?pass|uan[_-]?number|esi[_-]?number|gst[_-]?number|kyc[_-]?num'
        'ber|addr[_-]?line1|hiv[_-]?status|payee[_-]?name|cvv[_-]?number|pin[_-]?number|debit[_-]'
        '?card|upi[_-]?handle|android[_-]?id|emi[_-]?amount|utr[_-]?number|admit[_-]?card|chassis'
        '[_-]?no|vin[_-]?number|mobile[_-]?sim|phone[_-]?imei|user[_-]?email|work[_-]?email|work['
        '_-]?phone|home[_-]?phone|fax[_-]?number|court[_-]?case|fir[_-]?number|admin[_-]?user|ema'
        'il[_-]?user|pat[_-]?value|pem[_-]?value|der[_-]?value|mongo[_-]?uri|redis[_-]?url|api[_-'
        ']?value|gift[_-]?card|ipsec[_-]?psk|user[_-]?pass|pwd[_-]?value|user[_-]?salt|net[_-]?wo'
        'rth|pf[_-]?number|diagnosis|take[_-]?home|marksheet|health[_-]?id|policy[_-]?no|smtp[_-]'
        '?user|mail[_-]?user|iv[_-]?value|key[_-]?pair|amqp[_-]?url|root[_-]?key|seed[_-]?key|rel'
        'igion|zip[_-]?code|bic[_-]?code|atm[_-]?card|staff[_-]?id|pan[_-]?card|address2|ftp[_-]?'
        'user|authkey|saltkey|db[_-]?pass|ip[_-]?addr|imei[_-]?no|abha[_-]?id|uan[_-]?no|esi[_-]?'
        'no|sim[_-]?no|nonce|creds|caste|pf[_-]?no|swift|cred|micr|gaid|idfa|ctc)|(?:password|pas'
        'swd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?s'
        'ecret|private[_-]?key|credentials?|creds|cred|otp|totp|pin|mpin|cvv|psk|session|cookie|b'
        'earer|signature|github[_-]?pat|pat))\\s*:\\s*!!binary\\s+)[A-Za-z0-9+/=]{8,}'),
     r"\1" + _RESULT_REDACTED),
    (re.compile(
        '\\bsntryu_[A-Za-z0-9_\\-]{16,}|\\bNRAK-[A-Za-z0-9_\\-]{16,}|\\bdp\\.(?:st|sa|pt)\\.[A-Za-z0-9_\\'
        '-]{16,}|\\btskey-(?:auth|api|client)-[A-Za-z0-9_\\-]{16,}|\\bops_eyJ[A-Za-z0-9_\\-]{16,}|\\bw'
        'andb_v1_[A-Za-z0-9_\\-]{16,}|\\bKGAT_[A-Za-z0-9_\\-]{16,}|\\bABSK[A-Za-z0-9_\\-]{16,}|\\bcfat_'
        '[A-Za-z0-9_\\-]{16,}|\\bpdl_live_apikey_[A-Za-z0-9_\\-]{16,}|\\bpolar_oat_[A-Za-z0-9_\\-]{16,'
        '}|\\bhcaik_[A-Za-z0-9_\\-]{16,}|\\bsdk-[A-Za-z0-9]{32,}|\\bapi-[A-Za-z0-9]{32,}|\\bsecret-[A-'
        'Za-z0-9]{32,}|\\bglc_eyJ[A-Za-z0-9_\\-]{16,}|\\bak-[A-Za-z0-9]{32,}|\\bas-[A-Za-z0-9]{32,}|\\'
        'bsecret-token-live-[A-Za-z0-9_\\-]{16,}|\\bxaat-[0-9a-fA-F][0-9a-fA-F\\-]{19,}|\\bst\\.[A-Za-'
        'z0-9_\\-]{16,}\\.[A-Za-z0-9_\\-]{16,}\\.[A-Za-z0-9_\\-]{16,}|\\bsk_car_[A-Za-z0-9_\\-]{16,}|\\bsk_[A-Za-z0-9]{32,}|\\b('
        '?:sk|rk)_test_[A-Za-z0-9_\\-]{16,}|\\bglcbt-[A-Za-z0-9_\\-]{16,}|\\bglagent-[A-Za-z0-9_\\-]{1'
        '6,}|\\b00(?![0-9]{2})(?=[A-Za-z0-9_\\-]{0,40}?\\d)(?=[A-Za-z0-9_\\-]{0,40}?[A-Za-z])[A-Za-z0-9_\\-]{40}(?![A-Za-z0-9_\\-])|'
        '(?<![A-Za-z0-9])[0-9](?![0-9]{3})(?=[A-Za-z0-9]{0,28}?\\d)(?=[A-Za-z0-9]{0,28}?[A-Za-z])[A-Za-z0-9]{1'
        '8,28}_(?=(?:[A-Za-z0-9_\\-]{0,16}?\\d){3})[A-Za-z0-9_\\-]{20,48}|\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0'
        '-9a-fA-F]{12}:[0-9a-fA-F]{32,}'),
     _RESULT_REDACTED),
    (re.compile(
        '\\$scrypt\\$[^\\s$]{1,64}\\$[^\\s$]{1,64}\\$[A-Za-z0-9+/=_-]{8,}|\\bscrypt:\\d+:\\d+:\\d+\\$[^\\s$]{'
        '1,64}\\$[A-Za-z0-9+/=_-]{8,}|\\bpbkdf2:(?:sha256|sha1|sha512):\\d+\\$[^\\s$]{1,64}\\$[A-Za-z0-'
        '9+/=_-]{8,}|\\bscrypt\\$\\d+\\$\\d+\\$\\d+\\$[^\\s$]{1,64}\\$[A-Za-z0-9+/=_-]{8,}|\\bbcrypt_sha256\\'
        '$\\$2[aby]\\$\\d{2}\\$[./A-Za-z0-9]{40,}|\\bAQAAAA[A-Za-z0-9+/=_-]{20,}|\\{SSHA(?:512)?\\}[A-Za'
        '-z0-9+/=_-]{16,}|\\{SHA\\}[A-Za-z0-9+/=_-]{16,}|\\*[0-9a-fA-F]{40}\\b|\\bmd5[0-9a-fA-F]{32}\\b'
        '|\\b0x[0-9a-fA-F]{64}\\b|\\b(?:yprv|zprv|tprv|vprv)[A-Za-z0-9]{80,}|\\b[5KL][1-9A-H'
        'J-NP-Za-km-z]{50,51}\\b'),
     _RESULT_REDACTED),
)
_LONG_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_\-+/=])"
    r"(?=[A-Za-z0-9_\-+/=]*[A-Za-z])"
    r"(?=[A-Za-z0-9_\-+/=]*\d)"
    r"[A-Za-z0-9][A-Za-z0-9_\-+/=]{19,}"
    r"(?![A-Za-z0-9_\-+/=])")

# Audit26 platform L6: per-pattern trigger prefilters.
# Every pattern above used to sub() over the whole string
# (~25 us/char worst shapes, ~12 us/char innocent long
# text). Each entry below is a tuple of groups; a pattern
# runs only when EVERY group has a hit in the folded text
# (substring, or the one regex group for the provider
# shapes whose necessary condition is structural). Each
# trigger is a necessary condition of its pattern -- a
# name stem the pattern literally requires, a separator
# it cannot match without -- so a skipped pattern could
# not have matched; detection is unchanged (differential-
# tested). Folded text lowercases after mapping the four
# Unicode chars Python re IGNORECASE equates with ASCII
# letters (long s, Kelvin sign, dotted/dotless i), so a
# disguised name still triggers its pattern. When an
# earlier pattern rewrites the text the fold is recomputed,
# so a match an earlier redaction creates is still seen.
_CRED_NAMES = ("password", "passwd", "pwd", "passphrase",
               "secret", "token", "api", "access", "auth",
               "client", "private", "otp", "totp", "psk")
_YAML_NAMES = ("password", "passwd", "pwd", "secret",
               "token", "api", "passphrase", "mnemonic",
               "vpa", "account", "mobile", "aadhar",
               "residential", "address", "nonce")
_SHORT_NAMES = ("password", "passwd", "pwd", "secret",
                "token", "otp", "totp", "pin", "mpin",
                "psk")
# Audit27 platform L6: value/separator necessary
# conditions for the name+separator assignment patterns
# (25/31/32/33/36/37/40). Their value arm is always a
# digit-bearing token, a quoted 8+ token, or 6+ digits,
# and their separator arm always carries an operator/
# symbol character -- so combining-mark, RTL-control,
# i18n-name and control-word text (no digit, no quoted
# token, often no separator) skips the 1-5k-char regexes
# whole. Exact necessary conditions, differential-tested
# against the ungated patterns.
_VALUE_GATE_RE = re.compile(
    r"[0-9]|['\"][A-Za-z0-9_\-+/=]{8,}['\"]"
    # An earlier pattern's [REDACTED] placeholder is a
    # value these patterns still rewrite around (the
    # Audit26-pinned "password: [REDACTED] [REDACTED]"
    # YAML/anchor outputs); keep them running then.
    r"|\[REDACTED\]"
    # Merge v94: Audit27 Mediums widened these patterns
    # to alpha passphrase values; name/separator
    # adjacency is the other necessary condition.
    r"|(?i:(?:password|passwd|pass|pwd|secret|token|api|access|auth|client|private|cookie|session|csrf|xsrf|jwt|mnemonic|seed|recovery|backup|dsn|database|connection|magic|key|code|aws|encryption|master|license|licence|signing|otp|totp|credential|service|pin|vpa|virtual|payment|address|account|acct|aadhar|aadhaar|gst|mobile|phone|contact|whatsapp|email|mail|coordinates|lat|serial|nonce|bank|wallet|balance|security|maiden|pet|first|psk|xprv|chain|entropy|iccid|msisdn|national|cif|loan|policy|vehicle|chassis|epf|uan|esic|micr|dl|ration|sim|bluetooth|tax|value|mpin|cvv|upi|passport|voter|epic|date|birth|latitude|longitude|mac|ssn|routing|decryption|consumer|merchant|salt|answer|sid|hint|question|words|bytes|header|file|path|pem|json|number|name|school|q)[a-z0-9_\- ]{0,24}\\?['\"`]?\s*(?::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d]|\s+(?:is|was|equals|equal\s+to|set\s+to)\s+))")
_SEPARATOR_GATE_RE = re.compile(
    r"[:=<>!~+\-*/%&|^?.,;@#\\_"
    r"\uff1a\uff1d\ufe55\ufe66\u2026\u2014\u2013"
    r"\u2212\u221d\u221e\u2236-\u224b\u224c-\u2265"
    r"\u2254-\u225f\u2a75]")
# Pattern 25's value arm needs no digit (password=
# abcdefgh redacts), so its gate is name/separator
# adjacency instead: a credential name stem, up to 24
# name characters, then the separator operator. URL
# /token/ and i18n-name near-misses have no such
# adjacency; every name alternative in the pattern
# contains one of these stems within 24 chars of its
# separator. (Task 587: a new name family added to
# pattern 25 needs its stem here too.)
_NAME_SEPARATOR_GATE_RE = re.compile(
    r"(?:password|passwd|pass|pwd|secret|token|api|"
    r"access|auth|client|private|cookie|session|csrf|"
    r"xsrf|jwt|mnemonic|seed|recovery|backup|dsn|"
    r"database|connection|magic|key|code|aws|"
    r"encryption|master|license|licence|signing|otp|"
    r"totp|credential|service|pin|vpa|virtual|"
    r"payment|address|account|acct|aadhar|aadhaar|"
    r"gst|mobile|phone|contact|whatsapp|email|mail|"
    r"coordinates|lat|serial|nonce|bank|wallet|"
    r"balance|security|maiden|pet|first|psk|xprv|"
    r"chain|entropy|iccid|msisdn|national|cif|loan|"
    r"policy|vehicle|chassis|epf|uan|esic|micr|dl|"
    r"ration|sim|bluetooth|tax|value|mpin|cvv|upi|"
    r"passport|voter|epic|date|birth|latitude|"
    r"longitude|mac|ssn|routing|decryption|consumer|"
    r"merchant|salt|answer|sid|hint|question|words|"
    r"bytes|header|file|path|pem|json|number|name|"
    r"school|q)"
    r"[a-z0-9_\- ]{0,24}\\?['\"`]?\s*"
    r"(?::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])",
    re.IGNORECASE)
_RESULT_PATTERN_TRIGGERS = (
    (("private key",),),                       # PEM block
    (("bearer",),),
    (("authorization",),),
    (("cookie",),),
    (("://",),),                               # URI userinfo
    # Audit27 platform M1 patterns inserted above.
    # Audit28 platform L6: exact necessary-condition
    # triggers for the always-run Audit27 patterns
    # (5, 7, 8-25); combining-script / control-word /
    # long-query text skips them whole. Differential-
    # tested against the ungated patterns.
    # 5 name+sep27: every value arm carries a digit or
    # a quoted value.
    ((re.compile(r"[0-9'\"]"),),),
    (("--",),),                                # CLI27
    # 7 provider27: a literal prefix (folded), or a
    # case-sensitive structural prefix (regex on text).
    (("jina_", "phx_", "tfp_", "pul-", "ddp_", "fm1_",
      "pat", "atctt", "key-", "organizations/", "xai-",
      "gsk_", "sbp_", "npm_", "aiza", "sg.", "sntrys_",
      "hf_", "dckr_pat_", "hv", "k_live_", "k_test_",
      "rzp_", "re_", "pplx-", "lin_api_", "lsv2_",
      "ntn_", "figd_", "secret_", "xapp-", "discord",
      "pypi-", "pa-", "rnd_", "pcsk_", "exa_",
      re.compile(r"do[opr]_v1_|BSA|prod:|SK|NRAK-")),),
    (("<meta", "<input"),),                    # 8 meta/input name
    (("<meta", "<input"),),                    # 9 meta/input value
    (("/password/", "/passwd/", "/token/", "/secret/",
      "/api-key/", "/api_key/", "/apikey/", "/auth/",
      "/otp/", "/pin/", "/cvv/", "/reset/",
      "/magic-link/", "/magic_link/", "/magiclink/",
      "/session/", "/credential/"),),         # 10 URL path
    (("content-disposition",),),               # 11 multipart
    ((":",),),                                 # 12 pgpass
    (("requirepass",),),                       # 13
    (("db.auth",),),                           # 14
    (("identified",),),                        # 15 IDENTIFIED BY
    (("configure",),),                         # 16 aws configure
    (("securestring",),),                      # 17 ConvertTo-SecureString
    (("ansible_vault",),),                     # 18
    (("age-encryption",),),                    # 19
    (("enc[",),),                              # 20 ENC[
    (("<![cdata[",),),                         # 21 XML CDATA
    (("](",),),                                # 22 markdown link
    (("password", "passwd", "secret", "token", "api",
      "auth", "otp", "pin"),),                 # 23 hex assignment
    (("xn--",),),                              # 24 xn-- assignment
    (("aws_secret", "aws_session"),),          # 25 aws space form
    (_YAML_NAMES,
     (re.compile(r"[:\uff1a]\s*(?:[|>]|!!str)"),)),  # 5
    (("--",),),                                # CLI flags
    (("-p",),),                                # -p <value>
    (("--user", "-u"),),
    (("code=",),),                             # ?code=
    (_CRED_NAMES, (":", "="), ("'" * 3, '"' * 3)),
    (_CRED_NAMES, (":", "="), ("&",)),         # YAML anchor
    (_CRED_NAMES, (":", "="), ("{",)),         # brace value
    (_CRED_NAMES,),                            # hai / space
    (("mera", "meri", "apna", "apni", "uska", "uski",
      "tumhara", "tumhari"),),
    (("otp", "totp", "pin"),),
    (("\u092a\u093e\u0938\u0935\u0930\u094d\u0921",
      "\u0913\u091f\u0940\u092a\u0940",
      "\u092a\u093f\u0928",
      "\u091f\u094b\u0915\u0928",
      "\u0938\u0947\u0915\u094d\u0930\u0947\u091f",
      "\u0938\u093f\u0915\u094d\u0930\u0947\u091f"),),
    (("-p",),),                                # -p<attached>
    (("mysql", "mariadb"), ("-p",)),
    (("?", "&", "#", ";"), ("=",),
     ("auth", "session", "sid", "key", "signature",
      "secret", "token", "password", "api", "access",
      "code", "otp", "pin", "cvv", "mpin")),
    (("<input",),),
    (("<input",),),
    (_SHORT_NAMES,),                           # ye-hai form
    (_SHORT_NAMES,),                           # batao form
    (("\u09aa\u09be\u09b8\u0993\u09df\u09be\u09b0\u09cd\u09a1",
      "\u0b95\u0b9f\u0bb5\u0bc1\u0b9a\u0bcd\u0b9a\u0bca\u0bb2\u0bcd",
      "\u0aaa\u0abe\u0ab8\u0ab5\u0ab0\u0acd\u0aa1",
      "\u0a2a\u0a3e\u0a38\u0a35\u0a30\u0a21",
      "\u0caa\u0cbe\u0cb8\u0ccd\u0cb5\u0cb0\u0ccd\u0ca1\u0ccd",
      "\u0d2a\u0d3e\u0d38\u0d4d\u0d35\u0d47\u0d21\u0d4d",
      "\u067e\u0627\u0633 \u0648\u0631\u0688",
      "\u067e\u0627\u0633\u0648\u0631\u0688",
      "\u0c2a\u0c3e\u0c38\u0c4d\u0c35\u0c30\u0c4d\u0c21\u0c4d",
      "\u0b2a\u0b3e\u0b38\u0b71\u0b3e\u0b30\u0b4d\u0b21"),),
    # Credential assignments: a name stem AND a separator.
    ((_NAME_SEPARATOR_GATE_RE,),),             # 25 cred
    (("[",), _YAML_NAMES),                     # db[password]=
    (_YAML_NAMES, ("is", "was", "equals")),
    (("mnemonic", "seed", "recovery", "backup",
      "security", "passphrase", "words"),
     ("is", "was", "equals")),
    # Provider prefixes: a literal prefix, or the
    # structural telegram/discord shapes (regex group).
    (("ghp_", "gho_", "ghu_", "ghs_", "ghr_",
      "github_pat_", "sk-", "gb_live_", "gb_test_",
      "whsec_", "lin_api_", "ntn_", "secret_", "figd_",
      "pmak-", "glrt-", "gldt-", "glpat-", "xox",
      "xapp-", "eyj", "pplx-", "r8_", "sb_secret_",
      "ya29.", "eaa", "dapi", "hrku-", "x-amz-",
      "x-goog-", "sig=", "csk-", "tvly-", "fc-",
      "lsv2_pt_", "lsv2_sk_", "pa-", "jina_",
      "apify_api_", "pcsk_", "sntrys_", "phx_",
      "cfpat-", "pscale_tkn_", "pscale_pw_", "rnd_",
      "npg_", "api.telegram", "hooks.zapier",
      "maker.ifttt", "mfa.", "akia", "asia", "abia",
      "acca", "agpa", "aida", "aipa", "anpa", "anva",
      "apka", "aroa", "asca", "access_token$",
      "amzn.mws.", "do_v1_", "dop_v1_", "dor_v1_",
      "pat-", "glsa_", "$", "xprv", "xkeysib-",
      "key-", "igqvj", "outlook.", "1//0", "shppa_",
      "pbkdf2_", "atatt3xffgf0", "nfp_", "flyv1",
      "fo1_", "ddo_", "cfsk_", "tr_prod_", "tr_dev_",
      "signkey-", "fw_", "apa91b",
      re.compile(r"\d{5,12}:"
                 r"|[A-Za-z0-9_\-]{24,28}\."
                 r"[A-Za-z0-9_\-]{6}\.")),),
    # Audit26 Mediums (Task 575) appended 15 patterns after
    # the 30 above; Task 579's trigger table predates them.
    # Merge v91 (Task 581) realigns: cheap necessary-condition
    # triggers where the shape is obvious, () = always run
    # (v90 behaviour) where a trigger could miss a disguised
    # or unicode-only separator/name. Detection unchanged.
    (("account", "shared"), ("=",)),          # 30 conn-string
    ((_VALUE_GATE_RE,), (_SEPARATOR_GATE_RE,)),  # 31
    (("key",), (":", "=", "-"),
     (_VALUE_GATE_RE,)),                       # 32 *_key
    ((_VALUE_GATE_RE,), (_SEPARATOR_GATE_RE,)),  # 33
    # 34/35: name, whitespace, then the bracket /
    # markdown marker itself (Audit27 L6 exact gate).
    ((re.compile(r"\s[(\[{<)\]}]"),),),
    ((re.compile(r'\s(?:\*\*|__|~~|`|"|\')'),),),
    (("?", "&", "#", ";"), ("=",),
     (_VALUE_GATE_RE,)),                       # 36 query
    ((":",), (_VALUE_GATE_RE,)),               # 37 header
    (("ldapsearch", "snmpwalk", "auth"),),     # 38 CLI
    (("://",), ("@",)),                        # 39 URI token
    ((_VALUE_GATE_RE,), (_SEPARATOR_GATE_RE,)),  # 40
    (("drowssap", "terces", "nekot"),),        # 41 reversed
    (("!!binary",),),                          # 42 yaml binary
    # 43 provider bare: a literal prefix, or a digit
    # (every structural arm carries one).
    (("sntryu_", "nrak-", "dp.st.", "dp.sa.", "dp.pt.",
      "tskey-", "ops_eyj", "wandb_v1_", "kgat_", "absk",
      "cfat_", "pdl_live_apikey_", "polar_oat_",
      "hcaik_", "sdk-", "api-", "secret-", "glc_eyj",
      "ak-", "as-", "secret-token-live-", "xaat-",
      "st.", "sk_car_", "sk_", "sk_test_", "rk_test_",
      "glcbt-", "glagent-",
      re.compile(r"[0-9]")),),
    (("$", "{", "*", "md5", "0x", "yprv", "zprv",
      "tprv", "vprv", "5", "k", "l"),),         # 44 hashes/WIF
)

# Audit29 platform L6: value-adjacency gate for the
# name+separator patterns (5/52/54/57/58/61) and
# token-adjacency gates for the provider patterns
# (7/64) and hash pattern (65). URL-dense text
# (https://example.invalid/path?x=1&y=2 ...) triggered
# them on a bare digit / "pat" in /path / single-letter
# parts and paid the full regexes; every arm of these
# patterns carries a separator-adjacent value token, a
# bracketed/CSV/quoted/i18n special form, a provider
# prefix glued to a token run, or a hash shape -- the
# gates below are those necessary conditions.
# Differential-tested against the ungated patterns.
_VALUE_ADJACENCY_GATE_RE = re.compile(
    r"(?:[:=<>]{1,3}\s*['\"\`]?\s*[A-Za-z0-9]"
    r"[A-Za-z0-9_\-+/=]{2,}"
    r"|[:=]\s*&[A-Za-z0-9]{3,}"
    r"|[:=]\s*(?:[0-9a-fA-F]{2}[ ]){3,}"
    r"|\s(?:is|was|equals|equal\s+to|set\s+to|hai|batao)"
    r"\s+['\"\`]?\s*[A-Za-z0-9][A-Za-z0-9_\-+/=]{2,}"
    r"|--[A-Za-z0-9_\-]+\s+['\"\`]?\s*[A-Za-z0-9]"
    r"[A-Za-z0-9_\-+/=]{2,}"
    r"|[\[({<*`'\"]|[,;|]|[^\x00-\x7f]|\[REDACTED\])",
    re.IGNORECASE)
_PROVIDER27_GATE_RE = re.compile(
    r"(?:jina_|phx_|tfp_|pul-|ddp_|fm1_|pat|atctt|key-"
    r"|organizations/|xai-|gsk_|sbp_|npm_|aiza|sg\."
    r"|sntrys_|hf_|dckr_pat_|hv|k_live_|k_test_|rzp_"
    r"|re_|pplx-|lin_api_|lsv2_|ntn_|figd_|secret_"
    r"|xapp-|discord|pypi-|pa-|rnd_|pcsk_|exa_"
    r"|do[opr]_v1_|bsa|prod:|sk|nrak-)"
    r"[A-Za-z0-9_\-+/=.]{8,}", re.IGNORECASE)
_PROVIDER_BARE_GATE_RE = re.compile(
    r"(?:sntryu_|nrak-|dp\.(?:st|sa|pt)\.|tskey-"
    r"|ops_eyj|wandb_v1_|kgat_|absk|cfat_"
    r"|pdl_live_apikey_|polar_oat_|hcaik_|sdk-|api-"
    r"|secret-|glc_eyj|ak-|as-|secret-token-live-"
    r"|xaat-|st\.|sk_car_|sk_|sk_test_|rk_test_"
    r"|glcbt-|glagent-)[A-Za-z0-9_\-+/=.]{8,}"
    r"|\d{5,12}:|[A-Za-z0-9_\-]{24,28}\."
    r"[A-Za-z0-9_\-]{6}\.", re.IGNORECASE)
_HASH_GATE_RE = re.compile(
    r"\$|scrypt|pbkdf2|aqaaaa|\{ssha|\{sha\}"
    r"|\*[0-9a-f]{40}|md5[0-9a-f]{32}"
    r"|0x[0-9a-f]{64}|[yztv]prv"
    r"|[5kl][1-9a-hj-np-za-km-z]{50}", re.IGNORECASE)


def _audit29_gate_triggers():
    triggers = list(_RESULT_PATTERN_TRIGGERS)
    for index in (5, 52, 54, 57, 58, 61):
        triggers[index] = triggers[index] + (
            (_VALUE_ADJACENCY_GATE_RE,),)
    triggers[7] = ((_PROVIDER27_GATE_RE,),)
    triggers[64] = ((_PROVIDER_BARE_GATE_RE,),)
    triggers[65] = ((_HASH_GATE_RE,),)
    return tuple(triggers)


# Merge v100: Audit29 L6 gates missed . =. separators
# and next provider shapes (differential tests);
# correctness wins, gates not applied.

# Audit30 platform L5: exact necessary-condition gates
# for the dense-shape CPU costs (XML-attr/quoted-JSON
# dense, keycap-flag runs, i18n-name dense, name-sep
# near-miss). Unlike the Audit29 adjacency gate, each
# gate below is derived from the pattern's own value/
# name arms, so a match always satisfies it:
# 5: every value arm carries a digit, a quoted 16+
#    alpha token, or a quoted 8+ symbol token, and
#    every name carries a letter (keycap/flag runs
#    have none).
# 23: spaced hex pairs. 34/48: exact name + word
#    separator + quoted-8/token-8-digit value.
# 43/44: hai/tha/thi resp. batao/dedo word required.
# 46: a separator-adjacent candidate name that the
#    pattern's own name alternation accepts whole
#    (passwordx/passw0rd/kata sandi near-misses skip).
# 47: closing bracket + separator required.
# 52/53/54/57/58/61: separator-adjacent value token
#    (8+ digit+letter, quoted 8+, 6+ digits, or 16+
#    alpha) -- short abc values beside a separator
#    skip. 64: every arm carries a 16+ token run with
#    a digit/underscore/hyphen or a literal prefix
#    (a pure alpha run cannot match).
# 65: hash shapes (the Audit29 hash gate, exact here).
# Differential-tested gated vs ungated; caps unchanged.
_P5_VALUE_GATE_RE = re.compile(
    r"[0-9]|['\"][A-Za-z]{16,}['\"]"
    r"|['\"](?=[^\s'\"]{0,64}[!@#$%^&*~])"
    r"[^\s'\"]{8,}['\"]")
_LETTER_GATE_RE = re.compile(r"[^\W\d_]")
_HEX_PAIRS_GATE_RE = re.compile(
    r"(?:[0-9a-fA-F]{2}[ ]){7,}[0-9a-fA-F]{2}")
_VALUE_SHAPE30 = (
    r"(?:['\"][^'\"]{8,}['\"]"
    r"|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)"
    r"(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])"
    r"[A-Za-z0-9_\-+/=]{8,})")
_NAME_WS_VALUE_GATE_RE = re.compile(
    r"\b(?:password|passwd|pwd|passphrase|secret|token"
    r"|api[_-]?key|access[_-]?token|auth[_-]?token"
    r"|client[_-]?secret|private[_-]?key|otp|totp|psk)"
    r"(?:\s+(?:hai|tha|thi|\u0939\u0948)\s*[:=]?\s*|\s+)"
    + _VALUE_SHAPE30, re.IGNORECASE)
_NAME_IS_VALUE_GATE_RE = re.compile(
    r"\b(?:[a-z0-9]+[_\-]?)?(?:password|passwd|pwd"
    r"|secret|token|api[_\-]?key|passphrase|mnemonic"
    r"|vpa|account[_\-]?no|mobile[_\-]?no|aadhar"
    r"|residential[_\-]?address|nonce[_\-]?value)"
    r"\s+(?:is|was|equals)\s+" + _VALUE_SHAPE30,
    re.IGNORECASE)
_SEP_VALUE_GATE_RE = re.compile(
    r"(?:[:=,;|<>\uff1a\uff1d\ufe55\ufe66]\s*"
    r"|\s(?:\.\.\.|[|/\\@#!?~^*+\-_;."
    r"\u2026\u2014\u2013\u2212\u221d\u221e"
    r"\u2236-\u224b\u224c-\u2265\u2254-\u225f"
    r"\u2a75])\s+)"
    r"(?:['\"][^'\"]{8,}['\"]"
    r"|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)"
    r"(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])"
    r"[A-Za-z0-9_\-+/=]{8,}|[0-9]{6,}|[A-Za-z]{16,})")
_TOKEN16_GATE_RE = re.compile(
    r"(?=[A-Za-z0-9_\-]{0,256}?[0-9_\-])"
    r"[A-Za-z0-9_\-]{16,}"
    r"|(?:ABSK|KGAT|dp\.(?:st|sa|pt)\.|st\.)"
    r"[A-Za-z0-9_\-]{16,}")
# Marker trigger for the pattern-46 candidate gate
# (handled in _pattern_triggered, never searched).
_PATTERN46_GATE_RE = re.compile(r"(?!)")
_CANDIDATE46_RE = re.compile(
    r"([A-Za-z0-9]{1,64}(?:[_\- ][A-Za-z0-9]{1,64}){0,3})"
    r"\s*['\"`]?\s*"
    r"(?::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d])"
    r"\s*\S")
# Audit36 platform L5: command-dense repeats
# (pass show / vault kv get / curl -u user:x /
# keychain find-generic-password) paid the
# candidate regex's backtracking at every word
# although the only separator is the colon in
# user:x and no candidate name precedes it. On
# dense-repeat text candidates are extracted
# anchored at separator occurrences instead:
# every pattern-46 match carries its separator
# immediately after the name (optional quote/
# space), so the candidate is the last up to
# four word groups in the window before a
# separator -- a superset of the old regex's
# candidates, judged by the same extracted
# name alternation (names added later are
# covered automatically). Distinct windows are
# judged once. Varied text keeps the old scan.
_CANDIDATE46_SEP_RE = re.compile(
    r"::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d]")
_CANDIDATE46_TAIL_RE = re.compile(
    r"([A-Za-z0-9]{1,64}(?:[_\- ][A-Za-z0-9]{1,64}){0,3})"
    r"\s*['\"`]?\s*\Z")
_CANDIDATE46_TOKEN_RE = re.compile(
    r"[a-z0-9]+(?:[_-][a-z0-9]+)*")
_NAME46_RE = None


def _pattern46_may_match(folded, ctx) -> bool:
    global _NAME46_RE
    if "pattern46" in ctx:
        return ctx["pattern46"]
    if _NAME46_RE is None:
        source = _RESULT_STRING_PATTERNS[46][0].pattern
        cut = source.index("sid))((?:") + len("sid))")
        _NAME46_RE = re.compile(source[:cut] + r"\Z")
    if not any(c in folded for c in ":=<>\uff1a\uff1d"):
        ctx["pattern46"] = False
        return False
    cache = ctx.setdefault("pattern46_cache", {})

    def _candidate_verdict(candidate):
        verdict = cache.get(candidate)
        if verdict is None:
            verdict = False
            suffix = candidate
            while True:
                if _NAME46_RE.match(suffix):
                    verdict = True
                    break
                cut = re.match(
                    r"[A-Za-z0-9]+[_\- ]", suffix)
                if not cut:
                    break
                suffix = suffix[cut.end():]
            cache[candidate] = verdict
        return verdict

    result = False
    _dense36 = False
    if len(folded) >= 1024 and folded.isascii():
        _tokens36 = _CANDIDATE46_TOKEN_RE.findall(folded)
        _dense36 = len(_tokens36) >= 64 \
            and len(set(_tokens36)) <= 64 \
            and len(set(_tokens36)) * 8 <= len(_tokens36)
    if _dense36:
        _seen_windows36 = set()
        for sep in _CANDIDATE46_SEP_RE.finditer(folded):
            _after = sep.end()
            while _after < len(folded) \
                    and folded[_after] in " \t\r\n\f\v" \
                    and _after - sep.end() <= 4096:
                _after += 1
            if _after >= len(folded):
                continue
            if _after - sep.end() > 4096:
                result = True
                break
            window = folded[
                max(0, sep.start() - 192):sep.start()]
            if window in _seen_windows36:
                continue
            _seen_windows36.add(window)
            tail = _CANDIDATE46_TAIL_RE.search(window)
            if tail is not None and _candidate_verdict(
                    tail.group(1)):
                result = True
                break
    else:
        for match in _CANDIDATE46_RE.finditer(folded):
            if _candidate_verdict(match.group(1)):
                result = True
                break
    ctx["pattern46"] = result
    return result


# Audit31 L5: candidate-name gates for the big name/value
# patterns 52/54 (same idea as pattern46): the pattern can
# only match when a token in the text is a full credential
# name from its own alternation (extracted from the pattern
# source, so name additions in parallel work are covered
# automatically). Dense name-near/XML/quoted text whose
# names are near-misses (xpub, ecg_trace, kundli_chart)
# skips the 1.1k/5.1k-char alternation scan. Non-ASCII
# text bypasses (i18n names). Verdict-identical:
# differential-tested gated vs ungated.
_CANDIDATE_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[_-][a-z0-9]+)*")
_CANDIDATE_VERDICT_CACHE = {}
_NAME_RES = {}


def _name_alternation_re(index):
    if index not in _NAME_RES:
        source = _RESULT_STRING_PATTERNS[index][0].pattern
        if index == 5:
            # Audit33 L5: pattern 5's names are the atomic
            # group after the optional markdown marker.
            # Extraction failure returns None and the gate
            # bypasses (pattern runs), never skips.
            try:
                # The name alternation is marker + atomic
                # group (long names + core/i18n
                # sub-alternations), ending at the
                # (?![A-Za-z0-9]) boundary. The outer
                # capturing group continues past it with
                # the separator/value join, so extracting
                # the whole group would require a separator
                # after every candidate window and the gate
                # would skip real names (seed phrase).
                # Cut at the boundary and re-close the
                # capturing group.
                start = source.index("((?:")
                boundary = source.index(
                    "(?![A-Za-z0-9])", start)
                _NAME_RES[index] = re.compile(
                    "(?i)" + source[start:boundary]
                    + r")\Z")
            except (ValueError, re.error):
                _NAME_RES[index] = None
            return _NAME_RES[index]
        start = source.index("(?:", source.index(r"\b"))
        if index == 48:
            # Pattern 48: first group is the optional
            # prefix, second is the name alternation.
            start = source.index("(?:", start + 3)
        depth = 0
        pos = start
        while pos < len(source):
            if source[pos] == "\\":
                pos += 2
                continue
            if source[pos] == "(":
                depth += 1
            elif source[pos] == ")":
                depth -= 1
                if depth == 0:
                    break
            pos += 1
        _NAME_RES[index] = re.compile(
            "(?i)" + source[start:pos + 1] + r"\Z")
    return _NAME_RES[index]


_NAME_ANCHORS = {}


def _name_anchors(index):
    # Audit32: literal words (3+ letters) in the name
    # alternation. A matching window always contains
    # one as a segment, or inside a joined segment
    # (apikey, panno: the [_-]? separator is optional),
    # so windows with no anchor segment cannot match.
    if index not in _NAME_ANCHORS:
        words = frozenset(re.findall(
            r"[a-z]{3,}",
            _name_alternation_re(index).pattern.lower()))
        _NAME_ANCHORS[index] = (words, re.compile(
            "|".join(sorted(words, key=len, reverse=True))))
    return _NAME_ANCHORS[index]



def _audit34_anchored_pattern_may_match(
        pattern, text, folded, hit_candidates,
        index=None, ctx=None) -> bool:
    """Audit34 L5 anchored gate (see caller).

    Hit candidates are distinct tokens / adjacent
    token n-grams from the candidate gate; anchored
    attempts run at their occurrence starts and at
    segment starts inside hit tokens, deduped by
    following context on dense repeats.
    Audit35 L5: starts also cover anchor-word
    occurrences inside hit tokens (a name glued
    to a prefix, xpassword class, or a passkey_id
    token whose name window is the passkey
    segment) and n-gram hits up to 4 tokens
    (pattern 5 spaced names). A pattern match on
    dense text starts at one of these starts: its
    name is a hit candidate window, aligned to a
    token, a segment, or an anchor occurrence.
    Context dedup is skipped when the 256-char
    window could let a match depend on text past
    it (unmatched quote, long run, phrase value)."""
    hit_set = set(hit_candidates)
    # Audit35 L5: token positions shared via ctx
    # (patterns 5 and 54 each re-tokenised).
    if ctx is not None and \
            "candidate_positions" in ctx:
        positions = ctx["candidate_positions"]
    else:
        positions = [(m.group(0), m.start())
                     for m in
                     _CANDIDATE_TOKEN_RE.finditer(folded)]
        if ctx is not None:
            ctx["candidate_positions"] = positions
    anchor_re = _name_anchors(index)[1] \
        if index is not None else None
    _offset_cache = {}

    def _token_offsets(token):
        if token not in _offset_cache:
            offsets = {0}
            offset = 0
            for segment in token.split("_"):
                for part in segment.split("-"):
                    if offset:
                        offsets.add(offset)
                    offset += len(part) + 1
                offset -= 1
                offset += 1
            if anchor_re is not None:
                offsets.update(
                    m.start()
                    for m in anchor_re.finditer(token))
            _offset_cache[token] = sorted(offsets)
        return _offset_cache[token]

    starts = []
    words = [token for token, _ in positions]
    # Hit n-grams as token-id tuples (joining every
    # occurrence paid more than the gate saved).
    _distinct = list(dict.fromkeys(words))
    _ids = {t: i for i, t in enumerate(_distinct)}
    _word_ids = [_ids[t] for t in words]
    _hit_grams = {
        tuple(_ids[part] for part in candidate.split("_"))
        for candidate in hit_set
        if all(part in _ids
               for part in candidate.split("_"))}
    # Audit36 L5: same starts; only positions whose
    # token can head a hit n-gram pay the tuple
    # checks (command/credential-dense repeats
    # paid three tuple slices per token).
    _hit_widths = {}
    for gram in _hit_grams:
        if len(gram) > 1:
            _hit_widths.setdefault(
                gram[0], set()).add(len(gram))
    for i, (token, pos) in enumerate(positions):
        if token in hit_set:
            starts.extend(
                pos + off for off in _token_offsets(token))
        for width in _hit_widths.get(_word_ids[i], ()):
            if tuple(_word_ids[i:i + width]) \
                    in _hit_grams:
                starts.append(pos)
    starts = list(dict.fromkeys(starts))
    seen_contexts = set()
    for pos in starts:
        context = text[pos:pos + 256]
        if context in seen_contexts:
            continue
        # Dedup guard (see docstring): a window
        # with an unmatched quote, a >128-char
        # whitespace-free run reaching its end, or
        # a phrase-value marker is always tried --
        # only there can a match depend on text
        # past the window. Ordinary dense repeats
        # (short values, breaks inside the window)
        # dedup exactly as Audit34 did.
        _crosses = pos + 256 < len(text) and (
            context.count("'") % 2
            or context.count('"') % 2
            or len(context) - max(
                context.rfind(" "), context.rfind("\t"),
                context.rfind("\n")) > 128
            or "phrase" in context.lower()
            or "mnemonic" in context.lower())
        if not _crosses:
            seen_contexts.add(context)
        if pattern.match(text, pos):
            return True
    return False


def _candidate_name_may_match(index, folded, ctx,
                              text=None) -> bool:
    key = f"candidate{index}"
    if key in ctx:
        return ctx[key]
    if not folded.isascii():
        ctx[key] = True
        return True
    name_re = _name_alternation_re(index)
    if name_re is None:
        ctx[key] = True
        return True
    # Audit34 L5: candidate verdicts are a pure
    # function of (pattern index, candidate) for the
    # process; memoize across scrub passes like the
    # scanner candidate cache (dense repeats paid
    # the name-alternation windows per result).
    cache = _CANDIDATE_VERDICT_CACHE
    # Audit33 L5: the candidate gates (5/48/52/54/55)
    # each re-tokenized the whole text and rebuilt the
    # adjacent-pair candidates; share both via ctx.
    # Pairs/n-grams use true adjacency in the token
    # stream (a spaced name's words are adjacent), which
    # is the exact necessary condition. Pattern 5 names
    # run to 4 spaced words (database connection
    # password class), so its candidates include
    # triples/quadruples; the others keep pairs.
    if "candidate_tokens" not in ctx:
        ctx["candidate_tokens"] = \
            _CANDIDATE_TOKEN_RE.findall(folded)
    tokens = ctx["candidate_tokens"]
    width_key = "ngrams4" if index == 5 \
        else "ngrams2"
    if width_key not in ctx:
        max_width = 4 if index == 5 else 2
        candidates = list(dict.fromkeys(tokens))
        # Audit35 L5: distinct n-grams by token-id
        # tuple, joined once each -- the same
        # candidate set in the same order, without
        # joining every occurrence on dense repeats
        # (passkey-dense paid ~3k joins per gate).
        _ids = {t: i for i, t in enumerate(candidates)}
        _word_ids = [_ids[t] for t in tokens]
        for width in range(2, max_width + 1):
            candidates.extend(
                "_".join(candidates[i] for i in gram)
                for gram in dict.fromkeys(zip(*(
                    _word_ids[i:]
                    for i in range(width)))))
        ctx[width_key] = candidates
    candidates = ctx[width_key]
    seg_cache = ctx.setdefault("candidate_segments", {})
    # Audit34 L5: quoted-JSON dense repeats paid the
    # pattern-54 regex whole although the value beside
    # every known name is short. On dense-repeat text
    # pattern 54 runs only when an anchored pattern
    # match at a known-name occurrence exists (shape
    # gate; structural markers bypass to the old
    # path). Other candidate patterns keep the
    # boolean gate exactly as before.
    # Audit35 L5: passkey-dense repeats paid pattern
    # 5 whole the same way (passkey window hit, value
    # beside it short). The anchored gate now covers
    # pattern 5 beside 54; it is shape-gated, not
    # name-table-gated, so names added later are
    # covered automatically -- a real secret beside
    # a new name anchored-matches and the pattern
    # runs exactly as before. Patterns 48/52/55 keep
    # the boolean gate: 48 is small, and 52/55 carry
    # the separator-value gate that already skips
    # short values beside new names.
    _anchored34 = (
        index in (5, 54) and len(folded) >= 1024
        and len(tokens) >= 64
        and len(set(tokens)) <= 64
        and len(set(tokens)) * 8 <= len(tokens)
        and "<" not in folded and "--" not in folded
        and "://" not in folded
        and not any(marker in folded for marker in (
            "/password/", "/secret/", "/token/",
            "/api-key/", "/api_key/", "/apikey/",
            "/auth/", "/otp/", "/pin/", "/cvv/",
            "/session/", "/credential/",
            "content-disposition")))
    _hit_candidates34 = []
    result = False
    for candidate in candidates:
        verdict = cache.get((index, candidate))
        if verdict is None:
            verdict = False
            if candidate not in seg_cache:
                segments = re.split(r"[_-]", candidate)
                # Audit33 L5: only segments that can carry
                # an anchor (3+ chars) are judged per
                # index; underscore-dense candidates have
                # none, so the per-index scan is empty
                # instead of thousands of 1-char segments.
                seg_cache[candidate] = (segments, [
                    (pos, segment)
                    for pos, segment in enumerate(segments)
                    if len(segment) >= 3])
            segments, anchored = seg_cache[candidate]
            # Audit32: bound the window scan. The old
            # all-windows loop was superlinear on
            # underscore-dense text (one token, thousands
            # of segments: 992 chars ~4 s). Verdicts are
            # identical: patterns 48/54/55 name
            # alternatives are at most 3 segments / 33
            # chars, and pattern 52 is either a specific
            # name of at most 3 segments or
            # prefix{0,4}+core+tail*, where the core
            # segment alone already matches -- so any
            # matching window contains a matching
            # sub-window of at most 3 segments. The
            # 6-segment / 64-char bound is wider than
            # that; raise it if a longer name is ever
            # added to those patterns. Pattern 5 names
            # are specific alternatives extracted whole;
            # the same 6/64 window bound covers them
            # (longest extracted name is under it).
            anchors, anchor_re = _name_anchors(index)
            starts = set()
            for pos, segment in anchored:
                if segment in anchors or (
                        len(segment) >= 5
                        and anchor_re.search(segment)):
                    starts.update(range(
                        max(0, pos - 5), pos + 1))
            for lo in sorted(starts):
                # Audit33 L5: a name glued to a prefix
                # inside one segment (xpassword,
                # userpassword) matches pattern 48
                # ungated but no whole-segment window
                # matches, so the gate leaked it (also on
                # v110). Judge suffixes of the first
                # segment starting at an anchor occurrence
                # too; over-triggering only runs the
                # pattern, never skips a real name.
                firsts = [segments[lo]]
                if len(segments[lo]) >= 5:
                    # Only a suffix within the 64-char
                    # window bound can match, so judge
                    # anchor starts in the last 64 chars
                    # only (a password-repeat token would
                    # otherwise slice/match every suffix).
                    seg = segments[lo]
                    firsts.extend(
                        seg[m.start():]
                        for m in anchor_re.finditer(
                            seg, max(0, len(seg) - 64))
                        if m.start() > 0)
                rest_width = 0
                for hi in range(
                        lo + 1,
                        min(len(segments), lo + 6) + 1):
                    if hi > lo + 1:
                        rest_width += \
                            len(segments[hi - 1]) + 1
                    if rest_width > 64:
                        break
                    rest = segments[lo + 1:hi]
                    for first in firsts:
                        if len(first) + rest_width > 64:
                            continue
                        window = "_".join([first] + rest)
                        # Audit33 L5: pattern 5 carries
                        # literal-space name alternatives
                        # (seed phrase) beside [_-] forms;
                        # judge both joins.
                        if name_re.match(window) or (
                                rest and name_re.match(
                                    " ".join(
                                        [first] + rest))):
                            verdict = True
                            break
                    if verdict:
                        break
                if verdict:
                    break
            if len(cache) >= 8192:
                cache.clear()
            cache[(index, candidate)] = verdict
        if verdict:
            result = True
            if _anchored34:
                _hit_candidates34.append(candidate)
                continue
            break
    if result and _anchored34:
        result = _audit34_anchored_pattern_may_match(
            _RESULT_STRING_PATTERNS[index][0],
            text if text is not None
            and len(text) == len(folded) else folded,
            folded, _hit_candidates34, index, ctx)
    ctx[key] = result
    return result


# Marker triggers for the candidate gates (checked in
# _pattern_triggered before the generic regex branch).
# Merge v106: markers must differ per gate -- identical
# compiled patterns hash/compare equal, so _CANDIDATE_GATES
# collapsed to a single entry (index 55) and patterns
# 52/54/48 were gated on the wrong name alternation
# (pan_no leaked through jobs scrub).
_CANDIDATE5_GATE_RE = re.compile(r"(?!x)x5")
_CANDIDATE52_GATE_RE = re.compile(r"(?!x)x52")
_CANDIDATE54_GATE_RE = re.compile(r"(?!x)x54")
_CANDIDATE48_GATE_RE = re.compile(r"(?!x)x48")
_CANDIDATE55_GATE_RE = re.compile(r"(?!x)x55")
_CANDIDATE_GATES = {_CANDIDATE5_GATE_RE: 5,
                    _CANDIDATE52_GATE_RE: 52,
                    _CANDIDATE54_GATE_RE: 54,
                    _CANDIDATE48_GATE_RE: 48,
                    _CANDIDATE55_GATE_RE: 55}

# Audit31 L5: provider-prefix gate for pattern 7. Every
# arm needs a provider prefix followed by a >=12-char
# token run; the old trigger list matched bare substrings
# (re_ inside faire_abc) on i18n-underscore dense text.
# Audit32 L5: every provider arm is word-boundary
# anchored, so the gate prefix must not be glued to a
# preceding alnum/underscore inside a token (the bare
# sk arm matched inside base64-ish runs, paying the
# full pattern per dense token). Exact: a pattern
# match always has that boundary before its prefix.
_PROVIDER7_GATE_RE = re.compile(
    r"(?<![a-z0-9_])(?:sb_secret_|atatt3" r"xffgf0|nfp_|flyv1|fm1_|fo1_|ddo_|"
    r"cfsk_|tr_prod_|tr_dev_|signkey-|fw_|apa91b|sntryu_|"
    r"nrak-|dp\.(?:st|sa|pt)\.|tskey-|ops_eyj|wandb_v1_|"
    r"kgat_|absk|cfat_|pdl_live_apikey_|polar_oat_|hcaik_|"
    r"sdk-|api-|secret-|glc_eyj|ak-|as-|secret-token-live-|"
    r"xaat-|st\.|sk_car_|sk_test_|rk_test_|sk_|glcbt-|"
    r"glagent-|jina_|phx_|tfp_|pul-|ddp_|pat|atctt|key-|"
    r"organizations/|xai-|gsk_|sbp_|npm_|aiza|sg\.|sntrys_|"
    r"hf_|dckr_pat_|hv[sbr]\.|[sr]k_(?:live|test)_|rzp_|"
    r"re_|pplx-|lin_api_|lsv2_|do[opr]_v1_|ntn_|figd_|"
    r"secret_|xapp-|discord|pypi-|pa-|rnd_|pcsk_|exa_|bsa|"
    # Audit37 provider prefixes (gate only).
    r"prod:|sk|aizasy|ya29\.|hooks\.slack\.com|akia|asia|"
    r"gho_|ghs_|ghr_|glrt-|glsoat-|oy2|bkua_|xkeysib-|pat\.|"
    # Audit38 provider prefixes (gate only).
    r"pub-c-|sub-c-|glsa_|pat-|xoxe-|waka_|ck_|cs_|ghu_|"
    # Audit39 provider prefixes (gate only).
    r"pa-|jina_|fal_|eaa|ltai|akid|ocid1\.|fqogzxiv|"
    r"rf_|tfp_|sl\.|key_|bfl_)"
    r"[a-z0-9_\-+/=.]{12,}")
# Merge v106: colon included so the prod: provider arm
# can occur inside a token (it never could before).
# Audit32 L5: tokens from 12 chars (hf_ + 12 arm is
# 15 chars whole; the old 16-char floor gated it out,
# differential corpus caught the leak).
_PROVIDER_TOKEN_RE = re.compile(
    r"[a-z0-9][a-z0-9_\-+/=.:]{11,}")


def _provider7_may_match(folded, ctx) -> bool:
    # Search only inside distinct long tokens: scanning
    # the prefix alternation at every text position was
    # itself the dense-shape cost.
    if "provider7" in ctx:
        return ctx["provider7"]
    result = any(
        _PROVIDER7_GATE_RE.search(token)
        for token in dict.fromkeys(
            _PROVIDER_TOKEN_RE.findall(folded)))
    ctx["provider7"] = result
    return result


# Audit32 L5: pattern 64 gate. The old token-16 gate
# ((?=[...]{0,256}?[0-9_-])[...]{16,}) rescanned a
# 256-char lookahead at every position of a pure-alpha
# run (password-repeat / trigger-substring shapes).
# Every pattern-64 arm is a provider prefix plus a
# >=16-char run, a digit-led long run (00.../digit
# arms), or a uuid:hex shape (digit-led, with
# colon), so distinct-run prefix/digit checks are
# an exact necessary condition. Separable from the
# candidate-name gates (Task 647 merge area): this
# gate touches only pattern 64's trigger.
_PROVIDER64_GATE_RE = re.compile(
    r"(?<![a-z0-9_])(?:sntryu_|nrak-|dp\.(?:st|sa|pt)\."
    r"|tskey-|ops_eyj|wandb_v1_|kgat_|absk|cfat_"
    r"|pdl_live_apikey_|polar_oat_|hcaik_|sdk-|api-"
    r"|secret-|glc_eyj|ak-|as-|secret-token-live-"
    r"|xaat-|st\.|sk_car_|sk_|sk_test_|rk_test_"
    r"|glcbt-|glagent-)[a-z0-9_\-]{12,}")
_PATTERN64_GATE_RE = re.compile(r"(?!x)x64")


def _pattern64_may_match(folded, ctx) -> bool:
    if "pattern64" in ctx:
        return ctx["pattern64"]
    result = any(
        token[0].isdigit()
        or _PROVIDER64_GATE_RE.search(token)
        for token in dict.fromkeys(
            _PROVIDER_TOKEN_RE.findall(folded)))
    ctx["pattern64"] = result
    return result


def _audit30_gate_triggers():
    triggers = list(_RESULT_PATTERN_TRIGGERS)
    # Audit33 L5: pattern 5 also needs a candidate name
    # from its own alternation (header/CLI-dense text
    # with a digit paid the 10k-char pattern per line
    # beside non-credential names). Last group: only
    # judged when the cheap value/letter gates pass.
    triggers[5] = ((_P5_VALUE_GATE_RE,), (_LETTER_GATE_RE,),
                   ((_CANDIDATE5_GATE_RE,)))
    triggers[23] = triggers[23] + ((_HEX_PAIRS_GATE_RE,),)
    triggers[34] = ((_NAME_WS_VALUE_GATE_RE,),)
    triggers[43] = triggers[43] + (("hai", "tha", "thi"),)
    triggers[44] = triggers[44] + (
        ("bata", "dedo", "de do"),)
    triggers[46] = ((_PATTERN46_GATE_RE,),)
    triggers[47] = triggers[47] + (
        ("]",), (":", "=", "->", "\uff1a", "\uff1d"))
    triggers[48] = ((_NAME_IS_VALUE_GATE_RE,),)
    for index in (58, 61):
        triggers[index] = ((_SEP_VALUE_GATE_RE,),)
    # Audit31 L5 candidate-name gates.
    # Audit36 L5: groups are AND conditions, so
    # judge the cheap separator/name value gate
    # before the candidate-name gate --
    # command/credential-dense text with only
    # short values paid the candidate anchored
    # evaluation whole although the separator
    # gate already refuses it. Verdicts are
    # unchanged (differential-tested).
    triggers[52] = ((_SEP_VALUE_GATE_RE,),
                    (_CANDIDATE52_GATE_RE,))
    triggers[54] = ((_SEP_VALUE_GATE_RE,),
                    (_CANDIDATE54_GATE_RE,))
    triggers[7] = ((_PROVIDER7_GATE_RE,),)
    triggers[48] = triggers[48] \
        + ((_CANDIDATE48_GATE_RE,),)
    triggers[55] = ((_CANDIDATE55_GATE_RE,),) \
        + triggers[55]
    triggers[53] = (("key",), (_SEP_VALUE_GATE_RE,))
    triggers[57] = triggers[57] + ((_SEP_VALUE_GATE_RE,),)
    triggers[64] = ((_PATTERN64_GATE_RE,),)
    triggers[65] = ((_HASH_GATE_RE,),)
    return tuple(triggers)


_RESULT_PATTERN_TRIGGERS = _audit30_gate_triggers()


_TRIGGER_FOLD = str.maketrans(
    {"\u017f": "s", "\u212a": "k",
     "\u0130": "i", "\u0131": "i"})


def _scrub_fold(text: str) -> str:
    return text.translate(_TRIGGER_FOLD).lower()


# Audit28 platform L6: cheap necessary conditions before
# the expensive name/separator gate regexes above. The
# name-separator gate needs a separator character and a
# credential stem; the value gate needs a digit, the
# [REDACTED] placeholder, a quote (quoted-token arm), or
# separator/word-separator plus a stem (adjacency arm).
# Control-word / combining-script text (no separator, no
# digit/quote) and long-query text (separators but no
# stem) skip the gate search whole. Exact: every gate
# match satisfies these, differential-tested.
_GATE_STEMS = (
    "password", "passwd", "pass", "pwd", "secret", "token",
    "api", "access", "auth", "client", "private", "cookie",
    "session", "csrf", "xsrf", "jwt", "mnemonic", "seed",
    "recovery", "backup", "dsn", "database", "connection", "magic",
    "key", "code", "aws", "encryption", "master", "license",
    "licence", "signing", "otp", "totp", "credential", "service",
    "pin", "vpa", "virtual", "payment", "address", "account",
    "acct", "aadhar", "aadhaar", "gst", "mobile", "phone",
    "contact", "whatsapp", "email", "mail", "coordinates", "lat",
    "serial", "nonce", "bank", "wallet", "balance", "security",
    "maiden", "pet", "first", "psk", "xprv", "chain",
    "entropy", "iccid", "msisdn", "national", "cif", "loan",
    "policy", "vehicle", "chassis", "epf", "uan", "esic",
    "micr", "dl", "ration", "sim", "bluetooth", "tax",
    "value", "mpin", "cvv", "upi", "passport", "voter",
    "epic", "date", "birth", "latitude", "longitude", "mac",
    "ssn", "routing", "decryption", "consumer", "merchant", "salt",
    "answer", "sid", "hint", "question", "words", "bytes",
    "header", "file", "path", "pem", "json", "number",
    "name", "school", "q")
_WORD_SEPARATOR_RE = re.compile(
    r"\s(?:is|was|equals|equal\s+to|set\s+to)\s")
_DIGIT_RE = re.compile(r"[0-9]")
_ALPHA16_RE = re.compile(r"[A-Za-z]{16,}")
_RUN51_RE = re.compile(r"[A-Za-z0-9]{51,}")


def _gate_stem_present(folded, bigrams) -> bool:
    for stem in _GATE_STEMS:
        if bigrams is not None and len(stem) >= 2 \
                and stem[:2] not in bigrams:
            continue
        if stem in folded:
            return True
    return False


def _gate_may_match(trigger, folded, text, bigrams,
                    ctx=None) -> bool:
    # Audit29 L6: per-pass feature cache (digit/stem/
    # gate-search results computed once, not per pattern;
    # the old any() digit scan paid O(n) in Python for
    # every gated pattern on script-run text).
    if ctx is None:
        ctx = {}
    if trigger is _NAME_SEPARATOR_GATE_RE:
        if not any(c in text for c in ":=\uff1a\uff1d"):
            return False
        if "stem" not in ctx:
            ctx["stem"] = _gate_stem_present(folded, bigrams)
        return ctx["stem"]
    # Audit33 L5: cheap necessary conditions before the
    # expensive gate regex searches (equals-dense text
    # paid the separator/value gate lookaheads at every
    # '='; header/CLI/underscore shapes likewise).
    # Each is exact for its gate's arms:
    # sep-value needs a digit, a quote, or a 16+ alpha
    # run; p5-value needs a digit or a quote; hash needs
    # $/{/*, a hash substring, or a 51+ char run;
    # name-ws/name-is need a credential stem plus a
    # digit or quote; hex-pairs need a space.
    if trigger is _SEP_VALUE_GATE_RE:
        if "digit" not in ctx:
            ctx["digit"] = _DIGIT_RE.search(text) is not None
        return ctx["digit"] or "'" in text or '"' in text \
            or _ALPHA16_RE.search(text) is not None
    if trigger is _P5_VALUE_GATE_RE:
        if "digit" not in ctx:
            ctx["digit"] = _DIGIT_RE.search(text) is not None
        return ctx["digit"] or "'" in text or '"' in text
    if trigger is _HASH_GATE_RE:
        return any(c in text for c in "${*") or any(
            sub in folded for sub in (
                "scrypt", "pbkdf2", "aqaaaa", "md5", "0x",
                "prv")) or _RUN51_RE.search(text) is not None
    if trigger is _NAME_WS_VALUE_GATE_RE or \
            trigger is _NAME_IS_VALUE_GATE_RE:
        if "digit" not in ctx:
            ctx["digit"] = _DIGIT_RE.search(text) is not None
        if not ctx["digit"] and "'" not in text \
                and '"' not in text:
            return False
        if "stem" not in ctx:
            ctx["stem"] = _gate_stem_present(folded, bigrams)
        return ctx["stem"]
    if trigger is _HEX_PAIRS_GATE_RE:
        return " " in text
    if trigger is _VALUE_GATE_RE:
        if "digit" not in ctx:
            ctx["digit"] = _DIGIT_RE.search(text) is not None
        if "[REDACTED]" in text or ctx["digit"]:
            return True
        if "'" in text or '"' in text:
            return True
        if "stem" not in ctx:
            ctx["stem"] = _gate_stem_present(folded, bigrams)
        if not ctx["stem"]:
            return False
        return any(c in text for c in ":=\uff1a\uff1d") \
            or _WORD_SEPARATOR_RE.search(folded) is not None
    return True


def _pattern_triggered(groups, folded: str,
                       text: str, bigrams=None,
                       ctx=None) -> bool:
    if ctx is None:
        ctx = {}
    for group in groups:
        for trigger in group:
            if isinstance(trigger, str):
                # Long text: a trigger whose first bigram
                # never occurs cannot occur -- skip its
                # substring scan (exact necessary condition).
                if bigrams is not None and len(trigger) >= 2 \
                        and trigger[:2] not in bigrams:
                    continue
                if trigger in folded:
                    break
            elif trigger is _PATTERN46_GATE_RE:
                if _pattern46_may_match(folded, ctx):
                    break
            elif trigger is _PROVIDER7_GATE_RE:
                if _provider7_may_match(folded, ctx):
                    break
            elif trigger is _PATTERN64_GATE_RE:
                if _pattern64_may_match(folded, ctx):
                    break
            elif trigger in _CANDIDATE_GATES:
                if _candidate_name_may_match(
                        _CANDIDATE_GATES[trigger], folded,
                        ctx, text):
                    break
            elif trigger is _VALUE_GATE_RE and (
                    "[REDACTED]" in text
                    or _DIGIT_RE.search(text)):
                # Digit / placeholder arms match the value
                # gate by themselves; no search needed.
                break
            elif _gate_may_match(trigger, folded, text,
                                 bigrams, ctx):
                # Audit29 L6: cache each gate regex search
                # once per scrub pass.
                key = id(trigger)
                if key not in ctx:
                    ctx[key] = trigger.search(text) is not None
                if ctx[key]:
                    break
        else:
            return False
    return True


def _fold_bigrams(folded: str):
    if len(folded) < 1024:
        return None
    return {a + b for a, b in zip(folded, folded[1:])}


# Audit27 platform M1: the next leak shapes -- biometric/
# health/Indian-ID/share names (retina_id, puk_code,
# shamir_share, child_name, service_role_value, ...),
# word/arrow/colon-variant/bracketed/spaced separators
# (password equal to / set to / value is, unicode arrows,
# (=) [:] [=], ,= ;=, /*=, + = ~ =), CSV/TSV/markdown-table
# header rows, HTML meta/input, /token/<value> URL paths,
# multipart field bodies, .pgpass/requirepass/db.auth/
# IDENTIFIED BY/aws-configure/ConvertTo-SecureString/
# ansible-vault/age/sops/XML-CDATA/markdown-link forms,
# oauth_verifier-class query names, pairing/device/user
# code headers, --access-key-class CLI space forms, the
# next distinct provider prefixes (jina_/phx_/tfp_/pul-/
# ddp_/fm1_/airtable-pat/hubspot/ATCTT/mailgun-key-/
# coinbase-apiKeys and lowered floors for xai-/gsk_/sbp_/
# npm_/AIza/SG./sntrys_/hf_/dckr_pat_/hvs./sk_live_/
# rzp_live_/re_/rk_live_ at the surfaces that lagged),
# and non-English password names (Hindi/Urdu/Arabic/
# Russian/Chinese/Japanese/Korean/Spanish/French/German/
# Portuguese/Italian/Turkish/Polish/Indic). Token-shaped
# values only where the name is ambiguous, so legit prose
# (password is required, --refresh required, token:
# expired) stays visible; already-redacted values never
# re-match, so redaction stays idempotent. The quoted
# arm flags secret-like values only (spaced digit
# groups, digit runs, spaceless digit/symbol values,
# long letters-only), so i18n label/prose values
# (dashboard app.js) stay clean.

_AUDIT27_HEADER_RE = re.compile(
    "(?i)(?:"
    + 'database[_ \\-]?connection[_ \\-]?password|supabase[_ \\-]?service['
    '_ \\-]?role[_ \\-]?value|aws[_ \\-]?secret[_ \\-]?access[_ \\-]?mater'
    'ial|radius[_ \\-]?shared[_ \\-]?secret[_ \\-]?value|tacacs[_ \\-]?sh'
    'ared[_ \\-]?secret[_ \\-]?value|azure[_ \\-]?client[_ \\-]?secret[_ '
    '\\-]?value|firebase[_ \\-]?private[_ \\-]?material|ipsec[_ \\-]?pre['
    '_ \\-]?shared[_ \\-]?material|jwt[_ \\-]?verification[_ \\-]?materia'
    'l|merchant[_ \\-]?credential[_ \\-]?value|oauth[_ \\-]?client[_ \\-]'
    '?secret[_ \\-]?value|ssh[_ \\-]?host[_ \\-]?private[_ \\-]?material|'
    'hotspot[_ \\-]?passphrase[_ \\-]?value|llp[_ \\-]?incorporation[_ \\'
    '-]?number|payment[_ \\-]?credential[_ \\-]?value|refresh[_ \\-]?cre'
    'dential[_ \\-]?value|request[_ \\-]?signing[_ \\-]?material|securit'
    'y[_ \\-]?question[_ \\-]?answer|session[_ \\-]?credential[_ \\-]?val'
    'ue|session[_ \\-]?signing[_ \\-]?material|webhook[_ \\-]?signing[_ '
    '\\-]?material|access[_ \\-]?credential[_ \\-]?value|bearer[_ \\-]?cr'
    'edential[_ \\-]?value|client[_ \\-]?credential[_ \\-]?value|cookie['
    '_ \\-]?signing[_ \\-]?material|ike[_ \\-]?pre[_ \\-]?shared[_ \\-]?ma'
    'terial|insurance[_ \\-]?policy[_ \\-]?number|master[_ \\-]?credenti'
    'al[_ \\-]?value|mental[_ \\-]?health[_ \\-]?diagnosis|passport[_ \\-'
    ']?booklet[_ \\-]?number|production[_ \\-]?secret[_ \\-]?value|resid'
    'ence[_ \\-]?permit[_ \\-]?number|admin[_ \\-]?credential[_ \\-]?valu'
    'e|bluetooth[_ \\-]?pairing[_ \\-]?code|childhood[_ \\-]?street[_ \\-'
    ']?value|db[_ \\-]?connection[_ \\-]?password|login[_ \\-]?credentia'
    'l[_ \\-]?value|payroll[_ \\-]?account[_ \\-]?number|trading[_ \\-]?a'
    'ccount[_ \\-]?number|verification[_ \\-]?pin[_ \\-]?value|auth[_ \\-'
    ']?credential[_ \\-]?value|aws[_ \\-]?secret[_ \\-]?access[_ \\-]?key'
    '|csrf[_ \\-]?signing[_ \\-]?material|ethereum[_ \\-]?private[_ \\-]?'
    'seed|pkcs12[_ \\-]?password[_ \\-]?value|publishable[_ \\-]?key[_ \\'
    '-]?value|root[_ \\-]?credential[_ \\-]?value|salary[_ \\-]?account['
    '_ \\-]?number|saml[_ \\-]?private[_ \\-]?material|saml[_ \\-]?signin'
    'g[_ \\-]?material|security[_ \\-]?answer[_ \\-]?value|snmp[_ \\-]?co'
    'mmunity[_ \\-]?string|user[_ \\-]?credential[_ \\-]?value|vehicle[_'
    ' \\-]?policy[_ \\-]?number|wifi[_ \\-]?passphrase[_ \\-]?value|x509['
    '_ \\-]?private[_ \\-]?material|api[_ \\-]?credential[_ \\-]?value|ap'
    'i[_ \\-]?signing[_ \\-]?material|bitcoin[_ \\-]?private[_ \\-]?seed|'
    'demat[_ \\-]?account[_ \\-]?number|gcp[_ \\-]?private[_ \\-]?materia'
    'l|hardware[_ \\-]?wallet[_ \\-]?seed|health[_ \\-]?policy[_ \\-]?num'
    'ber|jwt[_ \\-]?signing[_ \\-]?material|passport[_ \\-]?file[_ \\-]?n'
    'umber|restricted[_ \\-]?key[_ \\-]?value|shipping[_ \\-]?bill[_ \\-]'
    '?number|ssl[_ \\-]?private[_ \\-]?material|tls[_ \\-]?private[_ \\-]'
    '?material|trade[_ \\-]?licence[_ \\-]?number|wpa[_ \\-]?passphrase['
    '_ \\-]?value|code[_ \\-]?verifier[_ \\-]?value|connection[_ \\-]?pas'
    'sword|crypto[_ \\-]?private[_ \\-]?seed|device[_ \\-]?pairing[_ \\-]'
    '?code|exact[_ \\-]?gps[_ \\-]?longitude|heartbeat[_ \\-]?signature|'
    'id[_ \\-]?credential[_ \\-]?value|ldap[_ \\-]?admin[_ \\-]?password|'
    'merchant[_ \\-]?credential|mother[_ \\-]?maiden[_ \\-]?value|one[_ '
    '\\-]?time[_ \\-]?code[_ \\-]?value|password[_ \\-]?hint[_ \\-]?value|'
    'recovery[_ \\-]?code[_ \\-]?value|salary[_ \\-]?bank[_ \\-]?account|'
    'solana[_ \\-]?private[_ \\-]?seed|visa[_ \\-]?sticker[_ \\-]?number|'
    'wallet[_ \\-]?private[_ \\-]?seed|deportation[_ \\-]?number|exact[_'
    ' \\-]?gps[_ \\-]?latitude|first[_ \\-]?school[_ \\-]?value|import[_ '
    '\\-]?export[_ \\-]?code|keystroke[_ \\-]?dynamics|labour[_ \\-]?card'
    '[_ \\-]?number|ldap[_ \\-]?bind[_ \\-]?password|life[_ \\-]?policy[_'
    ' \\-]?number|nps[_ \\-]?account[_ \\-]?number|oidc[_ \\-]?client[_ \\'
    '-]?secret|organ[_ \\-]?donor[_ \\-]?status|palm[_ \\-]?vein[_ \\-]?t'
    'emplate|payment[_ \\-]?credential|ppf[_ \\-]?account[_ \\-]?number|'
    'psychiatric[_ \\-]?record|refresh[_ \\-]?credential|service[_ \\-]?'
    'role[_ \\-]?value|session[_ \\-]?credential|snmp[_ \\-]?auth[_ \\-]?'
    'password|snmp[_ \\-]?priv[_ \\-]?password|udyam[_ \\-]?registration'
    '|vaccination[_ \\-]?record|work[_ \\-]?permit[_ \\-]?number|access['
    '_ \\-]?credential|backup[_ \\-]?code[_ \\-]?value|chromosome[_ \\-]?'
    'report|client[_ \\-]?code[_ \\-]?value|client[_ \\-]?credential|dat'
    'abase[_ \\-]?password|kisan[_ \\-]?credit[_ \\-]?card|live[_ \\-]?se'
    'cret[_ \\-]?value|mutual[_ \\-]?fund[_ \\-]?folio|pf[_ \\-]?account['
    '_ \\-]?number|prod[_ \\-]?secret[_ \\-]?value|signin[_ \\-]?code[_ \\'
    '-]?value|signing[_ \\-]?key[_ \\-]?value|test[_ \\-]?secret[_ \\-]?v'
    'alue|transplant[_ \\-]?status|verification[_ \\-]?code|addiction[_'
    ' \\-]?status|cacerts[_ \\-]?password|card[_ \\-]?expiry[_ \\-]?date|'
    'device[_ \\-]?longitude|drug[_ \\-]?test[_ \\-]?result|email[_ \\-]?'
    'code[_ \\-]?value|fertility[_ \\-]?status|guardian[_ \\-]?aadhaar|h'
    'epatitis[_ \\-]?status|hotspot[_ \\-]?password|login[_ \\-]?code[_ '
    '\\-]?value|login[_ \\-]?credential|magic[_ \\-]?code[_ \\-]?value|me'
    'nopause[_ \\-]?status|office[_ \\-]?longitude|pairing[_ \\-]?passwo'
    'rd|soil[_ \\-]?health[_ \\-]?card|totp[_ \\-]?backup[_ \\-]?code|typ'
    'ing[_ \\-]?biometric|visa[_ \\-]?file[_ \\-]?number|assertion[_ \\-]'
    '?value|auth[_ \\-]?credential|card[_ \\-]?valid[_ \\-]?thru|challen'
    'ge[_ \\-]?value|credit[_ \\-]?card[_ \\-]?cvv|device[_ \\-]?latitude'
    '|dialysis[_ \\-]?status|genome[_ \\-]?sequence|mfa[_ \\-]?backup[_ '
    '\\-]?code|nominee[_ \\-]?aadhaar|oauth[_ \\-]?client[_ \\-]?id|offic'
    'e[_ \\-]?latitude|photo[_ \\-]?longitude|publishable[_ \\-]?key|scr'
    'een[_ \\-]?lock[_ \\-]?pin|security[_ \\-]?answer|shop[_ \\-]?act[_ '
    '\\-]?number|student[_ \\-]?aadhaar|threshold[_ \\-]?share|transacti'
    'on[_ \\-]?pin|admin[_ \\-]?password|anon[_ \\-]?key[_ \\-]?value|api'
    '[_ \\-]?credential|claim[_ \\-]?id[_ \\-]?value|customs[_ \\-]?numbe'
    'r|e[_ \\-]?shram[_ \\-]?number|encryption[_ \\-]?key|esic[_ \\-]?ip['
    '_ \\-]?number|exact[_ \\-]?latitude|father[_ \\-]?aadhaar|gait[_ \\-'
    ']?signature|genetic[_ \\-]?marker|gumasta[_ \\-]?number|home[_ \\-]'
    '?longitude|live[_ \\-]?longitude|masked[_ \\-]?aadhaar|mongo[_ \\-]'
    '?password|mother[_ \\-]?aadhaar|oauth[_ \\-]?verifier|odor[_ \\-]?s'
    'ignature|parent[_ \\-]?aadhaar|pet[_ \\-]?name[_ \\-]?value|photo[_'
    ' \\-]?latitude|pkcs8[_ \\-]?material|recovery[_ \\-]?share|redis[_ '
    '\\-]?password|refugee[_ \\-]?number|restricted[_ \\-]?key|salary[_ '
    '\\-]?account|service[_ \\-]?ticket|smoking[_ \\-]?status|sms[_ \\-]?'
    'code[_ \\-]?value|spouse[_ \\-]?aadhaar|student[_ \\-]?mobile|trust'
    'store[_ \\-]?pin|verifier[_ \\-]?value|webhook[_ \\-]?secret|aadhaa'
    'r[_ \\-]?last4|account[_ \\-]?last4|asylum[_ \\-]?number|authorizat'
    'ion|bluetooth[_ \\-]?pin|client[_ \\-]?secret|conn[_ \\-]?password|'
    'digilocker[_ \\-]?id|excise[_ \\-]?number|home[_ \\-]?latitude|jdbc'
    '[_ \\-]?password|live[_ \\-]?latitude|mparivahan[_ \\-]?id|odbc[_ \\'
    '-]?password|otp[_ \\-]?pin[_ \\-]?value|parent[_ \\-]?mobile|privat'
    'e[_ \\-]?token|recovery[_ \\-]?code|refresh[_ \\-]?token|root[_ \\-]'
    '?password|salary[_ \\-]?amount|signing[_ \\-]?token|smtp[_ \\-]?pas'
    'sword|sudo[_ \\-]?password|therapy[_ \\-]?notes|webhook[_ \\-]?toke'
    'n|wifi[_ \\-]?password|access[_ \\-]?token|app[_ \\-]?lock[_ \\-]?pi'
    'n|bearer[_ \\-]?token|cancer[_ \\-]?stage|card[_ \\-]?network|child'
    '[_ \\-]?school|covid[_ \\-]?status|credit[_ \\-]?score|dsn[_ \\-]?pa'
    'ssword|ear[_ \\-]?geometry|folio[_ \\-]?number|fssai[_ \\-]?number|'
    'ftp[_ \\-]?password|keystore[_ \\-]?pin|maiden[_ \\-]?value|mobile['
    '_ \\-]?last4|nominee[_ \\-]?name|pairing[_ \\-]?code|parivahan[_ \\-'
    ']?id|proxy[_ \\-]?ticket|recovery[_ \\-]?pin|secret[_ \\-]?share|se'
    'curity[_ \\-]?pin|service[_ \\-]?role|shamir[_ \\-]?share|ssh[_ \\-]'
    '?password|ticket[_ \\-]?value|tongue[_ \\-]?print|udyam[_ \\-]?numb'
    'er|aadhaar[_ \\-]?vid|alcohol[_ \\-]?use|ayushman[_ \\-]?id|blood[_'
    ' \\-]?group|card[_ \\-]?issuer|credentials|db[_ \\-]?password|devic'
    'e[_ \\-]?code|director[_ \\-]?id|ecg[_ \\-]?profile|eeg[_ \\-]?profi'
    'le|father[_ \\-]?name|frro[_ \\-]?number|ledger[_ \\-]?seed|login[_'
    ' \\-]?token|magic[_ \\-]?token|mother[_ \\-]?name|msme[_ \\-]?number'
    '|oauth[_ \\-]?token|pairing[_ \\-]?pin|pm[_ \\-]?kisan[_ \\-]?id|pra'
    'n[_ \\-]?number|private[_ \\-]?key|ration[_ \\-]?card|refresh[_ \\-]'
    '?key|reset[_ \\-]?token|seed[_ \\-]?phrase|session[_ \\-]?key|signi'
    'ng[_ \\-]?key|sperm[_ \\-]?count|spouse[_ \\-]?name|trezor[_ \\-]?se'
    'ed|wallet[_ \\-]?seed|access[_ \\-]?key|api[_ \\-]?secret|auth[_ \\-'
    ']?token|backup[_ \\-]?pin|bin[_ \\-]?number|boe[_ \\-]?number|card['
    '_ \\-]?last4|child[_ \\-]?name|cin[_ \\-]?number|credential|din[_ \\'
    '-]?number|eshram[_ \\-]?uan|esi[_ \\-]?number|iec[_ \\-]?number|mag'
    'ic[_ \\-]?link|master[_ \\-]?pin|minor[_ \\-]?name|oci[_ \\-]?number'
    '|passphrase|pio[_ \\-]?number|puk[_ \\-]?number|reset[_ \\-]?code|s'
    'aml[_ \\-]?token|sarathi[_ \\-]?id|secret[_ \\-]?key|seed[_ \\-]?sha'
    're|spouse[_ \\-]?pan|tan[_ \\-]?number|tin[_ \\-]?number|uan[_ \\-]?'
    'number|unlock[_ \\-]?pin|vat[_ \\-]?number|vid[_ \\-]?number|virtua'
    'l[_ \\-]?id|wallet[_ \\-]?pin|child[_ \\-]?dob|ip[_ \\-]?number|jwt['
    '_ \\-]?token|key[_ \\-]?share|lip[_ \\-]?print|login[_ \\-]?pin|mino'
    'r[_ \\-]?dob|otp[_ \\-]?token|pan[_ \\-]?last4|pf[_ \\-]?number|reti'
    'na[_ \\-]?id|sso[_ \\-]?token|tb[_ \\-]?status|user[_ \\-]?code|anon'
    '[_ \\-]?key|auth[_ \\-]?key|bank[_ \\-]?pin|card[_ \\-]?cvv|card[_ \\'
    '-]?pin|demat[_ \\-]?id|epfo[_ \\-]?uan|id[_ \\-]?token|key[_ \\-]?fi'
    'le|keystore|mnemonic|nps[_ \\-]?pran|otp[_ \\-]?code|passport|pass'
    'word|pmjay[_ \\-]?id|puk[_ \\-]?code|voter[_ \\-]?id|aadhaar|abha[_'
    ' \\-]?id|api[_ \\-]?key|atm[_ \\-]?pin|passkey|refresh|session|sim['
    '_ \\-]?pin|sshpass|upi[_ \\-]?pin|bearer|cookie|first6|passwd|sala'
    'ry|secret|last4|token|totp|cvv|jwt|otp|pan|pin'
    + ")")
_AUDIT27_CELL_STATUS = frozenset({
    "required", "mandatory", "missing", "invalid", "expired",
    "empty", "present", "configured", "enabled", "disabled",
    "none", "null", "true", "false", "yes", "no", "redacted",
    "[redacted]", "example", "placeholder", "n/a",
    "-", "--", "---", "unknown", "unset", "optional"})


def _audit27_cell_value(cell):
    value = cell.strip().strip("\"'`").strip()
    if len(value) < 4 or value.lower() in _AUDIT27_CELL_STATUS:
        return None
    if any(ch.isspace() for ch in value):
        return None
    return value


def _audit27_header_columns(line):
    """(delimiter, [sensitive column indexes]) for a CSV/TSV/
    markdown-table header line, else None. Linear in the line."""
    if len(line) > 4096:
        return None
    best = None
    for delim in ("\t", ",", ";", "|"):
        if delim not in line:
            continue
        cells = line.split(delim)
        if len(cells) < 2 or len(cells) > 64:
            continue
        # A header row is bare column names; a quoted or
        # bracketed list of names in source/prose is not a
        # CSV header (Audit27 false-positive guard).
        if any(not re.fullmatch(r"[\w .\-]*", cell.strip())
               for cell in cells):
            continue
        cols = []
        for at, cell in enumerate(cells):
            name = cell.strip().strip("\"'`*_ ").strip()
            if name and _AUDIT27_HEADER_RE.fullmatch(name):
                cols.append(at)
        if cols and (best is None or len(cols) > len(best[1])):
            best = (delim, cols, len(cells))
    return best


def _audit27_is_separator_row(line, delim):
    cells = [c.strip() for c in line.split(delim)]
    cells = [c for c in cells if c]
    return bool(cells) and all(
        set(c) <= set("-: ") and "-" in c for c in cells)


def _audit27_csv_redact(text: str) -> str:
    """Redact sensitive-column cells under a CSV/TSV/
    markdown-table header row (Audit27 M1)."""
    if "\n" not in text:
        return text
    lines = text.split("\n")
    out = list(lines)
    changed = False
    at = 0
    while at < len(lines):
        header = _audit27_header_columns(lines[at].rstrip("\r"))
        if header is None:
            at += 1
            continue
        delim, cols, ncols = header
        row = at + 1
        if row < len(lines) and _audit27_is_separator_row(
                lines[row].rstrip("\r"), delim):
            row += 1
        while row < len(lines) and lines[row].strip():
            cells = lines[row].rstrip("\r").split(delim)
            if len(cells) != ncols:
                break
            for col in cols:
                if col < len(cells) and _audit27_cell_value(
                        cells[col]) is not None:
                    cells[col] = re.sub(
                        r"\S+", _RESULT_REDACTED,
                        cells[col], count=1)
                    changed = True
            out[row] = delim.join(cells)
            row += 1
        at = max(row, at + 1)
    return "\n".join(out) if changed else text


# Merge v93: see audit_log._REDACTED_TAIL_RE.
_REDACTED_TAIL_RE = re.compile(
    r"(\x5bREDACTED\x5d|<redacted>)"
    r"(?:[ ](?=[^\s]{0,64}?\d)(?=[^\s]{0,64}?[A-Za-z])"
    r"[^\s]{16,})+")


# Audit37 platform L5: credential/provider-dense
# repeats paid the big alternation scans (patterns
# 7/46/50) at every word although matches can only
# start at anchored positions: pattern 46 at a
# candidate name immediately before a separator,
# provider patterns at a literal arm head (parsed
# from the pattern source, so arms added later are
# covered; an unparseable arm bypasses to the full
# scan). On dense-repeat text the anchored starts
# are attempted with pattern.match on the full text
# and leftmost-sub semantics reconstructed, so
# verdicts are identical to pattern.sub. Varied
# text, backslash text (pattern 46 quoted-separator
# shape) and JWT-generic shapes (dot after a long
# token run) bypass to the old scan.
_AUDIT37_DENSE_TOKEN_RE = re.compile(
    r"[a-z0-9]+(?:[_-][a-z0-9]+)*")
_AUDIT37_TELEGRAM_RE = re.compile(r"(?<!\d)\d{5,12}:")
_AUDIT37_JWT_SHAPE_RE = re.compile(
    r"[A-Za-z0-9_-]{24,}\.")
_AUDIT37_PROVIDER_HEADS = {}


_AUDIT37_DENSE_CACHE = {}


def _audit37_dense_repeat(text) -> bool:
    if len(text) < 1024 or not text.isascii():
        return False
    key = (len(text), hash(text))
    hit = _AUDIT37_DENSE_CACHE.get(key)
    if hit is not None and hit[0] == text:
        return hit[1]
    tokens = _AUDIT37_DENSE_TOKEN_RE.findall(
        text.lower())
    result = len(tokens) >= 64 \
        and len(set(tokens)) <= 64 \
        and len(set(tokens)) * 8 <= len(tokens)
    if len(_AUDIT37_DENSE_CACHE) > 4:
        _AUDIT37_DENSE_CACHE.clear()
    _AUDIT37_DENSE_CACHE[key] = (text, result)
    return result


def _audit37_split_arms(src):
    out, depth, cls, esc, start = [], 0, False, False, 0
    for i, c in enumerate(src):
        if esc:
            esc = False
            continue
        if c == "\\":
            esc = True
            continue
        if cls:
            if c == "]":
                cls = False
            continue
        if c == "[":
            cls = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            out.append(src[start:i])
            start = i + 1
    out.append(src[start:])
    return out


def _audit37_arm_heads(arm, _min_len=2):
    """Literal heads an arm match can start with.

    Returns (heads, case_insensitive), the strings
    "telegram"/"jwt" for the two generic arms, or
    None when unparseable (caller bypasses).
    """
    ci = False
    a = arm
    while True:
        if a.startswith(r"\b"):
            a = a[2:]
        elif a.startswith("(?i:"):
            ci, a = True, a[4:]
        elif a.startswith(r"(?<!\d)"):
            a = a[7:]
        else:
            break
    if a.startswith(r"\d{5,12}:"):
        return ("telegram", ci)
    if a.startswith("[A-Za-z0-9"):
        return ("jwt", ci)
    if a.startswith("(?:"):
        depth, cls, esc = 0, False, False
        for i, c in enumerate(a):
            if esc:
                esc = False
                continue
            if c == "\\":
                esc = True
                continue
            if cls:
                if c == "]":
                    cls = False
                continue
            if c == "[":
                cls = True
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    inside, rest = a[3:i], a[i + 1:]
                    if rest.startswith("?"):
                        got = _audit37_arm_heads(rest[1:])
                        if got is None:
                            return None
                        return (got[0], ci or got[1])
                    out = []
                    for alt in _audit37_split_arms(inside):
                        got = _audit37_arm_heads(alt)
                        if got is None or isinstance(
                                got[0], str):
                            return None
                        out.extend(got[0])
                    if rest and not rest.startswith("["):
                        got = _audit37_arm_heads(rest, 1)
                        if got is None or isinstance(
                                got[0], str):
                            return None
                        suffix = got[0][0]
                        out = [o + suffix for o in out]
                    return (out, ci)
        return None
    out, i = [""], 0
    while i < len(a):
        c = a[i]
        if c == "\\":
            nxt = a[i + 1] if i + 1 < len(a) else ""
            if nxt in "./$":
                out = [o + nxt for o in out]
                i += 2
                continue
            break
        if c == "[":
            try:
                j = a.index("]", i)
            except ValueError:
                return None
            cls = a[i + 1:j]
            if "-" in cls or "^" in cls or "\\" in cls:
                break
            out = [o + ch for o in out for ch in cls]
            i = j + 1
            continue
        if c in "()+*?{}.|^$":
            break
        out = [o + c for o in out]
        i += 1
    if not out or len(out[0]) < _min_len:
        return None
    return (out, ci)


def _audit37_provider_heads(index):
    if index not in _AUDIT37_PROVIDER_HEADS:
        heads, ok = [], True
        source = _RESULT_STRING_PATTERNS[index][0].pattern
        for arm in _audit37_split_arms(source):
            got = _audit37_arm_heads(arm)
            if got is None:
                ok = False
                break
            if got[0] == "telegram":
                heads.append(("telegram", False))
            elif got[0] == "jwt":
                heads.append(("jwt", False))
            else:
                heads.extend(
                    (head, got[1]) for head in got[0])
        _AUDIT37_PROVIDER_HEADS[index] = \
            heads if ok else None
    return _AUDIT37_PROVIDER_HEADS[index]


def _audit37_anchored_sub(pattern, replacement,
                          text, starts):
    out, cursor = [], 0
    cache = {}
    for start in sorted(set(starts)):
        if start < cursor:
            continue
        key = text[start:start + 128]
        hit = cache.get(key)
        if hit is not None:
            end, expanded = start + hit[0], hit[1]
            out.append(text[cursor:start])
            out.append(expanded)
            cursor = end
            continue
        match = pattern.match(text, start)
        if match is None or match.end() == start:
            continue
        expanded = match.expand(replacement)
        if match.end() - start <= 96:
            cache[key] = (match.end() - start, expanded)
        out.append(text[cursor:match.start()])
        out.append(expanded)
        cursor = match.end()
    out.append(text[cursor:])
    return "".join(out)


def _audit37_dense_sub(index, pattern, replacement,
                       text):
    """Anchored sub on dense repeats; None = bypass."""
    if index not in (7, 46, 50) \
            or not _audit37_dense_repeat(text):
        return None
    if index == 46:
        if "\\" in text:
            return None
        global _NAME46_RE
        if _NAME46_RE is None:
            source = _RESULT_STRING_PATTERNS[46][0].pattern
            cut = source.index("sid))((?:") + len("sid))")
            _NAME46_RE = re.compile(
                source[:cut] + r"\Z")
        folded = text.lower()
        starts = []
        verdicts = {}
        windows = {}
        for sep in _CANDIDATE46_SEP_RE.finditer(folded):
            window_start = max(0, sep.start() - 192)
            window = folded[window_start:sep.start()]
            relative = windows.get(window)
            if relative is None:
                tail = _CANDIDATE46_TAIL_RE.search(window)
                if tail is None:
                    relative = ()
                elif tail.start() == 0 \
                        and window_start > 0:
                    return None
                else:
                    candidate = tail.group(1)
                    base = tail.start(1)
                    found = []
                    offset = 0
                    for group in re.split(
                            r"([_\- ])", candidate):
                        if group and group not in "_- ":
                            suffix = candidate[offset:]
                            verdict = verdicts.get(suffix)
                            if verdict is None:
                                verdict = bool(
                                    _NAME46_RE.match(suffix))
                                verdicts[suffix] = verdict
                            if verdict:
                                found.append(base + offset)
                        offset += len(group)
                    relative = tuple(found)
                windows[window] = relative
            starts.extend(
                window_start + rel for rel in relative)
        return _audit37_anchored_sub(
            pattern, replacement, text, starts)
    heads = _audit37_provider_heads(index)
    if heads is None:
        return None
    if _AUDIT37_JWT_SHAPE_RE.search(text):
        return None
    folded = text.lower()
    starts = []
    for head, ci in heads:
        if head == "telegram":
            starts.extend(
                m.start() for m in
                _AUDIT37_TELEGRAM_RE.finditer(text))
            continue
        if head == "jwt":
            continue
        haystack = folded if ci else text
        needle = head.lower() if ci else head
        pos = haystack.find(needle)
        while pos >= 0:
            starts.append(pos)
            pos = haystack.find(needle, pos + 1)
    return _audit37_anchored_sub(
        pattern, replacement, text, starts)


def _scrub_result_string(value: str, *, bare_tokens: bool = False) -> str:
    # Fuzz round 32: a non-text value crashed the regex raw and a
    # 100k string scrubbed unbounded. Absurd shapes redact whole;
    # long text is capped before the pattern passes.
    if not isinstance(value, str):
        return _RESULT_REDACTED
    out = value.encode("utf-8", errors="replace") \
        .decode("utf-8")[:65536]

    def scrub(text: str) -> str:
        # Audit26 platform L6: skip patterns whose trigger
        # groups are absent (see _RESULT_PATTERN_TRIGGERS);
        # refold whenever a pattern rewrites the text.
        # Audit28 shapes first: older arms rewrite some
        # of them (bracketed-is) past recognition.
        _before28 = text
        text = _audit28_scrub(text)
        _audit28_clean = text == _before28
        folded = _scrub_fold(text)
        bigrams = _fold_bigrams(folded)
        ctx = {}
        for index, (pattern, replacement) in enumerate(
                _RESULT_STRING_PATTERNS):
            if index < len(_RESULT_PATTERN_TRIGGERS) and not \
                    _pattern_triggered(
                        _RESULT_PATTERN_TRIGGERS[index],
                        folded, text, bigrams, ctx):
                continue
            # Audit37 L5 anchored dense sub for the
            # big alternations; None bypasses to the
            # full scan (verdict-identical either way).
            rewritten = _audit37_dense_sub(
                index, pattern, replacement, text)
            if rewritten is None:
                rewritten = pattern.sub(replacement, text)
            if rewritten != text:
                text = rewritten
                folded = _scrub_fold(text)
                bigrams = _fold_bigrams(folded)
                ctx = {}
        text = _REDACTED_TAIL_RE.sub(r"\1", text)
        # Audit34 L5: the second audit28 pass on a
        # text nothing rewrote is the same pure pass
        # on the same input (dense near-miss shapes
        # paid it twice); skip only then.
        if not (_audit28_clean and text == _before28):
            text = _audit28_scrub(text)
        text = _audit27_csv_redact(text)
        if bare_tokens and any(c.isdigit() for c in text) \
                and any(c.isalpha() for c in text):
            text = _LONG_TOKEN_RE.sub(_RESULT_REDACTED, text)
        return text

    out = scrub(out)
    # Audit23/24 platform M1: disguised (fullwidth,
    # zero-width/combining, Cyrillic/Greek confusable) and
    # encoded (percent/entity/escape separator, base64/
    # base32/hex assignment token) credential shapes scrub
    # via a folded/decoded copy, used only when a shape was
    # actually present -- legit encoded/fullwidth result
    # text is stored verbatim. Mirror of audit_log.
    return _variant_scrub(out, scrub)


_ESCAPE_DECODE_RE = re.compile(
    r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})"
    r"|x([0-9a-fA-F]{2})|([0-3][0-7]{2})"
    r"|([0-7]{1,2})(?![0-9]))")
_ENCODED_TOKEN_RES = (
    ("b64", re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")),
    ("b32", re.compile(r"[A-Z2-7]{32,}={0,6}")),
    # Audit25 platform M2: base32hex assignment token.
    ("b32hex", re.compile(r"[0-9A-V]{32,}={0,6}")),
    ("hex", re.compile(r"[0-9a-fA-F]{48,}")),
)
_INVISIBLE_RE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff"
    "\u115f\u1160\uffa0\u3164\u180e\u2800"
    "\u00ad\u034f\u061c\u180b-\u180f\u17b4\u17b5"
    "\ufe00-\ufe0f\U000e0100-\U000e01ef"
    # Audit26 platform M1: tag/language-tag chars,
    # interlinear annotation, object replacement,
    # specials, shorthand/musical format controls,
    # Egyptian joiner and U+2065 inserts.
    "\u2065\ufff0-\ufffc\U000e0000-\U000e007f"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    "\U00013430]")


# Audit27 platform L6: same invisible set as a translate
# table -- str.translate is C-speed where the regex sub
# paid per RTL-control char. Set identical to
# _INVISIBLE_RE above (test asserts parity per codepoint
# in the swept ranges).
_INVISIBLE_TABLE = dict.fromkeys(
    [*range(0x200B, 0x2010), *range(0x202A, 0x202F),
     *range(0x2060, 0x2065), *range(0x2066, 0x2070),
     0xFEFF, *range(0x115F, 0x1161), 0xFFA0, 0x3164,
     0x180E, 0x2800, 0x00AD, 0x034F, 0x061C,
     *range(0x180B, 0x1810), 0x17B4, 0x17B5,
     *range(0xFE00, 0xFE10),
     *range(0xE0100, 0xE01F0),
     0x2065, *range(0xFFF0, 0xFFFD),
     *range(0xE0000, 0xE0080),
     *range(0x1BCA0, 0x1BCA4),
     *range(0x1D173, 0x1D17B), 0x13430], None)

# Audit31 L5 distinct-char precheck key sets.
_CONFUSABLE_KEYS = frozenset(
    chr(code) for code in _CREDENTIAL_CONFUSABLES)
_INVISIBLE_KEYS = frozenset(
    chr(code) for code in _INVISIBLE_TABLE)


# Audit26 platform M1: grouped encodings (split base64,
# colon-hex), mirror of audit_log.
_GROUPED_B64_RE = re.compile(
    r"[A-Za-z0-9+/]{4,16}(?:[.\- ][A-Za-z0-9+/]{4,16}){2,31}={0,2}")
_COLON_HEX_RE = re.compile(
    r"(?:[0-9a-fA-F]{2}:){7,127}[0-9a-fA-F]{2}")


def _grouped_encoded_scrub(text: str, scrub) -> str:
    checked = [0]
    verdicts = {}  # Audit31 L5 memo, as in _variant_scrub.

    def decode(token: str, kind: str):
        checked[0] += 1
        if checked[0] > 64 or len(token) > 4096:
            return token
        memo = verdicts.get((kind, token))
        if memo is not None:
            return memo
        try:
            if kind == "hex":
                raw = bytes.fromhex(token.replace(":", ""))
            else:
                joined = re.sub(r"[.\- ]", "", token)
                if len(joined) % 4 == 1:
                    return token
                raw = base64.b64decode(
                    joined + "=" * (-len(joined) % 4),
                    validate=True)
            plain = raw.decode("ascii")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return token
        if not plain.isprintable():
            verdicts[(kind, token)] = token
            return token
        verdict = _RESULT_REDACTED \
            if scrub(plain) != plain else token
        verdicts[(kind, token)] = verdict
        return verdict

    # Audit27 platform L6: colon-hex cannot match
    # without a colon (combining-mark text paid the
    # regex whole); grouped base64 keeps its pass.
    if ":" in text:
        text = _COLON_HEX_RE.sub(
            lambda m: decode(m.group(0), "hex"), text)
    return _GROUPED_B64_RE.sub(
        lambda m: decode(m.group(0), "b64"), text)


def _variant_scrub(text: str, scrub) -> str:
    grouped = _grouped_encoded_scrub(text, scrub)
    if grouped != text:
        return grouped
    checked = [0]
    # Audit31 L5: dense repeated encoded values (base64-ish
    # shape) re-decoded and re-scrubbed the same token for
    # every occurrence and kind; memoize the verdict per
    # (kind, token). Exact: decode+scrub is deterministic.
    token_verdicts = {}
    # Audit26 platform L6: every encoded-token alphabet is
    # a subset of [A-Za-z0-9+/] and every token is 24+
    # chars, so one search gates all four token passes.
    if not re.search(r"[A-Za-z0-9+/]{24,}", text):
        token_res = ()
    else:
        token_res = _ENCODED_TOKEN_RES
    for kind, token_re in token_res:
        def repl(m, kind=kind):
            token = m.group(0)
            checked[0] += 1
            if checked[0] > 256 or len(token) > 8192:
                return token
            memo = token_verdicts.get((kind, token))
            if memo is not None:
                return memo
            try:
                if kind == "b64":
                    if len(token) % 4 == 1:
                        return token
                    raw = base64.b64decode(
                        token + "=" * (-len(token) % 4),
                        validate=True)
                elif kind == "b32":
                    raw = base64.b32decode(
                        token + "=" * (-len(token) % 8))
                elif kind == "b32hex":
                    raw = base64.b32hexdecode(
                        token + "=" * (-len(token) % 8))
                else:
                    if len(token) % 2:
                        return token
                    raw = bytes.fromhex(token)
                plain = raw.decode("ascii")
            except (binascii.Error, UnicodeDecodeError,
                    ValueError):
                return token
            if not plain.isprintable():
                token_verdicts[(kind, token)] = token
                return token
            verdict = _RESULT_REDACTED \
                if scrub(plain) != plain else token
            token_verdicts[(kind, token)] = verdict
            return verdict
        text = token_re.sub(repl, text)
    # Audit26 platform L6: plain ASCII is a fixed point of
    # every fold step below (NFKC/NFD identity, invisible/
    # confusable/combining sets are non-ASCII), and text
    # with no %/&/backslash/QP-soft-break is a fixed point
    # of the decode steps -- skip both copies then. Exact,
    # not a budget: the copies would compare equal. The
    # non-ASCII fold keeps the v90 (Audit26 Mediums) order:
    # confusables before NFKC and again after invisibles.
    if not text.isascii():
        # Audit31 L5: key-emoji dense text paid full-text
        # translate/NFKC/NFD passes even when no character
        # could change. Distinct-char prechecks skip each
        # identity step exactly (a step is identity on the
        # whole text iff it is identity on every distinct
        # character present).
        distinct = set(text)
        folded = text
        if distinct & _CONFUSABLE_KEYS:
            folded = folded.translate(
                _CREDENTIAL_CONFUSABLES)
        if any(unicodedata.normalize("NFKC", ch) != ch
               for ch in distinct):
            folded = unicodedata.normalize("NFKC", folded)
        if set(folded) & _INVISIBLE_KEYS:
            folded = folded.translate(_INVISIBLE_TABLE)
        if set(folded) & _CONFUSABLE_KEYS:
            folded = folded.translate(
                _CREDENTIAL_CONFUSABLES)
        if any(unicodedata.category(ch) in ("Mn", "Me")
               or unicodedata.normalize("NFD", ch) != ch
               for ch in set(folded)):
            # Audit33 L5: translate the distinct Mn/Me
            # chars present (C-speed) instead of a
            # per-char Python join over the whole text.
            # Exact: removes the same character set.
            _nfd = unicodedata.normalize("NFD", folded)
            _marks = {ord(ch): None for ch in set(_nfd)
                      if unicodedata.category(ch)
                      in ("Mn", "Me")}
            folded = _nfd.translate(_marks) if _marks \
                else _nfd
        if folded != text:
            scrubbed = scrub(folded)
            if scrubbed != folded:
                return scrubbed
    if not any(c in text for c in "%&\\") \
            and "=\n" not in text and "=\r\n" not in text:
        return text
    decoded = text
    for _ in range(3):
        nxt = decoded
        if "&" in nxt and _ENTITY_GATE_RE.search(nxt):
            nxt = html.unescape(nxt)
        if "%" in nxt:
            nxt = _unquote(nxt)
        if nxt == decoded:
            break
        decoded = nxt
    # Audit25 platform M2: QP soft break joins the name.
    decoded = re.sub(r"=\r?\n", "", decoded)
    def esc_repl(m):
        groups = m.groups()
        if groups[3] is not None or groups[4] is not None:
            code = int(groups[3] or groups[4], 8)
        else:
            code = int(next(g for g in groups[:3] if g), 16)
        return chr(code) if 0x20 <= code < 0x7F else m.group(0)
    for _ in range(3):
        nxt = _ESCAPE_DECODE_RE.sub(esc_repl, decoded)
        if nxt == decoded:
            break
        decoded = nxt
    if decoded != text:
        scrubbed = scrub(decoded)
        if scrubbed != decoded:
            return scrubbed
    return text


def _screen_job_result(value, _depth: int = 0):
    """Copy of a handler result safe to persist (L4). Bounded:
    the caller already size-estimates the result; depth past 32
    redacts rather than recursing on a hostile structure."""
    # Fuzz round 31: an absurd depth (None/str/NaN/bool/negative/
    # huge) crashed raw or disabled the depth bound; it redacts.
    if isinstance(_depth, bool) or not isinstance(_depth, int) \
            or not 0 <= _depth <= 32:
        return _RESULT_REDACTED
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            # Poisoned keys (surrogate / non-text) never persist
            # verbatim; only bounded encodable text keys survive.
            if not isinstance(key, str) or len(key) > 256:
                continue
            try:
                key.encode("utf-8")
            except UnicodeEncodeError:
                continue
            if _is_credential_payload_key(key):
                out[key] = _RESULT_REDACTED
            else:
                out[key] = _screen_job_result(item, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_screen_job_result(item, _depth + 1)
                for item in value]
    if isinstance(value, str):
        return _scrub_result_string(value)
    return value


def _safe_error_text(exc: BaseException) -> str:
    """Audit13 L4: "TypeName: message" for last_error, sanitised.

    A job raising RuntimeError("bad\\ud800error") made storing
    last_error raise raw UnicodeEncodeError out of process_due,
    wedging that job in ``running`` and aborting the batch. Lone
    surrogates become U+FFFD; an exception whose __str__ itself
    raises records a placeholder instead of propagating."""
    if not isinstance(exc, BaseException):
        return "UnknownError: <unprintable exception>"
    try:
        message = str(exc)[:2000]
    except BaseException:
        message = "<unprintable exception>"
    text = f"{type(exc).__name__}: {message}"
    # Audit18 platform L4: screen credential shapes (and bare
    # long tokens) out of the stored error text.
    text = _scrub_result_string(text, bare_tokens=True)
    return text.encode("utf-8", errors="replace") \
        .decode("utf-8")[:500]


class PersistentJobQueue:
    """SQLite-backed job queue. Drive it deterministically with
    process_due() (tests, fake clock) or with start_worker().

    ``db_path`` is a filesystem path (parent dirs are created) or
    ":memory:" (no persistence, no owner lock; tests/tools only).
    Call close() on shutdown; reopening the same path is a restart:
    queued/retry/dead rows and schedules are exactly as left, and
    ``running`` rows are crash-recovered (see module docstring).
    """

    def __init__(
        self,
        db_path: str,
        *,
        max_queue: int = DEFAULT_MAX_QUEUE,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
        backoff_base_seconds: float = DEFAULT_BACKOFF_BASE_SECONDS,
        backoff_cap_seconds: float = DEFAULT_BACKOFF_CAP_SECONDS,
        max_zombie_threads: int = 4,
        max_done_rows: int = 1000,
        clock=time.time,
    ) -> None:
        # Audit7 L8: constructor numerics were compared bare, so
        # max_payload_bytes=NaN disabled the payload cap (every
        # comparison False) and text/bool shapes slipped through.
        for _name, _value in (("max_queue", max_queue),
                              ("max_payload_bytes", max_payload_bytes),
                              ("max_zombie_threads", max_zombie_threads),
                              ("max_done_rows", max_done_rows)):
            if isinstance(_value, bool) or not isinstance(_value, int) \
                    or _value < 1:
                raise JobError(f"{_name} must be an int >= 1")
        if max_payload_bytes > MAX_PAYLOAD_BYTES_LIMIT:
            raise JobError(
                f"max_payload_bytes must be <= {MAX_PAYLOAD_BYTES_LIMIT}")
        if max_done_rows > MAX_DONE_ROWS_LIMIT:
            raise JobError(
                f"max_done_rows must be <= {MAX_DONE_ROWS_LIMIT}")
        for _name, _value in (
                ("backoff_base_seconds", backoff_base_seconds),
                ("backoff_cap_seconds", backoff_cap_seconds)):
            if isinstance(_value, bool) \
                    or not isinstance(_value, (int, float)) \
                    or not math.isfinite(_value) or _value < 0:
                raise JobError(f"{_name} must be a finite number >= 0")
        if backoff_cap_seconds < backoff_base_seconds:
            raise JobError("invalid backoff settings")
        self._max_zombie_threads = max_zombie_threads
        self._max_done_rows = max_done_rows
        # Audit5 L11: resolve symlink aliases once, up front, so the
        # lock / zombie registry / SQLite file (and its -wal/-shm
        # sidecars) are the same objects for every spelling.
        db_path = _canonical_db_path(db_path)
        # Audit M4 + Audit2 M6: shared per-path registry (see above).
        self._zombies = _zombie_registry_for(db_path)
        # Audit17 M2: shared per-path in-flight attempts + the
        # running rows this instance adopted at open (attempt
        # still live in this process; deferred recovery once it
        # finishes without recording an outcome here).
        self._inflight = _inflight_registry_for(db_path)
        self._adopted_running: set[int] = set()
        self._db_path = db_path
        self._max_queue = max_queue
        self._max_payload_bytes = max_payload_bytes
        self._backoff_base = backoff_base_seconds
        self._backoff_cap = backoff_cap_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._registry: dict[str, _Registered] = {}
        self._worker: Optional[threading.Thread] = None
        # (Zombie threads are tracked in the dict above: audit M4
        # tracking, surfaced on the dashboard by Task 62.)
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._closed = False

        if db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(db_path))
            os.makedirs(parent, exist_ok=True)
        self._lock_fh = _acquire_owner_lock(db_path)
        try:
            # isolation_level=None: autocommit; multi-statement units
            # use explicit BEGIN IMMEDIATE so claim/enqueue+schedule
            # updates are atomic and committed before acting.
            prepare_private_sqlite(db_path)  # M9: sidecars born 0600
            self._conn = sqlite3.connect(
                db_path, isolation_level=None, check_same_thread=False,
                timeout=5.0,
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            version = self._conn.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise JobError(
                    f"jobs database schema v{version} is newer than this "
                    f"code (v{SCHEMA_VERSION}); refusing to open"
                )
            self._conn.executescript(_SCHEMA)
            if version < SCHEMA_VERSION:
                self._conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            chmod_sqlite_files(db_path)  # M9: DB + sidecars 0600
            self._recovered = self._recover_crashed()
        except BaseException:
            if self._lock_fh is not None:
                self._lock_fh.close()
                self._lock_fh = None
            raise

    # -- crash recovery ---------------------------------------------------
    def _recover_one_running_locked(self, row, now: float) -> str:
        """Requeue/dead-letter one 'running' row (lock + transaction
        held by caller). Returns "requeued" or "dead"."""
        # Audit5 M3: a poisoned running row (text/float/
        # negative attempts or retries — SQLite type
        # affinity happily stores them) must not crash
        # open() or requeue forever; dead-letter it.
        attempts, retries = row["attempts"], row["max_retries"]
        if type(attempts) is not int or attempts < 0 \
                or type(retries) is not int or retries < 0 \
                or attempts > MAX_RETRIES_CAP + 1:
            self._conn.execute(
                "UPDATE jobs SET status='dead', finished_at=?, "
                "last_error=? WHERE id=? AND status='running'",
                (now, "PoisonedJobRow: stored attempts/"
                      "max_retries are not sane integers; "
                      "dead-lettered on crash recovery"[:500],
                 row["id"]),
            )
            return "dead"
        note = (
            "CrashRecovery: process died during attempt "
            f"{attempts}; attempt counted, "
        )
        if attempts > min(retries, MAX_RETRIES_CAP):
            self._conn.execute(
                "UPDATE jobs SET status='dead', finished_at=?, "
                "last_error=? WHERE id=? AND status='running'",
                (now, (note + "retry budget exhausted, "
                       "dead-lettered")[:500], row["id"]),
            )
            return "dead"
        self._conn.execute(
            "UPDATE jobs SET status='queued', run_at=?, "
            "last_error=? WHERE id=? AND status='running'",
            (now, (note + "job requeued")[:500], row["id"]),
        )
        return "requeued"

    def _recover_crashed(self) -> dict:
        """Rows left 'running' by a dead process: requeue (attempt
        already counted at claim time) or dead-letter if the crashed
        attempt exhausted the retry budget. Runs once, on open.

        Audit17 platform M2: a row whose attempt is still executing
        in THIS process (close() returned while it ran -- bounded
        worker join, or a direct process_due() thread) is NOT
        crash-recovered: it is adopted, left 'running', and only
        recovered by _recover_adopted() after that attempt finishes
        without recording its outcome. Recovering it here was the
        concurrent-duplicate bug."""
        now = self._clock()
        requeued = dead = 0
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, attempts, max_retries FROM jobs "
                "WHERE status='running' ORDER BY id"
            ).fetchall()
            if not rows:
                return {"requeued": 0, "dead_lettered": 0}
            with _PROCESS_ZOMBIES_LOCK:
                inflight_ids = set(self._inflight)
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for row in rows:
                    if row["id"] in inflight_ids:
                        self._adopted_running.add(row["id"])
                        continue
                    if self._recover_one_running_locked(
                            row, now) == "dead":
                        dead += 1
                    else:
                        requeued += 1
                self._conn.execute("COMMIT")
            except BaseException:
                try:
                    self._conn.execute("ROLLBACK")
                except Exception:
                    pass  # Task 56: never mask original
                raise
        return {"requeued": requeued, "dead_lettered": dead}

    def recovery_report(self) -> dict:
        """What crash recovery did when this queue was opened:
        {"requeued": n, "dead_lettered": m}. Adopted rows (Audit17
        M2: attempt still live in this process) are counted in
        neither -- they were not recovered."""
        return dict(self._recovered)

    def in_flight_count(self) -> int:
        """Attempts claimed and still executing (or recording their
        outcome) in this process for this database, including
        attempts adopted across close/reopen (Audit17 M2). A row
        with a live in-flight attempt is never recovered or claimed
        by another queue instance in this process."""
        with _PROCESS_ZOMBIES_LOCK:
            return len(self._inflight)

    def _release_inflight(self, job_id: int, token: object) -> None:
        """Drop this attempt's in-flight registration. Token-checked
        so a finishing attempt can never unregister a newer attempt
        of the same job."""
        with _PROCESS_ZOMBIES_LOCK:
            if self._inflight.get(job_id) is token:
                del self._inflight[job_id]

    def _recover_adopted(self, now: float) -> None:
        """Audit17 M2 deferred recovery, run at process_due() start.

        Adopted 'running' rows whose in-flight attempt has finished
        (and whose handler thread is not a live zombie) are
        crash-recovered now -- requeued due immediately or
        dead-lettered -- unless the finishing attempt already
        recorded its outcome (row no longer 'running'), in which
        case the adoption simply ends. While the attempt (or its
        zombie) is still live the row is left strictly alone, so
        recovery/claim can never overlap the original execution.
        This is also the no-wedge backstop when outcome recording
        after close() could not write (restore-swapped file, disk
        error): the next process_due()/worker poll after the
        attempt ends makes the job claimable exactly once."""
        with self._lock:
            self._ensure_open()
            if not self._adopted_running:
                return
            with _PROCESS_ZOMBIES_LOCK:
                inflight_ids = set(self._inflight)
            pending = []
            for job_id in sorted(self._adopted_running):
                if job_id in inflight_ids \
                        or self._zombie_alive(job_id):
                    continue  # still executing: never touch it
                row = self._conn.execute(
                    "SELECT id, attempts, max_retries, status "
                    "FROM jobs WHERE id=?", (job_id,)).fetchone()
                self._adopted_running.discard(job_id)
                if row is not None and row["status"] == "running":
                    pending.append(row)
            if not pending:
                return
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for row in pending:
                    self._recover_one_running_locked(row, now)
                self._conn.execute("COMMIT")
            except BaseException:
                try:
                    self._conn.execute("ROLLBACK")
                except Exception:
                    pass  # Task 56: never mask original
                raise

    # -- admin registration (code only, never user input) -----------------
    def register(
        self,
        name: str,
        func: JobFunc,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ) -> None:
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise JobError(f"invalid job name {name!r:.80}")
        if not callable(func):
            raise JobError("job func must be callable")
        if isinstance(timeout_seconds, bool) \
                or not isinstance(timeout_seconds, (int, float)) \
                or not math.isfinite(timeout_seconds) \
                or not (0 < timeout_seconds <= MAX_TIMEOUT_SECONDS):
            raise JobError(f"timeout_seconds must be in (0, {MAX_TIMEOUT_SECONDS}]")
        if isinstance(max_retries, bool) \
                or not isinstance(max_retries, int) \
                or not (0 <= max_retries <= MAX_RETRIES_CAP):
            raise JobError(f"max_retries must be an int in [0, {MAX_RETRIES_CAP}]")
        with self._lock:
            if name in self._registry:
                raise JobError(f"job {name!r} already registered")
            self._registry[name] = _Registered(
                func, float(timeout_seconds), int(max_retries))

    def registered_names(self) -> list[str]:
        with self._lock:
            return sorted(self._registry)

    # -- enqueue ------------------------------------------------------------
    def _validate_payload(self, payload: Optional[dict]) -> str:
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            raise JobError("payload must be a dict (JSON object)")
        # Audit6 L12: bound nesting iteratively before json.dumps --
        # a ~10,000-deep payload hit raw RecursionError (or worse,
        # C-stack limits) instead of a clean JobError.
        # Audit8 L3: also bound total node visits / estimated encoded
        # size DURING the walk. A shared-subdict DAG (d={"a":d,
        # "b":d} x20) is a tiny object whose expansion is exponential;
        # the size cap used to fire only after json.dumps expanded
        # it. Non-string keys are refused too: {1:"a","1":"b"} used
        # to enqueue as {"1":"b"}, silently losing a value.
        # Fuzz round 36: judge the size estimate BEFORE the
        # credential scrub. Scrubbing every key/value first meant
        # an oversize payload (10,000 small keys, ~90 KB JSON)
        # burned ~2.4 s of regex work before the size cap refused
        # it. First pass only estimates + collects references
        # (bounded by the estimate cap); scrubbing runs second,
        # on payloads already known to fit.
        stack = [(payload, 0)]
        estimated = 0
        texts: list[str] = []
        keys: list[str] = []
        while stack:
            value, depth = stack.pop()
            if depth > 100:
                raise JobError("payload nested too deeply (>100)")
            # Lower-bound encoded size per node (scalar + separator),
            # so a legit payload near the cap is never false-refused;
            # the exact check after json.dumps still decides.
            estimated += 2
            if isinstance(value, str):
                estimated += len(value)
                texts.append(value)
            if estimated > self._max_payload_bytes:
                raise JobError("payload exceeds size cap")
            if isinstance(value, dict):
                for key, item in value.items():
                    if not isinstance(key, str):
                        raise JobError(
                            "payload keys must be strings (JSON object)")
                    estimated += len(key) + 2
                    if estimated > self._max_payload_bytes:
                        raise JobError("payload exceeds size cap")
                    keys.append(key)
                    stack.append((item, depth + 1))
            elif isinstance(value, (list, tuple)):
                stack.extend((v, depth + 1) for v in value)
        for key in keys:
            # Audit13 L2 / Audit16 platform L1: credential-field
            # keys (any depth, case/separator-insensitive) are
            # refused typed, before insert; the key itself is
            # not echoed: it may be secret-shaped.
            if _is_credential_payload_key(key) \
                    or _scrub_result_string(key) != key:
                raise JobError(
                    "payload must not contain credential "
                    "fields (password/secret/token/api-key "
                    "style keys are refused at any depth)")
        for value in texts:
            # Audit19 platform L2: innocent-key credential
            # VALUES persisted verbatim before; refuse any
            # string the result/error scrubber would redact,
            # at any depth, before insert.
            if _scrub_result_string(value) != value:
                raise JobError(
                    "payload must not contain credential "
                    "values (password=<redacted>"
                    "style strings are refused at any depth)")
        try:
            encoded = json.dumps(payload, ensure_ascii=False,
                                 allow_nan=False)
            # Audit11 L1: a lone-surrogate key/value (JSON body
            # "\ud800") dumps fine with ensure_ascii=False but
            # cannot encode as UTF-8; the encode used to sit
            # outside this try and escape as raw
            # UnicodeEncodeError instead of a typed JobError.
            encoded_bytes = encoded.encode("utf-8")
        except (TypeError, ValueError, RecursionError,
                UnicodeEncodeError) as exc:
            # Audit6 L12: a ~10,000-deep payload raised raw
            # RecursionError out of enqueue.
            raise JobError(f"payload is not JSON-serializable: {exc}") from exc
        if len(encoded_bytes) > self._max_payload_bytes:
            raise JobError("payload exceeds size cap")
        return encoded

    @staticmethod
    def _bounded_json_estimate(value, cap: int) -> bool:
        """Audit10 platform L2: bounded DAG walk before json.dumps.

        A shared-reference result (d={"a": d, "b": d} x20) is a tiny
        object whose serialisation expands exponentially; the size
        cap must fire during this walk, not after dumps. Lower-bound
        estimate per node (like _validate_payload), so a legit
        result near the cap is never false-refused; the exact check
        after json.dumps still decides. Depth >100 also refuses
        (dumps would RecursionError, which the result path does not
        catch). Non-string keys are estimated, not refused: json
        converts them and the old behaviour kept such results."""
        stack = [(value, 0)]
        estimated = 0
        while stack:
            item, depth = stack.pop()
            if depth > 100:
                return False
            estimated += 2
            if isinstance(item, (str, bytes)):
                estimated += len(item)
            elif isinstance(item, int) and not isinstance(item, bool):
                estimated += max(1, item.bit_length() // 3)
            if estimated > cap:
                return False
            if isinstance(item, dict):
                for key, sub in item.items():
                    estimated += len(str(key)) + 2
                    stack.append((sub, depth + 1))
            elif isinstance(item, (list, tuple)):
                stack.extend((v, depth + 1) for v in item)
        return True

    def _insert_job_locked(self, name: str, payload_json: str,
                           retries: int, timeout_seconds: float,
                           run_at: float, now: float) -> int:
        """Insert inside the caller's transaction (lock held). Enforces
        the active-queue cap against persisted state."""
        active = self._conn.execute(
            "SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')"
        ).fetchone()[0]
        if active >= self._max_queue:
            raise JobError("job queue is full")
        cur = self._conn.execute(
            "INSERT INTO jobs (name, payload_json, status, attempts, "
            "max_retries, timeout_seconds, run_at, created_at) "
            "VALUES (?, ?, 'queued', 0, ?, ?, ?, ?)",
            (name, payload_json, retries, timeout_seconds, run_at, now),
        )
        return int(cur.lastrowid)

    def enqueue(
        self,
        name: str,
        payload: Optional[dict] = None,
        *,
        delay_seconds: float = 0.0,
        max_retries: Optional[int] = None,
    ) -> int:
        """Enqueue a registered job by name, committed to SQLite before
        returning. Unknown names (including anything shell-like) are
        rejected: names are data, never code."""
        payload_json = self._validate_payload(payload)
        # Audit2 Low 7: inf would park a queue slot forever; nan used
        # to surface as a raw sqlite IntegrityError.
        # Fuzz round 10: math.isfinite(10**400) OverflowErrors;
        # bound-compare first (ints compare exactly, nan fails
        # every comparison and is caught by the != itself check).
        if isinstance(delay_seconds, bool) or \
                not isinstance(delay_seconds, (int, float)) or \
                delay_seconds != delay_seconds or delay_seconds < 0 \
                or delay_seconds > MAX_DELAY_SECONDS:
            raise JobError(
                "delay_seconds must be a finite number in "
                f"[0, {MAX_DELAY_SECONDS}] (recurring work belongs "
                "to the scheduler)")
        # Audit6 L12: unhashable name raised raw TypeError.
        if not isinstance(name, str):
            raise JobError(
                f"unknown job {_short_job_name(name)}: "
                "not admin-registered")
        with self._lock:
            self._ensure_open()
            reg = self._registry.get(name)
            if reg is None:
                raise JobError(
                f"unknown job {_short_job_name(name)}: "
                "not admin-registered")
            retries = reg.max_retries if max_retries is None else max_retries
            # Audit5 M3: a per-enqueue override may only lower the
            # registered retry cap, never raise it — the registered
            # value is the admin's ceiling, and process_due clamps
            # stored rows to it again at claim time.
            if isinstance(retries, bool) \
                    or not isinstance(retries, int) \
                    or not (0 <= retries <= reg.max_retries):
                raise JobError(
                    f"max_retries must be an int in "
                    f"[0, {reg.max_retries}] (registered cap for "
                    f"{_short_job_name(name)})")
            now = self._clock()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                job_id = self._insert_job_locked(
                    name, payload_json, int(retries), reg.timeout_seconds,
                    now + delay_seconds, now)
                self._conn.execute("COMMIT")
            except BaseException:
                try:
                    self._conn.execute("ROLLBACK")
                except Exception:
                    pass  # Task 56: never mask original
                raise
        self._wake.set()
        return job_id

    # -- inspection ---------------------------------------------------------
    @staticmethod
    def _snapshot_json(raw) -> tuple[object, bool]:
        """(value, ok) for a stored JSON column. Audit5 M3: a poisoned
        row's payload/result must not crash admin inspection — the
        raw bytes are never echoed, the value reads as None and the
        *_invalid flag says why."""
        if raw is None:
            return None, True
        if not isinstance(raw, str):
            return None, False
        try:
            return json.loads(raw), True
        except (ValueError, RecursionError):
            return None, False

    def _snapshot(self, row: sqlite3.Row,
                  include_payload: bool = False) -> dict:
        # Audit M4: payloads/results are not exposed by default;
        # inspection callers (admin-only at the HTTP layer) must ask
        # explicitly. Payloads must never carry secrets regardless.
        payload, payload_ok = (self._snapshot_json(row["payload_json"])
                               if include_payload else (None, True))
        result, result_ok = (self._snapshot_json(row["result_json"])
                             if include_payload else (None, True))
        snap = {
            "id": row["id"], "name": row["name"],
            "payload": payload,
            "zombie_running": self._zombie_alive(row["id"]),
            # Audit17 M2: attempt still executing in this process
            # (possibly adopted across close/reopen).
            "in_flight_running": self._inflight_alive(row["id"]),
            "status": row["status"], "attempts": row["attempts"],
            "max_retries": row["max_retries"],
            "timeout_seconds": row["timeout_seconds"],
            "run_at": row["run_at"], "created_at": row["created_at"],
            "finished_at": row["finished_at"],
            "last_error": row["last_error"],
            "result": result,
        }
        if include_payload and not payload_ok:
            snap["payload_invalid"] = True
        if include_payload and not result_ok:
            snap["result_invalid"] = True
        return snap

    def _zombie_alive(self, job_id: int) -> bool:
        with _PROCESS_ZOMBIES_LOCK:
            thread = self._zombies.get(job_id)
        return thread is not None and thread.is_alive()

    def _inflight_alive(self, job_id: int) -> bool:
        with _PROCESS_ZOMBIES_LOCK:
            return job_id in self._inflight

    def zombie_count(self) -> int:
        """Timed-out job threads still running (audit M4). They cannot
        be killed; zero is healthy, anything above is shown on the
        dashboard (Task 62), never hidden. Includes zombies adopted
        across close/reopen (Audit2 M6)."""
        with _PROCESS_ZOMBIES_LOCK:
            threads = list(self._zombies.values())
        return sum(1 for t in threads if t.is_alive())

    def get(self, job_id: int, *,
            include_payload: bool = False) -> Optional[dict]:
        with self._lock:
            self._ensure_open()  # Audit6 L12: was raw ProgrammingError
            # Fuzz round 10: absurd ids (huge int) OverflowErrored
            # in SQLite binding; they are simply not found.
            if isinstance(job_id, bool) or not isinstance(job_id, int) \
                    or not (1 <= job_id <= 2 ** 63 - 1):
                return None
            cols = (_SNAPSHOT_COLS_WITH_PAYLOAD if include_payload
                    else _SNAPSHOT_COLS)
            row = self._conn.execute(
                f"SELECT {cols} FROM jobs WHERE id=?",
                (job_id,)).fetchone()
            return self._snapshot(row, include_payload) if row else None

    def dead_letter(self, limit: int = 200, *,
                    include_payload: bool = False) -> list[dict]:
        """Jobs that exhausted retries, oldest first. Persisted and
        kept visible for the admin dashboard; never silently discarded
        and never rerun.

        Audit11 L3: at most ``limit`` rows (clamped to 1..200 like
        ``list_jobs``) and ``last_error`` truncated in SQL, so a
        poisoned/restored jobs.db cannot make the admin view load
        every dead row's full error text into memory."""
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise JobError("limit must be an int")  # fuzz38: no echo
        limit = max(1, min(limit, 200))
        with self._lock:
            self._ensure_open()
            cols = (_SNAPSHOT_COLS_DEAD_WITH_PAYLOAD if include_payload
                    else _SNAPSHOT_COLS_DEAD)
            rows = self._conn.execute(
                f"SELECT {cols} FROM jobs WHERE status='dead' "
                "ORDER BY finished_at, id LIMIT ?",
                (limit,)).fetchall()
            return [self._snapshot(r, include_payload) for r in rows]

    def counts(self) -> dict:
        with self._lock:
            self._ensure_open()
            out = {"queued": 0, "running": 0, "done": 0, "dead": 0}
            for row in self._conn.execute(
                    "SELECT status, COUNT(*) AS n FROM jobs GROUP BY status"):
                out[row["status"]] = row["n"]
            return out

    def list_jobs(self, limit: int = 50,
                  status: Optional[str] = None) -> list[dict]:
        """Recent jobs, newest first, for the admin dashboard (Task 62).

        Payload and result are deliberately omitted: they can carry user
        data and the list view does not need them (admin get-by-id keeps
        the full snapshot). ``limit`` is clamped to 1..200. Text
        columns are substr-truncated in SQL (Audit13 L6) so a
        poisoned/restored jobs.db cannot materialise megabyte
        name/last_error values into the admin list.
        """
        # Audit6 L12: limit=nan raised raw ValueError from int().
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise JobError("limit must be an int")  # fuzz38: no echo
        limit = max(1, min(limit, 200))
        with self._lock:
            self._ensure_open()
            if status is None:
                rows = self._conn.execute(
                    f"SELECT {_SNAPSHOT_COLS_LIST} FROM jobs "
                    "ORDER BY id DESC LIMIT ?",
                    (limit,)).fetchall()
            else:
                rows = self._conn.execute(
                    f"SELECT {_SNAPSHOT_COLS_LIST} FROM jobs "
                    "WHERE status=? "
                    "ORDER BY id DESC LIMIT ?", (status, limit)).fetchall()
            out = []
            for row in rows:
                snap = self._snapshot(row)
                snap.pop("payload", None)
                snap.pop("result", None)
                out.append(snap)
            return out

    @staticmethod
    def _validate_before_ts(before_ts: float) -> float:
        # Audit7 L8: prune_done("x") deleted done rows via SQLite
        # REAL < TEXT type ordering; NaN/inf/text refuse now.
        if isinstance(before_ts, bool) \
                or not isinstance(before_ts, (int, float)) \
                or before_ts != before_ts \
                or before_ts in (math.inf, -math.inf) \
                or not (-(10 ** 15) <= before_ts <= 10 ** 15):
            raise JobError("before_ts must be a finite number")
        return float(before_ts)

    def prune_done(self, before_ts: float) -> int:
        """Delete ``done`` rows finished before ``before_ts`` (epoch
        seconds, queue clock) so the table cannot grow forever.
        Dead-letter rows are never pruned here. Returns rows deleted."""
        before_ts = self._validate_before_ts(before_ts)
        with self._lock:
            self._ensure_open()
            cur = self._conn.execute(
                "DELETE FROM jobs WHERE status='done' AND finished_at < ?",
                (before_ts,))
            return cur.rowcount

    def prune_dead(self, before_ts: float) -> int:
        """Explicitly delete dead-letter rows finished before
        ``before_ts`` (audit M4 retention). Never automatic: dead rows
        stay visible until an admin prunes them. Returns rows deleted.
        Rows with a live zombie thread are kept."""
        before_ts = self._validate_before_ts(before_ts)
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                "SELECT id FROM jobs WHERE status='dead' "
                "AND finished_at < ?", (before_ts,)).fetchall()
            ids = [r["id"] for r in rows if not self._zombie_alive(r["id"])]
            for job_id in ids:
                self._conn.execute(
                    "DELETE FROM jobs WHERE id=? AND status='dead'",
                    (job_id,))
            return len(ids)

    def _enforce_done_retention_locked(self) -> None:
        """Audit M4: done rows cannot grow without bound. Keep the
        newest ``max_done_rows``; dead rows are untouched."""
        self._conn.execute(
            "DELETE FROM jobs WHERE status='done' AND id NOT IN "
            "(SELECT id FROM jobs WHERE status='done' "
            "ORDER BY finished_at DESC, id DESC LIMIT ?)",
            (self._max_done_rows,))

    # -- execution ------------------------------------------------------------
    def _backoff(self, attempts: int) -> float:
        # attempts is 1-based count of failures so far: base, 2*base, 4*base...
        # Exponent clamped (Audit5 M3): a poisoned attempts value must
        # never make this raise OverflowError or wait forever.
        # Fuzz round 20: a poisoned attempts value ("x", NaN, bool)
        # raised raw ValueError out of process_due; absurd attempts
        # fail safe at the cap, never crash the worker loop.
        if isinstance(attempts, bool) \
                or not isinstance(attempts, int):
            return float(self._backoff_cap)
        exponent = max(0, min(attempts - 1, 62))
        return min(self._backoff_cap, self._backoff_base * (2 ** exponent))

    def _run_with_timeout(self, func: JobFunc, payload: dict,
                          timeout: float, job_id: int) -> Any:
        box: dict[str, Any] = {}

        def target() -> None:
            try:
                box["result"] = func(dict(payload))
            except BaseException as exc:  # job code must not kill the worker
                box["error"] = exc
            finally:
                with self._lock:
                    box["finished"] = True
                with _PROCESS_ZOMBIES_LOCK:
                    if self._zombies.get(job_id) is \
                            threading.current_thread():
                        del self._zombies[job_id]

        t = threading.Thread(target=target, daemon=True, name="gharbase-job")
        t.start()
        t.join(timeout)
        if t.is_alive():
            # Audit M4: track the zombie. The job is not retried while
            # this thread lives, and the zombie cap stops new work
            # piling up behind hung jobs. See module docstring.
            with self._lock:
                finished = bool(box.get("finished"))
            if not finished and t.is_alive():
                with _PROCESS_ZOMBIES_LOCK:
                    self._zombies[job_id] = t
            raise JobTimeoutError(f"job exceeded {timeout}s wall-time cap")
        if "error" in box:
            raise box["error"]
        return box.get("result")

    def _claim_due(self, now: float):
        # Returns (claimed_row, in_flight_token) or None. Audit17
        # M2: the attempt is registered in-flight at claim time --
        # before validation/execution -- so a close/reopen at any
        # point during the attempt adopts the row instead of
        # recovering it into a concurrent duplicate. The caller
        # must _release_inflight() in a finally path.
        """Atomically claim the earliest due queued job whose name is
        currently registered: commit status='running' with attempts
        incremented BEFORE the function runs, so a crash mid-job is
        recoverable with the attempt counted. Due jobs with no
        registered function stay queued (visible, not lost, not run)
        and do not block registered jobs behind them.

        Audit9 M1: the candidate search is id/name only, filtered to
        registered names in SQL with LIMIT 1. The old shape fetched
        SELECT * (payload included) for EVERY due row on EVERY claim,
        so process_due was quadratic in queue depth and unregistered
        due jobs re-materialised all payloads on every poll forever.
        Only the one claimed row's full record is fetched."""
        with self._lock:
            self._ensure_open()
            if not self._registry:
                return None
            if self.zombie_count() >= self._max_zombie_threads:
                # Audit M4 anti-pile-up: hung jobs must not accumulate
                # unbounded threads; start nothing new until a zombie
                # exits. Queued jobs stay queued and visible.
                return None
            with _PROCESS_ZOMBIES_LOCK:
                zombie_ids = [jid for jid, t in self._zombies.items()
                              if t.is_alive()]
                # Audit17 M2: never claim a job whose previous
                # attempt is still in flight in this process
                # (e.g. a restored queued row with the same id as
                # a pre-restore attempt still executing).
                blocked_ids = sorted(set(zombie_ids)
                                     | set(self._inflight))
            names = sorted(self._registry)
            name_ph = ",".join("?" * len(names))
            sql = ("SELECT id FROM jobs WHERE status='queued' "
                   "AND run_at <= ? AND name IN (" + name_ph + ")")
            params: list = [now, *names]
            if blocked_ids:
                # Never run a retry concurrently with its zombie
                # or with a still-executing in-flight attempt.
                sql += (" AND id NOT IN ("
                        + ",".join("?" * len(blocked_ids)) + ")")
                params.extend(blocked_ids)
            sql += " ORDER BY run_at, id LIMIT 1"
            # The UPDATE is guarded on status='queued'; if another
            # writer claimed the row between SELECT and UPDATE (the
            # in-process lock makes this rare), pick the next one
            # instead of giving up. Bounded: each retry excludes the
            # row that was just lost.
            lost: list[int] = []
            for _ in range(16):
                q = sql
                qparams = list(params)
                if lost:
                    q = q.replace(
                        " ORDER BY",
                        " AND id NOT IN ("
                        + ",".join("?" * len(lost)) + ") ORDER BY")
                    qparams.extend(lost)
                row = self._conn.execute(q, qparams).fetchone()
                if row is None:
                    return None
                # Audit5 M3: only increment a genuinely integer
                # attempts. Plain attempts+1 would let SQLite coerce
                # a poisoned text 'x' to 1 and hide the poison from
                # claim-time revalidation; non-integers are claimed
                # as-is so validation dead-letters them.
                cur = self._conn.execute(
                    "UPDATE jobs SET status='running', attempts="
                    "CASE WHEN typeof(attempts)='integer' "
                    "THEN attempts+1 ELSE attempts END "
                    "WHERE id=? AND status='queued'",
                    (row["id"],))
                if cur.rowcount == 1:
                    claimed = self._conn.execute(
                        "SELECT * FROM jobs WHERE id=?",
                        (row["id"],)).fetchone()
                    token = object()
                    with _PROCESS_ZOMBIES_LOCK:
                        self._inflight[row["id"]] = token
                    return claimed, token
                lost.append(row["id"])
            return None

    def _validate_claimed_row(self, job: sqlite3.Row,
                              reg: _Registered) -> tuple[dict, float, int]:
        """Revalidate a claimed stored row (Audit5 M3).

        Returns (payload, effective_timeout, effective_max_retries).
        Raises JobError with a payload-free reason when the row is
        poisoned; the caller dead-letters it. Stored timeout/retries
        are clamped to the registered caps (and the global caps):
        they may lower the admin's ceiling, never raise it."""
        attempts = job["attempts"]
        # Claim already incremented attempts; a legitimate claimed row
        # is 1..MAX_RETRIES_CAP+1 (it dead-letters past its retries).
        if type(attempts) is not int \
                or not (1 <= attempts <= MAX_RETRIES_CAP + 1):
            raise JobError("stored attempts is not a sane integer")
        stored_retries = job["max_retries"]
        if type(stored_retries) is not int or stored_retries < 0:
            raise JobError("stored max_retries is not a sane integer")
        effective_retries = min(stored_retries, reg.max_retries,
                                MAX_RETRIES_CAP)
        stored_timeout = job["timeout_seconds"]
        if isinstance(stored_timeout, bool) \
                or not isinstance(stored_timeout, (int, float)) \
                or not math.isfinite(stored_timeout) \
                or stored_timeout <= 0:
            raise JobError("stored timeout_seconds is not a finite "
                           "positive number")
        effective_timeout = min(float(stored_timeout),
                                reg.timeout_seconds, MAX_TIMEOUT_SECONDS)
        raw = job["payload_json"]
        if not isinstance(raw, str):
            raise JobError("stored payload is not JSON text")
        if len(raw.encode("utf-8", errors="replace")) \
                > self._max_payload_bytes:
            raise JobError("stored payload exceeds size cap")
        def no_dupes(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("duplicate key")
                obj[key] = value
            return obj
        def no_constant(name):
            raise ValueError("non-standard JSON number")
        try:
            payload = json.loads(raw, object_pairs_hook=no_dupes,
                                 parse_constant=no_constant)
        except (ValueError, RecursionError):
            raise JobError("stored payload is not valid JSON") from None
        if not isinstance(payload, dict):
            raise JobError("stored payload is not a JSON object")
        # Audit16 platform L1: a stored/restored row carrying a
        # credential field (persisted before the enqueue check, or
        # planted in a restored jobs.db) dead-letters here instead
        # of handing the secret to the job function.
        self._validate_payload(payload)
        return payload, effective_timeout, effective_retries

    def _record_outcome(self, job, now: float, *, status: str,
                        error, result_json=None, run_at=None,
                        identity=None) -> bool:
        """Record one attempt's outcome; True if the row was updated.

        Guarded on status='running' AND the claimed attempts value,
        so a stale attempt can never overwrite a newer claim.

        Audit17 platform M2: if this queue was closed while the
        attempt executed, the outcome is still recorded -- through
        a short-lived fresh connection -- provided the file at the
        DB path is still the file the attempt claimed from
        (identity captured at claim). After a backup-restore swap
        the identity differs and nothing is written into the
        restored tree; the adopting queue's deferred recovery
        (_recover_adopted) then owns the restored row. A recording
        failure likewise returns False and leaves the row for
        deferred/crash recovery (at-least-once), never a wedge:
        the in-flight registration is released by the caller in a
        finally path either way."""
        if status == "done":
            sql = ("UPDATE jobs SET status='done', finished_at=?, "
                   "last_error=NULL, result_json=? "
                   "WHERE id=? AND status='running' AND attempts=?")
            params = (now, result_json, job["id"], job["attempts"])
        elif status == "dead":
            sql = ("UPDATE jobs SET status='dead', finished_at=?, "
                   "last_error=? WHERE id=? AND status='running' "
                   "AND attempts=?")
            params = (now, error, job["id"], job["attempts"])
        else:  # queued retry
            sql = ("UPDATE jobs SET status='queued', run_at=?, "
                   "last_error=? WHERE id=? AND status='running' "
                   "AND attempts=?")
            params = (run_at, error, job["id"], job["attempts"])
        with self._lock:
            if not self._closed:
                cur = self._conn.execute(sql, params)
                if status == "done" and cur.rowcount == 1:
                    self._enforce_done_retention_locked()
                return cur.rowcount == 1
        # Closed while the attempt ran: fresh connection, same
        # file only (see docstring). The owner flock is advisory;
        # SQLite WAL locking serialises against the reopened
        # queue, and the attempts guard prevents clobbering.
        if identity is None \
                or _db_file_identity(self._db_path) != identity:
            return False
        conn = None
        try:
            prepare_private_sqlite(self._db_path)  # M9 sidecars 0600
            conn = sqlite3.connect(self._db_path, timeout=5.0,
                                   isolation_level=None)
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(sql, params)
                recorded = cur.rowcount == 1
                if status == "done" and recorded:
                    conn.execute(
                        "DELETE FROM jobs WHERE status='done' AND "
                        "id NOT IN (SELECT id FROM jobs WHERE "
                        "status='done' ORDER BY finished_at DESC, "
                        "id DESC LIMIT ?)",
                        (self._max_done_rows,))
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass  # Task 56: never mask original
                raise
            chmod_sqlite_files(self._db_path)
            return recorded
        except sqlite3.Error:
            log.exception(
                "job outcome recording after close failed; row "
                "left for deferred/crash recovery")
            return False
        finally:
            if conn is not None:
                conn.close()

    def process_due(self, now: Optional[float] = None) -> int:
        """Run every due queued job once (one attempt each), committing
        each transition. Returns how many claimed attempts were
        processed (a poisoned row dead-lettered at revalidation counts
        as one: its attempt was consumed). Deterministic with an
        injected fake clock. A poisoned stored row never raises out
        of here and never blocks healthy jobs behind it (Audit5 M3).

        Audit17 platform M2: each claimed attempt is registered
        in-flight process-wide until its outcome recording has been
        attempted, so close()+reopen during execution adopts the
        row instead of running it concurrently with itself; the
        outcome is still recorded after close when the DB file is
        unchanged (see _record_outcome)."""
        if now is None:
            now = self._clock()
        # Audit8 L3: process_due(now=inf) ran far-future jobs at once
        # and stored finished_at=inf (invalid JSON downstream); NaN
        # claimed nothing silently. Refuse non-finite clocks cleanly.
        if isinstance(now, bool) or not isinstance(now, (int, float)) \
                or now != now or now in (math.inf, -math.inf) \
                or not (-(10 ** 15) <= now <= 10 ** 15):
            raise JobError("process_due now must be a finite number")
        # Audit17 M2: adopted rows whose original attempt has
        # finished become claimable in this same pass.
        self._recover_adopted(now)
        ran = 0
        while True:
            with self._lock:
                self._ensure_open()
            identity = _db_file_identity(self._db_path)
            claimed = self._claim_due(now)
            if claimed is None:
                return ran
            job, token = claimed
            ran += 1
            recorded = False
            try:
                with self._lock:
                    reg = self._registry[job["name"]]
                try:
                    payload, timeout, max_retries = \
                        self._validate_claimed_row(job, reg)
                except JobError as exc:
                    recorded = self._record_outcome(
                        job, now, status="dead",
                        error=f"PoisonedJobRow: {exc}; dead-lettered "
                              "without running"[:500],
                        identity=identity)
                else:
                    try:
                        result = self._run_with_timeout(
                            reg.func, payload, timeout, job["id"])
                    except BaseException as exc:
                        error = _safe_error_text(exc)
                        if job["attempts"] > max_retries:
                            recorded = self._record_outcome(
                                job, now, status="dead", error=error,
                                identity=identity)
                        else:
                            recorded = self._record_outcome(
                                job, now, status="queued",
                                error=error,
                                run_at=now + self._backoff(
                                    job["attempts"]),
                                identity=identity)
                    else:
                        result_json = None
                        try:
                            # Audit10 platform L2: bound DAG
                            # expansion before dumps; over-estimate
                            # results are discarded exactly like
                            # over-cap ones.
                            if self._bounded_json_estimate(
                                    result, self._max_payload_bytes):
                                # Audit18 platform L4: never
                                # persist credential-shaped
                                # result keys/values verbatim.
                                encoded = json.dumps(
                                    _screen_job_result(result),
                                    ensure_ascii=False,
                                    allow_nan=False)
                                if len(encoded.encode("utf-8")) \
                                        <= self._max_payload_bytes:
                                    result_json = encoded
                        except (TypeError, ValueError,
                                RecursionError):
                            result_json = None  # JSON-safe only
                        recorded = self._record_outcome(
                            job, now, status="done", error=None,
                            result_json=result_json,
                            identity=identity)
            finally:
                if not recorded:
                    # Outcome not written (closed+swapped file,
                    # recording error, or an exception above):
                    # if this instance lives on, deferred
                    # recovery owns the row once the attempt is
                    # released below; an adopting instance has
                    # its own adopted set for the same row.
                    with self._lock:
                        self._adopted_running.add(job["id"])
                self._release_inflight(job["id"], token)
            with self._lock:
                if self._closed:
                    return ran

    # -- background worker (real clock use) -----------------------------------
    def start_worker(self, poll_seconds: float = 0.5) -> None:
        # Audit13 L7: poll_seconds=NaN/0 made Event.wait return
        # immediately -- a tight process_due busy-loop burning CPU.
        # Refuse typed; tiny positives clamp to a 10ms floor and
        # huge values to an hour (stop_worker wakes the wait).
        if isinstance(poll_seconds, bool) \
                or not isinstance(poll_seconds, (int, float)) \
                or not math.isfinite(poll_seconds) \
                or poll_seconds <= 0:
            raise JobError(
                "poll_seconds must be a finite number > 0")
        poll_seconds = min(3600.0, max(0.01, float(poll_seconds)))
        with self._lock:
            self._ensure_open()
            if self._worker and self._worker.is_alive():
                return
            self._stop.clear()

            def loop() -> None:
                while not self._stop.is_set():
                    try:
                        self.process_due()
                    except JobError:
                        return  # queue closed under us
                    except Exception:
                        # Task 56: a full disk (or any transient DB
                        # error) must not kill the worker thread
                        # forever; log loudly and retry next poll.
                        log.exception("job worker error; retrying")
                    self._wake.wait(poll_seconds)
                    self._wake.clear()

            self._worker = threading.Thread(
                target=loop, daemon=True, name="gharbase-jobs")
            self._worker.start()

    def stop_worker(self, timeout: float = 5.0) -> None:
        # Audit13 L7: timeout=NaN raised raw ValueError from join
        # after the stop flags were already set. Validate first
        # (worker untouched on refusal, caller may retry); None
        # keeps join-forever semantics.
        if timeout is not None:
            if isinstance(timeout, bool) \
                    or not isinstance(timeout, (int, float)) \
                    or not math.isfinite(timeout) or timeout < 0:
                raise JobError(
                    "timeout must be a finite number >= 0 or None")
            timeout = min(86400.0, float(timeout))
        self._stop.set()
        self._wake.set()
        worker, self._worker = self._worker, None
        if worker:
            worker.join(timeout)

    # -- lifecycle --------------------------------------------------------------
    def _ensure_open(self) -> None:
        if self._closed:
            raise JobError("job queue is closed")

    def close(self) -> None:
        """Stop the worker, close SQLite, release the owner lock.
        Persisted state is untouched: reopening is a restart.
        Live zombie threads stay in the process-wide registry
        (Audit2 M6) so a reopened queue adopts them. Audit17 M2:
        an attempt still executing when the bounded worker join
        expires (or in a direct process_due() thread) likewise
        stays registered in-flight; close() still returns (the
        backup-restore flow depends on it), the reopened queue
        adopts its row without recovering/claiming it, and the
        finishing attempt records its outcome if the DB file is
        unchanged -- never a concurrent duplicate."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self.stop_worker()
        with self._lock:
            self._conn.close()
            if self._lock_fh is not None:
                self._lock_fh.close()  # releases the flock
                self._lock_fh = None

    def __enter__(self) -> "PersistentJobQueue":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# Drop-in alias: integration code written against Task 14's JobQueue
# swaps to persistence by passing a db_path: JobQueue("data/jobs.db").
JobQueue = PersistentJobQueue
