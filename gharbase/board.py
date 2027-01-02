"""Honest board, generated from public data — Wave 6, Task 43.

The board numbers are folded from two hash-chained
append-only files shipped in ``public/``:

- ``ledger.jsonl``     one entry per task EVENT (PASS/REWORK/...),
                       folded to standing counts + category progress
                       (Task 9 / Task 32 semantics).
- ``open-books.jsonl`` one entry per money/user movement; users,
                       revenue and cost are derived from it (Task 32
                       semantics) — there is no parameter, flag or
                       constant anywhere in this module by which a
                       typed users/revenue/cost number could reach
                       the board.

Honesty rules enforced here:

- Both hash chains are verified before any number is derived. A
  tampered, reordered or semantically invalid file makes the board
  *unavailable*: every numeric field is ``null`` and the response says
  which file broke and why. Numbers are never invented, and a broken
  source is never silently shown as zero.
- Honest limit (audit2 M10): a hash chain alone cannot detect tail
  truncation or a whole-chain rewrite — both verify internally. When
  ``HEAD-ANCHORS.json`` is present beside the sources, its recorded
  heads/counts are checked and a mismatch makes the board unavailable;
  that detects truncation/rewrite only against an anchor committed
  earlier (git history). With no anchor file, truncation is
  undetectable here and this module does not claim otherwise.
- A missing file is likewise unavailable, not zero. The only honest
  zero state is data that says so: an empty ledger (0 tasks) plus an
  open-books file whose opening entry records revenue/cost/users 0.
- ``source`` is ``"ledger+open-books"`` and ``generated`` is true only
  when the figures really were folded from the files. Task 350: the
  fold is cached on a SHA-256 content key of the sources and cold
  requests single-flight (one fold, waiters share it) — any byte
  change in a source changes the key and forces a fresh fold, so a
  cached board can never outlive the data it was folded from. There
  is no placeholder path left in the app.
- Public docs (Audit5 M2): ``BOARD.md`` / ``LEDGER.md`` /
  ``OPEN-BOOKS.md`` are served only when the file on disk is
  byte-identical to a fresh regeneration from the verified sources
  (``verified_public_doc``). Checking that entry-count/head marker
  substrings merely *appear* in the file is not verification: a
  hand-edited ``9999`` plus a fake secret line kept the markers and
  was still served. Any mismatch — one byte, including the trailing
  newline the generator writes — refuses the doc (the HTTP layer
  answers its existing 503 ``public_doc_unavailable`` shape).

This module only reads. Appending ledger/books entries stays with the
transparency tooling (``tools/ledger.py`` and the Task 32 open-books
module). Stdlib only, offline.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import html.entities
import json
import os
import re
import stat as _stat
import threading
import unicodedata
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote as _unquote

# Audit28 platform L6: html.unescape only changes text
# when an entity-shaped candidate can resolve -- numeric
# (&#115; / &#x73;), named-with-semicolon (&amp;), or a
# semicolon-less HTML5 name (&amp, &not in &notit;).
# Long query text (&a=b&a=b...) has none, so the
# per-& unescape pass skips whole. Exact necessary
# condition, differential-tested; no budget lowered.
_BOARD_ENTITY_GATE_RE = re.compile(
    r"&(?:#[0-9]|#[xX][0-9a-fA-F]"
    r"|[A-Za-z][A-Za-z0-9]{1,31};"
    r"|(?:Aacute|Agrave|Atilde|Ccedil|Eacute|Egrave|Iacute|Igrave|Ntilde|Oacute|Ograve|Oslash|Otilde|Uacute|Ugrave|Yacute|aacute|agrave|atilde|brvbar|ccedil|curren|divide|eacute|egrave|frac12|frac14|frac34|iacute|igrave|iquest|middot|ntilde|oacute|ograve|oslash|otilde|plusmn|uacute|ugrave|yacute|AElig|Acirc|Aring|Ecirc|Icirc|Ocirc|THORN|Ucirc|acirc|acute|aelig|aring|cedil|ecirc|icirc|iexcl|laquo|micro|ocirc|pound|raquo|szlig|thorn|times|ucirc|Auml|COPY|Euml|Iuml|Ouml|QUOT|Uuml|auml|cent|copy|euml|iuml|macr|nbsp|ordf|ordm|ouml|para|quot|sect|sup1|sup2|sup3|uuml|yuml|AMP|ETH|REG|amp|deg|eth|not|reg|shy|uml|yen|GT|LT|gt|lt))")


TOTAL_TASKS = 10_000
GENESIS_HASH = "0" * 64

# Locked decomposition (PROJECT.md, verified Wave 1 Task 3). Sums to 10,000.
CATEGORY_BUDGETS = {
    "Core platform": 1200,
    "Auth & security": 800,
    "Database & query layer": 1000,
    "Storage & files": 600,
    "Realtime, queues, cron, functions": 1000,
    "Dashboard, Hindi UX, accessibility": 800,
    "SDKs": 1000,
    "Templates & example apps": 800,
    "Docs, tutorials, translations": 1000,
    "Tests, fuzzing, security audits": 1000,
    "Deploy, backup, migration, ops": 800,
}
assert sum(CATEGORY_BUDGETS.values()) == TOTAL_TASKS

LEDGER_FILENAME = "ledger.jsonl"
BOOKS_FILENAME = "open-books.jsonl"
ANCHOR_FILENAME = "HEAD-ANCHORS.json"
# Task 48 legacy seed (audit2 M11): seq 1-40 PASS-only, grandfathered.
_LEGACY_SEED_MAX_SEQ = 40
_LEGACY_SEED_MARKER = "Seeded retroactively at Task 48"

# Default: the public/ directory shipped beside the package in the repo.
# If the package is installed without it, the board honestly reports
# the files as missing instead of showing remembered numbers.
DEFAULT_PUBLIC_DIR = Path(__file__).resolve().parent.parent / "public"

_EVENTS = {"ASSIGNED", "DELIVERED", "PASS", "REWORK", "REJECT",
           "BLOCKED", "CORRECTION"}
_VERDICTS = {"PASS", "REWORK", "REJECT"}
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")

_BOOK_TYPES = {"opening", "revenue", "cost", "user"}
_BOOK_CATEGORIES = {
    "opening": {"opening"},
    "revenue": {"setup-service", "support", "donation", "other"},
    "cost": {"hosting", "domain", "tools", "other"},
    "user": {"users"},
}
_ANON_RE = re.compile(
    r"^(Customer|Donor|User) #[1-9]\d{0,8}( \([A-Za-z0-9 ,\-]{1,40}\))?\Z")
_COMPANY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 .&\-]{1,59}\Z")
_USER_RE = re.compile(r"^User #[1-9]\d{0,8}\Z")

# Audit4 board L2: field allowlists mirroring tools/ledger.py +
# tools/open_books.py. The runtime fold must refuse what the
# append tooling refuses -- an unknown field is unreviewed surface
# on a public board. ("date" stays as the legacy alias of
# "date_ist" this module has always accepted; if both appear they
# must agree.)
_LEDGER_FIELDS = {
    "task_id", "event", "date_ist", "date", "wave", "attempt",
    "boss", "role", "brief", "category", "artifact",
    "artifact_sha256", "source_check", "tests", "reason",
    "corrects", "revised_verdict",
    "seq", "entry_id", "prev_hash", "hash",
}
_BOOK_FIELDS = {
    "date", "type", "amount_paise", "category", "counterparty",
    "note", "corrects", "approved_by",
    "seq", "entry_id", "prev_hash", "hash",
}
# Audit5 L7: money sanity cap. 10^14 paise = ₹10^12 (one lakh
# crore) per entry and cumulatively -- far beyond any real figure
# here, far below the 10^400 that overflowed float division in
# build_board (OverflowError crash instead of unavailable).
_MAX_AMOUNT_PAISE = 10 ** 14
# Audit4 board L2: no far-future dates. 31 days of grace covers
# IST/UTC skew and near-term fixtures; a ledger/books entry dated
# beyond that is claiming work/money from the future.
_MAX_FUTURE_DAYS = 31
_MAX_WAVE = 10_000
_MAX_ATTEMPT = 1_000


class BoardSourceError(Exception):
    """A board source file is missing or corrupt. Carries a stable
    ``code`` and the bare ``filename`` (never a filesystem path, so the
    public endpoint leaks nothing about the host layout)."""

    def __init__(self, code: str, filename: str, detail: str):
        # Fuzz round 22: absurd filename/detail (surrogate,
        # 100k chars, a full path) were carried verbatim into
        # the public unavailable shape. Bare name only, bounded
        # and encodable, whatever the caller passed.
        def _clean(value, cap):
            if not isinstance(value, str):
                return "unknown"
            value = value.replace("\\", "/").rsplit("/", 1)[-1] \
                if cap <= 200 else value
            value = value[:cap]
            return value.encode("utf-8", "replace").decode("utf-8")
        self.code = _clean(code, 64)
        self.filename = _clean(filename, 200)
        self.detail = _clean(detail, 400)
        super().__init__(self.detail)


def _missing(filename: str) -> BoardSourceError:
    return BoardSourceError(
        "board_source_missing", filename,
        f"{filename} is missing — board figures cannot be generated, "
        "so none are shown (missing is not zero)")


def _corrupt(filename: str, detail: str) -> BoardSourceError:
    return BoardSourceError("board_source_corrupt", filename, detail)


# --------------------------------------------------------------------------
# Reading + hash-chain verification (same scheme as Task 9 / Task 32)
# --------------------------------------------------------------------------

def _canonical(entry: dict) -> str:
    # Fuzz round 16 (Task 424): mirror tools/chain.canonical --
    # non-dict, int keys, NaN, surrogates and huge ints refuse
    # typed instead of producing a form that cannot encode.
    if not isinstance(entry, dict) or any(
            not isinstance(k, str) for k in entry):
        raise ValueError("board entry must be a JSON object")
    try:
        out = json.dumps(entry, sort_keys=True,
                         separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False)
        out.encode("utf-8")
    except (ValueError, TypeError, RecursionError,
            UnicodeEncodeError) as exc:
        raise ValueError(
            f"board entry is not canonicalisable: {exc}") from None
    return out


def _strict_loads(line: str):
    """Audit2 Low 10: duplicate keys / NaN / Infinity are corrupt."""
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate key")
            obj[key] = value
        return obj
    def no_constant(name):
        raise ValueError("non-standard JSON number")
    if not isinstance(line, str):
        raise ValueError("board JSON line must be text")
    try:
        return json.loads(line, object_pairs_hook=no_dupes,
                          parse_constant=no_constant)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


# Audit2 Low 17 + Audit7 M5: the runtime board must reject what the
# tooling rejects. Secret/PII shapes mirroring tools/scanner.py
# (the old hand-copied subset accepted Stripe/Slack/UPI/connection-
# string secrets into the public ledger); matched values are never
# echoed in details. Keep in step with scanner._PATTERNS.
# Audit21 platform L2: board-only email extra, widened to
# IDN/EAI forms (unicode local part, domain labels and TLD).
# Label chars are word chars (not underscore) plus combining
# marks: Indic vowel signs/virama are Mc/Mn, not \w, so a
# plain [^\W_] label breaks a Devanagari domain in two.
# A dot plus a letters-only TLD is still required, so
# @mentions and host-only handles stay clean. (Scanner email
# shape unchanged; this extra sits outside the mirrored
# slice, at _EXAMPLE_EMAIL_SHAPE_INDEX.)
_BOARD_MARK_RANGES = (
    "\u0300-\u036f\u0483-\u0489\u0591-\u05c7\u064b-\u065f"
    "\u0900-\u097f\u0980-\u09ff\u0a00-\u0a7f\u0a80-\u0aff"
    "\u0b00-\u0b7f\u0b80-\u0bff\u0c00-\u0c7f\u0c80-\u0cff"
    "\u0d00-\u0d7f\u0e31-\u0e3a\u0e47-\u0e4e")
_BOARD_LABEL_CHAR = r"(?:[^\W_]|[" + _BOARD_MARK_RANGES + "])"
_BOARD_LABEL_MID = r"(?:[^\W_\-]|[" + _BOARD_MARK_RANGES + "])"
_BOARD_IDN_EMAIL_RE = (
    r"(?:[\w.%+\-]|[" + _BOARD_MARK_RANGES + r"]){1,64}@"
    + _BOARD_LABEL_CHAR
    + r"(?:" + _BOARD_LABEL_MID + r"{0,61}"
    + _BOARD_LABEL_CHAR + r")?"
    + r"(?:\." + _BOARD_LABEL_CHAR
    + r"(?:" + _BOARD_LABEL_MID + r"{0,61}"
    + _BOARD_LABEL_CHAR + r")?)*"
    + r"\.[^\W\d_](?:[^\W\d_]|[" + _BOARD_MARK_RANGES
    + r"]){1,23}\b")
_SECRET_SHAPES = [
    # Audit13 L1: mirror scanner -- real PGP header ends
    # "PRIVATE KEY BLOCK"; PKCS#8 encrypted keys read
    # "BEGIN ENCRYPTED PRIVATE KEY"; age secret identities.
    re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED"
               r"|SSH2 ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----|\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}\b|\$6\$(?:rounds(?:=|P)\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43,86}\b|\bxprv[1-9A-HJ-NP-Za-km-z]{100,}\b|\$argon2(?:id|i|d)\$v=\d+\$[^\s$]{1,32}\$[A-Za-z0-9+/=_-]{8,}\$[A-Za-z0-9+/=_-]{8,}|\$5\$(?:rounds(?:=|P)\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}|\$1\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{10,}|\$y\$[^\s$]{1,16}\$[^\s$]{1,64}\$[./A-Za-z0-9]{10,}|\$7\$[^\s$]{1,64}\$[./A-Za-z0-9]{10,}|\$apr1\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{10,}|\bpbkdf2_(?:sha256|sha1|sha512)\$\d+\$[^\s$]{1,64}\$[A-Za-z0-9+/=_-]{10,}"),
    re.compile(r"(?i)\bAGE-SECRET-KEY-1"
               r"[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}\b"),
    # Audit20 L1: mirror scanner ABIA/ACCA, GOCSPX-, shpss_/
    # shpca_, sq0csp- widenings (same entries, no index shift).
    re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[0-9A-Z]{16}\b|\bamzn\.mws\.[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
               r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b|\bGOCSPX-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}\b"),
    # Audit16 platform M3: mirror scanner own shapes -- GharBase
    # API key gb_live_/gb_test_<16 hex>.<32+ secret> and webhook
    # secret whsec_<22+ urlsafe-b64> (identical patterns;
    # prefilters inserted at the same position below).
    re.compile(r"\bgb_(?:live|test)_[0-9a-f]{16}\.[A-Za-z0-9_\-]{32,}"),
    re.compile(r"\bwhsec_[A-Za-z0-9_\-]{22,}"),
    # Audit8 M7: mirror scanner's added shapes.
    re.compile(r"\brzp_(?:live|test)_[A-Za-z0-9]{14,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b|\bglsa_[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_\-]{50,}\b" r"|\b[A-Za-z0-9_\-]{24,28}+\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}+\b" r"|\bmfa\.[A-Za-z0-9_\-]{60,}+\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b|\bxkeysib-[A-Za-z0-9_\-]{32,}\b|\bkey-[0-9a-f]{32}\b"),
    re.compile(r"(?<!\d)\d{5,12}:(?:AA[A-Za-z0-9_\-]{20,}|[A-Za-z0-9_\-]{30,}+)\b|(?i:api\.telegram\.org/bot\d{5,12}:[A-Za-z0-9_\-]+)"),
    re.compile(r"\bSK[0-9a-f]{32}\b"),
    # Audit14 L5: mirror scanner's provider shapes (HF,
    # DigitalOcean, Shopify, Groq, xAI, Supabase) at the same
    # realistic lengths.
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bdo[opr]_v1_[0-9a-fA-F]{40,}\b"),
    re.compile(r"\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{24,}\b"),
    re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9]{40,}\b"),
    re.compile(r"\bsbp_[0-9a-fA-F]{32,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
               r"\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-\.]{20,}|(?<![\w-])-p(?=[A-Za-z0-9_\-+=]{0,128}?\d)(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])|(?i:\b(?:mysql|mariadb|mysqldump|mysqladmin)\b(?:\s+-\S+){0,8}?\s+-p(?!(?:required|mandatory|missing|invalid|expired|empty|present|configured|enabled|disabled)\b)(?:[A-Za-z]{8,}(?![A-Za-z])|\d{8,}(?!\d)|[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(])))"),
    # Audit15 platform L2: mirror scanner YAML block-scalar,
    # Basic-auth, Airtable and Square shapes (identical patterns;
    # prefilters inserted at the same position below).
    re.compile(r"(?i)\b(?:[a-z0-9]{1,32}[_-]){0,8}(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)\b['\"]?\s*[:\uff1a]\s*[|>](?:[+-][0-9]?|[0-9][+-]?)?(?:[ \t]+#[^\r\n]*)?(?:\r?\n[ \t]+|[ \t]+)(?=[^\s]*\d)(?=[^\s]*[A-Za-z])[^\s]{8,}|(?i:\b(?:[a-z0-9]{1,32}[_-]){0,4}(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret|otp|totp|psk|session[_-]?id|aadhaar[_-]?(?:number|no)?|passport[_-]?(?:no|number)|dl[_-]?(?:number|no)|voter[_-]?id|epic[_-]?(?:number|no|id)|date[_-]?of[_-]?birth|latitude|longitude|mac[_-]?address|gstin|ssn|routing[_-]?number|decryption[_-]?key|consumer[_-]?key|client[_-]?key|merchant[_-]?salt|salt[_-]?key|password[_-]?hash|security[_-]?answer|(?:office|billing|street|postal|mailing|shipping|delivery)[_-]?address|(?:seed|recovery|backup)[_-]?words|backup[_-]?phrase|mpin)\b['\"]?\s*[:\uff1a]\s*[|>](?:[+-][0-9]?|[0-9][+-]?)?(?:[ \t]+#[^\r\n]*)?(?:\r?\n[ \t]+|[ \t]+)(?:(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))"),
    re.compile(r"(?i)\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])"),
    re.compile(r"\bpat[A-Za-z0-9]{14,20}\.[0-9a-fA-F]{64}\b|\bpat-[A-Za-z0-9]{32,}\b"),
    re.compile(r"\bsq0(?:atp|csp)-[A-Za-z0-9_-]{22,}\b"),
    # Audit16 platform L6: mirror scanner Resend/Mailchimp/
    # Docker/Vault/Azure shapes (identical patterns; prefilters
    # inserted at the same position below).
    re.compile(r"\bre_[A-Za-z0-9]{24,}\b"),
    re.compile(r"\b[0-9a-f]{32}-us\d{1,2}\b"),
    re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"(?i)\b(?:AccountKey|SharedAccessKey)\s*=\s*"
               r"[A-Za-z0-9+/]{40,}={0,2}"),
    # Audit13 platform M2: mirror scanner env-style arm (ALL-CAPS
    # prefix/suffix segments, no spaces around '=').
    # Audit14 platform M3: mirror scanner quoted-key (JSON/dict),
    # :=/=>, ALL-CAPS quoted-key and XML-element arms, camelCase
    # core names included; lowercase prefixed quoted keys are not
    # an arm (i18n/fixture false positives, see scanner).
    # Audit16 L6: passphrase core name + bare lowercase-prefixed
    # assignment arm, mirrored.
    # Audit20 L1: webhook_url/signed_url/hmac/service_ticket/
    # key_blob/auth_blob/bank_account/passport_number cores.
    # Audit23 platform M1: next separators (=>, ->, :=,
    # ==, ::, fullwidth colon/equals), bracket params
    # db[password]=, YAML !!str tag, prose name is/was
    # <tokenlike> (password is required stays clean),
    # and the next core names (vpa, account_no, aadhar,
    # mobile_no, residential_address, nonce_value, ...)
    # join every arm. Provider entries above widened in
    # place (no index shift): AWS AGPA/AIDA/... +
    # amzn.mws., Telegram non-AA secret + bot URL,
    # Zapier/IFTTT webhook URLs, Discord bot/mfa.,
    # PayPal access_token$, doo/dor_v1_, pat-, glsa_.
    # Keep this pattern identical to scanner credential-assignment.
    re.compile(
               r"(?i)\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)\b"
               r"\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:!!str\s+)?(?:['\"][^'\"]{8,}['\"]"
               r"|(?=[A-Za-z0-9_\-+/=]{0,1024}?\d)(?=[A-Za-z0-9_\-+/=]{0,1024}?[A-Za-z])"
               r"[A-Za-z0-9_\-+/=]{8,}(?![\w(]))"
               r"|\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)\b['\"`]\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:!!str\s+)?['\"][^'\"]{8,}['\"]"
               r"|\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:!!str\s+(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,1024}?\d)(?=[A-Za-z0-9_\-+/=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|['\"][^'\"]{8,}['\"]|(?![A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_\-+/=]))(?=[A-Za-z0-9_\-+/=]{0,1024}?\d)(?=[A-Za-z0-9_\-+/=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))"
               r"|(?-i:['\"`][A-Z0-9_-]{0,64}?(?:API[_-]?KEY|SECRET|PASSWORD|PASSWD|PWD|PASS[_-]?PHRASE|TOKEN|AUTH[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|AWS[_-]?SECRET[_-]?ACCESS[_-]?KEY|(?:ENCRYPTION|MASTER|LICENSE|LICENCE|SIGNING|RECOVERY)[_-]?KEY|RECOVERY[_-]?CODE|MAGIC[_-]?LINK|MNEMONIC|SEED[_-]?PHRASE|VERIFICATION[_-]?CODE|RESET[_-]?CODE|OTP[_-]?CODE|TOTP[_-]?(?:CODE|SECRET)|WEBHOOK[_-]?URL|SIGNED[_-]?URL|HMAC|SERVICE[_-]?TICKET|(?:KEY|AUTH)[_-]?BLOB|BANK[_-]?ACCOUNT|PASSPORT[_-]?NUMBER|VPA|VIRTUAL[_-]?PAYMENT[_-]?ADDRESS|ACCOUNT[_-]?NO|ACCT[_-]?(?:NUMBER|NO)|AADHAR|GST[_-]?NO|MOBILE[_-]?(?:NO|NUMBER)|PHONE[_-]?(?:NO|NUMBER)|CONTACT[_-]?(?:NUMBER|NO)|WHATSAPP[_-]?(?:NUMBER|NO)|EMAIL[_-]?ID|MAIL[_-]?ID|(?:RESIDENTIAL|PERMANENT|CURRENT|HOME)[_-]?ADDRESS|COORDINATES|LAT[_-]?LONG|SERIAL[_-]?(?:NUMBER|NO)|NONCE[_-]?VALUE|(?:BANK|ACCOUNT|WALLET)[_-]?BALANCE|SECURITY[_-]?Q|MAIDEN[_-]?NAME|PET[_-]?NAME|FIRST[_-]?SCHOOL|(?:WIFI[_-]?)?PSK|XPRV|CHAIN[_-]?CODE|ENTROPY|ENCRYPTION[_-]?MATERIAL|ICCID|MSISDN|NATIONAL[_-]?ID|CIF[_-]?NUMBER|LOAN[_-]?ACCOUNT|POLICY[_-]?NUMBER|VEHICLE[_-]?NUMBER|CHASSIS[_-]?NUMBER|EPF[_-]?NUMBER|UAN[_-]?NUMBER|ESIC[_-]?NUMBER|MICR[_-]?CODE|DL[_-]?NO|RATION[_-]?NO|SIM[_-]?NUMBER|BLUETOOTH[_-]?ADDRESS|IP[_-]?ADDRESS|TAX[_-]?NUMBER|(?:ACCOUNT|ADDRESS|PHONE|EMAIL)[_-]?VALUE)"
               r"(?:[_-][A-Z0-9]+)*['\"`]\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*['\"][^'\"]{8,}['\"])"
               r"|(?-i:\b[A-Z0-9_-]{0,64}?(?:API[_-]?KEY|SECRET|PASSWORD|PASSWD|PWD|PASS[_-]?PHRASE|TOKEN|AUTH[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|AWS[_-]?SECRET[_-]?ACCESS[_-]?KEY|(?:ENCRYPTION|MASTER|LICENSE|LICENCE|SIGNING|RECOVERY)[_-]?KEY|RECOVERY[_-]?CODE|MAGIC[_-]?LINK|MNEMONIC|SEED[_-]?PHRASE|VERIFICATION[_-]?CODE|RESET[_-]?CODE|OTP[_-]?CODE|TOTP[_-]?(?:CODE|SECRET)|WEBHOOK[_-]?URL|SIGNED[_-]?URL|HMAC|SERVICE[_-]?TICKET|(?:KEY|AUTH)[_-]?BLOB|BANK[_-]?ACCOUNT|PASSPORT[_-]?NUMBER|VPA|VIRTUAL[_-]?PAYMENT[_-]?ADDRESS|ACCOUNT[_-]?NO|ACCT[_-]?(?:NUMBER|NO)|AADHAR|GST[_-]?NO|MOBILE[_-]?(?:NO|NUMBER)|PHONE[_-]?(?:NO|NUMBER)|CONTACT[_-]?(?:NUMBER|NO)|WHATSAPP[_-]?(?:NUMBER|NO)|EMAIL[_-]?ID|MAIL[_-]?ID|(?:RESIDENTIAL|PERMANENT|CURRENT|HOME)[_-]?ADDRESS|COORDINATES|LAT[_-]?LONG|SERIAL[_-]?(?:NUMBER|NO)|NONCE[_-]?VALUE|(?:BANK|ACCOUNT|WALLET)[_-]?BALANCE|SECURITY[_-]?Q|MAIDEN[_-]?NAME|PET[_-]?NAME|FIRST[_-]?SCHOOL|(?:WIFI[_-]?)?PSK|XPRV|CHAIN[_-]?CODE|ENTROPY|ENCRYPTION[_-]?MATERIAL|ICCID|MSISDN|NATIONAL[_-]?ID|CIF[_-]?NUMBER|LOAN[_-]?ACCOUNT|POLICY[_-]?NUMBER|VEHICLE[_-]?NUMBER|CHASSIS[_-]?NUMBER|EPF[_-]?NUMBER|UAN[_-]?NUMBER|ESIC[_-]?NUMBER|MICR[_-]?CODE|DL[_-]?NO|RATION[_-]?NO|SIM[_-]?NUMBER|BLUETOOTH[_-]?ADDRESS|IP[_-]?ADDRESS|TAX[_-]?NUMBER|(?:ACCOUNT|ADDRESS|PHONE|EMAIL)[_-]?VALUE)"
               r"(?:[_-][A-Z0-9]+)*(?:=>|->|:=|==|::|[:=\uff1a\uff1d]))"
               r"(?:['\"][^'\"]{8,}['\"]"
               r"|(?=[A-Za-z0-9_\-+/=]{0,1024}?\d)(?=[A-Za-z0-9_\-+/=]{0,1024}?[A-Za-z])"
               r"[A-Za-z0-9_\-+/=]{8,}(?![\w(]))"
               r"|<([A-Za-z0-9_:-]{0,64}?(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)"
               r"(?:[_-][A-Za-z0-9]+)*)(?:\s[^>]*)?>"
               r"\s*[^\s<]{8,}\s*</\1\s*>"
               r"|<[A-Za-z0-9_:-]{0,64}?(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)"
               r"(?:[_-][A-Za-z0-9]+)*\b[^>]*?\bvalue\s*=\s*"
               r"['\"][^'\"]{8,}['\"]"
               r"|(?-i:\b[a-z][a-z0-9]{0,31}(?:[_-][a-z0-9]{1,32}){0,8}[_-](?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)(?:[_-][a-z0-9]+)*\b(?:[ \t]+=[ \t]*|[ \t]*:[ \t]+|[ \t]*(?:=>|->|:=|==|::|[\uff1a\uff1d])[ \t]*)(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,1024}?\d)(?=[A-Za-z0-9_\-+/=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(])))" r"|\b[a-z0-9_]{1,64}\[\s*['\"]?(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)['\"]?\s*\]\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:!!str\s+)?(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,1024}?\d)(?=[A-Za-z0-9_\-+/=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))" r"|\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)\b\s+(?:is|was|equals)\s+(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,1024}?\d)(?=[A-Za-z0-9_\-+/=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))" r"|\b(?:mnemonic|seed[ _-]?phrase|recovery[ _-]?phrase|backup[ _-]?phrase|security[ _-]?answer|passphrase|(?:seed|recovery|backup)[ _-]?words)\s+(?:is|was|equals)\s+(?!(?:required|mandatory|missing|invalid|expired|empty|present|configured|enabled|disabled|needed|optional|strict|unset)\b)(?:[A-Za-z0-9]{2,} ){1,23}[A-Za-z0-9]{2,}"
               r"|(?<![\w-])--(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)(?:=|\s+)(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|(?<![\w-])-p\s+(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|(?<![\w-])(?:--user|-u)(?:=|\s+)[^\s:'\"]{1,64}:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|[?&](?:code|auth[_-]?code|authorization[_-]?code)=(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])|\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:'''[^']{8,}'''|\"\"\"[^\"]{8,}\"\"\")|\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*[:=]\s*&[A-Za-z0-9_-]{1,64}\s+(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*\$?\{\s*(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))\s*\}|\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)(?:\s+(?:hai|tha|thi|\u0939\u0948)\s*[:=]?\s*|\s+)(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|\b(?:mera|meri|apna|apni|uska|uski|tumhara|tumhari)\s+(?:otp|totp|pin|password|passwd|token|secret|psk)(?:\s+(?:hai|tha|thi|\u0939\u0948))?\s*[:=]?\s*(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])))|\b(?:otp|totp|pin)\s+(?:hai|\u0939\u0948)\s*[:=]?\s*\d{4,8}\b|(?:\u092a\u093e\u0938\u0935\u0930\u094d\u0921|\u0913\u091f\u0940\u092a\u0940|\u092a\u093f\u0928|\u091f\u094b\u0915\u0928|\u0938\u0940\u0915\u094d\u0930\u0947\u091f|\u0938\u093f\u0915\u094d\u0930\u0947\u091f)(?:\s+(?:\u0939\u0948|hai))?\s*[:=]?\s*(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])))|(?i:\b(?:[a-z0-9]{1,32}[_-]){0,4}(?:aadhaar[_-]?(?:number|no)?|passport[_-]?(?:no|number)|dl[_-]?(?:number|no)|voter[_-]?id|epic[_-]?(?:number|no|id)|date[_-]?of[_-]?birth|latitude|longitude|mac[_-]?address|gstin|ssn|routing[_-]?number|decryption[_-]?key|consumer[_-]?key|client[_-]?key|merchant[_-]?salt|salt[_-]?key|password[_-]?hash|security[_-]?answer|(?:office|billing|street|postal|mailing|shipping|delivery)[_-]?address|(?:seed|recovery|backup)[_-]?words|backup[_-]?phrase|mpin)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:!!str\s+)?(?:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))|(?i:\b(?!(?:partition|primary|sort|foreign)[_-]key\b)(?:[a-z0-9]{1,32}[_-]){0,4}(?:auth|session[_-]?id|session|signature|key|sid)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:(?:['\"](?:[A-Za-z]{16,}|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,})['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))))|(?i:\b(?!(?:partition|primary|sort|foreign)[_-])(?:[a-z0-9]{1,32}[_-]){1,4}(?:key|salt|hash)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?![\"']?[0-9a-fA-F]{32,}[\"']?(?![0-9a-fA-F]))(?:(?:['\"](?:[A-Za-z]{16,}|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,})['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))))|(?-i:\b(?!(?:Partition|Primary|Sort|Foreign)Key\b)[A-Za-z][a-z0-9]*(?:[A-Z][a-z0-9]*)*(?:Key|Salt|Hash)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?![\"']?[0-9a-fA-F]{32,}[\"']?(?![0-9a-fA-F]))(?:(?:['\"](?:[A-Za-z]{16,}|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,})['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))))|(?-i:\b[A-Za-z][a-z0-9]*(?:AadhaarNumber|PassportNo|DlNumber|VoterId|EpicNumber|DateOfBirth|MacAddress|RoutingNumber|DecryptionKey|ConsumerKey|ClientKey|MerchantSalt|SaltKey|PasswordHash|SecurityAnswer|OfficeAddress|BillingAddress|StreetAddress|Mpin|Latitude|Longitude|Gstin|Ssn)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:!!str\s+)?(?:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))|(?i:\b(?:[a-z0-9]{1,32}[_-]){0,4}(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret|otp|totp|psk)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(])))|(?i:[?&#;](?:auth|session|sid|key|signature|secret|token|password|api[_-]?key|access[_-]?token|session[_-]?id|code|otp|pin|cvv|mpin)=(?:(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}|[A-Za-z]{16,}|\d{8,})(?![\w]))|(?i:(?:\*\*|__|`{1,3})(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret|otp|totp|psk|session[_-]?id|aadhaar[_-]?(?:number|no)?|passport[_-]?(?:no|number)|dl[_-]?(?:number|no)|voter[_-]?id|epic[_-]?(?:number|no|id)|date[_-]?of[_-]?birth|latitude|longitude|mac[_-]?address|gstin|ssn|routing[_-]?number|decryption[_-]?key|consumer[_-]?key|client[_-]?key|merchant[_-]?salt|salt[_-]?key|password[_-]?hash|security[_-]?answer|(?:office|billing|street|postal|mailing|shipping|delivery)[_-]?address|(?:seed|recovery|backup)[_-]?words|backup[_-]?phrase|mpin|sid|auth|session|signature|key)(?:\s*[:=]\s*(?:\*\*|__|`{1,3})|(?:\*\*|__|`{1,3})\s*[:=]\s*)(?:\*\*|__|`{1,3})?\s*(?:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))|(?i:\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret|otp|totp|psk|session[_-]?id|aadhaar[_-]?(?:number|no)?|passport[_-]?(?:no|number)|dl[_-]?(?:number|no)|voter[_-]?id|epic[_-]?(?:number|no|id)|date[_-]?of[_-]?birth|latitude|longitude|mac[_-]?address|gstin|ssn|routing[_-]?number|decryption[_-]?key|consumer[_-]?key|client[_-]?key|merchant[_-]?salt|salt[_-]?key|password[_-]?hash|security[_-]?answer|(?:office|billing|street|postal|mailing|shipping|delivery)[_-]?address|(?:seed|recovery|backup)[_-]?words|backup[_-]?phrase|mpin|sid|auth|session|signature|key)\b\s*[:=]\s*(?:\*\*|__|`{1,3})(?:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))|(?i:<input\b[^>]{0,128}?\b(?:name|id|type)\s*=\s*['\"]?(?:[a-z0-9_-]{0,32}?(?:password|passwd|pwd|secret|token|otp|pin|mpin|cvv|api[_-]?key|session[_-]?id|auth))['\"]?[^>]{0,128}?\bvalue\s*=\s*['\"][^'\"]{4,}['\"])|(?i:<input\b[^>]{0,128}?\bvalue\s*=\s*['\"][^'\"]{4,}['\"][^>]{0,128}?\b(?:name|id|type)\s*=\s*['\"]?(?:[a-z0-9_-]{0,32}?(?:password|passwd|pwd|secret|token|otp|pin|mpin|cvv|api[_-]?key|session[_-]?id|auth))['\"]?)|(?i:\b(?:(?:mera|meri|apna|apni|uska|uski|tumhara|tumhari)\s+)?(?:password|passwd|pwd|secret|token|otp|totp|pin|mpin|psk)\s+(?:(?:ye|yah|yeh)\s+)?(?:hai|tha|thi)\s*[:=]?\s*(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))))|(?i:\b(?:password|passwd|pwd|secret|token|otp|totp|pin|mpin|psk)\s+(?:batao|bataiye|bata\s+do|dedo|de\s+do)\s*[:=]?\s*(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))))|(?i:\b(?:seed|recovery|backup)[_-]?words\b\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:[A-Za-z0-9]{2,} ){1,23}[A-Za-z0-9]{2,})|(?:\u09aa\u09be\u09b8\u0993(?:\u09df|\u09af\u09bc)\u09be\u09b0\u09cd\u09a1|\u0b95\u0b9f\u0bb5\u0bc1\u0b9a\u0bcd\u0b9a\u0bca\u0bb2\u0bcd|\u0aaa\u0abe\u0ab8\u0ab5\u0ab0\u0acd\u0aa1|\u0a2a\u0a3e\u0a38\u0a35\u0a30\u0a21|\u0caa\u0cbe\u0cb8\u0ccd\u0cb5\u0cb0\u0ccd\u0ca1\u0ccd|\u0d2a\u0d3e\u0d38\u0d4d\u0d35\u0d47\u0d21\u0d4d|\u067e\u0627\u0633\s?\u0648\u0631\u0688|\u0c2a\u0c3e\u0c38\u0c4d\u0c35\u0c30\u0c4d\u0c21\u0c4d|\u0b2a\u0b3e\u0b38\u0b71\u0b3e\u0b30\u0b4d\u0b21)\s*(?:[:=]\s*)?(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(])))"),
    re.compile(r"(?i)\b(?:api[_-]?key|secret|token|auth[_-]?key|"
               r"access[_-]?key|private[_-]?key|signing[_-]?key|(?:encryption|master|license|licence|recovery)[_-]?key)\b"
               r"\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*['\"]?[0-9a-f]{32,}['\"]?"
               r"|(?-i:\b[A-Z0-9_-]{0,64}?(?:API[_-]?KEY|SECRET|TOKEN|"
               r"AUTH[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|"
               r"SIGNING[_-]?KEY|(?:ENCRYPTION|MASTER|LICENSE|LICENCE|RECOVERY)[_-]?KEY)(?:[_-][A-Z0-9]+)*(?:=>|->|:=|==|::|[:=\uff1a\uff1d]))"
               r"['\"]?[0-9a-f]{32,}['\"]?"),
    re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s:@]{4,}@"),
    re.compile(r"\b[A-Za-z]{5}[\s\-]?[0-9]{4}[\s\-]?[A-Za-z]\b"),
    re.compile(r"(?<!\d)[2-9][0-9]{3}[ \-]?[0-9]{4}[ \-]?[0-9]{4}(?!\d)"),
    re.compile(r"(?<!\d)(?:\+91[\s\-]?|0)?(?:[6-9][0-9]{9}"
               r"|[6-9][0-9][\s\-\.][0-9]{4}[\s\-\.][0-9]{4}"
               r"|[6-9][0-9]{4}[\s\-][0-9]{5}"
               r"|[6-9][0-9]{3}[\s\-][0-9]{3}[\s\-][0-9]{3})(?!\d)"),
    re.compile(r"(?<![A-Za-z0-9._\-/])[A-Za-z0-9.\-_]{2,}@[A-Za-z]{2,}\b"
               r"(?!\.[A-Za-z])"),
    # Audit18 platform L5: mirror scanner provider/webhook/code
    # shapes, at the same index as scanner (before the
    # board-only email/digit extras; prefilters inserted at
    # the same position below; identical patterns).
    re.compile(r"\blin_api_[A-Za-z0-9]{32,}\b"),
    re.compile(r"\bntn_[A-Za-z0-9]{40,}\b"
               r"|\bsecret_[A-Za-z0-9]{40,}\b"),
    re.compile(r"\bfigd_[A-Za-z0-9_\-]{32,}\b"),
    re.compile(r"\bPMAK-[A-Za-z0-9]{20,}-[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bxapp-[A-Za-z0-9\-]{20,}\b"),
    re.compile(r"https://hooks\.slack\.com/services/"
               r"T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}\b" r"|https://hooks\.zapier\.com/hooks/catch/\d+/[A-Za-z0-9_\-]{8,}\b" r"|https://maker\.ifttt\.com/trigger/[^\s\"\'<>]+?/with/key/[A-Za-z0-9_\-]{8,}\b|https://outlook\.(?:office|office365)\.com/webhook/[^\s\"'<>]+/IncomingWebhook/[^\s\"'<>]+"),
    re.compile(r"https://(?:canary\.|ptb\.)?discord(?:app)?"
               r"\.com/api/webhooks/\d{17,20}/"
               r"[A-Za-z0-9_\-]{50,}\b" r"|\b[A-Za-z0-9_\-]{24,28}+\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}+\b" r"|\bmfa\.[A-Za-z0-9_\-]{60,}+\b"),
    re.compile(r"\b(?:glrt|gldt)-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"(?i)\b(?:verification|reset|otp|totp|"
               r"authenticator|confirmation|security|login|"
               r"access|backup|invite|one[_-]?time|mfa|2fa)"
               r"[_-]?code\b['\"`]?(?:\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*|\s+(?:is|was)\s+)"
               r"(?:['\"]\d{4,10}['\"]|\d{4,10}\b"
               r"|['\"][A-Za-z0-9]{6,}['\"])|(?i:\b(?:[a-z0-9]{1,32}[_-]){0,4}(?:otp|totp|pin|mpin|cvv2?|upi[_-]?pin)\b['\"`]?\s*(?:(?:=>|->|:=|==|::|[=\uff1d])\s*(?:['\"]\d{3,8}['\"]|\d{3,8}\b)|[:\uff1a]\s*(?:['\"]\d{3,8}['\"]|\d{6,8}\b)))|(?-i:\b[A-Za-z][a-z0-9]*(?:Otp|Pin|Mpin|Cvv)\b['\"`]?\s*(?:(?:=>|->|:=|==|::|[=\uff1d])\s*(?:['\"]\d{3,8}['\"]|\d{3,8}\b)|[:\uff1a]\s*(?:['\"]\d{3,8}['\"]|\d{6,8}\b)))"),
    re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*"
               r"[A-Za-z0-9_-]+=[A-Za-z0-9._~+/=-]{16,}"
               r"|['\"](?:set-)?cookie['\"]\s*:\s*['\"]"
               r"[A-Za-z0-9_-]+=[A-Za-z0-9._~+/=-]{16,}"),
    # Audit19 platform L1: mirror scanner provider/presigned
    # shapes at the same index (before the board-only
    # email/digit extras; prefilters inserted at the same
    # position below; identical patterns).
    re.compile(r"\bpplx-[A-Za-z0-9]{32,}\b"),
    re.compile(r"\br8_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{20,}\b|\bATATT3xFfGF0[A-Za-z0-9_-]{20,}|\bnfp_(?=[A-Za-z0-9_-]{0,64}?\d)(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])[A-Za-z0-9_-]{20,}|\bFlyV1\s+fo1_[A-Za-z0-9_-]{20,}|\bfo1_[A-Za-z0-9_-]{24,}|\bddo_(?=[A-Za-z0-9_-]{0,64}?\d)(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])[A-Za-z0-9_-]{20,}|\bcfsk_(?:ma_)?(?:prod|test)_[A-Za-z0-9_-]{16,}|\btr_(?:prod|dev)_(?=[A-Za-z0-9_-]{0,64}?\d)(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])[A-Za-z0-9_-]{16,}|\bsignkey-(?:prod|dev|test)-[A-Za-z0-9_-]{16,}|\bfw_(?=[A-Za-z0-9_-]{0,64}?\d)(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])[A-Za-z0-9_-]{20,}|\bAAAA[A-Za-z0-9_-]{6,}:[A-Za-z0-9_-]*APA91b[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bya29\.[A-Za-z0-9_\-]{20,}\b|\b1//0[A-Za-z0-9_\-]{20,}\b|\baccess_token\$(?:production|sandbox)\$[A-Za-z0-9_\-]{8,}\$[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bEAA[A-Za-z0-9]{50,}\b|\bIGQVJ[A-Za-z0-9_\-]{30,}\b"),
    re.compile(r"\bdapi[0-9a-fA-F]{32}\b"),
    re.compile(r"\bHRKU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    re.compile(r"(?i)\b(?:X-Amz-Signature|X-Goog-Signature)=[0-9a-f]{32,}\b|\bX-Amz-Security-Token=[A-Za-z0-9%+/=_\-]{40,}"),
    re.compile(r"[?&]sig=(?:[A-Za-z0-9+/]|%[0-9A-Fa-f]{2}){24,}(?:%3[dD]|=)?"),
    # Audit21 platform L2: mirror scanner provider shapes at
    # the same index (before the board-only email/digit
    # extras; prefilters inserted at the same position below;
    # identical patterns).
    re.compile(r"\bcsk-[A-Za-z0-9]{32,}\b"),
    re.compile(r"\btvly-(?:dev-)?[A-Za-z0-9]{24,}\b"),
    re.compile(r"\bfc-[A-Za-z0-9]{24,}\b"),
    re.compile(r"\blsv2_(?:pt|sk)_[A-Za-z0-9_\-]{32,}\b"),
    re.compile(r"\bpa-[A-Za-z0-9]{24,}\b"),
    re.compile(r"\bjina_[A-Za-z0-9_\-]{32,}\b"),
    re.compile(r"\bapify_api_[A-Za-z0-9]{24,}\b"),
    re.compile(r"\bpcsk_[A-Za-z0-9_\-]{24,}\b"),
    re.compile(r"\bsntrys_[A-Za-z0-9_\-]{32,}\b"),
    re.compile(r"\bphx_[A-Za-z0-9_\-]{32,}\b"),
    re.compile(r"\bCFPAT-[A-Za-z0-9_\-]{24,}\b"),
    re.compile(r"\bpscale_(?:tkn|pw)_[A-Za-z0-9_\-]{24,}\b"),
    re.compile(r"\brnd_[A-Za-z0-9]{24,}\b"),
    re.compile(r"\bnpg_[A-Za-z0-9]{12,}\b"),
    re.compile(_BOARD_IDN_EMAIL_RE),
    re.compile(r"(?<!\d)\d{11,}(?!\d)"),
]
# Demo fixture phones the tooling allowlists exactly (templates seed).
_FIXTURE_PHONES = {"9000000001", "9000000002", "9000000011", "9000000012",
                   "9000000013", "9000000021", "9000000022",
                   "9000000031", "9000000032", "9876543210"}
# Audit17 platform L1: the fixture-phone exemption applies ONLY to
# the digit-only PII shapes (india-aadhaar / india-mobile / the
# board-only long-digit run, by position in _SECRET_SHAPES above)
# and the example-domain exemption ONLY to the email shape, exactly
# as tools/scanner.py scopes its allowlist. Before this, any shape
# whose match contained only fixture digits was skipped, so a
# credential or connection string built around a fixture phone
# entered the public ledger. If shapes are inserted above, these
# positions move with them (pinned by the Task 463 tests).
_FIXTURE_PHONE_SHAPE_INDEXES = frozenset({39, 40, 76})
_EXAMPLE_EMAIL_SHAPE_INDEX = 75


_MAX_ENTRY_DEPTH = 32


_BOARD_INVISIBLE_RE = re.compile(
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
# Audit24 platform M1: confusable folding, mirror of scanner.
_BOARD_CONFUSABLES = str.maketrans({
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
_BOARD_COMBINING_RE = re.compile(
    "[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff"
    "\u20d0-\u20ff\ufe20-\ufe2f]")
_BOARD_ESCAPE_RE = re.compile(
    r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2})"
    r"|([0-3][0-7]{2})|([0-7]{1,2})(?![0-9]))")
# Audit13 L1: quoted-printable byte (=73 is "s"), printable only.
_BOARD_QP_BYTE_RE = re.compile(r"=([0-9a-fA-F]{2})")


_BOARD_DEVANAGARI_DIGITS = str.maketrans("०१२३४५६७८९", "0123456789")
# Task 552 perf: one C-level scan for the four trigger characters
# instead of four separate ``in`` scans; same fixed-point test.
_BOARD_TRIGGER_RE = re.compile(r"[%&\\=]")


def _board_normalize(text: str) -> str:
    """Audit8 M7 + Audit13 platform M3 + Audit13 L1: same decoding
    the scanner applies -- HTML entities, percent-encoding (both up
    to triple, for double-encoded shapes), string/octal escapes,
    quoted-printable bytes, soft-hyphen/combining inserts, NFKC,
    Devanagari digits -- so a shape the scanner blocks cannot enter
    via the board fold. Keep step-for-step with tools/scanner.py
    ``_normalize``."""
    if not isinstance(text, str):
        raise ValueError(
            f"board text must be text ({type(text).__name__})")
    # Task 427 perf: exact fast path. Plain ASCII without any of
    # the trigger characters (% percent, & entity, \\ escape,
    # = quoted-printable) is a fixed point of every step below:
    # unescape/unquote/escape/QP need their trigger, and NFD,
    # combining-strip, NFKC, invisible-strip and the Devanagari
    # digit map are all identity on ASCII. Semantics unchanged.
    if text.isascii() and not _BOARD_TRIGGER_RE.search(text):
        return text
    # Fuzz round 16: lone surrogates become U+FFFD so normalised
    # scan text is always UTF-8 encodable.
    out = text.encode("utf-8", errors="replace").decode("utf-8")
    for _ in range(3):  # double-encoded entities / percent escapes
        decoded = out
        if "&" in decoded and \
                _BOARD_ENTITY_GATE_RE.search(decoded):
            decoded = html.unescape(decoded)
        if "%" in decoded:
            decoded = _unquote(decoded)
        if decoded == out:
            break
        out = decoded
    for _ in range(3):
        def repl(m):
            groups = m.groups()
            if groups[3] is not None or groups[4] is not None:
                code = int(groups[3] or groups[4], 8)
            else:
                code = int(next(g for g in groups[:3] if g), 16)
            return chr(code) if 0x20 <= code < 0x7F else m.group(0)
        decoded = _BOARD_ESCAPE_RE.sub(repl, out)
        if decoded == out:
            break
        out = decoded
    # Audit25 platform M2: QP soft break joins the name
    # (pass=\nword=<v>), mirror of scanner _decode_qp.
    out = re.sub(r"=\r?\n", "", out)
    for _ in range(3):
        def qp_repl(m):
            code = int(m.group(1), 16)
            if not 0x20 <= code < 0x7F:
                return m.group(0)
            # Audit25 M2: assignment separator + numeric
            # value (otp=<6 digits>) is not a QP byte.
            if chr(code) not in "=:" and re.search(
                    r"(?:password|passwd|pwd|passphrase|"
                    r"secret|token|key|otp|totp|pin|mpin|"
                    r"cvv|psk|code|auth|session|sid|"
                    r"signature|aadhaar|passport|latitude|"
                    r"longitude|gstin|ssn|salt|hash|"
                    r"address|number|birth|epic|voter|"
                    r"routing|merchant|consumer|"
                    r"decryption|client|office|billing|"
                    r"street|mac)$",
                    m.string[max(0, m.start() - 32):
                             m.start()], re.IGNORECASE):
                return m.group(0)
            return chr(code)
        decoded = _BOARD_QP_BYTE_RE.sub(qp_repl, out)
        if decoded == out:
            break
        out = decoded
    out = unicodedata.normalize(
        "NFD", out.translate(_BOARD_CONFUSABLES))
    out = _BOARD_COMBINING_RE.sub("", out)
    out = unicodedata.normalize("NFKC", out)
    out = out.translate(_BOARD_CONFUSABLES)
    return _BOARD_INVISIBLE_RE.sub(
        "", out).translate(_BOARD_DEVANAGARI_DIGITS)


_B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/]+")
# Audit13 L1: standard base32 alphabet, mirror of scanner.
_B32_CHUNK_RE = re.compile(r"[A-Za-z2-7]+")
# Audit25 platform M2: base32hex alphabet (0-9A-V).
_B32HEX_CHUNK_RE = re.compile(r"[0-9A-Va-v]+")
_HEX_CHUNK_RE = re.compile(r"[0-9a-fA-F]+")
_B64URL_TRANSLATE = str.maketrans("-_", "+/")
_PRINTABLE_SEGMENT_RE = re.compile(rb"[\x20-\x7e]{18,}")
_NEWLINE_GAP_RE = re.compile(r"(?:[ \t]{0,16}\r?\n[ \t]{0,16})\Z")
_QP_GAP_RE = re.compile(r"=\r?\n[ \t]{0,16}\Z")


def _encoded_gap_kind(gap: str):
    """Separator between encoded chunks, or None (Audit11 M1).

    Wrapped/grouped encodings in the wild use whitespace, single
    punctuation (hyphen/dot/comma/pipe/colon/semicolon/underscore,
    optionally space-padded) or quoted-printable soft breaks
    (``=\n``). Anything else (quotes, brackets, operators) breaks
    the run, so code/prose structure is not squashed wholesale."""
    if not isinstance(gap, str) or len(gap) > 64:
        return None
    if gap in (" ", "\t", "  ", "   ", "    "):
        return "ws"
    # Task 427 perf: both newline shapes require a newline, and a
    # space-padded single punctuation mark is at most 3 chars --
    # skip the regexes/strip when neither can match.
    if "\n" in gap:
        if _QP_GAP_RE.match(gap):
            return "qp"
        if _NEWLINE_GAP_RE.match(gap):
            return "newline"
        return None
    if len(gap) <= 3:
        stripped = gap.strip(" ")
        if stripped in ("-", ".", ",", "|", ":", ";", "_") \
                and len(gap) <= len(stripped) + 2:
            return stripped
    return None


def _encoded_runs(text: str, chunk_re, min_total: int,
                  irregular_min: int):
    """Squashed maximal runs of grouped/wrapped encoded chunks.

    Two shapes (Audit11 M1): uniform chunk length (2..512, final
    chunk possibly shorter) separated by any recognised separator
    -- 16-col wrap, 8/3/2-char groups, hyphen/dot/comma/pipe
    separators, colon-grouped hex, QP soft breaks -- and
    irregular chunk lengths (each >= irregular_min) separated by
    newlines only, the editor/mailer re-wrap shape. Linear in the
    text length: one tokenisation pass, each chunk joined once
    (Audit11 M2: the old all-sub-sequences candidate generation
    was quadratic-ish on repeated equal chunks)."""
    # Fuzz round 22: non-text crashed finditer/len raw.
    if not isinstance(text, str):
        return
    chunks = [(m.start(), m.end(), m.group(0))
              for m in chunk_re.finditer(text)]
    if not chunks:
        return
    start = 0
    uniform_len = len(chunks[0][2])
    uniform_strict = True
    irregular_ok = uniform_len >= irregular_min
    # Task 427 perf: running total of chunk lengths in the open
    # run, so a run shorter than min_total (most prose runs) is
    # dropped without joining its chunks first. Same runs yielded.
    run_total = uniform_len

    def squashed(first: int, last: int, total: int):
        if last < first or total < min_total:
            return None
        return "".join(c[2] for c in chunks[first:last + 1])

    for i in range(1, len(chunks)):
        gap = text[chunks[i - 1][1]:chunks[i][0]]
        # Task 427 perf: inline the common gap shapes; the helper
        # remains the reference for newline/QP/padded forms.
        if gap in (" ", "\t", "  ", "   ", "    "):
            kind = "ws"
        elif len(gap) == 1 and gap in "-.,|:;_":
            kind = gap
        else:
            kind = _encoded_gap_kind(gap)
        length = len(chunks[i][2])
        can_uniform = uniform_strict and 2 <= uniform_len <= 512 \
            and length <= uniform_len
        can_irregular = irregular_ok and kind in ("newline", "qp") \
            and irregular_min <= length <= 512
        if kind is None or not (can_uniform or can_irregular):
            run = squashed(start, i - 1, run_total)
            if run is not None:
                yield run
            start = i
            uniform_len = length
            uniform_strict = True
            irregular_ok = length >= irregular_min
            run_total = length
            continue
        run_total += length
        uniform_strict = uniform_strict and length == uniform_len
        irregular_ok = irregular_ok and kind in ("newline", "qp") \
            and length >= irregular_min
        if length < uniform_len and not irregular_ok:
            # Shorter final chunk of a uniform block: close here.
            run = squashed(start, i, run_total)
            if run is not None:
                yield run
            start = i + 1
            if start < len(chunks):
                uniform_len = len(chunks[start][2])
                uniform_strict = True
                irregular_ok = uniform_len >= irregular_min
                run_total = uniform_len
    if start < len(chunks):
        run = squashed(start, len(chunks) - 1, run_total)
        if run is not None:
            yield run


def _wrapped_base64_candidates(text: str):
    """Squashed wrapped/grouped base64 runs (Audit10 M3 shape,
    widened Audit11 M1). Kept for callers/tests that want the
    candidate tokens; detection uses _encoded_plain_segments,
    which also covers every decode offset of each run."""
    if not isinstance(text, str) or len(text) < 27:
        return
    yield from _encoded_runs(text, _B64_CHUNK_RE, 24, 4)


def _encoded_plain_segments(text: str):
    """Printable decoded segments from grouped/wrapped encodings.

    Yields (kind, plain) with kind "base64", "base32" or "hex".
    For each squashed run, every decode offset is tried (4 for
    base64, 8 for base32, 2 for hex): a key starting at any chunk
    boundary of any sub-sequence appears in exactly one offset decode, so this
    covers all sub-sequences in linear time instead of
    materialising each one (Audit11 M2). Only printable-ASCII
    segments of >= 18 chars are yielded -- the same gate the old
    per-candidate printable check applied -- and callers still
    require a key/PII shape inside the segment, so prose, hashes
    and random encoded data do not false-positive. Base64 runs
    are also tried on a base64url-translated copy (-_ -> +/) so
    urlsafe alphabets decode; the original copy keeps hyphen as
    a separator. Segments are deduped and windowed so repeated
    tokens cannot multiply caller work."""
    # Fuzz round 22: non-text crashed len()/translate raw.
    if not isinstance(text, str):
        return
    seen: set[str] = set()
    seen_squashed: set[str] = set()
    specs = (("base64", _B64_CHUNK_RE, 24, 4, 4),
             ("base32", _B32_CHUNK_RE, 32, 4, 8),  # Audit13 L1
             # Audit25 platform M2: base32hex of an assignment.
             ("base32hex", _B32HEX_CHUNK_RE, 32, 4, 8),
             ("hex", _HEX_CHUNK_RE, 40, 4, 2))
    for kind, chunk_re, min_total, irregular_min, offsets in specs:
        # Task 427 perf: a squashed run cannot exceed the text, so
        # short texts cannot reach this spec's minimum. The
        # base64url variant is byte-identical when the text has no
        # '-'/'_' to translate -- scanning it again only re-found
        # the same runs (deduped below anyway).
        if len(text) < min_total:
            continue
        if kind == "base64" and ("-" in text or "_" in text):
            variants = (text, text.translate(_B64URL_TRANSLATE))
        else:
            variants = (text,)
        for variant in variants:
            for squashed in _encoded_runs(
                    variant, chunk_re, min_total, irregular_min):
                # Audit24 platform M2: identical squashed runs
                # decode to identical segments (deduped below
                # anyway); skip the repeat decode work.
                if (kind, squashed) in seen_squashed:
                    continue
                seen_squashed.add((kind, squashed))
                # Task 427 perf: same prose gates via C-level
                # str predicates (chunks are ASCII alphabets, so
                # isalpha/isdigit/islower/isupper partition exactly
                # as the per-char any() scans did).
                if kind == "base64":
                    if squashed.isalpha() and (squashed.islower()
                                               or squashed.isupper()):
                        continue  # plain single-case prose words
                elif kind in ("base32", "base32hex"):
                    # Audit13 L1 prose gate, mirror of scanner:
                    # decode only digit-bearing or long uppercase
                    # runs; digit-free lowercase is prose-shaped.
                    if squashed.isdigit() or (
                            squashed.isalpha() and not (
                                len(squashed) >= 40
                                and squashed.isupper())):
                        continue
                elif squashed.isalpha() or squashed.isdigit():
                    continue
                for offset in range(offsets):
                    token = squashed[offset:]
                    try:
                        if kind == "base64":
                            if len(token) % 4 == 1:
                                token = token[:-1]
                            decoded = base64.b64decode(
                                token + "=" * (-len(token) % 4),
                                validate=True)
                        elif kind in ("base32", "base32hex"):
                            token = token.upper()
                            decode = (base64.b32decode
                                      if kind == "base32"
                                      else base64.b32hexdecode)
                            decoded = decode(
                                token + "=" * (-len(token) % 8))
                        else:
                            if len(token) % 2:
                                token = token[:-1]
                            decoded = bytes.fromhex(token)
                    except (binascii.Error, ValueError):
                        continue
                    for seg in _PRINTABLE_SEGMENT_RE.finditer(decoded):
                        plain = seg.group(0).decode("ascii")
                        # Window very long segments (overlap keeps
                        # any key shape whole in some window).
                        step = 3072
                        starts = range(0, max(1, len(plain) - 1024),
                                       step) if len(plain) > 4096 \
                            else (0,)
                        for at in starts:
                            window = plain[at:at + 4096]
                            # Task 427 perf: dedup on the window
                            # itself instead of a SHA-256 of it.
                            if window in seen:
                                continue
                            seen.add(window)
                            yield kind, window
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

# Task 427 perf: necessary-condition prefilters parallel to
# _SECRET_SHAPES. Each entry is None (always run the shape),
# ("any", substrings) -- at least one literal must appear, every
# match of that shape contains one -- ("lower", substrings) for
# case-insensitive shapes, or ("digit",) when every match
# contains a digit. A shape whose prefilter fails cannot match,
# so skipping it changes nothing; shapes that pass run exactly
# as before. If _SECRET_SHAPES ever grows past this table, the
# extra shapes simply have no prefilter (always run) -- but a
# shape inserted in the MIDDLE shifts every later prefilter
# (Task 429 merge bug), so insert its prefilter at the same
# position; test_board_perf_task427 pins the lengths equal.
_SHAPE_PREFILTERS = [
    ("any", ("PRIVATE KEY", "$2", "$6$", "xprv", "$argon2",
             "$5$", "$1$", "$y$", "$7$", "$apr1$", "pbkdf2_")),
    ("lower", ("age-secret-key-1",)),
    ("any", ("AKIA", "ASIA", "ABIA", "ACCA", "AGPA", "AIDA",
             "AIPA", "ANPA", "ANVA", "APKA", "AROA", "ASCA",
             "amzn.mws.")),
    ("any", ("ghp_", "gho_", "ghu_", "ghs_", "ghr_",
             "github_pat_")),
    ("any", ("sk-",)),
    ("any", ("sk-ant-",)),
    ("any", ("AIza", "GOCSPX-")),
    ("any", ("xox",)),
    ("any", ("k_live_",)),
    # Audit16 M3 shapes -- prefilters at the same position.
    ("any", ("gb_live_", "gb_test_")),
    ("any", ("whsec_",)),
    ("any", ("rzp_",)),
    ("any", ("glpat-", "glsa_")),
    ("any", ("npm_",)),
    ("any", ("pypi-",)),
    ("any", ("SG.", "xkeysib-", "key-")),
    ("digit",),  # Audit23: telegram id:secret
    ("any", ("SK",)),
    # Audit14 L5 shapes (Task 423, merged v52) -- prefilters
    # added at Task 429 merge so the table stays parallel;
    # without them every later shape got the wrong prefilter.
    ("any", ("hf_",)),
    ("any", ("_v1_",)),
    ("any", ("shp",)),
    ("any", ("gsk_",)),
    ("any", ("xai-",)),
    ("any", ("sbp_",)),
    ("any", ("eyJ",)),
    ("lower", ("bearer", "-p", "mysql", "mariadb",
               "mysqldump", "mysqladmin")),
    # Audit15 L2 shapes -- prefilters at the same position.
    # Audit16 L6: "pass" joins both credential prefilters --
    # passphrase is a core name now and contains none of the
    # other substrings, so without it the shape would be
    # skipped for a passphrase-only text.
    # Task 552 perf (union with Audit24 Task 551): credential
    # triggers are substrings every core name contains one of
    # ("phrase" for pass_phrase/passphrase, "key" for api_key,
    # "token" for access_token), NOT loose fragments like
    # "pass"/"api"/"access" that matched every PASS ledger entry.
    ("lower", ("key", "secret", "password", "passwd", "pwd",
               "phrase", "token", "mnemonic", "seed",
               "verification", "reset", "otp", "totp",
               "webhook", "signed", "hmac", "ticket", "blob",
               "bank", "passport", "recovery", "magic",
               "license", "licence", "encryption", "signing",
               # Audit23 platform M1 core names.
               "vpa", "virtual", "account", "acct", "aadhar",
               "gst", "mobile", "phone", "contact", "whatsapp",
               "email", "mail", "address", "coordinates",
               "lat_long", "lat-long", "latlong", "serial",
               "nonce", "balance", "security", "maiden",
               "pet_name", "pet-name", "petname",
               "first_school", "first-school",
               "firstschool",
               # Audit24 platform M1 core names + CLI/Hinglish/
               # Devanagari arms (necessary substrings).
               "psk", "xprv", "chain", "entropy", "encryption",
               "iccid", "msisdn", "national", "cif", "loan",
               "policy", "vehicle", "chassis", "epf", "uan",
               "esic", "micr", "dl_no", "dl-no", "ration",
               "sim_number", "sim-number", "bluetooth",
               "ip_address", "ip-address", "tax_number",
               "tax-number", "account_value", "address_value",
               "phone_value", "email_value", "-p ", "-p\t", "-u ", "-u\t", "-u=",
               "--user", "code=", "mera", "meri",
               "\u092a\u093e\u0938\u0935\u0930\u094d\u0921",
               "\u0913\u091f\u0940\u092a\u0940",
               "\u092a\u093f\u0928",
               "\u091f\u094b\u0915\u0928",
               "\u0938\u0940\u0915\u094d\u0930\u0947\u091f",
               "\u0938\u093f\u0915\u094d\u0930\u0947\u091f",
               'dlno', 'simnumber', 'taxnumber', 'dlnumber',
               'dl_number', 'dl-number', ' pin', 'pin ',
               'pin=', 'pin:', 'pin =', 'pin :',
               '"pin"', "'pin'", 'mpin', 'cvv',
               'backup words', 'backupwords', 'backup_words', 'backup-words',
               'session_id', 'session-id', 'sessionid', 'session=',
               'session:', 'session =', 'session :', '"session"',
               "'session'", '?session', '&session', 'signature=',
               'signature:', 'signature =', 'signature :', '"signature"',
               'auth=', 'auth:', 'auth =', 'auth :',
               '"auth"', "'auth'", '?auth', '&auth',
               'sid=', 'sid:', 'sid =', 'sid :',
               '"sid"', "'sid'", '?sid', '&sid',
               ';sid', 'aadhaar', 'voter_id', 'voterid',
               'epic_number', 'epicnumber', 'epic_no', 'date_of_birth',
               'dateofbirth', 'latitude', 'longitude', 'mac_address',
               'macaddress', 'gstin', 'ssn', 'routing_number',
               'routingnumber', 'decryption', 'consumer', 'merchant',
               '_salt', 'salt_', 'salt=', 'salt:',
               '_hash', '-hash', 'hash=', 'hash:',
               'office_address', 'officeaddress', 'billing_address', 'billingaddress',
               'street_address', 'streetaddress', 'mysql', 'mariadb',
               '-p', 'batao', 'পাসওয়ার্ড', 'கடவுச்சொல்',
               'પાસવર્ડ', 'ਪਾਸਵਰਡ', 'ಪಾಸ್ವರ್ಡ್', 'പാസ്വേഡ്',
               'پاس ورڈ', 'పాస్వర్డ్', 'ପାସୱାର୍ଡ')),
    ("lower", ("basic",)),
    ("any", ("pat",)),
    ("any", ("sq0",)),
    # Audit16 L6 shapes -- prefilters at the same position.
    ("any", ("re_",)),
    ("any", ("-us",)),
    ("any", ("dckr_pat_",)),
    ("any", ("hvs.", "hvb.", "hvr.")),
    ("lower", ("accountkey", "sharedaccesskey")),
    # Task 552 perf (union with Audit24 Task 551): credential
    # triggers are substrings every core name contains one of
    # ("phrase" for pass_phrase/passphrase, "key" for api_key,
    # "token" for access_token), NOT loose fragments like
    # "pass"/"api"/"access" that matched every PASS ledger entry.
    ("lower", ("key", "secret", "password", "passwd", "pwd",
               "phrase", "token", "mnemonic", "seed",
               "verification", "reset", "otp", "totp",
               "webhook", "signed", "hmac", "ticket", "blob",
               "bank", "passport", "recovery", "magic",
               "license", "licence", "encryption", "signing",
               # Audit23 platform M1 core names.
               "vpa", "virtual", "account", "acct", "aadhar",
               "gst", "mobile", "phone", "contact", "whatsapp",
               "email", "mail", "address", "coordinates",
               "lat_long", "lat-long", "latlong", "serial",
               "nonce", "balance", "security", "maiden",
               "pet_name", "pet-name", "petname",
               "first_school", "first-school",
               "firstschool",
               # Audit24 platform M1 core names + CLI/Hinglish/
               # Devanagari arms (necessary substrings).
               "psk", "xprv", "chain", "entropy", "encryption",
               "iccid", "msisdn", "national", "cif", "loan",
               "policy", "vehicle", "chassis", "epf", "uan",
               "esic", "micr", "dl_no", "dl-no", "ration",
               "sim_number", "sim-number", "bluetooth",
               "ip_address", "ip-address", "tax_number",
               "tax-number", "account_value", "address_value",
               "phone_value", "email_value", "-p ", "-p\t", "-u ", "-u\t", "-u=",
               "--user", "code=", "mera", "meri",
               "\u092a\u093e\u0938\u0935\u0930\u094d\u0921",
               "\u0913\u091f\u0940\u092a\u0940",
               "\u092a\u093f\u0928",
               "\u091f\u094b\u0915\u0928",
               "\u0938\u0940\u0915\u094d\u0930\u0947\u091f",
               "\u0938\u093f\u0915\u094d\u0930\u0947\u091f",
               'dlno', 'simnumber', 'taxnumber', 'dlnumber',
               'dl_number', 'dl-number', ' pin', 'pin ',
               'pin=', 'pin:', 'pin =', 'pin :',
               '"pin"', "'pin'", 'mpin', 'cvv',
               'backup words', 'backupwords', 'backup_words', 'backup-words',
               'session_id', 'session-id', 'sessionid', 'session=',
               'session:', 'session =', 'session :', '"session"',
               "'session'", '?session', '&session', 'signature=',
               'signature:', 'signature =', 'signature :', '"signature"',
               'auth=', 'auth:', 'auth =', 'auth :',
               '"auth"', "'auth'", '?auth', '&auth',
               'sid=', 'sid:', 'sid =', 'sid :',
               '"sid"', "'sid'", '?sid', '&sid',
               ';sid', 'aadhaar', 'voter_id', 'voterid',
               'epic_number', 'epicnumber', 'epic_no', 'date_of_birth',
               'dateofbirth', 'latitude', 'longitude', 'mac_address',
               'macaddress', 'gstin', 'ssn', 'routing_number',
               'routingnumber', 'decryption', 'consumer', 'merchant',
               '_salt', 'salt_', 'salt=', 'salt:',
               '_hash', '-hash', 'hash=', 'hash:',
               'office_address', 'officeaddress', 'billing_address', 'billingaddress',
               'street_address', 'streetaddress', 'mysql', 'mariadb',
               '-p', 'batao', 'পাসওয়ার্ড', 'கடவுச்சொல்',
               'પાસવર્ડ', 'ਪਾਸਵਰਡ', 'ಪಾಸ್ವರ್ಡ್', 'പാസ്വേഡ്',
               'پاس ورڈ', 'పాస్వర్డ్', 'ପାସୱାର୍ଡ')),
    ("lower", ("key", "secret", "token")),  # Task 552 perf
    ("any", ("://",)),
    ("digit",),
    ("digit",),
    ("digit",),
    ("any", ("@",)),
    # Audit18 platform L5 shapes -- prefilters at same position.
    ("any", ("lin_api_",)),
    ("any", ("ntn_", "secret_")),
    ("any", ("figd_",)),
    ("any", ("PMAK-",)),
    ("any", ("xapp-",)),
    ("any", ("hooks.slack.com", "hooks.zapier.com",
             "maker.ifttt.com", "outlook.")),
    ("any", (".",)),  # Audit23: bot/mfa. dotted
    ("any", ("glrt-", "gldt-")),
    ("lower", ("code", "otp", "totp", "pin", "mpin", "cvv")),
    ("lower", ("cookie",)),
    # Audit19 platform L1 shapes -- prefilters at same position.
    ("any", ("pplx-",)),
    ("any", ("r8_",)),
    ("any", ("sb_secret_", "ATATT3x" "FfGF0", "nfp_", "FlyV1",
             "fo1_", "ddo_", "cfsk_", "tr_prod_", "tr_dev_",
             "signkey-", "fw_", "APA91b")),
    ("any", ("ya29.", "access_token$", "1//0")),
    ("any", ("EAA", "IGQVJ")),
    ("any", ("dapi",)),
    ("any", ("HRKU-",)),
    ("lower", ("x-amz-", "x-goog-")),
    ("any", ("sig=",)),
    # Audit21 platform L2 shapes -- prefilters at same position.
    ("any", ("csk-",)),
    ("any", ("tvly-",)),
    ("any", ("fc-",)),
    ("any", ("lsv2_pt_", "lsv2_sk_")),
    ("any", ("pa-",)),
    ("any", ("jina_",)),
    ("any", ("apify_api_",)),
    ("any", ("pcsk_",)),
    ("any", ("sntrys_",)),
    ("any", ("phx_",)),
    ("any", ("CFPAT-",)),
    ("any", ("pscale_tkn_", "pscale_pw_")),
    ("any", ("rnd_",)),
    ("any", ("npg_",)),
    ("any", ("@",)),
    ("digit",),
]
_DIGIT_RE = re.compile(r"\d")

# Task 552 perf (union with Audit24 Task 551): extra necessary
# conditions for the three credential shapes, checked after the
# prefilter. Shape 26 (YAML block scalar) cannot match without a
# colon then > or |. Shape 36 cannot match without an assignment
# separator. Shape 35 gained Audit24 arms (CLI --password/-p/-u,
# quoted, Hinglish/Devanagari prose, plain name+space+value), so
# its guard is widened to whitespace/separator/quote/< -- it only
# skips single-token texts; the prefilter tightening and caches
# carry the perf win. Each guard is a cheap single regex scan
# standing in for the most expensive shapes in the table.
_SHAPE_EXTRA_GUARDS = {
    26: re.compile(r"[:\uff1a]\s*[|>]"),
    35: re.compile(r"[\s:=<>\uff1a\uff1d'\"\x60]"),
    36: re.compile(r"(?:=>|->|:=|==|::|[:=\uff1a\uff1d])"),
}



# Audit26 platform M1: next leak shapes widened in place
# (pattern count and positions unchanged, so fixture and
# prefilter indexes stay put). Name/separator/query/
# header/CLI/connection/provider/encoding arms mirror
# audit_log/jobs; token-shaped values only where the name
# is ambiguous, so legit prose stays clean. Prefilter
# triggers below are necessary conditions for the new
# arms, keeping long-line verdicts identical to raw
# pattern search (Task 552/563 differential).
_AUDIT26_EXTRAS = {
    0: (
        '\\$scrypt\\$[^\\s$]{1,64}\\$[^\\s$]{1,64}\\$[A-Za-z0-9+/=_-]{8,}|\\bscrypt:\\d+:\\d+:\\d+\\$[^\\s$]{'
        '1,64}\\$[A-Za-z0-9+/=_-]{8,}|\\bpbkdf2:(?:sha256|sha1|sha512):\\d+\\$[^\\s$]{1,64}\\$[A-Za-z0-'
        '9+/=_-]{8,}|\\bscrypt\\$\\d+\\$\\d+\\$\\d+\\$[^\\s$]{1,64}\\$[A-Za-z0-9+/=_-]{8,}|\\bbcrypt_sha256\\'
        '$\\$2[aby]\\$\\d{2}\\$[./A-Za-z0-9]{40,}|\\bAQAAAA[A-Za-z0-9+/=_-]{20,}|\\{SSHA(?:512)?\\}[A-Za'
        '-z0-9+/=_-]{16,}|\\{SHA\\}[A-Za-z0-9+/=_-]{16,}|\\*[0-9a-fA-F]{40}\\b|\\bmd5[0-9a-fA-F]{32}\\b'
        '|\\b0x[0-9a-fA-F]{64}\\b|\\b(?:yprv|zprv|tprv|vprv)[A-Za-z0-9]{80,}|\\b[5KL][1-9A-HJ-NP-Za-k'
        'm-z]{50,51}\\b'),
    25: (
        '(?i)\\bbearer\\s+(?:(?=[A-Za-z0-9._~+/=-]{0,128}?\\d)(?=[A-Za-z0-9._~+/=-]{0,128}?[A-Za-z])'
        '[A-Za-z0-9._~+/=-]{8,})|(?i)(?<![\\w-])--(?:connection[_-]string|encryption[_-]key|webhoo'
        'k[_-]secret|refresh[_-]token|client[_-]secret|database[_-]url|access[_-]token|signing[_-'
        ']key|credentials|private[_-]key|credential|master[_-]key|passphrase|auth[_-]token|signat'
        'ure|passcode|id[_-]token|password|mnemonic|api[_-]key|session|passwd|bearer|cookie|secre'
        't|token|totp|pass|seed|code|auth|mpin|key|dsn|psk|cvv|otp|mfa|pin|pwd)(?:=|\\s+)(?:(?=[A-'
        'Za-z0-9_\\-+/=]{0,32}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,32}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w('
        '])|[\'\\"](?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))|(?i)(?<!['
        '\\w-])--(?:pin|mpin|otp|totp|mfa|code)(?:=|\\s+)\\d{4,8}\\b|(?i)(?<![\\w-])--cvv(?:=|\\s+)\\d{3'
        ',8}\\b|(?i)\\b(?:ldapsearch|snmpwalk)\\b[^|;]{0,64}?\\s-(?:w|c|A)\\s+(?:(?=[A-Za-z0-9_\\-+/=]{'
        '0,32}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,32}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(])|[\'\\"](?=[A-Z'
        'a-z0-9_\\-+/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))|(?i)\\bauth[_-]?user[_-]?'
        'pass\\s+(?:(?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,32}?[A-Za-z])[A-Za-z0-9_\\'
        '-+/=]{8,}(?![\\w(])|[\'\\"](?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}('
        '?!\\d))'),
    26: (
        '(?i)\\b(?:(?:shared[_-]?access[_-]?signature|correspondence[_-]?address|driving[_-]?licen'
        'ce[_-]?number|driving[_-]?license[_-]?number|initialization[_-]?vector|vehicle[_-]?regis'
        'tration|decryption[_-]?material|gcp[_-]?service[_-]?account|beneficiary[_-]?account|regi'
        'stration[_-]?number|disciplinary[_-]?record|wallet[_-]?seed[_-]?phrase|registered[_-]?ad'
        'dress|credit[_-]?card[_-]?number|registration[_-]?plate|ration[_-]?card[_-]?number|certi'
        'ficate[_-]?value|shared[_-]?access[_-]?key|fingerprint[_-]?value|emergency[_-]?contact|r'
        'esidence[_-]?address|disability[_-]?status|available[_-]?balance|enrollment[_-]?number|g'
        'reen[_-]?card[_-]?number|gift[_-]?card[_-]?number|signing[_-]?material|alternate[_-]?mob'
        'ile|pregnancy[_-]?status|beneficiary[_-]?name|ethereum[_-]?address|current[_-]?location|'
        'home[_-]?coordinates|reference[_-]?number|admission[_-]?number|insurance[_-]?number|emer'
        'gency[_-]?number|alternate[_-]?number|secondary[_-]?number|plaintext[_-]?value|service[_'
        '-]?account|encryption[_-]?salt|virtual[_-]?address|payment[_-]?address|bitcoin[_-]?addre'
        'ss|geo[_-]?coordinates|closing[_-]?balance|opening[_-]?balance|alternate[_-]?email|secon'
        'dary[_-]?email|ayushman[_-]?number|guardian[_-]?mobile|landline[_-]?number|criminal[_-]?'
        'record|voice[_-]?template|marital[_-]?status|native[_-]?address|address[_-]?line[_-]?1|a'
        'ddress[_-]?line[_-]?2|medical[_-]?record|blood[_-]?pressure|account[_-]?holder|advertisi'
        'ng[_-]?id|exact[_-]?location|monthly[_-]?income|package[_-]?amount|personal[_-]?email|re'
        'covery[_-]?email|recovery[_-]?phone|nominee[_-]?mobile|primary[_-]?number|permanent[_-]?'
        'addr|encryption[_-]?iv|credential[_-]?id|face[_-]?template|iris[_-]?template|preshared[_'
        '-]?key|radius[_-]?secret|password[_-]?salt|ssh[_-]?key[_-]?value|rediscli[_-]?auth|guard'
        'ian[_-]?name|address[_-]?line1|health[_-]?record|crypto[_-]?wallet|device[_-]?serial|liv'
        'e[_-]?location|salary[_-]?amount|annual[_-]?salary|cheque[_-]?number|employee[_-]?code|e'
        'ngine[_-]?number|msisdn[_-]?number|contact[_-]?email|primary[_-]?email|company[_-]?email'
        '|voter[_-]?id[_-]?card|father[_-]?mobile|mother[_-]?mobile|spouse[_-]?mobile|shipping[_-'
        ']?addr|delivery[_-]?addr|police[_-]?record|callback[_-]?url|redirect[_-]?uri|voucher[_-]'
        '?code|nominee[_-]?name|credit[_-]?score|house[_-]?number|prescription|expiry[_-]?month|b'
        'luetooth[_-]?id|ipv4[_-]?address|ipv6[_-]?address|credit[_-]?limit|demand[_-]?draft|icci'
        'd[_-]?number|backup[_-]?email|office[_-]?email|aadhaar[_-]?card|claim[_-]?number|office['
        '_-]?phone|current[_-]?addr|billing[_-]?addr|mailing[_-]?addr|webauthn[_-]?id|retina[_-]?'
        'scan|dna[_-]?profile|cipher[_-]?text|remember[_-]?me|unlock[_-]?code|redeem[_-]?code|mas'
        'ter[_-]?seed|mother[_-]?name|father[_-]?name|spouse[_-]?name|blood[_-]?group|cibil[_-]?s'
        'core|next[_-]?of[_-]?kin|flat[_-]?number|postal[_-]?code|sugar[_-]?level|holder[_-]?name'
        '|iban[_-]?number|card[_-]?holder|expiry[_-]?year|hardware[_-]?id|loan[_-]?amount|roll[_-'
        ']?number|hall[_-]?ticket|visa[_-]?number|visa[_-]?expiry|imei[_-]?number|imsi[_-]?number'
        '|device[_-]?imei|health[_-]?card|abha[_-]?number|office[_-]?addr|street[_-]?addr|postal['
        '_-]?addr|github[_-]?pat|bare[_-]?nonce|cert[_-]?value|return[_-]?url|tacacs[_-]?key|logi'
        'n[_-]?pass|uan[_-]?number|esi[_-]?number|gst[_-]?number|kyc[_-]?number|addr[_-]?line1|hi'
        'v[_-]?status|payee[_-]?name|cvv[_-]?number|pin[_-]?number|debit[_-]?card|upi[_-]?handle|'
        'android[_-]?id|emi[_-]?amount|utr[_-]?number|admit[_-]?card|chassis[_-]?no|vin[_-]?numbe'
        'r|mobile[_-]?sim|phone[_-]?imei|user[_-]?email|work[_-]?email|work[_-]?phone|home[_-]?ph'
        'one|fax[_-]?number|court[_-]?case|fir[_-]?number|admin[_-]?user|email[_-]?user|pat[_-]?v'
        'alue|pem[_-]?value|der[_-]?value|mongo[_-]?uri|redis[_-]?url|api[_-]?value|gift[_-]?card'
        '|ipsec[_-]?psk|user[_-]?pass|pwd[_-]?value|user[_-]?salt|net[_-]?worth|pf[_-]?number|dia'
        'gnosis|take[_-]?home|marksheet|health[_-]?id|policy[_-]?no|smtp[_-]?user|mail[_-]?user|i'
        'v[_-]?value|key[_-]?pair|amqp[_-]?url|root[_-]?key|seed[_-]?key|religion|zip[_-]?code|bi'
        'c[_-]?code|atm[_-]?card|staff[_-]?id|pan[_-]?card|address2|ftp[_-]?user|authkey|saltkey|'
        'db[_-]?pass|ip[_-]?addr|imei[_-]?no|abha[_-]?id|uan[_-]?no|esi[_-]?no|sim[_-]?no|nonce|c'
        'reds|caste|pf[_-]?no|swift|cred|micr|gaid|idfa|ctc))\\s*:\\s*[|>][+-]?\\d?\\s+(?:(?=[A-Za-z0'
        "-9_\\-+/=]{0,32}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,32}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(])|['"
        '\\"](?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
    34: (
        '(?i)\\b(?:accountkey|sharedaccesskey)\\s*=\\s*[A-Za-z0-9+/=_-]{8,}|(?i)\\bsharedaccesssignat'
        'ure\\s*=\\s*[^\\s;]{0,128}?sig=[A-Za-z0-9+/=_-]{8,}'),
    35: (
        '(?i)\\b(?>(?:(?:(?:password|passwd|pwd(?![a-z])|passphrase|secret|token|api[_-]?key|acces'
        's[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|credentials?|creds|cred(?!['
        'a-z])|otp(?![a-z])|totp(?![a-z])|pin(?![a-z])|mpin(?![a-z])|cvv(?![a-z])|psk(?![a-z])|se'
        'ssion|cookie|bearer|signature|github[_-]?pat|pat(?![a-z]))(?:[_-]?(?:value|text|number|c'
        'ode|no|id|seed|key|secret|token|password|auth|session|cookie|psk|signature|phrase|card|m'
        'ac|user|addr|line|url|endpoint|material|hash|salt))*)|(?:shared[_-]?access[_-]?signature'
        '|correspondence[_-]?address|driving[_-]?licence[_-]?number|driving[_-]?license[_-]?numbe'
        'r|initialization[_-]?vector|vehicle[_-]?registration|decryption[_-]?material|gcp[_-]?ser'
        'vice[_-]?account|beneficiary[_-]?account|registration[_-]?number|disciplinary[_-]?record'
        '|wallet[_-]?seed[_-]?phrase|registered[_-]?address|credit[_-]?card[_-]?number|registrati'
        'on[_-]?plate|ration[_-]?card[_-]?number|certificate[_-]?value|shared[_-]?access[_-]?key|'
        'fingerprint[_-]?value|emergency[_-]?contact|residence[_-]?address|disability[_-]?status|'
        'available[_-]?balance|enrollment[_-]?number|green[_-]?card[_-]?number|gift[_-]?card[_-]?'
        'number|signing[_-]?material|alternate[_-]?mobile|pregnancy[_-]?status|beneficiary[_-]?na'
        'me|ethereum[_-]?address|current[_-]?location|home[_-]?coordinates|reference[_-]?number|a'
        'dmission[_-]?number|insurance[_-]?number|emergency[_-]?number|alternate[_-]?number|secon'
        'dary[_-]?number|plaintext[_-]?value|service[_-]?account|encryption[_-]?salt|virtual[_-]?'
        'address|payment[_-]?address|bitcoin[_-]?address|geo[_-]?coordinates|closing[_-]?balance|'
        'opening[_-]?balance|alternate[_-]?email|secondary[_-]?email|ayushman[_-]?number|guardian'
        '[_-]?mobile|landline[_-]?number|criminal[_-]?record|voice[_-]?template|marital[_-]?statu'
        's|native[_-]?address|address[_-]?line[_-]?1|address[_-]?line[_-]?2|medical[_-]?record|bl'
        'ood[_-]?pressure|account[_-]?holder|advertising[_-]?id|exact[_-]?location|monthly[_-]?in'
        'come|package[_-]?amount|personal[_-]?email|recovery[_-]?email|recovery[_-]?phone|nominee'
        '[_-]?mobile|primary[_-]?number|permanent[_-]?addr|encryption[_-]?iv|credential[_-]?id|fa'
        'ce[_-]?template|iris[_-]?template|preshared[_-]?key|radius[_-]?secret|password[_-]?salt|'
        'ssh[_-]?key[_-]?value|rediscli[_-]?auth|guardian[_-]?name|address[_-]?line1|health[_-]?r'
        'ecord|crypto[_-]?wallet|device[_-]?serial|live[_-]?location|salary[_-]?amount|annual[_-]'
        '?salary|cheque[_-]?number|employee[_-]?code|engine[_-]?number|msisdn[_-]?number|contact['
        '_-]?email|primary[_-]?email|company[_-]?email|voter[_-]?id[_-]?card|father[_-]?mobile|mo'
        'ther[_-]?mobile|spouse[_-]?mobile|shipping[_-]?addr|delivery[_-]?addr|police[_-]?record|'
        'callback[_-]?url|redirect[_-]?uri|voucher[_-]?code|nominee[_-]?name|credit[_-]?score|hou'
        'se[_-]?number|prescription|expiry[_-]?month|bluetooth[_-]?id|ipv4[_-]?address|ipv6[_-]?a'
        'ddress|credit[_-]?limit|demand[_-]?draft|iccid[_-]?number|backup[_-]?email|office[_-]?em'
        'ail|aadhaar[_-]?card|claim[_-]?number|office[_-]?phone|current[_-]?addr|billing[_-]?addr'
        '|mailing[_-]?addr|webauthn[_-]?id|retina[_-]?scan|dna[_-]?profile|cipher[_-]?text|rememb'
        'er[_-]?me|unlock[_-]?code|redeem[_-]?code|master[_-]?seed|mother[_-]?name|father[_-]?nam'
        'e|spouse[_-]?name|blood[_-]?group|cibil[_-]?score|next[_-]?of[_-]?kin|flat[_-]?number|po'
        'stal[_-]?code|sugar[_-]?level|holder[_-]?name|iban[_-]?number|card[_-]?holder|expiry[_-]'
        '?year|hardware[_-]?id|loan[_-]?amount|roll[_-]?number|hall[_-]?ticket|visa[_-]?number|vi'
        'sa[_-]?expiry|imei[_-]?number|imsi[_-]?number|device[_-]?imei|health[_-]?card|abha[_-]?n'
        'umber|office[_-]?addr|street[_-]?addr|postal[_-]?addr|github[_-]?pat|bare[_-]?nonce|cert'
        '[_-]?value|return[_-]?url|tacacs[_-]?key|login[_-]?pass|uan[_-]?number|esi[_-]?number|gs'
        't[_-]?number|kyc[_-]?number|addr[_-]?line1|hiv[_-]?status|payee[_-]?name|cvv[_-]?number|'
        'pin[_-]?number|debit[_-]?card|upi[_-]?handle|android[_-]?id|emi[_-]?amount|utr[_-]?numbe'
        'r|admit[_-]?card|chassis[_-]?no|vin[_-]?number|mobile[_-]?sim|phone[_-]?imei|user[_-]?em'
        'ail|work[_-]?email|work[_-]?phone|home[_-]?phone|fax[_-]?number|court[_-]?case|fir[_-]?n'
        'umber|admin[_-]?user|email[_-]?user|pat[_-]?value|pem[_-]?value|der[_-]?value|mongo[_-]?'
        'uri|redis[_-]?url|api[_-]?value|gift[_-]?card|ipsec[_-]?psk|user[_-]?pass|pwd[_-]?value|'
        'user[_-]?salt|net[_-]?worth|pf[_-]?number|diagnosis|take[_-]?home|marksheet|health[_-]?i'
        'd|policy[_-]?no|smtp[_-]?user|mail[_-]?user|iv[_-]?value|key[_-]?pair|amqp[_-]?url|root['
        '_-]?key|seed[_-]?key|religion|zip[_-]?code|bic[_-]?code|atm[_-]?card|staff[_-]?id|pan[_-'
        ']?card|address2|ftp[_-]?user|authkey|saltkey|db[_-]?pass|ip[_-]?addr|imei[_-]?no|abha[_-'
        ']?id|uan[_-]?no|esi[_-]?no|sim[_-]?no|nonce|creds|caste|pf[_-]?no|swift|cred|micr|gaid|i'
        'dfa|ctc)|(?:pan[_-]?no|voter[_-]?card|ifsc(?:[_-]?code)?|maiden(?:[_-]?name)?|mac[_-]?ad'
        'dr|wifi[_-]?mac|otp[_-]?number|key[_-]?value[_-]?text|key[_-]?material(?:[_-]?value)?|ho'
        'me[_-]?addr[_-]?line|webhook[_-]?(?:endpoint|url)|ssh[_-]?user|client[_-]?id[_-]?value|i'
        'nvite[_-]?value|aassword|(?!(?:sort|primary|foreign|unique|index|partition|cluster|shard'
        ')[_-]key\\b)(?:[a-z0-9]{1,32}[_-]){1,4}key(?:[_-]value)?)|(?:password|secret|token|auth|s'
        'ession|cookie|bearer|otp|pin|mpin|cvv|totp|jwt|csrf|xsrf|seed|invite|refresh|private|api'
        '|key|pwd|fingerprint|certificate|cert|pem|der|iv|pat|nonce)[_-]value|(?:[a-z0-9]{1,32}[_'
        '-]){0,4}(?:password|passwd|secret|token|seed|cookie|psk|otp|pin|cvv|auth|session|signatu'
        're|mnemonic|credential|bearer|jwt|csrf|xsrf|hmac|mac|iban|ifsc|pan|voter|maiden|webhook|'
        'addr)(?:[_-]?(?:value|text|number|code|no|addr|line|url|endpoint|key|secret|token|passwo'
        'rd|seed|cookie|psk|auth|session|signature|salt|hash|phrase|card|mac|user|id|material))*|'
        '[a-z0-9]{1,32}[_-]auth))(?:\\s*(?:<<=|>>=|\\*\\*=|//=|\\?\\?=|\\|\\|=|&&=|!==|<=>|<->|-->|==>|-'
        '>\\*|::=|:::|===|~=|!=|>=|<=|\\+=|\\.=|%=|\\^=|&=|\\|=|=~|=:|=>|->|:=|==|::|[:=\\uff1a\\uff1d\\u'
        'fe55\\ufe66])\\s*|\\s+(?:\\.\\.\\.|[\\|\\/\\\\@#\\!\\?~\\^\\*\\+\\-_;,\\.\\u2026\\u2014\\u2013\\u2212\\u221d\\u'
        '221e\\u2236-\\u224b\\u224c-\\u2265\\u2254-\\u225f\\u2a75])\\s+)(?:!!binary\\s+)?(?:(?=[A-Za-z0-9_'
        '\\-+/=]{0,32}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,32}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(])|[\'\\"]'
        '(?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))|(?i)\\b(?>(?:(?:pa'
        'ssword|passwd|pwd(?![a-z])|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]'
        '?token|client[_-]?secret|private[_-]?key|credentials?|creds|cred(?![a-z])|otp(?![a-z])|t'
        'otp(?![a-z])|pin(?![a-z])|mpin(?![a-z])|cvv(?![a-z])|psk(?![a-z])|session|cookie|bearer|'
        'signature|github[_-]?pat|pat(?![a-z]))|(?:shared[_-]?access[_-]?signature|correspondence'
        '[_-]?address|driving[_-]?licence[_-]?number|driving[_-]?license[_-]?number|initializatio'
        'n[_-]?vector|vehicle[_-]?registration|decryption[_-]?material|gcp[_-]?service[_-]?accoun'
        't|beneficiary[_-]?account|registration[_-]?number|disciplinary[_-]?record|wallet[_-]?see'
        'd[_-]?phrase|registered[_-]?address|credit[_-]?card[_-]?number|registration[_-]?plate|ra'
        'tion[_-]?card[_-]?number|certificate[_-]?value|shared[_-]?access[_-]?key|fingerprint[_-]'
        '?value|emergency[_-]?contact|residence[_-]?address|disability[_-]?status|available[_-]?b'
        'alance|enrollment[_-]?number|green[_-]?card[_-]?number|gift[_-]?card[_-]?number|signing['
        '_-]?material|alternate[_-]?mobile|pregnancy[_-]?status|beneficiary[_-]?name|ethereum[_-]'
        '?address|current[_-]?location|home[_-]?coordinates|reference[_-]?number|admission[_-]?nu'
        'mber|insurance[_-]?number|emergency[_-]?number|alternate[_-]?number|secondary[_-]?number'
        '|plaintext[_-]?value|service[_-]?account|encryption[_-]?salt|virtual[_-]?address|payment'
        '[_-]?address|bitcoin[_-]?address|geo[_-]?coordinates|closing[_-]?balance|opening[_-]?bal'
        'ance|alternate[_-]?email|secondary[_-]?email|ayushman[_-]?number|guardian[_-]?mobile|lan'
        'dline[_-]?number|criminal[_-]?record|voice[_-]?template|marital[_-]?status|native[_-]?ad'
        'dress|address[_-]?line[_-]?1|address[_-]?line[_-]?2|medical[_-]?record|blood[_-]?pressur'
        'e|account[_-]?holder|advertising[_-]?id|exact[_-]?location|monthly[_-]?income|package[_-'
        ']?amount|personal[_-]?email|recovery[_-]?email|recovery[_-]?phone|nominee[_-]?mobile|pri'
        'mary[_-]?number|permanent[_-]?addr|encryption[_-]?iv|credential[_-]?id|face[_-]?template'
        '|iris[_-]?template|preshared[_-]?key|radius[_-]?secret|password[_-]?salt|ssh[_-]?key[_-]'
        '?value|rediscli[_-]?auth|guardian[_-]?name|address[_-]?line1|health[_-]?record|crypto[_-'
        ']?wallet|device[_-]?serial|live[_-]?location|salary[_-]?amount|annual[_-]?salary|cheque['
        '_-]?number|employee[_-]?code|engine[_-]?number|msisdn[_-]?number|contact[_-]?email|prima'
        'ry[_-]?email|company[_-]?email|voter[_-]?id[_-]?card|father[_-]?mobile|mother[_-]?mobile'
        '|spouse[_-]?mobile|shipping[_-]?addr|delivery[_-]?addr|police[_-]?record|callback[_-]?ur'
        'l|redirect[_-]?uri|voucher[_-]?code|nominee[_-]?name|credit[_-]?score|house[_-]?number|p'
        'rescription|expiry[_-]?month|bluetooth[_-]?id|ipv4[_-]?address|ipv6[_-]?address|credit[_'
        '-]?limit|demand[_-]?draft|iccid[_-]?number|backup[_-]?email|office[_-]?email|aadhaar[_-]'
        '?card|claim[_-]?number|office[_-]?phone|current[_-]?addr|billing[_-]?addr|mailing[_-]?ad'
        'dr|webauthn[_-]?id|retina[_-]?scan|dna[_-]?profile|cipher[_-]?text|remember[_-]?me|unloc'
        'k[_-]?code|redeem[_-]?code|master[_-]?seed|mother[_-]?name|father[_-]?name|spouse[_-]?na'
        'me|blood[_-]?group|cibil[_-]?score|next[_-]?of[_-]?kin|flat[_-]?number|postal[_-]?code|s'
        'ugar[_-]?level|holder[_-]?name|iban[_-]?number|card[_-]?holder|expiry[_-]?year|hardware['
        '_-]?id|loan[_-]?amount|roll[_-]?number|hall[_-]?ticket|visa[_-]?number|visa[_-]?expiry|i'
        'mei[_-]?number|imsi[_-]?number|device[_-]?imei|health[_-]?card|abha[_-]?number|office[_-'
        ']?addr|street[_-]?addr|postal[_-]?addr|github[_-]?pat|bare[_-]?nonce|cert[_-]?value|retu'
        'rn[_-]?url|tacacs[_-]?key|login[_-]?pass|uan[_-]?number|esi[_-]?number|gst[_-]?number|ky'
        'c[_-]?number|addr[_-]?line1|hiv[_-]?status|payee[_-]?name|cvv[_-]?number|pin[_-]?number|'
        'debit[_-]?card|upi[_-]?handle|android[_-]?id|emi[_-]?amount|utr[_-]?number|admit[_-]?car'
        'd|chassis[_-]?no|vin[_-]?number|mobile[_-]?sim|phone[_-]?imei|user[_-]?email|work[_-]?em'
        'ail|work[_-]?phone|home[_-]?phone|fax[_-]?number|court[_-]?case|fir[_-]?number|admin[_-]'
        '?user|email[_-]?user|pat[_-]?value|pem[_-]?value|der[_-]?value|mongo[_-]?uri|redis[_-]?u'
        'rl|api[_-]?value|gift[_-]?card|ipsec[_-]?psk|user[_-]?pass|pwd[_-]?value|user[_-]?salt|n'
        'et[_-]?worth|pf[_-]?number|diagnosis|take[_-]?home|marksheet|health[_-]?id|policy[_-]?no'
        '|smtp[_-]?user|mail[_-]?user|iv[_-]?value|key[_-]?pair|amqp[_-]?url|root[_-]?key|seed[_-'
        ']?key|religion|zip[_-]?code|bic[_-]?code|atm[_-]?card|staff[_-]?id|pan[_-]?card|address2'
        '|ftp[_-]?user|authkey|saltkey|db[_-]?pass|ip[_-]?addr|imei[_-]?no|abha[_-]?id|uan[_-]?no'
        '|esi[_-]?no|sim[_-]?no|nonce|creds|caste|pf[_-]?no|swift|cred|micr|gaid|idfa|ctc)))(?:\\s'
        '+[\\(\\[\\{<\\)\\]\\}]\\s*|\\s+(?:\\*\\*|__|~~|`|\\"|\'))(?!(?:\\x5b)?(?i:REDACTED)(?:\\x5d)?(?![A-Za-'
        'z0-9]))(?=[^\\s]{0,32}?\\d)(?=[^\\s]{0,32}?[A-Za-z])[A-Za-z0-9][^\\s&;\\"\'<>\\]\\)\\},]{7,}(?:\\s'
        '*[\\)\\]\\}>]|\\*\\*|__|~~|`|\\"|\')?|(?i)[?&#;](?:(?:x-amz-security-token|connection[_-]?strin'
        'g|client[_-]?assertion|x-amz-credential|x-goog-signature|activation[_-]?code|x-amz-signa'
        'ture|awsaccesskeyid|googleaccessid|webhook[_-]?secret|authenticator|code[_-]?verifier|sa'
        'ml[_-]?response|serviceticket|database[_-]?url|pairing[_-]?code|coordinates|credentials|'
        'device[_-]?code|fingerprint|invite[_-]?code|key-pair-id|signing[_-]?key|credential|magic'
        '[_-]?link|assertion|biometric|longitude|presigned|user[_-]?code|checksum|keystore|latitu'
        'de|location|passport|entropy|expires|keyfile|latlong|passkey|refresh|session|signing|web'
        'hook|answer|digest|income|invite|maiden|msisdn|pepper|phrase|policy|salary|ticket|wallet'
        '|birth|iccid|vault|words|auth|card|csrf|epic|hint|hmac|ifsc|imei|mpin|ntlm|seed|totp|xpr'
        'v|xsrf|2fa|cvv|dek|dob|dsn|gps|jwt|kek|mac|mfa|otp|pan|pin|psk|sid|sig|ssh|upi|vpa)|iban'
        ')=(?:(?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,32}?[A-Za-z])[A-Za-z0-9_\\-+/=]'
        '{8,}(?![\\w(])|[\'\\"](?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d)'
        ')|(?i)\\b(?:(?:x[_-]?(?:api[_-]?key|auth(?:[_-]?token)?|access[_-]?token|session[_-]?id|c'
        'srf[_-]?token|signature|hub[_-]?signature(?:[_-]?\\d+)?|key|vault[_-]?token|consul[_-]?to'
        'ken|nomad[_-]?token|goog[_-]?channel[_-]?token)|(?:stripe|slack|twilio)[_-]?signature|ap'
        'i[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?tok'
        'en|bearer[_-]?token|client[_-]?secret|webhook[_-]?secret|signing[_-]?key|encryption[_-]?'
        'key|private[_-]?token|proxy[_-]?authorization|authorization))\\s*:\\s*(?:(?:bearer|basic|t'
        'oken|apikey|api[_-]?key|hmac|oauth|digest|negotiate|ntlm)\\s+)?(?:(?=[A-Za-z0-9_\\-+/=,]{0'
        ',32}?\\d)(?=[A-Za-z0-9_\\-+/=,]{0,32}?[A-Za-z])[A-Za-z0-9_\\-+/=,]{8,}(?![\\w(])|[\'\\"](?=[A-'
        'Za-z0-9_\\-+/=,]{0,32}?\\d)[A-Za-z0-9_\\-+/=,]{8,}[\'\\"]|\\d{6,}(?!\\d))|(?i)\\b(?>(?:(?:passwr'
        'd|passw0rd|p@ssw0rd|p@ssword|pasword|passw|cnffjbeq|frperg|gbxra|p[ ./\\u00b7\\u2022_\\-]a['
        ' ./\\u00b7\\u2022_\\-]s[ ./\\u00b7\\u2022_\\-]s[ ./\\u00b7\\u2022_\\-]w[ ./\\u00b7\\u2022_\\-]o[ ./\\'
        'u00b7\\u2022_\\-]r[ ./\\u00b7\\u2022_\\-]d|s[ ./\\u00b7\\u2022_\\-]e[ ./\\u00b7\\u2022_\\-]c[ ./\\u0'
        '0b7\\u2022_\\-]r[ ./\\u00b7\\u2022_\\-]e[ ./\\u00b7\\u2022_\\-]t|t[ ./\\u00b7\\u2022_\\-]o[ ./\\u00b'
        '7\\u2022_\\-]k[ ./\\u00b7\\u2022_\\-]e[ ./\\u00b7\\u2022_\\-]n|pass[/.\\u00b7\\u2022 _-]word)|(?:['
        '^\\x00-\\x7f\\s](?:assword|ecret|oken|redential)|p[^\\x00-\\x7f\\s]ssword|s[^\\x00-\\x7f\\s]cret|'
        't[^\\x00-\\x7f\\s]ken|c[^\\x00-\\x7f\\s]edential|pa[^\\x00-\\x7f\\s]sword|se[^\\x00-\\x7f\\s]ret|to['
        '^\\x00-\\x7f\\s]en|cr[^\\x00-\\x7f\\s]dential|pas[^\\x00-\\x7f\\s]word|sec[^\\x00-\\x7f\\s]et|tok[^\\'
        'x00-\\x7f\\s]n|cre[^\\x00-\\x7f\\s]ential|pass[^\\x00-\\x7f\\s]ord|secr[^\\x00-\\x7f\\s]t|toke[^\\x0'
        '0-\\x7f\\s]|cred[^\\x00-\\x7f\\s]ntial|passw[^\\x00-\\x7f\\s]rd|secre[^\\x00-\\x7f\\s]|crede[^\\x00-'
        '\\x7f\\s]tial|passwo[^\\x00-\\x7f\\s]d|creden[^\\x00-\\x7f\\s]ial|passwor[^\\x00-\\x7f\\s]|credent['
        '^\\x00-\\x7f\\s]al|credenti[^\\x00-\\x7f\\s]l|credentia[^\\x00-\\x7f\\s])))(?:\\s*(?:<<=|>>=|\\*\\*='
        '|//=|\\?\\?=|\\|\\|=|&&=|!==|<=>|<->|-->|==>|->\\*|::=|:::|===|~=|!=|>=|<=|\\+=|\\.=|%=|\\^=|&=|'
        '\\|=|=~|=:|=>|->|:=|==|::|[:=\\uff1a\\uff1d\\ufe55\\ufe66])\\s*|\\s+(?:\\.\\.\\.|[\\|\\/\\\\@#\\!\\?~\\^\\'
        '*\\+\\-_;,\\.\\u2026\\u2014\\u2013\\u2212\\u221d\\u221e\\u2236-\\u224b\\u224c-\\u2265\\u2254-\\u225f\\u2'
        'a75])\\s+)(?:(?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,32}?[A-Za-z])[A-Za-z0-9'
        '_\\-+/=]{8,}(?![\\w(])|[\'\\"](?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,'
        '}(?!\\d))|(?i)\\b[A-Za-z0-9]{8,}\\s*=\\s*(?:drowssap|terces|nekot)\\b'),
    37: (
        '\\b[a-z][a-z0-9+.\\-]*://:[^/\\s:@]{4,}@|\\b[a-z][a-z0-9+.\\-]*://(?=[A-Za-z0-9._~+/=-]{0,128'
        '}?\\d)(?=[A-Za-z0-9._~+/=-]{0,128}?[A-Za-z])[A-Za-z0-9._~+/=-]{12,}@'),
    51: (
        '(?i)\\b(?:set[_-]?)?cookie\\s*:\\s*(?:[A-Za-z0-9_-]+=)?(?:(?=[A-Za-z0-9_\\-+/=]{0,128}?\\d)(?'
        '=[A-Za-z0-9_\\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w(])|[\'\\"](?=[A-Za-z0-9_\\-+'
        '/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
    54: (
        '\\bsntryu_[A-Za-z0-9_\\-]{16,}|\\bNRAK-[A-Za-z0-9_\\-]{16,}|\\bdp\\.(?:st|sa|pt)\\.[A-Za-z0-9_\\'
        '-]{16,}|\\btskey-(?:auth|api|client)-[A-Za-z0-9_\\-]{16,}|\\bops_eyJ[A-Za-z0-9_\\-]{16,}|\\bw'
        'andb_v1_[A-Za-z0-9_\\-]{16,}|\\bKGAT_[A-Za-z0-9_\\-]{16,}|\\bABSK[A-Za-z0-9_\\-]{16,}|\\bcfat_'
        '[A-Za-z0-9_\\-]{16,}|\\bpdl_live_apikey_[A-Za-z0-9_\\-]{16,}|\\bpolar_oat_[A-Za-z0-9_\\-]{16,'
        '}|\\bhcaik_[A-Za-z0-9_\\-]{16,}|\\bsdk-[A-Za-z0-9]{32,}|\\bapi-[A-Za-z0-9]{32,}|\\bsecret-[A-'
        'Za-z0-9]{32,}|\\bglc_eyJ[A-Za-z0-9_\\-]{16,}|\\bak-[A-Za-z0-9]{32,}|\\bas-[A-Za-z0-9]{32,}|\\'
        'bsecret-token-live-[A-Za-z0-9_\\-]{16,}|\\bxaat-[0-9a-fA-F][0-9a-fA-F\\-]{19,}|\\bst\\.[A-Za-'
        'z0-9_\\-]{16,}\\.[A-Za-z0-9_\\-]{16,}\\.[A-Za-z0-9_\\-]{16,}|\\bsk_car_[A-Za-z0-9_\\-]{16,}|\\bs'
        'k_[A-Za-z0-9]{32,}|\\b(?:sk|rk)_test_[A-Za-z0-9_\\-]{16,}|\\bglcbt-[A-Za-z0-9_\\-]{16,}|\\bgl'
        'agent-[A-Za-z0-9_\\-]{16,}|\\b00(?![0-9]{2})(?=[A-Za-z0-9_\\-]{0,40}?\\d)(?=[A-Za-z0-9_\\-]{0'
        ',40}?[A-Za-z])[A-Za-z0-9_\\-]{40}(?![A-Za-z0-9_\\-])|(?<![A-Za-z0-9])[0-9](?![0-9]{3})(?=['
        'A-Za-z0-9]{0,28}?\\d)(?=[A-Za-z0-9]{0,28}?[A-Za-z])[A-Za-z0-9]{18,28}_(?=(?:[A-Za-z0-9_\\-'
        ']{0,16}?\\d){3})[A-Za-z0-9_\\-]{20,48}|\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9'
        'a-fA-F]{4}-[0-9a-fA-F]{12}:[0-9a-fA-F]{32,}'),
    59: (
        '(?i)\\b(?:x-amz-signature|x-goog-signature|awsaccesskeyid|googleaccessid)\\s*=\\s*(?:(?=[A-'
        'Za-z0-9_\\-+/=]{0,32}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,32}?[A-Za-z])[A-Za-z0-9_\\-+/=]{8,}(?![\\w('
        '])|[\'\\"](?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6,}(?!\\d))'),
    60: (
        '[?&#;]sig=(?:(?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)(?=[A-Za-z0-9_\\-+/=]{0,32}?[A-Za-z])[A-Za-z0-'
        '9_\\-+/=]{8,}(?![\\w(])|[\'\\"](?=[A-Za-z0-9_\\-+/=]{0,32}?\\d)[A-Za-z0-9_\\-+/=]{8,}[\'\\"]|\\d{6'
        ',}(?!\\d))'),
}
for _index26, _extra26 in _AUDIT26_EXTRAS.items():
    # scoped flags: a global flag mid-pattern is invalid
    _extra26 = _extra26.replace("(?i)", "(?i:") + ")" * _extra26.count("(?i)")
    _rx26 = _SECRET_SHAPES[_index26]
    _SECRET_SHAPES[_index26] = re.compile(
        _rx26.pattern + "|" + _extra26, _rx26.flags)
_AUDIT26_TRIGGERS = {
    0: ('$scrypt', 'scrypt:', 'pbkdf2:', '{SSHA', '{SHA}', 'yprv', 'zprv', 'tprv', 'vprv', 'AQAAAA', '0x', 'md5', '*', '5', 'K', 'L'),
    25: ('--access', '--api', '--auth', '--bearer', '--client', '--code', '--connection', '--cookie', '--credential', '--credentials', '--cvv', '--database', '--dsn', '--encryption', '--id', '--key', '--master', '--mfa', '--mnemonic', '--mpin', '--otp', '--pass', '--passcode', '--passphrase', '--passwd', '--password', '--pin', '--private', '--psk', '--pwd', '--refresh', '--secret', '--seed', '--session', '--signature', '--signing', '--token', '--totp', '--webhook', 'auth-user', 'auth_user', 'authuser', 'ldapsearch', 'snmpwalk'),
    26: ('!!binary', '-auth', '-value', '2fa', '_auth', '_value', 'aadhaar', 'abha', 'account', 'activation_code', 'addr', 'address', 'address2', 'admin', 'admission', 'admit', 'advertising', 'alternate', 'amqp', 'android', 'annual', 'answer', 'api-key', 'api_key', 'apikey', 'assertion', 'asswor', 'assword', 'atm', 'authenticator', 'authkey', 'authorization', 'available', 'awsaccesskeyid', 'ayushman', 'backup', 'bare', 'bearer', 'beneficiary', 'bic', 'billing', 'biometric', 'birth', 'bitcoin', 'blood', 'bluetooth', 'callback', 'card', 'caste', 'cert', 'certificate', 'chassis', 'checksum', 'cheque', 'cibil', 'cipher', 'claim', 'client_assertion', 'closing', 'cnffjbeq', 'code_verifier', 'company', 'connection_string', 'contact', 'cookie', 'coordinates', 'correspondence', 'court', 'cred', 'credentia', 'credential', 'credentials', 'credit', 'creds', 'criminal', 'crypto', 'csrf', 'ctc', 'current', 'cvv', 'database_url', 'db', 'debit', 'decryption', 'dek', 'delivery', 'demand', 'der', 'device', 'device_code', 'diagnosis', 'digest', 'disability', 'disciplinary', 'dna', 'dob', 'driving', 'drowssap', 'dsn', 'ecret', 'email', 'emergency', 'emi', 'employee', 'encryption', 'engine', 'enrollment', 'entropy', 'epic', 'esi', 'ethereum', 'exact', 'expires=', 'expiry', 'face', 'father', 'fax', 'fingerprint', 'fir', 'flat', 'frperg', 'ftp', 'gaid', 'gbxra', 'gcp', 'geo', 'gift', 'github', 'googleaccessid', 'gps', 'green', 'gst', 'guardian', 'hall', 'hardware', 'health', 'hint', 'hiv', 'hmac', 'holder', 'home', 'house', 'iban', 'iccid', 'idfa', 'ifsc', 'imei', 'imsi', 'income', 'initialization', 'insurance', 'invite', 'ip', 'ipsec', 'ipv4', 'ipv6', 'iris', 'iv', 'kek', 'key', 'key-pair-id', 'keyfile', 'keystore', 'kyc', 'landline', 'latitude', 'latlong', 'live', 'loan', 'location', 'login', 'longitude', 'magic_link', 'maiden', 'mail', 'mailing', 'marital', 'marksheet', 'master', 'medical', 'mfa', 'micr', 'mobile', 'mongo', 'monthly', 'mother', 'mpin', 'msisdn', 'native', 'nekot', 'net', 'next', 'nominee', 'nonce', 'ntlm', 'office', 'oken', 'opening', 'otp', 'p a', 'p-a', 'p.a', 'p/a', 'p@ss', 'p_a', 'package', 'pairing_code', 'pan', 'pan=', 'passkey', 'passport', 'passw', 'passw0rd', 'password', 'passwrd', 'pasword', 'pat', 'payee', 'payment', 'pem', 'pepper', 'permanent', 'personal', 'pf', 'phone', 'phrase', 'pin', 'plaintext', 'police', 'policy', 'policy=', 'postal', 'pregnancy', 'prescription', 'preshared', 'presigned', 'primary', 'pwd', 'radius', 'ration', 'recovery', 'redeem', 'redential', 'redirect', 'redis', 'rediscli', 'reference', 'refresh', 'registered', 'registration', 'religion', 'remember', 'residence', 'retina', 'return', 'roll', 'root', 's e', 's.e', 's/e', 'salary', 'saltkey', 'saml_response', 'secondary', 'secre', 'seed', 'service', 'serviceticket', 'shared', 'shipping', 'sid', 'sig=', 'signature', 'signing', 'sim', 'smtp', 'spouse', 'ssh', 'staff', 'street', 'sugar', 'swift', 't o', 't.o', 't/o', 'tacacs', 'take', 'terces', 'ticket', 'toke', 'totp', 'uan', 'unlock', 'upi', 'user', 'user_code', 'utr', 'vault', 'vehicle', 'vin', 'virtual', 'visa', 'voice', 'voter', 'voucher', 'vpa', 'wallet', 'webauthn', 'webhook', 'words', 'work', 'x-key', 'x_key', 'xprv', 'zip', '·', '•'),
    34: ('sharedaccesssignature',),
    35: ('!!binary', '-auth', '-value', '2fa', '_auth', '_value', 'aadhaar', 'abha', 'account', 'activation_code', 'addr', 'address', 'address2', 'admin', 'admission', 'admit', 'advertising', 'alternate', 'amqp', 'android', 'annual', 'answer', 'api-key', 'api_key', 'apikey', 'assertion', 'asswor', 'assword', 'atm', 'authenticator', 'authkey', 'authorization', 'available', 'awsaccesskeyid', 'ayushman', 'backup', 'bare', 'bearer', 'beneficiary', 'bic', 'billing', 'biometric', 'birth', 'bitcoin', 'blood', 'bluetooth', 'callback', 'card', 'caste', 'cert', 'certificate', 'chassis', 'checksum', 'cheque', 'cibil', 'cipher', 'claim', 'client_assertion', 'closing', 'cnffjbeq', 'code_verifier', 'company', 'connection_string', 'contact', 'cookie', 'coordinates', 'correspondence', 'court', 'cred', 'credentia', 'credential', 'credentials', 'credit', 'creds', 'criminal', 'crypto', 'csrf', 'ctc', 'current', 'cvv', 'database_url', 'db', 'debit', 'decryption', 'dek', 'delivery', 'demand', 'der', 'device', 'device_code', 'diagnosis', 'digest', 'disability', 'disciplinary', 'dna', 'dob', 'driving', 'drowssap', 'dsn', 'ecret', 'email', 'emergency', 'emi', 'employee', 'encryption', 'engine', 'enrollment', 'entropy', 'epic', 'esi', 'ethereum', 'exact', 'expires=', 'expiry', 'face', 'father', 'fax', 'fingerprint', 'fir', 'flat', 'frperg', 'ftp', 'gaid', 'gbxra', 'gcp', 'geo', 'gift', 'github', 'googleaccessid', 'gps', 'green', 'gst', 'guardian', 'hall', 'hardware', 'health', 'hint', 'hiv', 'hmac', 'holder', 'home', 'house', 'iban', 'iccid', 'idfa', 'ifsc', 'imei', 'imsi', 'income', 'initialization', 'insurance', 'invite', 'ip', 'ipsec', 'ipv4', 'ipv6', 'iris', 'iv', 'kek', 'key', 'key-pair-id', 'keyfile', 'keystore', 'kyc', 'landline', 'latitude', 'latlong', 'live', 'loan', 'location', 'login', 'longitude', 'magic_link', 'maiden', 'mail', 'mailing', 'marital', 'marksheet', 'master', 'medical', 'mfa', 'micr', 'mobile', 'mongo', 'monthly', 'mother', 'mpin', 'msisdn', 'native', 'nekot', 'net', 'next', 'nominee', 'nonce', 'ntlm', 'office', 'oken', 'opening', 'otp', 'p a', 'p-a', 'p.a', 'p/a', 'p@ss', 'p_a', 'package', 'pairing_code', 'pan', 'pan=', 'passkey', 'passport', 'passw', 'passw0rd', 'password', 'passwrd', 'pasword', 'pat', 'payee', 'payment', 'pem', 'pepper', 'permanent', 'personal', 'pf', 'phone', 'phrase', 'pin', 'plaintext', 'police', 'policy', 'policy=', 'postal', 'pregnancy', 'prescription', 'preshared', 'presigned', 'primary', 'pwd', 'radius', 'ration', 'recovery', 'redeem', 'redential', 'redirect', 'redis', 'rediscli', 'reference', 'refresh', 'registered', 'registration', 'religion', 'remember', 'residence', 'retina', 'return', 'roll', 'root', 's e', 's.e', 's/e', 'salary', 'saltkey', 'saml_response', 'secondary', 'secre', 'seed', 'service', 'serviceticket', 'shared', 'shipping', 'sid', 'sig=', 'signature', 'signing', 'sim', 'smtp', 'spouse', 'ssh', 'staff', 'street', 'sugar', 'swift', 't o', 't.o', 't/o', 'tacacs', 'take', 'terces', 'ticket', 'toke', 'totp', 'uan', 'unlock', 'upi', 'user', 'user_code', 'utr', 'vault', 'vehicle', 'vin', 'virtual', 'visa', 'voice', 'voter', 'voucher', 'vpa', 'wallet', 'webauthn', 'webhook', 'words', 'work', 'x-key', 'x_key', 'xprv', 'zip', '·', '•'),
    54: ('sntryu_', 'NRAK-', 'dp.st.', 'dp.sa.', 'dp.pt.', 'tskey-', 'ops_eyJ', 'wandb_v1_', 'KGAT_', 'ABSK', 'cfat_', 'pdl_live_apikey_', 'polar_oat_', 'hcaik_', 'sdk-', 'api-', 'secret-', 'glc_eyJ', 'ak-', 'as-', 'secret-token-live-', 'xaat-', 'st.', 'sk_car_', 'sk_test_', 'rk_test_', 'glcbt-', 'glagent-', '00', '_', ':'),
    59: ('awsaccesskeyid', 'googleaccessid'),
}
for _index26, _triggers26 in _AUDIT26_TRIGGERS.items():
    _kind26, _parts26 = _SHAPE_PREFILTERS[_index26]
    _SHAPE_PREFILTERS[_index26] = (_kind26, _parts26 + tuple(
        t for t in _triggers26 if t not in _parts26))
# The credential shape now also matches bare-symbol /
# math separators and bracket wrappers, so its extra
# guard widens to any separator punctuation (it still
# skips single-token alphanumeric texts).
_SHAPE_EXTRA_GUARDS[35] = re.compile(
    r"[\s:=<>|/\\@#!?~^*+\-_;,.()\[\]{}"
    r"\uff1a\uff1d\u2236-\u2265'\"\x60]")
del _index26, _extra26, _rx26, _triggers26, _kind26, _parts26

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
_AUDIT27_EXTRAS = {
    25: (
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
    35: (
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
    54: (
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
        '{24,}\\b|\\bNRAK-[A-Za-z0-9_\\-]{12,}|(?i)(<(?:meta|input)\\b[^>]{0,'
        '256}?\\b(?:name|id|type|property)\\s*=\\s*[\'\\"]?(?:[a-z0-9_\\-]{0,32'
        '}?(?:password|passwd|secret|token|otp|pin|cvv|api[_-]?key|auth|s'
        'ession|credential))[\'\\"]?[^>]{0,256}?\\b(?:content|value)\\s*=\\s*['
        '\'\\"])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4,}([\'\\"])|(?i)(<(?:meta|input)\\'
        'b[^>]{0,256}?\\b(?:content|value)\\s*=\\s*[\'\\"])(?!\\x5bREDACTED\\x5d'
        ')[^\'\\"]{4,}([\'\\"][^>]{0,256}?\\b(?:name|id|type|property)\\s*=\\s*['
        '\'\\"]?(?:[a-z0-9_\\-]{0,32}?(?:password|passwd|secret|token|otp|pi'
        'n|cvv|api[_-]?key|auth|session|credential))[\'\\"]?)|(?i)(/(?:pass'
        'word|passwd|token|secret|api[_-]?key|auth|otp|pin|cvv|reset|magi'
        'c[_-]?link|session|credential)/)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d'
        '{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+=.]{0,64}?\\d)(?=[A-Za-z0'
        '-9_\\-+=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+=.]{8,}(?![\\w(])|[\'\\"]['
        'A-Za-z0-9_\\-+=.]{8,}[\'\\"]|\\d{4,}(?!\\d))|(?i)(Content-Dispositio'
        'n:\\s*form-data;[^\\r\\n]{0,128}?\\bname\\s*=\\s*[\'\\"]?(?:[a-z0-9_\\-]{'
        '0,32}?(?:password|passwd|secret|token|otp|pin|cvv|api[_-]?key|au'
        'th|session|credential|aadhaar|pan|passport))[\'\\"]?[^\\r\\n]{0,128}'
        '?(?:\\r?\\n){2,}\\s*)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4'
        '}(?!\\d)|(?=[A-Za-z0-9_\\-+=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+=.]{0,6'
        '4}?[A-Za-z])[A-Za-z0-9_\\-+=.]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_\\-+'
        '=.]{8,}[\'\\"]|\\d{4,}(?!\\d))|((?:^|[\\s\'\\"])(?:[A-Za-z][\\w.-]{0,63}|\\d{1,3}(?:\\.\\d{1,3}){3}):\\d{2,5}'
        ':[^\\s:\'\\"]{1,64}:[^\\s:\'\\"]{1,64}:)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:'
        '\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-'
        'z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"'
        '][A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))|(?i)(\\brequirepass\\s+'
        ')(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-'
        'z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za'
        '-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4'
        ',}(?!\\d))|(?i)(\\bdb\\.auth\\s*\\(\\s*[\'\\"][^\'\\"]{1,64}[\'\\"]\\s*,\\s*[\''
        '\\"])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4,}([\'\\"])|(?i)(\\bIDENTIFIED\\s+BY'
        '\\s+[\'\\"])(?!\\x5bREDACTED\\x5d)[^\'\\"]{4,}([\'\\"])|(?i)(\\baws\\s+conf'
        'igure\\s+set\\s+(?:aws_secret_access_key|aws_access_key_id|aws_ses'
        'sion_token)\\s+)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?'
        '!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?'
        '[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"][A-Za-z0-9_\\-+/=.]'
        '{8,}[\'\\"]|\\d{4,}(?!\\d))|(?i)(ConvertTo-SecureString\\s+[\'\\"])(?!\\'
        'x5bREDACTED\\x5d)[^\'\\"]{4,}([\'\\"])|(\\$ANSIBLE_VAULT;[^\\r\\n]{0,64}'
        '\\r?\\n\\s*)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|('
        '?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-'
        'z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\''
        '\\"]|\\d{4,}(?!\\d))|(age-encryption\\.org/v1[^\\r\\n]{0,128}\\r?\\n\\s*)'
        '(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z'
        '0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-'
        'z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,'
        '}(?!\\d))|(?i)(\\bENC\\[[^\\]]{0,128}?data:)(?:\\d{4}-\\d{2}-\\d{2}(?!\\'
        'd)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?='
        '[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(]'
        ')|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{4,}(?!\\d))|(?i)(<(?>(?:pas'
        'sword|passwd|secret|token|otp|pin|cvv|api[_-]?key|auth|session|c'
        'redential))>\\s*<!\\[CDATA\\[)(?!\\x5bREDACTED\\x5d)[^\\]]{4,}(\\]\\]>)|'
        '(?i)(\\[(?:password|passwd|secret|token|otp|pin|api[_-]?key|auth|'
        'session|credential|reset|magic[_-]?link)\\]\\([^)\\s]{0,256}?[?&#/='
        '])(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=[A-Za'
        '-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])[A-Z'
        'a-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]|\\d{'
        '4,}(?!\\d))|(?i)(\\b(?:password|passwd|secret|token|api[_-]?key|au'
        'th|otp|pin)\\s*[:=]\\s*)(?:[0-9a-fA-F]{2}[ ]){7,}[0-9a-fA-F]{2}\\b|'
        '(?i)(\\bxn--(?:password|secret|token|credential)-[a-z0-9]{2,}\\s*['
        ':=]\\s*)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?='
        '[A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z]'
        ')[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"'
        ']|\\d{4,}(?!\\d))|(?i)(\\b(?:aws_secret_access_key|aws_session_toke'
        'n)\\s+)(?:\\d{4}-\\d{2}-\\d{2}(?!\\d)|(?:\\d{4}[ ]){2}\\d{4}(?!\\d)|(?=['
        'A-Za-z0-9_\\-+/=.]{0,64}?\\d)(?=[A-Za-z0-9_\\-+/=.]{0,64}?[A-Za-z])'
        '[A-Za-z0-9_\\-+/=.]{8,}(?![\\w(])|[\'\\"](?!(?:fixture|example|placeholder|include|omit|same-origin|fake\\.\\.\\.|gb_session|__Host-[A-Za-z0-9_-]*|redacted)[\'\\"])[A-Za-z0-9_\\-+/=.]{8,}[\'\\"]'
        '|\\d{4,}(?!\\d))'),
}
for _index27, _extra27 in _AUDIT27_EXTRAS.items():
    _extra27 = _extra27.replace("(?i)", "(?i:") + ")" * _extra27.count("(?i)")
    _rx27 = _SECRET_SHAPES[_index27]
    _SECRET_SHAPES[_index27] = re.compile(
        _rx27.pattern + "|" + _extra27, _rx27.flags)
_AUDIT27_TRIGGERS = {
    25: ('--access-key', '--secret-key', '--auth-key', '--session-key', '--bearer-token', '--jwt', '--refresh', '--otp-code', '--reset-token', '--magic-link', '--sso-token', '--oauth-token', '--signing-token', '--webhook-token', '--private-token', '--login-token', '--aadhaar', '--pan', '--passport', '--salary', '--bank-pin', '--upi-pin', '--card-cvv', '--puk-code', '--pairing-code', '--security-answer', '--wallet-seed', '--recovery-share', '--secret-share', '--database-password', '--db-password', '--redis-password', '--mongo-password', '--smtp-password', '--ftp-password', '--ssh-password', '--sudo-password', '--root-password', '--admin-password', '--wifi-password', '--hotspot-password', '--bluetooth-pin', '--screen-lock-pin', '--app-lock-pin', '--key-file', '--password', '--secret', '--token', '--api-key', '--pin', '--otp', '--cvv', '--seed', '--auth', '--key', '--session', '--cookie', '--credential', '--bearer', '--passphrase', '--private-key', '--client-secret', '--access-token', '--refresh-token'),
    35: ('aadhaar', 'abha', 'account', 'addiction', 'admin', 'alcohol', 'anon', 'app', 'assertion', 'asylum', 'atm', 'authorization', 'aws', 'ayushman', 'azure', 'backup', 'bank', 'bearer', 'bin', 'bitcoin', 'blood', 'bluetooth', 'boe', 'cacerts', 'cancer', 'card', 'challenge', 'child', 'childhood', 'chromosome', 'cin', 'claim', 'code', 'conn', 'connection', 'cookie', 'covid', 'credential', 'credentials', 'credit', 'crypto', 'csrf', 'customs', 'cvv', 'database', 'db', 'demat', 'deportation', 'device', 'dialysis', 'digilocker', 'din', 'director', 'drug', 'dsn', 'e', 'ear', 'ecg', 'eeg', 'email', 'encryption', 'epfo', 'eshram', 'esi', 'esic', 'ethereum', 'exact', 'excise', 'father', 'fertility', 'firebase', 'first', 'first6', 'folio', 'frro', 'fssai', 'ftp', 'gait', 'gcp', 'genetic', 'genome', 'guardian', 'gumasta', 'hardware', 'health', 'heartbeat', 'hepatitis', 'home', 'hotspot', 'id', 'iec', 'ike', 'import', 'insurance', 'ip', 'ipsec', 'jdbc', 'jwt', 'key', 'keystore', 'keystroke', 'kisan', 'labour', 'last4', 'ldap', 'ledger', 'life', 'lip', 'live', 'llp', 'login', 'magic', 'maiden', 'masked', 'master', 'menopause', 'mental', 'merchant', 'mfa', 'minor', 'mnemonic', 'mobile', 'mongo', 'mother', 'mparivahan', 'msme', 'mutual', 'nominee', 'nps', 'oauth', 'oci', 'odbc', 'odor', 'office', 'oidc', 'one', 'organ', 'otp', 'pairing', 'palm', 'pan', 'parent', 'parivahan', 'passkey', 'passphrase', 'passport', 'passwd', 'password', 'payment', 'payroll', 'pet', 'pf', 'photo', 'pin', 'pio', 'pkcs12', 'pkcs8', 'pm', 'pmjay', 'ppf', 'pran', 'private', 'prod', 'production', 'proxy', 'psychiatric', 'publishable', 'puk', 'radius', 'ration', 'recovery', 'redis', 'refresh', 'refugee', 'request', 'reset', 'residence', 'restricted', 'retina', 'root', 'salary', 'saml', 'sarathi', 'screen', 'secret', 'security', 'seed', 'service', 'session', 'shamir', 'shipping', 'shop', 'signin', 'signing', 'sim', 'smoking', 'sms', 'smtp', 'snmp', 'soil', 'solana', 'sperm', 'spouse', 'ssh', 'sshpass', 'ssl', 'sso', 'student', 'sudo', 'supabase', 'tacacs', 'tan', 'tb', 'test', 'therapy', 'threshold', 'ticket', 'tin', 'tls', 'token', 'tongue', 'totp', 'trade', 'trading', 'transaction', 'transplant', 'trezor', 'truststore', 'typing', 'uan', 'udyam', 'unlock', 'upi', 'user', 'vaccination', 'vat', 'vehicle', 'verification', 'verifier', 'vid', 'virtual', 'visa', 'voter', 'wallet', 'webhook', 'wifi', 'work', 'wpa', 'x509', 'parola_chiave', 'mot_de_passe', 'كلمة المرور', 'كلمة_المرور', 'ಪಾಸ್\u200cವರ್ಡ್', 'পাসওয়ার্ড', '비밀번호', 'contraseña', 'motdepasse', 'contrasena', 'கடவுச்சொல்', 'gupt_shabd', 'పాస్\u200cవర్డ్', 'పాస్వర్డ్', 'ಪಾಸ್ವರ್ಡ್', 'கடவுசசொல', 'गुप्तशब्द', 'guptshabd', 'പാസ്\u200cവേഡ്', 'passwort', 'paasword', 'পাসওযারড', 'ପାସୱାର୍ଡ', 'പാസ്വേഡ്', 'پاس ورڈ', 'પાસવર્ડ', 'पासवर्ड', 'ପାସୱାରଡ', 'गपतशबद', 'پاسورڈ', 'пароль', 'ਪਾਸਵਰਡ', 'ಪಾಸವರಡ', 'പാസവേഡ', 'पासवरड', 'пapoль', 'પાસવરડ', 'パスワード', 'పసవరడ', 'hasło', 'haslo', 'senha', 'ハスワート', 'sifre', 'şifre', '비밀번호', '密码'),
    54: ('jina_', 'phx_', 'tfp_', 'pul-', 'ddp_', 'fm1_', 'flyv1', 'pat', 'atctt', 'key-', 'organizations/', 'xai-', 'gsk_', 'sbp_', 'npm_', 'aiza', 'sg.', 'sntrys_', 'hf_', 'dckr_pat_', 'hvs.', 'hvb.', 'sk_live_', 'rk_live_', 'sk_test_', 'rk_test_', 'rzp_', 're_', 'pplx-', 'lin_api_', 'ntn_', 'figd_', 'secret_', 'xapp-', 'discord', 'pypi-', 'pa-', 'rnd_', 'pcsk_', 'exa_', 'bsa', 'prod:', 'sk', 'nrak-', '<meta', '<input', '/token/', '/password/', '/secret/', 'password', 'aiza', 'securestring', 'content-disposition', 'form-data', 'requirepass', 'db.auth', 'identified', 'aws configure', 'securestring', 'ansible_vault', 'age-encryption', 'enc[', 'cdata', '](', 'xn--password', 'xn--secret', 'aws_secret'),
}
for _index27, _triggers27 in _AUDIT27_TRIGGERS.items():
    _kind27, _parts27 = _SHAPE_PREFILTERS[_index27]
    _SHAPE_PREFILTERS[_index27] = (_kind27, _parts27 + tuple(
        t for t in _triggers27 if t not in _parts27))
_kind27, _parts27 = _SHAPE_PREFILTERS[54]
_SHAPE_PREFILTERS[54] = (_kind27, _parts27 + tuple(
    t.upper() for t in _AUDIT27_TRIGGERS[54]
    if t.upper() not in _parts27) + tuple(
    t for t in ("AIza", "SecureString",
                "Content-Disposition", "Identified",
                "Ansible", "Password")
    if t not in _parts27))
del _index27, _extra27, _rx27, _triggers27, _kind27, _parts27
# Audit27 M1: arrow/colon-variant separators carry no
# ASCII separator punctuation, so the credential-shape
# extra guard widens to them too.
_SHAPE_EXTRA_GUARDS[35] = re.compile(
    r"[\s:=<>|/\\@#!?~^*+\-_;,.()\[\]{}"
    r"\uff1a\uff1d\u2236-\u2265'\"\x60"
    r"\u27f6\u27f9\u21d2\u27fe\u2933\u21a6\u21e8"
    r"\u2794\u279c\u2982\ua789\u02f8\u2236\u205a\u2025]")

# Audit26 platform M1 (round 2): prefilter triggers for
# the prefixed-core/explicit arms merged into extras.
_kind26, _parts26 = _SHAPE_PREFILTERS[35]
_SHAPE_PREFILTERS[35] = (_kind26, _parts26 + tuple(
    t for t in ("xsrf", "jwt", "mac", "iban", "pass.", "pass/",
                "aassword", "key", "seed", "cookie", "psk",
                "salt", "hash", "ifsc", "pan", "voter", "maiden",
                "webhook", "addr", "user")
    if t not in _parts26))
_kind26, _parts26 = _SHAPE_PREFILTERS[54]
_SHAPE_PREFILTERS[54] = (_kind26, _parts26 + ("sk_",))
del _kind26, _parts26

def _shape_may_match(index: int, text: str, lowered,
                     has_digit) -> bool:
    # Fuzz round 22: absurd index/text/lowered crashed the
    # compare/containment raw; a prefilter that cannot judge
    # must run the shape (fail-safe), never skip it.
    if isinstance(index, bool) or not isinstance(index, int) \
            or index < 0 or not isinstance(text, str) \
            or not isinstance(lowered, str) \
            or not isinstance(has_digit, bool):
        return True
    if index >= len(_SHAPE_PREFILTERS):
        return True
    prefilter = _SHAPE_PREFILTERS[index]
    if prefilter is None:
        return True
    kind = prefilter[0]
    if kind == "any":
        verdict = any(part in text for part in prefilter[1])
    elif kind == "lower":
        verdict = any(part in lowered for part in prefilter[1])
    else:
        verdict = has_digit
    if not verdict:
        return False
    guard = _SHAPE_EXTRA_GUARDS.get(index)
    return guard is None or guard.search(text) is not None


def _scan_context(text: str):
    """(lowered, has_digit) for prefilters, computed once."""
    return text.lower(), _DIGIT_RE.search(text) is not None


# Task 552 perf: _any_shape_matches is a pure predicate and the
# same decoded plain recurs across an entry's three concatenation
# scans. Bounded verdict cache, cleared when full; long plains
# are not cached. A cached verdict is the exact predicate
# result, so no check is weakened.
_ANY_MATCH_CACHE: dict[str, bool] = {}
_ANY_MATCH_CACHE_LOCK = threading.Lock()
_ANY_MATCH_CACHE_MAX = 2048


def _prefilter_passes(index, text, lowered, has_digit, cache):
    """_shape_may_match with a per-text memo: the two credential
    shapes share one prefilter tuple, so it is judged once."""
    if index >= len(_SHAPE_PREFILTERS):
        return True
    prefilter = _SHAPE_PREFILTERS[index]
    if prefilter is None:
        return True
    verdict = cache.get(prefilter)
    if verdict is None:
        kind = prefilter[0]
        if kind == "any":
            verdict = any(part in text for part in prefilter[1])
        elif kind == "lower":
            verdict = any(part in lowered
                          for part in prefilter[1])
        else:
            verdict = has_digit
        cache[prefilter] = verdict
    if not verdict:
        return False
    guard = _SHAPE_EXTRA_GUARDS.get(index)
    return guard is None or guard.search(text) is not None


def _any_shape_matches(text: str) -> bool:
    cacheable = len(text) <= 4096
    if cacheable:
        with _ANY_MATCH_CACHE_LOCK:
            hit = _ANY_MATCH_CACHE.get(text)
        if hit is not None:
            return hit
    if _audit28_hit(text) is not None:
        return True
    lowered, has_digit = _scan_context(text)
    cache: dict = {}
    result = any(
        shape.search(text)
        for index, shape in enumerate(_SECRET_SHAPES)
        if _prefilter_passes(index, text, lowered, has_digit,
                             cache))
    if cacheable:
        with _ANY_MATCH_CACHE_LOCK:
            if len(_ANY_MATCH_CACHE) >= _ANY_MATCH_CACHE_MAX:
                _ANY_MATCH_CACHE.clear()
            _ANY_MATCH_CACHE[text] = result
    return result


# Audit17 platform L2: a key encoded twice (base64 of base64)
# passed both board and scanner -- percent/entity decoding already
# recursed, base64 did not. One bounded second decode pass over
# printable first-level output: contiguous tokens plus the
# wrapped/grouped segment pass, deduped and count-capped so a
# crafted text cannot multiply scan work. Mirror in
# tools/scanner.py (_second_level_plains); keep the bounds equal.
_SECOND_LEVEL_MAX_PLAINS = 128
_SECOND_LEVEL_MAX_CHARS = 8192


def _printable_text(text: str) -> bool:
    """Printable ASCII plus whitespace: a wrapped encoding decoded
    one level contains newlines, which str.isprintable rejects,
    and that must not skip the second decode pass (Audit17 L2)."""
    return isinstance(text, str) and text.translate(
        {9: None, 10: None, 13: None}).isprintable()


# Task 552 perf: bounded cache of the exact second-level tuple
# for small plains. The generator below stays the reference.
_SECOND_LEVEL_CACHE: dict[str, tuple] = {}
_SECOND_LEVEL_CACHE_LOCK = threading.Lock()
_SECOND_LEVEL_CACHE_MAX = 2048


def _second_level_plains_cached(plain: str) -> tuple:
    if not isinstance(plain, str) or len(plain) > 1024:
        return tuple(_second_level_plains(plain))
    with _SECOND_LEVEL_CACHE_LOCK:
        hit = _SECOND_LEVEL_CACHE.get(plain)
    if hit is not None:
        return hit
    result = tuple(_second_level_plains(plain))
    with _SECOND_LEVEL_CACHE_LOCK:
        if len(_SECOND_LEVEL_CACHE) >= _SECOND_LEVEL_CACHE_MAX:
            _SECOND_LEVEL_CACHE.clear()
        _SECOND_LEVEL_CACHE[plain] = result
    return result


def _second_level_plains(plain: str):
    if not isinstance(plain, str) or len(plain) < 24:
        return
    seen: set[str] = set()
    seen_tokens: set[str] = set()
    yielded = 0
    for m in _B64_TOKEN_RE.finditer(plain):
        token = m.group(0)
        if token in seen_tokens:
            continue
        seen_tokens.add(token)
        if len(token) % 4 == 1:
            continue
        try:
            decoded = base64.b64decode(
                token + "=" * (-len(token) % 4),
                validate=True).decode("ascii")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _printable_text(decoded) and decoded not in seen:
            seen.add(decoded)
            yielded += 1
            yield decoded
            if yielded >= _SECOND_LEVEL_MAX_PLAINS:
                return
    if len(plain) <= _SECOND_LEVEL_MAX_CHARS:
        for _kind, decoded in _encoded_plain_segments(plain):
            if decoded not in seen:
                seen.add(decoded)
                yielded += 1
                yield decoded
                if yielded >= _SECOND_LEVEL_MAX_PLAINS:
                    return


# Audit20 platform L1: grouped payment-card numbers. The
# scanner catches dotted/spaced/dashed cards via a Luhn check
# (tools/scanner.py _CARD_CANDIDATE_RE); the board had only the
# bare long-digit shape, so a dotted test card entered the
# ledger clean. Board mirror is the grouped-format subset
# (4-4-4-4 / 4-6-5 / 4-6-4, one consistent separator) + Luhn:
# the scanner's arbitrary-separator candidate cannot run here,
# because _scan_shapes also scans cross-field concatenations
# and joining an entry id to a date manufactures a Luhn-valid
# candidate out of shipped ledger text (L-000201) -- the same
# reason scanner KEY_SHAPE_PATTERN_NAMES excludes cards from
# joined scans. Per-field/file card checks stay with the
# scanner's full candidate; bare runs are already blocked by
# the long-digit shape above.
_BOARD_CARD_CANDIDATE_RE = re.compile(
    r"(?<!\d)(?:\d{4}([ .\-])\d{4}\1\d{4}\1\d{4}"
    r"|\d{4}([ .\-])\d{6}\2\d{5}"
    r"|\d{4}([ .\-])\d{6}\3\d{4})(?!\d)")


def _board_luhn_ok(digits: str) -> bool:
    if not isinstance(digits, str) or not digits.isascii() \
            or not digits.isdigit() \
            or not 13 <= len(digits) <= 19:
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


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


def _audit27_csv_hit(text: str) -> bool:
    """Sensitive-column cell under a CSV/TSV/markdown-table
    header row (Audit27 M1)."""
    if "\n" not in text:
        return False
    lines = text.split("\n")
    for at, line in enumerate(lines):
        header = _audit27_header_columns(line.rstrip("\r"))
        if header is None:
            continue
        delim, cols, ncols = header
        row = at + 1
        if row < len(lines) and _audit27_is_separator_row(
                lines[row].rstrip("\r"), delim):
            row += 1
        if row >= len(lines):
            continue
        cells = lines[row].rstrip("\r").split(delim)
        if len(cells) != ncols:
            continue
        if any(col < len(cells) and _audit27_cell_value(
                cells[col]) is not None for col in cols):
            return True
    return False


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
_AUDIT28_LEET = str.maketrans({
    "4": "a", "5": "s", "0": "o", "3": "e", "1": "i",
    "7": "t", "@": "a", "$": "s"})


def _audit28_segments(raw):
    folded = unicodedata.normalize("NFKC", raw)
    folded = "".join(
        ch for ch in unicodedata.normalize("NFD", folded)
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf"))
    spaced = re.sub(
        r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])",
        "_", folded)
    return [seg for seg in re.split(
        r"[^A-Za-z0-9]+", spaced.casefold()) if seg]


def _audit28_name_hit(raw):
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
    for segs in variants:
        if any(tuple(segs[at:]) in _AUDIT28_NAME_SEGMENTS
               for at in range(len(segs))):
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
           for at in range(6, len(joined) + 1)):
        return True
    if any(joined[-at:] in _AUDIT28_CORE_JOINED
           for at in range(6, len(joined) + 1)):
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


# Audit38: path-arm triggers as one regex (same necessary
# condition, one scan instead of ~886 substring scans).
_AUDIT28_PATH_TRIGGER_RE = re.compile(
    "|".join(re.escape(t)
             for t in _AUDIT28_STRUCTURED_TRIGGERS[0]))


def _audit28_matches(text):
    """Yield (value_start, value_end) for Audit28 shapes.

    Trigger prefilters are necessary conditions for each
    arm, keeping long-text cost linear-ish (Audit28 L6
    shapes are not made worse than a substring scan)."""
    if not text:
        return
    if not any(ch.isdigit() for ch in text) and \
            "\"" not in text and "'" not in text:
        # Every arm needs a digit in the value except the
        # quoted letters-only arm; that needs a quote too.
        return
    lowered = text.lower()
    patterns = [_AUDIT28_CANDIDATE_RE]
    if "--" in text:
        patterns.append(_AUDIT28_CLI_RE)
    if any(name in lowered for name in _AUDIT28_I18N_LATIN) or (
            not text.isascii() and any(
                name in lowered
                for name in _AUDIT28_I18N_ALL_LOWER)):
        patterns.append(_AUDIT28_I18N_RE)
    for pattern, triggers in zip(
            _AUDIT28_STRUCTURED_RES,
            _AUDIT28_STRUCTURED_TRIGGERS):
        if triggers and triggers[0].startswith("/"):
            if "/" in text and \
                    _AUDIT28_PATH_TRIGGER_RE.search(lowered):
                patterns.append(pattern)
            continue
        if any(trigger in text
               if trigger in ("AUTH", "PASS", "LOGIN")
               else trigger in lowered for trigger in triggers):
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
    if any(trigger in lowered
           for trigger in _AUDIT28_PROVIDER_TRIGGERS) or \
            _AUDIT28_PAT_TRIGGER_RE.search(text):
        for match in _AUDIT28_PROVIDER_RE.finditer(text):
            yield match.start(), match.end()
_AUDIT28_HIT_CACHE: dict[str, object] = {}
_AUDIT28_HIT_CACHE_LOCK = threading.Lock()


def _audit28_hit(text: str):
    # Bounded verdict cache like _ANY_MATCH_CACHE: ledger
    # fields repeat across entries; failures cache too
    # (the verdict is exact, never weakened).
    cacheable = len(text) <= 1024
    if cacheable:
        with _AUDIT28_HIT_CACHE_LOCK:
            if text in _AUDIT28_HIT_CACHE:
                return _AUDIT28_HIT_CACHE[text]
    hit = None
    for start, end in _audit28_matches(text):
        hit = text[start:end]
        break
    if cacheable:
        with _AUDIT28_HIT_CACHE_LOCK:
            if len(_AUDIT28_HIT_CACHE) >= 8192:
                _AUDIT28_HIT_CACHE.clear()
            _AUDIT28_HIT_CACHE[text] = hit
    return hit


def _scan_shapes(text: str, filename: str, where: str) -> None:
    # Audit28 platform M1 shapes (see the shape table above).
    if _audit28_hit(text) is not None:
        raise _corrupt(
            filename,
            f"{where}: entry text matches a secret/PII "
            "shape the tooling scanner blocks")
    if _audit27_csv_hit(text):
        raise _corrupt(
            filename,
            f"{where}: entry text matches a secret/PII "
            "shape the tooling scanner blocks")
    lowered, has_digit = _scan_context(text)
    cache: dict = {}
    for index, shape in enumerate(_SECRET_SHAPES):
        if not _prefilter_passes(index, text, lowered, has_digit,
                                 cache):
            continue
        for m in shape.finditer(text):
            # Audit17 platform L1: exemptions are shape-scoped (see
            # _FIXTURE_PHONE_SHAPE_INDEXES). A credential/connection
            # match that merely contains a fixture phone, or ends
            # in an example domain, blocks like any other secret.
            if index in _FIXTURE_PHONE_SHAPE_INDEXES:
                digits = re.sub(r"\D", "", m.group(0))
                if len(digits) == 12 and digits.startswith("91"):
                    digits = digits[2:]
                if len(digits) == 11 and digits.startswith("0"):
                    digits = digits[1:]
                if digits in _FIXTURE_PHONES and all(
                        c.isdigit() or c in " +-.()" for c in m.group(0)):
                    continue
            if index == _EXAMPLE_EMAIL_SHAPE_INDEX \
                    and m.group(0).rsplit("@", 1)[-1].lower() in (
                        "example.com", "example.org", "example.net",
                        "example.in", "example.invalid"):
                continue
            raise _corrupt(
                filename,
                f"{where}: entry text matches a secret/PII "
                "shape the tooling scanner blocks")
    # Audit20 L1: separator-grouped Luhn-valid card (above).
    if has_digit:
        for m in _BOARD_CARD_CANDIDATE_RE.finditer(text):
            if not any(c in " .-" for c in m.group(0)):
                continue  # bare run: long-digit shape owns it
            digits = re.sub(r"\D", "", m.group(0))
            if _board_luhn_ok(digits):
                raise _corrupt(
                    filename,
                    f"{where}: entry text matches a secret/PII "
                    "shape the tooling scanner blocks")
    # Base64 of a key shape (Audit8 M7), plus one bounded second
    # decode level (Audit17 L2). Task 427: tokens are >=24 chars,
    # so shorter texts cannot match.
    def _encoded_hit(plain: str) -> bool:
        if plain == text:
            return False
        if _any_shape_matches(plain):
            return True
        return any(decoded != text and _any_shape_matches(decoded)
                   for decoded in _second_level_plains_cached(plain))

    for m in _B64_TOKEN_RE.finditer(text) if len(text) >= 24 else ():
        token = m.group(0)
        if len(token) % 4 == 1:
            continue
        try:
            plain = base64.b64decode(
                token + "=" * (-len(token) % 4),
                validate=True).decode("ascii")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _printable_text(plain) and _encoded_hit(plain):
            raise _corrupt(
                filename,
                f"{where}: entry text matches a secret/PII "
                "shape the tooling scanner blocks")
    # Audit10 platform M3 + Audit11 platform M1 + Audit13 L1:
    # wrapped/grouped base64, base32 and hex of a key shape -- mirror of the scanner
    # pass, same printable-segment + shape gate.
    for _kind, plain in _encoded_plain_segments(text):
        if _encoded_hit(plain):
            raise _corrupt(
                filename,
                f"{where}: entry text matches a secret/PII "
                "shape the tooling scanner blocks")

# Task 427 perf: _scan_shapes is a pure predicate on the
# normalised text (filename/where only label the refusal), and a
# ledger repeats the same keys and many values (boss, category,
# role, dates) in every entry. Cache successful scans of
# field-sized texts; failures raise before caching, so a refused
# text is refused every time. Bounded: cleared when full, never
# weakened. Concatenations (>1024 chars) are not cached.
_SCAN_OK_CACHE: set[str] = set()
_SCAN_OK_CACHE_LOCK = threading.Lock()
_SCAN_OK_CACHE_MAX = 8192


def _scan_normalised_cached(text: str, filename: str,
                            where: str) -> None:
    if len(text) <= 1024:
        with _SCAN_OK_CACHE_LOCK:
            if text in _SCAN_OK_CACHE:
                return
    _scan_shapes(text, filename, where)
    if len(text) <= 1024:
        with _SCAN_OK_CACHE_LOCK:
            if len(_SCAN_OK_CACHE) >= _SCAN_OK_CACHE_MAX:
                _SCAN_OK_CACHE.clear()
            _SCAN_OK_CACHE.add(text)


# Audit17 platform L3: per-text 1024-char cap was bypassed by
# splitting text into list items -- a list-typed field was
# concatenation-scanned (three orders) at ~25.9s for 128k items
# before the schema type refusal. Total budget per entry, checked
# while collecting and BEFORE any shape scan: a real ledger/books
# entry is <=26 texts / <=672 chars (measured on the shipped
# files) and the schema caps sum under 4096 chars, so these bounds
# refuse only shapes the schema would refuse anyway, cheaply.
_MAX_ENTRY_TEXTS = 256
_MAX_ENTRY_TEXT_CHARS = 8192
_MAX_ENTRY_NODES = 1024


def _scan_entry_text(entry: dict, filename: str, where: str) -> None:
    if not isinstance(entry, dict) or len(entry) > _MAX_ENTRY_TEXTS:
        raise _corrupt(
            filename, f"{where}: entry has too many fields")
    nodes = [0]

    def walk(value, filename=filename, where=where):
        # Audit7 L6: recursive walk let a 5000-deep nested value
        # raise raw RecursionError out of the "never raises" board
        # path (500 instead of unavailable/503). Iterative stack +
        # depth cap: too-deep is corrupt, like any other bad shape.
        # Audit17 L3: node/container budget too, so an all-empty
        # nested structure cannot expand the stack without bound.
        stack = [(value, 0)]
        while stack:
            item, depth = stack.pop()
            nodes[0] += 1
            if nodes[0] > _MAX_ENTRY_NODES:
                raise _corrupt(
                    filename,
                    f"{where}: entry value has too many parts")
            if depth > _MAX_ENTRY_DEPTH:
                raise _corrupt(
                    filename,
                    f"{where}: entry value nested too deeply")
            if isinstance(item, str):
                yield item
            elif isinstance(item, dict):
                if len(item) > _MAX_ENTRY_NODES:
                    raise _corrupt(
                        filename,
                        f"{where}: entry value has too many parts")
                stack.extend((v, depth + 1) for v in item.values())
                # Keys are published surface too (Audit4 board L2).
                stack.extend((k, depth + 1) for k in item.keys()
                             if isinstance(k, str))
            elif isinstance(item, list):
                if len(item) > _MAX_ENTRY_NODES:
                    raise _corrupt(
                        filename,
                        f"{where}: entry value has too many parts")
                stack.extend((v, depth + 1) for v in item)

    # Collect first, scan second: the total budget refusal must
    # land before any shape work (Audit17 L3).
    per_key: list[tuple[object, list[str], list[str]]] = []
    total_texts = 0
    total_chars = 0
    for key, value in entry.items():
        # Audit4 board L2: scan KEYS too -- a secret-shaped key name
        # is published surface exactly like a value. (The allowlist
        # refuses unknown keys anyway; this keeps the scanner honest
        # if the schema ever grows.) Keys are never echoed.
        key_texts = [key] if isinstance(key, str) else []
        value_texts = [] if key in (
            "hash", "prev_hash", "artifact_sha256") \
            else list(walk(value))
        for text in key_texts + value_texts:
            # Audit4 M6: cap before scanning so a crafted entry cannot
            # make the secret shapes grind (ReDoS) under the board lock.
            if len(text) > 1024:
                raise _corrupt(
                    filename,
                    f"{where}: entry text field exceeds 1024 chars")
            total_texts += 1
            total_chars += len(text)
            if total_texts > _MAX_ENTRY_TEXTS \
                    or total_chars > _MAX_ENTRY_TEXT_CHARS:
                raise _corrupt(
                    filename,
                    f"{where}: entry text exceeds the per-entry "
                    "scan budget")
        per_key.append((key, key_texts, value_texts))
    all_texts: list[str] = []
    for _key, key_texts, value_texts in per_key:
        for text in key_texts + value_texts:
            all_texts.append(text)
            # Audit28 i18n names: board normalisation folds
            # confusable letters in them, so judge raw too.
            if _audit28_hit(text) is not None:
                raise _corrupt(
                    filename,
                    f"{where}: entry text matches a secret/PII "
                    "shape the tooling scanner blocks")
            _scan_normalised_cached(_board_normalize(text),
                                    filename, where)
    # Audit8 M7: secret split across fields (brief ends sk-AAAA,
    # reason starts BBBB) -- scan concatenations in entry order
    # and sorted-key order.
    _scan_normalised_cached(_board_normalize("".join(all_texts)),
                            filename, where)
    _scan_normalised_cached(_board_normalize("".join(
        t for _k, _kt, value_texts in per_key
        for t in value_texts)), filename, where)
    by_key = []
    for _key, _kt, value_texts in sorted(
            per_key, key=lambda row: str(row[0])):
        by_key.extend(value_texts)
    _scan_normalised_cached(_board_normalize("".join(by_key)),
                            filename, where)


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


_MAX_SOURCE_BYTES = 64 * 1024 * 1024


def _read_entries(path: Path, filename: str) -> list[dict]:
    if not path.is_file() or path.is_symlink():
        raise _missing(filename)
    try:
        if path.stat().st_size > _MAX_SOURCE_BYTES:
            raise _corrupt(filename,
                           f"{filename} exceeds the board source "
                           "size cap — refusing to fold it")
    except OSError:
        raise _missing(filename) from None
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        # Audit5 L7: invalid UTF-8 crashed build_board with a raw
        # UnicodeDecodeError instead of the unavailable shape.
        raise _corrupt(filename,
                       f"{filename} is not valid UTF-8 — board "
                       "figures cannot be generated from it") from exc
    except OSError as exc:
        raise _corrupt(filename,
                       f"{filename} cannot be read ({exc.strerror or exc})"
                       ) from exc
    entries = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            raise _corrupt(filename,
                           f"{filename}:{line_no}: blank line in JSONL")
        try:
            obj = _strict_loads(line)
        except ValueError as exc:
            raise _corrupt(
                filename,
                f"{filename}:{line_no}: invalid JSON") from exc
        if not isinstance(obj, dict):
            raise _corrupt(filename,
                           f"{filename}:{line_no}: line is not a JSON object")
        entries.append(obj)
    return entries


def _verify_chain(entries: list[dict], prefix: str, filename: str) -> None:
    prev_hash = GENESIS_HASH
    for i, entry in enumerate(entries, start=1):
        # Audit4 M5: line index only — raw entry_id/seq are never
        # echoed into the public detail (scanner-bypass via error path).
        where = f"{filename} entry {i}"
        if type(entry.get("seq")) is not int or entry.get("seq") != i:
            raise _corrupt(
                filename,
                f"{where}: seq does not match its line position "
                f"(expected {i}; line deleted, inserted, or reordered?)")
        if entry.get("entry_id") != f"{prefix}-{i:06d}":
            raise _corrupt(filename,
                           f"{where}: entry_id does not match seq {i}")
        if entry.get("prev_hash") != prev_hash:
            raise _corrupt(
                filename,
                f"{where}: prev_hash mismatch — an earlier entry was "
                "edited or removed")
        try:
            actual_hash = _entry_hash(entry)
        except (ValueError, OverflowError):
            # e.g. a 1e400 float parses to inf, which canonical
            # JSON (allow_nan=False) refuses -- corrupt, not crash.
            raise _corrupt(
                filename,
                f"{where}: entry cannot be canonicalised "
                "(non-finite or oversized number)") from None
        if entry.get("hash") != actual_hash:
            raise _corrupt(
                filename,
                f"{where}: hash mismatch — this entry was edited after "
                "it was appended (tampered ledger/books are reported, "
                "never folded into numbers)")
        prev_hash = entry["hash"]


def _check_date(value: object, filename: str, where: str) -> str:
    if not isinstance(value, str) or not _DATE_RE.match(value):
        raise _corrupt(filename, f"{where}: date must be YYYY-MM-DD")
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        raise _corrupt(filename,
                       f"{where}: date is not a real date") from None
    # Audit4 board L2: no far-future dates (see _MAX_FUTURE_DAYS).
    horizon = datetime.now(timezone.utc).date() \
        + timedelta(days=_MAX_FUTURE_DAYS)
    if parsed > horizon:
        raise _corrupt(
            filename,
            f"{where}: date is more than {_MAX_FUTURE_DAYS} days in "
            "the future — future work/money cannot be recorded as "
            "already done")
    return value


# --------------------------------------------------------------------------
# Task ledger folding (Task 9 semantics; corrections can move count down)
# --------------------------------------------------------------------------

def _fold_ledger(entries: list[dict]) -> dict:
    _verify_chain(entries, "L", LEDGER_FILENAME)
    tasks: dict[int, dict] = {}
    by_id: dict[str, dict] = {}
    prev_date: str | None = None
    prev_wave: int | None = None
    for entry in entries:
        where = f"{LEDGER_FILENAME} entry {entry.get('entry_id', '?')}"
        # Audit4 board L2: field allowlist (unknown names never
        # echoed) + key/value secret scanning, mirroring tooling.
        if set(entry) - _LEDGER_FIELDS:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: unknown field(s) present")
        _scan_entry_text(entry, LEDGER_FILENAME, where)
        task_id = entry.get("task_id")
        if (not isinstance(task_id, int) or isinstance(task_id, bool)
                or not 1 <= task_id <= TOTAL_TASKS):
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: task_id must be int "
                           f"1..{TOTAL_TASKS}")
        event = entry.get("event")
        if not isinstance(event, str) or event not in _EVENTS:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: event must be one of "
                           f"{sorted(_EVENTS)}")
        if entry.get("date_ist") is not None \
                and entry.get("date") is not None \
                and entry["date_ist"] != entry["date"]:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: date and date_ist disagree")
        _check_date(entry.get("date_ist") or entry.get("date"),
                    LEDGER_FILENAME, where)
        # Audit14 L3: mirror tools/ledger.py -- date_ist never
        # goes backwards across the chain (attempt regression
        # is already refused below, Audit4 L1). A backdated
        # PASS after a later ASSIGNED inflated the public
        # first-attempt pass rate without refusal.
        _entry_date = entry.get("date_ist") or entry.get("date")
        if prev_date is not None and _entry_date < prev_date:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: date_ist {_entry_date} "
                           f"goes backwards (previous entry "
                           f"{prev_date}) — ledger dates never "
                           "regress (Audit14 L3)")
        prev_date = _entry_date
        category = entry.get("category")
        if category is not None and (
                not isinstance(category, str)
                or category not in CATEGORY_BUDGETS):
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: category is not in the locked decomposition")
        if entry.get("boss") != "Muse":
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: boss must be Muse")
        # Audit4 board L2: type/range sanity, no str() coercion of
        # non-text into published fields.
        for field_name, cap in (("wave", _MAX_WAVE),
                                ("attempt", _MAX_ATTEMPT)):
            v = entry.get(field_name)
            if not isinstance(v, int) or isinstance(v, bool) \
                    or not 1 <= v <= cap:
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: {field_name} must be int "
                               f"1..{cap}")
        # Audit15 platform L3: mirror tools/ledger.py -- wave
        # never goes backwards across the chain (backdated wave
        # attribution). Shipped ledger is non-decreasing (verified).
        if prev_wave is not None and entry["wave"] < prev_wave:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: wave {entry['wave']} goes "
                           f"backwards (previous entry wave "
                           f"{prev_wave}) — ledger waves never "
                           "regress (Audit15 L3)")
        prev_wave = entry["wave"]
        for field_name, cap in (("role", 64), ("brief", 280),
                                ("artifact", 512),
                                ("source_check", 1024),
                                ("tests", 512), ("reason", 1024)):
            v = entry.get(field_name)
            if v is not None and (not isinstance(v, str)
                                  or len(v) > cap):
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: {field_name} must be text "
                               f"<= {cap} chars or null")
        sha = entry.get("artifact_sha256")
        if sha is not None and not (
                isinstance(sha, str)
                and re.fullmatch(r"[0-9a-f]{64}", sha)):
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: artifact_sha256 must be 64 "
                           "lowercase hex or null")
        if event != "CORRECTION" and (
                entry.get("corrects") is not None
                or entry.get("revised_verdict") is not None):
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: corrects/revised_verdict are "
                           "only for CORRECTION entries")
        if event in ("REWORK", "REJECT", "BLOCKED", "CORRECTION") and \
                not (entry.get("reason") or "").strip():
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: {event} requires a reason")
        if event == "ASSIGNED":
            for req in ("role", "brief", "category"):
                if not (entry.get(req) or "").strip():
                    raise _corrupt(LEDGER_FILENAME,
                                   f"{where}: ASSIGNED requires {req}")
        if event in ("DELIVERED", "PASS") and \
                not (entry.get("artifact") or "").strip():
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: {event} requires artifact")
        is_new_task = task_id not in tasks
        task = tasks.setdefault(task_id, {
            "state": "RUNNING", "state_source": None,
            "category": None, "assigned": False,
            "first_verdict": None, "first_verdict_attempt": None,
            # Audit5 M2: per-task detail the LEDGER.md regeneration
            # needs, folded with tools/ledger.py semantics (role/brief
            # first non-empty wins, artifact last non-empty wins).
            "role": None, "brief": None, "artifact": None,
            "last_date": None, "history": [], "corrected_by": [],
            # Audit4 board L1: per-attempt history + ever counts.
            "max_attempt": 0, "assigned_attempts": set(),
            "delivered_attempts": set(),
            "ever_rejected": False, "ever_blocked": False})
        task["history"].append(entry["entry_id"])
        task["last_date"] = entry.get("date_ist")
        for attr in ("role", "brief"):
            if entry.get(attr) and task[attr] is None:
                task[attr] = entry[attr]
        if entry.get("artifact"):
            task["artifact"] = entry["artifact"]
        if category and task["category"] is None:
            task["category"] = category
        if category and task["category"] != category:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: task {task_id}: category changed "
                           "— budget integrity (audit2 M11)")
        legacy_seed = (
            event == "PASS"
            and entry.get("seq", 10**9) <= _LEGACY_SEED_MAX_SEQ
            and task_id <= _LEGACY_SEED_MAX_SEQ
            and _LEGACY_SEED_MARKER in (entry.get("source_check") or ""))
        attempt = entry["attempt"]
        # Audit4 board L1: attempt numbers cannot lie. They start
        # at 1, never go backwards for a task (monotonic), and a
        # new attempt may only be opened by ASSIGNED/DELIVERED at
        # most one past the highest attempt seen. A verdict (or
        # BLOCKED) is only valid for an attempt that was actually
        # ASSIGNED or DELIVERED -- so a REWORK at attempt 2 cannot
        # be followed by a PASS claiming attempt 1 to inflate the
        # first-attempt pass rate. The shipped ledger is
        # ASSIGNED(1) -> PASS(1) throughout (plus the seq<=40
        # legacy seed), so it folds unchanged.
        if is_new_task and attempt != 1:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: task {task_id}: first entry "
                           f"attempt must be 1, got {attempt}")
        if attempt < task["max_attempt"]:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: task {task_id}: attempt "
                           f"{attempt} goes backwards (already at "
                           f"attempt {task['max_attempt']})")
        if event in ("ASSIGNED", "DELIVERED"):
            if attempt > task["max_attempt"] + 1:
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: task {task_id}: {event} "
                               f"attempt {attempt} skips an attempt "
                               f"(highest seen "
                               f"{task['max_attempt']})")
            if event == "DELIVERED" and attempt not in \
                    task["assigned_attempts"]:
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: task {task_id}: DELIVERED "
                               f"attempt {attempt} without an "
                               "ASSIGNED entry for that attempt")
        elif event in _VERDICTS or event == "BLOCKED":
            if not legacy_seed and attempt not in (
                    task["assigned_attempts"]
                    | task["delivered_attempts"]):
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: task {task_id}: {event} "
                               f"attempt {attempt} without a prior "
                               "ASSIGNED/DELIVERED entry for that "
                               "attempt (audit4 L1)")
        elif event == "CORRECTION" and attempt > task["max_attempt"]:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: task {task_id}: CORRECTION "
                           f"attempt {attempt} was never assigned")
        task["max_attempt"] = max(task["max_attempt"], attempt)
        if event in ("DELIVERED", "BLOCKED") or event in _VERDICTS:
            if not task["assigned"] and not legacy_seed:
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: task {task_id}: {event} "
                               "without a prior ASSIGNED entry "
                               "(audit2 M11)")
            if task["state"] == "PASS" and event != "PASS":
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: task {task_id}: {event} after "
                               "PASS — only CORRECTION may revise it")
        if event in ("ASSIGNED", "DELIVERED"):
            if task["state"] == "PASS":
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: task {task_id}: {event} after "
                               "PASS — a passed task is closed")
            if event == "ASSIGNED":
                task["assigned"] = True
                task["assigned_attempts"].add(attempt)
            else:
                task["delivered_attempts"].add(attempt)
            task["state"] = "RUNNING"
            # Audit6 L16: a fresh attempt supersedes the old verdict;
            # a later CORRECTION of that old verdict must not flip
            # the running task back to BLOCKED/REJECT.
            task["state_source"] = None
        elif event in _VERDICTS or event == "BLOCKED":
            if event == "PASS" and task["state"] == "PASS":
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: task {task_id}: second PASS "
                               "while already PASS — a task counts "
                               "exactly once")
            if event in _VERDICTS and task["first_verdict"] is None:
                task["first_verdict"] = event
                task["first_verdict_attempt"] = attempt
            if event == "REJECT":
                task["ever_rejected"] = True
            if event == "BLOCKED":
                task["ever_blocked"] = True
            task["state"] = event
            task["state_source"] = entry["entry_id"]
        elif event == "CORRECTION":
            if not isinstance(entry.get("corrects"), str) or not \
                    re.fullmatch(r"L-\d{6}", entry["corrects"]):
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: CORRECTION requires "
                               "corrects = an entry_id")
            target = by_id.get(entry["corrects"])
            if target is None:
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: corrects an entry that does "
                               "not exist (or does not come before it)")
            if target.get("task_id") != task_id:
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: correction task_id mismatch")
            revised = entry.get("revised_verdict")
            if revised == "PASS":
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: CORRECTION cannot create a "
                               "PASS (audit2 M11)")
            if revised is not None:
                if target.get("event") not in _VERDICTS | {"BLOCKED"}:
                    raise _corrupt(LEDGER_FILENAME,
                                   f"{where}: revised_verdict on a "
                                   "non-verdict entry")
                if not isinstance(revised, str) or \
                        revised not in _VERDICTS | {"BLOCKED"}:
                    raise _corrupt(LEDGER_FILENAME,
                                   f"{where}: revised_verdict invalid")
                if revised == "REJECT":
                    task["ever_rejected"] = True
                if revised == "BLOCKED":
                    task["ever_blocked"] = True
                # Audit6 L16: only the verdict that currently sets
                # the state may be revised into a new state. A
                # correction of a superseded verdict (re-assigned
                # since, or a newer verdict stands) records the
                # ever-flags above but leaves the state alone.
                if task.get("state_source") == entry["corrects"]:
                    task["state"] = revised  # count can move down.
            task["corrected_by"].append(entry["entry_id"])
        by_id[entry["entry_id"]] = entry

    by_state = {"PASS": 0, "RUNNING": 0, "REWORK": 0, "REJECT": 0,
                "BLOCKED": 0}
    category_passed = {c: 0 for c in CATEGORY_BUDGETS}
    uncategorised_passed = 0
    first_verdicts = first_attempt_passes = 0
    for task in tasks.values():
        by_state[task["state"]] += 1
        if task["state"] == "PASS" and task["category"] in category_passed:
            category_passed[task["category"]] += 1
        elif task["state"] == "PASS":
            # Pre-tooling seed entries (Wave 1) recorded before categories
            # were assigned: shown openly, never silently allocated.
            uncategorised_passed += 1
        if task["first_verdict"] is not None:
            first_verdicts += 1
            if (task["first_verdict"] == "PASS"
                    and task["first_verdict_attempt"] == 1):
                first_attempt_passes += 1
    for category, budget in CATEGORY_BUDGETS.items():
        if category_passed[category] > budget:
            raise _corrupt(LEDGER_FILENAME,
                           f"category {category!r} has "
                           f"{category_passed[category]} standing PASS "
                           f"over its budget {budget} (audit2 M11)")
    return {
        "passed": by_state["PASS"],
        "running": by_state["RUNNING"],
        "rework": by_state["REWORK"],
        "rejected": by_state["REJECT"],
        "blocked": by_state["BLOCKED"],
        # Audit4 board L1: standing counts hide history (a task
        # rejected then passed shows only PASS). Ever counts keep
        # that history visible: tasks that were EVER rejected /
        # blocked, including via CORRECTION revised_verdict.
        "ever_rejected": sum(1 for t in tasks.values()
                              if t["ever_rejected"]),
        "ever_blocked": sum(1 for t in tasks.values()
                             if t["ever_blocked"]),
        "tasks_seen": len(tasks),
        "first_attempt_pass_rate": (
            first_attempt_passes / first_verdicts if first_verdicts else None),
        "category_passed": category_passed,
        "uncategorised_passed": uncategorised_passed,
        # Internal: LEDGER.md regeneration detail (Audit5 M2).
        "tasks_detail": tasks,
    }


# --------------------------------------------------------------------------
# Open books folding (Task 32 semantics; users/revenue/cost derived only)
# --------------------------------------------------------------------------

def _fold_books(entries: list[dict]) -> dict:
    _verify_chain(entries, "B", BOOKS_FILENAME)
    if not entries:
        raise _corrupt(
            BOOKS_FILENAME,
            f"{BOOKS_FILENAME} is empty — the opening ₹0/₹0 entry is "
            "required so the books are never blank or ambiguous; an "
            "empty file is corrupt, not a zero state")
    by_id: dict[str, dict] = {}
    seen_users: set[str] = set()
    effective: dict[str, int] = {}
    revenue = cost = 0
    prev_date: str | None = None
    for entry in entries:
        where = f"{BOOKS_FILENAME} entry {entry.get('entry_id', '?')}"
        # Audit4 board L2: allowlist + key/value scanning.
        if set(entry) - _BOOK_FIELDS:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: unknown field(s) present")
        _check_date(entry.get("date"), BOOKS_FILENAME, where)
        # Audit18 platform L10: mirror the ledger date-regression
        # check (Audit14 L3) -- backdated revenue/user entries
        # after a later opening folded clean into the public
        # board. Books dates never go backwards across the chain.
        if prev_date is not None and entry["date"] < prev_date:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: date {entry['date']} goes "
                           f"backwards (previous entry {prev_date}) "
                           "— open-books dates never regress "
                           "(Audit18 L10)")
        prev_date = entry["date"]
        _scan_entry_text(entry, BOOKS_FILENAME, where)
        note = entry.get("note")
        if not isinstance(note, str) or not note.strip() or \
                "\n" in note or len(note) > 280:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: note required, one line, <=280")
        typ = entry.get("type")
        if not isinstance(typ, str) or typ not in _BOOK_TYPES:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: type must be one of "
                           f"{sorted(_BOOK_TYPES)}")
        amount = entry.get("amount_paise")
        if not isinstance(amount, int) or isinstance(amount, bool):
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: amount_paise must be an integer "
                           f"number of paise")
        if abs(amount) > _MAX_AMOUNT_PAISE:
            # Audit5 L7: 10^400 paise overflowed float division in
            # build_board. Cap, don't crash; detail never echoes
            # the (possibly enormous) value.
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: amount_paise exceeds the "
                           f"{_MAX_AMOUNT_PAISE}-paise sanity cap")
        if not isinstance(entry.get("category"), str) or \
                entry.get("category") not in _BOOK_CATEGORIES[typ]:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: category is not allowed for this type")
        counterparty = entry.get("counterparty")
        if not isinstance(counterparty, str) \
                or not counterparty.strip() \
                or "\n" in counterparty or len(counterparty) > 60:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: counterparty is required "
                           "(anonymised, one line, <=60 chars)")
        if entry.get("approved_by") is not None and \
                not isinstance(entry.get("approved_by"), str):
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: approved_by must be text or null")
        if typ == "opening" and counterparty != "none":
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: opening counterparty must be 'none'")
        if typ == "user" and not _USER_RE.match(counterparty):
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: user counterparty must be "
                           "anonymised as 'User #N'")
        if typ == "revenue" and not _ANON_RE.match(counterparty):
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: revenue counterparty must be "
                           "anonymised as 'Customer #N' or 'Donor #N'")
        if typ == "cost" and not _COMPANY_RE.match(counterparty):
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: cost counterparty must be a "
                           "service/company name only")
        corrects = entry.get("corrects")
        if typ in ("opening", "user") and corrects is not None:
            # Audit4 board L2: opening/user entries are facts, not
            # movements -- a "correction" of one could silently
            # un-count a user or rewrite the opening. Refuse.
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: {typ} entries cannot carry "
                           "corrects (only revenue/cost corrections)")
        if typ in ("opening", "user") and amount != 0:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: {typ} entries carry amount_paise 0, "
                           f"got {amount}")
        if typ != "cost" and entry.get("approved_by") is not None:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: approved_by is only for cost")
        if corrects is not None and not (
                isinstance(corrects, str)
                and re.fullmatch(r"B-\d{6}", corrects)):
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: corrects must be an entry_id")
        if typ in ("revenue", "cost"):
            if corrects is None and amount <= 0:
                raise _corrupt(BOOKS_FILENAME,
                               f"{where}: {typ} amount_paise must be > 0, "
                               f"got {amount} (a zero/negative movement "
                               "is a correction: set corrects)")
            if corrects is not None and amount == 0:
                raise _corrupt(BOOKS_FILENAME,
                               f"{where}: a correction must move the total")
            if corrects is not None and amount > 0:
                raise _corrupt(BOOKS_FILENAME,
                               f"{where}: a correction may only reduce/"
                               "reverse, never inflate (audit2 M12)")
            if typ == "cost" and entry.get("approved_by") != "Kunal":
                raise _corrupt(BOOKS_FILENAME,
                               f"{where}: every cost entry requires "
                               "approved_by='Kunal' (₹0-budget rule)")
        if corrects is not None:
            target = by_id.get(str(corrects))
            if target is None:
                raise _corrupt(BOOKS_FILENAME,
                               f"{where}: corrects does not exist "
                               "(or does not come before it)")
            if target.get("type") != typ:
                raise _corrupt(BOOKS_FILENAME,
                               f"{where}: correction type does not match "
                               "the corrected entry's type")
            if target.get("corrects") is not None:
                raise _corrupt(BOOKS_FILENAME,
                               f"{where}: corrects a correction — "
                               "correct the original (audit2 M12)")
            # Audit6 L16: a correction must name the same
            # counterparty and category as the entry it corrects --
            # "Customer #99" cannot reverse "Customer #1".
            if counterparty != target.get("counterparty") or \
                    entry.get("category") != target.get("category"):
                raise _corrupt(BOOKS_FILENAME,
                               f"{where}: correction counterparty/"
                               "category does not match the corrected "
                               "entry")
            if typ in ("revenue", "cost"):
                effective[str(corrects)] = effective.get(
                    str(corrects), target["amount_paise"]) + amount
                if effective[str(corrects)] < 0:
                    raise _corrupt(BOOKS_FILENAME,
                                   f"{where}: cumulative corrections "
                                   "exceed the corrected entry")
        if typ == "user":
            canon = f"User #{int(counterparty.split('#')[1])}"
            if canon in seen_users:
                raise _corrupt(BOOKS_FILENAME,
                               f"{where}: user already counted "
                               "— one entry per evidenced user")
            seen_users.add(canon)
        if typ == "revenue":
            revenue += amount
        elif typ == "cost":
            cost += amount
        if revenue < 0 or cost < 0:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: cumulative revenue/cost went "
                           "negative — a correction cannot exceed what "
                           "was recorded")
        if revenue > _MAX_AMOUNT_PAISE or cost > _MAX_AMOUNT_PAISE:
            raise _corrupt(BOOKS_FILENAME,
                           f"{where}: cumulative revenue/cost "
                           f"exceeds the {_MAX_AMOUNT_PAISE}-paise "
                           "sanity cap")
        by_id[entry["entry_id"]] = entry
    if entries[0].get("type") != "opening":
        raise _corrupt(BOOKS_FILENAME,
                       f"{BOOKS_FILENAME}: first entry must be the "
                       "opening ₹0/₹0 entry")
    if sum(1 for e in entries if e.get("type") == "opening") != 1:
        raise _corrupt(BOOKS_FILENAME,
                       f"{BOOKS_FILENAME}: exactly one opening entry "
                       "is allowed")
    return {
        "revenue_paise": revenue,
        "cost_paise": cost,
        "net_paise": revenue - cost,
        "users": len(seen_users),
    }


def format_inr(paise: int) -> str:
    """Integer paise -> '₹0', '₹2,999', '₹1,499.50', '-₹500'.

    Mirror of tools/open_books.format_inr incl. fuzz-round-7 guard."""
    if isinstance(paise, bool) or not isinstance(paise, int) \
            or abs(paise) > 10 ** 18:
        # Fuzz round 27 (Task 468): mirror open_books -- type
        # name only; repr() echoed 100k/huge-int values and an
        # evil repr raised raw inside the refusal.
        raise BoardSourceError(
            "board_source_corrupt", BOOKS_FILENAME,
            "amount_paise must be a sane integer, got "
            f"{type(paise).__name__}")
    sign = "-" if paise < 0 else ""
    rupees, rem = divmod(abs(paise), 100)
    if rem:
        return f"{sign}₹{rupees:,}.{rem:02d}"
    return f"{sign}₹{rupees:,}"


# --------------------------------------------------------------------------
# The board itself
# --------------------------------------------------------------------------

def _check_anchor(base: Path, ledger_entries: list[dict],
                  book_entries: list[dict]) -> None:
    """HEAD-ANCHORS.json mismatch = unavailable (audit2 M10).

    Missing anchor is not an error (temp/partial dirs), but then tail
    truncation is undetectable — the module docstring says so plainly
    instead of claiming detection it cannot do."""
    path = base / ANCHOR_FILENAME
    if path.is_symlink():
        raise _corrupt(ANCHOR_FILENAME,
                       f"{ANCHOR_FILENAME} is a symlink — refused")
    if not path.is_file():
        return
    if path.stat().st_size > 1024 * 1024:
        raise _corrupt(ANCHOR_FILENAME,
                       f"{ANCHOR_FILENAME} exceeds the size cap")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError,
            RecursionError):
        raise _corrupt(ANCHOR_FILENAME,
                       f"{ANCHOR_FILENAME} cannot be parsed") from None
    for name, entries in (("ledger", ledger_entries),
                          ("open-books", book_entries)):
        want = {"entries": len(entries),
                "head": entries[-1]["hash"] if entries else GENESIS_HASH}
        if not isinstance(doc, dict) or doc.get(name) != want:
            raise _corrupt(
                ANCHOR_FILENAME,
                f"{ANCHOR_FILENAME}: {name} anchor does not match the "
                "current chain head/count — truncated, rewritten, or "
                "appended without regenerating anchors")


def _unavailable(exc: BoardSourceError) -> dict:
    """Honest failure shape: status + reason, every number null.

    ``tasks_total`` is null too: even the denominator is not dressed up
    as data when the sources cannot be verified.
    """
    # Fuzz round 22: a non-BoardSourceError crashed on .code raw
    # instead of the honest unavailable shape.
    if not isinstance(exc, BoardSourceError):
        exc = _corrupt("unknown", "board source unavailable")
    return {
        "status": "unavailable",
        "generated": False,
        "source": "unavailable",
        "error": {"code": exc.code, "file": exc.filename,
                  "detail": exc.detail},
        "tasks_passed": None,
        "tasks_total": None,
        "tasks_running": None,
        "tasks_rework": None,
        "tasks_rejected": None,
        "tasks_blocked": None,
        "tasks_ever_rejected": None,
        "tasks_ever_blocked": None,
        "first_attempt_pass_rate": None,
        "categories": None,
        "uncategorised_passed": None,
        "users": None,
        "revenue_paise": None,
        "cost_paise": None,
        "net_paise": None,
        "revenue_inr": None,
        "cost_inr": None,
        "ledger_entries": None,
        "ledger_head": None,
        "books_entries": None,
        "books_head": None,
        "updated": None,
        "note_hi": ("बोर्ड के आंकड़े अभी नहीं बन पाए — स्रोत फ़ाइल "
                    "गायब या खराब है। झूठा नंबर दिखाने से अच्छा है "
                    "कोई नंबर न दिखाना।"),
        "note_hinglish": ("Board ke aankde abhi nahi ban paye — source "
                          "file gayab ya kharab hai. Jhootha number "
                          "dikhane se achha hai koi number na dikhana."),
        "note_en": ("Board figures could not be generated — a source "
                    "file is missing or corrupt. No numbers are shown "
                    "rather than invented ones."),
    }


def _build_board_uncached(base: Path) -> dict:
    """Fold ``public/ledger.jsonl`` + ``public/open-books.jsonl`` now.

    Never raises for missing/corrupt sources: returns the unavailable
    shape above so the API and dashboard can say so honestly.
    """
    try:
        ledger_entries = _read_entries(base / LEDGER_FILENAME,
                                       LEDGER_FILENAME)
        counts = _fold_ledger(ledger_entries)
        book_entries = _read_entries(base / BOOKS_FILENAME, BOOKS_FILENAME)
        books = _fold_books(book_entries)
        _check_anchor(base, ledger_entries, book_entries)
    except BoardSourceError as exc:
        return _unavailable(exc)
    except RecursionError:
        # Audit7 L6: never-raises means never -- a deeply nested
        # source is unavailable, not a 500.
        return _unavailable(_corrupt(
            LEDGER_FILENAME, "source nested too deeply"))

    updated = max(
        [str(e.get("date_ist") or e.get("date") or "")
         for e in ledger_entries]
        + [str(e.get("date") or "") for e in book_entries],
        default="") or None
    return {
        "status": "ok",
        "generated": True,
        "source": "ledger+open-books",
        "error": None,
        "tasks_passed": counts["passed"],
        "tasks_total": TOTAL_TASKS,
        "tasks_running": counts["running"],
        "tasks_rework": counts["rework"],
        "tasks_rejected": counts["rejected"],
        "tasks_blocked": counts["blocked"],
        "tasks_ever_rejected": counts["ever_rejected"],
        "tasks_ever_blocked": counts["ever_blocked"],
        "first_attempt_pass_rate": counts["first_attempt_pass_rate"],
        "categories": [
            {"category": category,
             "passed": counts["category_passed"][category],
             "budget": budget}
            for category, budget in CATEGORY_BUDGETS.items()
        ],
        "uncategorised_passed": counts["uncategorised_passed"],
        "users": books["users"],
        "revenue_paise": books["revenue_paise"],
        "cost_paise": books["cost_paise"],
        "net_paise": books["net_paise"],
        # Rupees derived from paise (dashboard convenience); paise above
        # is the exact figure. Integer when whole rupees.
        "revenue_inr": (books["revenue_paise"] // 100
                        if books["revenue_paise"] % 100 == 0
                        else books["revenue_paise"] / 100),
        "cost_inr": (books["cost_paise"] // 100
                     if books["cost_paise"] % 100 == 0
                     else books["cost_paise"] / 100),
        "ledger_entries": len(ledger_entries),
        "ledger_head": (ledger_entries[-1]["hash"][:12]
                        if ledger_entries else None),
        "books_entries": len(book_entries),
        "books_head": book_entries[-1]["hash"][:12],
        "updated": updated,
        "note_hi": ("ये आंकड़े public/ledger.jsonl और "
                    "public/open-books.jsonl से अभी-अभी बने हैं — "
                    "हाथ से लिखे नहीं हैं। शून्य मतलब शून्य।"),
        "note_hinglish": ("Ye aankde public/ledger.jsonl aur "
                          "public/open-books.jsonl se abhi-abhi bane "
                          "hain — haath se likhe nahi hain. Zero matlab "
                          "zero."),
        "note_en": ("Generated just now from public/ledger.jsonl + "
                    "public/open-books.jsonl — never hand-typed. "
                    "Zero means zero."),
    }


def build_board(public_dir: str | Path | None = None) -> dict:
    """Board dict, content-key cached + single-flight (Task 350).

    The cache key hashes the sources, so any byte change forces a
    fresh fold; concurrent cold requests share one fold. Callers get
    a deep copy -- mutating a returned board never poisons the
    cache. Unavailable boards are not cached (a fixed source must
    recover on the next request, and refusal is cheap)."""
    import copy as _copy
    base = Path(public_dir) if public_dir is not None else DEFAULT_PUBLIC_DIR
    key = _content_key(base, None)
    if key is not None:
        with _VERIFIED_DOC_CACHE_LOCK:
            cached = _BOARD_CACHE.get(key)
        if cached is not None:
            return _copy.deepcopy(cached)
    with _Flight((str(base), None)):
        key = _content_key(base, None)
        if key is not None:
            with _VERIFIED_DOC_CACHE_LOCK:
                cached = _BOARD_CACHE.get(key)
            if cached is not None:
                return _copy.deepcopy(cached)
        board = _build_board_uncached(base)
        if key is not None and board.get("status") == "ok":
            with _VERIFIED_DOC_CACHE_LOCK:
                for old in [k for k in _BOARD_CACHE if k[0] == key[0]]:
                    del _BOARD_CACHE[old]
                _BOARD_CACHE[key] = _copy.deepcopy(board)
        return board


def render_board_md(board: dict) -> str:
    """BOARD.md text for an ``ok`` board (same numbers as the API).

    Refuses an unavailable board: a corrupt source generates nothing.
    """
    # Fuzz round 12 (Task 407): a non-dict board crashed raw and an
    # "ok" board with absurd field types rendered nonsense/crashed.
    # Validate the shape the renderer dereferences, typed refusal.
    if not isinstance(board, dict):
        raise BoardSourceError(
            "board_source_corrupt", LEDGER_FILENAME,
            "refusing to render BOARD.md: unavailable")
    if board.get("status") != "ok":
        error = board.get("error")
        error = error if isinstance(error, dict) else {}
        detail = error.get("detail")
        detail = detail if isinstance(detail, str) and len(detail) <= 300 \
            and all(not (0xD800 <= ord(c) <= 0xDFFF) for c in detail) \
            else "unavailable"
        code = error.get("code")
        filename = error.get("file")
        raise BoardSourceError(
            code if isinstance(code, str) and code else "board_source_corrupt",
            filename if isinstance(filename, str) and filename
            else LEDGER_FILENAME,
            f"refusing to render BOARD.md: {detail}")
    _int_fields = ("tasks_passed", "tasks_total", "users", "tasks_running",
                   "tasks_rework", "tasks_rejected", "tasks_blocked",
                   "ledger_entries", "books_entries",
                   "uncategorised_passed")
    _str_fields = ("updated", "books_head")
    _rate = board.get("first_attempt_pass_rate")
    _categories = board.get("categories")
    if any(isinstance(board.get(f), bool)
           or not isinstance(board.get(f), int)
           or not (0 <= board[f] <= 10 ** 12) for f in _int_fields) \
            or any(not isinstance(board.get(f), str)
                   or len(board[f]) > 128
                   or any(0xD800 <= ord(c) <= 0xDFFF or ord(c) < 32
                          for c in board[f]) for f in _str_fields) \
            or not (board.get("ledger_head") is None
                    or (isinstance(board.get("ledger_head"), str)
                        and len(board["ledger_head"]) <= 128)) \
            or not (_rate is None or (isinstance(_rate, (int, float))
                    and not isinstance(_rate, bool)
                    and _rate == _rate and 0 <= _rate <= 1)) \
            or not isinstance(_categories, list) \
            or len(_categories) > 1000 or any(
                not isinstance(row, dict)
                or not isinstance(row.get("category"), str)
                or len(row["category"]) > 128
                or any(0xD800 <= ord(c) <= 0xDFFF or ord(c) < 32
                       for c in row["category"])
                or any(isinstance(row.get(f), bool)
                       or not isinstance(row.get(f), int)
                       or not (0 <= row[f] <= 10 ** 12)
                       for f in ("passed", "budget"))
                for row in _categories):
        raise BoardSourceError(
            "board_source_corrupt", LEDGER_FILENAME,
            "refusing to render BOARD.md: unavailable")
    passed, total = board["tasks_passed"], board["tasks_total"]
    pct = passed / total * 100 if total else 0.0
    pct_str = ("%.4f" % pct).rstrip("0").rstrip(".") + "%"
    rate = board["first_attempt_pass_rate"]
    rate_str = "— (no verdicts yet)" if rate is None else f"{rate * 100:.1f}%"
    lines = [
        "# Honest Board — 10,000 Agents, Ek Cloud (GharBase)",
        "",
        f"**{passed:,} / {total:,} tasks passed ({pct_str}) · "
        f"{board['users']} users · "
        f"Revenue {format_inr(board['revenue_paise'])} · "
        f"Cost {format_inr(board['cost_paise'])}**",
        "",
        f"Running now: {board['tasks_running']} · "
        f"Rework: {board['tasks_rework']} · "
        f"Rejected: {board['tasks_rejected']} · "
        f"Blocked: {board['tasks_blocked']}",
        f"First-attempt pass rate: {rate_str}",
        f"Money: revenue {format_inr(board['revenue_paise'])} · "
        f"cost {format_inr(board['cost_paise'])} · net "
        f"{format_inr(board['net_paise'])} · users {board['users']} "
        "(all derived from `open-books.jsonl`, never typed)",
        f"Updated: {board['updated']} (IST) · Sources: `ledger.jsonl` "
        f"({board['ledger_entries']} entries, head "
        f"`{board['ledger_head'] or 'none'}`) + `open-books.jsonl` "
        f"({board['books_entries']} entries, head `{board['books_head']}`)",
        "",
        "10,000 = total specialist agent-tasks in a public ledger, run in "
        "waves under Muse as boss — not 10,000 agents at once. A task "
        "counts only after boss verification (PASS). REWORK, REJECT and "
        "BLOCKED stay visible; corrections are new entries and can move "
        "the count down. Users are evidenced real external users only "
        "(one anonymised `User #N` open-books entry each); customers are "
        "not counted as users. Zeros are shown as zeros. No income is "
        "promised.",
        "",
        "## Category progress",
        "",
        "| Category | Passed | Budget |",
        "|---|---:|---:|",
    ]
    for row in board["categories"]:
        lines.append(f"| {row['category']} | {row['passed']} "
                     f"| {row['budget']:,} |")
    if board["uncategorised_passed"]:
        lines.append("| Uncategorised (pre-tooling seed entries) | "
                     f"{board['uncategorised_passed']} | — |")
    lines += [
        "",
        "_Generated from `ledger.jsonl` + `open-books.jsonl` by "
        "`gharbase/board.py` (the same code behind `GET /api/v1/board`) "
        "— do not hand-edit. Every number above is folded from those "
        "two hash-chained files; there is no input for a typed number._",
        "",
    ]
    return "\n".join(lines)


def load_books_totals(path: str | Path) -> dict:
    """Validate an open-books file and return derived totals.

    Raises BoardSourceError if missing/corrupt. Used by
    tools/build_public.py so BOARD.md/LEDGER.md money figures come
    from the same folding as GET /api/v1/board.
    """
    entries = _read_entries(Path(path), BOOKS_FILENAME)
    totals = _fold_books(entries)
    totals["entries"] = len(entries)
    totals["head"] = entries[-1]["hash"][:12]
    return totals

# --------------------------------------------------------------------------
# Public docs: regeneration + byte-compare (Audit5 M2)
#
# The shipped BOARD.md / LEDGER.md / OPEN-BOOKS.md are written by
# tools/generate_public.py (build_public.render_board/render_ledger +
# open_books.render_open_books, escaping via chain.md_escape). The
# renderers below reproduce that generator's output byte for byte —
# including its footer wording and trailing newline — from the same
# verified fold build_board uses, so a doc can be verified by
# regeneration instead of by marker substrings. NOTE render_board_md
# above is a *different* rendering (API numbers, gharbase footer) and
# is deliberately NOT what the shipped BOARD.md contains; comparing
# against it would refuse the genuine file. If the tools generator's
# wording ever changes, these renderers must change with it — the
# regression test cross-checks them against a real generator run.
# --------------------------------------------------------------------------

PUBLIC_DOC_FILENAMES = ("BOARD.md", "LEDGER.md", "OPEN-BOOKS.md")
_PUBLIC_DOC_MAX_BYTES = 8 * 1024 * 1024

_GENERATED_NOTE = ("Generated from `ledger.jsonl` + `open-books.jsonl` by "
                   "`build_public.py` — do not hand-edit. Corrections are "
                   "new ledger/books entries, never silent edits.")

# tools/ledger.py field allowlist: the generator refuses unknown
# fields, so a doc "generated" from such a ledger cannot be genuine.
_LEDGER_ALLOWED_FIELDS = {
    "task_id", "event", "date_ist", "wave", "attempt", "boss",
    "role", "brief", "category", "artifact", "artifact_sha256",
    "source_check", "tests", "reason", "corrects", "revised_verdict",
    "seq", "entry_id", "prev_hash", "hash",
}

# Audit24 platform L4 (same table as tools/chain.py): strip the wider spoof set too --
# C0/C1 controls (incl. ANSI ESC; tab/newline/CR keep their
# existing flattening), soft hyphen, CGJ, Arabic letter
# mark, Hangul/Khmer/Mongolian fillers + inherent vowels,
# bidi/zero-width controls, variation selectors (incl.
# supplementary), tag characters, default-ignorables.
_MD_INVISIBLE = dict.fromkeys(
    [*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20),
     *range(0x7F, 0xA0),
     0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5,
     *range(0x180B, 0x1810),
     *range(0x200B, 0x2010), *range(0x202A, 0x202F),
     *range(0x2060, 0x2065), *range(0x2066, 0x2070),
     0x3164, *range(0xFE00, 0xFE10), 0xFEFF, 0xFFA0,
     # Audit26 platform L2: next format/invisible set --
     # U+2065, specials U+FFF0-FFF8, interlinear annotation
     # U+FFF9-FFFB, object replacement U+FFFC, shorthand
     # controls U+1BCA0-1BCA3, musical begin/end
     # U+1D173-1D17A + combining stem U+1D165, Egyptian
     # joiner U+13430, language tag + tag chars
     # U+E0000-E007F. Visible-width spaces (U+00A0 etc.)
     # stay: they render as space in legit Hindi/typography
     # and are not invisible format chars.
     0x2065, *range(0xFFF0, 0xFFFD),
     *range(0x1BCA0, 0x1BCA4), *range(0x1D173, 0x1D17B),
     0x1D165, 0x13430,
     # Audit27 platform L3: the remaining Unicode format
     # (Cf) chars -- Arabic/Syriac/Kaithi format marks and
     # Egyptian hieroglyph joiner/format controls. With
     # the sets above this covers every Cf codepoint in
     # the runtime Unicode data plus the tag plane
     # (U+E0000-E007F below); the test sweeps category Cf
     # whole so a Unicode-data bump cannot silently
     # reopen the class.
     *range(0x0600, 0x0606), 0x06DD, 0x070F,
     0x0890, 0x0891, 0x08E2, 0x110BD, 0x110CD,
     *range(0x13431, 0x13440),
     *range(0xE0000, 0xE0080),
     *range(0xE0100, 0xE01F0)], None)


# Audit28 platform L3: private-use (Co), unassigned/
# noncharacter (Cn) and enclosing-mark (Me) chars strip
# by Unicode category, not enumeration -- PUA icon-font
# glyphs, noncharacters invalid for XML/UTF-8 interchange
# and enclosing-mark altered glyphs cannot ride into
# generated public Markdown. Legit text is untouched:
# Hindi matra/virama/nukta/candrabindu are Mc/Mn, letters
# Lo, digits Nd -- none is Co/Cn/Me. ASCII fast path.
def _strip_md_spoof_categories(text: str) -> str:
    if text.isascii():
        return text
    return "".join(
        ch for ch in text
        if unicodedata.category(ch) not in ("Co", "Cn", "Me"))


def _md_escape(text) -> str:
    """Byte-identical copy of tools/chain.py md_escape (audit M10 +
    audit2 M9/M13): no link/image syntax, no raw HTML or entities, no
    autolinked URL, no @mention, no #ref, no emphasis or heading
    spoof, no table break, no bidi/zero-width spoofing."""
    # Fuzz round 16: absurd values (bytes/containers/huge ints)
    # render as the placeholder, never str() nonsense or a raw
    # int-digit-limit ValueError. Byte-identical with chain.py.
    if text is None:
        text = "—"
    elif isinstance(text, bool) or isinstance(text, (int, float)):
        text = str(text) if abs(text) < 10 ** 15 else "—"
    elif not isinstance(text, str):
        text = "—"
    out = _strip_md_spoof_categories(
        text.translate(_MD_INVISIBLE))
    out = out.encode("utf-8", errors="replace").decode("utf-8")
    out = out.replace("&", "&amp;")
    out = out.replace("\\", "\\\\")
    # Audit24 L4: "$" too -- $$...$$/$...$ math delimiters
    # must render literally, never as typeset math.
    for ch in ("`", "[", "]", "<", ">", "|", "*", "_", "~", "#", "@",
               "!", "(", ")", ":", "$"):
        out = out.replace(ch, "\\" + ch)
    # Audit13 L9: GitHub-flavoured Markdown autolinks a bare
    # www.<host> even with no scheme colon to escape. Escaping
    # the dot renders "www." literally and breaks the autolink;
    # done after backslash doubling so this escape survives.
    out = re.sub(r"(?i)www\.", lambda m: m.group(0)[:-1] + "\\.", out)
    # Audit25 platform L6: U+2028/U+2029 flatten like
    # newlines (mirror of tools/chain.py md_escape).
    out = out.replace("\r\n", " ").replace("\n", " ").replace("\r", " ") \
        .replace("\u2028", " ").replace("\u2029", " ")
    # Fuzz round 29: bounded like tools/chain.py md_escape (twins).
    return out[:8192]


def _check_regenerable_ledger(entries: list[dict]) -> None:
    """Refuse what the tools generator refuses (tools/ledger.py
    _validate_fields), so regeneration never produces a doc the real
    generator would not have written. Only the public-doc path is
    this strict; build_board keeps its existing acceptance."""
    for i, entry in enumerate(entries, start=1):
        where = f"{LEDGER_FILENAME} entry {i}"
        if set(entry) - _LEDGER_ALLOWED_FIELDS:
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: unknown field(s) present — the "
                           "generator allowlists fields, so no genuine "
                           "generated doc exists for this ledger")
        for opt in ("role", "brief", "artifact", "source_check",
                    "tests", "reason"):
            if entry.get(opt) is not None and \
                    not isinstance(entry[opt], str):
                raise _corrupt(LEDGER_FILENAME,
                               f"{where}: {opt} must be text or null")
        sha = entry.get("artifact_sha256")
        if sha is not None and not (isinstance(sha, str)
                                    and re.fullmatch(r"[0-9a-f]{64}", sha)):
            raise _corrupt(LEDGER_FILENAME,
                           f"{where}: artifact_sha256 must be 64 "
                           "lowercase hex or null")
        # The generator renders date_ist (never the board's `date`
        # fallback); a missing/invalid one means no genuine doc.
        _check_date(entry.get("date_ist"), LEDGER_FILENAME, where)


def _doc_board_line(counts: dict, totals: dict) -> str:
    passed, total = counts["passed"], TOTAL_TASKS
    pct = passed / total * 100 if total else 0.0
    pct_str = ("%.4f" % pct).rstrip("0").rstrip(".") + "%"
    return (f"**{passed:,} / {total:,} tasks passed ({pct_str}) · "
            f"{totals['users']} users · "
            f"Revenue {format_inr(totals['revenue_paise'])} · "
            f"Cost {format_inr(totals['cost_paise'])}**")


def _render_generated_board_md(entries: list[dict], counts: dict,
                               totals: dict) -> str:
    """tools/build_public.py render_board, byte for byte."""
    rate = counts["first_attempt_pass_rate"]
    rate_str = "— (no verdicts yet)" if rate is None else f"{rate * 100:.1f}%"
    updated = max((e["date_ist"] for e in entries), default="—")
    lines = [
        "# Honest Board — 10,000 Agents, Ek Cloud (GharBase)",
        "",
        _doc_board_line(counts, totals),
        "",
        f"Running now: {counts['running']} · "
        f"Rework: {counts['rework']} · "
        f"Rejected: {counts['rejected']} · "
        f"Blocked: {counts['blocked']}",
        f"First-attempt pass rate: {rate_str}",
        (f"Money: revenue {format_inr(totals['revenue_paise'])} · "
         f"cost {format_inr(totals['cost_paise'])} · net "
         f"{format_inr(totals['net_paise'])} · "
         f"users {totals['users']} "
         "(all derived from `open-books.jsonl`, never typed)"),
        f"Updated: {updated} (IST) · Sources: `ledger.jsonl` "
        f"({len(entries)} entries, head "
        f"`{entries[-1]['hash'][:12] if entries else 'none'}`)"
        f" + `open-books.jsonl` ({totals['entries']} entries, head "
        f"`{totals.get('head', 'none')}`)",
        "",
        "10,000 = total specialist agent-tasks in a public ledger, run in "
        "waves under Muse as boss — not 10,000 agents at once. A task "
        "counts only after boss verification (PASS). REWORK, REJECT and "
        "BLOCKED stay visible; corrections are new entries and can move "
        "the count down. Zeros are shown as zeros. No income is promised.",
        "",
        "## Category progress",
        "",
        "| Category | Passed | Budget |",
        "|---|---:|---:|",
    ]
    for category, budget in CATEGORY_BUDGETS.items():
        lines.append(f"| {_md_escape(category)} | "
                     f"{counts['category_passed'][category]} "
                     f"| {budget:,} |")
    if counts["uncategorised_passed"]:
        lines.append(f"| Uncategorised (pre-tooling seed entries) | "
                     f"{counts['uncategorised_passed']} | — |")
    lines += ["", f"_{_GENERATED_NOTE}_", ""]
    return "\n".join(lines)


def _render_generated_ledger_md(entries: list[dict], counts: dict,
                                totals: dict) -> str:
    """tools/build_public.py render_ledger, byte for byte."""
    tasks = counts["tasks_detail"]
    updated = max((e["date_ist"] for e in entries), default="—")
    lines = [
        "# Public Ledger — 10,000 Agents, Ek Cloud (GharBase)",
        "",
        f"Honest board: {_doc_board_line(counts, totals)}",
        f"Updated: {updated} (IST)",
        "",
        "Rules: a task counts only after boss verification. REWORK, REJECT "
        "and BLOCKED stay visible. Corrections are new entries, never "
        "silent edits — and a correction can move the count down.",
        "",
        "| Task | Role | Brief | Artifact | Boss verdict | Date |",
        "|---:|---|---|---|---|---|",
    ]
    for task_id in sorted(tasks):
        t = tasks[task_id]
        verdict = t["state"]
        if t["corrected_by"]:
            verdict += " †"
        lines.append(
            f"| {task_id} | {_md_escape(t['role'])} | "
            f"{_md_escape(t['brief'])} | "
            f"{_md_escape(t['artifact'])} | {verdict} | "
            f"{t['last_date'] or '—'} |")
    if not tasks:
        lines.append("| — | — | No tasks yet | — | — | — |")

    history_tasks = [tasks[i] for i in sorted(tasks)
                     if len(tasks[i]["history"]) > 1
                     or tasks[i]["corrected_by"]]
    if history_tasks:
        by_id = {e["entry_id"]: e for e in entries}
        lines += ["", "## Entry history (tasks with more than one entry)", ""]
        for task_id in sorted(tasks):
            t = tasks[task_id]
            if not (len(t["history"]) > 1 or t["corrected_by"]):
                continue
            lines.append(f"### Task {task_id} — standing state: {t['state']}")
            lines.append("")
            for entry_id in t["history"]:
                e = by_id[entry_id]
                detail = e["event"]
                if e["event"] == "CORRECTION":
                    detail += f" of {e['corrects']}"
                    if e.get("revised_verdict"):
                        detail += f" → verdict revised to {e['revised_verdict']}"
                if e.get("reason"):
                    detail += f" — {e['reason']}"
                lines.append(f"- `{entry_id}` {e['date_ist']} · attempt "
                             f"{e['attempt']} · {_md_escape(detail)}")
            lines.append("")
        lines.append("† corrected — see entry history above; the original "
                     "entries remain in `ledger.jsonl` unchanged.")
        lines.append("")
    lines += ["", f"_{_GENERATED_NOTE}_",
              f"Sources: `ledger.jsonl` ({len(entries)} entries, head "
              f"`{entries[-1]['hash'][:12] if entries else 'none'}`) + "
              f"`open-books.jsonl` ({totals['entries']} entries, head "
              f"`{totals.get('head', 'none')}`)", ""]
    return "\n".join(lines)


def _render_generated_open_books_md(entries: list[dict],
                                    totals: dict) -> str:
    """tools/open_books.py render_open_books, byte for byte."""
    lines = [
        "# Open Books — 10,000 Agents, Ek Cloud (GharBase)",
        "",
        f"**Revenue {format_inr(totals['revenue_paise'])} · "
        f"Cost {format_inr(totals['cost_paise'])} · "
        f"Net {format_inr(totals['net_paise'])} · "
        f"Users {totals['users']}**",
        "",
        "Every rupee in/out is one append-only, hash-chained entry in "
        "`open-books.jsonl`. Corrections are new entries, never silent "
        "edits. Counterparties are anonymised (Customer #N / User #N / "
        "service name) — PAN, UPI IDs, phone numbers, emails, and account "
        "numbers are scanner-blocked from ever entering. Zeros are shown "
        "as zeros. No income is promised.",
        "",
        "| Entry | Date | Type | Amount | Category | Counterparty | Note |",
        "|---|---|---|---:|---|---|---|",
    ]
    for e in entries:
        note = _md_escape(e["note"])
        if e.get("corrects"):
            note += f" (corrects {e['corrects']})"
        lines.append(
            f"| {e['entry_id']} | {e['date']} | {e['type']} | "
            f"{format_inr(e['amount_paise'])} | {e['category']} | "
            f"{_md_escape(e['counterparty'])} | {note} |")
    lines += [
        "",
        f"_Generated from `open-books.jsonl` ({len(entries)} entries, head "
        f"`{entries[-1]['hash'][:12]}`) by `open_books.py` — do not "
        "hand-edit._",
        "",
    ]
    return "\n".join(lines)


def regenerate_public_docs(
        public_dir: str | Path | None = None) -> dict[str, bytes]:
    """Regenerate BOARD/LEDGER/OPEN-BOOKS bytes from the verified
    sources in ``public_dir`` (default: shipped ``public/``).

    Raises BoardSourceError when a source is missing/corrupt, the
    anchors disagree, or the ledger is not generator-shaped — i.e.
    whenever no genuine generated doc can exist. The returned bytes
    are exactly what tools/generate_public.py writes (UTF-8, trailing
    newline included)."""
    base = Path(public_dir) if public_dir is not None else DEFAULT_PUBLIC_DIR
    ledger_entries = _read_entries(base / LEDGER_FILENAME, LEDGER_FILENAME)
    counts = _fold_ledger(ledger_entries)
    _check_regenerable_ledger(ledger_entries)
    book_entries = _read_entries(base / BOOKS_FILENAME, BOOKS_FILENAME)
    totals = _fold_books(book_entries)
    totals["entries"] = len(book_entries)
    totals["head"] = book_entries[-1]["hash"][:12]
    _check_anchor(base, ledger_entries, book_entries)
    return {
        "BOARD.md": _render_generated_board_md(
            ledger_entries, counts, totals).encode("utf-8"),
        "LEDGER.md": _render_generated_ledger_md(
            ledger_entries, counts, totals).encode("utf-8"),
        "OPEN-BOOKS.md": _render_generated_open_books_md(
            book_entries, totals).encode("utf-8"),
    }


def _read_public_doc_file(path: Path) -> bytes | None:
    """Bounded, symlink/FIFO-safe read (Audit4 M2/M3 shape, kept):
    regular non-symlink file only, opened O_NONBLOCK|O_NOFOLLOW,
    size-capped before and during the read."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if _stat.S_ISLNK(st.st_mode) or not _stat.S_ISREG(st.st_mode):
        return None
    if st.st_size > _PUBLIC_DOC_MAX_BYTES:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK
                     | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        fst = os.fstat(fd)
        if not _stat.S_ISREG(fst.st_mode) \
                or fst.st_size > _PUBLIC_DOC_MAX_BYTES:
            return None
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _PUBLIC_DOC_MAX_BYTES:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


# Audit7 L11: regeneration (fold + render all three docs) ran on
# every unauthenticated public-doc request, uncached. Cache the
# verified bytes on a CONTENT key (SHA-256 of ledger + books +
# anchors + the doc file itself), size-gated before hashing so a
# bloated source is never hashed whole. Any byte change anywhere
# changes the key and forces fresh regeneration + comparison --
# the byte-identical guarantee is unchanged.
_VERIFIED_DOC_CACHE: dict = {}
_VERIFIED_DOC_CACHE_LOCK = threading.Lock()
_ANCHOR_MAX_BYTES = 1024 * 1024

# Task 350 (load v12 finding): the content cache stopped repeat
# regeneration but not the cold-cache stampede -- N concurrent
# first requests all missed and all regenerated (25 cold BOARD.md
# requests took ~108s wall on the shared VM, all eventually 200).
# Single-flight: one thread per (dir, doc) regenerates while the
# rest wait on its lock, then re-check the cache. Waiters never
# receive the leader's bytes blindly: they loop back through the
# content-key cache check, so a source that changed mid-flight
# still forces their own fresh verification.
_FLIGHT_LOCKS: dict = {}
_FLIGHT_GUARD = threading.Lock()


class _Flight:
    """Context manager: per-key lock with refcounted cleanup."""

    def __init__(self, key):
        self._key = key
        self._lock = None

    def __enter__(self):
        with _FLIGHT_GUARD:
            entry = _FLIGHT_LOCKS.get(self._key)
            if entry is None:
                entry = [threading.Lock(), 0]
                _FLIGHT_LOCKS[self._key] = entry
            entry[1] += 1
            self._lock = entry[0]
        self._lock.acquire()
        return self

    def __exit__(self, *exc):
        self._lock.release()
        with _FLIGHT_GUARD:
            entry = _FLIGHT_LOCKS.get(self._key)
            if entry is not None:
                entry[1] -= 1
                if entry[1] <= 0:
                    del _FLIGHT_LOCKS[self._key]
        return False


# Task 350: build_board had no cache at all -- every unauthenticated
# /board request re-folded both chains. Same content-key discipline
# as the verified docs (sources only, no doc file in the key).
_BOARD_CACHE: dict = {}


def _content_key(base: Path, filename: str | None):
    """Content hash key for the verified-doc/board caches, or None
    when a source is missing/oversized/symlinked (caller then runs
    the uncached path, which refuses honestly). ``filename=None``
    keys on the sources alone (build_board)."""
    specs = [(LEDGER_FILENAME, _MAX_SOURCE_BYTES),
             (BOOKS_FILENAME, _MAX_SOURCE_BYTES),
             (ANCHOR_FILENAME, _ANCHOR_MAX_BYTES)]
    if filename is not None:
        specs.append((filename, _PUBLIC_DOC_MAX_BYTES))
    parts = []
    for name, cap in specs:
        path = base / name
        try:
            st = os.lstat(path)
        except OSError:
            if name == ANCHOR_FILENAME:
                parts.append((name, None))
                continue
            return None
        if _stat.S_ISLNK(st.st_mode) or not _stat.S_ISREG(st.st_mode) \
                or st.st_size > cap:
            return None
        digest = hashlib.sha256()
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK
                         | getattr(os, "O_NOFOLLOW", 0))
            try:
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    digest.update(chunk)
            finally:
                os.close(fd)
        except OSError:
            return None
        parts.append((name, digest.hexdigest()))
    return (str(base), filename, tuple(parts))


def _clear_verified_doc_cache() -> None:
    with _VERIFIED_DOC_CACHE_LOCK:
        _VERIFIED_DOC_CACHE.clear()
        _BOARD_CACHE.clear()


def verified_public_doc(public_dir: str | Path | None,
                        filename: str) -> bytes | None:
    """Doc bytes to serve, or None to refuse (Audit5 M2).

    ``filename`` must be one of PUBLIC_DOC_FILENAMES (fixed allowlist;
    no user-supplied path ever reaches the filesystem). The file is
    served only when it is byte-identical to a fresh regeneration
    from the hash-chain-verified ledger/open-books (anchors checked
    too). A hand-edited count, an appended fake line, a stale doc, a
    missing trailing newline, a corrupt source, a symlink/FIFO or an
    oversized file all return None — the HTTP layer turns that into
    its existing 503 ``public_doc_unavailable``. Marker substrings
    appearing in the file prove nothing and are not consulted.
    Never raises for missing/corrupt/tampered inputs.

    Audit7 L11: verified bytes are cached on the content key above;
    Audit7 L6: RecursionError from a deeply nested source is a
    refusal, not a 500."""
    if not isinstance(filename, str) \
            or filename not in PUBLIC_DOC_FILENAMES:
        return None
    # Fuzz round 23: an absurd public_dir (int/bytes/object/
    # surrogate) raised TypeError/UnicodeEncodeError despite the
    # never-raises contract above. Refuse, like any tampered input.
    if public_dir is None:
        base = DEFAULT_PUBLIC_DIR
    elif isinstance(public_dir, (str, Path)):
        try:
            str(public_dir).encode("utf-8")
        except UnicodeEncodeError:
            return None
        if len(str(public_dir)) > 4096:
            return None
        base = Path(public_dir)
    else:
        return None
    # Task 326: read the doc file FIRST. A symlink/FIFO/oversized/
    # missing doc is refused by lstat alone, without paying the
    # full ledger fold + regeneration -- refusal latency must not
    # grow with ledger size (the old order made the FIFO timing
    # test flake as entries accumulated). Served bytes are still
    # required to be byte-identical to a fresh regeneration below.
    data = _read_public_doc_file(base / filename)
    if data is None:
        return None
    key = _content_key(base, filename)
    if key is not None:
        with _VERIFIED_DOC_CACHE_LOCK:
            cached = _VERIFIED_DOC_CACHE.get(key)
        if cached is not None:
            return cached
    # Task 350 single-flight: concurrent cold misses for the same
    # (dir, doc) queue here; only the leader regenerates. Waiters
    # re-read the doc + content key after acquiring, so bytes that
    # changed while they waited are verified fresh, never inherited.
    with _Flight((str(base), filename)):
        data = _read_public_doc_file(base / filename)
        if data is None:
            return None
        key = _content_key(base, filename)
        if key is not None:
            with _VERIFIED_DOC_CACHE_LOCK:
                cached = _VERIFIED_DOC_CACHE.get(key)
            if cached is not None:
                return cached
        try:
            regenerated = regenerate_public_docs(base)
        except (BoardSourceError, OSError, KeyError, TypeError,
                ValueError, RecursionError):
            return None
        if data != regenerated[filename]:
            return None
        if key is not None:
            with _VERIFIED_DOC_CACHE_LOCK:
                # One entry per (dir, doc): a changed source
                # replaces the old verified bytes, never
                # accumulates. The same regeneration also verified
                # the sibling docs: cache each whose on-disk bytes
                # match, so a cold BOARD+LEDGER burst folds once.
                for name in PUBLIC_DOC_FILENAMES:
                    sibling = (data if name == filename else
                               _read_public_doc_file(base / name))
                    if sibling is None or sibling != regenerated[name]:
                        continue
                    skey = (key if name == filename
                            else _content_key(base, name))
                    if skey is None:
                        continue
                    for old in [k for k in _VERIFIED_DOC_CACHE
                                if k[0] == skey[0] and k[1] == skey[1]]:
                        del _VERIFIED_DOC_CACHE[old]
                    _VERIFIED_DOC_CACHE[skey] = sibling
        return data
