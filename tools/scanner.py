"""Secret / PII pattern scanner for GharBase public files.

Stdlib only. Blocks (exit 1) on likely credentials or personal data so they
never reach the public ledger/repo. Findings are reported REDACTED: the full
matched value is never printed, logged, or stored.

Honest limit: pattern scanning catches known shapes, not every secret.
It is one gate among several (boss review, .gitignore, no secrets in repo),
never proof that a file is clean.

Usage:
    python3 scanner.py [--no-exemptions] <file-or-dir> [more paths...]
    python3 scanner.py --help
    # exit 0 = clean, 1 = findings, 2 = usage/IO error

Hash false positives (Tasks 43 + 48, merged Task 49): a bare digit run
inside a pure-hex token of a standard hash length (32/40/56/64/96/128
chars; a SHA-256 hash, which the ledger is full of) is not a phone
number or a payment card. The digit-shape checks (india-mobile,
payment-card-number) skip such matches only then (Audit8 platform L1:
an arbitrary >=32-char hex padding around a mobile no longer exempts
it), so a standalone number -- spaced, dashed, or bare -- still blocks.

Exemptions (Task 26, audit H3 + M1 — narrowed, fail-closed):
  * `scan-allow:` exempts ONE named pattern on ONE line, only for matches
    before the marker, and only with a recorded reason of >= 3 words:
        <example shape>  scan-allow: openai-style-key documented fake example
    The old form (`scan-allow: <reason>`, whole line skipped) no longer
    exempts anything. Other patterns on the same line, and any match after
    the marker, still block. Two markers on a line exempt nothing.
  * File scans honour the marker only in docs/test files (.md/.txt/.rst,
    test_*.py, *_test.py, anything under tests/); production code, JSON and
    JSONL can never exempt themselves. `--no-exemptions` disables it
    everywhere (launch-gate mode).
  * Ledger entries are scanned per-field with exemptions DISABLED
    (ledger.py `_scan_entry`): text inside an entry can never exempt the
    entry, or any field of it.
  * The fixture allowlist below is exact-value only and applies solely to
    email-address / india-mobile / credential-assignment /
    credential-code-assignment (Audit18 L5, one exact fake code). It can never
    hide a real key shape (private-key, AWS/GitHub/OpenAI/... tokens, JWT,
    bearer, connection strings, cards, PAN/Aadhaar/UPI, high-entropy):
    `_is_allowlisted` returns False for every other pattern by construction.

Comment-split secrets (Audit12 platform L1): a key split by a comment
(``sk-live-.../*x*/...``) evaded every per-line pattern and the
quote/newline squashed re-scan. The joined re-scan therefore also runs
on comment-stripped variants (block comments ``/* */``, ``<!-- -->``,
``(* *)``, ``{- -}``, ``--[[ ]]`` under both first-close and nested
readings, plus ``//`` / ``#`` line comments in token-adjacent or
quoted-concatenation position). Stripping only ADDS variants; the
original text is always scanned as-is, so a secret inside a comment
still blocks and nothing is weakened. ``;`` / ``%`` line comments and
triple-quoted strings are deliberately not stripped: they are
statement terminators / format markers / string delimiters in ordinary
code, and removing them to end-of-line would manufacture joins across
unrelated lines. An unterminated block comment is left in place (in
real code it comments out the rest of the file).

Encoded/header shapes (Audit13 platform L1): the private-key pattern
covers the real PGP header (``BEGIN PGP PRIVATE KEY BLOCK``) and
``BEGIN ENCRYPTED PRIVATE KEY``; age secret keys
(``AGE-SECRET-KEY-1`` + 58 bech32 chars) are a named shape; octal
string escapes (``\\163k-...``) and quoted-printable bytes
(``=73=6B-...``) decode in normalisation like hex/unicode escapes;
and base32 (plain or grouped/wrapped, standard A-Z2-7 alphabet)
joins base64/hex in the encoded re-scan. Trade-offs, recorded:
base32hex (0-9A-V alphabet) is not decoded, and a lowercase/digit-free
base32 token is skipped by the prose gate (standard base32 is
uppercase; a digit-free lowercase token is indistinguishable from
prose words without decoding every word in the repo).

Quoted-key assignments (Audit14 platform M3): JSON/dict quoted
keys, Go ``:=``, PHP ``=>`` and XML element text join the
credential-assignment pattern (mirrored in gharbase/board.py).
Trade-offs, recorded at the pattern: quoted-key requires a quoted
value, lowercase prefixed quoted keys are not an arm (i18n and
login-fixture false positives; Audit16 L6 added the bare
lowercase-prefixed assignment arm and passphrase as a core name
instead), and this repo's own exact fixture values are
allowlisted above.
"""

from __future__ import annotations

import base64
import bisect
from collections import Counter
import binascii
import codecs
import hashlib
import html
import html.entities
import itertools
import math
import os
import posixpath
import re
import stat as _stat
import sys
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote as _unquote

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


# Emails on these exact domains are project test/demo fixtures and always
# allowed. example.in is the fixture domain used across wave2 tests (audit
# M1: 39 of 42 findings); it is allowed by exact domain only — subdomains,
# lookalikes (fakeexample.in) and suffix tricks (example.in.evil.com) still
# block. Trade-off, recorded: a real mailbox @example.in would be missed;
    # fixtures must use this domain, real addresses must never be written here.
ALLOWED_EMAIL_DOMAINS = ("example.invalid", "example.com", "example.org",
                         "example.net", "example.in")
# Reserved TLDs (RFC 2606/6761): cannot be real, deliverable addresses.
_RESERVED_EMAIL_SUFFIXES = (".invalid", ".example", ".test", ".localhost")

# Exact-value fixture allowlist (audit M1). Narrow by design:
#   - only the patterns below are allowlistable, ever;
#   - only the exact values listed, each with its recorded reason;
#   - adding a value here is a boss-reviewed code change, not a data edit.
# Key/token shapes are NOT allowlistable: no entry here can hide one.
_FIXTURE_ALLOWLIST: dict[str, dict[str, str]] = {
    # Audit18 platform L5: the SDK MFA-login fixtures all use
    # this exact fake code; any other code value still blocks,
    # and board.py (no allowlist) blocks it in a ledger entry.
    "credential-code-assignment": {
        "123456": "fixture",  # sdk MFA login fixtures
    },
    "india-mobile": {
        "9876543210": "common-password deny-list entry, wave2/task11-auth/auth.py",
        "9000000001": "fake customer phone fixture, wave2/task12-db-api tests",
        # Demo seed phones shipped in wave3 templates (labelled demo data).
        **{n: "demo seed phone, wave3/task22-templates seed.json"
           for n in ("9000000002", "9000000011", "9000000012", "9000000013",
                     "9000000021", "9000000022", "9000000031", "9000000032")},
    },
    "credential-assignment": {
        # Matched on the quoted value, exactly. Reason strings
        # stay under 8 chars so an allowlist key ending in a
        # credential name cannot itself match the pattern
        # (Audit14 M3 quoted-key arm); the file each fixture
        # lives in is the comment on its line.
        "do-not-ship": "fixture",  # wave2/task16-backup tests
        "lamba-password": "fixture",  # sdk/js test login fixture
        # Audit14 platform M3: the quoted-key arm flags this
        # repo's own test/load/i18n fixture payloads (114 hits,
        # 44 exact values). Exact-value only, like the entries
        # above: a real secret with any other value still blocks,
        # and board.py (no allowlist) still blocks these in a
        # ledger entry.
        '123456789:AA': "fixture",  # tests/test_audit8_platform_task277.py
        'Ab3dEf6h': "fixture",  # tests/test_audit7_platform_lows_task260.py
        'Authorization: Bearer ': "fixture",  # tools/tests/test_scanner.py
        'FAKE-TEST-EXTRA': "fixture",  # tests/test_audit6_platform_task229.py
        'Fake-Pass-12345': "fixture",  # tools/load-v10/load_v10.py (+10 more files)
        'FakeMember!Load7x9q': "fixture",  # tools/load-v7/load_v7.py
        'GalatChai!9999x': "fixture",  # tests/test_wiring_task33.py
        'HIDDEN-VALUE': "fixture",  # docs/audits/AUDIT2.md
        'Kesar-Baadal-77!Mango': "fixture",  # tests/test_file_preview_task94.py
        'Kitaab-Mohalla-7391-Chai': "fixture",  # tests/test_audit3_branch_task126.py (+2 more files)
        'Lambi-Chaabi-56!x': "fixture",  # tests/test_old_laptop_task56.py
        'Nakli-Mazboot-Chabi-9876': "fixture",  # tests/test_audit7_data_task252.py
        'Neela-Baadal-77-Khargosh': "fixture",  # tests/test_webhooks_task117.py
        'Neem-Paani-88!Chai': "fixture",  # tests/test_file_preview_task94.py
        'Password': "fixture",  # gharbase/dashboard/app.js
        'Peela-Suraj-42-Billi': "fixture",  # tests/test_webhooks_task117.py
        'Tr7!kQ9mzW2xLp8s': "fixture",  # tests/test_audit7_platform_task253.py
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa': "fixture",  # tools/fuzz_harness.py
        'abc123-example': "fixture",  # tools/fuzz_harness.py
        'abcdefghij1': "fixture",  # tests/test_audit_blockers.py
        'demo-secret': "fixture",  # tests/test_audit5_backup_task205.py (+1 more files)
        'dusra-lamba-passphrase-' '43': "fixture",  # tests/test_audit_blockers.py
        'fake-key': "fixture",  # sdk/php/tests/gharbase_test.php
        'fake-tok': "fixture",  # sdk/php/tests/gharbase_test.php
        'fuzz-secret-' 'abcdefgh-12345678': "fixture",  # tests/test_fuzz_round5_task317.py (+1 more files)
        'galat-000-x': "fixture",  # tests/test_totp_mfa_task92.py
        'galat-pass': "fixture",  # tests/test_backup_ui.py
        'not-a-real-secret-' 'value-1234567890': "fixture",  # tools/fuzz_harness.py
        'galat-password-' '123': "fixture",  # tests/qa_dashboard_http.py (+10 more files)
        'galat-password-' '12345': "fixture",  # tests/qa_dashboard_http.py
        'galat-token': "fixture",  # tests/test_integration.py (+1 more files)
        'hunter2-example': "fixture",  # tools/fuzz_harness.py
        'hunter2-secret': "fixture",  # tests/test_audit_log.py
        'lamba-gupt-shabd-987': "fixture",  # tests/test_upload_stream_task53.py
        'majboot-kunji-9876!': "fixture",  # tests/test_platform_fixes_task76.py
        'member-pw-364-x': "fixture",  # tests/test_audit11_lows_task364.py
        'nc_live_abcdefgh12345678': "fixture",  # tests/test_audit_log.py
        'never-show-me': "fixture",  # tests/test_audit_log.py
        'qa-encrypted-password-' '66': "fixture",  # tests/qa_dashboard_http.py
        'sahi-password': "fixture",  # sdk/python/tests/test_sdk.py
        'shh-value': "fixture",  # sdk/python/tests/test_sdk.py
        'stale-token': "fixture",  # sdk/dart/test/gharbase_test.dart (+1 more files)
        'tok; evil=1': "fixture",  # sdk/dart/test/gharbase_test.dart (+1 more files)
        'wrong-password-' '123': "fixture",  # tests/test_audit7_auth_task251.py
        'wrong-token': "fixture",  # tests/test_audit12_auth_task381.py
        # Audit16 platform L6: the bare lowercase-prefixed arm
        # flags this repo's own csrf_token:/signing_secret:
        # fixture assignments. Exact-value only,
        # like the entries above; board.py still blocks these
        # values in a ledger entry.
        'challenge-xyz': "fixture",  # sdk/js/test/gharbase.test.js
        'csrf-mfa': "fixture",  # sdk/js/test/gharbase.test.js
        'whsec-new': "fixture",  # sdk/js/test/gharbase.test.js
        'whsec-once': "fixture",  # sdk/js/test/gharbase.test.js
    },
}
_ALLOWLISTABLE_PATTERNS = frozenset(_FIXTURE_ALLOWLIST) | {"email-address"}

_ALLOW_MARKER = "scan-allow:"
# scan-allow: <pattern-name> <reason, at least 3 words>
_ALLOW_RE = re.compile(r"scan-allow:\s*([a-z][a-z0-9-]*)\s+(\S+(?:\s+\S+){2,})")


@dataclass(frozen=True)
class Finding:
    pattern: str
    source: str
    line_no: int
    redacted: str  # first <=4 chars + "***" + length; never the full value

    def __str__(self) -> str:
        return f"{self.source}:{self.line_no}: [{self.pattern}] {self.redacted}"


def _redact(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("redact needs text")
    head = value[:4] if len(value) > 8 else ""
    return f"{head}***({len(value)} chars)"


# (name, regex). Order matters only for reporting; all patterns run.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # Audit13 L1: the real PGP header ends "PRIVATE KEY BLOCK" (the
    # old pattern could never match it) and PKCS#8 encrypted keys
    # read "BEGIN ENCRYPTED PRIVATE KEY".
    ("private-key-block",
     re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED"
                r"|SSH2 ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----|\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}\b|\$6\$(?:rounds(?:=|P)\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43,86}\b|\bxprv[1-9A-HJ-NP-Za-km-z]{100,}\b|\$argon2(?:id|i|d)\$v=\d+\$[^\s$]{1,32}\$[A-Za-z0-9+/=_-]{8,}\$[A-Za-z0-9+/=_-]{8,}|\$5\$(?:rounds(?:=|P)\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}|\$1\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{10,}|\$y\$[^\s$]{1,16}\$[^\s$]{1,64}\$[./A-Za-z0-9]{10,}|\$7\$[^\s$]{1,64}\$[./A-Za-z0-9]{10,}|\$apr1\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{10,}|\bpbkdf2_(?:sha256|sha1|sha512)\$\d+\$[^\s$]{1,64}\$[A-Za-z0-9+/=_-]{10,}")),
    # Audit13 L1: age (filippo.io/age) secret identity: fixed
    # prefix + 58 bech32 chars (74 total). The public recipient
    # form (age1...) is not a secret and is not flagged.
    ("age-secret-key",
     re.compile(r"(?i)\bAGE-SECRET-KEY-1"
                r"[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}\b")),
    # Audit20 platform L1: ABIA/ACCA are AWS access-key id
    # prefixes too; GOCSPX- is the Google OAuth client secret
    # (board had no entropy arm to catch it); Shopify shpss_/
    # shpca_ join shpat_; Square sq0csp- joins sq0atp-. All
    # widen existing entries -- no index shift. Mirror board.
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[0-9A-Z]{16}\b|\bamzn\.mws\.[A-Za-z0-9_\-]{16,}\b")),
    ("github-token",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
                r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("openai-style-key",
     re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("anthropic-style-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b|\bGOCSPX-[A-Za-z0-9_\-]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}\b")),
    # Audit16 platform M3: own shapes (api_keys.py format is
    # "recognisable by secret scanners" yet neither scanner nor
    # board knew it; webhooks.py whsec_ likewise). Exact formats:
    # gb_live_/gb_test_<16 hex lookup>.<secret, token_urlsafe(32)
    # = 43 chars, parser accepts 32+>; whsec_<urlsafe-b64 body,
    # 43 chars for the generated 32-byte secret, 22 = the 16-byte
    # minimum webhooks.py accepts>. Mirror in gharbase/board.py
    # -- keep patterns identical, prefilters at same position.
    ("gharbase-api-key",
     re.compile(r"\bgb_(?:live|test)_[0-9a-f]{16}\.[A-Za-z0-9_\-]{32,}")),
    ("gharbase-webhook-secret",
     re.compile(r"\bwhsec_[A-Za-z0-9_\-]{22,}")),
    # Audit8 M7: shapes this project plausibly meets (Razorpay
    # for dukaan payments, registry tokens for SDK publishing,
    # GitLab/SendGrid/Telegram/Twilio).
    ("razorpay-key", re.compile(r"\brzp_(?:live|test)_[A-Za-z0-9]{14,}\b")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b|\bglsa_[A-Za-z0-9_\-]{16,}\b")),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36,}\b")),
    ("pypi-token", re.compile(r"\bpypi-[A-Za-z0-9_\-]{50,}\b" r"|\b[A-Za-z0-9_\-]{24,28}+\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}+\b" r"|\bmfa\.[A-Za-z0-9_\-]{60,}+\b")),
    ("sendgrid-key", re.compile(
        r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b|\bxkeysib-[A-Za-z0-9_\-]{32,}\b|\bkey-[0-9a-f]{32}\b")),
    ("telegram-bot-token", re.compile(
        r"(?<!\d)\d{5,12}:(?:AA[A-Za-z0-9_\-]{20,}|[A-Za-z0-9_\-]{30,}+)\b|(?i:api\.telegram\.org/bot\d{5,12}:[A-Za-z0-9_\-]+)")),
    ("twilio-api-key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    # Audit14 L5: current provider shapes that passed bare.
    # Lengths are the providers' realistic token bodies (HF 34
    # alnum, DigitalOcean 64 hex, Shopify 32 hex, Groq ~52
    # alnum, xAI 48+ alnum, Supabase 40 hex) with a little
    # slack below, so short lookalike identifiers stay clean:
    # the underscore/dash in each prefix already breaks
    # ordinary snake_case names out of the alnum/hex run.
    ("huggingface-token",
     re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("digitalocean-token",
     re.compile(r"\bdo[opr]_v1_[0-9a-fA-F]{40,}\b")),
    ("shopify-token",
     re.compile(r"\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{24,}\b")),
    ("groq-key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b")),
    ("xai-key", re.compile(r"\bxai-[A-Za-z0-9]{40,}\b")),
    ("supabase-token",
     re.compile(r"\bsbp_[0-9a-fA-F]{32,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
                       r"\.[A-Za-z0-9_\-]{10,}\b")),
    ("bearer-token",
     re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-\.]{20,}|(?<![\w-])-p(?=[A-Za-z0-9_\-+=]{0,128}?\d)(?=[A-Za-z0-9_\-+=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])|(?i:\b(?:mysql|mariadb|mysqldump|mysqladmin)\b(?:\s+-\S+){0,8}?\s+-p(?!(?:required|mandatory|missing|invalid|expired|empty|present|configured|enabled|disabled)\b)(?:[A-Za-z]{8,}(?![A-Za-z])|\d{8,}(?!\d)|[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(])))")),
    # Audit15 platform L2: YAML block scalar under a credential
    # key (value on the indented next line; the scanner's
    # newline-joined variant keeps the indent as the separator,
    # the board mirror matches the raw newline), Basic-auth
    # header (Bearer was covered, Basic was not), Airtable PAT
    # and Square access token shapes. Mirror in gharbase/board.py
    # -- keep patterns identical, prefilters at same position.
    ("yaml-block-scalar-secret",
     re.compile(r"(?i)\b(?:[a-z0-9]{1,32}[_-]){0,8}(?:api[_-]?key|secret[_-]?key|client[_-]?secret|secret|password|passwd|pwd|pass[_-]?phrase|(?:access|auth|refresh|session)[_-]?token|token|auth[_-]?key|access[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key|(?:encryption|master|license|licence|signing|recovery)[_-]?key|recovery[_-]?code|magic[_-]?link|mnemonic|seed[_-]?phrase|verification[_-]?code|reset[_-]?code|otp[_-]?code|totp[_-]?(?:code|secret)|webhook[_-]?url|signed[_-]?url|hmac|service[_-]?ticket|(?:key|auth)[_-]?blob|bank[_-]?account|passport[_-]?number|vpa|virtual[_-]?payment[_-]?address|account[_-]?no|acct[_-]?(?:number|no)|aadhar|gst[_-]?no|mobile[_-]?(?:no|number)|phone[_-]?(?:no|number)|contact[_-]?(?:number|no)|whatsapp[_-]?(?:number|no)|email[_-]?id|mail[_-]?id|(?:residential|permanent|current|home)[_-]?address|coordinates|lat[_-]?long|serial[_-]?(?:number|no)|nonce[_-]?value|(?:bank|account|wallet)[_-]?balance|security[_-]?q|maiden[_-]?name|pet[_-]?name|first[_-]?school|(?:wifi[_-]?)?psk|xprv|chain[_-]?code|entropy|encryption[_-]?material|iccid|msisdn|national[_-]?id|cif[_-]?number|loan[_-]?account|policy[_-]?number|vehicle[_-]?number|chassis[_-]?number|epf[_-]?number|uan[_-]?number|esic[_-]?number|micr[_-]?code|dl[_-]?no|ration[_-]?no|sim[_-]?number|bluetooth[_-]?address|ip[_-]?address|tax[_-]?number|(?:account|address|phone|email)[_-]?value)\b['\"]?\s*[:\uff1a]\s*[|>](?:[+-][0-9]?|[0-9][+-]?)?(?:[ \t]+#[^\r\n]*)?(?:\r?\n[ \t]+|[ \t]+)(?=[^\s]*\d)(?=[^\s]*[A-Za-z])[^\s]{8,}|(?i:\b(?:[a-z0-9]{1,32}[_-]){0,4}(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret|otp|totp|psk|session[_-]?id|aadhaar[_-]?(?:number|no)?|passport[_-]?(?:no|number)|dl[_-]?(?:number|no)|voter[_-]?id|epic[_-]?(?:number|no|id)|date[_-]?of[_-]?birth|latitude|longitude|mac[_-]?address|gstin|ssn|routing[_-]?number|decryption[_-]?key|consumer[_-]?key|client[_-]?key|merchant[_-]?salt|salt[_-]?key|password[_-]?hash|security[_-]?answer|(?:office|billing|street|postal|mailing|shipping|delivery)[_-]?address|(?:seed|recovery|backup)[_-]?words|backup[_-]?phrase|mpin)\b['\"]?\s*[:\uff1a]\s*[|>](?:[+-][0-9]?|[0-9][+-]?)?(?:[ \t]+#[^\r\n]*)?(?:\r?\n[ \t]+|[ \t]+)(?:(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))")),
    ("basic-auth-credential",
     re.compile(r"(?i)\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])")),
    ("airtable-token",
     re.compile(r"\bpat[A-Za-z0-9]{14,20}\.[0-9a-fA-F]{64}\b|\bpat-[A-Za-z0-9]{32,}\b")),
    ("square-token",
     re.compile(r"\bsq0(?:atp|csp)-[A-Za-z0-9_-]{22,}\b")),
    # Audit16 platform L6: more provider shapes that passed
    # bare (Resend, Mailchimp, Docker Hub PAT, HashiCorp Vault,
    # Azure connection-string AccountKey/SharedAccessKey).
    # Lengths are the providers' realistic token bodies with a
    # little slack below. Mirror in gharbase/board.py -- keep
    # patterns identical, prefilters at the same position.
    # Trade-off: Vault's legacy "s.<24>" service-token form is
    # not an arm (indistinguishable from prose abbreviations);
    # current hvs./hvb./hvr. forms are.
    ("resend-key", re.compile(r"\bre_[A-Za-z0-9]{24,}\b")),
    ("mailchimp-key",
     re.compile(r"\b[0-9a-f]{32}-us\d{1,2}\b")),
    ("docker-token",
     re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{20,}\b")),
    ("vault-token",
     re.compile(r"\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{20,}\b")),
    ("azure-connection-string-key",
     re.compile(r"(?i)\b(?:AccountKey|SharedAccessKey)\s*=\s*"
                r"[A-Za-z0-9+/]{40,}={0,2}")),
    # Audit13 platform M2: env-style names carry prefix/suffix
    # segments (MY_PASSWORD=..., DATABASE_PASSWORD=...,
    # APP_API_KEY=..., SECRET_KEY=...); \b alone missed all of
    # those (_ is a word character). The widened arm is ALL-CAPS
    # with no spaces around '=' -- the .env shape -- so code
    # fixtures (ADMIN_PASSWORD = "fake...", server_secret=...)
    # stay clean; the bare-name arm is unchanged.
    # Audit14 platform M3: quoted keys (JSON/dict) put a quote
    # between name and colon, Go uses :=, PHP arrays use =>, and
    # XML carries the value as element text -- all evaded the
    # bare/env arms. Quoted-key arm requires a quoted value (a
    # dict value that is a bare identifier is a code reference,
    # not a literal secret); :=/=> likewise quoted-only (arrow
    # functions / getenv stay clean); XML value must be spaceless
    # (placeholder prose stays clean). ALL-CAPS quoted keys catch
    # env-style names in JSON. Lowercase prefixed quoted keys are
    # deliberately not an arm: i18n label dicts and login-payload
    # fixtures made it 272 findings on this tree (recorded
    # trade-off, like the Audit13 env arm, pinned Audit14);
    # exact core names (client_secret, secret_key, access_token,
    # camelCase forms) are caught.
    # Audit16 platform L6: passphrase joins the core names, and
    # a bare lowercase-prefixed assignment arm (db_password,
    # signing_secret, my_api_key -- (?-i:...) so ALL-CAPS code
    # fixtures stay clean) closes the unquoted form the quoted
    # trade-off left open. The separator must be spaced
    # (``name = value`` / ``name: value``): the unspaced
    # env/kwarg form (my_password="...", server_secret="...")
    # keeps the Audit13 documented trade-off, pinned there. Exact fixture values the widened arms
    # flag in this repo's own tests are in the fixture allowlist
    # above.
    # Audit20 platform L1: webhook_url / signed_url / hmac /
    # service_ticket / key_blob / auth_blob / bank_account /
    # passport_number join the core names in every arm (bare,
    # quoted, env, XML, lowercase-prefixed, YAML block scalar
    # above) -- low-entropy values under those names passed
    # both scanner and board clean.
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
    # Mirror in gharbase/board.py -- keep patterns identical.
    ("credential-assignment",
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
               r"|(?<![\w-])--(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)(?:=|\s+)(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|(?<![\w-])-p\s+(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|(?<![\w-])(?:--user|-u)(?:=|\s+)[^\s:'\"]{1,64}:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|[?&](?:code|auth[_-]?code|authorization[_-]?code)=(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])|\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:'''[^']{8,}'''|\"\"\"[^\"]{8,}\"\"\")|\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*[:=]\s*&[A-Za-z0-9_-]{1,64}\s+(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*\$?\{\s*(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))\s*\}|\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|otp|totp|psk)(?:\s+(?:hai|tha|thi|\u0939\u0948)\s*[:=]?\s*|\s+)(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(]))|\b(?:mera|meri|apna|apni|uska|uski|tumhara|tumhari)\s+(?:otp|totp|pin|password|passwd|token|secret|psk)(?:\s+(?:hai|tha|thi|\u0939\u0948))?\s*[:=]?\s*(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])))|\b(?:otp|totp|pin)\s+(?:hai|\u0939\u0948)\s*[:=]?\s*\d{4,8}\b|(?:\u092a\u093e\u0938\u0935\u0930\u094d\u0921|\u0913\u091f\u0940\u092a\u0940|\u092a\u093f\u0928|\u091f\u094b\u0915\u0928|\u0938\u0940\u0915\u094d\u0930\u0947\u091f|\u0938\u093f\u0915\u094d\u0930\u0947\u091f)(?:\s+(?:\u0939\u0948|hai))?\s*[:=]?\s*(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+=]{0,1024}?\d)(?=[A-Za-z0-9_\-+=]{0,1024}?[A-Za-z])[A-Za-z0-9_\-+=]{8,}(?![\w(])))|(?i:\b(?:[a-z0-9]{1,32}[_-]){0,4}(?:aadhaar[_-]?(?:number|no)?|passport[_-]?(?:no|number)|dl[_-]?(?:number|no)|voter[_-]?id|epic[_-]?(?:number|no|id)|date[_-]?of[_-]?birth|latitude|longitude|mac[_-]?address|gstin|ssn|routing[_-]?number|decryption[_-]?key|consumer[_-]?key|client[_-]?key|merchant[_-]?salt|salt[_-]?key|password[_-]?hash|security[_-]?answer|(?:office|billing|street|postal|mailing|shipping|delivery)[_-]?address|(?:seed|recovery|backup)[_-]?words|backup[_-]?phrase|mpin)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:!!str\s+)?(?:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))|(?i:\b(?!(?:partition|primary|sort|foreign)[_-]key\b)(?:[a-z0-9]{1,32}[_-]){0,4}(?:auth|session[_-]?id|session|signature|key|sid)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:(?:['\"](?:[A-Za-z]{16,}|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,})['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))))|(?i:\b(?!(?:partition|primary|sort|foreign)[_-])(?:[a-z0-9]{1,32}[_-]){1,4}(?:key|salt|hash)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?![\"']?[0-9a-fA-F]{32,}[\"']?(?![0-9a-fA-F]))(?:(?:['\"](?:[A-Za-z]{16,}|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,})['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))))|(?-i:\b(?!(?:Partition|Primary|Sort|Foreign)Key\b)[A-Za-z][a-z0-9]*(?:[A-Z][a-z0-9]*)*(?:Key|Salt|Hash)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?![\"']?[0-9a-fA-F]{32,}[\"']?(?![0-9a-fA-F]))(?:(?:['\"](?:[A-Za-z]{16,}|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,})['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))))|(?-i:\b[A-Za-z][a-z0-9]*(?:AadhaarNumber|PassportNo|DlNumber|VoterId|EpicNumber|DateOfBirth|MacAddress|RoutingNumber|DecryptionKey|ConsumerKey|ClientKey|MerchantSalt|SaltKey|PasswordHash|SecurityAnswer|OfficeAddress|BillingAddress|StreetAddress|Mpin|Latitude|Longitude|Gstin|Ssn)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:!!str\s+)?(?:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))|(?i:\b(?:[a-z0-9]{1,32}[_-]){0,4}(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret|otp|totp|psk)\b['\"`]?\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(])))|(?i:[?&#;](?:auth|session|sid|key|signature|secret|token|password|api[_-]?key|access[_-]?token|session[_-]?id|code|otp|pin|cvv|mpin)=(?:(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}|[A-Za-z]{16,}|\d{8,})(?![\w]))|(?i:(?:\*\*|__|`{1,3})(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret|otp|totp|psk|session[_-]?id|aadhaar[_-]?(?:number|no)?|passport[_-]?(?:no|number)|dl[_-]?(?:number|no)|voter[_-]?id|epic[_-]?(?:number|no|id)|date[_-]?of[_-]?birth|latitude|longitude|mac[_-]?address|gstin|ssn|routing[_-]?number|decryption[_-]?key|consumer[_-]?key|client[_-]?key|merchant[_-]?salt|salt[_-]?key|password[_-]?hash|security[_-]?answer|(?:office|billing|street|postal|mailing|shipping|delivery)[_-]?address|(?:seed|recovery|backup)[_-]?words|backup[_-]?phrase|mpin|sid|auth|session|signature|key)(?:\s*[:=]\s*(?:\*\*|__|`{1,3})|(?:\*\*|__|`{1,3})\s*[:=]\s*)(?:\*\*|__|`{1,3})?\s*(?:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))|(?i:\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|client[_-]?secret|otp|totp|psk|session[_-]?id|aadhaar[_-]?(?:number|no)?|passport[_-]?(?:no|number)|dl[_-]?(?:number|no)|voter[_-]?id|epic[_-]?(?:number|no|id)|date[_-]?of[_-]?birth|latitude|longitude|mac[_-]?address|gstin|ssn|routing[_-]?number|decryption[_-]?key|consumer[_-]?key|client[_-]?key|merchant[_-]?salt|salt[_-]?key|password[_-]?hash|security[_-]?answer|(?:office|billing|street|postal|mailing|shipping|delivery)[_-]?address|(?:seed|recovery|backup)[_-]?words|backup[_-]?phrase|mpin|sid|auth|session|signature|key)\b\s*[:=]\s*(?:\*\*|__|`{1,3})(?:(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))|(?:[A-Za-z]{16,}(?![A-Za-z(])|[A-Za-z]{4,}(?:-[A-Za-z]{4,}){2,}(?![A-Za-z(-])|\d{8,}(?!\d)|(?:\d{4}-){1,3}\d{4}(?!\d)|(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?\d)(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[A-Za-z])(?=[A-Za-z0-9!@#^*~:.?$_\-+/=]{0,128}?[!@#^*~:.?])[A-Za-z0-9!@#^*~:.?$_\-+/=]{8,}(?![\w(]))|(?:-?\d{1,3}\.\d{4,}(?!\d)|\d{3}-\d{2}-\d{4}(?!\d)|\d{4}-\d{2}-\d{2}(?!\d)|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))))|(?i:<input\b[^>]{0,128}?\b(?:name|id|type)\s*=\s*['\"]?(?:[a-z0-9_-]{0,32}?(?:password|passwd|pwd|secret|token|otp|pin|mpin|cvv|api[_-]?key|session[_-]?id|auth))['\"]?[^>]{0,128}?\bvalue\s*=\s*['\"][^'\"]{4,}['\"])|(?i:<input\b[^>]{0,128}?\bvalue\s*=\s*['\"][^'\"]{4,}['\"][^>]{0,128}?\b(?:name|id|type)\s*=\s*['\"]?(?:[a-z0-9_-]{0,32}?(?:password|passwd|pwd|secret|token|otp|pin|mpin|cvv|api[_-]?key|session[_-]?id|auth))['\"]?)|(?i:\b(?:(?:mera|meri|apna|apni|uska|uski|tumhara|tumhari)\s+)?(?:password|passwd|pwd|secret|token|otp|totp|pin|mpin|psk)\s+(?:(?:ye|yah|yeh)\s+)?(?:hai|tha|thi)\s*[:=]?\s*(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))))|(?i:\b(?:password|passwd|pwd|secret|token|otp|totp|pin|mpin|psk)\s+(?:batao|bataiye|bata\s+do|dedo|de\s+do)\s*[:=]?\s*(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(]))))|(?i:\b(?:seed|recovery|backup)[_-]?words\b\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*(?:[A-Za-z0-9]{2,} ){1,23}[A-Za-z0-9]{2,})|(?:\u09aa\u09be\u09b8\u0993(?:\u09df|\u09af\u09bc)\u09be\u09b0\u09cd\u09a1|\u0b95\u0b9f\u0bb5\u0bc1\u0b9a\u0bcd\u0b9a\u0bca\u0bb2\u0bcd|\u0aaa\u0abe\u0ab8\u0ab5\u0ab0\u0acd\u0aa1|\u0a2a\u0a3e\u0a38\u0a35\u0a30\u0a21|\u0caa\u0cbe\u0cb8\u0ccd\u0cb5\u0cb0\u0ccd\u0ca1\u0ccd|\u0d2a\u0d3e\u0d38\u0d4d\u0d35\u0d47\u0d21\u0d4d|\u067e\u0627\u0633\s?\u0648\u0631\u0688|\u0c2a\u0c3e\u0c38\u0c4d\u0c35\u0c30\u0c4d\u0c21\u0c4d|\u0b2a\u0b3e\u0b38\u0b71\u0b3e\u0b30\u0b4d\u0b21)\s*(?:[:=]\s*)?(?:\d{4,8}\b|(?:['\"][^'\"]{8,}['\"]|(?=[A-Za-z0-9_\-+/=]{0,128}?\d)(?=[A-Za-z0-9_\-+/=]{0,128}?[A-Za-z])[A-Za-z0-9_\-+/=]{8,}(?![\w(])))")),
    # Labelled hex secret (audit2 M13): a bare 64-hex string is usually a
    # hash and stays exempt, but hex assigned to a credential name is a key.
    ("labelled-hex-secret",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|token|auth[_-]?key|"
                r"access[_-]?key|private[_-]?key|signing[_-]?key|(?:encryption|master|license|licence|recovery)[_-]?key)\b"
                r"\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*['\"]?[0-9a-f]{32,}['\"]?"
                r"|(?-i:\b[A-Z0-9_-]{0,64}?(?:API[_-]?KEY|SECRET|TOKEN|"
                r"AUTH[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|"
                r"SIGNING[_-]?KEY|(?:ENCRYPTION|MASTER|LICENSE|LICENCE|RECOVERY)[_-]?KEY)(?:[_-][A-Z0-9]+)*(?:=>|->|:=|==|::|[:=\uff1a\uff1d]))"
                r"['\"]?[0-9a-f]{32,}['\"]?")),
    ("connection-string-password",
     re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s:@]{4,}@")),
    # Indian PII shapes (privacy line, wave1/task04-transparency.md §8)
    # PAN: lowercase and group-spaced forms are still PANs (audit2 M13).
    ("india-pan", re.compile(r"\b[A-Za-z]{5}[\s\-]?[0-9]{4}[\s\-]?[A-Za-z]\b")),
    # Aadhaar: spaced, dashed, or bare 12 digits (bare run inside a long
    # hex hash is exempted by _inside_hex_token, like mobiles/cards).
    ("india-aadhaar", re.compile(
        r"(?<!\d)[2-9][0-9]{3}[ \-]?[0-9]{4}[ \-]?[0-9]{4}(?!\d)")),
    # Mobile: bare, +91, and grouped (98 7654 3210 / 98765 43210 / …).
    ("india-mobile", re.compile(
        r"(?<!\d)(?:\+91[\s\-]?|0)?(?:[6-9][0-9]{9}"
        r"|[6-9][0-9][\s\-\.][0-9]{4}[\s\-\.][0-9]{4}"
        r"|[6-9][0-9]{4}[\s\-][0-9]{5}"
        r"|[6-9][0-9]{3}[\s\-][0-9]{3}[\s\-][0-9]{3})(?!\d)")),
    # UPI: any name-at-word handle with no dot-TLD, not only known bank
    # suffixes (an unknown bank suffix is still a UPI id). Real emails are caught
    # by the email pattern; @mentions have no local part and don't match.
    ("upi-id", re.compile(r"(?<![A-Za-z0-9._\-/])[A-Za-z0-9.\-_]{2,}@[A-Za-z]{2,}\b"
                          r"(?!\.[A-Za-z])")),
    # Audit18 platform L5: current provider shapes + webhook
    # URLs that passed bare, and short credential-code
    # assignments (the core-name arms above require 8+ chars, so
    # a quoted 6-digit otp/verification code slipped). Mirrored
    # in board.py at the same index, prefilters inserted at the
    # same position (board fixture-shape indexes moved +10).
    # Lengths are realistic token bodies with slack below.
    ("linear-api-key",
     re.compile(r"\blin_api_[A-Za-z0-9]{32,}\b")),
    ("notion-token",
     re.compile(r"\bntn_[A-Za-z0-9]{40,}\b"
                r"|\bsecret_[A-Za-z0-9]{40,}\b")),
    ("figma-token",
     re.compile(r"\bfigd_[A-Za-z0-9_\-]{32,}\b")),
    ("postman-api-key",
     re.compile(r"\bPMAK-[A-Za-z0-9]{20,}-[A-Za-z0-9]{30,}\b")),
    ("slack-app-token",
     re.compile(r"\bxapp-[A-Za-z0-9\-]{20,}\b")),
    ("slack-webhook-url",
     re.compile(r"https://hooks\.slack\.com/services/"
                r"T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}\b" r"|https://hooks\.zapier\.com/hooks/catch/\d+/[A-Za-z0-9_\-]{8,}\b" r"|https://maker\.ifttt\.com/trigger/[^\s\"\'<>]+?/with/key/[A-Za-z0-9_\-]{8,}\b|https://outlook\.(?:office|office365)\.com/webhook/[^\s\"'<>]+/IncomingWebhook/[^\s\"'<>]+")),
    ("discord-webhook-url",
     re.compile(r"https://(?:canary\.|ptb\.)?discord(?:app)?"
                r"\.com/api/webhooks/\d{17,20}/"
                r"[A-Za-z0-9_\-]{50,}\b" r"|\b[A-Za-z0-9_\-]{24,28}+\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}+\b" r"|\bmfa\.[A-Za-z0-9_\-]{60,}+\b")),
    ("gitlab-runner-token",
     re.compile(r"\b(?:glrt|gldt)-[A-Za-z0-9_\-]{20,}\b")),
    ("credential-code-assignment",
     re.compile(r"(?i)\b(?:verification|reset|otp|totp|"
                r"authenticator|confirmation|security|login|"
                r"access|backup|invite|one[_-]?time|mfa|2fa)"
                r"[_-]?code\b['\"`]?(?:\s*(?:=>|->|:=|==|::|[:=\uff1a\uff1d])\s*|\s+(?:is|was)\s+)"
                r"(?:['\"]\d{4,10}['\"]|\d{4,10}\b"
                r"|['\"][A-Za-z0-9]{6,}['\"])|(?i:\b(?:[a-z0-9]{1,32}[_-]){0,4}(?:otp|totp|pin|mpin|cvv2?|upi[_-]?pin)\b['\"`]?\s*(?:(?:=>|->|:=|==|::|[=\uff1d])\s*(?:['\"]\d{3,8}['\"]|\d{3,8}\b)|[:\uff1a]\s*(?:['\"]\d{3,8}['\"]|\d{6,8}\b)))|(?-i:\b[A-Za-z][a-z0-9]*(?:Otp|Pin|Mpin|Cvv)\b['\"`]?\s*(?:(?:=>|->|:=|==|::|[=\uff1d])\s*(?:['\"]\d{3,8}['\"]|\d{3,8}\b)|[:\uff1a]\s*(?:['\"]\d{3,8}['\"]|\d{6,8}\b)))")),
    # Cookie/Set-Cookie header carrying a session value. Not a
    # core assignment name: session_cookie: "gb_session" (the
    # cookie NAME in SDK code) is not a credential. Value floor
    # 16 keeps short fixture values clean; a real session id is
    # far longer (recorded trade-off).
    ("cookie-header",
     re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*"
                r"[A-Za-z0-9_-]+=[A-Za-z0-9._~+/=-]{16,}"
                r"|['\"](?:set-)?cookie['\"]\s*:\s*['\"]"
                r"[A-Za-z0-9_-]+=[A-Za-z0-9._~+/=-]{16,}")),    # Audit19 platform L1: next provider/presigned shapes that
    # passed bare (Perplexity, Replicate, Supabase secret key --
    # sb_publishable_ is public by design and stays clean --
    # Google OAuth, Meta EAA, Databricks, Heroku, AWS/GCP
    # presigned-URL signature + session token, Azure SAS sig=).
    # Credential-assignment cores above also gained
    # encryption/master/license/signing/recovery *_key,
    # recovery_code, magic_link and aws_secret_access_key.
    # Mirrored in board.py at the same index, prefilters
    # inserted at the same position (board fixture-shape
    # indexes moved +9). Lengths are realistic token bodies
    # with slack below.
    ("perplexity-key",
     re.compile(r"\bpplx-[A-Za-z0-9]{32,}\b")),
    ("replicate-token",
     re.compile(r"\br8_[A-Za-z0-9]{30,}\b")),
    ("supabase-secret-key",
     re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{20,}\b|\bATATT3xFfGF0[A-Za-z0-9_-]{20,}|\bnfp_(?=[A-Za-z0-9_-]{0,64}?\d)(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])[A-Za-z0-9_-]{20,}|\bFlyV1\s+fo1_[A-Za-z0-9_-]{20,}|\bfo1_[A-Za-z0-9_-]{24,}|\bddo_(?=[A-Za-z0-9_-]{0,64}?\d)(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])[A-Za-z0-9_-]{20,}|\bcfsk_(?:ma_)?(?:prod|test)_[A-Za-z0-9_-]{16,}|\btr_(?:prod|dev)_(?=[A-Za-z0-9_-]{0,64}?\d)(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])[A-Za-z0-9_-]{16,}|\bsignkey-(?:prod|dev|test)-[A-Za-z0-9_-]{16,}|\bfw_(?=[A-Za-z0-9_-]{0,64}?\d)(?=[A-Za-z0-9_-]{0,64}?[A-Za-z])[A-Za-z0-9_-]{20,}|\bAAAA[A-Za-z0-9_-]{6,}:[A-Za-z0-9_-]*APA91b[A-Za-z0-9_-]{20,}")),
    ("google-oauth-token",
     re.compile(r"\bya29\.[A-Za-z0-9_\-]{20,}\b|\b1//0[A-Za-z0-9_\-]{20,}\b|\baccess_token\$(?:production|sandbox)\$[A-Za-z0-9_\-]{8,}\$[A-Za-z0-9_\-]{8,}\b")),
    ("meta-access-token",
     re.compile(r"\bEAA[A-Za-z0-9]{50,}\b|\bIGQVJ[A-Za-z0-9_\-]{30,}\b")),
    ("databricks-token",
     re.compile(r"\bdapi[0-9a-fA-F]{32}\b")),
    ("heroku-api-key",
     re.compile(r"\bHRKU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
    ("presigned-url-signature",
     re.compile(r"(?i)\b(?:X-Amz-Signature|X-Goog-Signature)=[0-9a-f]{32,}\b|\bX-Amz-Security-Token=[A-Za-z0-9%+/=_\-]{40,}")),
    ("azure-sas-signature",
     re.compile(r"[?&]sig=(?:[A-Za-z0-9+/]|%[0-9A-Fa-f]{2}){24,}(?:%3[dD]|=)?")),
    # Audit21 platform L2: next provider shapes that passed
    # bare (Cerebras, Tavily, Firecrawl, LangSmith, Voyage,
    # Jina, Apify, Pinecone, Sentry, PostHog, CFPAT,
    # PlanetScale, Render, Neon). Lengths are realistic token
    # bodies with slack below, so short lookalike identifiers
    # (csk-123, fc-2024, pa-12345678) stay clean; npg_ bodies
    # are short by design, hence the lower floor. Mirrored in
    # board.py at the same index, prefilters inserted at the
    # same position (board email/digit indexes moved +14).
    ("cerebras-key",
     re.compile(r"\bcsk-[A-Za-z0-9]{32,}\b")),
    ("tavily-key",
     re.compile(r"\btvly-(?:dev-)?[A-Za-z0-9]{24,}\b")),
    ("firecrawl-key",
     re.compile(r"\bfc-[A-Za-z0-9]{24,}\b")),
    ("langsmith-token",
     re.compile(r"\blsv2_(?:pt|sk)_[A-Za-z0-9_\-]{32,}\b")),
    ("voyage-key",
     re.compile(r"\bpa-[A-Za-z0-9]{24,}\b")),
    ("jina-key",
     re.compile(r"\bjina_[A-Za-z0-9_\-]{32,}\b")),
    ("apify-token",
     re.compile(r"\bapify_api_[A-Za-z0-9]{24,}\b")),
    ("pinecone-key",
     re.compile(r"\bpcsk_[A-Za-z0-9_\-]{24,}\b")),
    ("sentry-token",
     re.compile(r"\bsntrys_[A-Za-z0-9_\-]{32,}\b")),
    ("posthog-key",
     re.compile(r"\bphx_[A-Za-z0-9_\-]{32,}\b")),
    ("cfpat-token",
     re.compile(r"\bCFPAT-[A-Za-z0-9_\-]{24,}\b")),
    ("planetscale-token",
     re.compile(r"\bpscale_(?:tkn|pw)_[A-Za-z0-9_\-]{24,}\b")),
    ("render-token",
     re.compile(r"\brnd_[A-Za-z0-9]{24,}\b")),
    ("neon-token",
     re.compile(r"\bnpg_[A-Za-z0-9]{12,}\b")),
]


# Audit24 platform M2: necessary-condition prefilters parallel
# to _PATTERNS (mirror of board._SHAPE_PREFILTERS, parts lowered
# and checked against the lowered text; a pattern whose parts are
# all absent cannot match, so skipping it on long lines/variants
# changes no verdict -- it only stops the credential/yaml regexes
# backtracking over kilobytes of repeated non-credential text).
_PATTERN_PREFILTERS = [
    ('private key', '$2', '$6$', 'xprv', '$argon2', '$5$', '$1$',
     '$y$', '$7$', '$apr1$', 'pbkdf2_'),
    ('age-secret-key-1',),
    ('akia', 'asia', 'abia', 'acca', 'agpa', 'aida', 'aipa', 'anpa', 'anva', 'apka', 'aroa', 'asca', 'amzn.mws.'),
    ('ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_'),
    ('sk-',),
    ('sk-ant-',),
    ('aiza', 'gocspx-'),
    ('xox',),
    ('k_live_',),
    ('gb_live_', 'gb_test_'),
    ('whsec_',),
    ('rzp_',),
    ('glpat-', 'glsa_'),
    ('npm_',),
    ('pypi-',),
    ('sg.', 'xkeysib-', 'key-'),
    ('0', '1', '2', '3', '4', '5', '6', '7', '8', '9'),
    ('sk',),
    ('hf_',),
    ('_v1_',),
    ('shp',),
    ('gsk_',),
    ('xai-',),
    ('sbp_',),
    ('eyj',),
    ('bearer', '-p', 'mysql', 'mariadb', 'mysqldump',
     'mysqladmin'),
    ('api', 'secret', 'client', 'password', 'passwd', 'pwd', 'pass', 'token', 'auth', 'access', 'private', 'mnemonic', 'seed', 'verification', 'reset', 'otp', 'totp', 'encryption', 'master', 'license', 'licence', 'recovery', 'magic', 'signing', 'webhook', 'signed', 'hmac', 'ticket', 'blob', 'bank', 'passport', 'vpa', 'virtual', 'account', 'acct', 'aadhar', 'gst', 'mobile', 'phone', 'contact', 'whatsapp', 'email', 'mail', 'address', 'coordinates', 'lat_long', 'lat-long', 'latlong', 'serial', 'nonce', 'balance', 'security', 'maiden', 'pet_name', 'pet-name', 'petname', 'first_school', 'first-school', 'firstschool', 'psk', 'xprv', 'chain', 'entropy', 'encryption', 'iccid', 'msisdn', 'national', 'cif', 'loan', 'policy', 'vehicle', 'chassis', 'epf', 'uan', 'esic', 'micr', 'dl_no', 'dl-no', 'ration', 'sim_number', 'sim-number', 'bluetooth', 'ip_address', 'ip-address', 'tax_number', 'tax-number', 'account_value', 'address_value', 'phone_value', 'email_value', '-p ', '-p\t', '-u ', '-u\t', '-u=', '--user', 'code=', 'mera', 'meri', '\u092a\u093e\u0938\u0935\u0930\u094d\u0921', '\u0913\u091f\u0940\u092a\u0940', '\u092a\u093f\u0928', '\u091f\u094b\u0915\u0928', '\u0938\u0940\u0915\u094d\u0930\u0947\u091f', '\u0938\u093f\u0915\u094d\u0930\u0947\u091f', 'dlno', 'simnumber', 'taxnumber', 'dlnumber', 'dl_number', 'dl-number', ' pin', 'pin ', 'pin=', 'pin:', 'pin =', 'pin :', '"pin"', "'pin'", 'mpin', 'cvv', 'backup words', 'backupwords', 'backup_words', 'backup-words', 'session_id', 'session-id', 'sessionid', 'session=', 'session:', 'session =', 'session :', '"session"', "'session'", '?session', '&session', 'signature=', 'signature:', 'signature =', 'signature :', '"signature"', 'auth=', 'auth:', 'auth =', 'auth :', '"auth"', "'auth'", '?auth', '&auth', 'sid=', 'sid:', 'sid =', 'sid :', '"sid"', "'sid'", '?sid', '&sid', ';sid', '?key=', '&key=', ';key=', '#key=', 'aadhaar', 'voter_id', 'voterid', 'epic_number', 'epicnumber', 'epic_no', 'date_of_birth', 'dateofbirth', 'latitude', 'longitude', 'mac_address', 'macaddress', 'gstin', 'ssn', 'routing_number', 'routingnumber', 'decryption', 'consumer', 'merchant', '_salt', 'salt_', 'salt=', 'salt:', '_hash', '-hash', 'hash=', 'hash:', 'office_address', 'officeaddress', 'billing_address', 'billingaddress', 'street_address', 'streetaddress', 'mysql', 'mariadb', '-p', 'batao', 'পাসওয়ার্ড', 'கடவுச்சொல்', 'પાસવર્ડ', 'ਪਾਸਵਰਡ', 'ಪಾಸ್ವರ್ಡ್', 'പാസ്വേഡ്', 'پاس ورڈ', 'పాస్వర్డ్', 'ପାସୱାର୍ଡ'),
    ('basic',),
    ('pat',),
    ('sq0',),
    ('re_',),
    ('-us',),
    ('dckr_pat_',),
    ('hvs.', 'hvb.', 'hvr.'),
    ('accountkey', 'sharedaccesskey'),
    ('api', 'secret', 'client', 'password', 'passwd', 'pwd', 'pass', 'token', 'auth', 'access', 'private', 'mnemonic', 'seed', 'verification', 'reset', 'otp', 'totp', 'encryption', 'master', 'license', 'licence', 'recovery', 'magic', 'signing', 'webhook', 'signed', 'hmac', 'ticket', 'blob', 'bank', 'passport', 'vpa', 'virtual', 'account', 'acct', 'aadhar', 'gst', 'mobile', 'phone', 'contact', 'whatsapp', 'email', 'mail', 'address', 'coordinates', 'lat_long', 'lat-long', 'latlong', 'serial', 'nonce', 'balance', 'security', 'maiden', 'pet_name', 'pet-name', 'petname', 'first_school', 'first-school', 'firstschool', 'psk', 'xprv', 'chain', 'entropy', 'encryption', 'iccid', 'msisdn', 'national', 'cif', 'loan', 'policy', 'vehicle', 'chassis', 'epf', 'uan', 'esic', 'micr', 'dl_no', 'dl-no', 'ration', 'sim_number', 'sim-number', 'bluetooth', 'ip_address', 'ip-address', 'tax_number', 'tax-number', 'account_value', 'address_value', 'phone_value', 'email_value', '-p ', '-p\t', '-u ', '-u\t', '-u=', '--user', 'code=', 'mera', 'meri', '\u092a\u093e\u0938\u0935\u0930\u094d\u0921', '\u0913\u091f\u0940\u092a\u0940', '\u092a\u093f\u0928', '\u091f\u094b\u0915\u0928', '\u0938\u0940\u0915\u094d\u0930\u0947\u091f', '\u0938\u093f\u0915\u094d\u0930\u0947\u091f', 'dlno', 'simnumber', 'taxnumber', 'dlnumber', 'dl_number', 'dl-number', ' pin', 'pin ', 'pin=', 'pin:', 'pin =', 'pin :', '"pin"', "'pin'", 'mpin', 'cvv', 'backup words', 'backupwords', 'backup_words', 'backup-words', 'session_id', 'session-id', 'sessionid', 'session=', 'session:', 'session =', 'session :', '"session"', "'session'", '?session', '&session', 'signature=', 'signature:', 'signature =', 'signature :', '"signature"', 'auth=', 'auth:', 'auth =', 'auth :', '"auth"', "'auth'", '?auth', '&auth', 'sid=', 'sid:', 'sid =', 'sid :', '"sid"', "'sid'", '?sid', '&sid', ';sid', '?key=', '&key=', ';key=', '#key=', 'aadhaar', 'voter_id', 'voterid', 'epic_number', 'epicnumber', 'epic_no', 'date_of_birth', 'dateofbirth', 'latitude', 'longitude', 'mac_address', 'macaddress', 'gstin', 'ssn', 'routing_number', 'routingnumber', 'decryption', 'consumer', 'merchant', '_salt', 'salt_', 'salt=', 'salt:', '_hash', '-hash', 'hash=', 'hash:', 'office_address', 'officeaddress', 'billing_address', 'billingaddress', 'street_address', 'streetaddress', 'mysql', 'mariadb', '-p', 'batao', 'পাসওয়ার্ড', 'கடவுச்சொல்', 'પાસવર્ડ', 'ਪਾਸਵਰਡ', 'ಪಾಸ್ವರ್ಡ್', 'പാസ്വേഡ്', 'پاس ورڈ', 'పాస్వర్డ్', 'ପାସୱାର୍ଡ'),
    ('api', 'secret', 'token', 'auth', 'access', 'private', 'signing', 'encryption', 'master', 'license', 'licence', 'recovery'),
    ('://',),
    ('0', '1', '2', '3', '4', '5', '6', '7', '8', '9'),
    ('0', '1', '2', '3', '4', '5', '6', '7', '8', '9'),
    ('0', '1', '2', '3', '4', '5', '6', '7', '8', '9'),
    ('@',),
    ('lin_api_',),
    ('ntn_', 'secret_'),
    ('figd_',),
    ('pmak-',),
    ('xapp-',),
    ('hooks.slack.com', 'hooks.zapier.com', 'maker.ifttt.com', 'outlook.'),
    ('.',),
    ('glrt-', 'gldt-'),
    ('code', 'otp', 'totp', 'pin', 'mpin', 'cvv'),
    ('cookie',),
    ('pplx-',),
    ('r8_',),
    ('sb_secret_', 'atatt3xffgf0', 'nfp_', 'flyv1', 'fo1_',
     'ddo_', 'cfsk_', 'tr_prod_', 'tr_dev_', 'signkey-', 'fw_',
     'apa91b'),
    ('ya29.', 'access_token$', '1//0'),
    ('eaa', 'igqvj'),
    ('dapi',),
    ('hrku-',),
    ('x-amz-', 'x-goog-'),
    ('sig=',),
    ('csk-',),
    ('tvly-',),
    ('fc-',),
    ('lsv2_pt_', 'lsv2_sk_'),
    ('pa-',),
    ('jina_',),
    ('apify_api_',),
    ('pcsk_',),
    ('sntrys_',),
    ('phx_',),
    ('cfpat-',),
    ('pscale_tkn_', 'pscale_pw_'),
    ('rnd_',),
    ('npg_',),
]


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
    _name26, _rx26 = _PATTERNS[_index26]
    _PATTERNS[_index26] = (
        _name26, re.compile(_rx26.pattern + "|" + _extra26,
                            _rx26.flags))
_AUDIT26_TRIGGERS = {
    0: ('$scrypt', 'scrypt:', 'pbkdf2:', '{ssha', '{sha}', 'yprv', 'zprv', 'tprv', 'vprv', 'aqaaaa', '0x', 'md5', '*', '5', 'k', 'l'),
    25: ('--access', '--api', '--auth', '--bearer', '--client', '--code', '--connection', '--cookie', '--credential', '--credentials', '--cvv', '--database', '--dsn', '--encryption', '--id', '--key', '--master', '--mfa', '--mnemonic', '--mpin', '--otp', '--pass', '--passcode', '--passphrase', '--passwd', '--password', '--pin', '--private', '--psk', '--pwd', '--refresh', '--secret', '--seed', '--session', '--signature', '--signing', '--token', '--totp', '--webhook', 'auth-user', 'auth_user', 'authuser', 'ldapsearch', 'snmpwalk'),
    26: ('!!binary', '-auth', '-value', '2fa', '_auth', '_value', 'aadhaar', 'abha', 'account', 'activation_code', 'addr', 'address', 'address2', 'admin', 'admission', 'admit', 'advertising', 'alternate', 'amqp', 'android', 'annual', 'answer', 'api-key', 'api_key', 'apikey', 'assertion', 'asswor', 'assword', 'atm', 'authenticator', 'authkey', 'authorization', 'available', 'awsaccesskeyid', 'ayushman', 'backup', 'bare', 'bearer', 'beneficiary', 'bic', 'billing', 'biometric', 'birth', 'bitcoin', 'blood', 'bluetooth', 'callback', 'card', 'caste', 'cert', 'certificate', 'chassis', 'checksum', 'cheque', 'cibil', 'cipher', 'claim', 'client_assertion', 'closing', 'cnffjbeq', 'code_verifier', 'company', 'connection_string', 'contact', 'cookie', 'coordinates', 'correspondence', 'court', 'cred', 'credentia', 'credential', 'credentials', 'credit', 'creds', 'criminal', 'crypto', 'csrf', 'ctc', 'current', 'cvv', 'database_url', 'db', 'debit', 'decryption', 'dek', 'delivery', 'demand', 'der', 'device', 'device_code', 'diagnosis', 'digest', 'disability', 'disciplinary', 'dna', 'dob', 'driving', 'drowssap', 'dsn', 'ecret', 'email', 'emergency', 'emi', 'employee', 'encryption', 'engine', 'enrollment', 'entropy', 'epic', 'esi', 'ethereum', 'exact', 'expires=', 'expiry', 'face', 'father', 'fax', 'fingerprint', 'fir', 'flat', 'frperg', 'ftp', 'gaid', 'gbxra', 'gcp', 'geo', 'gift', 'github', 'googleaccessid', 'gps', 'green', 'gst', 'guardian', 'hall', 'hardware', 'health', 'hint', 'hiv', 'hmac', 'holder', 'home', 'house', 'iban', 'iccid', 'idfa', 'ifsc', 'imei', 'imsi', 'income', 'initialization', 'insurance', 'invite', 'ip', 'ipsec', 'ipv4', 'ipv6', 'iris', 'iv', 'kek', 'key', 'key-pair-id', 'keyfile', 'keystore', 'kyc', 'landline', 'latitude', 'latlong', 'live', 'loan', 'location', 'login', 'longitude', 'magic_link', 'maiden', 'mail', 'mailing', 'marital', 'marksheet', 'master', 'medical', 'mfa', 'micr', 'mobile', 'mongo', 'monthly', 'mother', 'mpin', 'msisdn', 'native', 'nekot', 'net', 'next', 'nominee', 'nonce', 'ntlm', 'office', 'oken', 'opening', 'otp', 'p a', 'p-a', 'p.a', 'p/a', 'p@ss', 'p_a', 'package', 'pairing_code', 'pan', 'pan=', 'passkey', 'passport', 'passw', 'passw0rd', 'password', 'passwrd', 'pasword', 'pat', 'payee', 'payment', 'pem', 'pepper', 'permanent', 'personal', 'pf', 'phone', 'phrase', 'pin', 'plaintext', 'police', 'policy', 'policy=', 'postal', 'pregnancy', 'prescription', 'preshared', 'presigned', 'primary', 'pwd', 'radius', 'ration', 'recovery', 'redeem', 'redential', 'redirect', 'redis', 'rediscli', 'reference', 'refresh', 'registered', 'registration', 'religion', 'remember', 'residence', 'retina', 'return', 'roll', 'root', 's e', 's.e', 's/e', 'salary', 'saltkey', 'saml_response', 'secondary', 'secre', 'seed', 'service', 'serviceticket', 'shared', 'shipping', 'sid', 'sig=', 'signature', 'signing', 'sim', 'smtp', 'spouse', 'ssh', 'staff', 'street', 'sugar', 'swift', 't o', 't.o', 't/o', 'tacacs', 'take', 'terces', 'ticket', 'toke', 'totp', 'uan', 'unlock', 'upi', 'user', 'user_code', 'utr', 'vault', 'vehicle', 'vin', 'virtual', 'visa', 'voice', 'voter', 'voucher', 'vpa', 'wallet', 'webauthn', 'webhook', 'words', 'work', 'x-key', 'x_key', 'xprv', 'zip', '·', '•'),
    34: ('sharedaccesssignature',),
    35: ('!!binary', '-auth', '-value', '2fa', '_auth', '_value', 'aadhaar', 'abha', 'account', 'activation_code', 'addr', 'address', 'address2', 'admin', 'admission', 'admit', 'advertising', 'alternate', 'amqp', 'android', 'annual', 'answer', 'api-key', 'api_key', 'apikey', 'assertion', 'asswor', 'assword', 'atm', 'authenticator', 'authkey', 'authorization', 'available', 'awsaccesskeyid', 'ayushman', 'backup', 'bare', 'bearer', 'beneficiary', 'bic', 'billing', 'biometric', 'birth', 'bitcoin', 'blood', 'bluetooth', 'callback', 'card', 'caste', 'cert', 'certificate', 'chassis', 'checksum', 'cheque', 'cibil', 'cipher', 'claim', 'client_assertion', 'closing', 'cnffjbeq', 'code_verifier', 'company', 'connection_string', 'contact', 'cookie', 'coordinates', 'correspondence', 'court', 'cred', 'credentia', 'credential', 'credentials', 'credit', 'creds', 'criminal', 'crypto', 'csrf', 'ctc', 'current', 'cvv', 'database_url', 'db', 'debit', 'decryption', 'dek', 'delivery', 'demand', 'der', 'device', 'device_code', 'diagnosis', 'digest', 'disability', 'disciplinary', 'dna', 'dob', 'driving', 'drowssap', 'dsn', 'ecret', 'email', 'emergency', 'emi', 'employee', 'encryption', 'engine', 'enrollment', 'entropy', 'epic', 'esi', 'ethereum', 'exact', 'expires=', 'expiry', 'face', 'father', 'fax', 'fingerprint', 'fir', 'flat', 'frperg', 'ftp', 'gaid', 'gbxra', 'gcp', 'geo', 'gift', 'github', 'googleaccessid', 'gps', 'green', 'gst', 'guardian', 'hall', 'hardware', 'health', 'hint', 'hiv', 'hmac', 'holder', 'home', 'house', 'iban', 'iccid', 'idfa', 'ifsc', 'imei', 'imsi', 'income', 'initialization', 'insurance', 'invite', 'ip', 'ipsec', 'ipv4', 'ipv6', 'iris', 'iv', 'kek', 'key', 'key-pair-id', 'keyfile', 'keystore', 'kyc', 'landline', 'latitude', 'latlong', 'live', 'loan', 'location', 'login', 'longitude', 'magic_link', 'maiden', 'mail', 'mailing', 'marital', 'marksheet', 'master', 'medical', 'mfa', 'micr', 'mobile', 'mongo', 'monthly', 'mother', 'mpin', 'msisdn', 'native', 'nekot', 'net', 'next', 'nominee', 'nonce', 'ntlm', 'office', 'oken', 'opening', 'otp', 'p a', 'p-a', 'p.a', 'p/a', 'p@ss', 'p_a', 'package', 'pairing_code', 'pan', 'pan=', 'passkey', 'passport', 'passw', 'passw0rd', 'password', 'passwrd', 'pasword', 'pat', 'payee', 'payment', 'pem', 'pepper', 'permanent', 'personal', 'pf', 'phone', 'phrase', 'pin', 'plaintext', 'police', 'policy', 'policy=', 'postal', 'pregnancy', 'prescription', 'preshared', 'presigned', 'primary', 'pwd', 'radius', 'ration', 'recovery', 'redeem', 'redential', 'redirect', 'redis', 'rediscli', 'reference', 'refresh', 'registered', 'registration', 'religion', 'remember', 'residence', 'retina', 'return', 'roll', 'root', 's e', 's.e', 's/e', 'salary', 'saltkey', 'saml_response', 'secondary', 'secre', 'seed', 'service', 'serviceticket', 'shared', 'shipping', 'sid', 'sig=', 'signature', 'signing', 'sim', 'smtp', 'spouse', 'ssh', 'staff', 'street', 'sugar', 'swift', 't o', 't.o', 't/o', 'tacacs', 'take', 'terces', 'ticket', 'toke', 'totp', 'uan', 'unlock', 'upi', 'user', 'user_code', 'utr', 'vault', 'vehicle', 'vin', 'virtual', 'visa', 'voice', 'voter', 'voucher', 'vpa', 'wallet', 'webauthn', 'webhook', 'words', 'work', 'x-key', 'x_key', 'xprv', 'zip', '·', '•'),
    54: ('sntryu_', 'nrak-', 'dp.st.', 'dp.sa.', 'dp.pt.', 'tskey-', 'ops_eyj', 'wandb_v1_', 'kgat_', 'absk', 'cfat_', 'pdl_live_apikey_', 'polar_oat_', 'hcaik_', 'sdk-', 'api-', 'secret-', 'glc_eyj', 'ak-', 'as-', 'secret-token-live-', 'xaat-', 'st.', 'sk_car_', 'sk_test_', 'rk_test_', 'glcbt-', 'glagent-', '00', '_', ':'),
    59: ('awsaccesskeyid', 'googleaccessid'),
}
for _index26, _triggers26 in _AUDIT26_TRIGGERS.items():
    _parts26 = _PATTERN_PREFILTERS[_index26] or ()
    _PATTERN_PREFILTERS[_index26] = _parts26 + tuple(
        t for t in _triggers26 if t not in _parts26)
del _index26, _extra26, _name26, _rx26, _triggers26, _parts26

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
    _name27, _rx27 = _PATTERNS[_index27]
    _PATTERNS[_index27] = (
        _name27, re.compile(_rx27.pattern + "|" + _extra27,
                            _rx27.flags))
_AUDIT27_TRIGGERS = {
    25: ('--access-key', '--secret-key', '--auth-key', '--session-key', '--bearer-token', '--jwt', '--refresh', '--otp-code', '--reset-token', '--magic-link', '--sso-token', '--oauth-token', '--signing-token', '--webhook-token', '--private-token', '--login-token', '--aadhaar', '--pan', '--passport', '--salary', '--bank-pin', '--upi-pin', '--card-cvv', '--puk-code', '--pairing-code', '--security-answer', '--wallet-seed', '--recovery-share', '--secret-share', '--database-password', '--db-password', '--redis-password', '--mongo-password', '--smtp-password', '--ftp-password', '--ssh-password', '--sudo-password', '--root-password', '--admin-password', '--wifi-password', '--hotspot-password', '--bluetooth-pin', '--screen-lock-pin', '--app-lock-pin', '--key-file', '--password', '--secret', '--token', '--api-key', '--pin', '--otp', '--cvv', '--seed', '--auth', '--key', '--session', '--cookie', '--credential', '--bearer', '--passphrase', '--private-key', '--client-secret', '--access-token', '--refresh-token'),
    35: ('aadhaar', 'abha', 'account', 'addiction', 'admin', 'alcohol', 'anon', 'app', 'assertion', 'asylum', 'atm', 'authorization', 'aws', 'ayushman', 'azure', 'backup', 'bank', 'bearer', 'bin', 'bitcoin', 'blood', 'bluetooth', 'boe', 'cacerts', 'cancer', 'card', 'challenge', 'child', 'childhood', 'chromosome', 'cin', 'claim', 'code', 'conn', 'connection', 'cookie', 'covid', 'credential', 'credentials', 'credit', 'crypto', 'csrf', 'customs', 'cvv', 'database', 'db', 'demat', 'deportation', 'device', 'dialysis', 'digilocker', 'din', 'director', 'drug', 'dsn', 'e', 'ear', 'ecg', 'eeg', 'email', 'encryption', 'epfo', 'eshram', 'esi', 'esic', 'ethereum', 'exact', 'excise', 'father', 'fertility', 'firebase', 'first', 'first6', 'folio', 'frro', 'fssai', 'ftp', 'gait', 'gcp', 'genetic', 'genome', 'guardian', 'gumasta', 'hardware', 'health', 'heartbeat', 'hepatitis', 'home', 'hotspot', 'id', 'iec', 'ike', 'import', 'insurance', 'ip', 'ipsec', 'jdbc', 'jwt', 'key', 'keystore', 'keystroke', 'kisan', 'labour', 'last4', 'ldap', 'ledger', 'life', 'lip', 'live', 'llp', 'login', 'magic', 'maiden', 'masked', 'master', 'menopause', 'mental', 'merchant', 'mfa', 'minor', 'mnemonic', 'mobile', 'mongo', 'mother', 'mparivahan', 'msme', 'mutual', 'nominee', 'nps', 'oauth', 'oci', 'odbc', 'odor', 'office', 'oidc', 'one', 'organ', 'otp', 'pairing', 'palm', 'pan', 'parent', 'parivahan', 'passkey', 'passphrase', 'passport', 'passwd', 'password', 'payment', 'payroll', 'pet', 'pf', 'photo', 'pin', 'pio', 'pkcs12', 'pkcs8', 'pm', 'pmjay', 'ppf', 'pran', 'private', 'prod', 'production', 'proxy', 'psychiatric', 'publishable', 'puk', 'radius', 'ration', 'recovery', 'redis', 'refresh', 'refugee', 'request', 'reset', 'residence', 'restricted', 'retina', 'root', 'salary', 'saml', 'sarathi', 'screen', 'secret', 'security', 'seed', 'service', 'session', 'shamir', 'shipping', 'shop', 'signin', 'signing', 'sim', 'smoking', 'sms', 'smtp', 'snmp', 'soil', 'solana', 'sperm', 'spouse', 'ssh', 'sshpass', 'ssl', 'sso', 'student', 'sudo', 'supabase', 'tacacs', 'tan', 'tb', 'test', 'therapy', 'threshold', 'ticket', 'tin', 'tls', 'token', 'tongue', 'totp', 'trade', 'trading', 'transaction', 'transplant', 'trezor', 'truststore', 'typing', 'uan', 'udyam', 'unlock', 'upi', 'user', 'vaccination', 'vat', 'vehicle', 'verification', 'verifier', 'vid', 'virtual', 'visa', 'voter', 'wallet', 'webhook', 'wifi', 'work', 'wpa', 'x509', 'parola_chiave', 'mot_de_passe', 'كلمة المرور', 'كلمة_المرور', 'ಪಾಸ್\u200cವರ್ಡ್', 'পাসওয়ার্ড', '비밀번호', 'contraseña', 'motdepasse', 'contrasena', 'கடவுச்சொல்', 'gupt_shabd', 'పాస్\u200cవర్డ్', 'పాస్వర్డ్', 'ಪಾಸ್ವರ್ಡ್', 'கடவுசசொல', 'गुप्तशब्द', 'guptshabd', 'പാസ്\u200cവേഡ്', 'passwort', 'paasword', 'পাসওযারড', 'ପାସୱାର୍ଡ', 'പാസ്വേഡ്', 'پاس ورڈ', 'પાસવર્ડ', 'पासवर्ड', 'ପାସୱାରଡ', 'गपतशबद', 'پاسورڈ', 'пароль', 'ਪਾਸਵਰਡ', 'ಪಾಸವರಡ', 'പാസവേഡ', 'पासवरड', 'пapoль', 'પાસવરડ', 'パスワード', 'పసవరడ', 'hasło', 'haslo', 'senha', 'ハスワート', 'sifre', 'şifre', '비밀번호', '密码'),
    54: ('jina_', 'phx_', 'tfp_', 'pul-', 'ddp_', 'fm1_', 'flyv1', 'pat', 'atctt', 'key-', 'organizations/', 'xai-', 'gsk_', 'sbp_', 'npm_', 'aiza', 'sg.', 'sntrys_', 'hf_', 'dckr_pat_', 'hvs.', 'hvb.', 'sk_live_', 'rk_live_', 'sk_test_', 'rk_test_', 'rzp_', 're_', 'pplx-', 'lin_api_', 'ntn_', 'figd_', 'secret_', 'xapp-', 'discord', 'pypi-', 'pa-', 'rnd_', 'pcsk_', 'exa_', 'bsa', 'prod:', 'sk', 'nrak-', '<meta', '<input', '/token/', '/password/', '/secret/', 'password', 'AIza', 'SecureString', 'Content-Disposition', 'form-data', 'requirepass', 'db.auth', 'identified', 'aws configure', 'securestring', 'ansible_vault', 'age-encryption', 'enc[', 'cdata', '](', 'xn--password', 'xn--secret', 'aws_secret'),
}
for _index27, _triggers27 in _AUDIT27_TRIGGERS.items():
    _parts27 = _PATTERN_PREFILTERS[_index27] or ()
    _PATTERN_PREFILTERS[_index27] = _parts27 + tuple(
        t for t in _triggers27 if t not in _parts27)
del _index27, _extra27, _name27, _rx27, _triggers27, _parts27

# Audit26 platform M1 (round 2): prefilter triggers for
# the prefixed-core/explicit arms merged into extras.
_PATTERN_PREFILTERS[35] = _PATTERN_PREFILTERS[35] + tuple(
    t for t in ("xsrf", "jwt", "mac", "iban", "pass.", "pass/",
                "aassword", "key", "seed", "cookie", "psk",
                "salt", "hash", "ifsc", "pan", "voter", "maiden",
                "webhook", "addr", "user")
    if t not in _PATTERN_PREFILTERS[35])
# Merge v94: Task 591 replaced the "_" / ":" triggers
# with digit/hyphen triggers; that runs this large
# pattern on every digit-bearing bulk text (the
# grouped-bulk budget shape went 2.2s -> 10.8s). The
# structural arms are 00... (own trigger), digit..._...
# (underscore) and uuid:hex (colon), so "_" / ":" are
# the exact necessary triggers; restored.
_PATTERN_PREFILTERS[54] = _PATTERN_PREFILTERS[54] + ("sk_",)

def _bigrams(text):
    """Two-char substrings of a long lowered text, or None
    for short text (Audit26 platform L6): a prefilter
    trigger whose first bigram never occurs cannot occur,
    so its substring scan is skipped -- an exact necessary
    condition, detection unchanged."""
    if text is None or len(text) < 2048:
        return None
    return {a + b for a, b in zip(text, text[1:])}


# Audit27 platform L6: second necessary-condition gates
# for the slowest patterns, whose name triggers are
# present in the near-miss shapes (NFKC password=, URL
# /token/, ?oauth_verifier=, password equal to) while no
# value shape is. credential-assignment (35) matches
# only a value carrying a digit, a quoted 8+ token, or
# the reversed-name arm (drowssap/terces/nekot, itself
# digit-or-quoted gated by its [A-Za-z0-9]{8,}= shape
# only when a digit/quote is present -- the bare
# reversed arm is kept by its trigger words below).
# yaml-block-scalar-secret (26) additionally requires
# the ": |" / ": >" block marker and a digit value.
# Gates are exact necessary conditions, differential-
# tested; disabling prefilters (parts None, the
# differential harness) disables the gates too.
_PATTERN_GATES = {
    26: re.compile(r":[ \t]*[|>]"),
    # Merge v94: Audit27 Mediums (Task 587) widened
    # credential-assignment to alpha passphrase values
    # (alpha passphrase values; backup-words prose),
    # so the Task 591 digit/quoted
    # gate is no longer exact alone; name/separator
    # adjacency (the jobs pattern-25 gate) is the other
    # necessary condition.
    35: re.compile(
        r"[0-9]|['\"][A-Za-z0-9_\-+/=]{8,}['\"]"
        r"|drowssap|terces|nekot|(?:password|passwd|pass|pwd|secret|token|api|access|auth|client|private|cookie|session|csrf|xsrf|jwt|mnemonic|seed|recovery|backup|dsn|database|connection|magic|key|code|aws|encryption|master|license|licence|signing|otp|totp|credential|service|pin|vpa|virtual|payment|address|account|acct|aadhar|aadhaar|gst|mobile|phone|contact|whatsapp|email|mail|coordinates|lat|serial|nonce|bank|wallet|balance|security|maiden|pet|first|psk|xprv|chain|entropy|iccid|msisdn|national|cif|loan|policy|vehicle|chassis|epf|uan|esic|micr|dl|ration|sim|bluetooth|tax|value|mpin|cvv|upi|passport|voter|epic|date|birth|latitude|longitude|mac|ssn|routing|decryption|consumer|merchant|salt|answer|sid|hint|question|words|bytes|header|file|path|pem|json|number|name|school|q)[a-z0-9_\- ]{0,24}\\?['\"`]?\s*(?::=|:::|===|=>|->|:=|==|::|[:=\uff1a\uff1d]|\s+(?:is|was|equals|equal\s+to|set\s+to)\s+)"),
}
_DIGIT_RE = re.compile(r"[0-9]")


# Audit28 platform L6: cheap necessary conditions before
# the gate-35 regex (mirror of jobs): digit, quote,
# reversed stem, or separator/word-separator plus a
# credential stem. Exact, differential-tested.
_GATE35_STEMS = (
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


def _gate35_may_match(lowered, bigrams) -> bool:
    if _DIGIT_RE.search(lowered) or "'" in lowered \
            or '"' in lowered or "drowssap" in lowered \
            or "terces" in lowered or "nekot" in lowered:
        return True
    stem = False
    for word in _GATE35_STEMS:
        if bigrams is not None and len(word) >= 2 \
                and word[:2] not in bigrams:
            continue
        if word in lowered:
            stem = True
            break
    if not stem:
        return False
    return any(c in lowered for c in ":=\uff1a\uff1d") \
        or _WORD_SEPARATOR_RE.search(lowered) is not None


# Audit29 platform L6: value-adjacency gate for
# credential-assignment (35) and structured/provider
# (54). URL-dense text triggered both on "pat"/"e"/"id"
# substrings plus a bare digit and paid the full
# regexes; every arm carries a separator-adjacent value
# token, a bracketed/CSV/quoted/i18n special form, a
# provider prefix glued to a token run, a structured
# marker, or a hash/uuid shape. Mirror of jobs gate.
_VALUE_ADJACENCY_GATE_RE = re.compile(
    r"(?:[:=<>]{1,3}\s*['\"\`]?\s*[a-z0-9]"
    r"[a-z0-9_\-+/=.]{2,}"
    r"|\s\d{4,}\b"
    r"|[:=]\s*&[a-z0-9]{3,}"
    r"|[:=]\s*(?:[0-9a-f]{2}[ ]){3,}"
    r"|\s(?:is|was|equals|equal\s+to|set\s+to|hai|batao)"
    r"\s+['\"\`]?\s*[a-z0-9][a-z0-9_\-+/=]{2,}"
    r"|--[a-z0-9_\-]+\s+['\"\`]?\s*[a-z0-9]"
    r"[a-z0-9_\-+/=]{2,}"
    r"|[\[({<*`'\"]|[,;|]|[^\x00-\x7f])")
_PROVIDER_GATE_RE = re.compile(
    r"(?:jina_|phx_|tfp_|pul-|ddp_|fm1_|pat|atctt|key-"
    r"|organizations/|xai-|gsk_|sbp_|npm_|aiza|sg\."
    r"|sntrys_|hf_|dckr_pat_|hv|k_live_|k_test_|rzp_"
    r"|re_|pplx-|lin_api_|lsv2_|ntn_|figd_|secret_"
    r"|xapp-|discord|pypi-|pa-|rnd_|pcsk_|exa_"
    r"|sntryu_|nrak-|tskey-|wandb_v1_|kgat_|absk|cfat_"
    r"|secret-token-live-|xaat-|sk_car_|sk_|sk_test_"
    r"|rk_test_|glcbt-|glagent-|do[opr]_v1_|bsa|prod:"
    r"|sk|nrak-|atatt|nfp_|fo1_|ddo_|cfsk_|pscale_"
    r"|tr_prod|signkey-|fw_|lsv2_sk|apa91b|argon2"
    r"|pbkdf2|apr1|\$[0-9a-z]\$"
    # Audit34 provider prefixes (gate only).
    r"|sq0idp-|shppa_|prj_live_sk_|fsq3|sgp_|alcht_"
    r"|doo1_|dg9r|agpa|aida|aipa|anpa|anva|apka"
    # Audit35 provider prefixes (gate only).
    r"|aroa|asca|dp\.sa\.|hvb\.|sqa_|squ_|ico-"
    # Audit36 provider prefixes (gate only).
    r"|github_pat_|sk-ant-|sk-lf-|r8_|ser\.|st\."
    r"|ops_ey|sk\.ey|dtn_|e2b_|fc-|tvly-|dapi"
    r"|dbtc_|sdk-|pk_"
    # Audit37 provider prefixes (gate only).
    r"|aizasy|ya29\.|hooks\.slack\.com|akia|asia"
    r"|gho_|ghs_|ghr_|glrt-|glsoat-|oy2|bkua_"
    r"|xkeysib-|pat\."
    # Audit38 provider prefixes (gate only).
    r"|pub-c-|sub-c-|glsa_|xoxe-|waka_|ck_|cs_|ghu_"
    # Audit39 provider prefixes (gate only).
    r"|pa-|jina_|fal_|eaa|ltai|akid|ocid1\.|fqogzxiv"
    r"|rf_|tfp_|sl\.|key_|bfl_"
    r")[a-z0-9_\-+/=.]{4,}"
    r"|\d{5,12}:|[a-z0-9_\-]{24,28}\.[a-z0-9_\-]{6}\."
    r"|[0-9a-f]{8,}[-_:][0-9a-z_\-:]{8,}"
    r"|(?:ma|ak)[a-z0-9]{29,}|1/[a-z0-9]{29,}"
    r"|[a-z0-9]{30,}:fx|[a-z0-9]{12,}!aq")
_STRUCTURED_MARKERS = (
    "<meta", "<input", "/token/", "/password/",
    "requirepass", "db.auth", "identified",
    "aws configure", "securestring", "ansible_vault",
    "age-encryption", "enc[", "cdata", "](",
    "content-disposition", "form-data", "aws_secret",
    "convertto", "pgpass", "netrc", "vault")
_PATTERN_GATES29 = {35: _VALUE_ADJACENCY_GATE_RE}


_GATE29_SEP_CHARS = ":=<>[,;|({<*`'\"&-"
_GATE29_WORD_SEPS = (" is ", " was ", " equals",
                     " equal to", " set to", " hai ",
                     " batao")
_LONG_RUN_RE = re.compile(r"[a-z0-9_\-+/=.]{12,}")


def _value_adjacency_may_match(lowered) -> bool:
    # Cheap exact precheck: the gate regex needs a
    # separator/special char, a word separator, or a
    # non-ASCII char; grouped-bulk lines have none.
    if lowered.isascii() and not any(
            c in lowered for c in _GATE29_SEP_CHARS) \
            and not any(w in lowered
                        for w in _GATE29_WORD_SEPS) \
            and not any(c.isdigit() for c in lowered):
        return False
    return _VALUE_ADJACENCY_GATE_RE.search(
        lowered) is not None


def _gate29_may_match(index, lowered) -> bool:
    if index == 54:
        if _value_adjacency_may_match(lowered):
            return True
        if _LONG_RUN_RE.search(lowered) and \
                _PROVIDER_GATE_RE.search(lowered):
            return True
        if not any(c in lowered for c in "/<._-") \
                and "vault" not in lowered \
                and "netrc" not in lowered \
                and "pgpass" not in lowered:
            return False
        return any(marker in lowered
                   for marker in _STRUCTURED_MARKERS)
    if index == 35:
        return _value_adjacency_may_match(lowered)
    return True


# Audit30 platform L5 gate regexes (see _pattern_may_match).
_VALUE30_STRONG = (
    r"(?:(?=[a-z0-9_\-+/=.]{0,128}?[0-9])"
    r"(?=[a-z0-9_\-+/=.]{0,128}?[a-z])"
    r"[a-z0-9_\-+/=.]{7,}|[0-9]{4,}"
    r"|[0-9]+(?:[.\-][0-9]+)+"
    r"|['\"][^'\"]{8,}['\"]"
    r"|[a-z]{2,}(?:-[a-z]{2,}){2,})")
_VALUE30 = (
    r"(?:(?=[a-z0-9_\-+/=.]{0,128}?[0-9])"
    r"(?=[a-z0-9_\-+/=.]{0,128}?[a-z])"
    r"[a-z0-9_\-+/=.]{7,}|[0-9]{4,}"
    r"|[0-9]+(?:[.\-][0-9]+)+"
    r"|['\"][^'\"]{8,}['\"]|[a-z]{8,}"
    r"|[a-z]{2,}(?:-[a-z]{2,}){2,})")
# Audit32 L5: the punctuation run after a separator
# no longer crosses , ; } ] -- quoted-JSON-next lines
# ({"lip_pattern":"abc",...}) satisfied the gate by
# reading : "ghi"}, {"lip_pattern as separator +
# punctuation + alpha value, paying the 51k-char
# pattern per line. A real assignment value follows
# its separator after at most quote/bracket noise.
# Placeholder values (password=<redacted> dense) are
# likewise not a value shape for this gate; a real
# assignment elsewhere on the line still matches.
# Audit32 L5: a bare alpha-8 value counts only beside
# a :=-class separator; beside > , ; | / etc it is the
# next word/name (password=<redacted> read >password
# as separator+alpha value). Other separators need a
# strong (digit/quoted/hyphen) value shape.
_GATE30_PLACEHOLDER = (
    r"(?!(?:redacted|placeholder|example|changeme"
    r"|your[-_ ]?(?:password|secret|token|key))"
    r"(?![a-z0-9]))")
_GATE30_SEP_VALUE_RE = re.compile(
    r"(?:(?:->|=>|[:=\uff1a\uff1d\ufe55\ufe66\u2192\u21d2"
    r"\u27f6\u21aa\u2794\u279c\u29d6\u2a75]"
    # Merge v111: [:] / {=} bracket separators
    # (password[:]value, password{=}value) need the
    # closing bracket in the post-separator filler.
    r"\s*[({\[<\"'`)>*#@$!?~^+\-_.]*[\]}]?\s*"
    r"|[:=]\s*&[a-z0-9_\-]+\s+)"
    + _GATE30_PLACEHOLDER + _VALUE30
    + r"|(?:\.{2,}|[/\[*<>`"
    r"\u2026\u2014\u2013\ua789\u02f8\u2236\u2982\u205a\u2025]"
    r"\s*[({\[<\"'`)>*#@$!?~^+\-_.]*\s*|[,;|]\s*"
    r"|\s(?:\.\.\.|\.{2,}|[|/\\@#!?~^*+\-_;."
    r"\u2026\u2014\u2013\u2212\u221d\u221e"
    r"\u2236-\u224b\u224c-\u2265\u2254-\u225f"
    r"\u2a75])\s+)"
    + _GATE30_PLACEHOLDER + _VALUE30_STRONG + r")")
_GATE30_WORD_VALUE_RE = re.compile(
    r"\s(?:hai|batao|is|was|equals|equal\s+to|set\s+to)"
    r"\s+" + _VALUE30)
_GATE30_STEM_VALUE_RE = re.compile(
    r"(?:password|passwd|pass|pwd|secret|token|api|access"
    r"|auth|client|private|cookie|session|csrf|xsrf|jwt"
    r"|mnemonic|seed|recovery|backup|dsn|database"
    r"|connection|magic|key|code|aws|encryption|master"
    r"|license|licence|signing|otp|totp|credential"
    r"|service|pin|vpa|virtual|payment|address|account"
    r"|acct|aadhar|aadhaar|gst|mobile|phone|contact"
    r"|whatsapp|email|mail|coordinates|lat|serial|nonce"
    r"|bank|wallet|balance|security|maiden|pet|first|psk"
    r"|xprv|chain|entropy|iccid|msisdn|national|cif|loan"
    r"|policy|vehicle|chassis|epf|uan|esic|micr|dl|ration"
    r"|sim|bluetooth|tax|value|mpin|cvv|upi|passport"
    r"|voter|epic|date|birth|latitude|longitude|mac|ssn"
    r"|routing|decryption|consumer|merchant|salt|answer"
    r"|sid|hint|question|words|bytes|header|file|path"
    r"|pem|json|number|name|school|blood|kunci|senha"
    r"|parola|haslo|sifre|contrasena|lozinka|geslo|heslo"
    r"|jelszo|salasana|parool|parole|slaptazodis"
    r"|adgangskode|passord|losenord|nenosiri|nywila)"
    # Audit33 L5: bare name+space+alpha-8 is not a
    # pattern-35 arm (alpha-8 / alpha-16 /
    # hyphen-passphrase beside a bare name do not
    # match; digit/quoted values do) -- the alpha-8
    # arm let camel-dense name tokens satisfy the gate
    # and pay the 51k-char pattern. Strong values only.
    r"[a-z0-9_\-]{0,24}\s+" + _VALUE30_STRONG)
_GATE30_PHRASE_RE = re.compile(
    r"(?:seed phrase|mnemonic|recovery phrase"
    r"|backup phrase|seed[_\-]phrase|backup words|words)"
    r"\s+(?:is|was|equals)\s+[a-z]{3,}"
    r"(?:\s+[a-z]{3,}){2,}")
_GATE30_CLI_RE = re.compile(
    r"(?:^|\s)--?[a-z][a-z0-9_\-]*\s+" + _VALUE30)
_GATE30_QUOTED8_RE = re.compile(r"['\"][^'\"]{8,}['\"]")
_GATE30_ALPHA16_RE = re.compile(
    r"[a-z]{16,}|[a-z]{2,}(?:-[a-z]{2,}){2,}")
_DIGIT30_RE = re.compile(r"[0-9]")
_ALPHA8_30_RE = re.compile(r"[a-z]{8,}")
_HYPHEN30_RE = re.compile(r"[a-z]{2,}(?:-[a-z]{2,}){2,}")
# Merge v112: start-of-text counts too -- a bare
# "-p <value>" line leaked gated (Audit24 prefilter
# differential, Task 551 corpus).
_CLI30_MARKER_RE = re.compile(r"(?:^|\s)-[a-z]")
_STEM30_RE = re.compile(
    r"password|passwd|pass|pwd|secret|token|api|access"
    r"|auth|client|private|cookie|session|csrf|xsrf|jwt"
    r"|mnemonic|seed|recovery|backup|dsn|database"
    r"|connection|magic|key|code|aws|encryption|master"
    r"|license|licence|signing|otp|totp|credential"
    r"|service|pin|vpa|virtual|payment|address|account"
    r"|acct|aadhar|aadhaar|gst|mobile|phone|contact"
    r"|whatsapp|email|mail|coordinates|lat|serial|nonce"
    r"|bank|wallet|balance|security|maiden|pet|first|psk"
    r"|xprv|chain|entropy|iccid|msisdn|national|cif|loan"
    r"|policy|vehicle|chassis|epf|uan|esic|micr|dl|ration"
    r"|sim|bluetooth|tax|value|mpin|cvv|upi|passport"
    r"|voter|epic|date|birth|latitude|longitude|mac|ssn"
    r"|routing|decryption|consumer|merchant|salt|answer"
    r"|sid|hint|question|words|bytes|header|file|path"
    r"|pem|json|number|name|school|blood|kunci|senha"
    r"|parola|haslo|sifre|contrasena|lozinka|geslo|heslo"
    r"|jelszo|salasana|parool|parole|slaptazodis"
    r"|adgangskode|passord|losenord|nenosiri|nywila")
_GATE30_MAC_RE = re.compile(
    r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_GATE30_SPACED_HEX_RE = re.compile(
    r"(?:[0-9a-f]{2}[ ]){3,}[0-9a-f]{2}")
_GATE30_TOKEN16_RE = re.compile(
    r"(?=[a-z0-9_\-.]{0,256}?[0-9_\-])"
    r"[a-z0-9_\-.]{16,}"
    r"|(?:absk|kgat|dp\.(?:st|sa|pt)\.|st\.)"
    r"[a-z0-9_\-]{16,}")
_GATE30_HASH_RE = re.compile(
    r"private key|\$|\{ssha|\{sha\}|aqaaaa"
    r"|\*[0-9a-f]{40}|md5[0-9a-f]{32}"
    r"|0x[0-9a-f]{64}|[yztv]prv|xprv"
    r"|[5kl][1-9a-hj-np-za-km-z]{50}")
_STRUCTURED30_MARKERS = _STRUCTURED_MARKERS + (
    "/secret/", "/api-key/", "/api_key/", "/apikey/",
    "/auth/", "/otp/", "/pin/", "/cvv/", "/reset/",
    "/magic-link/", "/magic_link/", "/magiclink/",
    "/session/", "/credential/", "<meta", "xn--")


# Audit35 platform L5: dense-repeat anchored
# evaluation for the gate30 sep/stem/spaced-hex
# arms. Passkey/name-dense lines paid those gate
# regexes whole (lookaheads at every '=' and stem
# occurrence) although every value beside a
# separator/stem is short. On dense-repeat text
# each arm runs only anchored at its arm-start
# occurrences (separator starts, stem occurrences
# inside tokens, spaced-hex pair starts), deduped
# by following context like the Audit34 anchored
# gates. Exact necessary condition: an arm match
# starts at one of those starts. Varied text
# keeps the whole-regex search exactly as before.
_GATE30_SEP_START_RE = re.compile(
    r"->|=>|[:=\uff1a\uff1d\ufe55\ufe66\u2192"
    r"\u21d2\u27f6\u21aa\u2794\u279c\u29d6\u2a75]"
    r"|\.{2,}|[/\[*<>`\u2026\u2014\u2013\ua789"
    r"\u02f8\u2236\u2982\u205a\u2025]|[,;|]"
    r"|\s(?=(?:\.\.\.|\.{2,}|[|/\\@#!?~^*+\-_;."
    r"\u2026\u2014\u2013\u2212\u221d\u221e"
    r"\u2236-\u224b\u224c-\u2265\u2254-\u225f"
    r"\u2a75])\s)")
_GATE30_HEX_PAIR_START_RE = re.compile(
    r"[0-9a-f]{2}(?= )")


def _gate30_dense_tokens(lowered):
    """Token list when dense-repeat, else None."""
    if len(lowered) < 1024 or not lowered.isascii():
        return None
    tokens = _CANDIDATE35_TOKEN_RE.findall(lowered)
    if len(tokens) < 64 or len(set(tokens)) > 64 \
            or len(set(tokens)) * 8 > len(tokens):
        return None
    return tokens


def _gate30_anchored_arm(regex, starts, lowered):
    seen_contexts = set()
    for pos in starts:
        context = lowered[pos:pos + 256]
        if context in seen_contexts:
            continue
        _crosses = pos + 256 < len(lowered) and (
            context.count("'") % 2
            or context.count('"') % 2
            or len(context) - max(
                context.rfind(" "), context.rfind("\t"),
                context.rfind("\n")) > 128
            or "phrase" in context
            or "mnemonic" in context)
        if not _crosses:
            seen_contexts.add(context)
        if regex.match(lowered, pos):
            return True
    return False


def _gate30_sep_may_match(lowered, dense_tokens):
    if dense_tokens is None:
        return _GATE30_SEP_VALUE_RE.search(
            lowered) is not None
    return _gate30_anchored_arm(
        _GATE30_SEP_VALUE_RE,
        (m.start() for m in
         _GATE30_SEP_START_RE.finditer(lowered)),
        lowered)


def _gate30_stem_may_match(lowered, dense_tokens):
    if dense_tokens is None:
        return _STEM30_RE.search(lowered) is not None \
            and _GATE30_STEM_VALUE_RE.search(
                lowered) is not None
    # Stem starts from distinct-token offsets.
    _offsets = {}
    starts = []
    for match in _CANDIDATE35_TOKEN_RE.finditer(lowered):
        token = match.group(0)
        if token not in _offsets:
            _offsets[token] = [
                m.start()
                for m in _STEM30_RE.finditer(token)]
        starts.extend(
            match.start() + off
            for off in _offsets[token])
    return _gate30_anchored_arm(
        _GATE30_STEM_VALUE_RE, starts, lowered)


def _gate30_spaced_hex_may_match(lowered, dense_tokens):
    if dense_tokens is None:
        return _GATE30_SPACED_HEX_RE.search(
            lowered) is not None
    return _gate30_anchored_arm(
        _GATE30_SPACED_HEX_RE,
        (m.start() for m in
         _GATE30_HEX_PAIR_START_RE.finditer(lowered)),
        lowered)


def _gate30_value_may_match(lowered) -> bool:
    if "<input" in lowered or "!!binary" in lowered \
            or chr(34) * 3 in lowered \
            or chr(39) * 3 in lowered \
            or "content-disposition" in lowered:
        return True
    # No bare quoted-8/alpha-16 arm: a quoted NAME
    # ("password":) satisfies it on quoted-JSON/XML
    # dense lines; quoted/alpha values are judged
    # beside their separator/name below.
    # Audit33 L5: cheap necessary conditions per arm
    # (equals-dense paid the sep/value lookaheads at
    # every '='; header/CLI/hex shapes paid the stem
    # alternation). Each is exact for its arm: sep
    # needs a digit, quote, alpha-8 run or hyphen
    # passphrase; stem needs a stem substring plus a
    # strong value shape; phrase/word/cli need their
    # marker substrings; mac/spaced-hex need ':'/' '.
    digit = _DIGIT30_RE.search(lowered) is not None
    quote = "'" in lowered or '"' in lowered
    alpha8 = _ALPHA8_30_RE.search(lowered) is not None
    strong = digit or quote or alpha8 \
        or _HYPHEN30_RE.search(lowered) is not None
    # Audit35 L5 dense anchored arms (see above);
    # tokenised once, only when an arm needs it.
    _dense35 = _gate30_dense_tokens(lowered) \
        if strong or digit else None
    return bool(
        (":" in lowered
         and _GATE30_MAC_RE.search(lowered))
        or (" " in lowered and digit
            and _gate30_spaced_hex_may_match(
                lowered, _dense35))
        or (strong
            and _gate30_sep_may_match(lowered, _dense35))
        or (any(m in lowered for m in (
                "phrase", "mnemonic", "words"))
            and _GATE30_PHRASE_RE.search(lowered))
        or (any(m in lowered for m in (
                " hai", " batao", " is", " was",
                " equals", " equal", " set"))
            and _GATE30_WORD_VALUE_RE.search(lowered))
        or (strong
            and _gate30_stem_may_match(lowered, _dense35))
        or (("--" in lowered
             or _CLI30_MARKER_RE.search(lowered))
            and _GATE30_CLI_RE.search(lowered)))


# Audit31 L5: provider-prefix run gate for pattern 54.
# Every provider arm needs its prefix plus a >=12-char
# token run; the structured arm needs a marker or spaced
# hex. The old gate fell back to the value gate, which
# quoted-JSON/XML dense lines satisfy beside near-miss
# names, paying the 8.3k-char regex per line.
# Merge v106: colon included so the prod: provider arm
# can occur inside a token (it never could before).
_PROVIDER_TOKEN_RE = re.compile(
    r"[a-z0-9][a-z0-9_\-+/=.:]{15,}")
# Audit32 L5: word-boundary before the prefix, as in
# jobs (bare sk matched inside base64-ish runs).
_PROVIDER54_GATE_RE = re.compile(
    # Merge v111: FCM arm is AAAA<run>:<run>APA91b, so
    # apa91b sits mid-token and the word-boundary prefix
    # check below can never see it; gate on the AAAA head.
    r"(?<![a-z0-9_])aaaa[a-z0-9_\-]{6,}:[a-z0-9_\-]*apa91b"
    r"|(?<![a-z0-9_])(?:sb_secret_|atatt3" r"xffgf0|nfp_|flyv1|fm1_|fo1_|ddo_|"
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


_COLON_DB_GATE_RE = re.compile(
    r":\d{2,5}:[^\s:'\"]{1,64}:[^\s:'\"]{1,64}:")


# Audit32 L5: pattern 54 token gate. The old token-16
# gate rescanned a 256-char lookahead at every position
# of a pure-alpha run (password-repeat shape). Every
# pattern-54 arm is a provider prefix plus a run,
# a digit-led long run (00.../digit/uuid arms), a
# structured marker, spaced hex, or the colon-db arm,
# so distinct-run prefix/digit checks are an exact
# necessary condition (runs from 12 chars: hf_ arms).
_PROVIDER54_TOKEN_RE = re.compile(
    r"[a-z0-9][a-z0-9_\-+/=.:]{11,}")


def _audit36_dense_anchored_may_match(index, text,
                                      lowered) -> bool:
    """Audit36 platform L5 dense-repeat anchored gate.

    Command-dense text (pass show / vault kv get /
    curl -u / keychain find-generic-password
    repeats) satisfied the pattern-54 structured
    gate on the bare marker "vault" and paid the
    8.3k-char regex whole (~6.2 us/char), and the
    pattern-25 gate on "-p" inside
    find-generic-password. On dense-repeat text
    the pattern itself -- whatever arms it
    carries, including arms added later -- is
    evaluated anchored at distinct contexts
    (16 chars before, 256 after) instead of
    scanned whole. A match of either pattern
    starts at a token start, a segment start
    inside a token (after _/-), or the one/two
    marker chars before a token (<meta,
    /token/, $ANSIBLE_VAULT, -p, --flag): every
    arm head is word-boundary/marker anchored,
    so a head glued inside a segment cannot
    match, and a future command/provider arm
    head is likewise a token/segment/marker
    start. The anchored attempt at a context's
    first occurrence sees the same lookbehind
    window and following text. Starts whose
    context could let a match depend on text
    past the window (unmatched quote, a
    >128-char whitespace-free run reaching the
    window end, phrase/mnemonic value) are never
    deduped, as in the Audit34 anchored gates;
    past an attempt cap the gate passes and the
    pattern runs whole exactly as before.
    Varied/non-ASCII text keeps the old gate.
    """
    if text is None or len(text) != len(lowered) \
            or _gate30_dense_tokens(lowered) is None:
        return True
    pattern = _PATTERNS[index][1]
    _offset_cache36 = {}
    starts = []
    for match in _CANDIDATE35_TOKEN_RE.finditer(lowered):
        token, pos = match.group(0), match.start()
        if pos >= 2 and text[pos - 2:pos] == "--":
            starts.append(pos - 2)
        if pos >= 1:
            starts.append(pos - 1)
        if token not in _offset_cache36:
            offsets = [0]
            offset = 0
            for segment in token.split("_"):
                for part in segment.split("-"):
                    if offset:
                        offsets.append(offset)
                    offset += len(part) + 1
                offset -= 1
                offset += 1
            _offset_cache36[token] = offsets
        starts.extend(
            pos + off for off in _offset_cache36[token])
    seen_contexts = set()
    attempts = 0
    for pos in starts:
        context = text[pos:pos + 256]
        key = (min(pos, 16),
               text[max(0, pos - 16):pos + 256])
        if key in seen_contexts:
            continue
        _crosses = pos + 256 < len(text) and (
            context.count("'") % 2
            or context.count('"') % 2
            or len(context) - max(
                context.rfind(" "), context.rfind("\t"),
                context.rfind("\n")) > 128
            or "phrase" in lowered[pos:pos + 256]
            or "mnemonic" in lowered[pos:pos + 256])
        if not _crosses:
            seen_contexts.add(key)
        attempts += 1
        if attempts > 4096:
            return True
        if pattern.match(text, pos):
            return True
    return False


def _gate30_54_may_match(lowered, text=None) -> bool:
    if not (any(marker in lowered
                for marker in _STRUCTURED30_MARKERS)
            or _GATE30_SPACED_HEX_RE.search(lowered)
            # Merge v106: pattern 54 also carries a
            # host:port:db:user: connection-string
            # arm with no provider prefix; the old
            # value-gate fallback covered it, the
            # token gate does not.
            or _COLON_DB_GATE_RE.search(lowered)
            # Search only inside distinct long
            # tokens (see jobs).
            or any(
                token[0].isdigit()
                or _PROVIDER54_GATE_RE.search(token)
                for token in dict.fromkeys(
                    _PROVIDER54_TOKEN_RE.findall(
                        lowered)))):
        return False
    # Audit36 L5: dense-repeat confirmation above.
    return _audit36_dense_anchored_may_match(
        54, text, lowered)


def _audit38_dense54_spans(text, lowered):
    """Audit38 platform L5: pattern-54 match spans on
    dense-repeat provider text, or None to fall back
    to the whole-regex finditer exactly as before.

    Provider-dense text (Stripe-live / SendGrid /
    Shopify-admin bare tokens repeated) passes the
    gate above, then the 8.3k-char pattern-54 regex
    pays its alternation at every character position
    (~4.1 us/char at x400 vs ~0.33 control). Every
    pattern-54 arm head is word-boundary/marker
    anchored, so a match starts at a token start, a
    segment start inside a token (after _/-), or the
    one/two marker chars before a token -- the same
    candidate starts the Audit36 anchored gate
    evaluates. Anchored attempts at those starts, in
    order, skipping starts inside a taken match,
    reproduce finditer's leftmost non-overlapping
    spans. On dense repeats most starts share their
    16-char lookbehind + 128-char following context;
    the anchored verdict for a shared context is
    reused (match length capped at 96, spaceless
    matches only) unless the context could let a
    match depend on text past the window (unmatched
    quote, a >128-char whitespace-free run reaching
    the window end, phrase/mnemonic value) -- those
    starts are attempted every time, as in the
    Audit36 gate. Past an attempt cap the caller
    falls back to finditer whole. Varied/non-ASCII
    text is not dense and keeps finditer. Detection
    is unchanged: differential-tested spans/findings
    against finditer on benign + provider corpora.
    Merge note (Task 719 union): this helper and its
    one call site in scan_text are the whole scanner
    diff; leak-shape tables are untouched.
    """
    if text is None or lowered is None \
            or len(text) != len(lowered) \
            or _gate30_dense_tokens(lowered) is None:
        return None
    pattern = _PATTERNS[54][1]
    offset_cache = {}
    starts = []
    for match in _CANDIDATE35_TOKEN_RE.finditer(lowered):
        token, pos = match.group(0), match.start()
        if pos >= 2 and text[pos - 2:pos] == "--":
            starts.append(pos - 2)
        if pos >= 1:
            starts.append(pos - 1)
        if token not in offset_cache:
            offsets = [0]
            offset = 0
            for segment in token.split("_"):
                for part in segment.split("-"):
                    if offset:
                        offsets.append(offset)
                    offset += len(part) + 1
                offset -= 1
                offset += 1
            offset_cache[token] = offsets
        starts.extend(
            pos + off for off in offset_cache[token])
    spans = []
    cursor = -1
    cache = {}
    attempts = 0
    for pos in sorted(set(starts)):
        if pos < cursor:
            continue
        context = text[pos:pos + 128]
        key = (text[max(0, pos - 16):pos], context)
        length = cache.get(key)
        if length is None:
            attempts += 1
            if attempts > 1024:
                return None
            match = pattern.match(text, pos)
            length = match.end() - pos if match \
                and match.end() > pos else 0
            crosses = pos + 128 < len(text) and (
                context.count("'") % 2
                or context.count('"') % 2
                or len(context) - max(
                    context.rfind(" "),
                    context.rfind("\t"),
                    context.rfind("\n")) > 128
                or "phrase" in lowered[pos:pos + 128]
                or "mnemonic" in lowered[pos:pos + 128])
            if not crosses and length <= 96 and not any(
                    c in text[pos:pos + length]
                    for c in " \t\n"):
                cache[key] = length
        if length:
            spans.append((pos, pos + length))
            cursor = pos + length
    return spans


# Audit31 L5: candidate-name gate for pattern 35, ANDed
# with the value gate. The pattern can only match when a
# token (or adjacent token pair, for spaced names) is a
# full credential name from one of its own name
# alternations, extracted from the pattern source at
# runtime so parallel name additions are covered
# automatically. Dense XML/quoted lines whose names are
# near-misses (xpub, ecg_trace, kundli_chart) skip the
# 51.8k-char regex. Structural/exotic forms bypass:
# non-ASCII (i18n names), CLI flags, meta/input, path
# markers, reversed/leet/spaced-letter names.
_CANDIDATE35_TOKEN_RE = re.compile(
    r"[a-z0-9]+(?:[_-][a-z0-9]+)*")
_CANDIDATE35_BYPASS = (
    "<input", "<meta", "--", "/password/", "/secret/",
    "/token/", "/api-key/", "/api_key/", "/apikey/",
    "/auth/", "/otp/", "/pin/", "/cvv/", "/session/",
    "/credential/", "drowssap", "terces", "nekot",
    "p@ss", "content-disposition")
_CANDIDATE35_SPACED_RE = re.compile(
    r"\b[a-z](?:[ ./_-][a-z]){3,}\b")
_NAME35_RES = None


def _name35_res():
    global _NAME35_RES
    if _NAME35_RES is not None:
        return _NAME35_RES
    source = _PATTERNS[35][1].pattern
    markers = ("password", "aadhaar", "mnemonic", "otp",
               "credential", "secret", "token", "key",
               "auth", "session", "pin", "cvv", "seed",
               "backup", "words", "hai", "batao")
    groups = []
    seen_groups = set()
    pos = 0
    while True:
        start = source.find("(?:", pos)
        if start < 0:
            break
        depth = 0
        end = start
        while end < len(source):
            if source[end] == "\\":
                end += 2
                continue
            if source[end] == "(":
                depth += 1
            elif source[end] == ")":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        group = source[start:end + 1]
        pos = start + 3
        if len(group) < 100 or "|" not in group:
            continue
        if "(?=" in group or "{8,}" in group \
                or "[^" in group or r"\d{" in group:
            continue
        if not any(m in group for m in markers):
            continue
        if "fixture" in group or "placeholder" in group:
            continue  # exclusion group, not names
        if group in seen_groups:
            continue
        seen_groups.add(group)
        try:
            groups.append(re.compile(
                "(?i)" + group + r"\Z"))
        except re.error:
            continue
    _NAME35_RES = groups
    return groups


_NAME35_ANCHORS = None
_CANDIDATE35_CACHE = {}


def _name35_anchors():
    # Audit33 L5: literal words (3+ letters) in the
    # extracted name groups. A matching window always
    # contains one as a segment, or inside a joined
    # segment (apikey, userpassword), so windows with
    # no anchor segment cannot match.
    global _NAME35_ANCHORS
    if _NAME35_ANCHORS is None:
        words = frozenset(
            word for group in _name35_res()
            for word in re.findall(
                r"[a-z]{3,}", group.pattern.lower()))
        _NAME35_ANCHORS = (words, re.compile(
            "|".join(sorted(words, key=len, reverse=True))))
    return _NAME35_ANCHORS


def _candidate35_may_match(lowered) -> bool:
    if not lowered.isascii():
        return True
    if any(marker in lowered
           for marker in _CANDIDATE35_BYPASS):
        return True
    if _CANDIDATE35_SPACED_RE.search(lowered):
        return True
    name_res = _name35_res()
    if not name_res:
        return True
    tokens = _CANDIDATE35_TOKEN_RE.findall(lowered)
    candidates = list(dict.fromkeys(tokens))
    # Audit35 L5: distinct pairs by token-id tuple,
    # joined once each (same candidate set/order).
    _ids35 = {t: i for i, t in enumerate(candidates)}
    _word_ids35 = [_ids35[t] for t in tokens]
    candidates.extend(
        candidates[a] + "_" + candidates[b]
        for a, b in dict.fromkeys(
            zip(_word_ids35, _word_ids35[1:])))
    anchors, anchor_re = _name35_anchors()
    # Audit34 L5: quoted-JSON dense repeats paid the
    # 51.8k-char pattern-35 regex whole although the
    # value beside every known name is short. On
    # dense-repeat text pattern 35 runs only when an
    # anchored pattern match at a known-name
    # occurrence exists (shape gate; structural
    # markers above and "<" bypass to the old path).
    _anchored34 = (
        len(lowered) >= 1024 and len(tokens) >= 64
        and len(set(tokens)) <= 64
        and len(set(tokens)) * 8 <= len(tokens)
        and "<" not in lowered
        and "://" not in lowered)
    _hit_candidates34 = []
    for candidate in candidates:
        verdict = _CANDIDATE35_CACHE.get(candidate)
        if verdict is None:
            verdict = False
            segments = re.split(r"[_-]", candidate)
            # Audit33 L5: bound the window scan. The old
            # all-windows loop was superlinear on
            # underscore-dense text (one token, thousands
            # of segments, beside a value shape: 1.6k
            # chars ~3 s). Name alternatives are at most
            # 6 segments / 64 chars as a window, or a
            # prefix/core/tail construction whose core
            # segment alone already matches -- so any
            # matching window contains a matching
            # sub-window inside that bound, anchored on
            # a literal name word. Differential-tested
            # gated vs ungated; raise the bound if a
            # longer name is ever added to pattern 35.
            # Audit32 L5: 1-2 char windows (id/iv/no)
            # match only as fragments of longer names,
            # whose whole span is another window.
            starts = set()
            for pos, segment in enumerate(segments):
                if len(segment) < 3:
                    continue
                if segment in anchors or (
                        len(segment) >= 5
                        and anchor_re.search(segment)):
                    starts.update(range(
                        max(0, pos - 5), pos + 1))
            for lo in sorted(starts):
                width = 0
                for hi in range(
                        lo + 1,
                        min(len(segments), lo + 6) + 1):
                    width += len(segments[hi - 1]) + 1
                    if width > 64:
                        break
                    if hi - lo == 1 \
                            and len(segments[lo]) < 3:
                        continue
                    window = "_".join(segments[lo:hi])
                    if any(name_re.match(window)
                           for name_re in name_res):
                        verdict = True
                        break
                if verdict:
                    break
            if len(candidate) <= 256:
                if len(_CANDIDATE35_CACHE) >= 4096:
                    _CANDIDATE35_CACHE.clear()
                _CANDIDATE35_CACHE[candidate] = verdict
        if verdict:
            if _anchored34:
                _hit_candidates34.append(candidate)
                continue
            return True
    if _hit_candidates34:
        return _audit34_anchored35_may_match(
            lowered, _hit_candidates34)
    return False


def _audit34_anchored35_may_match(
        lowered, hit_candidates) -> bool:
    """Audit34 L5 anchored gate (see caller)."""
    hit_set = set(hit_candidates)
    positions = [(m.group(0), m.start())
                 for m in _CANDIDATE35_TOKEN_RE.finditer(
                     lowered)]
    # Audit36 L5: same starts, without joining a
    # pair string at every token occurrence on
    # command/credential-dense repeats (pair hits
    # by token-id tuple; segment offsets cached
    # per distinct token).
    _distinct35 = list(dict.fromkeys(
        token for token, _ in positions))
    _ids35 = {t: i for i, t in enumerate(_distinct35)}
    _word_ids35 = [_ids35[token]
                   for token, _ in positions]
    _hit_pairs35 = {
        (_ids35[candidate[:cut]],
         _ids35[candidate[cut + 1:]])
        for candidate in hit_set
        for cut, ch in enumerate(candidate)
        if ch == "_"
        and candidate[:cut] in _ids35
        and candidate[cut + 1:] in _ids35}
    _offset_cache35 = {}
    starts = []
    for i, (token, pos) in enumerate(positions):
        if token in hit_set:
            if token not in _offset_cache35:
                offsets = [0]
                offset = 0
                for segment in token.split("_"):
                    for part in segment.split("-"):
                        if offset:
                            offsets.append(offset)
                        offset += len(part) + 1
                    offset -= 1
                    offset += 1
                _offset_cache35[token] = offsets
            starts.extend(
                pos + off
                for off in _offset_cache35[token])
        if i + 1 < len(positions) and \
                (_word_ids35[i], _word_ids35[i + 1]) \
                in _hit_pairs35:
            starts.append(pos)
    seen_contexts = set()
    pattern = _PATTERNS[35][1]
    for pos in starts:
        context = lowered[pos:pos + 512]
        if context in seen_contexts:
            continue
        seen_contexts.add(context)
        if pattern.match(lowered, pos):
            return True
    return False


def _gate30_0_may_match(lowered) -> bool:
    return _GATE30_HASH_RE.search(lowered) is not None


def _pattern_may_match(index, lowered, bigrams=None,
                       text=None):
    if lowered is None or index >= len(_PATTERN_PREFILTERS):
        return True
    parts = _PATTERN_PREFILTERS[index]
    if parts is None:
        return True
    # Audit29 L6: cheap part presence first; gates are
    # AND conditions, so verdicts are unchanged and
    # grouped-bulk lines skip gate regexes entirely.
    if bigrams is None:
        if not any(p in lowered for p in parts):
            return False
    elif not any(p in lowered for p in parts
                 if len(p) < 2 or p[:2] in bigrams):
        return False
    # Merge v100: the Audit29 L6 value-adjacency gate
    # (35/54) missed bare name+digit, dotted values,
    # MAC/YAML-binary and next provider shapes on padded
    # lines (differential tests); correctness wins, the
    # gate is not applied. Other L6 prefilters stay.
    # Audit30 platform L5: exact value-shape gates for
    # credential-assignment (35), structured/provider
    # (54) and private-key-block (0) on dense lines
    # (XML-attr/quoted-JSON/i18n-name/name-sep near-miss
    # shapes carry only short abc-class values beside
    # their separators, so they skip the 51k/8k/1k-char
    # regexes). Every arm of 35 needs a digit-bearing
    # or quoted-8/alpha-16/hyphen-passphrase value
    # beside a separator/word-separator/name, a MAC,
    # spaced hex, YAML-binary, triple-quote, <input or
    # multipart marker; 54 additionally needs a 16+
    # token run or a structured marker; 0 needs a PEM/
    # hash shape. Differential-tested gated vs ungated
    # (prefilters None disables these gates too).
    if index == 35:
        return _gate30_value_may_match(lowered) \
            and _candidate35_may_match(lowered)
    if index == 54:
        return _gate30_54_may_match(lowered, text)
    if index == 25:
        # Audit36 L5: bearer/CLI pattern, dense
        # anchored confirmation (see above); the
        # prefilter parts above already passed.
        return _audit36_dense_anchored_may_match(
            25, text, lowered)
    if index == 0:
        return _gate30_0_may_match(lowered)
    gate = _PATTERN_GATES.get(index)
    if gate is not None:
        if index == 35 and not _gate35_may_match(
                lowered, bigrams):
            return False
        if not gate.search(lowered):
            return False
    return True

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}\b")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ .\-]?){12,18}\d(?!\d)")
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{32,}")
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _luhn_ok(digits: str) -> bool:
    # Fuzz round 14: empty/non-digit/non-text was True or a raw
    # ValueError/TypeError; a card check fails closed.
    if not isinstance(digits, str) or not digits.isascii() \
            or not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _shannon_entropy(s: str) -> float:
    if not isinstance(s, str):
        raise ValueError("entropy needs text")
    if not s:
        return 0.0
    # Audit31 L5: Counter counts in C; insertion order
    # matches the old loop, so the float is identical.
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _high_entropy_findings(line: str, source: str,
                           line_no: int) -> list[tuple[Finding, int]]:
    """(finding, match_end) pairs. Long mixed-case tokens that look random.
    Pure-hex strings (SHA-256 / git hashes, which the ledger is full of)
    are explicitly exempt."""
    # Fuzz round 25: a non-text line leaked raw TypeError from the
    # token regex; refuse typed like _redact does.
    if not isinstance(line, str):
        raise ValueError("entropy scan needs text")
    out = []
    for m in _TOKEN_RE.finditer(line):
        tok = m.group(0)
        if _PURE_HEX_RE.match(tok):
            continue
        # Audit26 platform L6: C regex predicates instead of
        # per-char Python any() scans over a long token
        # (same three necessary classes).
        mixed = (re.search(r"[a-z]", tok)
                 and re.search(r"[A-Z]", tok)
                 and re.search(r"[0-9]", tok))
        # Lowercase 40+ char alphanumeric token with digits (audit2 M13);
        # pure hex stays exempt (hash), underscores excluded so long
        # identifiers/file names do not flag. isalnum and not
        # isalpha is exactly "has a digit" here.
        lower_long = (len(tok) >= 40 and tok.isalnum() and tok.islower()
                      and not tok.isalpha()
                      and _shannon_entropy(tok) >= 4.2)
        if not mixed and not lower_long:
            continue
        if lower_long or _shannon_entropy(tok) >= 4.5:
            out.append((Finding("high-entropy-token", source, line_no,
                                _redact(tok)), m.end()))
    return out


_KNOWN_PATTERNS = frozenset(name for name, _ in _PATTERNS) | {
    "email-address", "payment-card-number", "high-entropy-token"}


def _is_allowlisted(pattern: str, matched: str) -> bool:
    """Exact-value fixture allowlist. False for every key/token shape, so
    this mechanism cannot hide a real credential even if mis-edited."""
    # Fuzz round 14: absurd pattern/matched shapes fail closed
    # (False), never IndexError/AttributeError.
    if not isinstance(pattern, str) or not isinstance(matched, str) \
            or pattern not in _ALLOWLISTABLE_PATTERNS:
        return False
    if pattern == "email-address":
        if "@" not in matched:
            return False
        domain = matched.rsplit("@", 1)[1].lower()
        return domain in ALLOWED_EMAIL_DOMAINS or \
            domain.endswith(_RESERVED_EMAIL_SUFFIXES)
    allowed = _FIXTURE_ALLOWLIST.get(pattern, {})
    if pattern == "india-mobile":
        digits = re.sub(r"\D", "", matched)
        if len(digits) == 12 and digits.startswith("91"):
            digits = digits[2:]
        if len(digits) == 11 and digits.startswith("0"):
            digits = digits[1:]
        return digits in allowed
    if pattern in ("credential-assignment",
                   "credential-code-assignment"):
        m = re.search(r"['\"]([^'\"]*)['\"]\s*$", matched)
        return bool(m) and m.group(1) in allowed
    return matched in allowed


def _exemption_for_line(line: str) -> tuple[str, int] | None:
    """Return (pattern, marker_start) for a valid single exemption, else None.

    Valid = exactly one marker, naming a known pattern, with a reason of
    at least 3 words. Anything else (bare marker, reason-only old form,
    unknown pattern, two markers) exempts nothing — fail closed."""
    if not isinstance(line, str) or line.count(_ALLOW_MARKER) != 1:
        return None
    m = _ALLOW_RE.search(line)
    if not m or m.group(1) not in _KNOWN_PATTERNS:
        return None
    return m.group(1), m.start()


_DIGIT_SHAPE_PATTERNS = {"india-mobile", "india-aadhaar"}
# MD5/SHA-1/SHA-224/SHA-256/SHA-384/SHA-512 hex lengths (Audit8 L1).
_HASH_HEX_LENGTHS = frozenset({32, 40, 56, 64, 96, 128})

# Named key/token shapes (not generic entropy/card/email): the
# cross-field joined scan in ledger/open-books filters to these,
# because joining fields manufactures entropy/card false hits.
KEY_SHAPE_PATTERN_NAMES = frozenset(
    name for name, _rx in _PATTERNS
    if name not in _DIGIT_SHAPE_PATTERNS and name not in (
        "upi-id", "credential-assignment", "labelled-hex-secret",
        "connection-string-password"))


def _inside_hex_token(line: str, start: int, end: int) -> bool:

    """True if the match is a bare digit run inside a long pure-hex token.

    SHA-256 hashes (64 hex chars) routinely contain mobile-shaped and
    Luhn-valid digit runs by chance (Task 43 ledger seeding, Task 48
    entry 18). That is a hash, not PII. Requirements, all of: the match
    itself is bare digits (a spaced/dashed number never matches),
    expanding over adjacent hex chars yields a token of a standard hash
    length (Audit8 L1: arbitrary hex padding around a mobile used to
    exempt it), and that token contains at least one hex letter (a long
    all-digit string is never exempted)."""
    # Fuzz round 25: absurd line/span shapes crashed raw or sliced
    # nonsense; an unreadable span is never exempt (fail closed).
    if not isinstance(line, str) \
            or isinstance(start, bool) or not isinstance(start, int) \
            or isinstance(end, bool) or not isinstance(end, int) \
            or not (0 <= start < end <= len(line)):
        return False
    if not line[start:end].isdigit():
        return False
    # Audit24 platform M2: expansion is capped just past the
    # longest hash length -- a longer token is never a hash
    # length, and uncapped expansion per digit-shape match
    # inside a long hex run was quadratic.
    lo = start
    while lo > 0 and start - lo <= 129 \
            and line[lo - 1] in "0123456789abcdefABCDEF":
        lo -= 1
    hi = end
    while hi < len(line) and hi - end <= 129 \
            and line[hi] in "0123456789abcdefABCDEF":
        hi += 1
    token = line[lo:hi]
    return len(token) in _HASH_HEX_LENGTHS \
        and any(c.isalpha() for c in token)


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
# Audit24 platform M1: Cyrillic/Greek lookalike letters in a
# credential name (p<cyrl-a>ssword=) fold to ASCII for
# scanning, mirroring audit_log/jobs key folding.
_CONFUSABLES = str.maketrans({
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
# Audit8 M7: combining-mark inserts (s\u0301k-...) split a shape
# past the patterns; strip combining diacriticals for scanning.
_COMBINING_RE = re.compile("[\u0300-\u036f\u1ab0-\u1aff"
                           "\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]")
_ESCAPE_RE = re.compile(
    r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2})"
    r"|([0-3][0-7]{2})|([0-7]{1,2})(?![0-9]))")
# Audit13 L1: quoted-printable byte (=73 is "s"). Only printable
# ASCII decodes; a soft break (=\n) is not hex and stays for the
# encoded-run gap handling.
_QP_BYTE_RE = re.compile(r"=([0-9a-fA-F]{2})")
# Audit26 platform L6: compiled once (the guard below used
# to re.search() a fresh pattern string per QP byte).
_QP_GUARD_RE = re.compile(
    r"(?:password|passwd|pwd|passphrase|secret|"
    r"token|key|otp|totp|pin|mpin|cvv|psk|code|"
    r"auth|session|sid|signature|aadhaar|"
    r"passport|latitude|longitude|gstin|ssn|"
    r"salt|hash|address|number|birth|epic|"
    r"voter|routing|merchant|consumer|"
    r"decryption|client|office|billing|street|"
    r"mac)$", re.IGNORECASE)


def _decode_escapes(text: str) -> str:
    """Audit8 M7: "\u0073k-..." / "\x73k-..." decode to the real
    key at runtime. Decode printable-ASCII escapes for scanning;
    leave anything else untouched. Audit13 L1: octal escapes
    ("\\163k-...") are the same shape in C/Python/JS strings."""
    # Fuzz round 25: non-text input leaked raw TypeError.
    if not isinstance(text, str):
        raise ValueError("escape decode needs text")
    if "\\" not in text:
        return text  # Audit26 L6: no escape can match
    def repl(m):
        groups = m.groups()
        if groups[3] is not None or groups[4] is not None:
            code = int(groups[3] or groups[4], 8)
        else:
            code = int(next(g for g in groups[:3] if g), 16)
        return chr(code) if 0x20 <= code < 0x7F else m.group(0)
    for _ in range(3):
        decoded = _ESCAPE_RE.sub(repl, text)
        if decoded == text:
            break
        text = decoded
    return text


def _decode_qp(text: str) -> str:
    """Audit13 L1: quoted-printable bytes ("=73=6B-...") decode
    to the real key in mail/MIME text. Printable ASCII only, so
    ordinary "=3D" padding/equation text can only matter if the
    decoded form actually contains a key shape."""
    if not isinstance(text, str):
        raise ValueError("quoted-printable decode needs text")
    # Audit25 platform M2: a QP soft break joins the name
    # (pass=\nword=<v> is password=<v> in mail text).
    if "=" not in text:
        return text  # Audit26 L6: no QP byte/soft break
    text = re.sub(r"=\r?\n", "", text)
    def repl(m):
        code = int(m.group(1), 16)
        if not 0x20 <= code < 0x7F:
            return m.group(0)
        # Audit25 platform M2: "=48" after a credential name
        # is the assignment separator plus a numeric value
        # (otp=<6 digits>), not a QP byte -- decoding it ate
        # the separator and the code scanned clean. The
        # encoded-separator bytes (=3D/=3A) still decode.
        # Audit26 platform L6: the guard names all end in a
        # letter, so a byte whose preceding char is not a
        # letter (the =73=73... shape) cannot be guarded --
        # skip the guard search then. Exact: the anchored
        # name match needs that final letter.
        start = m.start()
        if chr(code) not in "=:" and start > 0 \
                and m.string[start - 1].isalpha() \
                and _QP_GUARD_RE.search(
                    m.string[max(0, start - 32):start]):
            return m.group(0)
        return chr(code)
    for _ in range(3):
        if "=" not in text:
            break
        decoded = _QP_BYTE_RE.sub(repl, text)
        if decoded == text:
            break
        text = decoded
    return text
_DEVANAGARI_DIGITS = str.maketrans("०१२३४५६७८९", "0123456789")


def _normalize(line: str) -> str:
    """Decode shapes attackers use to split a secret past the patterns
    (audit2 M13 + Audit7 L5): HTML entities (&#115;k-…), percent
    encoding (sk%2D…), zero-width/bidi inserts, Devanagari and
    fullwidth digits/letters (NFKC). Scanning runs on the normalized
    line; findings stay redacted."""
    if not isinstance(line, str):
        raise ValueError("scan normalise needs text")
    # Audit24 platform M2: exact fast path (mirror of board):
    # plain ASCII without a decode trigger (% & \\ =) is a
    # fixed point of every step below.
    if line.isascii() and not any(c in line for c in "%&\\="):
        return line
    out = line
    # Audit26 platform L6: each decode step is a fixed
    # point when its trigger is absent (entities need &,
    # percent needs %, escapes need backslash, QP needs
    # =), and plain ASCII is a fixed point of every fold
    # below (NFD/NFKC identity; combining/invisible/
    # confusable/Devanagari sets are non-ASCII). Exact
    # skips, not a budget.
    if "&" in out or "%" in out:
        for _ in range(3):  # double-encoded entities / percent
            decoded = out
            if "&" in decoded and \
                    _ENTITY_GATE_RE.search(decoded):
                decoded = html.unescape(decoded)
            if "%" in decoded:
                decoded = _unquote(decoded)
            if decoded == out:
                break
            out = decoded
    out = _decode_escapes(out)
    out = _decode_qp(out)  # Audit13 L1: =73=6B-... quoted-printable
    if out.isascii():
        return out
    # Decompose first: NFKC would compose s+combining-acute into
    # one letter and hide the insert (Audit8 M7).
    out = unicodedata.normalize(
        "NFD", out.translate(_CONFUSABLES))
    out = _COMBINING_RE.sub("", out)
    out = unicodedata.normalize("NFKC", out)
    out = out.translate(_CONFUSABLES)
    return _INVISIBLE_RE.sub("", out).translate(_DEVANAGARI_DIGITS)


_B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/]+")
# Audit13 L1: standard base32 alphabet (padding "=" is a chunk
# break; decode re-pads). Lowercase accepted, decoded upper.
_B32_CHUNK_RE = re.compile(r"[A-Za-z2-7]+")
# Audit25 platform M2: base32hex alphabet (0-9A-V).
_B32HEX_CHUNK_RE = re.compile(r"[0-9A-Va-v]+")
_HEX_CHUNK_RE = re.compile(r"[0-9a-fA-F]+")
_B64URL_TRANSLATE = str.maketrans("-_", "+/")
# Audit34 platform L5: encoded-run prefilter. Dense
# name=value/camel/quoted-JSON text tokenised every
# chunk for every encoding spec although no run can
# yield: assignment/quote gaps break runs after at
# most two chunks. A yielding run (total >= the
# spec minimum, uniform or newline-irregular) always
# contains one of these shapes in its alphabet: a
# 24+ chunk, a 12+ chunk beside a recognised gap, a
# 12+ chunk after a newline gap, three 4+ chunks
# across recognised gaps, 8+8+2 across gaps, or
# four 2-3 chunks across gaps. Exact necessary
# condition per spec; prose/code with grouped words
# still passes and tokenises as before. Applied
# only when the remaining budget cannot overflow on
# a sub-minimum run (remaining >= min_total).
_ENCODED_SEP34_RE = re.compile(
    r"(?:[ ]{1,4}|\t|[ ]?[-.,|:;_][ ]?"
    r"|[ \t]{0,16}\r?\n[ \t]{0,16}"
    r"|=\r?\n[ \t]{0,16})\Z")
_ENCODED_SEQ37_RE = re.compile(
    r"[A-Za-z0-9+/]+(?:(?:[ ]{1,4}|\t"
    r"|[ ]?[-.,|:;_][ ]?"
    r"|[ \t]{0,16}\r?\n[ \t]{0,16}"
    r"|=\r?\n[ \t]{0,16})[A-Za-z0-9+/]+)*")
_ENCODED_GAP_DELETE37 = dict.fromkeys(
    map(ord, " \t\r\n-.,|:;_="))
_ENCODED_NL34_RE = re.compile(
    r"(?:[ \t]{0,16}\r?\n[ \t]{0,16}"
    r"|=\r?\n[ \t]{0,16})\Z")


def _encoded_prefilter34_may_yield(text):
    """Necessary condition above, one pass over the
    union-alphabet runs (a spec chunk lies inside a
    union run and a recognised spec gap is exactly
    the union gap, so union run lengths dominate).
    A per-spec regex search for the shapes cost
    more than the tokenisation it saved on dense
    text; this pass is linear and shared by specs.
    Audit35 L5: the shape list above was far looser
    than a yielding run -- passkey/name-dense text
    (passkey_id=abc webauthn_credential_id=def ...)
    satisfied it with 2-4 short chunks across
    recognised gaps and paid every spec's
    tokenisation. A yielding run totals at least
    the smallest spec minimum (24) across chunks
    connected by recognised gaps, and the union
    chunks covering it total at least that (spec
    chunks are union-alphabet substrings, interior
    chunks exact, ends possibly longer; recognised
    gaps contain no union-alphabet character).
    So: some recognised-gap-connected union-chunk
    sequence totalling >= 24 is exact necessary.
    Passkey-dense sequences total at most 23
    (abc+webauthn+credential+id, broken by '='),
    name-dense at most 18; grouped/wrapped
    encodings and prose still pass as before."""
    # Audit37 platform L5: same necessary condition
    # as one C-speed sequence scan. The sequence
    # regex joins union chunks across exactly the
    # recognised gaps (1-4 spaces, tab, optionally
    # space-padded single punctuation, newline and
    # QP soft-break shapes); chunk-char total is
    # the sequence with gap characters deleted.
    # Credential-dense text paid a Python loop over
    # every chunk/gap. Differential-tested against
    # the old loop on benign+leak corpora.
    for match in _ENCODED_SEQ37_RE.finditer(text):
        seq = match.group()
        if len(seq) >= 24 and len(seq.translate(
                _ENCODED_GAP_DELETE37)) >= 24:
            return True
    return False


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
                  irregular_min: int, max_run_chars=None,
                  overflow=None):
    """Squashed maximal runs of grouped/wrapped encoded chunks.

    Two shapes (Audit11 M1): uniform chunk length (2..512, final
    chunk possibly shorter) separated by any recognised separator
    -- 16-col wrap, 8/3/2-char groups, hyphen/dot/comma/pipe
    separators, colon-grouped hex, QP soft breaks -- and
    irregular chunk lengths (each >= irregular_min) separated by
    newlines only, the editor/mailer re-wrap shape. Linear in the
    text length: one tokenisation pass, each chunk joined once
    (Audit11 M2: the old all-sub-sequences candidate generation
    was quadratic-ish on repeated equal chunks).

    Audit25 platform L8: streaming (no whole-text chunk list)
    and an optional per-run cap -- a run past max_run_chars
    yields its first max_run_chars, flags overflow, and stops
    tokenising, so one crafted grouped file cannot stall the
    publish gate for minutes. The caller fails closed on
    overflow (budget finding), never scans clean by skipping.
    """
    # Fuzz round 22: non-text crashed finditer/len raw.
    if not isinstance(text, str):
        return
    run: list[str] = []
    uniform_len = 0
    uniform_strict = True
    irregular_ok = False
    run_total = 0
    prev_end = 0

    def take_run():
        if run_total >= min_total:
            return "".join(run)
        return None

    # Audit26 platform L6: span() once per chunk and gap
    # judged by length/char before slicing (same shapes).
    for match in chunk_re.finditer(text):
        start, end = match.span()
        chunk = text[start:end]
        length = end - start
        if not run:
            run = [chunk]
            uniform_len = length
            uniform_strict = True
            irregular_ok = length >= irregular_min
            run_total = length
            prev_end = end
        else:
            gap = text[prev_end:start]
            # Task 427 perf: inline the common gap shapes; the
            # helper remains the reference for newline/QP/
            # padded forms. Audit25 L8 fast reject: a valid
            # gap never starts alphanumeric and never exceeds
            # the newline shape's 34 chars.
            if gap in (" ", "\t", "  ", "   ", "    "):
                kind = "ws"
            elif len(gap) == 1 and gap in "-.,|:;_":
                kind = gap
            elif not gap or len(gap) > 34 or gap[0].isalnum():
                kind = None
            else:
                kind = _encoded_gap_kind(gap)
            can_uniform = uniform_strict \
                and 2 <= uniform_len <= 512 \
                and length <= uniform_len
            can_irregular = irregular_ok \
                and kind in ("newline", "qp") \
                and irregular_min <= length <= 512
            if kind is None or not (can_uniform or can_irregular):
                done = take_run()
                if done is not None:
                    yield done
                run = [chunk]
                uniform_len = length
                uniform_strict = True
                irregular_ok = length >= irregular_min
                run_total = length
                prev_end = end
            else:
                run.append(chunk)
                run_total += length
                uniform_strict = uniform_strict \
                    and length == uniform_len
                irregular_ok = irregular_ok \
                    and kind in ("newline", "qp") \
                    and length >= irregular_min
                prev_end = end
                if length < uniform_len and not irregular_ok:
                    # Shorter final chunk of a uniform block.
                    if max_run_chars is not None \
                            and run_total > max_run_chars:
                        if overflow is not None:
                            overflow.append(True)
                        yield "".join(run)[:max_run_chars]
                        return
                    done = take_run()
                    if done is not None:
                        yield done
                    run = []
                    run_total = 0
                    continue
        if max_run_chars is not None and run_total > max_run_chars:
            if overflow is not None:
                overflow.append(True)
            yield "".join(run)[:max_run_chars]
            return
    done = take_run()
    if done is not None:
        yield done

def _wrapped_base64_candidates(text: str):
    """Squashed wrapped/grouped base64 runs (Audit10 M3 shape,
    widened Audit11 M1). Kept for callers/tests that want the
    candidate tokens; detection uses _encoded_plain_segments,
    which also covers every decode offset of each run."""
    if not isinstance(text, str) or len(text) < 27:
        return
    yield from _encoded_runs(text, _B64_CHUNK_RE, 24, 4)


# Audit25 platform L8: per-scan encoded-pass budget, in
# squashed/token chars across contiguous + grouped passes.
# Past it the scanner reports an encoded-scan-budget finding
# (fail closed: split the file) instead of spending minutes
# decoding one crafted/legit grouped-encoded bulk file.
_ENCODED_BUDGET_CHARS = 262144


def _encoded_plain_segments(text: str, budget_chars=None,
                            overflow=None):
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
    # Merge v88: budget charges each distinct squashed run
    # once, however many encoding specs re-find it (the
    # contiguous pass already dedupes identical tokens).
    # Charging per spec triple-counted one 100k run
    # (base64+base32hex+hex) past the 262144 budget, so a
    # 125 KB clean repeated-chunk text tripped the finding
    # the budget reserves for >262K grouped bulk. Every
    # spec still decodes the run; only accounting dedupes.
    charged_squashed: set[str] = set()
    spent = 0
    specs = (("base64", _B64_CHUNK_RE, 24, 4, 4),
             ("base32", _B32_CHUNK_RE, 32, 4, 8),  # Audit13 L1
             # Audit25 platform M2: base32hex of an assignment.
             ("base32hex", _B32HEX_CHUNK_RE, 32, 4, 8),
             ("hex", _HEX_CHUNK_RE, 40, 4, 2))
    # Audit26 platform L6: a yielded run's first chunk is
    # always 2+ chars (uniform 2..512, irregular 4+; a
    # 1-char first chunk can neither continue nor yield),
    # so a spec whose alphabet never occurs twice in a
    # row cannot yield -- skip its tokenisation. Exact.
    _chunk_pair_res = {
        "base64": re.compile(r"[A-Za-z0-9+/]{2}"),
        "base32": re.compile(r"[A-Za-z2-7]{2}"),
        "base32hex": re.compile(r"[0-9A-Va-v]{2}"),
        "hex": re.compile(r"[0-9a-fA-F]{2}"),
    }
    # Audit26 platform L6: prose-gate prefilters. The gates
    # below skip a squashed run that is single-case alpha
    # (base64), alpha without a long uppercase run
    # (base32), or alpha-only/digit-only (base32hex/hex).
    # When the whole text cannot produce a run past its
    # gate, tokenising for that spec is wasted work.
    # Conservative predicates (any digit/alpha counts), so
    # a spec is skipped only when every run would gate out.
    _has_digit = re.search(r"[0-9]", text) is not None
    _has_lower = re.search(r"[a-z]", text) is not None
    _has_upper = re.search(r"[A-Z]", text) is not None
    _gate_dead = {
        "base64": not _has_digit
        and not re.search(r"[+/\-_]", text)
        and not (_has_lower and _has_upper),
        "base32": not _has_digit and not _has_upper,
        "base32hex": not _has_digit
        or not (_has_lower or _has_upper),
        "hex": not _has_digit
        or not (_has_lower or _has_upper),
    }
    _prefilter34_cache = {}
    for kind, chunk_re, min_total, irregular_min, offsets in specs:
        # Task 427 perf: a squashed run cannot exceed the text, so
        # short texts cannot reach this spec's minimum. The
        # base64url variant is byte-identical when the text has no
        # '-'/'_' to translate -- scanning it again only re-found
        # the same runs (deduped below anyway).
        if len(text) < min_total:
            continue
        if _gate_dead[kind] \
                or not _chunk_pair_res[kind].search(text):
            continue
        if kind == "base64" and ("-" in text or "_" in text):
            variants = (text, text.translate(_B64URL_TRANSLATE))
        else:
            variants = (text,)
        for variant in variants:
            run_overflow: list = []
            remaining = None if budget_chars is None \
                else budget_chars - spent
            if remaining is not None and remaining <= 0:
                if overflow is not None:
                    overflow.append(True)
                return
            # Audit34 L5 prefilter (see above).
            if remaining is None \
                    or remaining >= min_total:
                if variant not in _prefilter34_cache:
                    _prefilter34_cache[variant] = \
                        _encoded_prefilter34_may_yield(
                            variant)
                if not _prefilter34_cache[variant]:
                    continue
            for squashed in _encoded_runs(
                    variant, chunk_re, min_total, irregular_min,
                    max_run_chars=remaining,
                    overflow=run_overflow):
                duplicate_charge = squashed in charged_squashed
                if not duplicate_charge:
                    charged_squashed.add(squashed)
                    spent += len(squashed)
                # Audit25 L8 cumulative budget: many medium
                # runs spend it too, not only one giant run.
                # Truncate the crossing run, flag overflow,
                # decode what fits, then stop (return below).
                if not duplicate_charge \
                        and budget_chars is not None \
                        and spent > budget_chars:
                    allowed = budget_chars \
                        - (spent - len(squashed))
                    squashed = squashed[:max(0, allowed)]
                    if not run_overflow:
                        run_overflow.append(True)
                    if len(squashed) < min_total:
                        if overflow is not None:
                            overflow.append(True)
                        return
                # Audit24 platform M2: identical squashed runs
                # decode to identical segments (deduped below
                # anyway); skip the repeat decode work.
                if (kind, squashed) in seen_squashed:
                    if run_overflow:
                        if overflow is not None:
                            overflow.append(True)
                        return
                    continue
                seen_squashed.add((kind, squashed))
                # Task 427 perf: same prose gates via C-level
                # str predicates (chunks are ASCII alphabets, so
                # isalpha/isdigit/islower/isupper partition exactly
                # as the per-char any() scans did).
                if kind == "base64":
                    if squashed.isalpha() and (squashed.islower()
                                               or squashed.isupper()):
                        if run_overflow:
                            if overflow is not None:
                                overflow.append(True)
                            return
                        continue  # plain single-case prose words
                elif kind == "base32":
                    # Audit13 L1 prose gate, mirror of scanner:
                    # decode only digit-bearing or long uppercase
                    # runs; digit-free lowercase is prose-shaped.
                    if squashed.isalpha() and not (
                            len(squashed) >= 40
                            and squashed.isupper()):
                        if run_overflow:
                            if overflow is not None:
                                overflow.append(True)
                            return
                        continue
                elif squashed.isalpha() or squashed.isdigit():
                    if run_overflow:
                        if overflow is not None:
                            overflow.append(True)
                        return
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
                            # Audit26 L6: data lengths 1/3/6
                            # mod 8 are incorrect padding --
                            # the decoder raises after doing
                            # the work; skip those offsets.
                            if len(token) % 8 in (1, 3, 6):
                                continue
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
                if run_overflow or (budget_chars is not None
                                    and spent >= budget_chars):
                    if overflow is not None and run_overflow:
                        overflow.append(True)
                    elif overflow is not None \
                            and spent > budget_chars:
                        overflow.append(True)
                    if run_overflow:
                        return
            if run_overflow:
                return

# Audit12 platform L1: comment syntaxes stripped for the joined
# re-scan. Block comments strip wherever they appear (a space-flanked
# one between quoted fragments -- "frag" /*x*/ + "frag" -- is the
# concatenation shape; joining only happens where the surrounding
# text was already adjacent or quote-joined, so ordinary comments
# between spaced tokens cannot manufacture a key shape).
_BLOCK_COMMENTS = (("/*", "*/"), ("<!--", "-->"), ("(*", "*)"),
                   ("{-", "-}"), ("--[[", "]]"))
_COMMENT_CANDIDATE_RE = re.compile(
    r"/\*|<!--|\(\*|\{-|--\[\[|//|#")
_BLOCK_BY_OPENER = dict(_BLOCK_COMMENTS)
# Line comments strip only in split-secret position: glued to a
# token/quote character, or after a quoted fragment / "+" whose
# continuation on the next line starts with a quote or "+"
# ("frag" // note\n+ "frag"). A markdown heading, a shebang, a
# URL's "//" (colon before it) and an ordinary trailing comment
# after spaced code are left alone, so stripping cannot join
# unrelated lines across them.
_LINE_GLUE_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    "0123456789_-.\"'`")
_LINE_GLUE_CHARS_HASH = _LINE_GLUE_CHARS | {":"}


def _block_comment_end(text: str, start: int, opener: str,
                       closer: str, nested: bool) -> int | None:
    """Index just past the closer, or None if unterminated.

    Linear scan via str.find; no regex backtracking on a file full
    of openers with no closer."""
    if not nested:
        at = text.find(closer, start)
        return None if at < 0 else at + len(closer)
    # Audit22 platform M2: cache each find result until it is
    # consumed. Re-finding the closer from scratch after every
    # opener made one scan quadratic when the only closer sits
    # at the end of a file full of openers; with the cache each
    # find advances monotonically, so the scan is linear.
    depth = 1
    i = start
    next_open = text.find(opener, i)
    next_close = text.find(closer, i)
    while depth:
        if next_close < 0:
            return None
        if 0 <= next_open < next_close:
            depth += 1
            i = next_open + len(opener)
            next_open = text.find(opener, i)
            if next_close < i:
                next_close = text.find(closer, i)
        else:
            depth -= 1
            i = next_close + len(closer)
            if not depth:
                return i
            next_close = text.find(closer, i)
            if 0 <= next_open < i:
                next_open = text.find(opener, i)
    return i


def _nested_comment_matches(text: str, opener: str,
                            closer: str) -> tuple[dict, set]:
    """Audit22 platform M2: stack-match every nested block
    comment of one type in a single linear pass.

    Returns ({opener_start: end_past_closer}, {opener_start})
    for the openers the greedy tokenisation sees; an opener in
    the set with no match is unterminated. Tokenisation after
    an opener is exactly the greedy earliest-token scan
    _block_comment_end does from that opener, so a stack match
    is the same end the depth scan returns -- but computed
    once for all openers instead of rescanning to end-of-text
    per unterminated opener (``/*`` x4000 took 5s). An opener
    the tokenisation does not see (its start was consumed by
    an overlapping token) is absent from both and the caller
    falls back to the direct scan for it."""
    matches: dict[int, int] = {}
    tokenized: set[int] = set()
    stack: list[int] = []
    i = 0
    next_open = text.find(opener, i)
    next_close = text.find(closer, i)
    while next_open >= 0 or next_close >= 0:
        if 0 <= next_open and (next_close < 0
                               or next_open < next_close):
            tokenized.add(next_open)
            stack.append(next_open)
            i = next_open + len(opener)
            next_open = text.find(opener, i)
            if 0 <= next_close < i:
                next_close = text.find(closer, i)
        else:
            if stack:
                matches[stack.pop()] = next_close + len(closer)
            i = next_close + len(closer)
            next_close = text.find(closer, i)
            if 0 <= next_open < i:
                next_open = text.find(opener, i)
    return matches, tokenized


def _before_context(out: list[str], pending: str) -> tuple[str, str]:
    """(last emitted char, last non-space char on the current line).

    Scans backwards only past trailing spaces/tabs, so a file full
    of ``#`` candidates stays linear instead of re-joining the
    emitted prefix for every one. Audit23 platform M2: the
    old ``(pending, *reversed(out))`` unpacked/copied the
    whole chunk list on EVERY candidate, defeating the
    early break (``# `` x16000, 32 KB, took 1.977s);
    chain/reversed iterate lazily. _strip_comments itself
    now tracks this context incrementally (below), so even
    a backwards scan over many space-only chunks cannot
    repeat per candidate."""
    last = ""
    line_last = ""
    for chunk in itertools.chain((pending,), reversed(out)):
        if not chunk:
            continue
        if not last:
            last = chunk[-1]
        stripped = chunk.rstrip(" \t")
        if stripped:
            if stripped[-1] != "\n":
                line_last = stripped[-1]
            break
        if "\n" in chunk:
            break
    return last, line_last


def _line_comment_strippable(text: str, at: int, marker: str,
                             last: str, line_last: str) -> bool:
    """True if a // or # at ``at`` sits in split-secret position.

    ``last`` / ``line_last`` describe the already-emitted text
    (the original up to the marker, minus comments stripped
    earlier); see _before_context."""
    glue = _LINE_GLUE_CHARS_HASH if marker == "#" else _LINE_GLUE_CHARS
    if last in glue:
        return True
    if line_last not in "\"'`+":
        return False
    newline = text.find("\n", at)
    if newline < 0:
        return False
    # Audit23 platform M2: bound the following-line slice;
    # splitting the whole rest of the text per candidate
    # was quadratic on quoted-fragment repeats.
    end = text.find("\n", newline + 1)
    following = text[newline + 1:
                     len(text) if end < 0 else end].lstrip(" \t")
    return bool(following) and following[0] in "\"'`+"


def _strip_comments(text: str, *, nested: bool) -> str:
    """Text with comments removed (Audit12 platform L1).

    Earliest opener wins, so a marker inside another comment is
    consumed by that comment. Unterminated block comments and
    line comments outside split-secret position stay verbatim.
    Callers scan this IN ADDITION to the original text, never
    instead of it."""
    out: list[str] = []
    i = 0
    # Audit23 platform M2: emitted (last, line_last) context
    # tracked incrementally as chunks are emitted, exactly
    # _before_context's verdict on the emitted prefix, so a
    # line-comment candidate costs O(pending) not
    # O(emitted chunks). Each emitted chunk is scanned
    # backwards only past its trailing spaces/tabs once.
    emitted_last = ""
    emitted_line_last = ""

    def emit(chunk: str) -> None:
        nonlocal emitted_last, emitted_line_last
        if not chunk:
            return
        out.append(chunk)
        emitted_last = chunk[-1]
        at = len(chunk) - 1
        while at >= 0 and chunk[at] in " \t":
            at -= 1
        if at >= 0:
            emitted_line_last = "" if chunk[at] == "\n" \
                else chunk[at]

    # Audit22 platform M2: per-type nested matches, computed
    # lazily on first sight of the marker (one linear pass
    # each), and closers proven absent. A non-nested failure
    # proves no closer exists after that point, hence none
    # after any later opener of the same type either; without
    # the memo each retry rescanned to end-of-text and a few
    # KB of unterminated /* hung the publish gate. Verdicts
    # are unchanged: unterminated comments stay verbatim and
    # callers still scan the original text in addition.
    nested_cache: dict[str, tuple[dict, set]] = {}
    dead_closers: set[str] = set()
    while True:
        m = _COMMENT_CANDIDATE_RE.search(text, i)
        if m is None:
            emit(text[i:])
            return "".join(out)
        marker = m.group(0)
        if marker in _BLOCK_BY_OPENER:
            closer = _BLOCK_BY_OPENER[marker]
            if nested:
                if marker not in nested_cache:
                    nested_cache[marker] = \
                        _nested_comment_matches(text, marker, closer)
                matches, tokenized = nested_cache[marker]
                if m.start() in tokenized:
                    end = matches.get(m.start())
                else:
                    end = _block_comment_end(
                        text, m.end(), marker, closer, nested)
            elif closer in dead_closers:
                end = None
            else:
                end = _block_comment_end(
                    text, m.end(), marker, closer, nested)
                if end is None:
                    dead_closers.add(closer)
            if end is None:
                emit(text[i:m.end()])
                i = m.end()
                continue
            emit(text[i:m.start()])
            i = end
            continue
        # Line comment: strip to (not including) the newline.
        pending = text[i:m.start()]
        if pending:
            last = pending[-1]
            at = len(pending) - 1
            while at >= 0 and pending[at] in " \t":
                at -= 1
            if at >= 0:
                line_last = "" if pending[at] == "\n" \
                    else pending[at]
            else:
                line_last = emitted_line_last
        else:
            last, line_last = emitted_last, emitted_line_last
        if _line_comment_strippable(text, m.start(), marker,
                                    last, line_last):
            emit(pending)
            newline = text.find("\n", m.end())
            i = len(text) if newline < 0 else newline
            continue
        emit(text[i:m.end()])
        i = m.end()


# Audit17 platform L2: a key encoded twice (base64 of base64)
# passed both scanner and board -- percent/entity decoding already
# recursed, base64 did not. One bounded second decode pass over
# printable first-level output: contiguous tokens plus the
# wrapped/grouped segment pass, deduped and count-capped so a
# crafted file cannot multiply scan work. Mirror in
# gharbase/board.py (_second_level_plains); keep the bounds equal.
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_SECOND_LEVEL_MAX_PLAINS = 128
_SECOND_LEVEL_MAX_CHARS = 8192


def _printable_text(text: str) -> bool:
    """Printable ASCII plus whitespace: a wrapped encoding decoded
    one level contains newlines, which str.isprintable rejects,
    and that must not skip the second decode pass (Audit17 L2)."""
    return isinstance(text, str) and text.translate(
        {9: None, 10: None, 13: None}).isprintable()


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


def _intervals_overlap(starts, ends, start, end):
    """Audit24 platform M2: overlap test against merged disjoint
    intervals (sorted starts/ends), O(log n) instead of the old
    per-match any(...) over every key span."""
    i = bisect.bisect_right(starts, start) - 1
    if i >= 0 and ends[i] > start:
        return True
    j = i + 1
    return j < len(starts) and starts[j] < end


def _intervals_add(starts, ends, start, end):
    """Insert [start, end) into merged disjoint intervals."""
    i = bisect.bisect_right(starts, start) - 1
    if i < 0 or ends[i] < start:
        i += 1
    j = i
    while j < len(starts) and starts[j] <= end:
        start = min(start, starts[j])
        end = max(end, ends[j])
        j += 1
    starts[i:j] = [start]
    ends[i:j] = [end]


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


def _audit27_multiline_hit(text: str):
    """CSV/TSV/markdown-table header row with a sensitive
    column, or a sensitive name alone on a line followed
    by a token-shaped value line (Audit27 M1). Returns
    the offending cell/value or None. Per-line patterns
    cannot see either shape."""
    if "\n" not in text:
        return None
    lines = text.split("\n")
    for at, line in enumerate(lines):
        header = _audit27_header_columns(line.rstrip("\r"))
        if header is not None:
            delim, cols, ncols = header
            row = at + 1
            if row < len(lines) and _audit27_is_separator_row(
                    lines[row].rstrip("\r"), delim):
                row += 1
            if row < len(lines):
                cells = lines[row].rstrip("\r").split(delim)
                if len(cells) != ncols:
                    cells = []
                for col in cols:
                    if col < len(cells):
                        value = _audit27_cell_value(cells[col])
                        if value is not None:
                            return value
        _parts = line.strip().rstrip(":").strip().rsplit(None, 1)
        name = _parts[-1] if _parts else ""
        if name and at + 1 < len(lines) and \
                _AUDIT27_HEADER_RE.fullmatch(name):
            value = lines[at + 1].strip()
            if re.fullmatch(
                    r"(?=[A-Za-z0-9_\-+/=.]{0,64}?\d)"
                    r"(?=[A-Za-z0-9_\-+/=.]{0,64}?[A-Za-z])"
                    r"[A-Za-z0-9_\-+/=.]{8,}|\d{6,}", value):
                return value
    return None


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


_AUDIT28_NAME_HIT_CACHE = {}


def _audit28_name_hit(raw):
    # Audit33 L5: memoize the pure name verdict (dense
    # repeated names), capped; mirror of jobs.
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
        context = text[pos:pos + 512]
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
def _audit28_hit(text: str):
    for start, end in _audit28_matches(text):
        return text[start:end]
    return None


def scan_text(text: str, source: str = "<text>", *,
              allow_exemptions: bool = True,
              allow_fixtures: bool = True) -> list[Finding]:
    """Scan text line by line.

    With allow_exemptions, a valid `scan-allow: <pattern> <reason>` marker
    exempts only matches of that one pattern ending before the marker on
    that one line. Ledger scanning passes allow_exemptions=False, so entry
    text can never exempt itself (audit H3)."""
    # Fuzz round 25: non-text text leaked raw AttributeError /
    # TypeError, and an absurd source (surrogate / 100k filename)
    # echoed whole into every finding. Refuse typed; source echo
    # bounded and encodable.
    if not isinstance(text, str):
        raise ValueError("scan needs text")
    if not isinstance(source, str):
        source = "<text>"
    source = source.encode("utf-8", "replace").decode("utf-8")[:512]
    findings: list[Finding] = []
    # Audit8 L1: cross-line suppression keys on the EXACT match value
    # (hashed, never stored raw), not the redaction -- a documented
    # example used to suppress a different real key with the same
    # first-4 + length split across lines elsewhere in the file.
    def _exact(pattern: str, value: str) -> tuple[str, str]:
        return (pattern, hashlib.sha256(value.encode()).hexdigest())
    exempted_matches: set[tuple[str, str]] = set()
    seen_exact: set[tuple[str, str]] = set()
    _matched_texts: list[str] = []
    # Audit25 platform L8: identical CLEAN lines are judged
    # once -- a repeated grouped-encoded line otherwise pays
    # every pattern per copy. Only lines that produced no
    # finding and no seen/exempted side effect are cached,
    # so findings, counts and cross-line suppression are
    # byte-identical; the cache is capped.
    _clean_lines: set[str] = set()
    _lines = text.splitlines()
    _single_line_normalized = None
    _scanned_lines: set[str] = set()
    for line_no, raw_line in enumerate(_lines, start=1):
        if raw_line in _clean_lines:
            continue
        _before = (len(findings), len(seen_exact),
                   len(exempted_matches))
        line = _normalize(raw_line)
        _scanned_lines.add(line)
        if len(_lines) == 1 and raw_line == text:
            # Audit26 L6: whole-text normalize below is the
            # same call on the same string; reuse it.
            _single_line_normalized = line
        exemption = _exemption_for_line(line) if allow_exemptions else None

        exempted = {"used": False}

        def exempt(pattern: str, end: int, value: str = "") -> bool:
            # Audit2 Low 18: one marker exempts ONE match, not every
            # match of that pattern on the line.
            if exemption is not None and exemption[0] == pattern \
                    and end <= exemption[1] and not exempted["used"]:
                exempted["used"] = True
                # Audit7 M4: remember the exempted match so the
                # cross-line re-scan below does not re-report this
                # one documented example -- and only this one.
                if value:
                    exempted_matches.add(_exact(pattern, value))
                return True
            return False

        key_starts: list[int] = []
        key_ends: list[int] = []
        # Audit24 platform M2: prefilters only on long lines,
        # where regex backtracking can blow up; short lines
        # run every pattern exactly as before.
        lowered = line.lower() if len(line) >= 128 else None
        lowered_bigrams = _bigrams(lowered)
        for index, (name, rx) in enumerate(_PATTERNS):
            if lowered is not None and not _pattern_may_match(
                    index, lowered, lowered_bigrams,
                    text=line):
                continue
            # Audit38 L5: dense-repeat provider text
            # takes pattern-54 spans from anchored
            # candidate starts (see helper); every
            # other pattern/line keeps finditer.
            _spans54 = _audit38_dense54_spans(
                line, lowered) if index == 54 \
                and lowered is not None else None
            _matches = _spans54 if _spans54 is not None \
                else [(m.start(), m.end())
                      for m in rx.finditer(line)]
            for _mstart, _mend in _matches:
                _mtext = line[_mstart:_mend]
                if name in ("credential-assignment", "labelled-hex-secret") \
                        and _intervals_overlap(
                            key_starts, key_ends, _mstart, _mend):
                    continue  # same secret already reported by its shape
                if name not in ("credential-assignment",
                                "labelled-hex-secret", "india-pan",
                                "india-aadhaar", "india-mobile", "upi-id"):
                    _intervals_add(key_starts, key_ends,
                                   _mstart, _mend)
                if (allow_fixtures and _is_allowlisted(name, _mtext)) \
                        or exempt(name, _mend, _mtext):
                    continue
                if name in _DIGIT_SHAPE_PATTERNS and \
                        _inside_hex_token(line, _mstart, _mend):
                    continue  # digit run inside a hash, not PII
                seen_exact.add(_exact(name, _mtext))
                _matched_texts.append(_mtext)
                findings.append(Finding(name, source, line_no, _redact(_mtext)))
        # Audit26 L6: email needs @, card needs a digit.
        for m in _EMAIL_RE.finditer(line) if "@" in line else ():
            if (allow_fixtures
                    and _is_allowlisted("email-address", m.group(0))) \
                    or exempt("email-address", m.end()):
                continue
            findings.append(Finding("email-address", source, line_no,
                                    _redact(m.group(0))))
        for m in _CARD_CANDIDATE_RE.finditer(line) \
                if re.search(r"[0-9]", line) else ():
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and _luhn_ok(digits) \
                    and not _inside_hex_token(line, m.start(), m.end()) \
                    and not exempt("payment-card-number", m.end()):
                findings.append(Finding("payment-card-number", source, line_no,
                                        _redact(digits)))
        for f, end in _high_entropy_findings(line, source, line_no):
            if not exempt("high-entropy-token", end):
                findings.append(f)
        if _before == (len(findings), len(seen_exact),
                       len(exempted_matches)) \
                and len(raw_line) <= 16384 \
                and len(_clean_lines) < 8192:
            _clean_lines.add(raw_line)
    # Audit27 platform M1: CSV-header / name-newline shapes
    # are whole-text, judged on the normalized text.
    _ml_text = _single_line_normalized \
        if _single_line_normalized is not None \
        else _normalize(text)
    _ml_value = _audit27_multiline_hit(_ml_text)
    if _ml_value is None:
        # Audit28 platform M1 shapes are whole-text (the
        # per-line pass splits on \r/\v/\f/U+2028, and
        # normalisation mangles i18n names, so judge the
        # raw text beside the normalised copy).
        # Audit34 L5: identical normalised text is
        # the same pure audit28 pass; judge it once.
        _ml_value = _audit28_hit(text) or (
            None if _ml_text == text
            else _audit28_hit(_ml_text))
        if _ml_value is not None and any(
                _ml_value in matched
                for matched in _matched_texts):
            # Same secret already reported per-line; the
            # Audit28 arm must not double-count it.
            _ml_value = None
    if _ml_value is None and "\n" in _ml_text:
        # Structured multiline arms (multipart field body,
        # ansible-vault/age headers) live in pattern 54;
        # per-line scanning and the newline-joined variant
        # both miss them, so judge the whole text once.
        _ml_lowered = (_ml_text.lower()
            if len(_ml_text) >= 128 else None)
        if _ml_lowered is None or _pattern_may_match(
                54, _ml_lowered, _bigrams(_ml_lowered),
                text=_ml_text):
            for _ml_m in _PATTERNS[54][1].finditer(_ml_text):
                if "\n" in _ml_m.group(0):
                    _ml_value = _ml_m.group(0)
                    break
    if _ml_value is not None and not (
            allow_fixtures and _is_allowlisted(
                "credential-assignment", _ml_value)) and not (
            allow_exemptions and any(
                (lambda ex: ex is not None and ex[0] ==
                 "credential-assignment")(
                     _exemption_for_line(_normalize(_l)))
                for _l in _lines)):
        _ml_key = _exact("credential-assignment", _ml_value)
        if _ml_key not in seen_exact:
            seen_exact.add(_ml_key)
            findings.append(Finding(
                "credential-assignment", source, 1,
                _redact(_ml_value)))
    # A key split across lines (audit2 M13) evades every per-line
    # pattern. Re-scan the newline-joined normalized text for key
    # shapes only, and report shapes not already found on one line.
    # Audit7 M4: this runs in the default (docs) scan too -- an
    # exemption suppresses only its own single-line match (tracked
    # above), it never disables the whole cross-line pass.
    # Audit8 M7: split shapes -- bare newline, indented
    # continuation, adjacent/concatenated quoted strings -- plus
    # base64 of a key. Re-scan joined variants for key shapes.
    # Audit8 L1: suppression keys on exact values (seen_exact),
    # not redactions.
    normalized = _single_line_normalized \
        if _single_line_normalized is not None \
        else _normalize(text)

    def _joined_variants(source_text: str) -> list[str]:
        joined = [source_text.replace("\r", "").replace("\n", "")]
        if "\n" in source_text or '"' in source_text \
                or "'" in source_text:
            squashed = re.sub(r"\n[ \t]*", "", source_text)
            squashed = re.sub(r"""(["'`])\s*\+\s*\1""", "", squashed)
            squashed = re.sub(r"""(["'`])\s+\1""", "", squashed)
            squashed = re.sub(
                r"(?<=[A-Za-z0-9_\-])[\"\'`]{1,2}(?=[A-Za-z0-9_\-])",
                "", squashed)
            joined.append(squashed.replace("\n", ""))
        return joined

    variants = _joined_variants(normalized)
    # Audit12 platform L1: comment-split shapes. Both readings of a
    # block comment are tried -- first-close (C/JS) and nested
    # (Rust/Haskell/OCaml) -- because the scanner is
    # language-agnostic and either reading can be the one that
    # rejoins the secret. Identical results (the common case) are
    # scanned once; a text with no strippable comment adds nothing.
    if _COMMENT_CANDIDATE_RE.search(normalized):
        stripped_variants = {
            _strip_comments(normalized, nested=nested)
            for nested in (False, True)}
        for stripped in stripped_variants:
            if stripped != normalized:
                variants.extend(_joined_variants(stripped))
    variants = list(dict.fromkeys(variants))
    seen = seen_exact | exempted_matches
    key_patterns = [(index, name, rx)
                    for index, (name, rx) in enumerate(_PATTERNS)
                    if name not in _DIGIT_SHAPE_PATTERNS and name not in (
                        "india-pan", "upi-id", "credential-assignment",
                        "labelled-hex-secret",
                        "connection-string-password")]
    # Audit24 platform M1: a decoded assignment (base64/base32/
    # hex of password=<value>) is a credential shape too; the
    # joined-text exclusion above stays (joining manufactures
    # assignments), but encoded plains are judged whole, like
    # the board mirror already does.
    encoded_patterns = key_patterns + [
        (index, name, rx)
        for index, (name, rx) in enumerate(_PATTERNS)
        if name in ("credential-assignment",
                    "labelled-hex-secret")]
    # Audit25 platform M2: a quoted-printable soft break is an
    # explicit line continuation, not a manufactured join --
    # pass=\nword=<value> is one assignment in mail text.
    # _normalize already removed the soft break; judge the
    # resulting lines (other newlines intact, so no cross-line
    # assignment is manufactured) for credential shapes when
    # one was present.
    if "=\n" in text or "=\r\n" in text:
        for qp_line_no, qp_line in enumerate(
                normalized.splitlines(), 1):
            qp_exemption = _exemption_for_line(qp_line) \
                if allow_exemptions else None
            qp_lowered = qp_line.lower() \
                if len(qp_line) >= 128 else None
            qp_bigrams = _bigrams(qp_lowered)
            for index, name, rx in encoded_patterns:
                if qp_lowered is not None and not \
                        _pattern_may_match(index, qp_lowered,
                                           qp_bigrams,
                                           text=qp_line):
                    continue
                for m in rx.finditer(qp_line):
                    if allow_fixtures and _is_allowlisted(
                            name, m.group(0)):
                        continue
                    if qp_exemption is not None \
                            and qp_exemption[0] == name \
                            and m.end() <= qp_exemption[1]:
                        continue
                    key = _exact(name, m.group(0))
                    if key not in seen:
                        seen.add(key)
                        findings.append(Finding(
                            name, source, qp_line_no,
                            _redact(m.group(0))))
    for joined in variants:
        # Audit26 L6: a joined variant identical to a line
        # already scanned with every pattern cannot report
        # a new key shape (hits are in seen/exempted, or
        # allowlisted again here). Skip the rescan.
        if joined in _scanned_lines:
            continue
        joined_lowered = joined.lower() if len(joined) >= 128 \
            else None
        joined_bigrams = _bigrams(joined_lowered)
        for index, name, rx in key_patterns:
            if joined_lowered is not None and not \
                    _pattern_may_match(index, joined_lowered,
                                       joined_bigrams,
                                       text=joined):
                continue
            for m in rx.finditer(joined):
                if allow_fixtures and _is_allowlisted(name, m.group(0)):
                    continue
                key = _exact(name, m.group(0))
                if key not in seen:
                    seen.add(key)
                    findings.append(Finding(name, source, 1,
                                            _redact(m.group(0))))
    # Base64/hex of a key shape: decode candidate tokens one
    # level and scan the printable result for key shapes only.
    # Audit10 platform M3 + Audit11 platform M1: wrapped/grouped
    # forms (uniform or irregular wrap, short groups, punctuation
    # or QP separators, colon/space-grouped hex) join the same
    # pass via _encoded_plain_segments; a hit that is a substring
    # of an already-reported same-pattern hit is not reported
    # twice.
    _encoded_hits: list[tuple[str, str]] = []
    # Audit26 platform L6: the same (kind, depth, plain)
    # reached via contiguous + grouped passes reports the
    # same hits, all already in `seen` -- skip the repeat
    # scan and its second-level decode. Exact: findings
    # are keyed on seen, which only grows.
    _reported_plains: set[tuple[str, int, str]] = set()

    def _report_encoded(kind: str, plain: str,
                        _depth: int = 0) -> None:
        _plain_key = (kind, _depth, plain)
        if _plain_key in _reported_plains:
            return
        _reported_plains.add(_plain_key)
        plain_lowered = plain.lower() if len(plain) >= 128 \
            else None
        plain_bigrams = _bigrams(plain_lowered)
        for index, name, rx in encoded_patterns:
            if plain_lowered is not None and not \
                    _pattern_may_match(index, plain_lowered,
                                       plain_bigrams,
                                       text=plain):
                continue
            for hit in rx.finditer(plain):
                # Audit24 platform M2: substring dedup is capped;
                # past the cap an exact-duplicate check (seen)
                # still applies and a substring hit may report
                # twice -- never fewer findings.
                if len(_encoded_hits) <= 512 and any(
                        n == name and hit.group(0) in prev
                        for n, prev in _encoded_hits):
                    continue
                key = _exact(name, hit.group(0))
                if key not in seen:
                    seen.add(key)
                    _encoded_hits.append((name, hit.group(0)))
                    findings.append(Finding(
                        kind + "-" + name, source, 1,
                        _redact(hit.group(0))))
        # Audit17 platform L2: one bounded second decode level
        # (double-encoded key), mirror of the board pass.
        if _depth == 0:
            for decoded in _second_level_plains(plain):
                _report_encoded(kind + "-base64", decoded, 1)

    # Audit25 platform L8: one encoded-pass budget across
    # contiguous + grouped decoding, identical tokens deduped.
    # Overflow fails closed with a budget finding below --
    # never a clean scan by skipping the bulk.
    _budget = {"remaining": _ENCODED_BUDGET_CHARS,
               "overflow": False}
    _seen_tokens: set[str] = set()

    def _spend_token(token: str, quantum: int) -> str:
        if token in _seen_tokens:
            return ""
        _seen_tokens.add(token)
        if len(token) > _budget["remaining"]:
            _budget["overflow"] = True
            allowed = max(0, _budget["remaining"])
            allowed -= allowed % quantum
            token = token[:allowed]
        _budget["remaining"] -= len(token)
        return token

    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", normalized):
        token = _spend_token(m.group(0), 4)
        if len(token) < 24 or len(token) % 4 == 1:
            continue
        try:
            plain = base64.b64decode(
                token + "=" * (-len(token) % 4),
                validate=True).decode("ascii")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _printable_text(plain):
            _report_encoded("base64", plain)
    # Audit9 platform L2: contiguous hex of a key shape.
    for m in re.finditer(
            r"(?<![0-9A-Za-z])[0-9a-fA-F]{48,}(?![0-9A-Za-z])",
            normalized):
        token = _spend_token(m.group(0), 2)
        if len(token) < 48 or len(token) % 2:
            continue
        try:
            plain = bytes.fromhex(token).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_text(plain):
            _report_encoded("hex", plain)
    _overflow: list = []
    for kind, plain in _encoded_plain_segments(
            normalized,
            budget_chars=max(0, _budget["remaining"]),
            overflow=_overflow):
        _report_encoded(kind, plain)
    if _budget["overflow"] or _overflow:
        findings.append(Finding(
            "encoded-scan-budget", source, 1,
            "encoded pass budget exceeded; split the file "
            "or remove grouped-encoded bulk"))
    return findings


# Audit2 Low 18: .git is scanned too (config/hooks/refs are text and
# can carry a credential); only the compressed object store and the
# binary index are skipped -- history scanning is a separate gate.
# Audit7 L5: __pycache__/node_modules/.venv were skipped WHOLESALE,
# so a key in __pycache__/x.txt scanned clean. Text files inside
# them are now scanned like anywhere else; binary artefacts (.pyc,
# .so, ...) are skipped with a recorded warning instead of silence.
_SKIP_DIRS = {"__pycache__", "node_modules", ".venv"}
_GIT_SKIP = {"objects"}
_GIT_SKIP_FILES = {"index"}
_TEXT_SUFFIXES_IN_SKIPPED = {
    ".txt", ".md", ".markdown", ".rst", ".py", ".js", ".ts", ".mjs",
    ".cjs", ".json", ".jsonl", ".yml", ".yaml", ".toml", ".ini",
    ".cfg", ".env", ".sh", ".html", ".css", ".xml", ".csv", ".log",
    ".key", ".pem",
}
# Warnings from the most recent scan_paths call (skipped non-regular
# files, unscanned binaries in skipped dirs). main() prints them;
# library callers may pass their own list via ``warnings=``.
LAST_SCAN_WARNINGS: list[str] = []


_EXEMPTION_SUFFIXES = {".md", ".markdown", ".txt", ".rst"}


def _exemptions_allowed_for_path(path: str) -> bool:
    """`scan-allow:` is honoured only where pattern-shape examples belong:
    docs and test files. Production code, JSON/JSONL (incl. the ledger
    file itself) and config can never exempt themselves (audit H3)."""
    # Audit8 L1: normalise first -- "repo/tests/../gharbase/app.py"
    # has a tests component that .. cancels; it must not enable
    # exemptions for the production file it actually names.
    normalised = posixpath.normpath(
        path.replace(os.sep, "/").replace("\\", "/"))
    parts = normalised.split("/")
    name = parts[-1].lower()
    if "tests" in parts[:-1] or name.startswith("test_") \
            or name.endswith("_test.py"):
        return True
    return os.path.splitext(name)[1] in _EXEMPTION_SUFFIXES


# Audit11 platform M2: a single file is read whole, so cap the
# read and fail closed past it -- an unscanned huge file must
# block publishing, never scan clean by being skipped. The cap
# is far above every file this repo ships (largest < 1 MiB).
_MAX_SCAN_FILE_BYTES = 16 * 1024 * 1024


def _wide_encoding(raw: bytes) -> str | None:
    """Audit22 platform L1: sniff UTF-16/32 (BOM or NUL lanes).

    A UTF-16/32 file decoded as lossy UTF-8 puts every ASCII
    character on its own line, so assignment/PII patterns
    never saw the text and the file scanned clean (only
    joined key shapes blocked). BOMs decide outright; with
    no BOM, the NUL-lane pattern of mostly-ASCII text does.
    Mostly-non-ASCII wide text may not sniff confidently --
    the caller then also scans a NUL-stripped variant, which
    still reconstructs the ASCII shapes. Returns a codec
    name or None."""
    if raw.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return "utf-32"
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    if b"\x00" not in raw:
        return None

    def nul_frac(lane: bytes) -> float:
        return lane.count(0) / len(lane) if lane else 0.0

    if len(raw) >= 8:
        lanes = [nul_frac(raw[i::4]) for i in range(4)]
        if min(lanes[1:]) >= 0.6 and lanes[0] <= 0.2:
            return "utf-32-le"
        if min(lanes[:3]) >= 0.6 and lanes[3] <= 0.2:
            return "utf-32-be"
    if len(raw) >= 4:
        even, odd = nul_frac(raw[0::2]), nul_frac(raw[1::2])
        if odd >= 0.6 and even <= 0.2:
            return "utf-16-le"
        if even >= 0.6 and odd <= 0.2:
            return "utf-16-be"
    return None


def _scan_one_file(path: str, allow_exemptions: bool) -> list[Finding]:
    # Low 18: extension/NUL no longer skip a file -- a secret
    # pasted into x.png or after a NUL byte still blocks.
    # Bytes decode lossily; pattern shapes are ASCII.
    with open(path, "rb") as fh:
        raw = fh.read(_MAX_SCAN_FILE_BYTES + 1)
    if len(raw) > _MAX_SCAN_FILE_BYTES:
        return [Finding("file-too-large-to-scan", path, 1,
                        f"***({len(raw)}+ bytes)") ]
    # Audit22 platform L1: a wide-encoded file is scanned in
    # its real decoding AND the old lossy UTF-8 reading (a
    # UTF-8 secret appended to a UTF-16 file still blocks);
    # a NUL-bearing file that does not sniff as wide also
    # gets a NUL-stripped reading. Findings de-duplicate on
    # (pattern, line, redaction); line numbers agree across
    # readings because newlines survive every decoding.
    texts = []
    wide = _wide_encoding(raw)
    if wide is not None:
        texts.append(raw.decode(wide, errors="replace"))
    elif raw.startswith(codecs.BOM_UTF8):
        texts.append(raw.decode("utf-8-sig", errors="replace"))
    texts.append(raw.decode("utf-8", errors="replace"))
    if wide is None and b"\x00" in raw:
        texts.append(raw.replace(b"\x00", b"").decode(
            "utf-8", errors="replace"))
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()
    for text in dict.fromkeys(texts):
        # Control bytes become separators so a secret glued
        # to binary bytes still sits on a word boundary.
        text = re.sub(r"[^\x09\x0a\x20-\x7e\u0080-\uffff]",
                      "\n", text)
        for finding in scan_text(
                text, path,
                allow_exemptions=allow_exemptions
                and _exemptions_allowed_for_path(path)):
            key = (finding.pattern, finding.line_no,
                   finding.redacted)
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    return findings


def scan_paths(paths: list[str], *,
               allow_exemptions: bool = True,
               warnings: list[str] | None = None,
               _visited_dirs: set[str] | None = None) -> list[Finding]:
    """Scan files/dirs. A nonexistent path is an error (exit 2 in
    main); a FIFO/socket/device/broken symlink inside a scanned
    tree is skipped with a warning (Audit7 L5: one FIFO used to
    abort the whole scan with a raw FileNotFoundError, and opening
    it would have hung). Audit8 L1: a nested symlinked directory is
    descended into (os.walk alone silently skipped it, so a secret
    inside scanned clean); a symlink cycle is reported, not looped."""
    if warnings is None:
        warnings = LAST_SCAN_WARNINGS
        warnings.clear()
    if _visited_dirs is None:
        _visited_dirs = set()
    findings: list[Finding] = []
    for path in paths:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise FileNotFoundError(path) from exc
        if _stat.S_ISDIR(st.st_mode) or (
                _stat.S_ISLNK(st.st_mode) and os.path.isdir(path)):
            real = os.path.realpath(path)
            # Only a symlinked dir can cycle back; an explicitly
            # named real dir is always scanned as asked.
            if _stat.S_ISLNK(st.st_mode) and real in _visited_dirs:
                warnings.append(
                    f"{path}: directory already scanned via another "
                    "path (symlink cycle?) skipped")
                continue
            _visited_dirs.add(real)
            warned_binary_dirs: set[str] = set()
            for root, dirs, files in os.walk(path):
                root_real = os.path.realpath(root)
                if root != path and root_real in _visited_dirs:
                    # Already scanned through a symlinked dir above;
                    # do not double-report the same tree.
                    dirs[:] = []
                    continue
                _visited_dirs.add(root_real)
                # Audit8 L1: os.walk does not descend symlinked
                # subdirs; scan each target explicitly (the visited
                # set above stops cycles) instead of skipping it.
                for d in list(dirs):
                    full_d = os.path.join(root, d)
                    if os.path.islink(full_d) and os.path.isdir(full_d):
                        dirs.remove(d)
                        findings.extend(scan_paths(
                            [full_d], allow_exemptions=allow_exemptions,
                            warnings=warnings,
                            _visited_dirs=_visited_dirs))
                parts = root.replace(os.sep, "/").split("/")
                in_git = ".git" in parts
                in_skipped = any(part in _SKIP_DIRS for part in parts)
                dirs[:] = [d for d in dirs
                           if not (in_git and d in _GIT_SKIP)
                           and not (d == "objects"
                                    and os.path.basename(root) == ".git")]
                for name in sorted(files):
                    if in_git and name in _GIT_SKIP_FILES:
                        continue
                    full = os.path.join(root, name)
                    if in_skipped:
                        suffix = os.path.splitext(name)[1].lower()
                        if suffix not in _TEXT_SUFFIXES_IN_SKIPPED \
                                and name != ".env":
                            if root not in warned_binary_dirs:
                                warned_binary_dirs.add(root)
                                warnings.append(
                                    f"{root}: binary files in skipped "
                                    "dir not scanned (text files were)")
                            continue
                    findings.extend(scan_paths(
                        [full], allow_exemptions=allow_exemptions,
                        warnings=warnings,
                        _visited_dirs=_visited_dirs))
        elif _stat.S_ISREG(st.st_mode) or (
                _stat.S_ISLNK(st.st_mode) and os.path.isfile(path)):
            findings.extend(_scan_one_file(path, allow_exemptions))
        elif _stat.S_ISLNK(st.st_mode):
            warnings.append(f"{path}: broken symlink skipped")
        else:
            warnings.append(
                f"{path}: non-regular file skipped (FIFO/socket/device)")
    return findings


def main(argv: list[str]) -> int:
    if any(a in ("--help", "-h") for a in argv):
        print(__doc__.strip())
        return 0
    allow_exemptions = True
    paths = []
    for arg in argv:
        if arg == "--no-exemptions":
            allow_exemptions = False
        else:
            paths.append(arg)
    if not paths:
        print("usage: python3 scanner.py [--no-exemptions] <file-or-dir> [...]",
              file=sys.stderr)
        return 2
    warnings: list[str] = []
    try:
        findings = scan_paths(paths, allow_exemptions=allow_exemptions,
                              warnings=warnings)
    except OSError as exc:
        print(f"scanner error: {exc}", file=sys.stderr)
        return 2
    for warning in warnings:
        print(f"scanner warning: {warning}", file=sys.stderr)
    for f in findings:
        print(f"BLOCKED {f}")
    if findings:
        print(f"scanner: {len(findings)} finding(s) — do not publish. "
              "Remove the value, rotate it if it was real, and re-scan.")
        return 1
    print("scanner: clean (no known secret/PII patterns found)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
