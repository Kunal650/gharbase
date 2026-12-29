"""Open-books ledger for "10,000 Agents, Ek Cloud" (GharBase) — Task 32.

Append-only JSONL (``open-books.jsonl``), hash-chained exactly like the
Wave 2 Task 9 task ledger (see ``chain.py``). Every rupee in/out is one
entry; corrections are new entries that reference the entry they correct
(never silent edits), and a correction can move a total DOWN in public.

Entry fields (allowlist — unknown fields are refused, so a new field
cannot leak until the schema is reviewed):

    date            YYYY-MM-DD (IST)
    type            opening | revenue | cost | user
    amount_paise    integer paise (₹1 = 100 paise). Revenue/cost > 0;
                    opening/user == 0; negative only on a correction.
    category        locked per type (see CATEGORIES)
    counterparty    ANONYMISED only: "none", "Customer #3", "Donor #1",
                    "User #1", or a service/company name for costs.
                    Never a private person's name, UPI ID, phone, email,
                    PAN, Aadhaar, account or card number.
    note            plain-language what/why, <= 280 chars
    corrects        entry_id this entry corrects, or null
    approved_by     "Kunal" required for every cost (₹0-budget rule:
                    no spend without his exact approval); else null

``user`` entries exist so the honest board's user count is also derived
from data, never typed: one entry per evidenced real external user
(Task 4 definition), counterparty "User #N", amount 0. A customer is
not automatically a user and is never counted as one.

Scanner: every text field is checked against secret/PII patterns
(mirroring Wave 2 Task 9 ``scanner.py``: PAN, Aadhaar, Indian mobile,
UPI handles, email, card numbers, key/token shapes, long digit runs)
BEFORE append, and again on every validate/render. A hit refuses the
append and leaves the file untouched. Findings are reported redacted —
the matched value is never printed or stored. Honest limit: pattern
scanning catches known shapes, not every secret; it is one gate among
several (boss review, anonymised-counterparty allowlist).

Opening entry: revenue ₹0 / cost ₹0 / users 0, dated 2026-12-27, so the
books are never blank or ambiguous. Zeros are shown as zeros.

Stdlib only. No publish/push/spend happens here.

Usage:
    python3 open_books.py init    --books public/open-books.jsonl
    python3 open_books.py append  --books public/open-books.jsonl \
        --date 2027-01-05 --type revenue --amount-paise 299900 \
        --category setup-service --counterparty "Customer #1" \
        --note "Setup sprint, settled"
    python3 open_books.py verify  --books public/open-books.jsonl
    python3 open_books.py totals  --books public/open-books.jsonl
    python3 open_books.py render  --books public/open-books.jsonl \
        --out public/OPEN-BOOKS.md
Exit codes: 0 ok · 1 validation/scan failure (nothing written) · 2 usage/IO.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone

import chain
import scanner as scanner_mod

PREFIX = "B"
OPENING_DATE = "2026-12-27"

TYPES = {"opening", "revenue", "cost", "user"}
CATEGORIES = {
    "opening": {"opening"},
    "revenue": {"setup-service", "support", "donation", "other"},
    "cost": {"hosting", "domain", "tools", "other"},
    "user": {"users"},
}
ALLOWED_FIELDS = {"date", "type", "amount_paise", "category", "counterparty",
                  "note", "corrects", "approved_by"}
RESERVED_FIELDS = {"seq", "entry_id", "prev_hash", "hash"}

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ENTRY_ID_RE = re.compile(r"^B-\d{6}$")
# Anonymised counterparty shapes (allowlist, not blocklist).
_ANON_RE = re.compile(r"^(Customer|Donor|User) #[1-9]\d{0,8}( \([A-Za-z0-9 ,\-]{1,40}\))?$")
# Service/company name for costs: words, digits, dots, &, -, — no @, no
# long digit runs (scanner also checks), must start with a letter.
_COMPANY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 .&\-]{1,59}$")


class BooksError(chain.ChainError):
    """Open-books validation failure."""


class PIIBlocked(BooksError):
    """Entry text matched the secret/PII scanner; append refused."""


# --------------------------------------------------------------------------
# Secret / PII scanner (mirrors Wave 2 Task 9 scanner.py pattern shapes)
# --------------------------------------------------------------------------

def _redact(value: str) -> str:
    # Fuzz round 26 (Task 464): absurd values leaked raw
    # TypeError from len(); a redaction helper must never crash
    # (or echo) on the shape it is hiding.
    if not isinstance(value, str):
        return "***(0 chars)"
    head = value[:4] if len(value) > 8 else ""
    try:
        head.encode("utf-8")
    except UnicodeEncodeError:
        head = ""
    return f"{head}***({len(value)} chars)"


def _luhn_ok(digits: str) -> bool:
    # Fuzz round 14: mirror scanner fail-closed shape.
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


_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private-key-block",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
                r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("openai-style-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
                       r"\.[A-Za-z0-9_\-]{10,}\b")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-\.]{20,}")),
    ("credential-assignment",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|password|passwd|pwd|token|"
                r"auth[_-]?key|access[_-]?key|private[_-]?key)\b"
                r"\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
    ("connection-string-password",
     re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s:@]{4,}@")),
    # Indian PII shapes (privacy line, wave1/task04-transparency.md §8).
    # PAN is case-insensitive here: a lower-case PAN is still a PAN.
    ("india-pan", re.compile(r"\b[A-Za-z]{5}[0-9]{4}[A-Za-z]\b")),
    ("india-aadhaar-spaced", re.compile(r"\b[2-9][0-9]{3} [0-9]{4} [0-9]{4}\b")),
    ("india-mobile",
     re.compile(r"(?<!\d)(?:\+91[\s\-]?)?[6-9][0-9]{9}(?!\d)")),
    # Any UPI-shaped handle, not only known bank suffixes: name-at-word with
    # no dot-TLD. Real emails are caught by the email pattern below.
    ("upi-id",
     re.compile(r"\b[A-Za-z0-9.\-_]{2,}@[A-Za-z]{2,}\b(?!\.[A-Za-z])")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}\b")),
    # Bank-account / transaction-id shaped long digit runs.
    ("long-digit-run", re.compile(r"(?<!\d)\d{11,}(?!\d)")),
]
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")


def scan_text(text: str) -> list[str]:
    """Return redacted finding labels for secret/PII shapes in ``text``.

    Delegates to the canonical scanner (audit2 M13: this module's old
    narrower copy missed Slack tokens, high-entropy, grouped PII and
    dotted cards) with exemptions AND fixture allowlists disabled —
    books entries get no demo-fixture pass. Long digit runs (bank
    account / transaction ids) stay a books-only extra check."""
    if not isinstance(text, str):
        raise BooksError("scan_text needs text")
    findings = [f"[{f.pattern}] {f.redacted}" for f in
                scanner_mod.scan_text(text, source="open-books",
                                      allow_exemptions=False,
                                      allow_fixtures=False)]
    for name, pattern in _PATTERNS:
        if name != "long-digit-run":
            continue
        for m in pattern.finditer(text):
            findings.append(f"[{name}] {_redact(m.group(0))}")
    return findings


def canonical_counterparty(counterparty: str) -> str:
    """'User #01' and 'User #1' are the same user (audit2 M12)."""
    if not isinstance(counterparty, str):
        raise BooksError("counterparty must be text")
    # Fuzz round 26: empty/multi-line/huge counterparty passed
    # canonicalisation verbatim; field validation caps it at
    # one line <=60 chars, judge the same shape here. The
    # User #<digits> shape stays exempt from the length cap so
    # an absurd digit run still canonicalises encodably
    # (round 7) instead of reaching int() or the Markdown.
    if not counterparty.strip() or "\n" in counterparty or (
            len(counterparty) > 60
            and not re.match(r"^(Customer|Donor|User) #\d+$",
                             counterparty)):
        raise BooksError("counterparty must be one line, <= 60 chars")
    # Fuzz round 7: an absurd digit run must not reach int() (4300-digit
    # limit) and a surrogate must not pass into generated Markdown.
    counterparty = counterparty.encode(
        "utf-8", errors="replace").decode("utf-8")
    m = re.match(r"^(Customer|Donor|User) #(\d{1,18})( \(.*\))?$",
                 counterparty)
    if not m:
        return counterparty
    return f"{m.group(1)} #{int(m.group(2))}{m.group(3) or ''}"


def _scan_entry(entry: dict) -> None:
    visible = {k: v for k, v in entry.items() if k not in RESERVED_FIELDS}
    findings = scan_text(chain.canonical(visible))
    # Audit8 M7: secret split across fields (note/counterparty).
    joined = "".join(str(visible[k]) for k in sorted(visible)
                     if isinstance(visible[k], str))
    findings += [
        f"[{f.pattern}] {f.redacted}" for f in
        scanner_mod.scan_text(joined, source="open-books",
                              allow_exemptions=False,
                              allow_fixtures=False)
        if f.pattern in scanner_mod.KEY_SHAPE_PATTERN_NAMES
        or f.pattern.startswith(
                ("base64-", "base32-", "hex-"))]
    if findings:
        raise PIIBlocked(
            "entry blocked by secret/PII scanner: " + "; ".join(findings)
            + " — remove the value; transparency never publishes personal "
              "data (counterparty must be anonymised, e.g. 'Customer #1')")


# --------------------------------------------------------------------------
# Field + semantic validation
# --------------------------------------------------------------------------

def _validate_fields(entry: dict) -> None:
    unknown = set(entry) - ALLOWED_FIELDS - RESERVED_FIELDS
    if unknown:
        raise BooksError(
            f"unknown field(s) {sorted(unknown)} — allowlist only "
            f"{sorted(ALLOWED_FIELDS)}; a new field needs a reviewed "
            "schema change so nothing can leak by accident")
    d = entry.get("date")
    if not isinstance(d, str) or not _DATE_RE.match(d):
        raise BooksError(f"date must be YYYY-MM-DD, got {d!r}")
    try:
        parsed_date = date.fromisoformat(d)
    except ValueError:
        raise BooksError(f"date is not a real date: {d!r}") from None
    # Audit8 M3: mirror the runtime board (future horizon, amount
    # cap, anon shapes) -- an append the board rejects bricks it.
    if parsed_date > datetime.now(timezone.utc).date() \
            + timedelta(days=31):
        raise BooksError(
            "date is more than 31 days in the future — the board "
            "refuses future-dated entries, so append does too")
    typ = entry.get("type")
    if typ not in TYPES:
        raise BooksError(f"type must be one of {sorted(TYPES)}, got {typ!r}")
    amount = entry.get("amount_paise")
    if isinstance(amount, int) and not isinstance(amount, bool) \
            and abs(amount) > 10 ** 14:
        raise BooksError(
            "amount_paise exceeds the 100000000000000-paise "
            "sanity cap (board cap, Audit8 M3)")
    if not isinstance(amount, int) or isinstance(amount, bool):
        raise BooksError(
            f"amount_paise must be an integer number of paise, got "
            f"{amount!r} (floats/rupees-as-decimals are refused: money "
            "rounding must never be ambiguous)")
    corrects = entry.get("corrects")
    if corrects is not None and not (isinstance(corrects, str)
                                     and _ENTRY_ID_RE.match(corrects)):
        raise BooksError("corrects must be an entry_id like B-000001 or null")
    if typ in ("opening", "user") and amount != 0:
        raise BooksError(f"{typ} entries carry amount_paise 0, got {amount}")
    if typ in ("revenue", "cost"):
        if corrects is not None and amount > 0:
            # Audit2 M12: a correction may only reduce/reverse the
            # corrected entry, never inflate it. Under-recorded
            # money is a new entry with its own note, so cumulative
            # corrections are bounded by the original amount.
            raise BooksError(
                "a correction amount must be negative (reduce or "
                "reverse only) — record under-counted money as a "
                "new entry, never by inflating a correction")
        if corrects is None and amount <= 0:
            raise BooksError(
                f"{typ} amount_paise must be > 0, got {amount} "
                "(a zero/negative movement is a correction: set corrects)")
        if corrects is not None and amount == 0:
            raise BooksError("a correction must move the total (amount != 0)")
    category = entry.get("category")
    if category not in CATEGORIES[typ]:
        raise BooksError(
            f"category {category!r} is not allowed for type {typ!r}; "
            f"allowed: {sorted(CATEGORIES[typ])}")
    counterparty = entry.get("counterparty")
    if not isinstance(counterparty, str) or not counterparty.strip():
        raise BooksError("counterparty is required (anonymised)")
    if "\n" in counterparty or len(counterparty) > 60:
        raise BooksError("counterparty must be one line, <= 60 chars")
    if typ == "opening" and counterparty != "none":
        raise BooksError("opening counterparty must be 'none'")
    if typ == "user" and not re.match(r"^User #[1-9]\d{0,8}$", counterparty):
        raise BooksError(
            "user counterparty must be anonymised as 'User #N' — never a "
            "name, email, or handle")
    if typ in ("revenue", "user") and counterparty != \
            canonical_counterparty(counterparty):
        raise BooksError(
            "counterparty must be in canonical form (e.g. 'User #1', "
            "never 'User #01') — one identity, one spelling (audit2 M12)")
    if typ == "revenue" and not _ANON_RE.match(counterparty):
        raise BooksError(
            "revenue counterparty must be anonymised as 'Customer #N' or "
            "'Donor #N' — never a private individual's name or UPI ID")
    if typ == "cost" and not _COMPANY_RE.match(counterparty):
        raise BooksError(
            "cost counterparty must be a service/company name only "
            "(letters, digits, spaces, dots, &, -) — never a person, "
            "UPI ID, phone, or account")
    note = entry.get("note")
    if not isinstance(note, str) or not note.strip():
        raise BooksError("note is required (plain-language what/why)")
    if "\n" in note or len(note) > 280:
        raise BooksError("note must be one line, <= 280 chars")
    approved_by = entry.get("approved_by")
    if typ == "cost" and approved_by != "Kunal":
        raise BooksError(
            "every cost entry requires approved_by='Kunal' (₹0-budget "
            "rule: no spend without his exact approval)")
    if typ != "cost" and approved_by is not None:
        raise BooksError("approved_by is only for cost entries; use null")


def validate_books(entries: list[dict]) -> dict:
    """Full check before generating anything public. Returns totals.

    Enforces: hash chain, scanner clean, exactly one opening entry and
    it is first, corrections point at an earlier entry of the same type,
    each 'User #N' counted once, and cumulative revenue/cost never go
    negative (a correction cannot invent money back beyond what came in).
    """
    if not isinstance(entries, list):
        raise BooksError("open-books entries must be a list")
    chain.verify_chain(entries, PREFIX)
    if not entries:
        raise BooksError(
            "open books are empty — the opening ₹0/₹0 entry is required "
            "so the books are never blank or ambiguous (run: init)")
    for entry in entries:
        _validate_fields(entry)
        _scan_entry(entry)
    if entries[0]["type"] != "opening":
        raise BooksError("first entry must be the opening ₹0/₹0 entry")
    if sum(1 for e in entries if e["type"] == "opening") != 1:
        raise BooksError("exactly one opening entry is allowed")
    by_id: dict[str, dict] = {}
    seen_users: set[str] = set()
    effective: dict[str, int] = {}  # entry_id -> amount after corrections
    revenue = cost = 0
    prev_date = None
    for entry in entries:
        # Audit18 platform L10: dates never regress (mirror of
        # the runtime board fold), so validate/render refuse a
        # backdated entry, not only append.
        if prev_date is not None and entry["date"] < prev_date:
            raise BooksError(
                f"{entry['entry_id']}: date {entry['date']} goes "
                f"backwards (previous entry {prev_date}) — "
                "open-books dates never regress")
        prev_date = entry["date"]
        if entry.get("corrects") is not None:
            target = by_id.get(entry["corrects"])
            if target is None:
                raise BooksError(
                    f"{entry['entry_id']}: corrects {entry['corrects']} "
                    "which does not exist (or does not come before it)")
            if target["type"] != entry["type"]:
                raise BooksError(
                    f"{entry['entry_id']}: correction type {entry['type']!r} "
                    f"!= corrected entry's type {target['type']!r}")
            if target.get("corrects") is not None:
                raise BooksError(
                    f"{entry['entry_id']}: corrects a correction — "
                    "correct the original entry instead (audit2 M12)")
            if entry["type"] in ("revenue", "cost"):
                effective[entry["corrects"]] = \
                    effective.get(entry["corrects"],
                                  target["amount_paise"]) \
                    + entry["amount_paise"]
                if effective[entry["corrects"]] < 0:
                    raise BooksError(
                        f"{entry['entry_id']}: cumulative corrections "
                        f"exceed corrected entry {entry['corrects']} — "
                        "an entry cannot be corrected below zero")
        if entry["type"] == "user":
            canon = canonical_counterparty(entry["counterparty"])
            if canon in seen_users:
                raise BooksError(
                    f"{entry['entry_id']}: {canon} already "
                    "counted — one entry per evidenced user, never double")
            seen_users.add(canon)
        if entry["type"] == "revenue":
            revenue += entry["amount_paise"]
        elif entry["type"] == "cost":
            cost += entry["amount_paise"]
        if revenue < 0 or cost < 0:
            raise BooksError(
                f"{entry['entry_id']}: cumulative revenue/cost went "
                "negative — a correction cannot exceed what was recorded")
        if revenue > 10 ** 14 or cost > 10 ** 14:
            raise BooksError(
                f"{entry['entry_id']}: cumulative revenue/cost "
                "exceeds the board sanity cap (Audit8 M3)")
        by_id[entry["entry_id"]] = entry
    return totals(entries)


def totals(entries: list[dict]) -> dict:
    """Derived totals. No typed numbers anywhere upstream of this."""
    if not isinstance(entries, list) or \
            any(not isinstance(e, dict) for e in entries):
        raise BooksError("open-books entries must be a list of objects")
    for e in entries:
        # Fuzz round 28 (Task 472): a missing/unknown type leaked
        # KeyError from the sums below, and an absurd amount was
        # totalled verbatim past the board sanity cap.
        if e.get("type") not in TYPES:
            raise BooksError("open-books entry type is unknown")
        amount = e.get("amount_paise")
        if isinstance(amount, bool) or not isinstance(amount, int) \
                or abs(amount) > 10 ** 14 \
                or not isinstance(e.get("counterparty"), str):
            raise BooksError("open-books entry missing amount/counterparty")
        if e["type"] in ("opening", "user") and amount != 0:
            raise BooksError("open-books opening/user amount must be 0")
        if e["type"] in ("revenue", "cost") and amount < 0 \
                and not e.get("corrects"):
            raise BooksError(
                "open-books negative movement needs a correction")
    revenue = sum(e["amount_paise"] for e in entries if e["type"] == "revenue")
    cost = sum(e["amount_paise"] for e in entries if e["type"] == "cost")
    users = len({canonical_counterparty(e["counterparty"])
                 for e in entries if e["type"] == "user"})
    return {
        "revenue_paise": revenue,
        "cost_paise": cost,
        "net_paise": revenue - cost,
        "users": users,
        "entries": len(entries),
    }


def format_inr(paise: int) -> str:
    """Integer paise -> '₹0', '₹2,999', '₹1,499.50', '-₹500'.

    Fuzz round 7: non-int / bool / absurd amounts refuse typed
    instead of leaking TypeError/ValueError from formatting."""
    if isinstance(paise, bool) or not isinstance(paise, int) \
            or abs(paise) > 10 ** 18:
        raise BooksError("amount_paise must be a sane integer, got " f"{type(paise).__name__}")
    sign = "-" if paise < 0 else ""
    rupees, rem = divmod(abs(paise), 100)
    if rem:
        return f"{sign}₹{rupees:,}.{rem:02d}"
    return f"{sign}₹{rupees:,}"


# --------------------------------------------------------------------------
# Append (the only write paths)
# --------------------------------------------------------------------------

def opening_fields() -> dict:
    return {
        "date": OPENING_DATE,
        "type": "opening",
        "amount_paise": 0,
        "category": "opening",
        "counterparty": "none",
        "note": "Opening balance: revenue ₹0, cost ₹0, users 0. "
                "No money has moved; zero is the complete answer.",
        "corrects": None,
        "approved_by": None,
    }


def init_books(path: str) -> dict:
    """Create the books with the opening ₹0/₹0 entry. Refuses overwrite."""
    with chain.file_lock(path):  # audit M10
        return _init_books_locked(path)


def _init_books_locked(path: str) -> dict:
    existing = chain.read_entries(path)
    if existing:
        raise BooksError(
            f"{path} already has {len(existing)} entries — init never "
            "overwrites history; use append")
    entry = chain.seal([], PREFIX, opening_fields())
    _validate_fields(entry)
    _scan_entry(entry)
    chain.append_line(path, entry)
    return entry


def append_entry(path: str, fields: dict) -> dict:
    # Audit M10: whole read-verify-append under the file lock.
    with chain.file_lock(path):
        return _append_entry_locked(path, fields)


def _board_fold_check(entries: list[dict]) -> None:
    """Audit8 M3: runtime board fold over the would-be chain
    before writing; divergence refuses instead of bricking."""
    import os as _os
    import sys as _sys
    root = _os.path.dirname(_os.path.dirname(
        _os.path.abspath(__file__)))
    if root not in _sys.path:
        _sys.path.insert(0, root)
    try:
        from gharbase import board as _runtime_board
    except Exception as exc:
        raise BooksError(
            f"cannot import runtime board for append check: {exc}"
        ) from exc
    try:
        _runtime_board._fold_books(entries)
    except _runtime_board.BoardSourceError as exc:
        raise BooksError(
            "append refused: the runtime board would reject this "
            f"entry ({exc.detail})") from exc


def _append_entry_locked(path: str, fields: dict) -> dict:
    """Validate, hash-chain, and append one entry. Returns stored entry.

    Refuses to append onto tampered books, before the opening entry, an
    invalid entry, or text that trips the secret/PII scanner. On refusal
    the file is untouched. seq/entry_id/prev_hash/hash are assigned
    here — callers cannot forge them.
    """
    entries = chain.read_entries(path)
    if not entries:
        raise BooksError(
            "open books are empty — run init first so the opening "
            "₹0/₹0 entry is entry B-000001")
    validate_books(entries)  # never extend broken/tampered books
    fields = dict(fields)
    fields.setdefault("corrects", None)
    fields.setdefault("approved_by", None)
    entry = chain.seal(entries, PREFIX, fields)
    _validate_fields(entry)
    _scan_entry(entry)
    validate_books(entries + [entry])  # semantics stay valid (no double user…)
    _board_fold_check(entries + [entry])  # Audit8 M3
    chain.append_line(path, entry)
    return entry


def read_and_validate(path: str) -> tuple[list[dict], dict]:
    entries = chain.read_entries(path)
    return entries, validate_books(entries)


# --------------------------------------------------------------------------
# Generated human view (never hand-edit)
# --------------------------------------------------------------------------

def render_open_books(entries: list[dict]) -> str:
    t = validate_books(entries)
    lines = [
        "# Open Books — 10,000 Agents, Ek Cloud (GharBase)",
        "",
        f"**Revenue {format_inr(t['revenue_paise'])} · "
        f"Cost {format_inr(t['cost_paise'])} · "
        f"Net {format_inr(t['net_paise'])} · Users {t['users']}**",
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
        note = chain.md_escape(e["note"])  # audit M10
        if e.get("corrects"):
            note += f" (corrects {e['corrects']})"
        lines.append(
            f"| {e['entry_id']} | {e['date']} | {e['type']} | "
            f"{format_inr(e['amount_paise'])} | {e['category']} | "
            f"{chain.md_escape(e['counterparty'])} | {note} |")
    lines += [
        "",
        f"_Generated from `open-books.jsonl` ({len(entries)} entries, head "
        f"`{entries[-1]['hash'][:12]}`) by `open_books.py` — do not "
        "hand-edit._",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _write_generated(path: str, content: str) -> None:
    """Audit10 platform L5: write a generated file without ever
    following a symlink. A symlinked output path refuses outright;
    the content lands in an unpredictable mkstemp file in the same
    directory (fsync, existing mode preserved) and os.replace swaps
    it in -- a planted ``<out>.tmp`` symlink is never followed, and
    a link swapped in after the check is replaced, not written
    through."""
    if os.path.islink(path):
        raise OSError(
            f"output path is a symlink -- refusing to write "
            f"through it: {path}")
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(prefix=".generated-", suffix=".tmp",
                               dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "verify", "totals"):
        p = sub.add_parser(name)
        p.add_argument("--books", required=True)
    p = sub.add_parser("append")
    p.add_argument("--books", required=True)
    p.add_argument("--date", required=True)
    p.add_argument("--type", required=True, choices=sorted(TYPES))
    p.add_argument("--amount-paise", required=True, type=int)
    p.add_argument("--category", required=True)
    p.add_argument("--counterparty", required=True)
    p.add_argument("--note", required=True)
    p.add_argument("--corrects")
    p.add_argument("--approved-by")
    p = sub.add_parser("render")
    p.add_argument("--books", required=True)
    p.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            entry = init_books(args.books)
            print(f"opening entry {entry['entry_id']} written to {args.books} "
                  f"({OPENING_DATE}, revenue ₹0 / cost ₹0 / users 0)")
        elif args.command == "append":
            entry = append_entry(args.books, {
                "date": args.date, "type": args.type,
                "amount_paise": args.amount_paise, "category": args.category,
                "counterparty": args.counterparty, "note": args.note,
                "corrects": args.corrects, "approved_by": args.approved_by,
            })
            print(f"appended {entry['entry_id']} to {args.books}")
        elif args.command in ("verify", "totals"):
            entries, t = read_and_validate(args.books)
            print(f"verify OK: {len(entries)} entries, hash chain intact, "
                  f"scanner clean · revenue {format_inr(t['revenue_paise'])} "
                  f"· cost {format_inr(t['cost_paise'])} · net "
                  f"{format_inr(t['net_paise'])} · users {t['users']}")
        elif args.command == "render":
            entries, _ = read_and_validate(args.books)
            _write_generated(args.out, render_open_books(entries))
            print(f"generated {args.out} from {args.books} "
                  f"({len(entries)} entries)")
    except (BooksError, OSError) as exc:
        print(f"open_books: FAILED — {exc}", file=sys.stderr)
        print("open_books: nothing written.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
