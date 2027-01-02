"""CSV import (Wave 12, Task 95) — dry-run preview + honest row errors.

Flow the HTTP layer drives:

1. The user uploads a ``.csv`` through the normal upload jail
   (``storage.py``): extension allowlist, UTF-8 text validation and the
   spreadsheet formula-injection refusal (a cell starting ``=``, ``@``,
   or a non-numeric ``+``/``-``) all apply BEFORE import ever sees it.
2. ``preview_csv()`` parses the jailed file, suggests a header ->
   column mapping, coerces every cell to the target column type and
   reports EVERY bad row (line number, column, value, Hindi + English
   reason). Nothing is written.
3. Only after the user confirms the mapping does the app insert —
   through ``TableAPI.insert`` / ``insert_many`` so table permission
   rules, owner assignment and mass-assignment blocks are exactly the
   normal write path. Import never sets ``owner_id``/``id``/timestamps
   from the file; those headers are ignored with a warning.

Coercion is deliberately small and predictable (documented in
``docs/hi/20-csv-import.md``): Devanagari digits are accepted in
numbers/dates, valid Indian (``1,00,000``) or western (``100,000``)
comma/space grouping in int/real, ``haan/nahi/हाँ/नहीं`` for bool,
whitelisted ISO datetimes plus Indian day-first ``DD/MM/YYYY``.
Ambiguous shapes (``1,00``, ``1 0``, ``+ 5``, ISO week dates) are
row errors, never a silent guess. Empty cell = leave empty (or the
column default).

Caps: 5 MiB file, 10,000 data rows (same as export), 64 headers of
at most 200 chars each, 10,000 chars per cell (mapped or not).
Error REPORTS are capped at 100 entries but the total error count
is always exact, and echoed headers/values in messages are
truncated so a hostile file cannot bloat the preview response.
Row numbers are physical spreadsheet lines (blank lines and
multiline quoted cells counted).
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
import unicodedata
from datetime import datetime, timezone
from typing import Any, Optional

__all__ = [
    "CsvImportError",
    "MAX_IMPORT_BYTES",
    "MAX_IMPORT_ROWS",
    "MAX_IMPORT_HEADERS",
    "MAX_HEADER_CHARS",
    "MAX_CELL_CHARS",
    "MAX_ERRORS_REPORTED",
    "PREVIEW_SAMPLE_ROWS",
    "PREVIEW_SAMPLE_CELL_CHARS",
    "parse_csv_bytes",
    "suggest_mapping",
    "preview_csv",
    "coerce_cell",
    "formula_safe_cell",
    "cell_is_formula",
    "FORMULA_LEAD_JUNK",
    "SPOOFING_CHARS_RE",
]

MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_IMPORT_ROWS = 10_000
MAX_IMPORT_HEADERS = 64
MAX_HEADER_CHARS = 200
MAX_CELL_CHARS = 10_000
MAX_ERRORS_REPORTED = 100
PREVIEW_SAMPLE_ROWS = 5
# Audit13 data-L11: per-cell cap for the preview sample (the
# full values stay in valid_rows for the import itself).
PREVIEW_SAMPLE_CELL_CHARS = 200

RESERVED_HEADERS = ("id", "owner_id", "created_at", "updated_at")
_DELIMITERS = (",", ";", "\t", "|")
_DEVANAGARI_DIGITS = str.maketrans("०१२३४५६७८९", "0123456789")
_BOOL_TRUE = {"true", "yes", "haan", "han", "हाँ", "हां", "1", "y"}
_BOOL_FALSE = {"false", "no", "nahi", "nahin", "नहीं", "नही", "0", "n"}
_INT_RE = re.compile(r"^[+-]?\d+$")
# Grouped integers: ONLY valid western (100,000 / 1 000 000) or Indian
# (1,00,000 / 1 00 000) shapes. ``1,00`` / ``1 00`` / ``12,34`` are
# ambiguous (decimal-comma readings exist) and must be row errors,
# never silently read as 100 / 1234 (Audit3 L3).
_WESTERN_GROUPED = r"\d{1,3}(?:,\d{3})+|\d{1,3}(?: \d{3})+"
_INDIAN_GROUPED = r"\d{1,2}(?:,\d{2})+,\d{3}|\d{1,2}(?: \d{2})+ \d{3}"
_GROUPED_INT_RE = re.compile(
    rf"^[+-]?(?:{_WESTERN_GROUPED}|{_INDIAN_GROUPED})$")
_GROUPED_REAL_RE = re.compile(
    rf"^[+-]?(?:{_WESTERN_GROUPED}|{_INDIAN_GROUPED})(?:\.\d+)?$")
# Audit8 H1: the old ``\d+\.?\d*`` partition backtracked
# quadratically on a long digit run + non-digit (50k digits = 65 s
# in the storage scan; a legal 10 MiB upload extrapolated to
# hours). One digit run + optional fraction is linear.
_REAL_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)"
                      r"(?:[eE][+-]?\d+)?$")
# Audit8 H1: a signed token longer than this is not a plain number
# a spreadsheet needs preserved unquoted; cell_is_formula treats
# it as a formula (quoted on export, refused on upload) instead of
# running any numeric test over megabytes of digits.
MAX_PLAIN_NUMBER_CHARS = 64
# Datetime whitelist (Audit3 L3): bare ``datetime.fromisoformat`` also
# accepts ISO week dates (2026-W01-1) and basic format (20261227),
# which are undocumented guesses here. Only these shapes coerce:
# ISO calendar date, optional T/space time, optional fractional
# seconds and Z/±HH:MM offset; plus the day-first formats below.
_ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?"
    r"(?:Z|[+-]\d{2}:\d{2})?)?$")
_DATE_FORMATS = (
    "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%d/%m/%Y",
    "%d-%m-%Y %H:%M:%S", "%d-%m-%Y %H:%M", "%d-%m-%Y",
)
# Audit21 data-L1: exactly the table API's forbidden JSON control
# set (table_api._JSON_FORBIDDEN_CONTROL_RE, Audit16 data-L11):
# Cc controls other than tab/CR/LF/FF. Preview must refuse an
# escaped control (``{"x":"\u0001"}``) in a key or value just as
# table insert does, instead of blessing a row import then fails.
_JSON_FORBIDDEN_CONTROL_RE = re.compile(
    "[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")
# Leading junk a spreadsheet may skip before a formula (Audit3 L6):
# all Unicode whitespace (incl. NBSP, form feed, vertical tab) plus
# C0/C1-ish controls and BOM. Audit6 L9: zero-width and bidi-control
# prefixes count as lead junk too (defence in depth; whether Excel
# executes after them was not proven, display spoofing is real).
# Audit12 data-L2: ONE shared lead-junk class. The storage CSV/TXT
# formula regexes import this exact class instead of keeping their
# own narrower copies (NBSP / word-joiner / ideographic-space
# prefixes were refused as .csv but stored as .txt/.md).
# Audit18 data-L3: the Audit16 spoofing additions (U+034F, U+061C,
# U+180E, tag chars U+E0001/U+E0020-U+E007F) join the class too --
# an invisible-prefixed formula cell passed both the upload
# refusal and the export quoting. The storage scan copy
# (_SCAN_LEAD_JUNK) carries the same additions.
FORMULA_LEAD_JUNK = (
    r"[\s\x00-\x1f\x7f-\x9f\ufeff\u00ad\u034f\u061c\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069"
    # Audit19 data-L8: deprecated format controls, invisible
    # fillers, interlinear annotation and shorthand/musical
    # format controls join the lead-junk class too, so a
    # formula behind one is quoted/refused like the rest.
    r"\u2065\u206a-\u206f\u2800\u3164\uffa0\u115f\u1160"
    r"\u17b4\u17b5\ufff9-\ufffb\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a"
    r"\U000e0001\U000e0020-\U000e007f]")
_FORMULA_LEAD_RE = re.compile(r"^" + FORMULA_LEAD_JUNK + r"+")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")
# Audit12 data-L3: bidi-control / zero-width spoofing characters,
# the same set preview.py strips from preview text (Audit6 L9).
# ZWNJ/ZWJ (U+200C/U+200D) are kept: Hindi/Indic text needs them
# for correct conjunct rendering and they cannot reorder text.
# Shared by CSV header validation here and filename / archive
# entry-name handling in storage.py.
# Audit16 data-L6: U+061C ARABIC LETTER MARK (a bidi control
# like U+200E/U+200F), U+034F combining grapheme joiner,
# U+180E and the invisible tag characters U+E0001 /
# U+E0020-U+E007F were missing, so filename/header spoofing
# with them passed where U+202E refused.
# Audit19 data-L8: the next spoofing set -- deprecated format
# controls U+206A-U+206F (plus reserved U+2065), interlinear
# annotation U+FFF9-U+FFFB, invisible fillers U+2800/U+3164/
# U+FFA0/U+115F/U+1160/U+17B4/U+17B5 and shorthand/musical
# format controls U+1BCA0-U+1BCA3/U+1D173-U+1D17A reached
# preview text, download filenames and CSV headers. Same
# additions in preview.py's _SPOOF_RE; storage.py imports
# this regex for filename/entry-name handling.
SPOOFING_CHARS_RE = re.compile(
    "[\u00ad\u034f\u061c\u180e\u200b\u200e\u200f\u202a-\u202e"
    "\u2060-\u2064\u2066-\u2069\ufeff"
    "\u2065\u206a-\u206f\u2800\u3164\uffa0\u115f\u1160"
    "\u17b4\u17b5\ufff9-\ufffb\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a"
    "\U000e0001\U000e0020-\U000e007f]")


def _shown(value: Any, limit: int = 50) -> str:
    """Truncated repr for echoing user input in errors/warnings.

    Audit3 L5: messages must never echo a whole 10,000-char cell or
    a 100,000-char header back into the preview JSON.
    """
    # Fuzz round 18 (Task 432): absurd limit crashed the compare;
    # repr() of bytes/containers/huge ints echoed nonsense shapes.
    # Fuzz round 32: an evil str subclass whose __len__/__repr__
    # raises crashed the echo; show its type name instead.
    if isinstance(limit, bool) or not isinstance(limit, int) \
            or not (10 <= limit <= 200):
        limit = 50
    text = None
    if isinstance(value, str):
        try:
            text = str.__str__(value)
            len(text)
        except Exception:
            text = None
    if text is None:
        if isinstance(value, bool) or value is None \
                or isinstance(value, (int, float)) \
                and abs(value) < 10 ** 15:
            text = repr(value)
        else:
            text = "<%s>" % type(value).__name__
    if len(text) > limit:
        text = text[:limit - 3] + "..."
    return repr(text)

def _fatal_field(value, fallback: str, cap: int) -> str:
    # Fuzz round 24: absurd fatal fields (None/int/list code,
    # surrogate or 100k messages) were stored verbatim into the
    # error the API serialises. A field is short encodable text
    # or the bounded fallback, never str()-ed nonsense.
    if isinstance(value, str) and value and len(value) <= cap:
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return fallback
        return value
    return fallback


class CsvImportError(Exception):
    """Fatal import problem (file/mapping level, not one row)."""

    def __init__(self, code: str, message_en: str, message_hi: str,
                 message_hinglish: str):
        self.code = _fatal_field(code, "csv_invalid", 64)
        self.message_en = _fatal_field(
            message_en, "CSV import sahi nahi hai.", 500)
        self.message_hi = _fatal_field(
            message_hi, "CSV import sahi nahi hai.", 500)
        self.message_hinglish = _fatal_field(
            message_hinglish, "CSV import sahi nahi hai.", 500)
        super().__init__(self.message_en)


def _fatal(code: str, en: str, hi: str, hinglish: str) -> CsvImportError:
    return CsvImportError(code, en, hi, hinglish)


def _ascii_digits(text: str) -> str:
    # Fuzz round 18 (Task 432): non-text crashed translate raw.
    if not isinstance(text, str):
        raise ValueError("digits must be text")
    return text.translate(_DEVANAGARI_DIGITS)


# ----------------------------------------------------------------------
# Parsing
# ----------------------------------------------------------------------

def _too_wide() -> CsvImportError:
    return _fatal(
        "csv_too_wide",
        f"Too many columns in CSV (max {MAX_IMPORT_HEADERS}).",
        f"CSV में बहुत ज़्यादा column हैं (ज़्यादा से ज़्यादा "
        f"{MAX_IMPORT_HEADERS})।",
        f"CSV me bahut zyada column hain (zyada se zyada "
        f"{MAX_IMPORT_HEADERS}).")


def _scan_header_record(text: str, start: int = 0,
                        max_delimiters=None):
    """Scan one logical CSV record from ``start``.

    Returns ``(end, counts)``: ``end`` is the offset of the record
    terminator (or ``len(text)``) and ``counts`` the delimiter
    counts outside quoted cells. Audit12 data-L5: a quote opens a
    quoted cell ONLY at a cell start (record start or right after
    a candidate delimiter), exactly as the csv module parses it --
    a quote inside a cell (``a"b;c``) is literal text and must not
    toggle quote state and hide the real delimiter. Doubled
    quotes inside a quoted cell are escapes, not closers. A
    newline inside a quoted cell is part of the record, so a
    multiline quoted header is one logical record.
    Audit20 data-L5: with ``max_delimiters`` set, the scan
    refuses csv_too_wide the moment any candidate delimiter
    count passes it -- the chosen delimiter is the largest
    count, so the header width is then certainly over the cap,
    and refusing here means a multi-million-cell header is
    never materialised by csv.reader, stripped, or validated
    cell by cell first. Trades: a first record wider than the
    cap refuses even if every cell is blank (it would have
    been skipped as a leading empty row), and width is
    reported before an over-long/spoofing header in the same
    record."""
    # Fuzz round 22: non-text / absurd start crashed len()/index
    # raw (bytes header text, start=None/-1/huge).
    if not isinstance(text, str) or isinstance(start, bool) \
            or not isinstance(start, int) \
            or not 0 <= start <= len(text) \
            or max_delimiters is not None and (
                isinstance(max_delimiters, bool)
                or not isinstance(max_delimiters, int)
                or max_delimiters < 0):
        raise _fatal("csv_bad_header", "Header must be text.",
                     "Header text hona chahiye.",
                     "Header text hona chahiye.")
    counts = {delim: 0 for delim in _DELIMITERS}
    in_quotes = False
    at_cell_start = True
    i = start
    while i < len(text):
        ch = text[i]
        if in_quotes:
            if ch == '"':
                if text[i + 1:i + 2] == '"':
                    i += 2
                    continue
                in_quotes = False
                at_cell_start = False
        elif ch == '"' and at_cell_start:
            in_quotes = True
            at_cell_start = False
        elif ch in counts:
            counts[ch] += 1
            if max_delimiters is not None \
                    and counts[ch] > max_delimiters:
                raise _too_wide()
            at_cell_start = True
        elif ch in "\r\n":
            break
        elif ch == "\ufeff" and at_cell_start:
            pass  # BOM before a quoted first cell: still cell start
        else:
            at_cell_start = False
        i += 1
    return i, counts


def _detect_delimiter(header_record: str) -> str:
    """Audit6 L6(a): count delimiters OUTSIDE quoted header cells
    only -- ``"a,b,c";d`` is a 2-column semicolon file, not comma.
    ``header_record`` is the first LOGICAL record (Audit12
    data-L5), which may span physical lines inside quotes."""
    if not isinstance(header_record, str):
        raise _fatal("csv_bad_header", "Header must be text.",
                     "Header text hona chahiye.",
                     "Header text hona chahiye.")
    _, counts = _scan_header_record(header_record)
    return _delimiter_from_counts(counts)


def _delimiter_from_counts(counts: dict) -> str:
    best, best_count = ",", 0
    for delim in _DELIMITERS:
        if counts[delim] > best_count:
            best, best_count = delim, counts[delim]
    return best


def _first_logical_record(text: str, max_delimiters=None) -> str:
    """First non-blank logical record of ``text`` ("" if none).

    Leading blank physical lines are skipped (the reader skips
    them too); the record itself may span lines inside a quoted
    header cell (Audit12 data-L5)."""
    record, _counts = _first_logical_record_counts(
        text, max_delimiters)
    return record


def _first_logical_record_counts(text: str,
                                 max_delimiters=None):
    """_first_logical_record plus its delimiter counts, so the
    caller need not scan the record a second time to detect
    the delimiter (Audit20 data-L5: the old flow Python-scanned
    the whole first record twice before the width cap fired)."""
    # Fuzz round 22: None silently read as "" and bytes/int
    # crashed StringIO raw.
    if not isinstance(text, str):
        raise _fatal("csv_bad_header", "Header must be text.",
                     "Header text hona chahiye.",
                     "Header text hona chahiye.")
    offset = 0
    # Audit17 data-L7: newline='' so CR-only files split into
    # physical lines here exactly as the reader below sees them.
    for line in io.StringIO(text, newline=""):
        if line.strip():
            end, counts = _scan_header_record(
                text, offset, max_delimiters)
            return text[offset:end], counts
        offset += len(line)
    return "", {delim: 0 for delim in _DELIMITERS}


_RECORD_RES: dict = {}


def _record_res(delimiter: str):
    """Compiled special-char patterns for _scan_records (per delimiter)."""
    pats = _RECORD_RES.get(delimiter)
    if pats is None:
        esc = re.escape(delimiter)
        pats = (
            # Normal mode: delimiter / quote / record terminator.
            re.compile(r'["\r\n' + esc + "]"),
            # In quotes, or wide with content already seen: only a
            # quote (open/close) or terminator can change anything;
            # delimiters and cell text are skipped by the C regex.
            re.compile(r'["\r\n]'),
            # Wide, no content yet: any non-delimiter is a quote,
            # a terminator, or the first content character.
            re.compile(r"[^" + esc + "]"),
        )
        _RECORD_RES[delimiter] = pats
    return pats


def _scan_records(text: str, delimiter: str):
    """Yield logical CSV records without materialising their cells.

    Audit22 data-L1: ``csv.reader`` built the full cell list before
    any width check, so one 4 MiB comma row materialised millions
    of cells (~115 MB) even though the import cap is 64 columns;
    the during-scan cap covered only the first logical record and
    a leading ``,,`` row bypassed even that. This scanner walks
    logical records first (quote opens only at a cell start,
    doubled quotes escape, quoted newlines stay inside the
    record -- the csv module's rules) and yields
    ``(start_line, span_start, span_end, wide, has_content,
    malformed)`` per record:

    - ``wide``: more than MAX_IMPORT_HEADERS cells (delimiter
      count passed the cap during the scan; counting then stops
      and the rest of the record is skipped by C regex, so a
      comma flood costs one regex scan, not millions of cells);
    - ``has_content``: some cell is non-empty (quoted-empty and
      bare-empty cells are not content; whitespace is), so the
      caller keeps the exact skipped-empty vs shape-error
      accounting without building the row;
    - ``malformed``: strict-quoting violation (junk after a
      closing quote, or an unclosed quote at EOF) -- only
      consulted for wide records, which never reach csv.reader;
      narrow records are still judged by csv.reader itself.

    Narrow record spans are parsed by csv.reader exactly as
    before, so legit quoted commas/newlines keep their meaning.
    """
    if '"' not in text:
        # Fast path (the common Excel/Sheets export): with no
        # quote anywhere, logical records are physical lines and
        # the width count is one C str.count per line.
        offset = 0
        line = 1
        for raw in io.StringIO(text, newline=""):
            end = offset + len(raw)
            if raw.endswith("\r\n"):
                span_end = end - 2
            elif raw[-1:] in ("\r", "\n"):
                span_end = end - 1
            else:
                span_end = end
            count = raw.count(delimiter)
            yield (line, offset, span_end,
                   count > MAX_IMPORT_HEADERS - 1,
                   (span_end - offset) > count, False)
            offset = end
            line += 1
        return
    normal_re, quote_re, wide_empty_re = _record_res(delimiter)
    n = len(text)
    pos = 0
    line = 1
    while pos < n:
        start = pos
        start_line = line
        count = 0
        wide = False
        has_content = False
        malformed = False
        in_quotes = False
        at_cell_start = True
        just_closed = False
        last = pos
        end = n
        next_pos = n
        while True:
            if in_quotes or (wide and has_content):
                pat = quote_re
            elif wide:
                pat = wide_empty_re
            else:
                pat = normal_re
            m = pat.search(text, pos)
            if m is None:
                if in_quotes:
                    malformed = True
                if n > last:
                    if not wide:
                        has_content = True
                    if just_closed and text[last] != delimiter:
                        malformed = True
                end = n
                next_pos = n
                break
            i = m.start()
            ch = text[i]
            gap = i - last
            if in_quotes:
                if gap:
                    has_content = True
                if ch == '"':
                    if text[i + 1:i + 2] == '"':
                        has_content = True
                        pos = i + 2
                    else:
                        in_quotes = False
                        just_closed = True
                        at_cell_start = False
                        pos = i + 1
                    last = pos
                    continue
                # Newline inside a quoted cell: physical line,
                # not a record terminator.
                line += 1
                pos = i + 1
                if ch == "\r" and text[pos:pos + 1] == "\n":
                    pos += 1
                last = pos
                continue
            if ch in "\r\n":
                if gap and not wide:
                    has_content = True
                    if just_closed:
                        malformed = True
                elif gap and just_closed \
                        and text[last] != delimiter:
                    malformed = True
                end = i
                pos = i + 1
                if ch == "\r" and text[pos:pos + 1] == "\n":
                    pos += 1
                line += 1
                next_pos = pos
                break
            if wide and not has_content:
                # Gap is delimiters only (the pattern matches
                # anything else), so a gap means cell start.
                if gap:
                    at_cell_start = True
                    just_closed = False
                if ch == '"':
                    if just_closed:
                        malformed = True
                        has_content = True
                        just_closed = False
                        at_cell_start = False
                    elif at_cell_start:
                        in_quotes = True
                        just_closed = False
                    else:
                        has_content = True
                        at_cell_start = False
                else:
                    if just_closed:
                        malformed = True
                    has_content = True
                    just_closed = False
                    at_cell_start = False
                pos = i + 1
                last = pos
                continue
            if wide:
                # Content already seen; only quote state and the
                # terminator matter. A quote opens a quoted cell
                # only right after a delimiter (cell start).
                if just_closed and gap \
                        and text[last] != delimiter:
                    malformed = True
                if ch == '"':
                    if just_closed and not gap:
                        malformed = True
                        just_closed = False
                        at_cell_start = False
                    elif i > start and text[i - 1] == delimiter:
                        in_quotes = True
                        just_closed = False
                    # else: literal quote inside a cell.
                pos = i + 1
                last = pos
                continue
            # Normal (narrow-so-far) mode.
            if gap:
                has_content = True
                if just_closed:
                    malformed = True
                at_cell_start = False
            if ch == delimiter:
                count += 1
                if count > MAX_IMPORT_HEADERS - 1:
                    wide = True
                at_cell_start = True
                just_closed = False
            elif ch == '"':
                if at_cell_start and not just_closed:
                    in_quotes = True
                else:
                    has_content = True
                    if just_closed:
                        malformed = True
                just_closed = False
                at_cell_start = False
            pos = i + 1
            last = pos
        yield (start_line, start, end, wide, has_content,
               malformed)
        pos = next_pos


def _validate_headers(headers: list[str]) -> None:
    # Fuzz round 22: a bare string iterated as 1-char headers,
    # non-text items crashed len()/regex raw, and a lone
    # surrogate header passed into the mapping UI / JSON.
    if not isinstance(headers, (list, tuple)) or not headers:
        raise _fatal("csv_bad_header", "Headers must be text.",
                     "Header text hona chahiye.",
                     "Header text hona chahiye.")
    # Audit20 data-L5: width before every per-header check, so
    # a materialised over-wide header is refused in O(1), not
    # after encoding/length/spoofing scans over millions of
    # cells. (parse_csv_bytes refuses earlier still, during
    # the first-record scan.)
    if len(headers) > MAX_IMPORT_HEADERS:
        raise _too_wide()
    if any(not isinstance(h, str) for h in headers):
        raise _fatal("csv_bad_header", "Headers must be text.",
                     "Header text hona chahiye.",
                     "Header text hona chahiye.")
    try:
        for h in headers:
            h.encode("utf-8")
    except UnicodeEncodeError:
        raise _fatal("csv_bad_header", "Headers must be text.",
                     "Header text hona chahiye.",
                     "Header text hona chahiye.") from None
    if any(len(h) > MAX_HEADER_CHARS for h in headers):
        # Never echo the oversized header back (Audit3 L5).
        raise _fatal(
            "csv_bad_header",
            f"A header is too long (max {MAX_HEADER_CHARS} "
            f"characters). Shorten the column names in the "
            f"first row.",
            f"एक header बहुत लंबा है (ज़्यादा से ज़्यादा "
            f"{MAX_HEADER_CHARS} अक्षर)। पहली line में column "
            f"के नाम छोटे रखो।",
            f"Ek header bahut lamba hai (zyada se zyada "
            f"{MAX_HEADER_CHARS} akshar). Pehli line me column "
            f"ke naam chhote rakho.")
    if any(SPOOFING_CHARS_RE.search(h) for h in headers):
        # Audit12 data-L3: bidi/zero-width spoofing characters in a
        # header (``name<U+202E>``) render deceptively in the import
        # mapping UI; refuse instead of silently renaming. ZWNJ/ZWJ
        # stay allowed (Indic conjuncts).
        raise _fatal(
            "csv_bad_header",
            "A header contains hidden direction/zero-width "
            "characters. Retype the column names in the first row.",
            "Header में छिपे हुए direction/zero-width अक्षर हैं। "
            "पहली line में column के नाम फिर से लिखो।",
            "Header me chhipe hue direction/zero-width akshar "
            "hain. Pehli line me column ke naam phir se likho.")
    if any(not h for h in headers):
        raise _fatal(
            "csv_bad_header",
            "A header cell is empty. Give every column a name in "
            "the first row.",
            "Header में एक ख़ाना खाली है। पहली line में हर column "
            "का नाम लिखो।",
            "Header me ek khana khali hai. Pehli line me har column "
            "ka naam likho.")
    seen: dict[str, str] = {}
    for header in headers:
        # Audit17 data-L8: canonically identical headers (NFC
        # café vs NFD cafe+combining acute) are one header --
        # table text storage NFC-normalises, so accepting both
        # silently dropped one column from the mapping.
        key = unicodedata.normalize("NFC", header).casefold()
        if key in seen:
            raise _fatal(
                "csv_bad_header",
                f"Duplicate header {_shown(header)}. Rename one "
                f"of them.",
                f"Header {_shown(header)} दो बार है। एक का नाम "
                f"बदलो।",
                f"Header {_shown(header)} do baar hai. Ek ka naam "
                f"badlo.")
        seen[key] = header


def parse_csv_bytes(data: bytes) -> dict:
    """Parse CSV bytes -> {headers, rows, delimiter, skipped_empty}.

    ``rows`` is a list of ``(line_number, [cells])`` where the line
    number is the PHYSICAL spreadsheet line the row starts on —
    leading blank lines and multiline quoted cells count, so an
    error points at the line the user actually sees (Audit3 L4).
    Fatal shape problems raise CsvImportError; per-row shape
    problems are returned as ``shape_errors`` so one short row
    never hides the rest of the file.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise _fatal("csv_invalid", "CSV data must be bytes.",
                     "CSV data सही नहीं है।", "CSV data sahi nahi hai.")
    if len(data) == 0:
        raise _fatal("csv_empty", "The CSV file is empty.",
                     "CSV फ़ाइल खाली है।", "CSV file khali hai.")
    if len(data) > MAX_IMPORT_BYTES:
        raise _fatal(
            "csv_too_large",
            f"CSV file is too large for import "
            f"(max {MAX_IMPORT_BYTES // (1024 * 1024)} MiB). "
            f"Split it into smaller files.",
            "CSV फ़ाइल import के लिए बहुत बड़ी है (ज़्यादा से ज़्यादा "
            "5 MiB)। इसे छोटे हिस्सों में बाँटकर import करो।",
            "CSV file import ke liye bahut badi hai (zyada se zyada "
            "5 MiB). Ise chhote hisson me baantkar import karo.")
    try:
        text = bytes(data).decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _fatal(
            "csv_encoding",
            "The CSV file is not UTF-8. In Excel use "
            "'CSV UTF-8 (Comma delimited)' when saving.",
            "CSV फ़ाइल UTF-8 में नहीं है। Excel में save करते समय "
            "'CSV UTF-8' चुनो, फिर import करो।",
            "CSV file UTF-8 me nahi hai. Excel me save karte samay "
            "'CSV UTF-8' chuno, phir import karo.") from None
    if "\x00" in text:
        raise _fatal("csv_invalid", "The CSV file contains NUL bytes.",
                     "CSV फ़ाइल खराब है (NUL byte मिला)।",
                     "CSV file kharab hai (NUL byte mila).")
    # Audit5 M2: stream the reader once, capping DURING iteration.
    # The old code materialised every raw row first, so a <=5 MiB
    # file of ~2.6M short/blank rows built millions of lists/error
    # dicts before the 10,000-row cap ever fired. Now data rows
    # (valid + shape-error) and skipped blank rows are each capped
    # at MAX_IMPORT_ROWS while scanning; memory stays bounded by
    # the caps, never by the physical line count.
    # Audit12 data-L5: detect over the first LOGICAL record, not
    # the first physical line -- a quoted header cell may contain
    # newlines (``"a\nb";c`` is a semicolon file).
    # Audit20 data-L5: the width cap fires DURING that scan
    # (max_delimiters), before csv.reader materialises the
    # header cells; the counts from the same scan pick the
    # delimiter, so the record is scanned once, not twice.
    first, counts = _first_logical_record_counts(
        text, MAX_IMPORT_HEADERS - 1)
    if not first.strip():
        raise _fatal("csv_empty", "The CSV file has no header row.",
                     "CSV फ़ाइल में header वाली पहली line नहीं है।",
                     "CSV file me header wali pehli line nahi hai.")
    delimiter = _delimiter_from_counts(counts)

    def _too_many():
        return _fatal(
            "csv_too_many_rows",
            f"Too many rows for one import "
            f"(max {MAX_IMPORT_ROWS:,}). Split the file.",
            f"एक import में बहुत ज़्यादा rows हैं (ज़्यादा से "
            f"ज़्यादा {MAX_IMPORT_ROWS:,})। फ़ाइल बाँटकर import करो।",
            f"Ek import me bahut zyada rows hain (zyada se zyada "
            f"{MAX_IMPORT_ROWS:,}). File baantkar import karo.")

    headers = None
    rows: list[tuple[int, list[str]]] = []
    shape_errors: list[dict] = []
    skipped_empty = 0
    leading_empty = 0
    data_rows = 0
    def _csv_invalid(detail):
        return _fatal(
            "csv_invalid",
            f"The CSV file could not be parsed ({detail}). "
            f"Check for unclosed quotes.",
            "CSV फ़ाइल पढ़ी नहीं जा सकी। बंद न हुए quote (\") जाँचो।",
            "CSV file padhi nahi ja saki. Band na hue quote "
            "jaancho.")

    # Audit22 data-L1: records are scanned logically first
    # (_scan_records) so a row wider than MAX_IMPORT_HEADERS is
    # refused/skipped from the delimiter count alone, before
    # csv.reader materialises millions of cells. Narrow spans
    # still go through csv.reader (newline='' per Audit17
    # data-L7: CR/LF/CRLF endings all parse), so quoted
    # commas/newlines and strict-quoting errors keep the csv
    # module's exact meaning. Accounting is unchanged: a wide
    # all-empty row is a skipped empty row, a wide row with
    # content is one shape error (its message now honestly says
    # "more than 64" instead of an exact count nobody counted),
    # and a wide row before the header is csv_too_wide, as a
    # wide first record already was (Audit20 data-L5).
    for index, span_start, span_end, wide, has_content, \
            malformed in _scan_records(text, delimiter):
        if wide:
            if malformed:
                raise _csv_invalid("bad quoting in a wide row")
            if headers is None:
                raise _too_wide()
            if not has_content:
                skipped_empty += 1
                if skipped_empty > MAX_IMPORT_ROWS:
                    raise _too_many()
                continue
            data_rows += 1
            if data_rows > MAX_IMPORT_ROWS:
                raise _too_many()
            shape_errors.append(_row_error(
                index, None, None, None,
                f"Row has more than {MAX_IMPORT_HEADERS} cells, "
                f"header has {len(headers)}. Fix the "
                f"commas/quotes in this row.",
                f"इस row में {MAX_IMPORT_HEADERS} से ज़्यादा ख़ाने "
                f"हैं, header में {len(headers)}। इस row के "
                f"comma/quote ठीक करो।"))
            continue
        span = text[span_start:span_end]
        if '"' not in span:
            # No quoted cell in this record: split is exactly
            # what csv.reader would return (empty span = []),
            # without building a reader per row. A cell past
            # csv's field limit keeps the reader's error shape.
            cells = span.split(delimiter) if span else []
            if cells and max(map(len, cells)) > csv.field_size_limit():
                if headers is None:
                    raise _csv_invalid(
                        f"field larger than field limit "
                        f"({csv.field_size_limit()})")
                data_rows += 1
                if data_rows > MAX_IMPORT_ROWS:
                    raise _too_many()
                shape_errors.append(_row_error(
                    index, None, None, None,
                    f"Cell is too long (max {MAX_CELL_CHARS:,} "
                    f"characters).",
                    f"ख़ाना बहुत लंबा है (ज़्यादा से ज़्यादा "
                    f"{MAX_CELL_CHARS:,} अक्षर)।"))
                continue
        else:
            try:
                cells = next(csv.reader(
                    io.StringIO(span, newline=""),
                    delimiter=delimiter, strict=True), [])
            except csv.Error as exc:
                # Audit6 L6(b): one cell past Python csv's field
                # limit is a per-row "cell too long" error (the
                # documented 10,000-char cap), not a fatal parse
                # failure blaming unclosed quotes. The next record
                # still parses after this error.
                if "field larger than field limit" not in str(exc) \
                        or headers is None:
                    raise _csv_invalid(exc) from None
                data_rows += 1
                if data_rows > MAX_IMPORT_ROWS:
                    raise _too_many()
                shape_errors.append(_row_error(
                    index, None, None, None,
                    f"Cell is too long (max {MAX_CELL_CHARS:,} "
                    f"characters).",
                    f"ख़ाना बहुत लंबा है (ज़्यादा से ज़्यादा "
                    f"{MAX_CELL_CHARS:,} अक्षर)।"))
                continue
        if headers is None:
            if len(cells) > MAX_IMPORT_HEADERS:
                raise _too_wide()
            if not any(c.strip() for c in cells):
                leading_empty += 1
                if leading_empty > MAX_IMPORT_ROWS:
                    raise _too_many()
                continue
            headers = [h.strip() for h in cells]
            _validate_headers(headers)
            continue
        if not any(cells):
            # Truly empty row (blank line / ",,"): skip. A
            # whitespace-only cell is intentional text data
            # (Audit6 L6c), not a blank row.
            skipped_empty += 1
            if skipped_empty > MAX_IMPORT_ROWS:
                raise _too_many()
            continue
        data_rows += 1
        if data_rows > MAX_IMPORT_ROWS:
            raise _too_many()
        if len(cells) != len(headers):
            shape_errors.append(_row_error(
                index, None, None, None,
                f"Row has {len(cells)} cells, header has "
                f"{len(headers)}. Fix the commas/quotes in this row.",
                f"इस row में {len(cells)} ख़ाने हैं, header में "
                f"{len(headers)}। इस row के comma/quote ठीक करो।"))
            continue
        # The per-cell cap applies to unmapped cells too (L5): an
        # ignored column must not smuggle unbounded echo/memory.
        oversized = next(
            (i for i, c in enumerate(cells)
             if len(c) > MAX_CELL_CHARS), None)
        if oversized is not None:
            shape_errors.append(_row_error(
                index, headers[oversized], None, cells[oversized],
                f"Cell is too long (max {MAX_CELL_CHARS:,} "
                f"characters).",
                f"ख़ाना बहुत लंबा है (ज़्यादा से ज़्यादा "
                f"{MAX_CELL_CHARS:,} अक्षर)।"))
            continue
        rows.append((index, cells))
    if headers is None:
        raise _fatal("csv_empty", "The CSV file has no header row.",
                     "CSV फ़ाइल में header वाली पहली line नहीं है।",
                     "CSV file me header wali pehli line nahi hai.")
    return {"headers": headers, "rows": rows, "delimiter": delimiter,
            "skipped_empty_rows": skipped_empty,
            "shape_errors": shape_errors}


# ----------------------------------------------------------------------
# Mapping
# ----------------------------------------------------------------------

def _normalise_header(header: str) -> str:
    # Fuzz round 13: non-text crashed AttributeError; a lone
    # surrogate normalised into unencodable header text.
    if not isinstance(header, str) or any(
            0xD800 <= ord(c) <= 0xDFFF for c in header):
        raise _fatal("csv_bad_header", "Header must be text.",
                     "Header text hona chahiye.",
                     "Header text hona chahiye.")
    # Audit17 data-L8: NFC first, so an NFD header maps to the
    # same column as its NFC spelling (and duplicates refuse
    # in _validate_headers instead of one being ignored).
    return re.sub(r"[\s\-]+", "_",
                  unicodedata.normalize(
                      "NFC", header.strip()).casefold())


def _checked_columns(columns) -> list[dict]:
    """Fuzz round 8 (Task 352): absurd column shapes (None, strings,
    non-dict rows, non-string names) crashed suggest/validate with
    Type/AttributeError. They refuse as a typed mapping error."""
    if not isinstance(columns, (list, tuple)) or len(columns) > 512:
        raise _fatal("csv_bad_mapping", "Columns must be a list.",
                     "Column mapping sahi nahi hai.",
                     "Column mapping sahi nahi hai.")
    for col in columns:
        # Fuzz round 24: a surrogate / 100k column name was kept
        # verbatim into mapping dicts, and a truthy non-bool
        # writable ("yes"/1) or hidden flag judged importable.
        # Real column names are identifiers (<=128) and real
        # flags are bools; anything else refuses typed.
        if not isinstance(col, dict) \
                or not isinstance(col.get("name"), str) \
                or not col["name"] or len(col["name"]) > 128 \
                or any(not isinstance(col.get(flag, False), bool)
                       for flag in ("writable", "hidden")):
            raise _fatal("csv_bad_mapping",
                         "Every column needs a name.",
                         "Column mapping sahi nahi hai.",
                         "Column mapping sahi nahi hai.")
        try:
            col["name"].encode("utf-8")
        except UnicodeEncodeError:
            raise _fatal("csv_bad_mapping",
                         "Every column needs a name.",
                         "Column mapping sahi nahi hai.",
                         "Column mapping sahi nahi hai.") from None
    return list(columns)


def _checked_headers(headers) -> list[str]:
    # Fuzz round 22: surrogate / 100k-char mapping headers were
    # kept verbatim into mapping dicts and error echoes.
    if not isinstance(headers, (list, tuple)) or len(headers) > 512 \
            or any(not isinstance(h, str) or len(h) > 1000
                   for h in headers):
        raise _fatal("csv_bad_mapping", "Headers must be text.",
                     "Column mapping sahi nahi hai.",
                     "Column mapping sahi nahi hai.")
    try:
        for h in headers:
            h.encode("utf-8")
    except UnicodeEncodeError:
        raise _fatal("csv_bad_mapping", "Headers must be text.",
                     "Column mapping sahi nahi hai.",
                     "Column mapping sahi nahi hai.") from None
    return list(headers)


def _importable_columns(columns: list[dict]) -> list[dict]:
    """Columns a CSV may write: writable and not hidden. Ever."""
    return [c for c in _checked_columns(columns)
            if c.get("writable") and not c.get("hidden")]


def suggest_mapping(headers: list[str], columns: list[dict]) -> dict:
    """header -> column name or None (ignore). Exact normalised match
    only — no fuzzy guessing with someone's data."""
    headers = _checked_headers(headers)
    by_norm = {_normalise_header(c["name"]): c["name"]
               for c in _importable_columns(columns)}
    mapping: dict[str, Optional[str]] = {}
    used: set[str] = set()
    for header in headers:
        target = by_norm.get(_normalise_header(header))
        if target is None or target in used:
            mapping[header] = None
        else:
            mapping[header] = target
            used.add(target)
    return mapping


def _validate_mapping(mapping: Any, headers: list[str],
                      columns: list[dict]) -> dict:
    if mapping is None:
        return suggest_mapping(headers, columns)
    if not isinstance(mapping, dict):
        raise _fatal("csv_bad_mapping", "Mapping must be an object.",
                     "Column mapping सही नहीं है।",
                     "Column mapping sahi nahi hai.")
    headers = _checked_headers(headers)
    columns = _checked_columns(columns)
    importable = {c["name"]: c for c in _importable_columns(columns)}
    all_columns = {c["name"]: c for c in columns}
    clean: dict[str, Optional[str]] = {h: None for h in headers}
    used: dict[str, str] = {}
    for header, target in mapping.items():
        if header not in clean:
            raise _fatal(
                "csv_bad_mapping",
                f"Mapping names unknown CSV header {_shown(header)}.",
                f"Mapping में ऐसा header है जो CSV में नहीं है: "
                f"{_shown(header)}।",
                f"Mapping me aisa header hai jo CSV me nahi hai: "
                f"{_shown(header)}.")
        if target is None or target == "":
            clean[header] = None
            continue
        if not isinstance(target, str) or target not in all_columns:
            raise _fatal(
                "csv_bad_mapping",
                f"Mapping target {_shown(target)} is not a column of "
                f"this table.",
                f"Mapping का column {_shown(target)} इस table में नहीं है।",
                f"Mapping ka column {_shown(target)} is table me nahi hai.")
        if target not in importable:
            raise _fatal(
                "csv_bad_mapping",
                f"Column {_shown(target)} cannot be imported into "
                f"(hidden or server-managed).",
                f"Column {_shown(target)} में import नहीं हो सकता "
                f"(छिपा हुआ या server का column है)।",
                f"Column {_shown(target)} me import nahi ho sakta "
                f"(chhipa hua ya server ka column hai).")
        if target in used:
            raise _fatal(
                "csv_bad_mapping",
                f"Column {_shown(target)} is mapped from two headers "
                f"({_shown(used[target])} and {_shown(header)}).",
                f"Column {_shown(target)} दो headers से जुड़ा है। "
                f"एक ही चुनो।",
                f"Column {_shown(target)} do headers se juda hai. "
                f"Ek hi chuno.")
        used[target] = header
        clean[header] = target
    if not used:
        raise _fatal(
            "csv_bad_mapping",
            "No CSV column is mapped to a table column. Map at "
            "least one column.",
            "कोई CSV column table के column से नहीं जुड़ा है। "
            "कम से कम एक column जोड़ो।",
            "Koi CSV column table ke column se nahi juda hai. "
            "Kam se kam ek column jodo.")
    return clean


# ----------------------------------------------------------------------
# Cell coercion
# ----------------------------------------------------------------------

class _CellError(Exception):
    def __init__(self, en: str, hi: str):
        super().__init__(en)
        self.en, self.hi = en, hi


def _normalise_number(value: str, grouped_re: re.Pattern) -> Optional[str]:
    """Strip thousand separators ONLY from valid grouping shapes.

    Returns None for comma/space shapes that are not valid Indian
    or western grouping (``1,00``, ``1 0``, ``+ 5``) so the caller
    raises a row error instead of guessing (Audit3 L3). Plain
    numbers pass through unchanged for the caller's regex.
    """
    # Fuzz round 18 (Task 432): non-text value / absurd pattern
    # crashed raw instead of the caller's row-error path.
    if not isinstance(value, str) \
            or not isinstance(grouped_re, re.Pattern):
        raise ValueError("grouped number must be text")
    if "," in value or " " in value:
        if not grouped_re.match(value):
            return None
        return value.replace(",", "").replace(" ", "")
    return value


def _finite_json_float(text: str) -> float:
    # Fuzz round 18 (Task 432): float() silently accepted
    # int/bool/bytes shapes a JSON parser never hands it.
    if not isinstance(text, str) or len(text) > 128:
        raise ValueError("JSON number must be bounded text")
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def _sanitise_json(value: Any, _depth: int = 0) -> Any:
    """Strict-JSON-safe form; absurd shapes become None.

    Fuzz round 18 (Task 432): unbounded recursion on deep/cyclic
    poisoned cells raised RecursionError in the export path, and
    surrogate strings / non-JSON keys survived to crash the
    strict dump the caller does next."""
    if _depth > 100:
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    # Audit17 data-L14: an absurd int (10**5000) crashed the
    # strict dump after sanitising with the int->str digit
    # limit; stored int64 values are far below this bound.
    if isinstance(value, int) and not isinstance(value, bool) \
            and value.bit_length() > 4096:
        return None
    if isinstance(value, str):
        return "".join(
            "\ufffd" if 0xD800 <= ord(c) <= 0xDFFF else c
            for c in value)
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                # Audit17 data-L14: str() of a huge int key hit
                # the same digit limit inside the sanitiser.
                key = str(key) if (
                    isinstance(key, (float, bool))
                    or key is None
                    or isinstance(key, int)
                    and key.bit_length() <= 4096) else None
                if key is None:
                    continue
            key = "".join(
                "\ufffd" if 0xD800 <= ord(c) <= 0xDFFF else c
                for c in key)
            out[key] = _sanitise_json(item, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_sanitise_json(v, _depth + 1) for v in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return None


def coerce_cell(col_type: str, raw: str, col_name: str) -> Any:
    """One CSV cell (string) -> typed Python value for TableAPI.

    Empty cells are handled by the caller (default/None/required).
    Raises _CellError with English + Hindi reasons.
    """
    # Fuzz round 12 (Task 407): non-string raw/type/name crashed raw
    # (len(None)); a lone-surrogate text cell was accepted and later
    # crashed utf-8 encode. Refuse typed, without echoing the value.
    if not isinstance(raw, str) or not isinstance(col_type, str) \
            or not isinstance(col_name, str) or len(col_name) > 128 \
            or any(0xD800 <= ord(c) <= 0xDFFF
                   for c in raw + col_name):
        raise _CellError(
            "Cell value is not valid text.",
            "ख़ाने की value सही text नहीं है।")
    if len(raw) > MAX_CELL_CHARS:
        raise _CellError(
            f"Cell is too long (max {MAX_CELL_CHARS:,} characters).",
            f"ख़ाना बहुत लंबा है (ज़्यादा से ज़्यादा "
            f"{MAX_CELL_CHARS:,} अक्षर)।")
    text = raw.strip()
    if col_type == "text":
        # Audit24 data-L3: table text storage NFC-normalises
        # and re-checks the 10,000-char cap after normalising
        # (table_api MAX_TEXT_LEN, same value as
        # MAX_CELL_CHARS here), so a cell of NFC-expanding
        # text (U+0344 x6,000 -> 12,000 chars) previewed valid
        # and then failed the atomic insert. Normalise here
        # and judge the normalised length, so preview blesses
        # exactly what insert stores; whitespace and every
        # other character are preserved as before.
        value = unicodedata.normalize("NFC", raw)
        if len(value) > MAX_CELL_CHARS:
            raise _CellError(
                f"Cell is too long (max {MAX_CELL_CHARS:,} "
                f"characters).",
                f"ख़ाना बहुत लंबा है (ज़्यादा से ज़्यादा "
                f"{MAX_CELL_CHARS:,} अक्षर)।")
        return value
    if col_type in ("int", "reference"):
        value = _normalise_number(_ascii_digits(text), _GROUPED_INT_RE)
        if value is None or not _INT_RE.match(value):
            raise _CellError(
                f"{_shown(raw)} is not a whole number for column "
                f"{_shown(col_name)}.",
                f"{_shown(raw)} column {_shown(col_name)} के लिए पूरा नंबर "
                f"नहीं है।")
        # Audit3 L1: a cell may hold 10,000 chars but int() refuses
        # >4,300 digits with ValueError — that used to escape as an
        # HTTP 500. Range-check by significant digits BEFORE int().
        significant = value.lstrip("+-").lstrip("0") or "0"
        if len(significant) > 19:
            raise _CellError(
                f"{_shown(raw)} is out of range for column "
                f"{_shown(col_name)}.",
                f"{_shown(raw)} column {_shown(col_name)} की सीमा "
                f"से बाहर है।")
        try:
            # int() counts leading zeros toward its digit limit too,
            # so convert the significant part only.
            number = int(significant)
            if value.startswith("-"):
                number = -number
        except ValueError:
            raise _CellError(
                f"{_shown(raw)} is out of range for column "
                f"{_shown(col_name)}.",
                f"{_shown(raw)} column {_shown(col_name)} की सीमा "
                f"से बाहर है।") from None
        if not (-(2 ** 63) <= number <= 2 ** 63 - 1):
            raise _CellError(
                f"{_shown(raw)} is out of range for column {_shown(col_name)}.",
                f"{_shown(raw)} column {_shown(col_name)} की सीमा से बाहर है।")
        if col_type == "reference" and number < 1:
            # Audit11 data-L5: preview must not bless reference
            # ids import will always reject (row ids start at 1);
            # existence is still checked at insert time.
            raise _CellError(
                f"{_shown(raw)} is not a valid reference id for "
                f"column {_shown(col_name)} (ids start at 1).",
                f"{_shown(raw)} column {_shown(col_name)} के लिए सही "
                f"reference id नहीं है (id 1 से शुरू होते हैं)।")
        return number
    if col_type == "real":
        value = _normalise_number(_ascii_digits(text), _GROUPED_REAL_RE)
        if value is None or not _REAL_RE.match(value):
            raise _CellError(
                f"{_shown(raw)} is not a number for column {_shown(col_name)}.",
                f"{_shown(raw)} column {_shown(col_name)} के लिए नंबर नहीं है।")
        try:
            number = float(value)
        except (ValueError, OverflowError):
            raise _CellError(
                f"{_shown(raw)} is not a finite number.",
                f"{_shown(raw)} सही नंबर नहीं है।") from None
        if not math.isfinite(number):
            raise _CellError(
                f"{_shown(raw)} is not a finite number.",
                f"{_shown(raw)} सही नंबर नहीं है।")
        return number
    if col_type == "bool":
        value = text.casefold()
        if value in _BOOL_TRUE:
            return True
        if value in _BOOL_FALSE:
            return False
        raise _CellError(
            f"{_shown(raw)} is not yes/no for column {_shown(col_name)} "
            f"(use haan/nahi, yes/no, true/false or 1/0).",
            f"{_shown(raw)} column {_shown(col_name)} के लिए हाँ/नहीं नहीं है "
            f"(हाँ/नहीं, haan/nahi, yes/no या 1/0 लिखो)।")
    if col_type == "datetime":
        value = _ascii_digits(text)
        dt = None
        if _ISO_DATETIME_RE.match(value):
            try:
                dt = datetime.fromisoformat(
                    value.replace("Z", "+00:00"))
            except ValueError:
                dt = None
        else:
            for fmt in _DATE_FORMATS:
                try:
                    dt = datetime.strptime(value, fmt)
                    break
                except ValueError:
                    continue
        if dt is None:
            raise _CellError(
                f"{_shown(raw)} is not a date for column {_shown(col_name)} "
                f"(use YYYY-MM-DD or DD/MM/YYYY).",
                f"{_shown(raw)} column {_shown(col_name)} के लिए तारीख़ नहीं "
                f"है (YYYY-MM-DD या DD/MM/YYYY लिखो)।")
        if dt.tzinfo is not None:
            try:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            except OverflowError:
                # Audit11 data-L5: legal-shaped edge datetimes
                # (0001-01-01+14:00 / 9999-12-31-14:00) overflow
                # UTC conversion; report a row error in preview
                # instead of crashing it.
                raise _CellError(
                    f"{_shown(raw)} is not a date for column "
                    f"{_shown(col_name)} (out of range).",
                    f"{_shown(raw)} column {_shown(col_name)} के लिए "
                    f"तारीख़ सीमा से बाहर है।") from None
        # Audit21 data-L2: fractional seconds must survive
        # coercion at the table API's microseconds precision
        # instead of being silently truncated; a whole-second
        # value keeps its established seconds shape.
        return dt.isoformat(
            timespec="microseconds" if dt.microsecond else "seconds")
    if col_type == "json":
        # Audit15 data-L5: duplicate object keys silently kept
        # the last value, so preview/import could bless a cell
        # whose meaning depends on the reader. Refuse typed
        # (keys are compared after JSON string decoding, so
        # an escaped spelling of the same key refuses too),
        # at any nesting depth.
        def _no_duplicate_keys(pairs):
            obj = {}
            for key, item in pairs:
                if key in obj:
                    raise ValueError(
                        f"duplicate JSON key {key!r}")
                obj[key] = item
            return obj

        try:
            # Audit6 data-M1: bare json.loads accepts NaN/Infinity
            # (and 1e999 -> inf); stored, they poison every later
            # API response with invalid JSON. Reject all spellings.
            value = json.loads(
                text,
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=lambda name: (_ for _ in ()).throw(
                    ValueError(f"non-standard JSON constant {name}")),
                parse_float=_finite_json_float)
        except ValueError as exc:
            if str(exc).startswith("duplicate JSON key"):
                raise _CellError(
                    f"{_shown(raw)} JSON has a duplicate key for "
                    f"column {_shown(col_name)}.",
                    f"{_shown(raw)} column {_shown(col_name)} के "
                    f"लिए JSON में एक ही key दो बार है।") from None
            raise _CellError(
                f"{_shown(raw)} is not valid JSON for column {_shown(col_name)}.",
                f"{_shown(raw)} column {_shown(col_name)} के लिए सही JSON "
                f"नहीं है।") from None
        except RecursionError:
            raise _CellError(
                f"{_shown(raw)} is not valid JSON for column {_shown(col_name)}.",
                f"{_shown(raw)} column {_shown(col_name)} के लिए सही JSON "
                f"नहीं है।") from None
        # Audit11 data-M4: mirror the table API's JSON depth cap
        # (MAX_JSON_DEPTH = 100 in table_api) so preview blesses
        # exactly what import will accept. Iterative walk.
        # Audit12 data-L4: same walk rejects lone surrogates
        # (``{"x":"\ud800"}``) in keys and values -- table _coerce
        # refuses them at insert, so preview must not bless them.
        # A valid surrogate PAIR parses to one character and stays
        # allowed.
        # Audit21 data-L1: same walk also rejects the table API's
        # forbidden Cc controls (all but tab/CR/LF/FF) in keys and
        # values, so an escaped ``\u0001``/``\u007f`` is a preview
        # row error, not a blessed row the import insert refuses.
        # A literal backslash-u0001 six-character string is data
        # and stays allowed, exactly as in table_api.
        stack = [(value, 0)]
        while stack:
            item, depth = stack.pop()
            if isinstance(item, str):
                if _JSON_FORBIDDEN_CONTROL_RE.search(item) or any(
                        0xD800 <= ord(ch) <= 0xDFFF for ch in item):
                    raise _CellError(
                        f"{_shown(raw)} JSON has invalid characters "
                        f"for column {_shown(col_name)}.",
                        f"{_shown(raw)} column {_shown(col_name)} के "
                        f"लिए JSON में ग़लत अक्षर हैं।")
            elif isinstance(item, dict):
                if depth >= 100:
                    break
                for key in item:
                    stack.append((key, depth + 1))
                stack.extend((v, depth + 1) for v in item.values())
            elif isinstance(item, list):
                if depth >= 100:
                    break
                stack.extend((v, depth + 1) for v in item)
        else:
            return value
        raise _CellError(
            f"{_shown(raw)} JSON nested too deep for column "
            f"{_shown(col_name)} (max 100 levels).",
            f"{_shown(raw)} column {_shown(col_name)} के लिए JSON "
            "bahut gehra hai (max 100 levels)।")
    raise _CellError(f"Unknown column type {_shown(col_type)}.",
                     "Column का प्रकार समझ नहीं आया।")


def _row_error(line: int, header: Optional[str],
               column: Optional[str], value: Optional[str],
               en: str, hi: str) -> dict:
    # Fuzz round 18 (Task 432): absurd shapes crashed len() raw or
    # emitted unencodable/non-text fields into the preview JSON.
    # Legit callers pass surrogate/overlong CSV headers and cells,
    # so those sanitise (truncate + U+FFFD) instead of raising;
    # only the internal line/message shape refuses typed.
    if isinstance(line, bool) or not isinstance(line, int) \
            or line < 1 \
            or not isinstance(en, str) or not isinstance(hi, str):
        raise ValueError("row error fields are invalid")

    def _clean(field):
        if field is None:
            return None
        if not isinstance(field, str):
            return "<%s>" % type(field).__name__
        field = "".join(
            "\ufffd" if 0xD800 <= ord(c) <= 0xDFFF else c
            for c in field)
        return field if len(field) <= 50 else field[:47] + "..."
    return {"row": line, "header": _clean(header),
            "column": _clean(column), "value": _clean(value),
            "message_en": en, "message_hi": hi}


# ----------------------------------------------------------------------
# Preview (dry-run): parse + map + coerce, write nothing
# ----------------------------------------------------------------------

def _sample_value(value: Any, depth: int = 0) -> Any:
    """Audit13 data-L11: one preview-sample cell, truncated.
    Strings cap at PREVIEW_SAMPLE_CELL_CHARS + ellipsis, nested
    JSON strings likewise (bounded depth/items), so 5 sample
    rows x 64 mapped 10,000-char columns cannot build a
    multi-MB preview response. Import data is untouched."""
    # Fuzz round 18 (Task 432): absurd depth crashed the compare;
    # NaN/inf samples emitted invalid JSON downstream.
    if isinstance(depth, bool) or not isinstance(depth, int) \
            or not (0 <= depth <= 100):
        raise ValueError("sample depth is invalid")
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, str):
        if len(value) > PREVIEW_SAMPLE_CELL_CHARS:
            return value[:PREVIEW_SAMPLE_CELL_CHARS] + "…"
        return value
    if depth >= 4:
        return "…" if isinstance(value, (dict, list)) else value
    if isinstance(value, dict):
        # Audit17 data-L9: keys cap like string values -- a
        # 9,000-char JSON key inside the cell cap otherwise
        # built a ~9k sample cell (x 5 rows x 64 columns, the
        # multi-MB preview L11 was meant to bound). Two keys
        # differing only past the cap collapse in the sample;
        # import data is untouched.
        return {(key[:PREVIEW_SAMPLE_CELL_CHARS] + "…"
                 if isinstance(key, str)
                 and len(key) > PREVIEW_SAMPLE_CELL_CHARS
                 else key): _sample_value(item, depth + 1)
                for key, item in list(value.items())[:50]}
    if isinstance(value, list):
        return [_sample_value(item, depth + 1)
                for item in value[:50]]
    return value


def preview_csv(data: bytes, columns: list[dict],
                mapping: Any = None) -> dict:
    """Full dry-run. Returns the plan the app may then execute:

    headers, delimiter, mapping (cleaned), columns (importable),
    total_rows, valid_rows (typed dicts, internal), valid_count,
    errors (capped report), error_count (exact), warnings,
    sample (first valid rows), skipped_empty_rows.
    """
    parsed = parse_csv_bytes(data)
    headers = parsed["headers"]
    clean_mapping = _validate_mapping(mapping, headers, columns)
    by_name = {c["name"]: c for c in columns}
    warnings: list[dict] = []
    for header in headers:
        if clean_mapping[header] is None:
            if _normalise_header(header) in RESERVED_HEADERS:
                warnings.append({
                    "code": "reserved_header_ignored", "header": header,
                    "message_en": f"Header {_shown(header)} is server-managed "
                                  f"and will be ignored; imported rows "
                                  f"belong to you.",
                    "message_hi": f"Header {_shown(header)} server का है, "
                                  f"ignore होगा; import हुई rows "
                                  f"तुम्हारी ही होंगी।"})
            else:
                warnings.append({
                    "code": "header_ignored", "header": header,
                    "message_en": f"Header {_shown(header)} is not mapped "
                                  f"and will be ignored.",
                    "message_hi": f"Header {_shown(header)} किसी column से "
                                  f"नहीं जुड़ा है, ignore होगा।"})
    mapped_targets = {t for t in clean_mapping.values() if t}
    for col in _importable_columns(columns):
        if (col.get("required") and not col.get("has_default")
                and col["name"] not in mapped_targets):
            warnings.append({
                "code": "required_unmapped", "column": col["name"],
                "message_en": f"Required column {_shown(col['name'])} is "
                              f"not mapped; every row will fail.",
                "message_hi": f"ज़रूरी column {_shown(col['name'])} जुड़ा "
                              f"नहीं है; हर row fail होगी।"})
    errors: list[dict] = list(parsed["shape_errors"])
    error_count = len(errors)
    valid: list[tuple[int, dict]] = []
    header_index = {h: i for i, h in enumerate(headers)}
    for line, cells in parsed["rows"]:
        row_data: dict[str, Any] = {}
        row_errors: list[dict] = []
        for header, target in clean_mapping.items():
            if target is None:
                continue
            col = by_name[target]
            raw = cells[header_index[header]]
            # Audit6 L6(c): whitespace-only TEXT is intentional
            # data, preserved exactly; only a truly empty cell is
            # empty. Other types keep whitespace = empty.
            if raw == "" or (col["type"] != "text"
                             and raw.strip() == ""):
                if col.get("has_default"):
                    continue  # let TableAPI apply the default
                if col.get("required"):
                    row_errors.append(_row_error(
                        line, header, target, raw,
                        f"Column {_shown(target)} is required but the "
                        f"cell is empty.",
                        f"Column {_shown(target)} ज़रूरी है पर ख़ाना "
                        f"खाली है।"))
                # Audit8 data-L5: sparse plan rows -- omit empty
                # optional columns instead of storing a None entry
                # per mapped column (10k rows x 64 columns of
                # mostly-empty cells was a 23 MB plan from a
                # 650 KB file). Insert applies default/NULL for
                # omitted columns exactly as for explicit None.
                continue
            try:
                row_data[target] = coerce_cell(col["type"], raw, target)
            except _CellError as exc:
                row_errors.append(_row_error(
                    line, header, target, raw, exc.en, exc.hi))
        # Required columns with no mapping at all fail every row.
        for col in _importable_columns(columns):
            if (col.get("required") and not col.get("has_default")
                    and col["name"] not in mapped_targets):
                row_errors.append(_row_error(
                    line, None, col["name"], None,
                    f"Required column {_shown(col['name'])} is not mapped.",
                    f"ज़रूरी column {_shown(col['name'])} जुड़ा नहीं है।"))
        if row_errors:
            error_count += len(row_errors)
            # Audit5 M2: exact count, bounded storage.
            if len(errors) < MAX_ERRORS_REPORTED:
                errors.extend(
                    row_errors[:MAX_ERRORS_REPORTED - len(errors)])
        else:
            valid.append((line, row_data))
    return {
        "headers": headers,
        "delimiter": parsed["delimiter"],
        "mapping": clean_mapping,
        "columns": [
            {"name": c["name"], "type": c["type"],
             "required": bool(c.get("required")),
             "unique": bool(c.get("unique")),
             "has_default": bool(c.get("has_default"))}
            for c in _importable_columns(columns)],
        "total_rows": len(parsed["rows"]) + len(parsed["shape_errors"]),
        "valid_rows": valid,
        "valid_count": len(valid),
        "errors": errors[:MAX_ERRORS_REPORTED],
        "error_count": error_count,
        "errors_truncated": error_count > MAX_ERRORS_REPORTED,
        "warnings": warnings,
        "sample": [{key: _sample_value(item)
                    for key, item in row.items()}
                   for _line, row in valid[:PREVIEW_SAMPLE_ROWS]],
        "skipped_empty_rows": parsed["skipped_empty_rows"],
        "limits": {"max_bytes": MAX_IMPORT_BYTES,
                   "max_rows": MAX_IMPORT_ROWS},
        "note_en": "Dry-run only: nothing was written. Unique-column "
                   "conflicts are checked at import time.",
        "note_hi": "ये सिर्फ़ जाँच है: कुछ भी लिखा नहीं गया। Unique "
                   "column की टक्कर import के समय जाँची जाएगी।",
    }


def cell_is_formula(text: Any) -> bool:
    """Audit5 M4: THE shared spreadsheet-formula predicate.

    Upload jail (storage.py) and CSV export both use this exact
    rule: after any whitespace/control/BOM prefix a spreadsheet may
    skip, a leading ``=``, ``@`` or ``|``, or a non-numeric ``+``/``-``
    (Devanagari digits count as digits), is a formula. Plain signed
    numbers are data."""
    if not isinstance(text, str):
        return False
    stripped = _FORMULA_LEAD_RE.sub("", text, count=1)
    if not stripped:
        return False
    if stripped[0] in ("=", "@", "|"):
        return True
    if stripped[0] not in ("+", "-"):
        return False
    if len(stripped) > MAX_PLAIN_NUMBER_CHARS:
        return True  # Audit8 H1: never scan a huge digit run
    return not _REAL_RE.match(_ascii_digits(stripped))


# Audit35 data-L4: a formula segment embedded after a
# semicolon / tab / pipe inside one cell (``x;=2+2``,
# ``x\t=2+2``) exported unquoted -- the comma writer does
# not quote those delimiters, so opening the export with
# ``;`` (semicolon-locale Excel) or tab/pipe as the
# separator (LibreOffice import dialog, TSV paste) made
# ``=2+2`` a live formula cell, while the upload judge
# already refused the unquoted twins. A single quote at
# the cell lead cannot protect the second segment, so
# each embedded formula segment is quote-prefixed right
# after its delimiter (``x;'=2+2``), exactly the marker
# the lead rule uses. Comma/CR/LF segments need no
# marker: the writer CSV-quotes a cell carrying them.
# Candidates are anchored on the delimiter + lead shape
# in C; the segment (to the next delimiter of any kind)
# is then judged by cell_is_formula, so a signed number
# segment (``x;-5``) and ordinary ``;``/tab text stay
# byte-identical.
# Audit37 data-L3: a pipe-formula segment after a
# semicolon/tab (``x;|2+2``) exported unmarked -- the
# segment-end scan treated the formula-lead pipe itself
# as the segment delimiter, so the segment was empty
# and never judged, while a leading ``|...`` cell and
# ``x;=2+2`` segments were marked. A pipe in lead
# position after a ``;``/tab delimiter is segment
# content, not its end, so the end scan starts past
# it. A pipe after a pipe delimiter is an empty cell
# between pipes (``a||b`` stays byte-identical), and
# the segment after it is judged on its own.
_EMBEDDED_FORMULA_DELIM_RE = re.compile(
    r"[;\t|](?=[\"']?" + FORMULA_LEAD_JUNK + r"*[\"']?[=@|+-])")
_SEGMENT_END_RE = re.compile(r"[,;\t|\r\n]")
_SEGMENT_PIPE_LEAD_RE = re.compile(
    r"[\"']?" + FORMULA_LEAD_JUNK + r"*[\"']?\|")


def _segment_is_formula(segment: str) -> bool:
    """One delimiter-embedded segment, judged as the
    upload regex judges it: an optional quote around the
    lead junk, then the shared predicate. A segment
    already carrying the single-quote text marker is
    neutralised, as at the cell lead."""
    stripped = _FORMULA_LEAD_RE.sub("", segment, count=1)
    if stripped.startswith("'"):
        return False
    if stripped.startswith('"'):
        stripped = _FORMULA_LEAD_RE.sub(
            "", stripped[1:], count=1)
        if stripped[:1] in ("'", '"'):
            stripped = stripped[1:]
    return cell_is_formula(stripped)


def _embedded_formula_safe(text: str) -> str:
    if not any(c in text for c in ";\t|") or not any(
            c in text for c in "=@|+-"):
        return text
    inserts = []
    for match in _EMBEDDED_FORMULA_DELIM_RE.finditer(text):
        start = match.end()
        search_from = start
        if text[match.start()] in ";\t":
            pipe_lead = _SEGMENT_PIPE_LEAD_RE.match(
                text, start)
            if pipe_lead:
                search_from = pipe_lead.end()
        end_match = _SEGMENT_END_RE.search(text, search_from)
        segment = text[start:end_match.start()
                       if end_match else len(text)]
        if _segment_is_formula(segment):
            inserts.append(start)
    if not inserts:
        return text
    parts = []
    prev = 0
    for pos in inserts:
        parts.append(text[prev:pos])
        parts.append("'")
        prev = pos
    parts.append(text[prev:])
    return "".join(parts)


def _cell_expansion_within_budget(value: Any) -> bool:
    """True iff ``value``'s JSON expansion fits the cell budget.

    Iterative visit/estimate walk (fuzz round 26): a cyclic or
    shared-reference value must cost O(budget), never
    O(expansion), before json.dumps runs."""
    stack = [value]
    visits = 0
    estimated = 0
    while stack:
        item = stack.pop()
        visits += 1
        if visits > 10000 or estimated > 65536:
            return False
        if isinstance(item, dict):
            estimated += 2
            for key, sub in item.items():
                estimated += (len(key) + 3 if isinstance(key, str)
                              else 8)
                stack.append(sub)
        elif isinstance(item, (list, tuple)):
            estimated += 2 + len(item)
            stack.extend(item)
        elif isinstance(item, str):
            estimated += len(item) + 2
        elif isinstance(item, int) and not isinstance(item, bool):
            estimated += max(1, item.bit_length() // 3)
        else:
            estimated += 8
    return estimated <= 65536


def formula_safe_cell(value: Any) -> str:
    """Render one value for CSV EXPORT without formula injection.

    Used by the CSV download (Task 103, ``csv_export.render_csv``):
    a text cell a spreadsheet might execute (leading ``=``, ``@``
    or ``|``, or non-numeric ``+``/``-``, after any whitespace or
    control prefix — space, tab, CR, form feed, NBSP, BOM, ...)
    is prefixed with a single quote so Excel/Sheets show it as
    text (Audit3 L6; ``|`` per OWASP CSV-injection guidance).
    Plain signed numbers stay numbers.
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and not math.isfinite(value):
        return ""  # pre-fix poisoned real: never export NaN/Infinity
    if isinstance(value, int):
        # Audit17 data-L14 + fuzz round 26 (Task 464): repr() of
        # a >4300-digit poisoned int crashed on the digit limit;
        # legit table ints are far smaller, an absurd one exports
        # empty like a non-finite real.
        return repr(value) if abs(value) <= 10 ** 100 else ""
    if isinstance(value, float):
        return repr(value)
    # Fuzz round 32: an evil str subclass whose __len__ raises
    # must not crash the export; it exports empty like NaN.
    if isinstance(value, str):
        try:
            text = str.__str__(value)
            len(text)
        except Exception:
            return ""
    else:
        # Fuzz round 26: non-JSON shapes (object/bytes, nested
        # object) leaked raw TypeError, and a shared-reference
        # DAG expanded to megabytes before the export byte cap
        # could fire. Budget the expansion first (legit json
        # cells encode within MAX_JSON_LEN on write); absurd or
        # unserialisable cells export empty, like NaN.
        if not _cell_expansion_within_budget(value):
            return ""
        try:
            text = json.dumps(value, ensure_ascii=False, allow_nan=False)
        except (ValueError, TypeError, RecursionError):
            # Pre-fix poisoned json cell: export the strict-JSON
            # sanitised form (non-finite -> null), not invalid JSON.
            try:
                text = json.dumps(_sanitise_json(value),
                                  ensure_ascii=False, allow_nan=False)
            except (ValueError, TypeError, RecursionError):
                return ""
    # Fuzz round 13: a lone surrogate cell exported unencodable
    # text; render U+FFFD like the CSV render path does.
    # Audit22 data-L2: the old per-character Python join ran on
    # every cell, surrogate or not (~4 s CPU for a 16 MiB
    # export). A C regex search is the fast path: clean cells
    # pass through untouched, poisoned cells get the same
    # U+FFFD-per-surrogate cleaning via C re.sub.
    if _SURROGATE_RE.search(text):
        text = _SURROGATE_RE.sub("\ufffd", text)
    # Audit35 data-L4: embedded ;/tab/pipe formula
    # segments are quote-marked after their delimiter;
    # the cell-lead rule below is unchanged.
    text = _embedded_formula_safe(text)
    if cell_is_formula(text):
        return "'" + text
    return text
