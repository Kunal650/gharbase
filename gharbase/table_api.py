"""GharBase database / table API (Wave 2, Task 12 of 10,000).

Python standard library + SQLite only. This module is the query layer that a
future HTTP layer sits on top of; it is deliberately not an HTTP server.

Security model (Wave 1 Task 5, sections 3.4-3.5):
- Deny by default: a new table is admin-only for read AND write, and
  owner-only row filtering is ON, until an admin explicitly opens it via
  ``set_permissions``.
- Owner filtering (``owner_id = actor``) is applied inside every query this
  module builds -- list, get, update and delete -- never left to callers.
  "Not found" and "not yours" raise the same ``NotFound`` (IDOR defence).
- Identifiers (table/column/sort names) can never be bound parameters, so
  they are accepted only from an allowlist: a strict regex plus the actual
  registered schema, then double-quoted. Values are ALWAYS bound ``?``
  parameters. No string-formatted SQL containing user input exists here.
- Mass assignment is blocked by a writable-column allowlist: unknown,
  non-writable, hidden and system columns (``id``, ``owner_id``,
  ``created_at``, ``updated_at``) in a payload are rejected, not ignored.
- Filters use an operator whitelist; LIKE patterns are escaped.
  Pagination is capped server-side.

IMPORTANT integration contract: ``Actor`` must be built by the server from an
authenticated session / API key. Never build an Actor from client-supplied
user ids or roles -- that would hand every caller admin rights.

Concurrency (Wave 7, Task 51): writes serialise on one writer connection
behind one lock (SQLite allows one writer anyway); reads run on WAL reader
connections (``query_only``) inside a snapshot read transaction, so readers
neither block behind writers nor each other, and the permission check +
owner filter + row fetch of one call all see the same snapshot. Readers
come from a bounded pool (Task 139): a connection is checked out for one
snapshot and returned afterwards, never retained per thread -- the HTTP
server makes a thread per connection, so per-thread retention leaked two
file descriptors per fresh client connection until the process hit its fd
limit. ``:memory:`` databases cannot be shared across connections, so they
keep the old fully-serialised path. ``close()`` refuses new work and waits
for in-flight reads to drain before closing any connection (restore swap
relies on this).
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import math
import re
import sqlite3
import threading
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import islice
from typing import Any, Iterable, Optional, Sequence

try:
    from .hindi_search import contains_word_boundary as _hi_word
    from .hindi_search import expand_term as _expand_hi_term
    from .hindi_search import fold_text as _fold_hi_text
    from .hindi_search import is_short_latin_needle as _is_short_latin
    from .identity import (canonical_owner_id, chmod_sqlite_files,
                           prepare_private_sqlite)
except ImportError:  # standalone module use (copied out of the package)
    from hindi_search import contains_word_boundary as _hi_word
    from hindi_search import expand_term as _expand_hi_term
    from hindi_search import fold_text as _fold_hi_text
    from hindi_search import is_short_latin_needle as _is_short_latin
    from identity import (canonical_owner_id, chmod_sqlite_files,
                          prepare_private_sqlite)

__all__ = [
    "Actor",
    "Column",
    "TableAPI",
    "GharBaseError",
    "ValidationError",
    "PermissionDenied",
    "NotFound",
    "ConflictError",
    "QuotaExceededError",
]

# --------------------------------------------------------------------------
# Constants / allowlists
# --------------------------------------------------------------------------

IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
RESERVED_PREFIX = "gb_"  # internal registry tables live under this prefix
# Audit L3: integration shares one SQLite file with auth; platform table
# names are reserved so a user table can never shadow/collide with them.
RESERVED_TABLE_NAMES = frozenset({
    # Every platform table in any GharBase SQLite file (audit L3):
    # auth + api_keys share the app DB with user tables today; the rest
    # are reserved too so a future merge can never collide/shadow.
    "users", "sessions", "setup_tokens", "login_throttle",
    "api_keys", "api_key_rate_events",
    "files", "extracts",
    "audit_events", "audit_checkpoints", "audit_meta",
    "jobs", "schedules", "rate_events",
})
MAX_FILTERS = 20
MAX_FILTER_PARAMS = 500  # audit L2: total bound params per query
SYSTEM_COLUMNS = ("id", "owner_id", "created_at", "updated_at")
COLUMN_TYPES = {"text": "TEXT", "int": "INTEGER", "real": "REAL",
                "bool": "INTEGER", "datetime": "TEXT", "json": "TEXT",
                # Task 110: id of a row in another (or the same) table.
                "reference": "INTEGER"}
ON_DELETE_RULES = ("restrict", "set_null")
RULES = ("admin", "member", "public")
ROLES = ("anonymous", "member", "admin")
OPERATORS = ("eq", "ne", "gt", "gte", "lt", "lte", "contains", "search",
             "search_hi", "in", "is_null")

MAX_COLUMNS = 64
MAX_TEXT_LEN = 10_000
MAX_JSON_LEN = 65_536
# Audit11 data-M4: a ~1 KB json value nested 500 deep inserted
# fine, then crashed SSE publish (deepcopy / freeze recursion)
# AFTER the write committed, skipping hooks/webhooks and
# poisoning every later update/delete of that row. Cap nesting
# at write time, well inside what deepcopy/serialisers tolerate.
MAX_JSON_DEPTH = 100
MAX_IN_ITEMS = 100
DEFAULT_LIMIT = 50
MAX_LIMIT = 100
# Audit7 data-M3: a page is bounded by encoded bytes as well as row
# count. One legal row can be ~4 MiB (64 json columns), so 100 rows
# materialised ~770 MB extrapolated. list_rows streams rows from the
# sqlite cursor and stops the page at this budget (always returning
# at least one row); next_cursor continues where the page stopped.
MAX_PAGE_BYTES = 8 * 1024 * 1024
MAX_OFFSET = 1_000_000
# Index strategy (Task 52): every table gets (owner_id, id) plus
# (owner_id, created_at/updated_at, id). User columns are auto-indexed --
# both (owner_id, col, id) for owner-only queries and (col, id, owner_id)
# for admin/public queries -- up to MAX_AUTO_INDEXED_COLUMNS eligible
# columns (declared order; json and hidden columns are not auto-indexed).
# Column(indexed=True/False) overrides per column; explicit indexes are
# capped at MAX_INDEXED_COLUMNS because every index taxes each insert.
# Audit13 data-M5: reference columns are the exception -- they are
# ALWAYS indexed, exempt from the auto budget, the explicit cap
# and an indexed=False opt-out. Delete / force-delete-preview
# probe every referencing column (WHERE ref = ?) under the
# writer lock; an unindexed reference (e.g. declared after 8
# auto-indexed columns) turned each parent delete into a full
# child-table scan queueing every other write behind it.
# NOTE: `contains` (LIKE '%x%') can never use a B-tree index. Task 60 adds
# an FTS5 trigram index for searchable text columns: for needles of 3+
# characters the FTS index narrows candidates and the LIKE still verifies,
# so `contains` semantics are unchanged (exact substring, ASCII-only case
# folding, no nukta/diacritic normalisation). Shorter needles, non-searchable
# columns and SQLite builds without FTS5 fall back to the LIKE scan.
MAX_AUTO_INDEXED_COLUMNS = 8
MAX_INDEXED_COLUMNS = 32
# Search strategy (Task 60): text, non-hidden columns are auto-searchable
# (declared order, first MAX_AUTO_SEARCHABLE_COLUMNS) unless the column
# says searchable=True/False. Explicit opt-ins are capped because every
# FTS column taxes each insert/update and grows the database file.
MAX_AUTO_SEARCHABLE_COLUMNS = 8
MAX_SEARCHABLE_COLUMNS = 32
MAX_SEARCH_TERMS = 10
MAX_SEARCH_HI_TERMS = 4  # Audit3 S-1: expansion budget
MAX_SEARCH_HI_NEEDLES = 32  # total expanded needles per filter
# Visible-row caps for search_hi. Searchable columns use the folded
# shadow + FTS5 trigram index (Task 140), so their cap is higher; the
# fallback folded scan (hidden / searchable=False columns, or a shadow
# dropped outside the API) keeps the Audit3 S-1 cap. The 30/min rate
# preset in app.py still applies to both paths.
MAX_SEARCH_HI_ROWS = 10000  # fallback folded-scan cap
MAX_SEARCH_HI_INDEXED_ROWS = 100000  # folded-index cap
# Task 255 (load v6 finding): the row cap alone does not bound the
# fallback folded scan -- 2,000 visible rows of ~8,100 chars on a
# searchable=False column took 32-51 s of Python folding per query
# (the 30/min rate preset does not stop one slow query holding a
# pooled reader). Bound the visible UTF-8 bytes the fallback may
# fold instead, summed over every fallback search_hi filter in the
# request (each filter clause folds its column once; list_rows then
# evaluates the clause for the total count and again for the page).
# Fold is only part of the cost -- each needle then LIKE/GLOB
# verifies against the folded text. Measured on the shared VM
# (Task 255): ~3.4 MiB of Devanagari, 2 terms, took ~3.7 s for
# count+page, so 2 MiB bounds the worst shape to roughly 2 s;
# ASCII/Latin text is far faster. Over-budget is a refusal, never
# a silent partial scan: a truncated search would lie about
# total. Indexed (searchable) columns are not charged -- they
# never fold per row at query time.
MAX_SEARCH_HI_FALLBACK_BYTES = 2 * 1024 * 1024
MAX_SEARCH_LEN = 1000
# Candidate cap for the FTS path: when a term matches more rows than
# this, materialising candidates costs more than the LIKE scan over
# the owner's rows (measured Task 60), so the query falls back to
# LIKE. Correctness never depends on the choice (LIKE always verifies).
MAX_FTS_CANDIDATES = 250
# Audit4 M2: one delete must not amplify per child. Effects are
# counted exactly per referencing column but only a bounded sample
# of individual children is reported/published, plus one summary
# entry for the rest.
EFFECTS_SAMPLE_PER_GROUP = 20
MAX_CURSOR_LEN = 262144  # Audit8 data-M5: wide sort values
# Audit6 L1: SQLite binds signed int64 only; ids beyond it raised raw
# OverflowError (500 shape) instead of a client error.
MAX_ROW_ID = 2 ** 63 - 1
# Audit6 L8: visible-row cap for substring scans that cannot use the
# FTS index (non-searchable/hidden columns, short needles, picker q).
MAX_SUBSTRING_SCAN_ROWS = MAX_SEARCH_HI_ROWS
# Audit9 data-L2: aggregate scan budget across every contains /
# search / search_hi filter in one list request. Per-filter caps
# (needle length, filter count, visible rows) did not bound
# filters x rows x text: 20 contains filters over 1,000 rows of
# ~9,900 chars took 1.48 s (Audit9 probe6), extrapolating to ~15 s
# at the 10,000-row scan cap, repeatable at the api rate. The
# budget is charged in "scan bytes": visible column bytes for each
# filter that will scan the visible set, multiplied by its term /
# needle count (each term re-evaluates instr/verify over the same
# text). FTS-narrowed paths charge only their candidate/matched
# bytes, so a rare-term search on a large searchable table stays
# cheap. Identical filters are deduped before charging. The
# search_hi fallback folded scan charges 32x its bytes: its own
# 2 MiB budget (MAX_SEARCH_HI_FALLBACK_BYTES) already calibrates
# to roughly 2 s of Python folding, while instr scanning runs at
# roughly 100-200 MB/s, so one fallback byte costs about as much
# as 32 instr bytes. Over-budget is a refusal, never a partial
# scan: a truncated search would lie about total.
MAX_AGGREGATE_SCAN_BYTES = 128 * 1024 * 1024
SEARCH_HI_FALLBACK_SCAN_WEIGHT = 32
# Audit11 data-M2: contains/search charges under-counted the
# real work 4x -- instr(lower(col), lower(?)) copies the whole
# column per row (lower()), and list_rows evaluates the clause
# twice (total count, then page). A 99 MB in-budget contains
# took ~3.6 s. Substring visible/candidate charges therefore
# weigh 4x their bytes; search_hi shadow verify (instr on
# already-folded text, no lower copy, but still count+page)
# weighs 2x. The fallback fold keeps its 32x weight (its own
# 2 MiB byte budget already calibrated count+page folding).
SUBSTRING_SCAN_WEIGHT = 4
SHADOW_SCAN_WEIGHT = 2
# Audit12 data-M2: byte charges alone made many-small-rows
# search_hi nearly free -- 100,000 visible rows of 20-byte
# folded shadow charged tens of MB of the 128 MiB budget yet
# took 5-14 s (one shadow subquery per term, count + page,
# Python gb_hi_word UDF per row for short Latin needles).
# Every scan charge therefore also pays a per-row term:
# search_hi (shadow verify / FTS-matched verify / fallback
# fold, all Python-UDF-per-row shapes) pays
# SEARCH_HI_ROW_BYTES per visited/matched row per term
# subquery, so the Audit12 shape (4 terms x 100k rows) is
# refused while 1 term over 100k small rows (~2 s measured)
# and 4 terms over 10k rows stay inside the budget.
# Contains/search instr is a C call per row per term, far
# cheaper, and pays SUBSTRING_ROW_BYTES per row per term.
SEARCH_HI_ROW_BYTES = 1024
SUBSTRING_ROW_BYTES = 128
# Audit13 data-M4: the scan charge ignored needle length, but
# instr() near-match cost grows with it -- a 1,000-char needle
# over 3,200 rows x 9,900 chars took 3.97 s inside the budget
# where a 3-char needle took 0.53 s at the same charge. Every
# substring / search_hi verify charge therefore multiplies by
# a per-needle factor 1 + len(needle)//64 (the Audit13 probe
# shape now charges ~16x and is refused; a 1,000-char needle
# is refused on far smaller tables too -- use an exact/indexed
# filter for long phrases). Needles under 64 chars keep factor
# 1, so ordinary short-needle charges are unchanged exactly.
NEEDLE_FACTOR_CHARS = 64


def _needle_scan_factor(needle: str) -> int:
    """Audit13 data-M4 charge multiplier for one needle."""
    if not isinstance(needle, str):
        raise ValidationError("search needle must be text")
    return 1 + len(needle) // NEEDLE_FACTOR_CHARS


def _needles_scan_factor(needles: Sequence[str]) -> int:
    """Sum of per-needle factors: replaces a bare term/needle
    count as a scan-charge multiplier (identical when every
    needle is under NEEDLE_FACTOR_CHARS)."""
    if not isinstance(needles, (list, tuple)):
        raise ValidationError("search needles must be a list")
    return sum(_needle_scan_factor(n) for n in needles)


# Audit19 data-M3: a short Latin needle verifies through the
# Python gb_hi_word UDF (C regex word-boundary scan, ~15
# ms/MB on dense near-match text), not through instr
# (~0.2-0.7 ms/MB no-match). It was charged as an instr
# verify, so 100 rows x 10k chars of "a" with query "aaa"
# took 2.5 s (pre-regex Python walk) at ~2.1 MB of the
# 128 MiB budget. Short-Latin needles now count this factor
# in search_hi shadow/FTS verify charges (the fallback fold
# scan keeps its 32x weight: folding dominates there), so
# the in-budget worst case is ~16 MB of regex-verified
# shadow text (count + page) instead of ~64 MB, while the
# Audit19 shape itself runs in tens of ms at its charge.
SHORT_LATIN_WORD_SCAN_FACTOR = 4


def _hi_needles_scan_factor(needles: Sequence[str]) -> int:
    """search_hi verify charge multiplier: per-needle length
    factors, with short Latin word-boundary needles at
    SHORT_LATIN_WORD_SCAN_FACTOR (Audit19 data-M3)."""
    if not isinstance(needles, (list, tuple)):
        raise ValidationError("search needles must be a list")
    return sum(
        SHORT_LATIN_WORD_SCAN_FACTOR if _is_short_latin(n)
        else _needle_scan_factor(n) for n in needles)


# Audit20 data-M3/M4: FTS candidate narrowing must never run a
# phrase MATCH. FTS5 phrase verification walks trigram
# positions per row, so a long repetitive needle over dense
# text burned seconds before the scan budget was even checked
# (contains "a"*500 over 1,000x2,000-char rows: 8.78 s,
# uncharged), and an AND of several trigrams burns the same
# way when their doclists are large but disjoint. One single
# trigram is the bounded shape: its doclist iteration stops
# at the candidate LIMIT, and a row containing the term
# necessarily contains every trigram of the term, so the
# candidate set stays a superset and instr/verify keeps the
# result exact. The price is selectivity: a needle whose
# every trigram is common may exceed the candidate cap and
# fall back to the charged instr scan (refused past the scan
# budget) where a phrase probe would have narrowed further.
# _best_trigram picks the trigram likeliest to be rare
# (distinct characters, punctuation/digit/uppercase content).
def _best_trigram(terms: Sequence[str]) -> str:
    """Most selective-looking trigram among 3+ char terms."""
    best = None
    best_score = None
    for term in terms:
        for i in range(len(term) - 2):
            tri = term[i:i + 3]
            score = (len(set(tri)),
                     sum(not ch.isalnum() for ch in tri),
                     sum(ch.isdigit() for ch in tri),
                     sum(ch.isupper() for ch in tri))
            if best_score is None or score > best_score:
                best, best_score = tri, score
    if best is None:
        raise ValidationError("search term needs 3+ characters")
    return best


# Audit20 data-M4: gb_hi_fts is global (every searchable
# column of every table), so a search_hi MATCH scans other
# tables' postings while the charge counted only this
# partition (10-row public table: 0.001 s -> 0.14-0.19 s with
# 40k private shadow rows). A partition this small is verified
# by scanning its own shadow rows instead -- private rows
# elsewhere then neither slow nor charge the query at all.
# Larger partitions keep the FTS branch, whose charge now
# counts global matches honestly (see hi_fts charge).
HI_FTS_SHADOW_MAX_ROWS = 10000
HI_FTS_SHADOW_MAX_BYTES = 8 * 1024 * 1024
# Audit10 data-L1: comparison filters (eq/ne/gt/gte/lt/lte/in,
# is_null) on a column no B-tree can seek, and sorts no index can
# order, scan the visible set just like substring filters do --
# they were simply uncharged (20 gt/lt filters over 20,000 wide
# rows, 0.51 s, repeatable at the api rate). They now charge the
# same aggregate budget, weighted down because a memcmp that
# exits at the first differing byte is far cheaper per byte than
# an instr substring scan (measured ~8 GB/s vs ~100-200 MB/s on
# the common-prefix probe shape): one comparison filter over a
# 200 MB visible column charges ~12.5 MB, so a single legit
# filter/sort on a large table still passes and only the
# multiplied shapes (20 filters, sort + filters, a sort over a
# ~1 GiB shared table) are refused. A sort charges 4x a single
# comparison scan (n log n comparisons, discounted the same
# way). SCAN_ROW_BYTES covers the per-row visit itself, so
# narrow scalar columns over many rows are not free either.
# Indexed/unique seeks and index-ordered (ASC) sorts stay
# uncharged; ``ne`` is charged even on an indexed column
# because no B-tree can seek a not-equal -- it scans every
# index entry. Audit14 data-M1: DESC sorts charge too (no
# (col DESC, id ASC) index exists; see _scan_exempt), at whole
# visible-row width when ASC would have been exempt.
COMPARE_SCAN_DIVISOR = 16
SORT_SCAN_DIVISOR = 4
SCAN_ROW_BYTES = 64
# Audit10 data-L4: bulk-touching updated_at on every set_null /
# force-nullified child held the writer lock for ~0.31 s at
# 30,000 children (~5 s at the table-row cap). Above this many
# children in one delete the touch is skipped (the FK set-null /
# force nullify and the effects summary still happen; only the
# children's updated_at stays stale, documented in delete()).
MAX_UPDATED_AT_TOUCH_CHILDREN = 1000
# Audit22 data-L4: the touch budget above never capped the FK
# SET NULL / force-nullify update itself -- deleting a parent
# with 50,000 set_null children held the writer lock ~0.42 s,
# extrapolating to ~4 s at the 500,000-row table cap, with
# every other writer queued behind one member act. A delete
# whose total children-to-nullify (set_null + force-nullified,
# across all referencing columns) exceeds this budget is now
# refused before any mutation, inside the same transaction
# that counted them. 10,000 is 2% of the table-row cap and
# ~0.08 s at the probed rate -- a legit dukaan parent delete
# stays one act, an unbounded lock hold does not. The way
# through is honest and documented in the refusal: remove or
# reassign some linked rows first (in batches), then delete.
MAX_DELETE_CHILDREN = 10_000
# Audit6 L4: one documented datetime shape set, same whitelist CSV
# import uses (Audit3 L3): ISO calendar date, optional T/space time,
# optional fractional seconds and Z/+HH:MM offset. Week dates and
# basic format (20260101) are refused, never guessed. Naive values
# are read as UTC and stored with +00:00 so naive/aware mixing can
# never silently change ordering semantics.
_ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?"
    r"(?:Z|[+-]\d{2}:\d{2})?)?$")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")
ANONYMOUS_OWNER = "__anonymous__"
# Audit23 data-L3: hidden-column bytes are charged to this
# reserved contributor, never to the inserting member. A hidden
# column is admin-defined and its default lands in every row;
# charging the inserter both burned member quota for data the
# member cannot see/change and made the member-visible usage
# delta a length oracle for the hidden default. The sentinel
# still counts toward the per-table byte cap and admin table
# totals (disk stays bounded/accounted), but no actor can be
# it: canonical_owner_id rejects underscore-start ids, exactly
# like ANONYMOUS_OWNER, so no member's own usage ever includes
# it and the delta reveals nothing.
HIDDEN_CHARGE_OWNER = "__hidden__"
# Reader pool cap (Task 139): each WAL reader holds ~2 fds (db + wal/shm)
# plus a page cache, so the pool -- not the number of client threads --
# bounds both. Reads beyond the cap queue for a free reader instead of
# opening another connection; 16 concurrent snapshots is already past
# what one SQLite file on a small machine serves usefully.
MAX_READER_CONNECTIONS = 16
# Audit6 data-M2 + Audit7 data-M2: table-data quota. File storage
# always had per-owner quotas; table rows did not, so any
# member/write key could grow the one SQLite file (plus FTS/shadow
# indexes) until disk-full took down auth/jobs/backup too. The first
# accounting charged searchable text 4x, but Audit7 measured the
# physical file at 3.2-3.6x the ACCOUNTED bytes with random text
# (base row + Hindi shadow + two trigram FTS posting sets + two
# B-tree indexes per searchable+indexed column), so the 256 MiB cap
# permitted ~0.9 GiB on disk. Factors below are set so accounted
# bytes meet or exceed the measured physical growth: searchable+
# indexed 16x, searchable-only 12x, indexed-only 4x (measured
# 3.63x), plain/json text 1x at first -- Audit19 data-L6
# measured that shape at 1.25-1.28x physical (per-cell header
# + page slack uncharged), so plain/json/datetime now charges
# 5/4x size + PLAIN_CELL_HEADER_BYTES per column (see below).
# Caps are generous
# for a dukaan/school and apply to every actor incl. admin and the
# shared anonymous owner; a library caller may pass None to opt out
# explicitly. Accounted bytes are an upper-bound charge, not a
# promise of exact file size (repeated text compresses in FTS
# postings and is over-charged; that direction is safe).
MAX_OWNER_ROWS = 200_000
MAX_OWNER_BYTES = 256 * 1024 * 1024
MAX_TABLE_ROWS = 500_000
MAX_TABLE_BYTES = 1024 * 1024 * 1024
SEARCHABLE_INDEXED_BYTE_FACTOR = 16
SEARCHABLE_BYTE_FACTOR = 12
INDEXED_BYTE_FACTOR = 4
ROW_OVERHEAD_BYTES = 128
# Audit8 data-M3: fixed per-value entry cost for indexed/searchable
# columns (B-tree + FTS posting entries exist even for 1-char values).
SEARCHABLE_INDEXED_FIXED_BYTES = 96
SEARCHABLE_FIXED_BYTES = 64
INDEXED_FIXED_BYTES = 48
# Audit9 data-M2: a unique column maintains a full unique B-tree
# duplicating the value; when it is not also indexed (indexed
# already pays for two B-trees, one of which the unique index
# replaces) it is charged at the indexed factor plus this fixed
# entry cost. Every column also pays a minimum per-row charge:
# wide all-NULL rows still occupy base-row header, owner-index and
# gb_charge space (measured 295 B/row for 32 plain NULL text
# columns vs 128 accounted before).
UNIQUE_FIXED_BYTES = 24
MIN_COLUMN_BYTES = 8
# Audit10 data-L2: identity/charge-row physical cost was
# uncharged. owner_id is repeated in every index entry that
# carries it (3 system indexes, both per-indexed-column indexes,
# the Hindi shadow row + its owner index per searchable column):
# 32 indexed columns with a 128-char owner id accounted the same
# as a 1-char id while the physical DB was 6.56x accounted.
# _row_bytes now charges len(owner_id) per such entry. Likewise
# every gb_charge row (plus its PK/seq index entries and the
# contributor's gb_usage row) costs ~150-200 B physically even
# when the contributor grew a shared row by 1 char: a fixed
# charge (plus 2x the contributor id length, stored in the
# charge row and its PK) is applied to usage when a NEW
# gb_charge row is created and credited back when that row is
# removed (shrink to zero / row delete), so it pays for the
# charge row's existence, never strands. It is usage overhead,
# not part of the row's charge split, whose sum stays exactly
# _row_bytes.
CONTRIBUTOR_FIXED_BYTES = 128
# Audit19 data-L6: plain (non-searchable/indexed/unique)
# text/json/datetime cells were charged their byte size only;
# measured physical growth was 1.28x accounted for 64 plain
# columns x 100 chars, 1.25x for 64 json columns and 1.14x
# for one 4000-char column (SQLite record header per cell,
# page slack/fragmentation). Charge ceil(size * 5/4) plus a
# per-cell header allowance so accounted meets physical for
# those shapes; searchable/indexed/unique factors above
# already dominate this and are unchanged.
PLAIN_CELL_HEADER_BYTES = 16
# Audit19 data-L6 (cont.): empty tables were uncharged and
# uncapped -- 50 empty searchable+indexed tables grew the
# file 45,793 bytes each (base table + system indexes + FTS/
# Hindi shadow + registry), charged to nobody, and an admin
# key could repeat that without limit. Table creation is
# admin-only, so the bound is a generous count cap plus a
# schema-weighted empty-table budget computed from the
# registry at create time (survives reopen, no usage-row
# distortion): every table pays the base (table + system
# indexes + registry), each column a registry/DDL allowance,
# each searchable column its FTS + Hindi shadow machinery
# and each indexed column its two B-trees. The measured
# 1-searchable+indexed-column table charges 32,768 + 512 +
# 32,768 + 8,192 = 74,240 against 45,793 physical. One
# template seeds at most 7 tables and the whole template
# catalogue seeds 451 into one database (the templates test
# does exactly that), so the count cap is 1024 and the schema
# budget 128 MiB -- far past dukaan/school use, still a hard
# bound where there was none.
MAX_TABLES = 1024
MAX_TABLE_SCHEMA_BYTES = 128 * 1024 * 1024
EMPTY_TABLE_BASE_BYTES = 32_768
EMPTY_TABLE_COLUMN_BYTES = 512
EMPTY_TABLE_SEARCHABLE_BYTES = 32_768
EMPTY_TABLE_INDEXED_BYTES = 8_192


# --------------------------------------------------------------------------
# Errors (generic messages: never leak SQL text or file paths to callers)
# --------------------------------------------------------------------------

class GharBaseError(Exception):
    """Base class for all table-API errors."""


class ValidationError(GharBaseError):
    """Bad schema, payload, filter, sort or pagination input."""


class PermissionDenied(GharBaseError):
    """The actor's role may not do this on this table."""


class NotFound(GharBaseError):
    """Row/table does not exist -- or is not yours. Same error either way."""


class ConflictError(GharBaseError):
    """Uniqueness or already-exists conflict."""


class QuotaExceededError(GharBaseError):
    """Audit6 data-M2: per-owner / per-table row or byte quota hit."""


# --------------------------------------------------------------------------
# Actor + schema definitions
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Actor:
    """Who is acting. Build ONLY from a server-side authenticated session."""

    user_id: Optional[Any] = None  # str/int; None means anonymous
    role: str = "anonymous"

    def __post_init__(self) -> None:
        if self.role not in ROLES:
            raise ValidationError(f"unknown role: {self.role!r}")
        if self.role == "anonymous":
            if self.user_id is not None:
                raise ValidationError("anonymous actor must not carry a user_id")
        else:
            if isinstance(self.user_id, bool) or self.user_id is None:
                raise ValidationError(f"{self.role} actor needs a user_id")
            try:  # audit L5: 1, "1", "01" are one owner everywhere
                uid = canonical_owner_id(self.user_id)
            except ValueError:
                raise ValidationError("invalid user_id") from None
            object.__setattr__(self, "user_id", uid)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_anonymous(self) -> bool:
        return self.role == "anonymous"


@dataclass(frozen=True)
class Column:
    name: str
    type: str  # one of COLUMN_TYPES
    required: bool = False
    unique: bool = False
    writable: bool = True   # False = server/admin-managed, clients cannot set
    hidden: bool = False    # True = never returned through this API
    default: Any = None     # applied in Python on insert when field omitted
    indexed: Optional[bool] = None  # None = auto strategy, True/False = explicit
    searchable: Optional[bool] = None  # FTS5 trigram; text, non-hidden only
    references: Optional[str] = None  # Task 110: target table for reference
    on_delete: str = "restrict"  # restrict (default) | set_null


def _short_echo(value: Any) -> str:
    """Bounded, encodable echo of a client-supplied name for errors.

    Fuzz round 35 (reachable JSON shapes): a 50k-char table/column/
    row-key name was echoed whole into the refusal, so the error
    response/log line was as large as the request. Names in errors
    are capped; the refusal itself is unchanged.
    """
    try:
        text = ascii(value)
    except Exception:
        text = f"<{type(value).__name__}>"
    if len(text) > 80:
        text = text[:77] + "..."
    return text


def _validate_identifier(name: Any, kind: str) -> str:
    # Fuzz round 14: ascii() in messages -- a surrogate name/kind
    # made the refusal itself unencodable when logged.
    label = kind if isinstance(kind, str) and kind.isalpha() \
        and len(kind) <= 32 else "identifier"
    if not isinstance(name, str) or not IDENTIFIER_RE.match(name):
        raise ValidationError(
            f"invalid {label} name {_short_echo(name)}: "
            "must match ^[a-z][a-z0-9_]{0,62}$")
    if name.startswith(RESERVED_PREFIX) or name.startswith("sqlite_"):
        raise ValidationError(
            f"{label} name {_short_echo(name)} is reserved")
    return name


def _quote(identifier: str) -> str:
    """Double-quote an identifier that has ALREADY passed the allowlist.

    Fuzz round 14: defence in depth -- a non-text/control/surrogate
    identifier refuses typed instead of crashing or reaching SQL.
    Internal generated names (gb_idx_..., fts tables) pass; embedded
    double quotes stay escaped exactly as before.
    """
    if not isinstance(identifier, str) or not identifier \
            or len(identifier) > 128 \
            or any(ord(c) < 32 or ord(c) == 127
                   or 0xD800 <= ord(c) <= 0xDFFF for c in identifier):
        raise ValidationError("invalid SQL identifier")
    return '"' + identifier.replace('"', '""') + '"'


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


# --------------------------------------------------------------------------
# Value coercion / validation per declared column type
# --------------------------------------------------------------------------

def _reject_constant(name: str) -> Any:
    # Fuzz round 24: an absurd name echoed verbatim made the
    # refusal unbounded/unencodable; only a short encodable
    # constant name (NaN/Infinity) is echoed.
    if isinstance(name, str) and len(name) <= 32:
        try:
            name.encode("utf-8")
        except UnicodeEncodeError:
            pass
        else:
            raise ValueError(f"non-standard JSON constant {name}")
    raise ValueError("non-standard JSON constant")


def _finite_float(text: str) -> float:
    # Fuzz round 20: absurd shapes (None/list/bytes, 5000-digit
    # text) raised raw TypeError; JSON numbers are bounded text.
    if not isinstance(text, str) or len(text) > 64:
        raise ValueError("non-finite JSON number")
    try:
        value = float(text)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("non-finite JSON number") from None
    if not math.isfinite(value):  # 1e999 -> inf (Audit6 data-M1)
        raise ValueError("non-finite JSON number")
    return value


def _strict_json_loads(text: str) -> Any:
    """json.loads that refuses NaN/Infinity in every spelling."""
    if not isinstance(text, str):
        raise ValueError("JSON text must be text")
    try:
        return json.loads(text, parse_constant=_reject_constant,
                          parse_float=_finite_float)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


def _json_depth_exceeded(value: Any) -> bool:
    """True when a JSON-shaped value nests deeper than
    MAX_JSON_DEPTH (Audit11 data-M4). Iterative walk: the check
    itself must not recurse on the hostile shape it refuses.
    Shared/cyclic containers cannot loop forever -- depth grows
    on every descent, so a cycle trips the cap.

    Fuzz round 24: a shared-reference DAG (depth 24, expansion
    2**24) never trips the depth cap, so the walk itself was
    exponential and the json.dumps after it would expand the
    same way. Node visits are budget-bounded: a value that
    encodes within MAX_JSON_LEN has far fewer nodes than the
    budget, so over-budget judges exceeded (refused), never a
    partial walk judged shallow.

    Audit18 data-L4: node visits alone ignored string bytes --
    6,000 references to one 10,000-char string (6,001 nodes,
    ~60 MB expanded) passed this walk, then the forbidden-
    control scan and json.dumps expanded it for seconds before
    the size refusal. String lengths (values and dict keys) and
    integer digit counts are charged against the same budget:
    the charge never exceeds the encoded length (a string
    encodes to len+2 quotes, a key to len+3, a container/scalar
    node to at least 1 char), so no value that encodes within
    MAX_JSON_LEN is newly refused, and an over-budget expansion
    refuses here, before any scan or dumps of it."""
    stack = [(value, 0)]
    visits = 0
    while stack:
        item, depth = stack.pop()
        visits += 1
        if isinstance(item, str):
            visits += len(item)
        elif isinstance(item, int) \
                and not isinstance(item, bool):
            # Digit count without str()-ing a huge int.
            visits += item.bit_length() * 30103 // 100000
        if visits > MAX_JSON_LEN:
            return True
        if isinstance(item, (dict, list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                return True
            children = item.values() if isinstance(item, dict) else item
            if visits + len(children) > MAX_JSON_LEN:
                return True
            if isinstance(item, dict):
                # Keys expand on dumps too (a shared dict repeats
                # its keys); charge them with an early stop so a
                # wide dict is not summed past the budget.
                for key in item:
                    if isinstance(key, str):
                        visits += len(key)
                    elif isinstance(key, int) \
                            and not isinstance(key, bool):
                        visits += (key.bit_length() * 30103
                                   // 100000)
                    if visits > MAX_JSON_LEN:
                        return True
            stack.extend((v, depth + 1) for v in children)
    return False


# Audit16 data-L11: Cc controls other than tab/CR/LF/FF --
# the same forbidden set text uploads use. Text columns
# refuse NUL (Audit13 data-L4); a nested JSON string/key
# carried NUL/C0 controls past every check because
# json.dumps escapes them, so the encoded form showed no
# literal control to refuse.
_JSON_FORBIDDEN_CONTROL_RE = re.compile(
    "[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")


def _json_has_forbidden_control(value: Any) -> bool:
    """True when any string/key in a JSON-shaped value carries
    a forbidden Cc control. Iterative (depth is capped by the
    caller on write; a poisoned stored value is judged the
    same way), so the check cannot recurse on hostile shape.
    A literal backslash-u0000 six-character string is data and
    passes -- only the actual control character refuses."""
    # Fuzz round 26 (Task 464): the walk had no visit budget, so
    # a cyclic value looped forever and a shared-reference DAG
    # expanded exponentially (round 24 fixed the depth twin).
    # Over-budget judges control-bearing (refused), never a
    # partial walk judged clean.
    # Audit18 data-L4: string bytes are charged too (keys arrive
    # as string nodes), so a shared-reference string DAG refuses
    # on budget instead of regex-scanning every expanded copy;
    # the charge is checked before the scan of that string, and
    # a value encoding within MAX_JSON_LEN never exceeds it.
    stack = [value]
    visits = 0
    while stack:
        item = stack.pop()
        visits += 1
        if isinstance(item, str):
            visits += len(item)
        if visits > MAX_JSON_LEN:
            return True
        if isinstance(item, str):
            if _JSON_FORBIDDEN_CONTROL_RE.search(item):
                return True
        elif isinstance(item, dict):
            if visits + 2 * len(item) > MAX_JSON_LEN:
                return True
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            if visits + len(item) > MAX_JSON_LEN:
                return True
            stack.extend(item)
    return False


def _coerce(col_type: str, value: Any, col_name: str) -> Any:
    """Validate a client value and return the SQLite-storable form."""
    # Fuzz round 20: an absurd column name made every refusal
    # message unbounded/unencodable; names in errors are bounded.
    if not isinstance(col_name, str) or len(col_name) > 128:
        col_name = repr(col_name).encode(
            "utf-8", "replace").decode("utf-8")[:80]
    if not isinstance(col_type, str) or len(col_type) > 64:
        raise ValidationError("unknown column type")
    if col_type == "text":
        if not isinstance(value, str):
            raise ValidationError(f"column {col_name!r} expects text")
        if len(value) > MAX_TEXT_LEN:
            raise ValidationError(f"column {col_name!r} text too long")
        if _SURROGATE_RE.search(value):
            # Audit6 L1: lone surrogates (JSON "\ud800") cannot be
            # UTF-8 encoded for SQLite; refuse as a client error.
            raise ValidationError(
                f"column {col_name!r} text has invalid characters")
        if "\x00" in value:
            # Audit13 data-L4: FTS indexing stops at NUL, so text
            # after it was silently unsearchable on the FTS path
            # (false negatives, path-dependent totals). CSV/text
            # uploads already refuse NUL; table text does too.
            raise ValidationError(
                f"column {col_name!r} text has invalid characters")
        # Audit13 data-L6: NFC-normalise stored text so
        # canonically-equivalent spellings (cafe + U+0301 vs
        # precomposed, U+0958 vs ka + nukta) are one value for
        # unique/eq/search instead of visually identical
        # duplicates. Filter needles are normalised the same way
        # in _filter_clause.
        value = unicodedata.normalize("NFC", value)
        if len(value) > MAX_TEXT_LEN:
            raise ValidationError(f"column {col_name!r} text too long")
        return value
    if col_type == "reference":
        if isinstance(value, bool) or not isinstance(value, int) \
                or value < 1 or value > MAX_ROW_ID:
            raise ValidationError(
                f"column {col_name!r} expects a referenced row id")
        return value
    if col_type == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValidationError(f"column {col_name!r} expects int")
        if not (-(2 ** 63) <= value <= 2 ** 63 - 1):
            raise ValidationError(f"column {col_name!r} int out of range")
        return value
    if col_type == "real":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValidationError(f"column {col_name!r} expects a number")
        try:
            value = float(value)
        except OverflowError:  # Audit6 L1: int too large for float
            raise ValidationError(
                f"column {col_name!r} expects a finite number") from None
        if not math.isfinite(value):
            raise ValidationError(f"column {col_name!r} expects a finite number")
        return value
    if col_type == "bool":
        if not isinstance(value, bool):
            raise ValidationError(f"column {col_name!r} expects bool")
        return 1 if value else 0
    if col_type == "datetime":
        if isinstance(value, datetime):
            dt = value
        elif isinstance(value, str):
            # Merge v56 fix: fuzz20's "T" requirement broke the
            # documented date-only (YYYY-MM-DD) and space-separator
            # input forms; the regex already bounds the shape and
            # fromisoformat below rejects impossible dates.
            if not _ISO_DATETIME_RE.match(value):
                raise ValidationError(
                    f"column {col_name!r} expects an ISO-8601 datetime "
                    "(YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS, optional "
                    "Z/+HH:MM offset; no timezone means UTC)")
            try:
                dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                raise ValidationError(
                    f"column {col_name!r} expects an ISO-8601 datetime") from None
        else:
            raise ValidationError(f"column {col_name!r} expects a datetime")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)  # Audit6 L4: naive = UTC
        else:
            try:
                dt = dt.astimezone(timezone.utc)
            except OverflowError:
                # Audit11 data-L5: 0001-01-01T00:00+14:00 and
                # 9999-12-31T23:59-14:00 are legal-shaped but
                # overflow the representable UTC range; that is
                # a client validation error, not a 500.
                raise ValidationError(
                    f"column {col_name!r} expects an ISO-8601 "
                    "datetime within the representable range"
                ) from None
        return dt.isoformat(timespec="microseconds")
    if col_type == "json":
        if _json_depth_exceeded(value):
            raise ValidationError(
                f"column {col_name!r} JSON nested too deep "
                f"or too large (max {MAX_JSON_DEPTH} levels, "
                f"{MAX_JSON_LEN} chars)")
        if _json_has_forbidden_control(value):
            raise ValidationError(
                f"column {col_name!r} JSON has invalid characters")
        try:
            # Audit6 data-M1: allow_nan=False so a NaN/Infinity nested
            # anywhere in a json value is refused at write time instead
            # of being stored and re-emitted as invalid API JSON.
            # Audit13 data-L5: canonical key order, so
            # semantically equal objects are one stored value
            # for unique/eq instead of key-order duplicates.
            encoded = json.dumps(value, ensure_ascii=False,
                                 separators=(",", ":"), allow_nan=False,
                                 sort_keys=True)
        except (TypeError, ValueError, RecursionError):
            raise ValidationError(f"column {col_name!r} expects JSON data") from None
        if _SURROGATE_RE.search(encoded):
            raise ValidationError(
                f"column {col_name!r} JSON has invalid characters")
        if len(encoded) > MAX_JSON_LEN:
            raise ValidationError(f"column {col_name!r} JSON too large")
        return encoded
    raise ValidationError("unknown column type")  # unreachable


def _decode(col_type: str, value: Any) -> Any:
    if value is None:
        return None
    # Fuzz round 10: poisoned stored values decoded nonsense --
    # bool("x") is True, a non-str json cell raised raw TypeError,
    # surrogate text/datetime re-emitted unencodable, huge/non-finite
    # numerics broke strict JSON downstream. Fail clean instead.
    if col_type == "bool":
        if isinstance(value, bool):
            return value
        if isinstance(value, int) and value in (0, 1):
            return bool(value)
        raise ValidationError("stored bool value is not 0/1")
    if col_type == "json":
        if not isinstance(value, (str, bytes, bytearray)):
            raise ValidationError(
                "stored JSON value is not valid strict JSON")
        try:
            decoded = _strict_json_loads(value)
        except (ValueError, RecursionError, UnicodeDecodeError):
            # Pre-fix poisoned row ({"v": NaN}): fail with a clean
            # validation error, never emit invalid JSON downstream.
            raise ValidationError(
                "stored JSON value is not valid strict JSON") from None
        # Audit16 data-L11: a pre-fix/poisoned stored value
        # carrying NUL/C0 controls fails clean on read too,
        # instead of emitting controls downstream consumers
        # truncate or mis-handle.
        if _json_has_forbidden_control(decoded):
            raise ValidationError(
                "stored JSON value has invalid characters")
        return decoded
    if col_type in ("text", "datetime"):
        if not isinstance(value, str):
            raise ValidationError(f"stored {col_type} value is not text")
        if _SURROGATE_RE.search(value):
            raise ValidationError(
                f"stored {col_type} value has invalid characters")
        if col_type == "datetime":
            # Fuzz round 20: a poisoned stored datetime
            # ("9999-99-99") was emitted verbatim downstream.
            # Stored form is the coerce() ISO shape with offset;
            # anything else fails clean like other poisoned cells.
            if "T" not in value or not _ISO_DATETIME_RE.match(value):
                raise ValidationError(
                    "stored datetime value is not ISO-8601")
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                raise ValidationError(
                    "stored datetime value is not ISO-8601") from None
        return value
    if col_type in ("int", "reference"):
        if isinstance(value, bool) or not isinstance(value, int) \
                or not (-(2 ** 63) <= value <= 2 ** 63 - 1):
            raise ValidationError(f"stored {col_type} value is not an int")
        return value
    if col_type == "real":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValidationError("stored real value is not a number")
        try:
            number = float(value)
        except OverflowError:
            raise ValidationError(
                "stored real value is not finite") from None
        if not math.isfinite(number):
            raise ValidationError("stored real value is not finite")
        return number
    raise ValidationError("unknown column type")


# --------------------------------------------------------------------------
# The table API
# --------------------------------------------------------------------------

class TableAPI:
    """Schema registry + generated CRUD over one SQLite database file."""

    @staticmethod
    def _probe_fts5() -> bool:
        """True when this SQLite build has FTS5 + the trigram tokenizer.
        Probed on a throwaway in-memory database so a build without FTS5
        degrades to LIKE scans instead of failing to start."""
        try:
            probe = sqlite3.connect(":memory:")
            try:
                probe.execute(
                    "CREATE VIRTUAL TABLE probe USING fts5(x, "
                    "tokenize='trigram')")
            finally:
                probe.close()
            return True
        except sqlite3.Error:
            return False

    @property
    def fts_available(self) -> bool:
        """Whether contains/search can use the FTS5 trigram index."""
        return self._fts_available

    def __init__(self, db_path: str = ":memory:", *,
                 max_owner_rows: Optional[int] = MAX_OWNER_ROWS,
                 max_owner_bytes: Optional[int] = MAX_OWNER_BYTES,
                 max_table_rows: Optional[int] = MAX_TABLE_ROWS,
                 max_table_bytes: Optional[int] = MAX_TABLE_BYTES,
                 max_tables: Optional[int] = MAX_TABLES) -> None:
        for label, cap in (("max_owner_rows", max_owner_rows),
                           ("max_owner_bytes", max_owner_bytes),
                           ("max_table_rows", max_table_rows),
                           ("max_table_bytes", max_table_bytes),
                           ("max_tables", max_tables)):
            if cap is not None and (isinstance(cap, bool)
                                    or not isinstance(cap, int)
                                    or cap <= 0):
                raise ValueError(f"{label} must be a positive int or None")
        self.max_owner_rows = max_owner_rows
        self.max_owner_bytes = max_owner_bytes
        self.max_table_rows = max_table_rows
        self.max_table_bytes = max_table_bytes
        self.max_tables = max_tables
        self._db_path = db_path
        # Task 51: file DBs get pooled WAL readers; :memory: cannot be
        # shared across connections, so it stays on the writer connection.
        self._file_backed = db_path != ":memory:"
        prepare_private_sqlite(db_path)  # M9: sidecars born 0600
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._register_hi_fold(self._conn)
        self._lock = threading.RLock()  # writer lock (writes + DDL only)
        self._local = threading.local()  # reentrant snapshot depth only
        self._readers: set[sqlite3.Connection] = set()  # all pooled readers
        self._reader_idle: list[sqlite3.Connection] = []
        self._reader_count = 0  # idle + checked out + being created
        self._gate = threading.Condition()
        self._active_reads = 0
        self._closed = False
        self._fts_available = self._probe_fts5()
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            # Auth / API keys share this file on their own connections;
            # wait briefly for their commits instead of erroring.
            self._conn.execute("PRAGMA busy_timeout = 5000")
            if self._file_backed:
                self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS "gb_tables" (
                    "name" TEXT PRIMARY KEY,
                    "read_rule" TEXT NOT NULL,
                    "write_rule" TEXT NOT NULL,
                    "owner_only" INTEGER NOT NULL,
                    "created_at" TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS "gb_columns" (
                    "table_name" TEXT NOT NULL
                        REFERENCES "gb_tables"("name") ON DELETE CASCADE,
                    "name" TEXT NOT NULL,
                    "type" TEXT NOT NULL,
                    "required" INTEGER NOT NULL,
                    "unique_flag" INTEGER NOT NULL,
                    "writable" INTEGER NOT NULL,
                    "hidden" INTEGER NOT NULL,
                    "default_json" TEXT,
                    "position" INTEGER NOT NULL,
                    "indexed" INTEGER NOT NULL DEFAULT 0,
                    "searchable" INTEGER NOT NULL DEFAULT 0,
                    "references_table" TEXT,
                    "on_delete" TEXT NOT NULL DEFAULT 'restrict',
                    PRIMARY KEY ("table_name", "name")
                );
                """
            )
            self._conn.commit()
            self._migrate_relations()
            self._migrate_indexes()
            self._migrate_search()
            self._migrate_hindi_search()
            self._migrate_datetime_utc()
            self._init_usage()
            chmod_sqlite_files(db_path)  # M9: DB + sidecars 0600

    def _migrate_datetime_utc(self) -> None:
        """Audit6 L4: pre-fix naive datetime values were stored
        wall-clock with no suffix while aware values carry +00:00,
        so string sort/filter mixed two semantics. Naive meant UTC
        under the new rule, so append +00:00 once (marker-guarded;
        restored pre-fix backups have no marker and migrate too).
        A unique column holding both spellings of one instant cannot
        be rewritten without a collision: that column is left as-is
        rather than failing startup, and new writes still normalise.
        """
        self._conn.execute(
            'CREATE TABLE IF NOT EXISTS "gb_meta" ('
            '"key" TEXT PRIMARY KEY, "value" TEXT NOT NULL)')
        done = self._conn.execute(
            'SELECT 1 FROM "gb_meta" WHERE "key" = ?',
            ("audit6_datetime_utc_v1",)).fetchone()
        if done:
            self._conn.commit()
            return
        names = [r[0] for r in self._conn.execute(
            'SELECT "name" FROM "gb_tables" ORDER BY "name"')]
        for name in names:
            try:
                meta = self._load_table(name, self._conn)
            except GharBaseError:
                continue  # corrupt registry: load paths report it
            for col in meta["columns"]:
                if col.type != "datetime":
                    continue
                try:
                    with self._conn:
                        self._conn.execute(
                            f'UPDATE {_quote(name)} SET '
                            f'{_quote(col.name)} = {_quote(col.name)} '
                            f'|| \'+00:00\' WHERE {_quote(col.name)} '
                            'IS NOT NULL AND '
                            f'substr({_quote(col.name)}, -6, 1) '
                            "NOT IN ('+', '-')")
                except sqlite3.Error:
                    continue  # unique collision / missing table
        with self._conn:
            self._conn.execute(
                'INSERT OR REPLACE INTO "gb_meta" ("key", "value") '
                'VALUES (?, ?)', ("audit6_datetime_utc_v1", "1"))

    def _migrate_relations(self) -> None:
        """Existing databases (pre-Task-110): add relation registry
        columns. Old columns get references_table NULL + restrict, so
        restored backups open unchanged; no data is rewritten."""
        cols = [r[1] for r in self._conn.execute(
            'PRAGMA table_info("gb_columns")')]
        with self._conn:
            if "references_table" not in cols:
                self._conn.execute(
                    'ALTER TABLE "gb_columns" ADD COLUMN '
                    '"references_table" TEXT')
            if "on_delete" not in cols:
                self._conn.execute(
                    'ALTER TABLE "gb_columns" ADD COLUMN "on_delete" '
                    "TEXT NOT NULL DEFAULT 'restrict'")

    def _migrate_indexes(self) -> None:
        """Existing databases (pre-Task-52): add the registry flag, resolve
        the auto strategy once for existing tables, and create any missing
        indexes. Idempotent; runs on every open so a restored old backup
        gains indexes without a manual step."""
        cols = [r[1] for r in self._conn.execute(
            'PRAGMA table_info("gb_columns")')]
        fresh_flag = "indexed" not in cols
        if fresh_flag:
            with self._conn:
                self._conn.execute(
                    'ALTER TABLE "gb_columns" ADD COLUMN "indexed" '
                    'INTEGER NOT NULL DEFAULT 0')
        names = [r[0] for r in self._conn.execute(
            'SELECT "name" FROM "gb_tables" ORDER BY "name"')]
        for name in names:
            # Audit17 data-L12: a corrupt registry row must not
            # brick startup; skip it here like
            # _migrate_datetime_utc does -- load paths report
            # the corruption typed when the table is touched.
            try:
                meta = self._load_table(name, self._conn)
            except GharBaseError:
                continue
            if fresh_flag:
                # Registry rows predate the flag: their stored 0 means
                # "never resolved", not an explicit opt-out.
                unresolved = [Column(name=c.name, type=c.type,
                                     required=c.required, unique=c.unique,
                                     writable=c.writable, hidden=c.hidden,
                                     default=c.default, indexed=None,
                                     references=c.references,
                                     on_delete=c.on_delete)
                              for c in meta["columns"]]
                try:
                    flags = self._resolve_indexed(unresolved)
                except GharBaseError:
                    continue
                with self._conn:
                    for col, flag in zip(meta["columns"], flags):
                        self._conn.execute(
                            'UPDATE "gb_columns" SET "indexed" = ? '
                            'WHERE "table_name" = ? AND "name" = ?',
                            (int(flag), name, col.name))
                meta = self._load_table(name, self._conn)
            # Audit13 data-M5: existing tables may carry reference
            # columns stored unindexed (auto budget exhausted, or
            # an old indexed=False opt-out). Flip the registry
            # flag on open -- idempotent, runs every open like
            # the rest of this migration, so a restored backup
            # gains the index (built once by _ensure_indexes
            # below) without a manual step, and describe_table
            # reports indexed=True honestly from then on.
            unindexed_refs = [c.name for c in meta["columns"]
                              if c.type == "reference"
                              and not c.indexed]
            if unindexed_refs:
                with self._conn:
                    for col_name in unindexed_refs:
                        self._conn.execute(
                            'UPDATE "gb_columns" SET "indexed" = 1 '
                            'WHERE "table_name" = ? AND "name" = ?',
                            (name, col_name))
                meta = self._load_table(name, self._conn)
            with self._conn:
                self._ensure_indexes(meta)

    @staticmethod
    def _resolve_indexed(cols: Sequence[Column]) -> list[bool]:
        # Audit13 data-M5: reference columns always index (see
        # MAX_AUTO_INDEXED_COLUMNS comment) -- they consume
        # neither the auto budget nor the explicit cap, and an
        # indexed=False opt-out on a reference is overridden,
        # because the delete probe needs the index whoever
        # declared the schema. Hidden references index too:
        # the probe runs regardless of visibility, and an index
        # leaks nothing through the API.
        explicit = sum(1 for c in cols
                       if c.indexed is True and c.type != "reference")
        if explicit > MAX_INDEXED_COLUMNS:
            raise ValidationError(
                f"too many indexed columns (max {MAX_INDEXED_COLUMNS})")
        budget = MAX_AUTO_INDEXED_COLUMNS  # explicit opt-ins are extra
        flags: list[bool] = []
        for col in cols:
            if col.type == "reference":
                flags.append(True)
            elif col.indexed is not None:
                flags.append(bool(col.indexed))
            elif budget > 0 and col.type != "json" and not col.hidden:
                flags.append(True)
                budget -= 1
            else:
                flags.append(False)
        return flags

    def _ensure_indexes(self, meta: dict) -> None:
        """Create the strategy indexes for one table (IF NOT EXISTS).
        Caller holds the lock and a transaction."""
        name = meta["name"]
        def idx(suffix: str, columns: str) -> None:
            self._conn.execute(
                f"CREATE INDEX IF NOT EXISTS "
                f"{_quote('gb_idx_' + name + suffix)} "
                f"ON {_quote(name)} ({columns})")
        idx("_owner_id", '"owner_id", "id"')
        idx("_owner_created", '"owner_id", "created_at", "id"')
        idx("_owner_updated", '"owner_id", "updated_at", "id"')
        for col in meta["columns"]:
            # Audit13 data-M5 belt-and-braces: a reference column
            # gets its indexes even if a tampered/legacy registry
            # row still says indexed=0 (_migrate_indexes flips
            # the flag on open; this keeps the delete probe
            # indexed on every other path too).
            if not col.indexed and col.type != "reference":
                continue
            idx("_o_" + col.name, f'"owner_id", {_quote(col.name)}, "id"')
            if not col.unique:  # unique index already serves global lookup
                idx("_g_" + col.name,
                    f'{_quote(col.name)}, "id", "owner_id"')
        # Superseded by the (owner_id, id) composite.
        self._conn.execute(
            f"DROP INDEX IF EXISTS {_quote('gb_idx_' + name + '_owner')}")

    @staticmethod
    def _resolve_searchable(cols: Sequence[Column]) -> list[bool]:
        explicit = sum(1 for c in cols if c.searchable is True)
        if explicit > MAX_SEARCHABLE_COLUMNS:
            raise ValidationError(
                f"too many searchable columns (max {MAX_SEARCHABLE_COLUMNS})")
        budget = MAX_AUTO_SEARCHABLE_COLUMNS  # explicit opt-ins are extra
        flags: list[bool] = []
        for col in cols:
            if col.searchable is not None:
                flags.append(bool(col.searchable))
            elif budget > 0 and col.type == "text" and not col.hidden:
                flags.append(True)
                budget -= 1
            else:
                flags.append(False)
        return flags

    @staticmethod
    def _searchable_columns(meta: dict) -> list[str]:
        return [c.name for c in meta["columns"] if c.searchable]

    def _ensure_search_index(self, meta: dict) -> bool:
        """Create the FTS5 trigram index + sync triggers for one table.

        External-content FTS5 (content = the user table, rowid = id), so
        the index holds no second copy of the text beyond its postings,
        and triggers keep it in sync on insert/update/delete -- including
        writes that bypass this API. The index spans all owners (it lives
        in the same database file as the data); it is only ever used to
        narrow candidate rowids, and the owner clause on the base table
        still decides what an actor may see. Caller holds the lock and a
        transaction. Returns True when the index was newly built."""
        cols = self._searchable_columns(meta)
        if not cols or not self._fts_available:
            return False
        name = meta["name"]
        fts = "gb_fts_" + name
        exists = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (fts,)).fetchone()
        col_list = ", ".join(_quote(c) for c in cols)
        new_list = ", ".join("new." + _quote(c) for c in cols)
        old_list = ", ".join("old." + _quote(c) for c in cols)
        if not exists:
            self._conn.execute(
                f"CREATE VIRTUAL TABLE {_quote(fts)} USING fts5("
                f"{col_list}, content={_quote(name)}, "
                f"content_rowid='id', tokenize='trigram')")
        self._conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {_quote(fts + '_ai')} "
            f"AFTER INSERT ON {_quote(name)} BEGIN "
            f"INSERT INTO {_quote(fts)}(rowid, {col_list}) "
            f"VALUES (new.\"id\", {new_list}); END")
        self._conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {_quote(fts + '_ad')} "
            f"AFTER DELETE ON {_quote(name)} BEGIN "
            f"INSERT INTO {_quote(fts)}({_quote(fts)}, rowid, {col_list}) "
            f"VALUES ('delete', old.\"id\", {old_list}); END")
        self._conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {_quote(fts + '_au')} "
            f"AFTER UPDATE OF {col_list} ON {_quote(name)} BEGIN "
            f"INSERT INTO {_quote(fts)}({_quote(fts)}, rowid, {col_list}) "
            f"VALUES ('delete', old.\"id\", {old_list}); "
            f"INSERT INTO {_quote(fts)}(rowid, {col_list}) "
            f"VALUES (new.\"id\", {new_list}); END")
        if not exists:
            # Index rows that predate the index (migration / restored
            # backup). Triggers cover everything written from now on.
            self._conn.execute(
                f"INSERT INTO {_quote(fts)}({_quote(fts)}) VALUES ('rebuild')")
            return True
        return False

    def _migrate_search(self) -> None:
        """Existing databases (pre-Task-60): add the registry flag, resolve
        the auto strategy once for existing tables, and build any missing
        FTS index (with a rebuild over existing rows). Idempotent; a
        restored old backup gains search on open. When FTS5 is unavailable
        the flags are still recorded, so a later open on a build with
        FTS5 builds the index then; queries fall back to LIKE meanwhile."""
        cols = [r[1] for r in self._conn.execute(
            'PRAGMA table_info("gb_columns")')]
        fresh_flag = "searchable" not in cols
        if fresh_flag:
            with self._conn:
                self._conn.execute(
                    'ALTER TABLE "gb_columns" ADD COLUMN "searchable" '
                    'INTEGER NOT NULL DEFAULT 0')
        names = [r[0] for r in self._conn.execute(
            'SELECT "name" FROM "gb_tables" ORDER BY "name"')]
        for name in names:
            try:  # Audit17 data-L12: corrupt row, skip (above)
                meta = self._load_table(name, self._conn)
            except GharBaseError:
                continue
            if fresh_flag:
                unresolved = [Column(name=c.name, type=c.type,
                                     required=c.required, unique=c.unique,
                                     writable=c.writable, hidden=c.hidden,
                                     default=c.default, indexed=c.indexed,
                                     searchable=None,
                                     references=c.references,
                                     on_delete=c.on_delete)
                              for c in meta["columns"]]
                try:
                    flags = self._resolve_searchable(unresolved)
                except GharBaseError:
                    continue
                with self._conn:
                    for col, flag in zip(meta["columns"], flags):
                        self._conn.execute(
                            'UPDATE "gb_columns" SET "searchable" = ? '
                            'WHERE "table_name" = ? AND "name" = ?',
                            (int(flag), name, col.name))
                meta = self._load_table(name, self._conn)  # Task 51: conn explicit
            with self._conn:
                self._ensure_search_index(meta)

    # -- Hindi folded index (Task 140) ---------------------------------------
    #
    # search_hi used to evaluate gb_hi_fold(column) -- a Python UDF --
    # once per row per expanded needle, so a 10k-row table collapsed
    # under a handful of concurrent Hindi searches (load v2, Task 136).
    # Now every searchable column (same set as exact FTS: text,
    # non-hidden, auto/explicit searchable) also maintains a folded
    # shadow row in gb_hi_shadow, kept in sync by triggers, plus an
    # FTS5 trigram index over the folded text (gb_hi_fts, external
    # content on the shadow). Needles of 3+ characters narrow through
    # the FTS index and are then verified exactly against the stored
    # folded text; shorter needles verify against the shadow with a
    # C-speed LIKE/GLOB scan. Either way no Python fold runs per row
    # at query time, and the owner clause on the base table still
    # decides visibility -- the shadow/FTS only return candidate ids.
    #
    # Costs, honestly: the shadow duplicates the folded text of every
    # searchable column (same database file, same backup) and the
    # trigram postings grow the file further; every insert/update of a
    # searchable column pays one fold + shadow write. Hidden and
    # searchable=False columns are NOT shadowed (no hidden-column
    # oracle, opt-out honoured); search_hi on them keeps the old
    # folded scan, folded once per visible row.
    #
    # The sync triggers call gb_hi_fold(), so a writer connection that
    # bypasses this API must register that function or its writes to a
    # table with searchable columns will fail loudly instead of
    # silently desyncing the index. All GharBase connections register
    # it. A restored pre-Task-140 backup gains shadow + triggers +
    # backfill on open (one-time O(rows) cost).

    def _ensure_hindi_shadow_store(self) -> bool:
        """Create gb_hi_shadow + gb_hi_fts + shadow sync triggers.

        Caller holds the lock and a transaction. Idempotent; a missing
        FTS table or shadow trigger (dropped/tampered outside the API)
        is recreated and the FTS index rebuilt from the shadow.
        Returns True when the shadow table itself was newly created
        (callers must backfill: sync triggers may already exist)."""
        shadow_existed = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'gb_hi_shadow'").fetchone()
        self._conn.execute(
            'CREATE TABLE IF NOT EXISTS "gb_hi_shadow" ('
            '"id" INTEGER PRIMARY KEY, '
            '"table_name" TEXT NOT NULL, '
            '"column_name" TEXT NOT NULL, '
            '"row_id" INTEGER NOT NULL, '
            '"owner_id" TEXT NOT NULL DEFAULT \'\', '
            '"folded" TEXT, '
            'UNIQUE ("table_name", "column_name", "row_id"))')
        # Audit5 M1: owner-partition the shadow. Pre-fix databases
        # gain the column here; _ensure_hindi_index detects the old
        # triggers and backfills owner_id from the base table.
        shadow_cols = {r[1] for r in self._conn.execute(
            'PRAGMA table_info("gb_hi_shadow")')}
        if "owner_id" not in shadow_cols:
            self._conn.execute(
                'ALTER TABLE "gb_hi_shadow" ADD COLUMN '
                '"owner_id" TEXT NOT NULL DEFAULT \'\'')
        self._conn.execute(
            'CREATE INDEX IF NOT EXISTS "gb_hi_shadow_owner_idx" '
            'ON "gb_hi_shadow" '
            '("table_name", "column_name", "owner_id", "row_id")')
        if not self._fts_available:
            return not shadow_existed
        fts_existed = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'gb_hi_fts'").fetchone()
        if not fts_existed:
            self._conn.execute(
                "CREATE VIRTUAL TABLE \"gb_hi_fts\" USING fts5("
                "folded, content='gb_hi_shadow', content_rowid='id', "
                "tokenize='trigram')")
        trigger_names = ("gb_hi_shadow_ai", "gb_hi_shadow_ad",
                         "gb_hi_shadow_au")
        existing_triggers = {r[0] for r in self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' "
            "AND name IN (?, ?, ?)", trigger_names)}
        self._conn.execute(
            'CREATE TRIGGER IF NOT EXISTS "gb_hi_shadow_ai" '
            'AFTER INSERT ON "gb_hi_shadow" BEGIN '
            'INSERT INTO "gb_hi_fts"(rowid, folded) '
            'VALUES (new."id", new."folded"); END')
        self._conn.execute(
            'CREATE TRIGGER IF NOT EXISTS "gb_hi_shadow_ad" '
            'AFTER DELETE ON "gb_hi_shadow" BEGIN '
            'INSERT INTO "gb_hi_fts"("gb_hi_fts", rowid, folded) '
            "VALUES ('delete', old.\"id\", old.\"folded\"); END")
        self._conn.execute(
            'CREATE TRIGGER IF NOT EXISTS "gb_hi_shadow_au" '
            'AFTER UPDATE OF "folded" ON "gb_hi_shadow" BEGIN '
            'INSERT INTO "gb_hi_fts"("gb_hi_fts", rowid, folded) '
            "VALUES ('delete', old.\"id\", old.\"folded\"); "
            'INSERT INTO "gb_hi_fts"(rowid, folded) '
            'VALUES (new."id", new."folded"); END')
        if shadow_existed and (not fts_existed
                               or len(existing_triggers) < 3):
            # Index rows that predate the (re)created FTS/triggers.
            self._conn.execute(
                "INSERT INTO \"gb_hi_fts\"(\"gb_hi_fts\") VALUES ('rebuild')")
        return not shadow_existed

    def _backfill_hindi_shadow(self, meta: dict) -> None:
        """(Re)build one table's shadow rows from the table itself and
        drop stale shadow rows (unknown column / deleted row id).
        Caller holds the lock and a transaction."""
        name = meta["name"]
        cols = self._searchable_columns(meta)
        if not cols:
            self._conn.execute(
                'DELETE FROM "gb_hi_shadow" WHERE "table_name" = ?',
                (name,))
            return
        placeholders = ", ".join("?" for _ in cols)
        self._conn.execute(
            f'DELETE FROM "gb_hi_shadow" WHERE "table_name" = ? AND '
            f'("column_name" NOT IN ({placeholders}) OR "row_id" NOT IN '
            f'(SELECT "id" FROM {_quote(name)}))',
            [name] + cols)
        for col in cols:
            self._conn.execute(
                'INSERT INTO "gb_hi_shadow" '
                '("table_name", "column_name", "row_id", "owner_id", '
                '"folded") '
                f'SELECT ?, ?, "id", "owner_id", '
                f'gb_hi_fold({_quote(col)}) '
                f'FROM {_quote(name)} WHERE 1 '
                'ON CONFLICT ("table_name", "column_name", "row_id") '
                'DO UPDATE SET "folded" = excluded."folded", '
                '"owner_id" = excluded."owner_id"',
                (name, col))

    def _ensure_hindi_index(self, meta: dict,
                            force_backfill: bool = False) -> None:
        """Shadow store + per-table sync triggers for searchable cols.

        Backfills when a trigger was missing (new table on an old
        database, restored pre-Task-140 backup, tampered schema), so
        the shadow can never silently start empty/stale. Caller holds
        the lock and a transaction."""
        cols = self._searchable_columns(meta)
        if not cols:
            return
        shadow_new = self._ensure_hindi_shadow_store()
        name = meta["name"]
        prefix = "gb_hi_t_" + name  # not gb_hi_: a table named "shadow" would collide with the store triggers
        trigger_sql = {r[0]: (r[1] or "") for r in self._conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' "
            "AND name IN (?, ?, ?)",
            (prefix + "_ai", prefix + "_ad", prefix + "_au"))}
        existing = set(trigger_sql)
        if existing and not all(
                '"owner_id"' in trigger_sql.get(prefix + suffix, "")
                for suffix in ("_ai", "_au")):
            # Pre-Audit5 triggers do not maintain owner_id: replace
            # them and backfill below (existing cleared).
            for trig in existing:
                self._conn.execute(f"DROP TRIGGER IF EXISTS {_quote(trig)}")
            existing = set()
        # Table/column names passed the identifier allowlist, so they
        # are safe as string literals here (no quote can appear).
        values = ", ".join(
            f"('{name}', '{col}', new.\"id\", new.\"owner_id\", "
            f"gb_hi_fold(new.{_quote(col)}))" for col in cols)
        upserts = " ".join(
            'INSERT INTO "gb_hi_shadow" '
            '("table_name", "column_name", "row_id", "owner_id", '
            '"folded") '
            f"VALUES ('{name}', '{col}', new.\"id\", "
            f"new.\"owner_id\", gb_hi_fold(new.{_quote(col)})) "
            'ON CONFLICT ("table_name", "column_name", "row_id") '
            'DO UPDATE SET "folded" = excluded."folded", '
            '"owner_id" = excluded."owner_id";'
            for col in cols)
        col_list = ", ".join(_quote(c) for c in cols) + ', "owner_id"'
        self._conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {_quote(prefix + '_ai')} "
            f"AFTER INSERT ON {_quote(name)} BEGIN "
            f'INSERT INTO "gb_hi_shadow" '
            f'("table_name", "column_name", "row_id", "owner_id", '
            f'"folded") VALUES {values}; END')
        self._conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {_quote(prefix + '_ad')} "
            f"AFTER DELETE ON {_quote(name)} BEGIN "
            f'DELETE FROM "gb_hi_shadow" WHERE "table_name" = \'{name}\' '
            f'AND "row_id" = old."id"; END')
        self._conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS {_quote(prefix + '_au')} "
            f"AFTER UPDATE OF {col_list} ON {_quote(name)} BEGIN "
            f"{upserts} END")
        if len(existing) < 3 or shadow_new or force_backfill:
            self._backfill_hindi_shadow(meta)

    def _migrate_hindi_search(self) -> None:
        """Existing databases (pre-Task-140): build the folded shadow
        + FTS index and backfill every searchable column. Idempotent;
        a restored old backup gains the index on open. When FTS5 is
        unavailable the shadow is still built, so search_hi verifies
        against stored folded text instead of folding per row."""
        # Shadow dropped outside the API: every table needs a
        # backfill, not just the first one that recreates the store.
        shadow_missing = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'gb_hi_shadow'").fetchone() is None
        names = [r[0] for r in self._conn.execute(
            'SELECT "name" FROM "gb_tables" ORDER BY "name"')]
        for name in names:
            try:  # Audit17 data-L12: corrupt row, skip (above)
                meta = self._load_table(name, self._conn)
            except GharBaseError:
                continue
            with self._conn:
                self._ensure_hindi_index(
                    meta, force_backfill=shadow_missing)

    def _hindi_index_ready(self, conn, meta: dict,
                           col_name: str) -> bool:
        """True when search_hi on this column can use the shadow.

        Checked on the caller's snapshot connection (never the shared
        writer connection: concurrent probes there race). A
        shadow/trigger dropped outside the API falls back to the
        folded scan instead of erroring, and rebuild_search_index /
        next open repairs it."""
        col = meta["by_name"].get(col_name)
        if col is None or not col.searchable:
            return False
        try:
            row = conn.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE "
                "(type = 'table' AND name = 'gb_hi_shadow' "
                "AND sql LIKE '%owner_id%') OR "
                "(type = 'trigger' AND name IN (?, ?, ?))",
                ("gb_hi_t_" + meta["name"] + "_ai",
                 "gb_hi_t_" + meta["name"] + "_ad",
                 "gb_hi_t_" + meta["name"] + "_au")).fetchone()
        except sqlite3.Error:
            return False
        return row[0] == 4

    def _hindi_fts_ready(self, conn) -> bool:
        if not self._fts_available:
            return False
        try:
            return conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'gb_hi_fts'").fetchone() is not None
        except sqlite3.Error:
            return False

    def rebuild_search_index(self, name: str, actor: Actor, *,
                             actor_guard=None) -> dict:
        """Admin: rebuild one table's FTS index from the table itself.
        Recovery path if the index is ever suspected stale; normal
        insert/update/delete keep it in sync via triggers. Also
        rebuilds the Hindi folded shadow for the table (Task 140)."""
        self._require_admin(actor, "rebuild search indexes")
        with self._lock:
            meta = self._load_table(name, self._conn)  # Task 51: conn explicit
            cols = self._searchable_columns(meta)
            if not cols:
                raise ValidationError(
                    f"table {name!r} has no searchable columns")
            if not self._fts_available:
                raise GharBaseError(
                    "FTS5 is not available in this SQLite build; "
                    "contains/search use the LIKE scan")
            self._begin_write(actor_guard)
            with self._conn:
                self._ensure_search_index(meta)
                fts = "gb_fts_" + name
                self._conn.execute(
                    f"INSERT INTO {_quote(fts)}({_quote(fts)}) "
                    f"VALUES ('rebuild')")
                self._ensure_hindi_index(meta)
                self._backfill_hindi_shadow(meta)
                self._conn.execute(
                    "INSERT INTO \"gb_hi_fts\"(\"gb_hi_fts\") "
                    "VALUES ('rebuild')")
            return {"table": name, "searchable_columns": cols}

    def close(self) -> None:
        """Refuse new work, drain in-flight reads, close every connection.

        Idempotent. Restore calls this before swapping the data tree, so
        no reader may still hold the old file when it returns.
        """
        with self._gate:
            if self._closed:
                return
            self._closed = True
            # Wake reads queued for a pooled reader: they refuse instead
            # of checking out a connection close() is about to close.
            self._gate.notify_all()
            while self._active_reads:
                self._gate.wait()
        with self._lock:
            self._conn.close()
            for conn in self._readers:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._readers.clear()
            self._reader_idle.clear()
            self._reader_count = 0

    # -- connection plumbing (Task 51, pooled Task 139) ---------------------

    def _check_open(self) -> None:
        if self._closed:
            raise GharBaseError("table API is closed")

    def _begin_write(self, actor_guard) -> None:
        """Audit19 auth M1/M2: open the act's write transaction as
        BEGIN IMMEDIATE (not the deferred implicit BEGIN the
        ``with self._conn`` block would otherwise take at first
        DML) and run the caller's actor recheck on this
        connection inside it, immediately before the write. The
        following ``with self._conn`` block commits/rolls back
        this same transaction. A guard refusal rolls back here
        and propagates typed; nothing is written. Cross-instance,
        an eviction on the shared DB file therefore serialises
        wholly before this act (guard refuses) or wholly after
        its commit (eviction then revokes the acting credential).
        Library callers passing no guard keep the old contract,
        with the write transaction still taken up front."""
        self._check_open()
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self._conn.execute("BEGIN IMMEDIATE")
        if actor_guard is not None:
            try:
                actor_guard(self._conn)
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise

    @contextlib.contextmanager
    def _write_txn(self, actor_guard):
        """Audit19 auth M2: _begin_write as a context manager for
        acts whose meta/permission/quota reads must serialise
        with the write: BEGIN IMMEDIATE + actor recheck first,
        then the whole act; any refusal/error before the inner
        ``with self._conn`` commit rolls the transaction back."""
        self._begin_write(actor_guard)
        try:
            yield
        except BaseException:
            if self._conn.in_transaction:
                self._conn.rollback()
            raise

    @staticmethod
    def _register_hi_fold(conn: sqlite3.Connection) -> None:
        """Task 111: gb_hi_fold() for the opt-in search_hi operator.

        Registered on every connection this API queries through
        (writer + pooled readers); exact contains/search never
        call it, so their nukta-exact semantics are untouched."""
        conn.create_function("gb_hi_fold", 1, _fold_hi_text,
                             deterministic=True)
        # Audit9 data-M1: linear whole-word verify for short Latin
        # needles (the old GLOB shapes backtracked quadratically).
        conn.create_function("gb_hi_word", 2, _hi_word,
                             deterministic=True)

    def _checkout_reader(self) -> sqlite3.Connection:
        """Take a read-only WAL connection from the bounded pool.

        Reuses an idle reader when one exists, creates one while under
        MAX_READER_CONNECTIONS, otherwise queues until a snapshot
        returns its reader (or close() refuses the wait). The caller
        must pair every checkout with _checkin_reader.
        """
        while True:
            with self._gate:
                self._check_open()
                if self._reader_idle:
                    return self._reader_idle.pop()
                if self._reader_count < MAX_READER_CONNECTIONS:
                    # Reserve the slot, then connect outside the gate so
                    # a slow filesystem cannot stall other readers/close.
                    self._reader_count += 1
                    break
                self._gate.wait()
        try:
            conn = sqlite3.connect(self._db_path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            self._register_hi_fold(conn)
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.execute("PRAGMA query_only = ON")
        except BaseException:
            with self._gate:
                self._reader_count -= 1
                self._gate.notify_all()
            raise
        with self._gate:
            if not self._closed:
                self._readers.add(conn)
                return conn
            self._reader_count -= 1
            self._gate.notify_all()
        conn.close()
        raise GharBaseError("table API is closed")

    def _checkin_reader(self, conn: sqlite3.Connection,
                        reusable: bool = True) -> None:
        """Return a reader to the pool, or close it when it cannot be
        trusted again (failed COMMIT/ROLLBACK) or the API is closing."""
        with self._gate:
            if reusable and not self._closed:
                self._reader_idle.append(conn)
            else:
                self._readers.discard(conn)
                self._reader_count -= 1
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._gate.notify_all()

    @contextlib.contextmanager
    def _read_snapshot(self):
        """Yield a connection inside one consistent read snapshot.

        File DB: pooled reader + explicit read transaction, so the
        registry lookup, permission check and row fetch of one call all
        see the same committed state even while a writer commits. The
        reader returns to the pool when the snapshot ends -- it is
        never kept by the calling thread (Task 139 fd leak). A nested
        snapshot on the same thread reuses the outer connection and
        transaction instead of queueing for a second reader.
        :memory:: the writer connection under the writer lock (old path).
        """
        with self._gate:
            self._check_open()
            self._active_reads += 1
        try:
            if not self._file_backed:
                with self._lock:
                    yield self._conn
                return
            depth = getattr(self._local, "reader_depth", 0)
            if depth:
                self._local.reader_depth = depth + 1
                try:
                    yield self._local.reader
                finally:
                    self._local.reader_depth = depth
                return
            conn = self._checkout_reader()
            self._local.reader = conn
            self._local.reader_depth = 1
            reusable = True
            try:
                conn.execute("BEGIN")
                try:
                    yield conn
                except BaseException:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        reusable = False
                    raise
                else:
                    try:
                        conn.execute("COMMIT")
                    except sqlite3.Error:
                        reusable = False
                        raise
            except BaseException:
                if reusable and conn.in_transaction:
                    # BEGIN itself failed part-way: only pool the
                    # connection if it is provably out of transaction.
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        reusable = False
                raise
            finally:
                self._local.reader = None
                self._local.reader_depth = 0
                self._checkin_reader(conn, reusable)
        finally:
            with self._gate:
                self._active_reads -= 1
                self._gate.notify_all()

    def __enter__(self) -> "TableAPI":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- schema administration (admin only) --------------------------------

    # -- table-data quota accounting (Audit6 data-M2) ---------------------
    # gb_usage(owner_id, table_name, rows, bytes) is maintained in the
    # same transaction as every insert/update/delete and recomputed
    # from the physical tables on open, so a restored or hand-edited
    # database cannot carry stale (too-low) accounting. Recompute is
    # one scan of user tables at startup; writes stay O(1) lookups.

    @staticmethod
    def _value_bytes(col: Column, value: Any) -> int:
        # Audit9 data-M2: NULL and reference values are charged too.
        # Index/shadow/unique entries exist for NULLs (the shadow
        # trigger inserts a shadow row per searchable column even
        # when folded is NULL), so charging 0 let 32 searchable+
        # indexed NULL columns account 128 B/row against 3,607
        # B/row physical (28x). A NULL text-like value is charged
        # as a 1-char value (entry costs dominate); reference
        # columns charge the same set or NULL, so set_null /
        # force-nullify stays delta-0 and cannot drift accounting
        # (the reason references once charged 0). Unique columns
        # pay the indexed factor + fixed entry cost when not
        # already indexed.
        if col.type == "reference":
            return 16 + (INDEXED_FIXED_BYTES if col.indexed
                         else UNIQUE_FIXED_BYTES if col.unique else 0)
        if isinstance(value, str) or (
                value is None
                and col.type in ("text", "datetime", "json")):
            size = len(value.encode("utf-8", "surrogatepass")) \
                if isinstance(value, str) else 1
            if col.type == "text" and col.searchable and col.indexed:
                charged = size * SEARCHABLE_INDEXED_BYTE_FACTOR \
                    + SEARCHABLE_INDEXED_FIXED_BYTES
            elif col.type == "text" and col.searchable:
                charged = size * SEARCHABLE_BYTE_FACTOR \
                    + SEARCHABLE_FIXED_BYTES
                if col.unique:
                    charged += UNIQUE_FIXED_BYTES
            elif col.indexed:
                charged = size * INDEXED_BYTE_FACTOR \
                    + INDEXED_FIXED_BYTES
            elif col.unique:
                charged = size * INDEXED_BYTE_FACTOR \
                    + UNIQUE_FIXED_BYTES
            else:
                # Audit19 data-L6: page-slack factor + per-cell
                # header (see PLAIN_CELL_HEADER_BYTES).
                charged = (size * 5 + 3) // 4 \
                    + PLAIN_CELL_HEADER_BYTES
            return max(MIN_COLUMN_BYTES, charged)
        if value is None:
            # NULL scalar: only the index/unique entry (if any)
            # plus the per-column minimum.
            return max(MIN_COLUMN_BYTES,
                       INDEXED_FIXED_BYTES if col.indexed
                       else UNIQUE_FIXED_BYTES if col.unique else 0)
        # int / real / bool scalar; indexed scalars also pay the
        # B-tree entry cost (Audit8 data-M3).
        return 16 + (INDEXED_FIXED_BYTES if col.indexed
                     else UNIQUE_FIXED_BYTES if col.unique else 0)

    @staticmethod
    def _raw_value_bytes(value: Any) -> int:
        """Approximate encoded size of one value (Audit7 data-M3
        page budget): no index amplification, just what a response
        would carry."""
        if value is None:
            return 4
        if isinstance(value, str):
            # Audit8 data-M6: charge real JSON escaping (control
            # chars expand 6x as \u00XX), measured by the C encoder.
            return len(json.dumps(
                value, ensure_ascii=False).encode(
                    "utf-8", "surrogatepass"))
        if isinstance(value, (dict, list)):
            try:
                return len(json.dumps(
                    value, ensure_ascii=False,
                    separators=(",", ":")).encode("utf-8"))
            except (TypeError, ValueError, RecursionError):
                return 64
        return 16

    @staticmethod
    def _owner_index_entries(meta: dict) -> int:
        """Index/shadow entries per row that physically repeat
        owner_id (Audit10 data-L2): the 3 system indexes
        (owner+id, owner+created, owner+updated), per indexed
        column the (owner, col, id) index plus the global
        (col, id, owner) index when the column is not unique
        (the unique index itself carries no owner), and per
        searchable column the Hindi shadow row plus its
        (table, column, owner, row) index."""
        entries = 3
        for col in meta["columns"]:
            if col.indexed:
                entries += 1 if col.unique else 2
            if col.type == "text" and col.searchable:
                entries += 2
        return entries

    @staticmethod
    def _contributor_charge_bytes(contributor: str) -> int:
        """Fixed usage charge for one gb_charge row's existence
        (Audit10 data-L2; see CONTRIBUTOR_FIXED_BYTES)."""
        return CONTRIBUTOR_FIXED_BYTES + 2 * len(
            str(contributor).encode("utf-8", "surrogatepass"))

    def _row_bytes(self, meta: dict, values: dict,
                   owner_id: str) -> int:
        # Audit10 data-L2: owner_id length per index entry.
        owner_bytes = len(
            str(owner_id).encode("utf-8", "surrogatepass"))
        return (ROW_OVERHEAD_BYTES
                + owner_bytes * self._owner_index_entries(meta)
                + sum(self._value_bytes(col, values.get(col.name))
                      for col in meta["columns"]))

    def _hidden_bytes(self, meta: dict, values: dict) -> int:
        """Audit23 data-L3: accounted bytes of the hidden
        columns alone -- the slice charged to
        HIDDEN_CHARGE_OWNER instead of the inserter. Row
        overhead / owner-index entries stay with the inserter
        (schema-shaped, not default-length-shaped)."""
        return sum(self._value_bytes(col, values.get(col.name))
                   for col in meta["columns"] if col.hidden)

    def _init_usage(self) -> None:
        """Rebuild gb_usage from physical rows on open.

        Audit7 data-M4: gb_charge(table_name, row_id, contributor,
        bytes) records WHO paid for each row's accounted bytes, so
        a member who inflates another owner's shared-table row is
        charged for the growth, not the victim. On open, a row's
        charge split is kept only when it sums exactly to the
        row's current accounted bytes (factor changes, hand edits
        and restores that break the sum fall back to charging the
        row owner, and orphan charges for deleted rows are
        dropped). Row counts always belong to the row owner.
        """
        with self._conn:
            self._conn.execute(
                'CREATE TABLE IF NOT EXISTS "gb_usage" ('
                '"owner_id" TEXT NOT NULL, "table_name" TEXT NOT NULL, '
                '"rows" INTEGER NOT NULL, "bytes" INTEGER NOT NULL, '
                'PRIMARY KEY ("owner_id", "table_name"))')
            self._conn.execute(
                'CREATE TABLE IF NOT EXISTS "gb_charge" ('
                '"table_name" TEXT NOT NULL, "row_id" INTEGER NOT NULL, '
                '"contributor" TEXT NOT NULL, "bytes" INTEGER NOT NULL, '
                '"seq" INTEGER NOT NULL DEFAULT 0, '
                'PRIMARY KEY ("table_name", "row_id", "contributor"))')
            # Audit8 data-M7: migration for pre-seq charge tables.
            cols = [r[1] for r in self._conn.execute(
                'PRAGMA table_info("gb_charge")')]
            if "seq" not in cols:
                self._conn.execute(
                    'ALTER TABLE "gb_charge" ADD COLUMN '
                    '"seq" INTEGER NOT NULL DEFAULT 0')
            # Audit9 data-M3: MAX(seq) per charge write and the
            # per-table usage sum were full scans (18 ms / 28 ms
            # per call at 100k rows, under the writer lock).
            self._conn.execute(
                'CREATE INDEX IF NOT EXISTS "gb_charge_seq_idx" '
                'ON "gb_charge" ("seq")')
            self._conn.execute(
                'CREATE INDEX IF NOT EXISTS "gb_usage_table_idx" '
                'ON "gb_usage" ("table_name")')
            existing: dict[tuple, dict[str, int]] = {}
            try:
                for tname, rid, who, size, seq in self._conn.execute(
                        'SELECT "table_name", "row_id", "contributor", '
                        '"bytes", "seq" FROM "gb_charge"'):
                    if isinstance(who, str) and who and len(who) <= 128 \
                            and isinstance(size, int) and size > 0 \
                            and isinstance(rid, int):
                        existing.setdefault((tname, rid), {})[who] = (
                            size, seq if isinstance(seq, int) else 0)
            except sqlite3.Error:
                existing = {}
            self._conn.execute('DELETE FROM "gb_usage"')
            self._conn.execute('DELETE FROM "gb_charge"')
            names = [r[0] for r in self._conn.execute(
                'SELECT "name" FROM "gb_tables" ORDER BY "name"')]
            for name in names:
                try:
                    meta = self._load_table(name, self._conn)
                    totals: dict[str, list[int]] = {}
                    charges: list[tuple] = []
                    for row in self._conn.execute(
                            f'SELECT * FROM {_quote(name)}'):
                        values = {c.name: row[c.name]
                                  for c in meta["columns"]}
                        row_bytes = self._row_bytes(
                            meta, values, row["owner_id"])
                        split = existing.get((name, row["id"]))
                        if not split or sum(
                                v[0] for v in split.values()) != row_bytes:
                            split = {row["owner_id"]: (row_bytes, 0)}
                        # Audit23 data-L3: re-split existing rows
                        # too -- a pre-fix split charged the
                        # inserter for the hidden default, and
                        # keeping it would keep the quota burn +
                        # length oracle alive after upgrade. The
                        # hidden slice moves to the sentinel;
                        # the excess comes off the row owner
                        # first (the inserter who originally
                        # paid it), then most-recent growers.
                        hidden = self._hidden_bytes(meta, values)
                        if hidden and row["owner_id"] != \
                                HIDDEN_CHARGE_OWNER:
                            split = dict(split)
                            old = split.pop(HIDDEN_CHARGE_OWNER, None)
                            target = row_bytes - hidden
                            excess = sum(v[0] for v in
                                         split.values()) - target
                            if excess > 0:
                                order = sorted(
                                    split,
                                    key=lambda w: (
                                        w != row["owner_id"],
                                        -split[w][1], w))
                                for who in order:
                                    if excess <= 0:
                                        break
                                    size, seq = split[who]
                                    take = min(size, excess)
                                    excess -= take
                                    if size - take:
                                        split[who] = (size - take, seq)
                                    else:
                                        del split[who]
                            elif excess < 0:
                                size, seq = split.get(
                                    row["owner_id"], (0, 0))
                                split[row["owner_id"]] = (
                                    size - excess, seq)
                            split[HIDDEN_CHARGE_OWNER] = (
                                hidden, old[1] if old else 0)
                        totals.setdefault(row["owner_id"], [0, 0])[0] += 1
                        for who, (size, seq) in split.items():
                            # Audit10 data-L2: usage also carries
                            # the fixed charge per gb_charge row;
                            # the split itself sums to row_bytes.
                            totals.setdefault(who, [0, 0])[1] += (
                                size
                                + self._contributor_charge_bytes(who))
                            charges.append(
                                (name, row["id"], who, size, seq))
                except (sqlite3.Error, ValidationError, NotFound,
                        KeyError, IndexError):
                    continue  # corrupt registry handled elsewhere
                for owner, (rows, size) in totals.items():
                    if rows or size:
                        self._conn.execute(
                            'INSERT INTO "gb_usage" VALUES (?, ?, ?, ?)',
                            (owner, name, rows, size))
                self._conn.executemany(
                    'INSERT INTO "gb_charge" VALUES (?, ?, ?, ?, ?)', charges)

    def _record_charge(self, table: str, row_id: int, contributor: str,
                       delta: int) -> None:
        """Adjust one contributor's charge for a row. Caller holds
        lock + transaction. Zero/negative remainders are removed."""
        if not delta:
            return
        self._conn.execute(
            'INSERT INTO "gb_charge" VALUES (?, ?, ?, ?, '
            '(SELECT COALESCE(MAX("seq"), 0) + 1 FROM "gb_charge")) '
            'ON CONFLICT ("table_name", "row_id", "contributor") '
            'DO UPDATE SET "bytes" = "bytes" + excluded."bytes", '
            '"seq" = CASE WHEN excluded."bytes" > 0 '
            'THEN excluded."seq" ELSE "gb_charge"."seq" END',
            (table, row_id, contributor, delta))
        self._conn.execute(
            'DELETE FROM "gb_charge" WHERE "table_name" = ? '
            'AND "row_id" = ? AND "bytes" <= 0', (table, row_id))

    def _credit_charge(self, table: str, row_id: int, amount: int,
                       prefer: Sequence[str]) -> list[tuple[str, int]]:
        """Credit ``amount`` bytes back to a row's contributors,
        most recent grower first. Returns [(contributor, credited)].

        Audit23 data-L3: the hidden-charge sentinel is never
        credited here -- this path is a visible-column shrink
        (hidden columns are not writable), so crediting the
        sentinel would leave the member charged for visible
        bytes that no longer exist and erode the hidden slice.
        The sentinel is credited only on row delete."""
        rows = [r for r in self._conn.execute(
            'SELECT "contributor", "bytes", "seq" FROM "gb_charge" '
            'WHERE "table_name" = ? AND "row_id" = ?',
            (table, row_id)).fetchall()
            if r[0] != HIDDEN_CHARGE_OWNER]
        # Audit8 data-M7: credit the most recent grower first --
        # shrinking undoes the latest growth, it must not free the
        # row owner while the grower stays charged. ``prefer`` only
        # breaks seq ties (legacy rows all seq=0).
        order = {who: i for i, who in enumerate(prefer)}
        rows.sort(key=lambda r: (-(r[2] or 0),
                                 order.get(r[0], len(order)), r[0]))
        credited: list[tuple[str, int]] = []
        left = amount
        for who, size, _seq in rows:
            if left <= 0:
                break
            take = min(size, left)
            if take > 0:
                self._record_charge(table, row_id, who, -take)
                credited.append((who, take))
                left -= take
        return credited

    def _usage_totals(self, owner: str, table: str) -> tuple[int, int, int, int]:
        owner_rows, owner_bytes = self._conn.execute(
            'SELECT COALESCE(SUM("rows"), 0), COALESCE(SUM("bytes"), 0) '
            'FROM "gb_usage" WHERE "owner_id" = ?', (owner,)).fetchone()
        table_rows, table_bytes = self._conn.execute(
            'SELECT COALESCE(SUM("rows"), 0), COALESCE(SUM("bytes"), 0) '
            'FROM "gb_usage" WHERE "table_name" = ?', (table,)).fetchone()
        return owner_rows, owner_bytes, table_rows, table_bytes

    def _check_quota(self, owner: str, table: str, add_rows: int,
                     add_bytes: int,
                     table_add_bytes: Optional[int] = None) -> None:
        """Refuse growth past any cap. Shrinking/neutral writes and
        writes that stay within every cap always pass, so a table
        already over a (lowered) cap can still be cleaned up.

        Audit23 data-L3: ``table_add_bytes`` defaults to
        ``add_bytes``; inserts pass a larger table figure that
        includes the hidden-column slice, so hidden bytes count
        toward the per-table cap without counting toward (or
        leaking through) the inserter's per-owner quota/error."""
        if table_add_bytes is None:
            table_add_bytes = add_bytes
        if add_rows <= 0 and add_bytes <= 0 and table_add_bytes <= 0:
            return
        o_rows, o_bytes, t_rows, t_bytes = self._usage_totals(owner, table)
        checks = (
            (self.max_owner_rows, o_rows + add_rows,
             "per-owner row quota reached "
             f"({o_rows + add_rows} rows, max {self.max_owner_rows}); "
             "purane rows mitao ya admin se bolo"),
            (self.max_owner_bytes, o_bytes + add_bytes,
             "per-owner table-data quota reached "
             f"({o_bytes + add_bytes} bytes, "
             f"max {self.max_owner_bytes}); purane rows mitao "
             "ya admin se bolo"),
            # Audit7 data L1: per-table totals are all-owner
            # aggregates -- never embed them in a member-facing
            # error (exact other-owner volume leak). Cap itself
            # is public config, totals are not.
            (self.max_table_rows, t_rows + add_rows,
             "per-table row quota reached "
             f"(max {self.max_table_rows}); admin se bolo"),
            (self.max_table_bytes, t_bytes + table_add_bytes,
             "per-table data quota reached "
             f"(max {self.max_table_bytes} bytes); admin se bolo"),
        )
        for cap, projected, message in checks:
            if cap is not None and projected > cap:
                raise QuotaExceededError(message)

    def _apply_usage(self, owner: str, table: str, d_rows: int,
                     d_bytes: int) -> None:
        """Adjust accounting. Caller holds lock + transaction."""
        self._conn.execute(
            'INSERT INTO "gb_usage" VALUES (?, ?, ?, ?) '
            'ON CONFLICT ("owner_id", "table_name") DO UPDATE SET '
            '"rows" = MAX(0, "rows" + excluded."rows"), '
            '"bytes" = MAX(0, "bytes" + excluded."bytes")',
            (owner, table, d_rows, d_bytes))

    def usage_summary(self, actor: Actor) -> dict:
        """Task 248: table-data quota usage for the dashboard.

        Own totals count every own row (that is what the quota
        charges); the per-table breakdown lists only tables the
        actor may read, so a private table's name never leaks to a
        member who lost read access. Admins additionally get
        per-table totals across owners and the grand total -- counts
        only, never another owner's id or row data. A cap of None
        (library opt-out) is reported as null, never invented.
        """
        owner = ANONYMOUS_OWNER if actor.is_anonymous else actor.user_id
        visible = set(self.list_tables(actor))
        with self._read_snapshot() as conn:
            own_rows, own_bytes = conn.execute(
                'SELECT COALESCE(SUM("rows"), 0), '
                'COALESCE(SUM("bytes"), 0) FROM "gb_usage" '
                'WHERE "owner_id" = ?', (owner,)).fetchone()
            own_tables = [
                {"name": name, "rows": rows, "bytes": size}
                for name, rows, size in conn.execute(
                    'SELECT "table_name", "rows", "bytes" '
                    'FROM "gb_usage" WHERE "owner_id" = ? '
                    'ORDER BY "table_name"', (owner,))
                if name in visible]
            summary = {
                "own": {"rows": own_rows, "bytes": own_bytes},
                "caps": {
                    "max_owner_rows": self.max_owner_rows,
                    "max_owner_bytes": self.max_owner_bytes,
                    "max_table_rows": self.max_table_rows,
                    "max_table_bytes": self.max_table_bytes,
                    "max_tables": self.max_tables,
                },
                "own_tables": own_tables,
                "accounted_note": (
                    "bytes are accounted, not raw: searchable+indexed "
                    "text counts x%d, searchable-only x%d, indexed-only "
                    "or unique x%d (shadow + FTS copies), plain "
                    "text/json x5/4 plus %d bytes per cell, plus %d "
                    "bytes per row, owner-id length per index entry "
                    "and a fixed charge per contributor; empty "
                    "values still pay index entry cost; empty "
                    "tables pay a schema budget at create time"
                    % (SEARCHABLE_INDEXED_BYTE_FACTOR,
                       SEARCHABLE_BYTE_FACTOR, INDEXED_BYTE_FACTOR,
                       PLAIN_CELL_HEADER_BYTES,
                       ROW_OVERHEAD_BYTES)),
            }
            if actor.is_admin:
                summary["table_totals"] = [
                    {"name": name, "rows": rows, "bytes": size}
                    for name, rows, size in conn.execute(
                        'SELECT "table_name", SUM("rows"), SUM("bytes") '
                        'FROM "gb_usage" GROUP BY "table_name" '
                        'ORDER BY "table_name"')]
                total_rows, total_bytes = conn.execute(
                    'SELECT COALESCE(SUM("rows"), 0), '
                    'COALESCE(SUM("bytes"), 0) FROM "gb_usage"'
                ).fetchone()
                summary["all"] = {"rows": total_rows,
                                  "bytes": total_bytes}
            return summary

    def create_table(self, name: str, columns: Sequence[Column | dict],
                     actor: Actor, *, actor_guard=None) -> dict:
        """Create a table. Starts PRIVATE: admin-only read/write, owner-only."""
        self._require_admin(actor, "create tables")
        _validate_identifier(name, "table")
        if name in RESERVED_TABLE_NAMES:
            raise ValidationError(f"table name {name!r} is reserved")
        # Fuzz round 6: columns=None/123 raised raw TypeError.
        if not isinstance(columns, (list, tuple)):
            raise ValidationError("columns must be a list of column "
                                  "definitions")
        cols = [self._normalise_column(c) for c in columns]
        if not cols:
            raise ValidationError("a table needs at least one column")
        if len(cols) > MAX_COLUMNS:
            raise ValidationError(f"too many columns (max {MAX_COLUMNS})")
        seen: set[str] = set()
        for col in cols:
            if col.name in seen:
                raise ValidationError(f"duplicate column {col.name!r}")
            seen.add(col.name)

        for col in cols:
            if col.type == "reference" and col.references != name:
                # Target must already exist (self-reference allowed).
                # _load_table raises NotFound with the same shape as a
                # missing table; reserved names fail identifier checks.
                self._load_table(col.references, self._conn)
        col_ddl = [
            # Audit8 data-L4: AUTOINCREMENT so a deleted highest
            # row's id is never reused by a different owner's row.
            # Tables created before this keep plain INTEGER PRIMARY
            # KEY (SQLite cannot alter it in place); recreate the
            # table to gain the guarantee.
            '"id" INTEGER PRIMARY KEY AUTOINCREMENT',
            '"owner_id" TEXT NOT NULL',
        ]
        for col in cols:
            piece = f"{_quote(col.name)} {COLUMN_TYPES[col.type]}"
            if col.required:
                piece += " NOT NULL"
            if col.unique:
                piece += " UNIQUE"
            if col.type == "reference":
                action = ("RESTRICT" if col.on_delete == "restrict"
                          else "SET NULL")
                piece += (f" REFERENCES {_quote(col.references)}"
                          f'("id") ON DELETE {action}')
            col_ddl.append(piece)
        col_ddl += ['"created_at" TEXT NOT NULL', '"updated_at" TEXT NOT NULL']
        ddl = f"CREATE TABLE {_quote(name)} ({', '.join(col_ddl)})"
        flags = self._resolve_indexed(cols)
        search_flags = self._resolve_searchable(cols)
        cols = [Column(name=c.name, type=c.type, required=c.required,
                       unique=c.unique, writable=c.writable,
                       hidden=c.hidden, default=c.default, indexed=flag,
                       searchable=sflag, references=c.references,
                       on_delete=c.on_delete)
                for c, flag, sflag in zip(cols, flags, search_flags)]

        with self._lock:
            self._check_open()
            # Audit19 data-L6: table-count cap + empty-table
            # schema budget (see MAX_TABLES). Admin-only path;
            # a duplicate name still reports Conflict below
            # when the caps have room.
            table_count = self._conn.execute(
                'SELECT COUNT(*) FROM "gb_tables"').fetchone()[0]
            if self.max_tables is not None \
                    and table_count >= self.max_tables:
                raise QuotaExceededError(
                    f"table-count quota reached "
                    f"(max {self.max_tables} tables); "
                    "admin se bolo")
            col_count, searchable_count, indexed_count = \
                self._conn.execute(
                    'SELECT COUNT(*), '
                    'COALESCE(SUM("searchable"), 0), '
                    'COALESCE(SUM("indexed"), 0) '
                    'FROM "gb_columns"').fetchone()
            schema_bytes = (
                table_count * EMPTY_TABLE_BASE_BYTES
                + col_count * EMPTY_TABLE_COLUMN_BYTES
                + searchable_count
                * EMPTY_TABLE_SEARCHABLE_BYTES
                + indexed_count * EMPTY_TABLE_INDEXED_BYTES
                + EMPTY_TABLE_BASE_BYTES
                + len(cols) * EMPTY_TABLE_COLUMN_BYTES
                + sum(1 for c in cols if c.searchable)
                * EMPTY_TABLE_SEARCHABLE_BYTES
                + sum(1 for c in cols if c.indexed)
                * EMPTY_TABLE_INDEXED_BYTES)
            if schema_bytes > MAX_TABLE_SCHEMA_BYTES:
                raise QuotaExceededError(
                    "empty-table schema quota reached "
                    f"(max {MAX_TABLE_SCHEMA_BYTES} accounted "
                    "bytes of table/index/search machinery); "
                    "admin se bolo")
            try:
                self._begin_write(actor_guard)
                with self._conn:  # one transaction: DDL + registry
                    self._conn.execute(ddl)
                    self._conn.execute(
                        'INSERT INTO "gb_tables" VALUES (?, ?, ?, ?, ?)',
                        (name, "admin", "admin", 1, _now_iso()))
                    for pos, col in enumerate(cols):
                        self._conn.execute(
                            'INSERT INTO "gb_columns" ("table_name",'
                            '"name","type","required","unique_flag",'
                            '"writable","hidden","default_json",'
                            '"position","indexed","searchable",'
                            '"references_table","on_delete") '
                            'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                            (name, col.name, col.type, int(col.required),
                             int(col.unique), int(col.writable), int(col.hidden),
                             self._default_json(col),
                             pos, int(bool(col.indexed)),
                             int(bool(col.searchable)), col.references,
                             col.on_delete))
                    self._ensure_indexes({"name": name, "columns": cols})
                    self._ensure_search_index({"name": name, "columns": cols})
                    self._ensure_hindi_index({"name": name, "columns": cols})
            except sqlite3.IntegrityError:
                raise ConflictError(f"table {name!r} already exists") from None
            except sqlite3.OperationalError:
                raise ConflictError(f"table {name!r} already exists") from None
        return self.describe_table(name, actor)

    def set_permissions(self, name: str, actor: Actor, *,
                        read_rule: Optional[str] = None,
                        write_rule: Optional[str] = None,
                        owner_only: Optional[bool] = None,
                        actor_guard=None,
                        widening_proved: bool = False) -> dict:
        """Explicitly open (or re-close) a table. Admin only.

        Rules: "admin" (default, private), "member" (logged-in), "public"
        (anyone, incl. anonymous). While ``owner_only`` is True (default),
        non-admin actors only ever see/touch their own rows and anonymous
        actors are refused even on a "public" table -- opening a public
        catalogue means deliberately setting ``owner_only=False`` too.
        Anonymous actors may only INSERT on a public-write table, never
        update/delete existing rows.

        Audit2 M5: a write rule more permissive than the read rule
        (e.g. read="admin", write="member", owner_only=False -- a
        drop-box) is allowed but contained: an actor who cannot read
        the table may only update/delete their OWN rows and receives
        a minimal receipt (id + owner_id), never row contents. The
        combination is flagged in describe_table() warnings.
        """
        self._require_admin(actor, "change table permissions")
        for rule in (read_rule, write_rule):
            if rule is not None and rule not in RULES:
                raise ValidationError(f"rule must be one of {RULES}")
        if owner_only is not None and not isinstance(owner_only, bool):
            raise ValidationError("owner_only must be a bool")
        with self._lock:
            self._check_open()
            # Audit19 auth M1: actor recheck + fresh-meta widening
            # re-judgement + update in ONE BEGIN IMMEDIATE. The
            # HTTP layer judged widening (and step-up-proved where
            # required) before calling; a narrowing committed on
            # another instance since that judgement must not turn
            # this session-only call into an unproved widening --
            # it refuses here and the client retries with the
            # password. ``widening_proved`` is only ever set after
            # a step-up proof whose hash the actor_guard rechecks
            # in this same transaction.
            self._begin_write(actor_guard)
            try:
                meta = self._load_table(name, self._conn)
                new_read = (read_rule if read_rule is not None
                            else meta["read_rule"])
                new_write = (write_rule if write_rule is not None
                             else meta["write_rule"])
                new_owner = (int(owner_only) if owner_only is not None
                             else meta["owner_only"])
                _order = {"admin": 0, "member": 1, "public": 2}
                _widening = (
                    _order.get(new_read, 0)
                    > _order.get(meta["read_rule"], 0)
                    or _order.get(new_write, 0)
                    > _order.get(meta["write_rule"], 0)
                    or (meta["owner_only"] and not new_owner))
                if _widening and not widening_proved \
                        and actor_guard is not None:
                    raise PermissionDenied(
                        "widening table permissions needs the "
                        "admin password confirmation; retry with it")
                with self._conn:
                    self._conn.execute(
                        'UPDATE "gb_tables" SET "read_rule"=?, '
                        '"write_rule"=?, "owner_only"=? WHERE "name"=?',
                        (new_read, new_write, new_owner, name))
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.rollback()
                raise
        return self.describe_table(name, actor)

    def describe_table(self, name: str, actor: Actor) -> dict:
        with self._read_snapshot() as conn:
            meta = self._load_table(name, conn)
            self._check_rule(meta, actor, "read")
            cols = []
            for col in meta["columns"]:
                if col.hidden and not actor.is_admin:
                    continue
                cols.append({"name": col.name, "type": col.type,
                             "required": col.required, "unique": col.unique,
                             "writable": col.writable, "hidden": col.hidden,
                             "has_default": col.default is not None,
                             "indexed": bool(col.indexed),
                             "searchable": bool(col.searchable),
                             "references": col.references,
                             "on_delete": col.on_delete})
            warnings = []
            if (not meta["owner_only"]
                    and RULES.index(meta["write_rule"])
                    > RULES.index(meta["read_rule"])):
                # Audit2 M5: write-without-read. Contained in the
                # write paths (own rows only, minimal receipt), but
                # the admin should choose it knowingly.
                warnings.append(
                    f"write_rule {meta['write_rule']!r} is more "
                    f"permissive than read_rule {meta['read_rule']!r} "
                    "with owner_only=False (drop-box): writers who "
                    "cannot read this table can only update/delete "
                    "their own rows and never receive row contents.")
            for col in meta["columns"]:
                if col.type != "reference":
                    continue
                if col.hidden and not actor.is_admin:
                    continue  # never name a hidden column to members
                if col.default is not None:
                    # Audit3 R-5: defaults are validated against the
                    # INSERTER, so a default pointing at a row members
                    # cannot read makes every member insert that omits
                    # the column fail with the generic reference
                    # error. Warn at schema level, where admin sees it.
                    warnings.append(
                        f"reference column {col.name!r} has a default: "
                        "the default is checked against each inserter, "
                        "so if the target row is not readable by a "
                        "member, every member insert omitting this "
                        "column fails. Prefer no default, or a target "
                        "row every inserter can read.")
                # Audit3 R-4: a registry target that no longer exists
                # (restored/tampered DB) is reported here instead of
                # leaking through later errors. Generic wording: the
                # target name is schema the actor may already see,
                # but the warning must not become an oracle either.
                target = conn.execute(
                    'SELECT 1 FROM "gb_tables" WHERE "name" = ?',
                    (col.references,)).fetchone()
                if target is None:
                    warnings.append(
                        f"reference column {col.name!r} points at a "
                        "table that is not available; inserts using it "
                        "will fail until the schema is repaired. Run "
                        "the admin reference-integrity report.")
            if meta["owner_only"]:
                # Audit L1: uniqueness is GLOBAL (by design, e.g. SKU /
                # admission number), so on an owner-only table a member
                # who hits ConflictError learns that value exists in
                # someone else's row. Surface that at schema level so
                # the admin chooses knowingly; do not put phone/email
                # in a unique column on an owner-only table.
                for col in meta["columns"]:
                    if col.hidden and not actor.is_admin:
                        continue  # Audit5 data-L1: never name hidden
                    if col.unique:
                        warnings.append(
                            f"unique column {col.name!r} is unique across "
                            "ALL owners: a conflict reveals the value "
                            "exists in another owner's row (existence "
                            "oracle). Avoid unique phone/email columns "
                            "on owner-only tables.")
            return {"name": name, "read_rule": meta["read_rule"],
                    "write_rule": meta["write_rule"],
                    "owner_only": bool(meta["owner_only"]), "columns": cols,
                    "warnings": warnings}

    def list_tables(self, actor: Actor) -> list[str]:
        """Table names the actor may read. Private tables stay invisible."""
        with self._read_snapshot() as conn:
            rows = conn.execute(
                'SELECT "name", "read_rule", "owner_only" FROM "gb_tables" '
                'ORDER BY "name"').fetchall()
            visible = []
            for row in rows:
                # Audit17 data-L12: a registry row _load_table
                # would refuse (bogus rule, non-0/1 owner_only)
                # is invisible to non-admins -- its name never
                # leaks. Admins still see it listed so the
                # corrupt table can be found and repaired;
                # describe/load report the corruption typed.
                if (row["read_rule"] not in RULES
                        or row["owner_only"] not in (0, 1)
                        or not isinstance(row["owner_only"], int)) \
                        and not (isinstance(actor, Actor)
                                 and actor.is_admin):
                    continue
                try:
                    self._check_rule(dict(row), actor, "read")
                except PermissionDenied:
                    continue
                visible.append(row["name"])
            return visible

    # -- CRUD ---------------------------------------------------------------

    def insert(self, name: str, data: dict, actor: Actor, *,
               actor_guard=None) -> dict:
        # Audit19 auth M2: BEGIN IMMEDIATE + actor recheck
        # before meta/permission/quota reads (see _write_txn).
        with self._lock, self._write_txn(actor_guard):
            self._check_open()
            meta = self._load_table(name, self._conn)
            self._check_rule(meta, actor, "write")
            values = self._validate_payload(meta, data, partial=False)
            self._validate_references(meta, values, actor)
            now = _now_iso()
            owner = ANONYMOUS_OWNER if actor.is_anonymous else actor.user_id
            row_bytes = self._row_bytes(meta, values, owner)
            # Audit23 data-L3: hidden slice to the sentinel,
            # visible slice (+ overhead) to the inserter. Each
            # new gb_charge row also pays its fixed charge
            # (Audit10 data-L2) to its own contributor.
            hidden_bytes = self._hidden_bytes(meta, values)
            visible_bytes = row_bytes - hidden_bytes
            usage_bytes = (visible_bytes
                           + self._contributor_charge_bytes(owner))
            hidden_usage = (hidden_bytes
                            + self._contributor_charge_bytes(
                                HIDDEN_CHARGE_OWNER)
                            if hidden_bytes else 0)
            self._check_quota(owner, name, 1, usage_bytes,
                              usage_bytes + hidden_usage)
            names = ["owner_id"] + list(values) + ["created_at", "updated_at"]
            params = [owner] + list(values.values()) + [now, now]
            sql = (f"INSERT INTO {_quote(name)} "
                   f"({', '.join(_quote(n) for n in names)}) "
                   f"VALUES ({', '.join('?' for _ in names)})")
            try:
                with self._conn:
                    cur = self._conn.execute(sql, params)
                    self._apply_usage(owner, name, 1, usage_bytes)
                    self._record_charge(name, cur.lastrowid, owner,
                                        visible_bytes)
                    if hidden_bytes:
                        self._apply_usage(HIDDEN_CHARGE_OWNER, name,
                                          0, hidden_usage)
                        self._record_charge(name, cur.lastrowid,
                                            HIDDEN_CHARGE_OWNER,
                                            hidden_bytes)
            except sqlite3.IntegrityError:
                raise ConflictError("a unique column value already exists") from None
            # Read-your-write on the writer connection, still under the
            # writer lock: a reader snapshot could lag this commit.
            # Audit2 M5: an actor who cannot read the table (drop-box
            # writer) gets a minimal receipt, never row contents.
            if not self._can_read(meta, actor):
                return {"id": cur.lastrowid, "owner_id": owner}
            return self._get_row(self._conn, meta, cur.lastrowid, actor,
                                 for_write=False, bypass_owner=True)

    def insert_many(self, name: str, rows: Sequence[dict],
                    actor: Actor, *,
                    return_ids_only: bool = False,
                    actor_guard=None) -> list[dict]:
        """Insert many rows atomically (Task 95 CSV import).

        Same permission check, owner assignment and payload validation
        as insert(), but one transaction: either every row lands or
        none does. A unique conflict anywhere rolls the whole batch
        back and raises ConflictError. Returns rows as insert() would
        (minimal receipts for a write-only actor).
        Audit7 data-M3: ``return_ids_only=True`` returns minimal
        receipts without materialising every full row (a column
        default can make 200 imported rows ~24 MB in RAM from a
        1 KB CSV); callers fetch/publish one row at a time.
        """
        # Audit17 data-L14: rows=None/str/dict crashed raw
        # mid-transaction; shape refuses typed up front. A
        # generator stays allowed (chunked flush + quota caps
        # bound it); each row's shape is _validate_payload's.
        if rows is None or isinstance(rows, (str, bytes, dict)):
            raise ValidationError("rows must be a list of row dicts")
        try:
            rows = iter(rows)
        except TypeError:
            raise ValidationError(
                "rows must be a list of row dicts") from None
        # Audit19 auth M2: BEGIN IMMEDIATE + actor recheck
        # before meta/permission/quota reads (see _write_txn).
        with self._lock, self._write_txn(actor_guard):
            self._check_open()
            meta = self._load_table(name, self._conn)
            self._check_rule(meta, actor, "write")
            owner = ANONYMOUS_OWNER if actor.is_anonymous else actor.user_id
            ids: list[int] = []
            # Audit11 data-M3: reference validation cache shared
            # across the batch (see _validate_references).
            ref_cache: dict = {}
            # Audit8 data-M2: prepare+insert in bounded chunks inside
            # the one transaction -- a huge column default can no
            # longer materialise the whole batch (302 MB peak)
            # before the quota refusal. Audit9 data-M3: quota is
            # checked once per chunk at flush (usage already
            # includes flushed chunks, so the check is cumulative),
            # not per row; the chunk bound (100 rows / 1 MiB
            # accounted) still caps how much is prepared past a
            # crossed cap. Any error rolls back all.
            try:
                with self._conn:  # one transaction for the batch
                    chunk: list[dict] = []
                    chunk_bytes: list[tuple[int, int]] = []
                    chunk_total = 0
                    # Audit23 data-L3: hidden slice usage (to the
                    # sentinel) tracked apart from the inserter's
                    # chunk_total; both count at flush quota.
                    chunk_hidden_total = 0
                    done_rows = 0
                    done_bytes = 0

                    def flush() -> None:
                        nonlocal done_rows, done_bytes, chunk_total
                        nonlocal chunk_hidden_total
                        if not chunk:
                            return
                        # Usage already includes flushed chunks.
                        self._check_quota(
                            owner, name, len(chunk), chunk_total,
                            chunk_total + chunk_hidden_total)
                        for values in chunk:
                            now = _now_iso()
                            names = (["owner_id"] + list(values)
                                     + ["created_at", "updated_at"])
                            params = ([owner] + list(values.values())
                                      + [now, now])
                            sql = (f"INSERT INTO {_quote(name)} "
                                   f"({', '.join(_quote(n) for n in names)}) "
                                   f"VALUES "
                                   f"({', '.join('?' for _ in names)})")
                            cur = self._conn.execute(sql, params)
                            ids.append(cur.lastrowid)
                        self._apply_usage(owner, name, len(chunk),
                                          chunk_total)
                        if chunk_hidden_total:
                            self._apply_usage(
                                HIDDEN_CHARGE_OWNER, name, 0,
                                chunk_hidden_total)
                        for row_id, (visible, hidden) in zip(
                                ids[-len(chunk):], chunk_bytes):
                            self._record_charge(name, row_id, owner,
                                                visible)
                            if hidden:
                                self._record_charge(
                                    name, row_id,
                                    HIDDEN_CHARGE_OWNER, hidden)
                        done_rows += len(chunk)
                        done_bytes += chunk_total
                        # Rows just landed may be the target a
                        # later row references (self-reference by
                        # predicted id): cached misses must not
                        # outlive a flush. Hits stay valid --
                        # nothing is deleted under the writer lock.
                        for key in [k for k, v in ref_cache.items()
                                    if k[0] == "ok" and not v]:
                            del ref_cache[key]
                        chunk.clear()
                        chunk_bytes.clear()
                        chunk_total = 0
                        chunk_hidden_total = 0

                    for data in rows:
                        values = self._validate_payload(
                            meta, data, partial=False)
                        try:
                            self._validate_references(
                                meta, values, actor, cache=ref_cache)
                        except ValidationError:
                            # Audit13 data-L7: a row referencing an
                            # earlier row of this same batch by its
                            # predicted id used to succeed only when
                            # a chunk flush (100 rows / 1 MiB) had
                            # already landed the target -- batch
                            # size decided semantics. Flush the
                            # pending chunk and retry once, so
                            # parent/child batches behave the same
                            # at any size. A reference to a row
                            # later in the batch (or to itself)
                            # still refuses, at any size.
                            if not chunk or not any(
                                    col.type == "reference"
                                    and col.references == name
                                    and values.get(col.name)
                                    is not None
                                    for col in meta["columns"]):
                                raise
                            flush()
                            self._validate_references(
                                meta, values, actor, cache=ref_cache)
                        size = self._row_bytes(meta, values, owner)
                        hidden = self._hidden_bytes(meta, values)
                        chunk.append(values)
                        chunk_bytes.append((size - hidden, hidden))
                        # Audit10 data-L2: usage per row also
                        # carries its new gb_charge row's fixed
                        # charge; the charge split stays `size`
                        # (visible + hidden, Audit23 data-L3).
                        chunk_total += (
                            size - hidden
                            + self._contributor_charge_bytes(owner))
                        if hidden:
                            chunk_hidden_total += (
                                hidden
                                + self._contributor_charge_bytes(
                                    HIDDEN_CHARGE_OWNER))
                        if len(chunk) >= 100 or (
                                chunk_total + chunk_hidden_total
                                >= 1 << 20):
                            flush()
                    flush()
            except sqlite3.IntegrityError:
                raise ConflictError(
                    "a unique column value already exists") from None
            if return_ids_only or not self._can_read(meta, actor):
                return [{"id": row_id, "owner_id": owner}
                        for row_id in ids]
            return [self._get_row(self._conn, meta, row_id, actor,
                                  for_write=False, bypass_owner=True)
                    for row_id in ids]

    def get(self, name: str, row_id: Any, actor: Actor) -> dict:
        with self._read_snapshot() as conn:
            meta = self._load_table(name, conn)
            self._check_rule(meta, actor, "read")
            return self._get_row(conn, meta,
                                 self._validate_row_id(row_id), actor)

    def list_rows(self, name: str, actor: Actor, *,
                  filters: Optional[Iterable[Sequence[Any]]] = None,
                  sort: Optional[str] = None,
                  limit: int = DEFAULT_LIMIT,
                  offset: int = 0,
                  cursor: Optional[str] = None,
                  max_bytes: Optional[int] = MAX_PAGE_BYTES,
                  skip_total: bool = False) -> dict:
        """List rows. Returns {rows, limit, offset, total,
        next_cursor, page_bytes, byte_truncated}.
        Audit13 data-L8: ``skip_total=True`` returns total=None
        and skips the COUNT(*) -- export paging uses the first
        page's total instead of recounting the whole visible set
        on every 100-row page.

        Audit7 data-M3: the page also stops at ``max_bytes``
        approximate encoded bytes (default MAX_PAGE_BYTES; None
        opts out for library callers). Rows stream from the sqlite
        cursor one at a time -- the whole page is never fetched
        before the budget applies -- and at least one row is always
        returned so paging makes progress. When the budget stops
        the page early, ``byte_truncated`` is True and
        ``next_cursor`` continues exactly where it stopped (offset
        callers advance by len(rows), not by limit).

        Two paging modes, same ordering (sort column, then id ASC):
        - offset (original API, unchanged): deep offsets scan and discard
          rows, so page cost grows with depth.
        - cursor (keyset, Task 52): pass the previous response's
          ``next_cursor``; the next page is an index seek, same cost at any
          depth, and rows inserted before the cursor do not shift pages.
          Audit14 data-M1: DESC sorts (except -id) are the exception --
          no index orders (col DESC, id ASC), so offset and cursor
          DESC pages alike charge the aggregate scan budget for the
          temp-B-tree sort; ordering and cursor semantics are
          unchanged, only the charge is new.
          A cursor is only a position -- the owner clause is applied on
          every request, so a crafted or borrowed cursor cannot widen
          what the actor may see. ``total`` still counts all matching
          rows (filters applied, cursor ignored) in both modes.
        """
        limit, offset = self._validate_pagination(limit, offset)
        if max_bytes is not None and (
                not isinstance(max_bytes, int)
                or isinstance(max_bytes, bool) or max_bytes <= 0):
            raise ValidationError("max_bytes must be a positive int or None")
        if cursor is not None and offset:
            raise ValidationError("pass either offset or cursor, not both")
        if filters is not None:
            # Audit17 data-L14: a huge filters generator was
            # fully materialised before the 20-filter cap fired
            # (100k items consumed); consume at most cap+1 and
            # refuse typed on absurd shapes.
            if isinstance(filters, (str, bytes, dict)):
                raise ValidationError("filters must be a list")
            try:
                filters = list(islice(
                    iter(filters), MAX_FILTERS + 1))
            except TypeError:
                raise ValidationError(
                    "filters must be a list") from None
            # Audit L2 caps apply to the raw filter list, before
            # identical-filter dedup below: 21 copies of one filter
            # (or 6 copies of a 100-value `in`) are still over cap.
            if len(filters) > MAX_FILTERS:
                raise ValidationError(
                    f"too many filters (max {MAX_FILTERS})")
            raw_params = sum(
                len(f[2]) if isinstance(f, (tuple, list))
                and len(f) == 3 and f[1] == "in"
                and isinstance(f[2], (list, tuple)) else 1
                for f in filters)
            if raw_params > MAX_FILTER_PARAMS:
                raise ValidationError(
                    f"too many filter values (max {MAX_FILTER_PARAMS})")
            # Audit8 data-L2 + Audit9 data-L2: identical
            # contains/search/search_hi filters are AND-idempotent;
            # drop repeats so the column is scanned (and
            # budget-charged) once, not per copy. Audit10 data-L1:
            # same for identical comparison filters now that they
            # charge the budget too (type-tagged key, so a bool
            # and an int that hash alike never dedupe an invalid
            # filter away; unhashable values are left alone for
            # _filter_clause to refuse).
            seen_scan: set = set()
            deduped = []
            for f in filters:
                key = None
                # Audit16 data-L4: an unhashable column/operator
                # (list/dict) crashed dedup with a raw TypeError;
                # only str shapes dedupe, the rest are left for
                # _filter_clause to refuse typed.
                if isinstance(f, (tuple, list)) and len(f) == 3 \
                        and isinstance(f[0], str) \
                        and isinstance(f[1], str):
                    if f[1] in ("contains", "search", "search_hi") \
                            and isinstance(f[2], str):
                        key = (f[0], f[1], f[2])
                    elif f[1] in ("eq", "ne", "gt", "gte", "lt",
                                  "lte", "is_null") and isinstance(
                            f[2], (str, int, float, bool)):
                        key = (f[0], f[1], type(f[2]).__name__, f[2])
                    elif f[1] == "in" and isinstance(
                            f[2], (list, tuple)) and all(
                            isinstance(v, (str, int, float, bool))
                            for v in f[2]):
                        key = (f[0], f[1], tuple(
                            (type(v).__name__, v) for v in f[2]))
                if key is not None:
                    if key in seen_scan:
                        continue
                    seen_scan.add(key)
                deduped.append(f)
            filters = deduped
        with self._read_snapshot() as conn:
            meta = self._load_table(name, conn)
            self._check_rule(meta, actor, "read")
            owner_where, owner_params = self._owner_clause(meta, actor)
            where, params = owner_where, list(owner_params)
            # Audit9 data-L2: clause builders record how much
            # visible text each scan filter will chew through;
            # the aggregate budget is enforced below, before the
            # count/page queries execute any of those scans.
            scan_charges: list = []
            f_where, f_params = self._filter_clause(
                meta, actor, filters, conn, scan_charges)
            where += f_where
            params += f_params
            col_name, direction = self._parse_sort(meta, actor, sort)
            order = f'{_quote(col_name)} {direction}, "id" ASC'
            # Audit10 data-L1: an unindexed sort scans + sorts
            # the whole visible set; charge it to the same
            # aggregate budget (weighted, see SORT_SCAN_DIVISOR).
            # Audit14 data-M1: a DESC sort is never index-ordered
            # either (every index is (col, id) ASC, so ORDER BY
            # col DESC, id ASC needs a temp B-tree over the wide
            # SELECT * rows, however deep the offset/cursor).
            # When ASC would have been exempt, charge the whole
            # visible row width ("weighted_row"), not just the
            # sort column: a narrow sort key over wide other
            # columns still materialises those wide rows in the
            # temp B-tree. A DESC sort that was already charged
            # (unindexed / global timestamp) keeps its existing
            # sort-column charge exactly. Only -id stays exempt:
            # the PK B-tree scanned backwards is id DESC and the
            # id ASC tiebreak is redundant there.
            if sort is not None and not self._scan_exempt(
                    meta, actor, col_name, "sort", direction):
                if direction == "DESC" and self._scan_exempt(
                        meta, actor, col_name, "sort", "ASC"):
                    scan_charges.append(
                        ("weighted_row", SORT_SCAN_DIVISOR))
                else:
                    scan_charges.append(
                        ("weighted", col_name, 1,
                         SORT_SCAN_DIVISOR, True))
            # Audit3 S-1 / Task 140: cap the visible-row set search_hi
            # may work over. Folded-index columns get the higher cap;
            # any fallback folded-scan filter keeps the lower one.
            # Identical search_hi filters were deduped above;
            # distinct terms on one column genuinely fold it
            # once per term, so charge per remaining occurrence.
            hi_cols = [f[0] for f in (filters or [])
                       if isinstance(f, (tuple, list)) and len(f) == 3
                       and f[1] == "search_hi"]
            if hi_cols:
                indexed = all(self._hindi_index_ready(conn, meta, c)
                              for c in hi_cols)
                cap = (MAX_SEARCH_HI_INDEXED_ROWS if indexed
                       else MAX_SEARCH_HI_ROWS)
                visible = conn.execute(
                    f"SELECT COUNT(*) FROM {_quote(name)} "
                    f"WHERE {owner_where}", owner_params).fetchone()[0]
                if visible > cap:
                    raise ValidationError(
                        "search_hi: table bahut badi hai "
                        f"({visible} rows, max {cap}); "
                        "exact search use karo")
                # Task 255: byte budget for the fallback folded scan
                # (see MAX_SEARCH_HI_FALLBACK_BYTES). LENGTH(CAST AS
                # BLOB) is the UTF-8 byte count and reads the stored
                # length, so the probe itself stays cheap even on
                # the pathological shape it refuses. Only rows the
                # owner clause allows are counted -- another owner's
                # big text neither slows nor blocks this actor.
                # Audit8 data-L2: a cheap id equality narrows the
                # rows the fallback can match, so charge only
                # those rows instead of the whole column.
                # Audit10 data-M1: the narrowing is pushed into
                # the fold subquery (_hindi_search_clause), so
                # this charge is what actually gets folded.
                budget_where, budget_params = owner_where, list(
                    owner_params)
                for f in (filters or []):
                    if (isinstance(f, (tuple, list)) and len(f) == 3
                            and f[0] == "id" and f[1] == "eq"):
                        budget_where += ' AND "id" = ?'
                        budget_params.append(f[2])
                fallback_bytes = 0
                for c in hi_cols:
                    if self._hindi_index_ready(conn, meta, c):
                        continue
                    fallback_bytes += conn.execute(
                        f"SELECT COALESCE(SUM(LENGTH(CAST("
                        f"{_quote(c)} AS BLOB))), 0) "
                        f"FROM {_quote(name)} WHERE {budget_where}",
                        budget_params).fetchone()[0]
                if fallback_bytes > MAX_SEARCH_HI_FALLBACK_BYTES:
                    raise ValidationError(
                        "search_hi: is column ka text bahut bada hai "
                        f"({fallback_bytes} bytes, max "
                        f"{MAX_SEARCH_HI_FALLBACK_BYTES}); "
                        "exact search use karo")
            # Audit6 L8: contains/search that cannot use the FTS
            # index (non-searchable or hidden column, or every term
            # shorter than a trigram) instr-scan the visible set.
            # Cap that visible set like search_hi instead of letting
            # a ~1M-row table be scanned at the api rate.
            # Audit9 data-L1: owner-scoped actors never probe the
            # all-owner FTS index (see _substring_clause), so their
            # contains/search always scans their own rows and the
            # same cap applies even on searchable columns -- other
            # owners' rows can neither slow the query into a scan
            # nor be probed through its timing.
            owner_scoped = (not actor.is_admin
                            and bool(meta["owner_only"]))
            scan_cols = []
            for f in (filters or []):
                if not (isinstance(f, (tuple, list)) and len(f) == 3
                        and f[1] in ("contains", "search")
                        and isinstance(f[2], str)):
                    continue
                col = meta["by_name"].get(f[0])
                terms = [f[2]] if f[1] == "contains" else f[2].split()
                if owner_scoped or col is None or not col.searchable \
                        or col.hidden or not self._fts_available \
                        or not any(len(t) >= 3 for t in terms):
                    scan_cols.append(f[0])
            if scan_cols:
                visible = conn.execute(
                    f"SELECT COUNT(*) FROM {_quote(name)} "
                    f"WHERE {owner_where}", owner_params).fetchone()[0]
                if visible > MAX_SUBSTRING_SCAN_ROWS:
                    raise ValidationError(
                        "contains/search: table bahut badi hai "
                        f"({visible} rows, max "
                        f"{MAX_SUBSTRING_SCAN_ROWS}) is column par; "
                        "searchable column ya exact filter use karo")
            # Audit9 data-L2: aggregate scan budget over every
            # contains/search/search_hi filter in this request
            # (see MAX_AGGREGATE_SCAN_BYTES). Enforced here --
            # after the per-path row/byte caps above keep their
            # own refusals, before any scan executes.
            if scan_charges:
                self._check_aggregate_scan_budget(
                    conn, meta, actor, filters, scan_charges,
                    owner_where, owner_params)
            total = None if skip_total else conn.execute(
                f"SELECT COUNT(*) FROM {_quote(name)} WHERE {where}",
                params).fetchone()[0]
            if cursor is None:
                cur = conn.execute(
                    f"SELECT * FROM {_quote(name)} WHERE {where} "
                    f"ORDER BY {order} LIMIT ? OFFSET ?",
                    params + [limit + 1, offset])
            else:
                c_where, c_params = self._cursor_clause(
                    meta, actor, name, col_name, direction, cursor)
                cur = conn.execute(
                    f"SELECT * FROM {_quote(name)} WHERE {where} AND {c_where} "
                    f"ORDER BY {order} LIMIT ?",
                    params + c_params + [limit + 1])
            page: list[dict] = []
            page_bytes = 0
            byte_truncated = False
            has_more = False
            last_sort_value = None
            last_id = None
            for raw in cur:
                if len(page) >= limit:
                    has_more = True
                    break
                row = self._row_to_dict(meta, raw, actor)
                size = ROW_OVERHEAD_BYTES + sum(
                    self._raw_value_bytes(v) for v in row.values())
                if page and max_bytes is not None \
                        and page_bytes + size > max_bytes:
                    # Stop BEFORE materialising more wide rows; this
                    # row starts the next page via next_cursor.
                    byte_truncated = True
                    has_more = True
                    break
                page.append(row)
                page_bytes += size
                last_sort_value = raw[col_name]
                last_id = raw["id"]
            next_cursor = None
            if has_more and page:
                next_cursor = self._encode_cursor(
                    name, col_name, direction, last_sort_value, last_id)
            return {"rows": page,
                    "limit": limit, "offset": offset, "total": total,
                    "next_cursor": next_cursor,
                    "page_bytes": page_bytes,
                    "byte_truncated": byte_truncated}

    def update(self, name: str, row_id: Any, data: dict, actor: Actor,
               *, actor_guard=None) -> dict:
        # Audit19 auth M2: BEGIN IMMEDIATE + actor recheck
        # before meta/permission/quota reads (see _write_txn).
        with self._lock, self._write_txn(actor_guard):
            self._check_open()
            meta = self._load_table(name, self._conn)
            self._check_rule(meta, actor, "write", existing_row=True)
            values = self._validate_payload(meta, data, partial=True)
            self._validate_references(meta, values, actor)
            if not values:
                raise ValidationError("nothing to update")
            rid = self._validate_row_id(row_id)
            where, params = self._write_owner_clause(meta, actor)
            existing = self._conn.execute(
                f"SELECT * FROM {_quote(name)} "
                f'WHERE "id" = ? AND {where}', [rid] + params).fetchone()
            if existing is None:
                raise NotFound("row not found")
            # Audit6 M2: growth past a cap refused; shrinking allowed.
            # Audit7 data-M4: growth caused by a MEMBER editing
            # someone else's shared-table row is charged to that
            # member, never the row owner (victim-quota exhaustion).
            # Admin edits charge the row owner: the admin is the
            # trusted operator acting for the owner. Shrinking
            # credits contributors actor-first (see _credit_charge).
            delta_bytes = sum(
                self._value_bytes(meta["by_name"][k], v)
                - self._value_bytes(meta["by_name"][k], existing[k])
                for k, v in values.items())
            if actor.is_admin or actor.is_anonymous:
                charge_owner = existing["owner_id"]
            else:
                charge_owner = actor.user_id
            # Audit10 data-L2: growth by someone with no charge
            # row on this row yet creates one -- charge its
            # fixed cost to them too (credited back if a later
            # shrink removes their charge row, or on delete).
            contributor_bytes = 0
            if delta_bytes > 0 and self._conn.execute(
                    'SELECT 1 FROM "gb_charge" WHERE "table_name" = ? '
                    'AND "row_id" = ? AND "contributor" = ?',
                    (name, rid, charge_owner)).fetchone() is None:
                contributor_bytes = self._contributor_charge_bytes(
                    charge_owner)
            self._check_quota(charge_owner, name, 0,
                              delta_bytes + contributor_bytes)
            assignments = ", ".join(f"{_quote(n)} = ?" for n in values)
            sql = (f"UPDATE {_quote(name)} SET {assignments}, "
                   f"\"updated_at\" = ? WHERE \"id\" = ? AND {where}")
            try:
                with self._conn:
                    cur = self._conn.execute(
                        sql, list(values.values()) + [_now_iso(), rid] + params)
                    if cur.rowcount and delta_bytes > 0:
                        self._apply_usage(
                            charge_owner, name, 0,
                            delta_bytes + contributor_bytes)
                        self._record_charge(name, rid, charge_owner,
                                            delta_bytes)
                    elif cur.rowcount and delta_bytes < 0:
                        prefer = [actor.user_id, existing["owner_id"]]
                        credited = self._credit_charge(
                            name, rid, -delta_bytes,
                            [w for w in prefer if w])
                        total_credited = sum(n for _w, n in credited)
                        for who, n in credited:
                            self._apply_usage(who, name, 0, -n)
                            # Audit10 data-L2: a contributor whose
                            # charge row this shrink removed also
                            # gets its fixed charge back.
                            if self._conn.execute(
                                    'SELECT 1 FROM "gb_charge" '
                                    'WHERE "table_name" = ? '
                                    'AND "row_id" = ? '
                                    'AND "contributor" = ?',
                                    (name, rid, who)).fetchone() is None:
                                self._apply_usage(
                                    who, name, 0,
                                    -self._contributor_charge_bytes(who))
                        if total_credited < -delta_bytes:
                            # No charge rows (legacy/corrupt): credit
                            # the remainder to the row owner.
                            self._apply_usage(
                                existing["owner_id"], name, 0,
                                delta_bytes + total_credited)
            except sqlite3.IntegrityError:
                raise ConflictError("a unique column value already exists") from None
            if cur.rowcount == 0:
                raise NotFound("row not found")
            # Audit2 M5: never return a row the actor cannot read.
            if not self._can_read(meta, actor):
                return {"id": rid, "owner_id": actor.user_id}
            return self._get_row(self._conn, meta, rid, actor,
                                 bypass_owner=actor.is_admin)

    def force_delete_preview(self, name: str, row_id: Any,
                             actor: Actor) -> dict:
        """Audit4 L8: impact preview for admin force-delete.

        Counts only (no row/owner detail), mutates nothing. Admin
        only, checked before any existence probe like force itself.
        ``references_nullified``/``tables`` mirror exactly what a
        successful force-delete reports; ``required_counts`` mirrors
        the refusal detail; set_null children are counted apart
        (they nullify on any delete, force or not)."""
        with self._lock:
            self._check_open()
            meta = self._load_table(name, self._conn)
            self._check_rule(meta, actor, "write", existing_row=True)
            if not actor.is_admin:
                raise PermissionDenied(
                    "only an admin can force-delete a referenced row")
            rid = self._validate_row_id(row_id)
            where, params = self._write_owner_clause(meta, actor)
            own = self._conn.execute(
                f"SELECT 1 FROM {_quote(name)} "
                f"WHERE \"id\" = ? AND {where}",
                [rid] + params).fetchone()
            if not own:
                raise NotFound("row not found")
            per_table: dict[str, dict] = {}
            for ref_table, ref_col in self._referencing_columns(name):
                try:
                    count = self._conn.execute(
                        f"SELECT COUNT(*) FROM {_quote(ref_table)} "
                        f"WHERE {_quote(ref_col.name)} = ?",
                        (rid,)).fetchone()[0]
                except sqlite3.Error:
                    raise ValidationError(
                        "corrupt table registry") from None
                if not count:
                    continue
                entry = per_table.setdefault(ref_table, {
                    "table": ref_table, "nullable_restrict": 0,
                    "required_restrict": 0, "set_null": 0})
                if ref_col.on_delete == "set_null":
                    entry["set_null"] += count
                elif ref_col.required:
                    entry["required_restrict"] += count
                else:
                    entry["nullable_restrict"] += count
            breakdown = [per_table[t] for t in sorted(per_table)]
            required = {e["table"]: e["required_restrict"]
                        for e in breakdown if e["required_restrict"]}
            nullified = sum(e["nullable_restrict"] for e in breakdown)
            # Audit22 data-L4: preview mirrors the delete child
            # budget, so can_force never promises a force-delete
            # the budget would refuse.
            children_to_nullify = nullified + sum(
                e["set_null"] for e in breakdown)
            over_child_budget = \
                children_to_nullify > MAX_DELETE_CHILDREN
            return {
                "table": name, "id": rid, "force": True,
                "can_force": not required and not over_child_budget,
                "children_to_nullify": children_to_nullify,
                "delete_child_budget": MAX_DELETE_CHILDREN,
                "over_child_budget": over_child_budget,
                "references_nullified": nullified,
                "tables": sorted(e["table"] for e in breakdown
                                 if e["nullable_restrict"]),
                "required_counts": required,
                "set_null_children": sum(e["set_null"]
                                         for e in breakdown),
                "breakdown": breakdown,
            }

    def _visible_child_count(self, ref_table, ref_col_name, rid, actor,
                             total):
        """Audit11 data-L6: children the deleter may actually read.

        Admins and readers of a shared (owner_only=False) table see
        every child; readers of an owner-only table see only their
        own; actors who cannot read the child table see none. The
        delete response must not exact-count other owners' rows.
        """
        if actor.is_admin:
            return total
        try:
            child_meta = self._load_table(ref_table, self._conn)
        except Exception:
            return 0
        if not self._can_read(child_meta, actor):
            return 0
        if not child_meta["owner_only"]:
            return total
        try:
            return self._conn.execute(
                f"SELECT COUNT(*) FROM {_quote(ref_table)} "
                f"WHERE {_quote(ref_col_name)} = ? "
                f"AND \"owner_id\" = ?",
                (rid, actor.user_id)).fetchone()[0]
        except sqlite3.Error:
            return 0

    def delete(self, name: str, row_id: Any, actor: Actor,
               effects_out: list | None = None,
               force: bool = False, actor_guard=None) -> bool:
        """Delete a row, honouring reference on_delete rules.

        Audit3 M10 (restrict oracle/DoS): a member deleting their own
        row is refused generically while ANY restrict reference points
        at it -- including another owner's child, which both oracles
        that a reference exists and can block the delete forever.
        Integrity forbids removing that refusal (the alternative is a
        dangling reference or silently mutating another owner's row),
        so the oracle is minimised instead: the error names no table,
        row, owner or count, and the refusal is audit-logged by the
        caller. The DoS half is closed by ``force``: an ADMIN may
        force-delete, which nullifies nullable restrict references
        (reported via effects_out, action="force_nullified") in the
        same transaction. Required restrict references are never
        nullified or cascade-deleted silently -- force refuses with
        per-table counts (admin-only detail) so the admin can
        reassign or delete those child rows explicitly first.

        Audit22 data-L4: a delete that would nullify more than
        MAX_DELETE_CHILDREN children in total (set_null plus
        force-nullified) is refused with ConflictError before
        any mutation -- the FK update itself, not just the
        updated_at touch, held the writer lock unboundedly.
        The refusal names no referencing table and, for
        non-admins, no exact count (children may be other
        owners' rows in tables the deleter cannot read); it
        states the budget and the way through. Restrict
        behaviour is unchanged and still refused first.
        """
        # Audit17 data-L13: effects_out is appended to only
        # after the delete commits, so a non-list crashed raw
        # after the row (and its set_null effects) were already
        # gone -- caller saw failure for a successful delete.
        # Validate the shape before any mutation.
        if effects_out is not None \
                and not isinstance(effects_out, list):
            raise ValidationError("effects_out must be a list or None")
        if not isinstance(force, bool):
            raise ValidationError("force must be a bool")
        # Audit19 auth M2: BEGIN IMMEDIATE + actor recheck
        # before meta/permission/quota reads (see _write_txn).
        with self._lock, self._write_txn(actor_guard):
            self._check_open()
            meta = self._load_table(name, self._conn)
            self._check_rule(meta, actor, "write", existing_row=True)
            if force and not actor.is_admin:
                # Checked before any row/reference probe so a member
                # learns nothing about existence from the refusal.
                raise PermissionDenied(
                    "only an admin can force-delete a referenced row")
            rid = self._validate_row_id(row_id)
            where, params = self._write_owner_clause(meta, actor)
            force_groups = []
            if force:
                own = self._conn.execute(
                    f"SELECT 1 FROM {_quote(name)} "
                    f"WHERE \"id\" = ? AND {where}",
                    [rid] + params).fetchone()
                if not own:
                    raise NotFound("row not found")
                required_counts: dict[str, int] = {}
                for ref_table, ref_col in self._referencing_columns(name):
                    if ref_col.on_delete != "restrict":
                        continue
                    try:
                        total = self._conn.execute(
                            f"SELECT COUNT(*) FROM {_quote(ref_table)} "
                            f"WHERE {_quote(ref_col.name)} = ?",
                            (rid,)).fetchone()[0]
                        kids = self._conn.execute(
                            f"SELECT \"id\", \"owner_id\" FROM "
                            f"{_quote(ref_table)} "
                            f"WHERE {_quote(ref_col.name)} = ? LIMIT ?",
                            (rid, EFFECTS_SAMPLE_PER_GROUP)).fetchall()
                    except sqlite3.Error:
                        raise ValidationError(
                            "corrupt table registry") from None
                    if total and ref_col.required:
                        required_counts[ref_table] = \
                            required_counts.get(ref_table, 0) + total
                    if total:
                        force_groups.append({
                            "table": ref_table, "column": ref_col.name,
                            "action": "force_nullified", "count": total,
                            "visible_count": self._visible_child_count(
                                ref_table, ref_col.name, rid, actor,
                                total),
                            "sample": [(k["id"], k["owner_id"])
                                       for k in kids]})
                if required_counts:
                    detail = ", ".join(
                        f"{t}: {n}" for t, n in
                        sorted(required_counts.items()))
                    raise ConflictError(
                        "force delete refused: required references "
                        f"still point here ({detail}); reassign or "
                        "delete those rows first")
            # Task 110 restrict: refuse while any restrict reference
            # points here. Generic message: no referencing table, row
            # or owner is revealed to the deleter.
            for ref_table, ref_col in ([] if force else
                                       self._referencing_columns(name)):
                if ref_col.on_delete != "restrict":
                    continue
                try:
                    hit = self._conn.execute(
                        f"SELECT 1 FROM {_quote(ref_table)} "
                        f"WHERE {_quote(ref_col.name)} = ? LIMIT 1",
                        (rid,)).fetchone()
                except sqlite3.Error:
                    # Audit3 R-4: registry names a physical table
                    # that is gone (restored/tampered DB). Generic
                    # error, never a raw sqlite 500 shape.
                    raise ValidationError(
                        "corrupt table registry") from None
                if hit:
                    # Only refuse if the row itself is deletable by
                    # this actor; otherwise NotFound below must win
                    # so existence of others' rows stays hidden.
                    own = self._conn.execute(
                        f"SELECT 1 FROM {_quote(name)} "
                        f"WHERE \"id\" = ? AND {where}",
                        [rid] + params).fetchone()
                    if own:
                        raise ConflictError(
                            "row is still referenced by other rows; "
                            "remove those references first")
                    break
            # Audit3 R-3: collect set_null children BEFORE delete so
            # the caller can publish/audit their change; FK alone
            # mutated other owners' rows silently.
            set_null_groups = []
            for ref_table, ref_col in self._referencing_columns(name):
                if ref_col.on_delete != "set_null":
                    continue
                try:
                    total = self._conn.execute(
                        f"SELECT COUNT(*) FROM {_quote(ref_table)} "
                        f"WHERE {_quote(ref_col.name)} = ?",
                        (rid,)).fetchone()[0]
                    kids = self._conn.execute(
                        f"SELECT \"id\", \"owner_id\" FROM "
                        f"{_quote(ref_table)} "
                        f"WHERE {_quote(ref_col.name)} = ? LIMIT ?",
                        (rid, EFFECTS_SAMPLE_PER_GROUP)).fetchall()
                except sqlite3.Error:
                    total, kids = 0, []
                if total:
                    set_null_groups.append({
                        "table": ref_table, "column": ref_col.name,
                        "action": "set_null", "count": total,
                        "visible_count": self._visible_child_count(
                            ref_table, ref_col.name, rid, actor, total),
                        "sample": [(k["id"], k["owner_id"])
                                   for k in kids]})
            # Audit22 data-L4: count before mutating, inside the
            # write transaction. Only an actor who could delete
            # this row learns the budget refusal -- a non-owner
            # still gets NotFound, exactly as a childless
            # non-owner delete does, so the refusal is not an
            # existence/count oracle for other owners' rows.
            total_children = sum(g["count"] for g in force_groups) \
                + sum(g["count"] for g in set_null_groups)
            if total_children > MAX_DELETE_CHILDREN:
                own = self._conn.execute(
                    f"SELECT 1 FROM {_quote(name)} "
                    f"WHERE \"id\" = ? AND {where}",
                    [rid] + params).fetchone()
                if not own:
                    raise NotFound("row not found")
                detail = (f" ({total_children} linked rows)"
                          if actor.is_admin else "")
                raise ConflictError(
                    "row has too many linked rows to delete at "
                    f"once (limit {MAX_DELETE_CHILDREN:,}){detail}; "
                    "remove or reassign some linked rows first, "
                    "then delete")
            doomed = self._conn.execute(
                f"SELECT * FROM {_quote(name)} "
                f'WHERE "id" = ? AND {where}', [rid] + params).fetchone()
            try:
                with self._conn:
                    # Audit9 data-M2: a reference charges the same
                    # set or NULL, so nullifying it is delta-0 and
                    # credits nothing -- any credit here would
                    # drift usage below the recomputed row bytes.
                    # Audit4 M2: one bulk UPDATE per referencing
                    # column, however many children point here.
                    # Audit10 data-L4: the updated_at touch is
                    # budgeted across groups -- past
                    # MAX_UPDATED_AT_TOUCH_CHILDREN children in
                    # one delete it is skipped for the remaining
                    # groups (FK set-null / force nullify and the
                    # effects summary still happen; those
                    # children's updated_at stays stale instead of
                    # stalling every writer behind a bulk touch).
                    touch_budget = MAX_UPDATED_AT_TOUCH_CHILDREN
                    for group in force_groups:
                        touch = group["count"] <= touch_budget
                        if touch:
                            touch_budget -= group["count"]
                            self._conn.execute(
                                f"UPDATE {_quote(group['table'])} SET "
                                f"{_quote(group['column'])} = NULL, "
                                f"\"updated_at\" = ? "
                                f"WHERE {_quote(group['column'])} = ?",
                                (_now_iso(), rid))
                        else:
                            self._conn.execute(
                                f"UPDATE {_quote(group['table'])} SET "
                                f"{_quote(group['column'])} = NULL "
                                f"WHERE {_quote(group['column'])} = ?",
                                (rid,))
                    for group in set_null_groups:
                        if group["count"] > touch_budget:
                            continue  # FK set-null still fires
                        touch_budget -= group["count"]
                        # Touch updated_at in bulk before the FK
                        # set_null fires on parent delete.
                        self._conn.execute(
                            f"UPDATE {_quote(group['table'])} SET "
                            f"\"updated_at\" = ? "
                            f"WHERE {_quote(group['column'])} = ?",
                            (_now_iso(), rid))
                    cur = self._conn.execute(
                        f"DELETE FROM {_quote(name)} WHERE \"id\" = ? AND {where}",
                        [rid] + params)
                    if not cur.rowcount:
                        # Roll back any force-nullify above: never
                        # mutate children for a row not deleted.
                        raise NotFound("row not found")
                    if doomed is not None:  # Audit6 M2: free quota
                        # Audit7 data-M4: credit whoever paid for the
                        # row (owner + any member who grew it), so
                        # cross-owner charges never leak. A split
                        # that does not sum to the row's bytes falls
                        # back to crediting the owner in full.
                        doomed_bytes = self._row_bytes(
                            meta, {c.name: doomed[c.name]
                                   for c in meta["columns"]},
                            doomed["owner_id"])
                        split = self._conn.execute(
                            'SELECT "contributor", "bytes" FROM '
                            '"gb_charge" WHERE "table_name" = ? '
                            'AND "row_id" = ?', (name, rid)).fetchall()
                        self._conn.execute(
                            'DELETE FROM "gb_charge" WHERE '
                            '"table_name" = ? AND "row_id" = ?',
                            (name, rid))
                        if split and sum(r[1] for r in split) == doomed_bytes:
                            for who, size in split:
                                # Audit10 data-L2: credit the
                                # charge row's fixed cost too.
                                self._apply_usage(
                                    who, name, 0,
                                    -size
                                    - self._contributor_charge_bytes(who))
                            self._apply_usage(doomed["owner_id"], name,
                                              -1, 0)
                        else:
                            # Corrupt/missing split: free the row
                            # bytes plus one fixed charge per
                            # charge row that existed (at least
                            # the owner's). Audit23 data-L3: the
                            # hidden slice still credits the
                            # sentinel, not the owner, so even a
                            # legacy row's delete cannot move the
                            # owner's usage by the hidden length.
                            hidden = self._hidden_bytes(
                                meta, {c.name: doomed[c.name]
                                       for c in meta["columns"]})
                            self._apply_usage(
                                doomed["owner_id"], name, -1,
                                -(doomed_bytes - hidden))
                            if hidden:
                                self._apply_usage(
                                    HIDDEN_CHARGE_OWNER, name, 0,
                                    -hidden)
                            # Fixed charge-row costs credit back
                            # to whoever's charge row existed.
                            for who in {r[0] for r in split} or {
                                    doomed["owner_id"]}:
                                self._apply_usage(
                                    who, name, 0,
                                    -self._contributor_charge_bytes(
                                        who))
            except sqlite3.IntegrityError:
                raise ConflictError(
                    "row is still referenced by other rows; "
                    "remove those references first") from None
            except sqlite3.Error:
                raise ValidationError(
                    "corrupt table registry") from None
            if cur.rowcount == 0:
                raise NotFound("row not found")
            if effects_out is not None:
                # Exact counts, bounded entries (Audit4 M2): sample
                # children individually (count=1 each), the rest as
                # one summary entry per group.
                for group in set_null_groups + force_groups:
                    # Audit11 data-L6: split the group's visible
                    # count across sample/summary so callers can
                    # report only what the deleter may read; exact
                    # "count" stays for audit/admin paths.
                    visible_left = group.get("visible_count",
                                             group["count"])
                    for kid, owner in group["sample"]:
                        # Attribute visibility to the right sample
                        # rows: all-visible groups, own-only groups
                        # and unreadable groups are distinguishable
                        # from visible_count vs count + owner.
                        if group.get("visible_count", group["count"]) \
                                >= group["count"]:
                            vis = 1
                        elif visible_left > 0 and \
                                owner == actor.user_id:
                            vis = 1
                        else:
                            vis = 0
                        visible_left -= vis
                        effects_out.append({
                            "table": group["table"],
                            "column": group["column"], "row_id": kid,
                            "owner_id": owner,
                            "action": group["action"], "count": 1,
                            "visible_count": vis})
                    rest = group["count"] - len(group["sample"])
                    if rest > 0:
                        effects_out.append({
                            "table": group["table"],
                            "column": group["column"], "row_id": None,
                            "owner_id": None,
                            "action": group["action"], "count": rest,
                            "visible_count": visible_left,
                            "truncated": True})
            return True

    # -- internals ----------------------------------------------------------

    @staticmethod
    def _require_admin(actor: Actor, action: str) -> None:
        if not isinstance(actor, Actor) or not actor.is_admin:
            raise PermissionDenied(f"only an admin can {action}")

    @staticmethod
    def _default_json(col: Column) -> Optional[str]:
        """Registry form of a column default (Audit10 data-L5).

        Serialise the COERCED default, not the raw object: a
        datetime default object passed _coerce validation and
        then crashed create_table with a raw TypeError from
        json.dumps. Coercion also normalises real/datetime
        defaults to their stored form. Two types need care so
        the stored form round-trips through _load_table +
        _coerce on insert: a json default's coerced form IS
        JSON text (store it as-is, loads back to the value),
        and a bool default's coerced 0/1 must go back to a JSON
        bool (_coerce bool refuses ints)."""
        if col.default is None:
            return None
        coerced = _coerce(col.type, col.default, col.name)
        if col.type == "json":
            return coerced
        if col.type == "bool":
            coerced = bool(coerced)
        return json.dumps(coerced, allow_nan=False)

    def _normalise_column(self, raw: Column | dict) -> Column:
        if isinstance(raw, dict):
            try:
                col = Column(**raw)
            except TypeError as exc:
                raise ValidationError(
                    "bad column definition: "
                    + _short_echo(str(exc))) from None
        elif isinstance(raw, Column):
            col = raw
        else:
            raise ValidationError("columns must be Column objects or dicts")
        _validate_identifier(col.name, "column")
        if col.name in SYSTEM_COLUMNS:
            raise ValidationError(f"column name {col.name!r} is reserved")
        if not isinstance(col.type, str) or col.type not in COLUMN_TYPES:
            raise ValidationError(
                f"column {col.name!r}: type must be one of {sorted(COLUMN_TYPES)}")
        if col.indexed is not None and not isinstance(col.indexed, bool):
            raise ValidationError(f"column {col.name!r}: indexed must be bool")
        if col.searchable is not None and not isinstance(col.searchable, bool):
            raise ValidationError(
                f"column {col.name!r}: searchable must be bool")
        if col.searchable and (col.type != "text" or col.hidden):
            # Hidden text stays out of the FTS index entirely, so search
            # can never become an oracle for values members cannot see.
            raise ValidationError(
                f"column {col.name!r}: only text, non-hidden columns "
                "can be searchable")
        if not isinstance(col.on_delete, str) \
                or col.on_delete not in ON_DELETE_RULES:
            raise ValidationError(
                f"column {col.name!r}: on_delete must be one of "
                f"{ON_DELETE_RULES}")
        if col.type == "reference":
            if not col.references:
                raise ValidationError(
                    f"column {col.name!r}: reference columns need "
                    "'references' naming the target table")
            _validate_identifier(col.references, "table")
            if col.references in RESERVED_TABLE_NAMES:
                raise ValidationError(
                    f"column {col.name!r}: cannot reference a "
                    "reserved table")
            if col.searchable:
                raise ValidationError(
                    f"column {col.name!r}: reference columns cannot "
                    "be searchable")
            if col.on_delete == "set_null" and col.required:
                raise ValidationError(
                    f"column {col.name!r}: on_delete=set_null needs "
                    "a non-required column")
        elif col.references is not None:
            raise ValidationError(
                f"column {col.name!r}: 'references' is only for "
                "reference columns")
        for flag in ("required", "unique", "writable", "hidden"):
            if not isinstance(getattr(col, flag), bool):
                raise ValidationError(f"column {col.name!r}: {flag} must be bool")
        if col.default is not None:
            _coerce(col.type, col.default, col.name)  # validate default early
        if col.required and col.default is None and (not col.writable
                                                     or col.hidden):
            raise ValidationError(
                f"column {col.name!r} is required but clients cannot set it "
                "and it has no default -- inserts would be impossible")
        return col

    def _load_table(self, name: str, conn: sqlite3.Connection) -> dict:
        """Load + re-validate registry metadata (defence in depth: even a
        tampered registry cannot smuggle a bad identifier into SQL)."""
        _validate_identifier(name, "table")
        row = conn.execute(
            'SELECT * FROM "gb_tables" WHERE "name" = ?', (name,)).fetchone()
        if row is None:
            raise NotFound(f"table {name!r} not found")
        if row["read_rule"] not in RULES or row["write_rule"] not in RULES:
            raise ValidationError("corrupt table registry")
        # Audit17 data-L12: owner_only was int()-coerced, so a
        # poisoned 0.5 silently loaded as owner-filter OFF and
        # 'abc' raised a raw ValueError (bricking startup via
        # the migrations). Registry flags are exactly 0/1.
        if row["owner_only"] not in (0, 1) \
                or not isinstance(row["owner_only"], int):
            raise ValidationError("corrupt table registry")
        col_rows = conn.execute(
            'SELECT * FROM "gb_columns" WHERE "table_name" = ? '
            'ORDER BY "position"', (name,)).fetchall()
        columns = []
        for r in col_rows:
            _validate_identifier(r["name"], "column")
            if r["type"] not in COLUMN_TYPES or r["name"] in SYSTEM_COLUMNS:
                raise ValidationError("corrupt table registry")
            for flag in ("required", "unique_flag", "writable",
                         "hidden", "indexed", "searchable"):
                if flag in r.keys() and (
                        r[flag] not in (0, 1)
                        or not isinstance(r[flag], int)):
                    raise ValidationError(
                        "corrupt table registry")
            # Audit16 data-L8: a poisoned default_json raised
            # raw JSONDecodeError/ValueError on every load,
            # unlike the other corrupt-registry shapes here.
            try:
                default = (None if r["default_json"] is None
                           else _strict_json_loads(
                               r["default_json"]))
            except (ValueError, RecursionError):
                raise ValidationError(
                    "corrupt table registry") from None
            columns.append(Column(
                name=r["name"], type=r["type"], required=bool(r["required"]),
                unique=bool(r["unique_flag"]), writable=bool(r["writable"]),
                hidden=bool(r["hidden"]),
                default=default,
                indexed=bool(r["indexed"])
                if "indexed" in r.keys() else None,
                searchable=bool(r["searchable"])
                if "searchable" in r.keys() else None,
                references=(r["references_table"]
                            if "references_table" in r.keys() else None),
                on_delete=(r["on_delete"]
                           if "on_delete" in r.keys() else "restrict")))
            _c = columns[-1]
            # Audit3 R-4: validate the whole relation shape on load,
            # not just identifier spelling. A reserved target, a
            # references_table on a non-reference column, or a bad
            # on_delete is corrupt registry -- generic error, no
            # names, and a 4xx shape instead of a raw 500. Target
            # EXISTENCE is not required here (describe_table warns,
            # reference_options/insert fail generically), so a
            # restored DB stays inspectable instead of unopenable.
            if _c.on_delete not in ON_DELETE_RULES:
                raise ValidationError("corrupt table registry")
            if _c.type == "reference":
                if not _c.references:
                    raise ValidationError("corrupt table registry")
                _validate_identifier(_c.references, "table")
                if _c.references in RESERVED_TABLE_NAMES \
                        or _c.references.startswith(RESERVED_PREFIX):
                    raise ValidationError("corrupt table registry")
            elif _c.references is not None:
                raise ValidationError("corrupt table registry")
        return {"name": name, "read_rule": row["read_rule"],
                "write_rule": row["write_rule"],
                "owner_only": int(row["owner_only"]), "columns": columns,
                "by_name": {c.name: c for c in columns}}

    def _check_rule(self, meta: dict, actor: Actor, kind: str, *,
                    existing_row: bool = False) -> None:
        if not isinstance(actor, Actor):
            raise PermissionDenied("a valid actor is required")
        if actor.is_admin:
            return
        rule = meta["read_rule"] if kind == "read" else meta["write_rule"]
        # Audit17 data-L12: any rule other than admin/member
        # used to fall through as public, so a poisoned
        # read_rule='bogus' leaked the table name in
        # list_tables. Unknown rules fail closed.
        if rule not in RULES:
            raise PermissionDenied("this table is private")
        if rule == "admin":
            raise PermissionDenied("this table is private")
        if rule == "member" and actor.is_anonymous:
            raise PermissionDenied("login required for this table")
        # rule == "public" reaches here for anyone, subject to owner rules:
        if meta["owner_only"] and actor.is_anonymous:
            raise PermissionDenied("login required for this table")
        if existing_row and actor.is_anonymous:
            raise PermissionDenied("anonymous actors cannot modify existing rows")

    def _owner_clause(self, meta: dict, actor: Actor) -> tuple[str, list]:
        """The owner filter, built here so no caller can forget it."""
        if actor.is_admin or not meta["owner_only"]:
            return "1 = 1", []
        # _check_rule has already refused anonymous actors in this branch.
        return '"owner_id" = ?', [actor.user_id]

    def _can_read(self, meta: dict, actor: Actor) -> bool:
        try:
            self._check_rule(meta, actor, "read")
        except PermissionDenied:
            return False
        return True

    def _write_owner_clause(self, meta: dict,
                            actor: Actor) -> tuple[str, list]:
        """Owner filter for update/delete of EXISTING rows (Audit2 M5).

        Shared-table editing (owner_only=False) is only honoured for
        actors who can also READ the table. A write-only actor
        (read rule stricter than write rule) is confined to their own
        rows even when owner_only=False, so a drop-box table can
        never be used to update/delete -- or, via the return value,
        read -- another owner's row. Anonymous actors are already
        refused existing-row writes by _check_rule.
        """
        if actor.is_admin:
            return "1 = 1", []
        if not meta["owner_only"] and self._can_read(meta, actor):
            return "1 = 1", []
        return '"owner_id" = ?', [actor.user_id]

    def _referencing_columns(self, target: str):
        """(table, Column) pairs whose reference points at target."""
        out = []
        rows = self._conn.execute(
            'SELECT "table_name", "name", "on_delete", "required" '
            'FROM "gb_columns" '
            'WHERE "type" = ? AND "references_table" = ?',
            ("reference", target)).fetchall()
        for r in rows:
            # Audit3 R-4: registry rows are re-validated before any
            # identifier reaches SQL; poisoned shapes are a generic
            # corrupt-registry error, never raw sqlite text.
            try:
                _validate_identifier(r["table_name"], "table")
                _validate_identifier(r["name"], "column")
            except ValidationError:
                raise ValidationError(
                    "corrupt table registry") from None
            if r["on_delete"] not in ON_DELETE_RULES \
                    or r["table_name"] in RESERVED_TABLE_NAMES \
                    or r["table_name"].startswith(RESERVED_PREFIX):
                raise ValidationError("corrupt table registry")
            out.append((r["table_name"], Column(
                name=r["name"], type="reference", references=target,
                required=bool(r["required"]),
                on_delete=r["on_delete"])))
        return out

    def _validate_references(self, meta: dict, values: dict,
                             actor: Actor,
                             cache: Optional[dict] = None) -> None:
        """Task 110: a reference may only point at a row the actor can
        actually read in the target table (admin: any row; owner-only
        target: own rows; shared readable target: visible rows).
        Missing, hidden-by-permission and other-owner rows all give
        the SAME error, so ids cannot be probed for existence.

        Audit11 data-M3: ``cache`` (one dict per insert/update,
        shared across an insert_many batch) memoises target-table
        meta and per-(column, target_id) verdicts. Re-loading the
        registry and re-probing existence for every cell held the
        writer lock ~2.7 s for 2,000 rows x 8 references to the
        same target (~13 s at the 10k-row import cap). The cache
        is sound under the writer lock: schema and target rows
        cannot change or vanish mid-batch; insert_many clears
        cached misses at each flush so a row landed earlier in
        the batch can be referenced by later rows."""
        if cache is None:
            cache = {}
        for col in meta["columns"]:
            if col.type != "reference" or col.name not in values:
                continue
            target_id = values[col.name]
            if target_id is None:
                continue
            ok_key = ("ok", col.name, target_id)
            if ok_key in cache:
                ok = cache[ok_key]
            else:
                ok = False
                meta_key = ("meta", col.references)
                if meta_key not in cache:
                    try:
                        cache[meta_key] = self._load_table(
                            col.references, self._conn)
                    except (NotFound, GharBaseError, sqlite3.Error):
                        cache[meta_key] = None
                tmeta = cache[meta_key]
                try:
                    if tmeta is not None \
                            and self._can_read(tmeta, actor):
                        where, params = self._owner_clause(
                            tmeta, actor)
                        ok = self._conn.execute(
                            f"SELECT 1 FROM {_quote(col.references)} "
                            f'WHERE "id" = ? AND {where}',
                            [target_id] + params).fetchone() \
                            is not None
                except (NotFound, GharBaseError, sqlite3.Error):
                    # Missing physical table / corrupt registry:
                    # same generic unavailable error as a missing
                    # or other-owner row (Audit3 R-4).
                    ok = False
                cache[ok_key] = ok
            if not ok:
                raise ValidationError(
                    f"column {col.name!r} references a row that is "
                    "not available to you")

    def reference_integrity_report(self, actor: Actor) -> dict:
        """Admin-only dangling-reference report (Audit3 R-4).

        Run after a restore (or whenever the registry may have been
        tampered with): every reference column is checked for child
        rows whose target id no longer exists, and for registry
        shapes that cannot be checked at all (missing/reserved
        target, missing physical table). Dangling rows are REPORTED
        (counts + up to 20 child ids per column), never silently
        followed or deleted. Admin-only because it names tables and
        row ids across owners."""
        self._require_admin(actor, "run the reference-integrity report")
        # Read snapshot: the scan must not hold the writer lock.
        with self._read_snapshot() as conn:
            problems: list[dict] = []
            dangling: list[dict] = []
            checked = 0
            rows = conn.execute(
                'SELECT "table_name", "name", "references_table", '
                '"on_delete" FROM "gb_columns" '
                'WHERE "type" = ? ORDER BY "table_name", "name"',
                ("reference",)).fetchall()
            known = {r[0] for r in conn.execute(
                'SELECT "name" FROM "gb_tables"')}
            for r in rows:
                table, column = r["table_name"], r["name"]
                target = r["references_table"]
                entry = {"table": table, "column": column,
                         "references": target}
                try:
                    _validate_identifier(table, "table")
                    _validate_identifier(column, "column")
                    _validate_identifier(target, "table")
                except ValidationError:
                    problems.append({**entry,
                                     "problem": "bad_identifier"})
                    continue
                if target in RESERVED_TABLE_NAMES \
                        or target.startswith(RESERVED_PREFIX) \
                        or table in RESERVED_TABLE_NAMES \
                        or table.startswith(RESERVED_PREFIX):
                    problems.append({**entry,
                                     "problem": "reserved_table"})
                    continue
                if r["on_delete"] not in ON_DELETE_RULES:
                    problems.append({**entry,
                                     "problem": "bad_on_delete"})
                    continue
                if table not in known:
                    problems.append({**entry,
                                     "problem": "source_table_missing"})
                    continue
                if target not in known:
                    problems.append({**entry,
                                     "problem": "target_table_missing"})
                    continue
                try:
                    hits = conn.execute(
                        f"SELECT c.\"id\", c.{_quote(column)} "
                        f"FROM {_quote(table)} c "
                        f"LEFT JOIN {_quote(target)} t "
                        f"ON t.\"id\" = c.{_quote(column)} "
                        f"WHERE c.{_quote(column)} IS NOT NULL "
                        f"AND t.\"id\" IS NULL ORDER BY c.\"id\" "
                        f"LIMIT 21").fetchall()
                    total = conn.execute(
                        f"SELECT COUNT(*) FROM {_quote(table)} c "
                        f"LEFT JOIN {_quote(target)} t "
                        f"ON t.\"id\" = c.{_quote(column)} "
                        f"WHERE c.{_quote(column)} IS NOT NULL "
                        f"AND t.\"id\" IS NULL").fetchone()[0]
                except sqlite3.Error:
                    problems.append({**entry,
                                     "problem": "physical_table_missing"})
                    continue
                checked += 1
                if total:
                    dangling.append({**entry, "dangling_count": total,
                                     "child_ids": [h[0] for h in hits[:20]],
                                     "truncated": total > 20})
            return {"checked_columns": checked,
                    "dangling": dangling, "problems": problems,
                    "ok": not dangling and not problems}

    def reference_options(self, name: str, column: str, actor: Actor,
                          limit: int = 100, query: str | None = None,
                          selected: int | None = None) -> dict:
        """Rows the actor may pick for a reference column: id + label
        (first non-hidden text column, else id). Only rows visible
        under the target table's read/owner rules are returned, so
        the picker can never leak other owners' or hidden data.
        Task 116: ``query`` searches only that visible label/id set
        (literal substring, wildcards are not special); ``selected``
        pins the current value first only if it is visible too."""
        # Audit17 data-L14: an unhashable column (list/dict)
        # crashed by_name.get raw; HTTP always sends text.
        if not isinstance(column, str):
            raise ValidationError("column must be text")
        if isinstance(limit, bool) or not isinstance(limit, int) \
                or limit < 1:
            raise ValidationError("limit must be a positive integer")
        limit = min(limit, 500)
        if query is not None and not isinstance(query, str):
            raise ValidationError("query must be text")
        query = unicodedata.normalize(
            "NFC", (query or "").strip())  # Audit13 data-L6
        if len(query) > 200:
            raise ValidationError("query is too long")
        if selected is not None and (isinstance(selected, bool)
                                     or not isinstance(selected, int)
                                     or selected < 1
                                     or selected > MAX_ROW_ID):
            raise ValidationError("selected must be a positive integer")
        if query and _SURROGATE_RE.search(query):
            raise ValidationError("query has invalid characters")
        with self._read_snapshot() as conn:
            meta = self._load_table(name, conn)
            self._check_rule(meta, actor, "read")
            col = meta["by_name"].get(column)
            if col is None or col.type != "reference" \
                    or (col.hidden and not actor.is_admin):
                raise NotFound("reference column not found")
            try:
                tmeta = self._load_table(col.references, conn)
            except (NotFound, ValidationError):
                # Audit3 R-4: never leak the registry target name
                # ("table 'ghost_table' not found") to a member;
                # same generic shape as a bad column.
                raise NotFound("reference column not found") from None
            self._check_rule(tmeta, actor, "read")
            label_col = next(
                (c.name for c in tmeta["columns"]
                 if c.type == "text" and not c.hidden), None)
            where, params = self._owner_clause(tmeta, actor)
            # Audit4 L6: labels capped (200 chars + ellipsis) in SQL,
            # so limit=500 x 10k labels cannot build a ~5MB response.
            # The full value stays in the row API.
            select = '"id"' + (
                f", substr(CAST({_quote(label_col)} AS TEXT), 1, 201)"
                f" AS {_quote(label_col)}" if label_col else "")

            def option_of(r):
                if label_col and r[label_col] is not None:
                    label = str(r[label_col])
                    if len(label) > 200:
                        label = label[:200] + "…"
                else:
                    label = f"#{r['id']}"
                return {"id": r["id"], "label": label}

            search_where, search_params = where, list(params)
            if query:
                # Audit6 L8: picker q instr()-scans the whole visible
                # target set; cap it like other substring scans.
                # Audit11 data-M2: the row cap alone left wide
                # labels uncharged (10k rows x 9.9k chars ~2.5 s
                # at 120/min) -- charge the visible label (+id)
                # bytes at the same substring weight against the
                # same aggregate budget as contains/search.
                # Only owner-visible rows are counted, so another
                # owner's text neither slows nor blocks the picker.
                label_bytes = (
                    f"COALESCE(SUM(LENGTH(CAST({_quote(label_col)} "
                    "AS BLOB))), 0)" if label_col else "0")
                visible, scan_bytes = conn.execute(
                    f"SELECT COUNT(*), {label_bytes} + COALESCE("
                    'SUM(LENGTH(CAST("id" AS BLOB))), 0) '
                    f"FROM {_quote(col.references)} "
                    f"WHERE {where}", params).fetchone()
                if visible > MAX_SUBSTRING_SCAN_ROWS:
                    raise ValidationError(
                        "reference search: table bahut badi hai "
                        f"({visible} rows, max "
                        f"{MAX_SUBSTRING_SCAN_ROWS}); "
                        "bina search ke list se chuno")
                # Audit12 data-M2: per-row term, as in the
                # aggregate budget (many small labels).
                # Audit13 data-M4: needle-length factor, as in
                # the aggregate budget (picker q is the same
                # instr shape; query is capped at 200 chars).
                charge = ((scan_bytes * SUBSTRING_SCAN_WEIGHT
                           + visible * SUBSTRING_ROW_BYTES)
                          * _needle_scan_factor(query))
                if charge > MAX_AGGREGATE_SCAN_BYTES:
                    raise ValidationError(
                        "reference search: label text bahut bada "
                        f"hai ({charge} scan bytes, max "
                        f"{MAX_AGGREGATE_SCAN_BYTES}); "
                        "bina search ke list se chuno")
                # instr() = literal substring: % and _ typed by the
                # user can never widen the search. Hidden columns are
                # never searched; only the visible label and the id.
                if label_col:
                    search_where += (
                        f" AND (instr(lower(CAST({_quote(label_col)} "
                        'AS TEXT)), lower(?)) > 0 OR instr(CAST("id" '
                        "AS TEXT), ?) > 0)")
                    search_params += [query, query]
                else:
                    search_where += (
                        ' AND instr(CAST("id" AS TEXT), ?) > 0')
                    search_params += [query]
            try:
                rows = conn.execute(
                    f"SELECT {select} FROM {_quote(col.references)} "
                    f'WHERE {search_where} ORDER BY "id" LIMIT ?',
                    search_params + [limit + 1]).fetchall()
            except sqlite3.Error:
                raise NotFound("reference column not found") from None
            options = [option_of(r) for r in rows[:limit]]
            if selected is not None and all(
                    o["id"] != selected for o in options):
                # Pin the editing row's current value (with its label)
                # only when this actor may see that row; another
                # owner's id is silently absent, never confirmed.
                pin = conn.execute(
                    f"SELECT {select} FROM {_quote(col.references)} "
                    f'WHERE {where} AND "id" = ?',
                    params + [selected]).fetchone()
                if pin is not None:
                    options.insert(0, option_of(pin))
                    # Audit13 data-L13: the pin lives INSIDE the
                    # requested limit, not ahead of a full page.
                    if len(options) > limit:
                        del options[limit:]
                        rows = rows + [pin]  # truncated stays honest
            return {"table": name, "column": column,
                    "references": col.references, "options": options,
                    "truncated": len(rows) > limit}

    def _validate_payload(self, meta: dict, data: Any, *,
                          partial: bool) -> dict:
        if not isinstance(data, dict):
            raise ValidationError("row data must be an object")
        values: dict[str, Any] = {}
        for key, value in data.items():
            col = meta["by_name"].get(key) if isinstance(key, str) else None
            if col is None:
                raise ValidationError(
                    f"unknown or reserved column {_short_echo(key)}")
            if not col.writable or col.hidden:
                raise ValidationError(
                    f"column {_short_echo(key)} is not writable")
            if value is None:
                if col.required:
                    raise ValidationError(
                    f"column {_short_echo(key)} is required")
                values[key] = None
            else:
                values[key] = _coerce(col.type, value, key)
        if not partial:
            for col in meta["columns"]:
                if col.name in values:
                    continue
                if col.default is not None:
                    values[col.name] = _coerce(col.type, col.default, col.name)
                elif col.required:
                    raise ValidationError(f"column {col.name!r} is required")
        return values

    @staticmethod
    def _validate_row_id(row_id: Any) -> int:
        if isinstance(row_id, bool) or not isinstance(row_id, int) \
                or row_id < 1 or row_id > MAX_ROW_ID:
            raise ValidationError("row id must be a positive integer")
        return row_id

    @staticmethod
    def _validate_pagination(limit: Any, offset: Any) -> tuple[int, int]:
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise ValidationError("limit must be an integer")
        if isinstance(offset, bool) or not isinstance(offset, int):
            raise ValidationError("offset must be an integer")
        if limit < 1:
            raise ValidationError("limit must be at least 1")
        if offset < 0 or offset > MAX_OFFSET:
            raise ValidationError(f"offset must be between 0 and {MAX_OFFSET}")
        return min(limit, MAX_LIMIT), offset  # hard cap, clamped server-side

    def _filterable(self, meta: dict, actor: Actor) -> dict[str, str]:
        """column name -> type, for columns this actor may filter/sort by."""
        allowed = {"id": "int", "created_at": "datetime",
                   "updated_at": "datetime"}
        if actor.is_admin:
            allowed["owner_id"] = "text"
        for col in meta["columns"]:
            if col.hidden and not actor.is_admin:
                continue
            allowed[col.name] = col.type
        return allowed

    @staticmethod
    def _scan_exempt(meta: dict, actor: Actor, col_name: str,
                     op: str, direction: str = "ASC") -> bool:
        """Audit10 data-L1: True when a B-tree can seek/order
        this comparison filter or sort, so it does not scan the
        visible set and charges no scan budget. ``ne`` is never
        exempt (no seek for not-equal). System columns: id is
        the PK; owner_id leads its indexes; created_at /
        updated_at are only seekable under the owner clause
        (their indexes are (owner, ts, id)), so a global
        timestamp filter/sort still scans. User columns: indexed
        columns have both (owner, col, id) and (col, id, owner)
        indexes, so every op seeks/orders. Audit12 data-L1: a
        unique-but-not-indexed column's B-tree only seeks point
        lookups (eq/in/is_null); under owner filtering it cannot
        seek a range or order the owner partition (owner index
        scan + temp B-tree sort), so range ops and sorts on it
        charge the scan budget unless it is also indexed.
        Audit14 data-M1: direction matters for sorts. Every
        index above is ASC on (col, id), and the ordering is
        (col dir, id ASC), so a DESC sort cannot ride any of
        them backwards (that yields id DESC within equal keys)
        and SQLite builds a temp B-tree over the wide rows --
        exempting it made deep-offset DESC pages a free full
        sort. DESC sorts therefore charge the budget, except
        -id, where the backwards PK scan is exact. Comparison
        filters seek equally in either direction and ignore
        ``direction``."""
        if op == "ne":
            return False
        if op == "sort" and direction == "DESC":
            return col_name == "id"
        if col_name in ("id", "owner_id"):
            return True
        if col_name in ("created_at", "updated_at"):
            return not actor.is_admin and bool(meta["owner_only"])
        col = meta["by_name"].get(col_name)
        if col is None:
            return False
        if col.indexed:
            return True
        return bool(col.unique and op in ("eq", "in", "is_null"))

    def _check_aggregate_scan_budget(
            self, conn, meta: dict, actor: Actor, filters,
            scan_charges: list, owner_where: str,
            owner_params: list) -> None:
        """Audit9 data-L2: refuse when the request's scan filters
        together would chew more than MAX_AGGREGATE_SCAN_BYTES.

        Charge shapes recorded by the clause builders:
        - ("visible", col, mult): search_hi fallback fold scan
          of the visible column bytes (owner clause +
          id-equality narrowing, the same narrowing the
          search_hi fallback budget honours), plus
          SEARCH_HI_ROW_BYTES per visible row (Audit12
          data-M2: per-row UDF cost is not byte-shaped);
        - ("substring", col, mult): contains/search instr scan
          of the visible column bytes, weighed
          SUBSTRING_SCAN_WEIGHT (Audit11 data-M2: lower() copy
          + count/page double evaluation), plus
          SUBSTRING_ROW_BYTES per visible row per term; mult is
          the sum of per-needle length factors (Audit13
          data-M4, _needles_scan_factor), not a bare term count;
        - ("candidates", col, ids, mult): FTS-narrowed contains/
          search verifies only these candidate rows' bytes,
          weighed the same, plus the per-row term;
        - ("shadow", col, owner_scoped, mult): search_hi verify
          scans the folded shadow partition (own rows only when
          owner-scoped, Audit5 M1), plus SEARCH_HI_ROW_BYTES
          per partition row;
        - ("hi_fts", col, match, mult): search_hi FTS branch
          (large partitions only, Audit20 data-M4) verifies
          matched shadow rows; charged SEARCH_HI_ROW_BYTES per
          GLOBAL match (gb_hi_fts spans every table, probed
          LIMIT-capped) plus the matched share of the
          partition's folded bytes (count probe + average row
          size) and SEARCH_HI_ROW_BYTES per matched row, so
          rare terms stay cheap and common terms cannot
          multiply across 20 filters for free;
        - ("weighted", col, mult, divisor, include_bytes):
          Audit10 data-L1 comparison filter / unindexed sort;
          charged (visible bytes + visible rows x
          SCAN_ROW_BYTES) x mult / divisor (is_null passes
          include_bytes=False: it visits rows without comparing
          values);
        - ("weighted_row", divisor): Audit14 data-M1 DESC sort
          on a column whose ASC sort an index orders; the temp
          B-tree materialises whole SELECT * rows, so charged
          (visible bytes of every column + visible rows x
          SCAN_ROW_BYTES) / divisor, probed in one aggregate
          over the same owner/id-eq-narrowed set.
        Only rows the owner clause allows are ever counted for
        owner-scoped actors, so another owner's text neither
        slows nor blocks this actor (and cannot be probed through
        the refusal threshold)."""
        budget_where, budget_params = owner_where, list(owner_params)
        id_eq = None
        for f in (filters or []):
            if (isinstance(f, (tuple, list)) and len(f) == 3
                    and f[0] == "id" and f[1] == "eq"):
                budget_where += ' AND "id" = ?'
                budget_params.append(f[2])
                id_eq = f[2]
        visible_cache: dict = {}
        shadow_cache: dict = {}
        match_cache: dict = {}

        def visible_stats(col_name: str) -> tuple[int, int]:
            if col_name not in visible_cache:
                row = conn.execute(
                    f"SELECT COALESCE(SUM(LENGTH(CAST("
                    f"{_quote(col_name)} AS BLOB))), 0), COUNT(*) "
                    f"FROM {_quote(meta['name'])} "
                    f"WHERE {budget_where}",
                    budget_params).fetchone()
                visible_cache[col_name] = (row[0], row[1])
            return visible_cache[col_name]

        def visible_bytes(col_name: str) -> int:
            return visible_stats(col_name)[0]

        def shadow_stats(col_name: str, scoped: bool):
            key = (col_name, scoped)
            if key not in shadow_cache:
                sql = (
                    'SELECT COALESCE(SUM(LENGTH(CAST("folded" '
                    'AS BLOB))), 0), COUNT(*) FROM "gb_hi_shadow" '
                    'WHERE "table_name" = ? AND "column_name" = ?')
                params: list = [meta["name"], col_name]
                if scoped:
                    sql += ' AND "owner_id" = ?'
                    params.append(actor.user_id)
                if id_eq is not None:
                    sql += ' AND "row_id" = ?'
                    params.append(id_eq)
                row = conn.execute(sql, params).fetchone()
                shadow_cache[key] = (row[0], row[1])
            return shadow_cache[key]

        charge = 0
        for entry in scan_charges:
            kind = entry[0]
            if kind == "visible":
                _, col_name, mult = entry
                col_bytes, rows = visible_stats(col_name)
                charge += (col_bytes * mult
                           + rows * SEARCH_HI_ROW_BYTES)
            elif kind == "substring":
                _, col_name, mult = entry
                col_bytes, rows = visible_stats(col_name)
                charge += (col_bytes * mult
                           * SUBSTRING_SCAN_WEIGHT
                           + rows * SUBSTRING_ROW_BYTES * mult)
            elif kind == "candidates":
                _, col_name, ids, mult = entry
                if ids:
                    placeholders = ", ".join("?" for _ in ids)
                    cand_bytes = conn.execute(
                        f"SELECT COALESCE(SUM(LENGTH(CAST("
                        f"{_quote(col_name)} AS BLOB))), 0) "
                        f"FROM {_quote(meta['name'])} "
                        f'WHERE "id" IN ({placeholders})',
                        list(ids)).fetchone()[0]
                    charge += (cand_bytes * mult
                               * SUBSTRING_SCAN_WEIGHT
                               + len(ids) * SUBSTRING_ROW_BYTES
                               * mult)
            elif kind == "shadow":
                _, col_name, scoped, mult = entry
                part_bytes, part_rows = shadow_stats(
                    col_name, scoped)
                charge += (part_bytes * mult * SHADOW_SCAN_WEIGHT
                           + part_rows * SEARCH_HI_ROW_BYTES)
            elif kind == "hi_fts":
                _, col_name, match, mult = entry
                # Audit20 data-M4: gb_hi_fts is global, so the
                # MATCH in the count/page queries scans every
                # table's postings, not only this partition's.
                # Charge global matches honestly, probed with a
                # LIMIT cap so the probe itself is bounded: past
                # the cap the charge alone crosses the budget
                # and the request refuses before the partition
                # probe or the real queries repeat the scan.
                # (Small partitions never reach here: they
                # verify on their own shadow rows instead.)
                global_cap = (MAX_AGGREGATE_SCAN_BYTES
                              // SEARCH_HI_ROW_BYTES + 1)
                gkey = ("global", match)
                if gkey not in match_cache:
                    try:
                        match_cache[gkey] = conn.execute(
                            'SELECT COUNT(*) FROM ('
                            'SELECT 1 FROM "gb_hi_fts" f '
                            'WHERE f."gb_hi_fts" MATCH ? '
                            'LIMIT ?)',
                            (match, global_cap)).fetchone()[0]
                    except sqlite3.Error:
                        # Unprobeable index: charge the cap
                        # (fail closed on budget).
                        match_cache[gkey] = global_cap
                charge += (match_cache[gkey]
                           * SEARCH_HI_ROW_BYTES * mult)
                if charge > MAX_AGGREGATE_SCAN_BYTES:
                    raise ValidationError(
                        "search budget khatam: in filters ka kul "
                        f"scan bahut bada hai ({charge} scan "
                        f"bytes, max {MAX_AGGREGATE_SCAN_BYTES}); "
                        "kam filters/terms, indexed column par "
                        "exact filter/sort use karo")
                total_bytes, count = shadow_stats(col_name, False)
                if count and total_bytes:
                    key = (col_name, match)
                    if key not in match_cache:
                        try:
                            match_cache[key] = conn.execute(
                                'SELECT COUNT(*) FROM "gb_hi_fts" f '
                                'CROSS JOIN "gb_hi_shadow" s '
                                'ON s."id" = f.rowid '
                                'WHERE f."gb_hi_fts" MATCH ? '
                                'AND s."table_name" = ? '
                                'AND s."column_name" = ?',
                                (match, meta["name"],
                                 col_name)).fetchone()[0]
                        except sqlite3.Error:
                            # Unprobeable index: charge the whole
                            # partition (fail closed on budget).
                            match_cache[key] = count
                    matches = min(match_cache[key], count)
                    charge += (-(-total_bytes * matches // count)
                               * mult * SHADOW_SCAN_WEIGHT
                               + matches * SEARCH_HI_ROW_BYTES)
            elif kind == "weighted":
                _, col_name, mult, divisor, include_bytes = entry
                col_bytes, rows = visible_stats(col_name)
                base = (col_bytes if include_bytes else 0) \
                    + rows * SCAN_ROW_BYTES
                charge += -(-base * mult // divisor)
            elif kind == "weighted_row":
                # Audit14 data-M1: one aggregate over every
                # column the temp B-tree would materialise
                # (user columns incl. hidden, plus the system
                # text columns SELECT * carries; id is covered
                # by the per-row term). LENGTH(CAST AS BLOB)
                # reads stored lengths, so the probe stays a
                # single cheap scan like visible_stats.
                _, divisor = entry
                terms = " + ".join(
                    f"COALESCE(LENGTH(CAST({_quote(c)} AS BLOB)), 0)"
                    for c in (["owner_id", "created_at",
                               "updated_at"]
                              + [col.name
                                 for col in meta["columns"]]))
                row_bytes, rows = conn.execute(
                    f"SELECT COALESCE(SUM({terms}), 0), COUNT(*) "
                    f"FROM {_quote(meta['name'])} "
                    f"WHERE {budget_where}",
                    budget_params).fetchone()
                charge += -(-(row_bytes
                              + rows * SCAN_ROW_BYTES) // divisor)
            # Audit13 data-L10: refuse as soon as the running
            # charge crosses the budget. The old code aggregated
            # SUM(LENGTH(...)) for every distinct column first,
            # so the refusal itself scanned the whole wide table
            # (20 columns x 2,000 x 9,900 chars = 0.43 s to say
            # no); now only the columns needed to cross the
            # budget are aggregated. The reported charge is the
            # partial sum at crossing, still > budget.
            if charge > MAX_AGGREGATE_SCAN_BYTES:
                raise ValidationError(
                    "search budget khatam: in filters ka kul scan "
                    f"bahut bada hai ({charge} scan bytes, max "
                    f"{MAX_AGGREGATE_SCAN_BYTES}); kam filters/terms, "
                    "indexed column par exact filter/sort use karo")
        if charge > MAX_AGGREGATE_SCAN_BYTES:
            raise ValidationError(
                "search budget khatam: in filters ka kul scan "
                f"bahut bada hai ({charge} scan bytes, max "
                f"{MAX_AGGREGATE_SCAN_BYTES}); kam filters/terms, "
                "indexed column par exact filter/sort use karo")

    def _filter_clause(self, meta: dict, actor: Actor,
                       filters: Optional[Iterable[Sequence[Any]]],
                       conn, scan_charges: Optional[list] = None
                       ) -> tuple[str, list]:
        if filters is None:
            return "", []
        filters = list(filters)
        if len(filters) > MAX_FILTERS:  # audit L2
            raise ValidationError(f"too many filters (max {MAX_FILTERS})")
        allowed = self._filterable(meta, actor)
        clauses: list[str] = []
        params: list[Any] = []
        # Audit10 data-M1: id-equality values, coerced once here so
        # search_hi can push the narrowing INTO its subqueries.
        # The budgets already credited id-eq as narrowing, but the
        # uncorrelated id IN (SELECT ...) clauses folded/verified
        # the whole visible set -- a refused ~10-100 s query became
        # allowed by adding ("id", "eq", 1).
        id_eq_values = [
            _coerce("int", item[2], "id") for item in filters
            if isinstance(item, (tuple, list)) and len(item) == 3
            and item[0] == "id" and item[1] == "eq"]

        def charge_compare(col_name: str, op: str, mult: int = 1,
                           include_bytes: bool = True,
                           force: bool = False) -> None:
            # Audit10 data-L1: comparison filters no B-tree can
            # seek scan the visible set; charge the aggregate
            # budget weighted (see COMPARE_SCAN_DIVISOR).
            if scan_charges is not None and (force or not
                    self._scan_exempt(meta, actor, col_name, op)):
                scan_charges.append(
                    ("weighted", col_name, mult,
                     COMPARE_SCAN_DIVISOR, include_bytes))

        for item in filters:
            if not isinstance(item, (tuple, list)) or len(item) != 3:
                raise ValidationError("each filter is (column, operator, value)")
            col_name, op, value = item
            # Audit16 data-L4: unhashable/non-str column raised
            # raw TypeError on the membership test.
            if not isinstance(col_name, str) \
                    or col_name not in allowed:
                raise ValidationError(
                    "cannot filter by column "
                    + (repr(col_name)[:80]
                       if isinstance(col_name, str)
                       else f"<{type(col_name).__name__}>"))
            if not isinstance(op, str) or op not in OPERATORS:
                raise ValidationError(f"operator must be one of {OPERATORS}")
            col_type = allowed[col_name]
            quoted = _quote(col_name)
            if op == "is_null":
                if not isinstance(value, bool):
                    raise ValidationError("is_null expects a bool")
                clauses.append(f"{quoted} IS {'NULL' if value else 'NOT NULL'}")
                # Row visits only: no value comparison. IS NOT
                # NULL cannot seek even on an indexed column.
                charge_compare(col_name, op, include_bytes=False,
                               force=not value)
            elif op in ("contains", "search", "search_hi"):
                if col_type != "text" or not isinstance(value, str):
                    raise ValidationError(
                        f"{op} needs a text column and value")
                if _SURROGATE_RE.search(value) or "\x00" in value:
                    raise ValidationError(
                        f"{op} text has invalid characters")
                # Audit13 data-L6: needles NFC-normalised to match
                # stored text (search_hi folds further itself).
                value = unicodedata.normalize("NFC", value)
                if op == "contains":
                    # Audit5 data-L2: needle bounded like search text;
                    # a 500k-char LIKE pattern is pure scan cost.
                    if len(value) > MAX_SEARCH_LEN:
                        raise ValidationError(
                            f"contains text too long (max {MAX_SEARCH_LEN})")
                    terms = [value]
                else:
                    # search = every whitespace-separated term must appear
                    # as a substring, in any order. No stemming, no
                    # ranking, no phrase syntax: terms are literal.
                    if len(value) > MAX_SEARCH_LEN:
                        raise ValidationError(
                            f"search text too long (max {MAX_SEARCH_LEN})")
                    terms = value.split()
                    if not terms:
                        raise ValidationError("search needs at least one term")
                    if len(terms) > MAX_SEARCH_TERMS:
                        raise ValidationError(
                            f"too many search terms (max {MAX_SEARCH_TERMS})")
                    # Audit9 data-L2: a repeated term is AND-
                    # idempotent; scan/verify it once, not per copy.
                    terms = list(dict.fromkeys(terms))
                if op == "search_hi":
                    if len(terms) > MAX_SEARCH_HI_TERMS:
                        raise ValidationError(
                            "search_hi: too many terms "
                            f"(max {MAX_SEARCH_HI_TERMS}); "
                            "exact search use karo")
                    clause, term_params = self._hindi_search_clause(
                        meta, actor, col_name, terms, conn,
                        scan_charges, id_eq_values)
                else:
                    clause, term_params = self._substring_clause(
                        meta, actor, col_name, terms, conn,
                        scan_charges)
                clauses.append(clause)
                params.extend(term_params)
            elif op == "in":
                if (not isinstance(value, (list, tuple))
                        or not value or len(value) > MAX_IN_ITEMS):
                    raise ValidationError(
                        f"in expects a list of 1..{MAX_IN_ITEMS} values")
                coerced = [_coerce(col_type, v, col_name) for v in value]
                clauses.append(
                    f"{quoted} IN ({', '.join('?' for _ in coerced)})")
                params.extend(coerced)
                # IN probes a list per scanned row: charge the
                # comparison count logarithmically, capped.
                charge_compare(
                    col_name, op,
                    mult=min(8, max(1, len(coerced).bit_length())))
            else:
                if value is None:
                    raise ValidationError("use is_null to test for NULL")
                symbol = {"eq": "=", "ne": "!=", "gt": ">", "gte": ">=",
                          "lt": "<", "lte": "<="}[op]
                clauses.append(f"{quoted} {symbol} ?")
                params.append(_coerce(col_type, value, col_name))
                charge_compare(col_name, op)
        if len(params) > MAX_FILTER_PARAMS:  # audit L2 total cap
            raise ValidationError(
                f"too many filter values (max {MAX_FILTER_PARAMS})")
        if not clauses:
            return "", []
        return " AND " + " AND ".join(clauses), params

    def _substring_clause(self, meta: dict, actor: Actor,
                          col_name: str, terms: list[str], conn,
                          scan_charges: Optional[list] = None
                          ) -> tuple[str, list]:
        """Exact-substring clause for contains (one term) / search (many).

        Semantics are always the instr() checks: exact codepoints
        (nukta and matra distinctions kept, precomposed !=
        decomposed), ASCII-only case folding, %/_/\\ literal. When
        the column is searchable, FTS5 is available and a term has
        3+ characters, the trigram index first narrows to
        candidate rowids (one single-trigram MATCH, Audit20
        data-M3) and instr() verifies each candidate -- trigram
        case-folding is wider than instr's, so the candidate set
        can only over-include, never change the result. The owner
        clause in list_rows still bounds visibility; the FTS
        subquery alone grants nothing. Shorter terms have no
        trigram and rely on instr(), as do non-searchable columns
        and no-FTS5 builds.

        A capped candidate probe picks the path: a term matching a
        large share of the table is cheaper by instr scan than by
        candidate materialisation (measured Task 60), so over-cap
        queries fall back to the scan. The probe is a performance
        choice only; data changing between probe and query cannot
        affect correctness.

        Audit9 data-L1: owner-scoped actors (member on an
        owner_only table) never run that probe. The FTS index
        spans all owners, so probing it made query timing an
        oracle for ">=251 rows somewhere contain this term" and
        let other owners' rows force this actor into a full
        visible-set scan the row cap was meant to prevent
        (Audit9 probe5: 0.000 s -> 0.22-0.29 s, total still 0).
        They scan only their own rows, bounded by
        MAX_SUBSTRING_SCAN_ROWS in list_rows and charged to the
        aggregate scan budget -- mirroring search_hi's owner
        partition (Audit5 M1). Admin and shared/public-table
        actors see the whole table anyway, so the probe reveals
        nothing across a boundary there and stays."""
        def charge_visible() -> None:
            if scan_charges is not None:
                # Audit13 data-M4: needle-length factors, not a
                # bare term count.
                scan_charges.append(
                    ("substring", col_name,
                     _needles_scan_factor(terms)))
        likes = []
        params: list[Any] = []
        for needle in terms:
            # Audit8 data-M1: LIKE '%needle%' is quadratic in needle
            # length (18.7s at 500 rows). instr(lower(col),
            # lower(needle)) keeps exact semantics -- SQLite lower()
            # folds ASCII only, like LIKE; %/_ are literal in instr --
            # with a linear memmem-style scan.
            likes.append(
                f"instr(lower(+{_quote(col_name)}), lower(?)) > 0")
            params.append(needle)
        like_sql = " AND ".join(likes)
        col = meta["by_name"].get(col_name)
        eligible = [t for t in terms if len(t) >= 3]
        owner_scoped = (not actor.is_admin
                        and bool(meta["owner_only"]))
        if owner_scoped or not (
                self._fts_available and col is not None
                and col.searchable and eligible):
            charge_visible()
            return like_sql, params
        fts = "gb_fts_" + meta["name"]
        # Audit20 data-M3: probe with ONE trigram, never the
        # term phrase -- phrase verification over dense
        # repetitive text burned seconds before the scan
        # budget ran (see _best_trigram). Candidates stay a
        # superset; instr verifies every term exactly.
        # col_name passed the identifier allowlist; the trigram
        # travels as one bound parameter with FTS quoting
        # ("" = literal ").
        trigram = _best_trigram(eligible)
        match = (f'{col_name} : "'
                 f'{trigram.replace(chr(34), chr(34) * 2)}"')
        try:
            # Fetch the candidates themselves (capped): embedding the ids
            # avoids evaluating MATCH a second time in the main query.
            candidate_ids = [r[0] for r in conn.execute(
                f"SELECT rowid FROM {_quote(fts)} "
                f"WHERE {_quote(fts)} MATCH ? LIMIT ?",
                (match, MAX_FTS_CANDIDATES + 1))]
        except sqlite3.Error:
            # Index missing/damaged (e.g. dropped outside the API):
            # instr still answers correctly; rebuild_search_index
            # repairs.
            charge_visible()
            return like_sql, params
        if len(candidate_ids) > MAX_FTS_CANDIDATES:
            charge_visible()
            return like_sql, params
        if not candidate_ids:
            # Candidate set is a superset of instr matches; empty
            # means no row can match, whatever the short terms say.
            return "1 = 0", []
        if scan_charges is not None:
            scan_charges.append(
                ("candidates", col_name, tuple(candidate_ids),
                 _needles_scan_factor(terms)))
        placeholders = ", ".join("?" for _ in candidate_ids)
        return (f'("id" IN ({placeholders}) AND {like_sql})',
                candidate_ids + params)

    @staticmethod
    def _hi_verify(expr: str, needles: list[str]) -> tuple[str, list]:
        """Exact needle verification against a folded-text expression.

        Semantics are the pre-Task-140 ones, unchanged: substring
        match, except short Latin needles (Audit3 S-2: bus/tel/shop)
        which must match as whole words. ``expr`` is either the
        stored shadow folded text or a gb_hi_fold(...) call; both
        are already lower-cased and needles are folded, so
        Audit9 data-M1 can verify with linear ``instr`` (the old
        ``LIKE '%needle%'`` was quadratic in needle length -- 47 s
        at 300 rows -- and the short-Latin GLOB shapes backtracked
        over long values). %/_/\\ are literal in instr, exactly as
        the escaped LIKE treated them."""
        likes = []
        params: list[Any] = []
        for needle in needles:
            if _is_short_latin(needle):
                likes.append(f"gb_hi_word({expr}, ?) = 1")
                params.append(needle)
                continue
            likes.append(f"instr({expr}, ?) > 0")
            params.append(needle)
        return "(" + " OR ".join(likes) + ")", params

    def _hindi_search_clause(self, meta: dict, actor: Actor,
                             col_name: str, terms: list[str],
                             conn, scan_charges: Optional[list] = None,
                             id_eq_values: Sequence[int] = ()
                             ) -> tuple[str, list]:
        """Opt-in forgiving Hindi search (Task 111, indexed Task 140).

        Every term must match (AND across terms); a term matches when
        ANY of its expanded needles (synonyms, Hinglish forms,
        stemming-lite) appears in the nukta-folded column value.
        Semantics, owner isolation and hidden-column rules are
        unchanged; only the execution path differs:

        - Searchable column with a live shadow: needles of 3+
          characters narrow candidate ids through the folded FTS5
          trigram index, then verify exactly on the stored folded
          text; shorter needles verify on the shadow directly
          (linear instr/word verify, no Python fold per row). The shadow
          spans all owners like the exact FTS index; it only returns
          candidate ids and the owner clause in list_rows still
          decides what the actor may see or count.
        - Hidden / searchable=False column, or shadow dropped outside
          the API: fallback folded scan over the rows the owner
          clause allows, folding each visible row once (not once per
          needle as before Task 140).

        Needles are bound parameters (literal in instr) with
        FTS phrase quoting, same as exact search; expansion is
        capped per term in hindi_search."""
        clauses = []
        params: list[Any] = []
        indexed = self._hindi_index_ready(conn, meta, col_name)
        fts_ready = indexed and self._hindi_fts_ready(conn)
        # Audit6 L5: share the needle budget fairly (water-filling)
        # instead of first terms consuming it all: later terms lost
        # every needle silently, then a valid query failed with the
        # misleading "needs a real term". Every term keeps at least
        # its own folded form (expansion order puts it first), so a
        # term can lose synonyms but never itself.
        expansions = [_expand_hi_term(term) for term in terms]
        if any(not e for e in expansions):
            raise ValidationError("search_hi needs a real term")
        alloc = [0] * len(expansions)
        budget = MAX_SEARCH_HI_NEEDLES
        while budget > 0:
            progressed = False
            for i, expansion in enumerate(expansions):
                if budget == 0:
                    break
                if alloc[i] < len(expansion):
                    alloc[i] += 1
                    budget -= 1
                    progressed = True
            if not progressed:
                break
        term_needles = [expansion[:take] for expansion, take
                        in zip(expansions, alloc)]
        if not indexed:
            # Task 255: fold once per visible row for the WHOLE
            # filter, not once per term -- every term verifies
            # against the same folded value in one subquery. The
            # owner clause is repeated inside the subquery so other
            # owners' rows are never folded (or counted) for this
            # actor. Total folded bytes are bounded by the
            # MAX_SEARCH_HI_FALLBACK_BYTES check in list_rows.
            owner_where, owner_params = self._owner_clause(meta, actor)
            if scan_charges is not None:
                # Audit9 data-L2: fallback folding is the priciest
                # scan per byte; charge it weighted so mixing it
                # with contains/search filters stays bounded too.
                # Audit13 data-M4: scale by the average needle
                # length factor (the flat 32x is not per-needle,
                # so the average keeps short-needle charges
                # unchanged while a long needle verifies dearer
                # against every folded row).
                all_needles = [n for needles in term_needles
                               for n in needles]
                avg_factor = max(
                    1, _needles_scan_factor(all_needles)
                    // max(1, len(all_needles)))
                scan_charges.append(
                    ("visible", col_name,
                     SEARCH_HI_FALLBACK_SCAN_WEIGHT * avg_factor))
            verifies = []
            verify_params: list[Any] = []
            for needles in term_needles:
                verify, v_params = self._hi_verify("f", needles)
                verifies.append(verify)
                verify_params.extend(v_params)
            # Audit10 data-M1: push id equality inside the fold
            # subquery so only the named rows are folded -- the
            # fallback byte budget charges exactly those rows.
            id_sql = ' AND "id" = ?' * len(id_eq_values)
            return (
                f'("id" IN (SELECT "id" FROM (SELECT "id", '
                f'gb_hi_fold({_quote(col_name)}) AS f '
                f'FROM {_quote(meta["name"])} '
                f'WHERE {owner_where}{id_sql}) '
                f'WHERE {" AND ".join(verifies)}))',
                owner_params + list(id_eq_values) + verify_params)
        # Audit20 data-M4: a small shadow partition verifies by
        # scanning its own rows, never the global gb_hi_fts
        # postings -- other tables' private shadow rows then
        # neither slow nor charge this query. The aggregate is
        # over this partition only (UNIQUE index prefix), the
        # same probe the scan budget's shadow_stats runs.
        owner_scoped = (not actor.is_admin
                        and bool(meta["owner_only"]))
        small_partition = False
        if fts_ready and not owner_scoped and not id_eq_values:
            try:
                part_bytes, part_rows = conn.execute(
                    'SELECT COALESCE(SUM(LENGTH(CAST("folded" '
                    'AS BLOB))), 0), COUNT(*) '
                    'FROM "gb_hi_shadow" '
                    'WHERE "table_name" = ? '
                    'AND "column_name" = ?',
                    (meta["name"], col_name)).fetchone()
                small_partition = (
                    part_rows <= HI_FTS_SHADOW_MAX_ROWS
                    and part_bytes <= HI_FTS_SHADOW_MAX_BYTES)
            except sqlite3.Error:
                small_partition = False
        for needles in term_needles:
            # Audit5 M1: owner-scoped actors never touch the global
            # FTS postings (work + timing oracle over other owners'
            # rows). They scan only their own shadow partition via
            # gb_hi_shadow_owner_idx, bounded by the visible-row
            # cap. Admin/public visibility is the whole table, so
            # the FTS path stays correct and bounded there.
            # Audit10 data-M1: with an id equality present, skip
            # the FTS branch entirely -- its MATCH scan cannot be
            # narrowed by row_id (CROSS JOIN pins FTS first), so
            # the aggregate budget's id-narrowed shadow charge
            # would undercount it. The shadow branch below pushes
            # row_id into the UNIQUE (table, column, row_id)
            # lookup, so only the named rows are verified.
            use_fts = fts_ready and not owner_scoped \
                and not id_eq_values and not small_partition
            eligible = [n for n in needles if len(n) >= 3] \
                if use_fts else []
            rest = [n for n in needles if n not in eligible] \
                if use_fts else list(needles)
            branches = []
            if eligible:
                # One MATCH for all eligible needles (OR = any
                # needle may match), but Audit20 data-M3/M4:
                # each needle contributes ONE trigram, never its
                # phrase -- phrase verification over dense
                # repetitive folded text burns uncharged, while
                # a single-trigram doclist is bounded work.
                # Verification on the shadow folded text keeps
                # the result exact even where trigram matching
                # over-includes (case folding, punctuation).
                trigrams = list(dict.fromkeys(
                    _best_trigram([n]) for n in eligible))
                match = " OR ".join(
                    '"' + t.replace('"', '""') + '"'
                    for t in trigrams)
                verify, verify_params = self._hi_verify(
                    's."folded"', eligible)
                # CROSS JOIN pins the join order (FTS MATCH first,
                # shadow by PK); a plain JOIN lets the planner scan
                # the shadow by (table, column) and probe the FTS
                # per row -- measured ~180x slower at 10k rows.
                branches.append(
                    '("id" IN (SELECT s."row_id" FROM "gb_hi_fts" f '
                    'CROSS JOIN "gb_hi_shadow" s ON s."id" = f.rowid '
                    'WHERE f."gb_hi_fts" MATCH ? '
                    'AND s."table_name" = ? AND s."column_name" = ? '
                    f'AND {verify}))')
                params.extend([match, meta["name"], col_name]
                              + verify_params)
                if scan_charges is not None:
                    # Audit13 data-M4: needle-length factors.
                    scan_charges.append(
                        ("hi_fts", col_name, match,
                         _hi_needles_scan_factor(eligible)))
            if rest:
                # No trigram for <3-char needles (or owner-scoped,
                # Audit5 M1): verify on the shadow partition
                # directly. Still no Python fold per row.
                verify, verify_params = self._hi_verify(
                    's."folded"', rest)
                owner_sql = ('AND s."owner_id" = ? '
                             if owner_scoped else '')
                # Audit10 data-M1: row_id pushdown (see above).
                id_sql = 'AND s."row_id" = ? ' * len(id_eq_values)
                branches.append(
                    '("id" IN (SELECT s."row_id" FROM "gb_hi_shadow" s '
                    'WHERE s."table_name" = ? AND s."column_name" = ? '
                    f'{owner_sql}{id_sql}AND {verify}))')
                params.extend([meta["name"], col_name]
                              + ([actor.user_id] if owner_scoped else [])
                              + list(id_eq_values)
                              + verify_params)
                if scan_charges is not None:
                    # Audit13 data-M4: needle-length factors.
                    scan_charges.append(
                        ("shadow", col_name, owner_scoped,
                         _hi_needles_scan_factor(rest)))
            clauses.append("(" + " OR ".join(branches) + ")")
        return " AND ".join(clauses), params


    def _parse_sort(self, meta: dict, actor: Actor,
                    sort: Optional[str]) -> tuple[str, str]:
        if sort is None:
            return "id", "ASC"
        if not isinstance(sort, str) or not sort:
            raise ValidationError("sort must be a column name, '-' prefix = desc")
        direction = "ASC"
        col_name = sort
        if sort.startswith("-"):
            direction, col_name = "DESC", sort[1:]
        if col_name not in self._filterable(meta, actor):
            raise ValidationError(
                f"cannot sort by column {_short_echo(col_name)}")
        return col_name, direction

    # -- keyset cursor -------------------------------------------------------
    # Opaque position token: base64url(JSON {v, t, c, d, x, i}) = version,
    # table, sort column, direction, last sort value, last id. Not signed:
    # it grants nothing, the owner/filter clauses still bound every query.

    @staticmethod
    def _encode_cursor(table: str, col_name: str, direction: str,
                       value: Any, row_id: int) -> str:
        raw = json.dumps({"v": 1, "t": table, "c": col_name, "d": direction,
                          "x": value, "i": row_id},
                         ensure_ascii=False, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    def _cursor_clause(self, meta: dict, actor: Actor, table: str,
                       col_name: str, direction: str,
                       cursor: Any) -> tuple[str, list]:
        if (not isinstance(cursor, str) or not cursor
                or len(cursor) > MAX_CURSOR_LEN):
            raise ValidationError("invalid cursor")
        try:
            padded = cursor + "=" * (-len(cursor) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode()))
        except (ValueError, binascii.Error, UnicodeDecodeError,
                RecursionError):
            raise ValidationError("invalid cursor") from None
        if (not isinstance(data, dict) or data.get("v") != 1
                or data.get("t") != table or data.get("c") != col_name
                or data.get("d") != direction
                or isinstance(data.get("i"), bool)
                or not isinstance(data.get("i"), int) or data["i"] < 1
                or data["i"] > MAX_ROW_ID
                or "x" not in data):
            raise ValidationError(
                "cursor does not match this table/sort; restart paging")
        value = data["x"]
        if value is not None:
            col_type = self._filterable(meta, actor)[col_name]
            # bool columns are stored 0/1; cursor carries the stored form.
            if col_type == "bool":
                if value not in (0, 1) or isinstance(value, bool):
                    raise ValidationError("invalid cursor")
            elif col_type == "json":
                if not isinstance(value, str) \
                        or _SURROGATE_RE.search(value):
                    raise ValidationError("invalid cursor")
            else:
                value = _coerce(col_type, value, col_name)
        row_id = data["i"]
        q = _quote(col_name)
        # Ordering is (col dir, id ASC); SQLite puts NULLs first on ASC and
        # last on DESC. Each branch is the exact "strictly after" set.
        if col_name == "id":
            if direction == "ASC":
                return '"id" > ?', [row_id]
            return '"id" < ?', [row_id]
        if direction == "ASC":
            if value is None:
                return (f'(({q} IS NULL AND "id" > ?) OR {q} IS NOT NULL)',
                        [row_id])
            return (f'({q} > ? OR ({q} = ? AND "id" > ?))',
                    [value, value, row_id])
        if value is None:
            return f'({q} IS NULL AND "id" > ?)', [row_id]
        return (f'({q} < ? OR ({q} = ? AND "id" > ?) OR {q} IS NULL)',
                [value, value, row_id])

    def _get_row(self, conn: sqlite3.Connection, meta: dict,
                 row_id: int, actor: Actor, *,
                 for_write: bool = False, bypass_owner: bool = False) -> dict:
        if bypass_owner:
            where, params = "1 = 1", []
        else:
            where, params = self._owner_clause(meta, actor)
        row = conn.execute(
            f"SELECT * FROM {_quote(meta['name'])} "
            f"WHERE \"id\" = ? AND {where}", [row_id] + params).fetchone()
        if row is None:
            raise NotFound("row not found")  # same for missing and not-yours
        return self._row_to_dict(meta, row, actor)

    def _row_to_dict(self, meta: dict, row: sqlite3.Row, actor: Actor) -> dict:
        out: dict[str, Any] = {"id": row["id"]}
        # owner_id is only shown to the admin or the row's own owner.
        if actor.is_admin or (not actor.is_anonymous
                              and row["owner_id"] == actor.user_id):
            out["owner_id"] = row["owner_id"]
        for col in meta["columns"]:
            if col.hidden and not actor.is_admin:
                continue
            out[col.name] = _decode(col.type, row[col.name])
        out["created_at"] = row["created_at"]
        out["updated_at"] = row["updated_at"]
        return out
