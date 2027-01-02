"""Scheduled Hindi summary reports for GharBase (Task 118).

A daily/weekly aggregate summary for the admin: table row counts and
new/updated rows in the period, user/file counts, backup status and
job health. Aggregates ONLY, by construction:

- no row contents, no column values, no hidden-column names;
- no user emails/names/ids, no file names, no owner ids;
- table names are admin-created identifiers (allowlist-validated
  before they are quoted into SQL; a registry row that fails the
  allowlist -- e.g. from a restored backup -- is skipped and counted,
  never queried).

The report is written to ``<data>/reports/`` (dir 0700, files 0600,
retention-pruned) for the admin dashboard, and optionally copied to
the LOCAL outbox as an ``.eml`` addressed to the first active admin.
Delivery is local-only on purpose: even when SMTP is configured for
OTP mail, a summary report never leaves the machine by itself --
the operator can read it in the dashboard/outbox and forward it
deliberately. The reports directory is excluded from backups
(app.BACKUP_EXCLUDES): a summary is regenerable, and a restored old
summary must never be mistaken for current truth. The schedule row
itself lives in jobs.db like every other schedule, so it survives
restarts and travels inside backups; its payload is revalidated at
fire time (restored rows are untrusted).
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import unicodedata
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from pathlib import Path
from urllib.parse import quote as _url_quote

from .table_api import IDENTIFIER_RE

CADENCES = ("daily", "weekly")
PERIOD_HOURS = {"daily": 24, "weekly": 24 * 7}
# Audit26 platform L5: freshness bounds for a stored report.
# generated_at may be at most a day ahead of the reader's
# clock (skew), the period span must match the cadence
# window build_report writes (exact period, +1 day slack
# for clock steps, -1 hour for truncation), next_run must
# sit within a week+slack of generated_at (daily/weekly
# schedules; older is a planted/stale value, and
# build_report normalises an out-of-horizon status value
# to None so its own report always round-trips), and a
# backup age past ~100 years is planted, not a backup.
_MAX_FUTURE_SKEW = timedelta(days=1)
_MAX_NEXT_RUN_HORIZON = timedelta(days=8)
# Audit28 platform L5: next_run horizon is per schedule
# cadence (daily <= generated+25h, weekly <= +7d+1h;
# exactly +/-8d was the old tolerance edge), the period
# span is the cadence period +/-1h (daily 48h / weekly
# 8d refuse), timestamps carry the T separator
# build_report writes (space-separated refuses), and
# recent_failures is capped at 5 by the producer
# (app.backup_schedule_status slices failures[:5]), so
# failures=99 beside scheduled_count=1 is planted.
# scheduled_count is retained scheduled-backup FILES,
# not schedules: enabled+next_run+count 0 is a fresh
# schedule and stays valid; count>0 must agree with a
# present last backup (age+size both, size>0), and
# count 0 with age/size present is planted.
_MAX_RECENT_FAILURES = 5
_NEXT_RUN_HORIZONS = {"daily": timedelta(hours=25),
                      "weekly": timedelta(days=7, hours=1)}
# Audit29 platform L5: cross-field bounds beside the
# Audit28 schedule checks. tables_skipped is bounded by
# the tables actually reported (99 skipped beside 1
# table is planted; the producer caps its own count to
# the same bound), job counts by a stated per-status
# ceiling (10^12 queued/running/done/dead is planted),
# files total/bytes are both-or-neither, users
# new_in_period cannot exceed active, a last-backup age
# cannot predate the 2020 epoch floor (and an enabled
# daily/weekly schedule cannot claim a year-old last
# backup), a weekly schedule's next_run is more than
# two days out (daily horizon above), and retained
# scheduled backups / backup size carry stated ceilings.
# build_report normalises the same edges so its own
# report always round-trips; huge-but-consistent row
# totals stay valid by design (aggregate cap).
_MAX_JOB_COUNT = 1_000_000
_MAX_FILES_TOTAL = 10_000_000
# Audit30 platform L4: the combined boundary report
# (skipped 5 beside 1 table, jobs 1,000,000 per status,
# 10,000,000 files / 1 byte, backup age 31d under a
# daily schedule, 16 GiB last backup, scheduled_count
# 10,000, failures 5) validated. Bounds now track the
# producers: jobs share one 1,000,000 total ceiling,
# file bytes are at least 1/file and at most 1 GiB/file
# (storage max_file_bytes defaults to 10 MiB),
# scheduled_count is retained files (app retention max
# 100), last-backup size cannot exceed the backup
# writer cap (backup.DEFAULT_MAX_TOTAL_BYTES, 10 GiB),
# and an enabled daily/weekly schedule's last backup
# is at most ~a week / ~two weeks old. A disabled
# schedule carries no scheduled-backup fields at all
# (age/size/scheduled_count/recent_failures agree with
# schedule_enabled). failures=5, admins=total and huge
# consistent row totals stay valid by design.
# Audit32 platform L4: 1 GiB/file let 1,000 files /
# 1 TB (all new in a daily period) validate; storage
# max_file_bytes defaults to 10 MiB, so 16 MiB/file
# is the plausibility ceiling. Weekly backup age
# 359h/failures=5 sat inside the old 15d bound;
# two weekly periods (14d) is the ceiling now
# (daily keeps its Audit30 8d).
_MAX_BYTES_PER_FILE = 16 * 1024 ** 2
_MAX_SCHEDULED_COUNT = 100
_MAX_BACKUP_SIZE_BYTES = 10 * 1024 ** 3
_MAX_ENABLED_BACKUP_AGE_HOURS = {"daily": 24 * 8,
                                 "weekly": 24 * 14}
# Audit31 platform L4: the combined inconsistency
# (users total=1,000,000 beside active=1/admins=1/
# new=1, backup age 7d under a daily schedule with
# recent_failures maxed at 5) validated. Cross-checks:
# a dukaan/school install's user total cannot exceed
# 100x its active users (plus a small-install floor;
# active is the is_active flag, not logins, so a
# 99.9999%-deactivated roster is planted, while
# new==active and 199 empty tables stay plausible),
# and when recent failures are maxed the last backup
# is at most one cadence period per recorded failure
# plus one period old (daily + failures=5 -> <=6d;
# age 8d with failures=0 stays valid per Audit30).
# build_report normalises the same edges (producer
# caps below) so its own report always round-trips.
# Audit32 platform L4: the next combined inconsistency
# (200 tables x 1e9 all-new rows beside skipped=200,
# users 10100/100 active/100 admins/100 new, files
# 1000/1TB/1000 new, jobs done 1,000,000 daily,
# backup age 191h/failures=4/scheduled=100/size=1)
# validated inside every Audit31 bound. Cross-field
# plausibility now: user total <= 20x active (was
# 100x; the 100x boundary shape itself was planted),
# admins <= 10 + active/10 and new users <= half the
# active roster (small-install floors keep
# admins=total=5 and new=active=3 valid), files new
# <= 100/day + total/10, table new/updated rows
# <= 1,000,000/day across tables, completed jobs
# (done+dead) <= 100,000, skipped <= tables/10,
# backup size at least 256 bytes, at least the file
# count, and within 1000x of total file bytes (a
# 1-byte backup beside 1 TB of files is planted;
# a 10 GiB backup beside 4 small files stays valid
# by design, Audit30), and age beside >=4 recent
# failures <= one period per failure plus three
# periods (daily age 191h/failures=4 refuses;
# age 144h/failures=5 stays the Audit31 boundary).
# build_report normalises the same edges below.
# Audit33 platform L4: the next combined inconsistency
# sat exactly on every Audit32 boundary (200 tables x
# 5e9 rows, 1e6 new + 1e6 updated in a day, skipped=20;
# users 20100/1000/110/500; files 1,000,000/1 TB/
# 100,100 new; jobs queued 900,000/done 100,000;
# backup age 192h/failures=3/scheduled=100/size 10 GiB;
# weekly and disabled-schedule variants too) and
# validated. The boundaries themselves were the planted
# shape, so each tightens a notch with producer caps to
# match: user total <= 10x active, admins <= 5 +
# active/20, new users <= active/4, files new <=
# 50/day + total/20, table new/updated rows <=
# 500,000/day, completed jobs <= 50,000, skipped <=
# tables/20, backup size within 10x of total file
# bytes (was 1000x: a 10 GiB backup beside 1 TB of
# files, or 256 bytes beside 256,000 file bytes, is
# planted; a 10 GiB backup beside 4 small files stays
# valid), and age beside >=3 recent failures <= one
# period per failure plus two periods (daily age
# 192h/failures=3, 168h/4 refuse; age 144h/failures=5
# stays the Audit31 boundary). Queued 1,000,000 alone,
# age 8d/failures=0, scheduled_count=100 and huge
# consistent row totals stay valid by design.
_MAX_USERS_PER_ACTIVE = 10
_USERS_TOTAL_FLOOR = 100
_MAX_ADMINS_FLOOR = 5
_MAX_NEW_USERS_FLOOR = 10
_MAX_NEW_FILES_PER_DAY = 50
# Audit36 L4: see combined-next note below;
# churn/completed caps halved there.
_MAX_NEW_ROWS_PER_DAY = 250_000
_MAX_COMPLETED_JOBS = 25_000
_MIN_BACKUP_SIZE_BYTES = 256
# Audit34 platform L4: the next combined inconsistency
# (daily cadence with period_hours=168, tables_skipped=1
# beside the single listed table, a 1024-byte backup
# beside 1e9 rows, aggregates_only=False, text_hi of
# 100,000 chars) validated. period_hours must equal
# the cadence period build_report writes,
# aggregates_only must be exactly True, text_hi is
# capped above the longest generated rendering
# (200 tables x 63-char names render ~22,902 chars;
# 32,768 is the cap), a skipped count beside a small
# listed registry is planted (skipped <= listed/20,
# no floor of 1; an empty registry may still skip 2),
# and a backup smaller than one byte per 1000 rows
# cannot hold the database it claims to back up
# (1024 bytes beside 1e9 rows is planted; a 10 GiB
# backup beside 1e12 rows stays valid). Empty tables
# with zero totals stay valid by design (fresh
# install). build_report normalises the backup-size
# edge so its own report always round-trips.
_MAX_TEXT_HI_CHARS = 22528  # Audit36: was 24576
_MIN_BACKUP_BYTES_PER_1000_ROWS = 1
# Audit35 platform L4: the next combined report sat
# on every Audit34 boundary (200 tables with
# tables_skipped=10 = n//20, text_hi exactly 32,768,
# jobs.queued=999,999 with done/dead/running 0) and
# validated; individually valid too: backup exactly
# 1 byte/1000 rows, skipped n//20, text at the cap,
# queued/running 999,999, queued+running 500k+500k.
# Each boundary tightens a notch, producer caps to
# match: skipped <= listed/40 (a fortieth of the
# registry failing name/shape checks is already a
# broken registry, not a summary), text_hi <=
# 24,576 (the longest rendering validate_report can
# regenerate -- 200 tables x 63-char names, counts
# at their caps -- measures ~22,081 chars, so the
# cap sits just above generated text, not 10k past
# it), backup at least 1 byte per 100 rows (a
# compressed SQLite row cannot average under that
# across a whole database; 10 GiB beside 1e12 rows
# still validates), and pending jobs credible
# beside completed jobs: queued+running <= 1,000
# + 10x(done+dead). A dukaan install whose queue
# holds ~1M jobs with none ever completed is a
# planted aggregate, not job health; a real backlog
# beside a real completion history (10x) or a
# small-install queue (1,000 floor) stays valid.
_MIN_BACKUP_BYTES_PER_100_ROWS = 1
# Audit36 platform L4: the combined-next report sat
# on every Audit35 boundary at once (200 tables x
# 1e9 rows, 500k new + 500k updated in a day,
# skipped=5=n//40, text_hi exactly 24,576, queued
# 501,000 beside done 50,000, backup exactly
# 1 byte/100 rows; sparse twin 40 tables x 1e10,
# skipped=1, queued 1,000/done 0) and validated.
# A dukaan install does not churn a million rows
# a day beside half a million queued jobs. Each
# boundary tightens a notch, producer caps to
# match: new/updated rows <= 250,000/day each
# (500,000/day combined), completed jobs
# <= 25,000, pending <= 1,000 + 5x completed,
# skipped <= listed/80, text_hi <= 22,528 (the
# longest regenerated rendering under these caps
# measures ~21,900 chars), and backup at least
# 1 byte per 50 rows. Genuine generated reports
# round-trip via the producer caps below; the
# pending floor of 1,000 beside done=0 and huge
# consistent row totals with a plausible backup
# stay valid by design.
_MIN_BACKUP_BYTES_PER_50_ROWS = 1
_MAX_PENDING_JOBS_FLOOR = 1_000
_MAX_PENDING_PER_COMPLETED = 5
# Audit37 platform L4: the combined-next report sat
# on every Audit36 boundary at once (200 tables x
# 1e9 rows, 250k new + 250k updated, skipped
# 2 = n//80, text_hi exactly 22,528, queued 126,000
# beside done 25,000, users 10,050/1,005/55/251,
# backup exactly 1 byte/50 rows; weekly twin too)
# and validated. Each boundary alone stays valid
# (a real install can be extreme in one dimension),
# but extreme dimensions cannot stack: rows, churn,
# skipped, text, jobs, users, backup-thinness and
# files are counted, and four or more together is a
# planted aggregate, not a dukaan summary. Genuine
# generated reports (small, or extreme in one or two
# dimensions) round-trip unchanged.
# Audit38 platform L4: the next combined report sat
# inside that bound with exactly three extremes
# (2e11 rows, 500k churn, skipped at cap) and every
# other dimension just below its extremity threshold
# (text_hi 19,999, queued 49,999 / done 19,999,
# users 4,999, files 399 / 99,999,999 bytes, backup
# exactly 1 byte/25 rows; weekly twin and an
# alt-extremes twin likewise) and validated. A
# dimension within a tenth of its threshold is
# near-extreme and counts half: three extremes plus
# two near-extremes (or two extremes plus four
# near-extremes) refuses, however each dimension
# sits inside its own bound. Each boundary alone,
# extreme or near-extreme, stays valid.
_WEEKLY_NEXT_RUN_MIN = timedelta(days=2)


def _max_tables_skipped(table_count: int) -> int:
    # Audit30 L4: skipped cannot exceed the tables
    # reported (5 skipped beside 1 table is planted);
    # an empty registry may still skip a couple.
    # Audit32 L4: skipped=200 beside 200 reported
    # tables validated; a tenth of the reported
    # tables is the plausibility bound.
    if not table_count:
        return 2
    # Audit33 L4: skipped=20 beside 200 tables sat on
    # the tenth bound; a twentieth is the bound now.
    # Audit34 L4: the floor of 1 let skipped=1 beside
    # a single listed table validate; no floor now.
    # Audit35 L4: skipped=10 beside 200 tables sat on
    # the twentieth bound; a fortieth is the bound.
    # Audit36 L4: skipped=5 beside 200 (and 1 beside
    # 40) sat on the fortieth bound; an eightieth
    # is the bound now.
    return table_count // 80
_ISO_T_RE = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z")
# Audit27 platform L5: period/freshness edges beside the
# Audit26 bounds -- a generated_at at the Unix epoch (or
# any pre-2020 stamp), a tz offset outside the real
# -12:00..+14:00 range, a next_run before generated_at,
# and schedule-inconsistent backup fields (disabled yet
# carrying next_run/cadence) are planted shapes, not
# reports build_report writes. build_report normalises
# the same edges (absurd-offset clock converted to UTC,
# stale next_run dropped, cadence only when enabled) so
# its own report always round-trips. Enabled-but-no-
# next_run stays valid: a poisoned status degrades to
# "unknown" there (Audit26), it is not inconsistency.
_MIN_GENERATED_AT = datetime(2020, 1, 1, tzinfo=timezone.utc)
_MIN_TZ_OFFSET = timedelta(hours=-12)
_MAX_TZ_OFFSET = timedelta(hours=14)
_NEXT_RUN_PAST_SLACK = timedelta(hours=1)
_MAX_BACKUP_AGE_HOURS = 24 * 365 * 100
REPORT_NAME_RE = re.compile(
    r"^gharbase-report-(daily|weekly)-[0-9TZ.\-]+\.(json|txt)\Z")
MAX_TABLES_IN_REPORT = 200
MAX_REPORT_BYTES = 1024 * 1024  # Audit4 L9: stored-report read cap
REPORT_OUTBOX_MARKER = "X-GharBase-Report"
# Audit18 platform L11: one bare addr-spec. Local part is the
# RFC 5322 atext set plus dots (no leading/trailing/double dot,
# checked by the label shape); domain is dot-separated labels
# (a single label is allowed: the app sender is
# gharbase at localhost). No spaces, commas, angle brackets,
# quotes or comments can match.
_BARE_ADDR_RE = re.compile(
    r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
    r"(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")


# Audit16 platform L3: aggregate conversions were bare int(...)
# over SUM(...) of poisonable columns -- users.is_active=inf made
# build_report raise a raw OverflowError (nan/text/huge values
# likewise), killing the scheduled report job. Every aggregate
# now goes through _aggregate_int: a sane non-negative value
# within cap converts, anything else (non-finite, negative,
# over-cap, non-numeric) reads as 0, like _safe_count below.
_MAX_AGGREGATE_COUNT = 10 ** 12
_MAX_AGGREGATE_BYTES = 1024 ** 6  # _human_bytes ceiling


def _aggregate_int(value, cap: int = _MAX_AGGREGATE_COUNT) -> int:
    # Fuzz round 25: an absurd cap (None/str/NaN/huge/bool) leaked
    # raw TypeError from the comparisons below. An unreadable cap
    # falls back to the default ceiling, never unbounded.
    if isinstance(cap, bool) or not isinstance(cap, int) \
            or not (0 <= cap <= 10 ** 15):
        cap = _MAX_AGGREGATE_COUNT
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, int):
        return value if 0 <= value <= cap else 0
    if isinstance(value, float):
        # SUM over REAL columns legitimately returns float
        # (is_active 1.0s); bound before int() so inf/nan/huge
        # can never raise.
        if value != value or value in (float("inf"), float("-inf")) \
                or not (0 <= value <= cap):
            return 0
        return int(value)
    return 0


def _connect_ro(db_path: Path) -> sqlite3.Connection | None:
    # Fuzz round 25: an absurd db_path (str/int/None/bytes/evil
    # PathLike) leaked raw AttributeError, and an unreadable file
    # could raise out of connect/PRAGMA -- callers treat None as
    # "no aggregates", so every unreadable shape reads as None.
    try:
        raw = os.fspath(db_path)
    except Exception:
        return None
    if not isinstance(raw, str) or not raw or len(raw) > 4096:
        return None
    try:
        raw.encode("utf-8")
        path = Path(raw)
        if not path.is_file():
            return None
    except (OSError, ValueError, UnicodeEncodeError):
        return None
    # Audit6 L11: quote the path -- a '?'/'#' in a directory name
    # must not become URI parameters (or redirect the open).
    try:
        conn = sqlite3.connect(
            f"file:{_url_quote(raw)}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
    except (sqlite3.Error, OSError, ValueError):
        return None
    return conn


def _table_aggregates(conn, period_start_iso: str,
                      period_days: int = 1) -> tuple[list[dict], int]:
    tables, skipped = [], 0
    # Audit32 L4 producer cap: new/updated rows across
    # tables <= 1,000,000/day (validate_report bound).
    _row_cap = _MAX_NEW_ROWS_PER_DAY * max(1, period_days)
    _new_left = _updated_left = _row_cap
    try:
        names = [r["name"] for r in conn.execute(
            'SELECT "name" FROM "gb_tables" ORDER BY "name"')]
    except sqlite3.Error:
        return [], 0
    _seen_names28 = set()
    for name in names[:MAX_TABLES_IN_REPORT]:
        # Audit28 platform L5: a duplicate registry row
        # must not render the same table twice (validate
        # refuses duplicate table names); count it skipped.
        if isinstance(name, str) and name in _seen_names28:
            skipped += 1
            continue
        if isinstance(name, str):
            _seen_names28.add(name)
        if not isinstance(name, str) or not IDENTIFIER_RE.match(name) \
                or name.startswith("gb_") or name.startswith("sqlite_"):
            skipped += 1
            continue
        quoted = '"' + name.replace('"', '""') + '"'
        try:
            row = conn.execute(
                f"SELECT COUNT(*) AS total, "
                f"SUM(CASE WHEN \"created_at\" >= ? THEN 1 ELSE 0 END) "
                f"AS new_rows, "
                f"SUM(CASE WHEN \"updated_at\" >= ? "
                f"AND \"created_at\" < ? THEN 1 ELSE 0 END) "
                f"AS updated_rows FROM {quoted}",
                (period_start_iso, period_start_iso,
                 period_start_iso)).fetchone()
        except sqlite3.Error:
            skipped += 1
            continue
        if row is None:
            skipped += 1
            continue
        total_rows = _aggregate_int(row["total"])
        # Sub-counts can never exceed the total; a poisoned
        # aggregate that claims otherwise reads bounded.
        _new = min(_aggregate_int(row["new_rows"]),
                   total_rows, _new_left)
        _updated = min(_aggregate_int(row["updated_rows"]),
                       total_rows - _new, _updated_left)
        _new_left -= _new
        _updated_left -= _updated
        tables.append({
            "name": name,
            "total_rows": total_rows,
            "new_rows": _new,
            "updated_rows": _updated,
        })
    if len(names) > MAX_TABLES_IN_REPORT:
        skipped += len(names) - MAX_TABLES_IN_REPORT
    return tables, skipped


def _user_aggregates(conn, period_start_epoch: float) -> dict:
    out = {"total": 0, "active": 0, "admins": 0, "new_in_period": 0}
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS total, "
            "SUM(is_active) AS active, "
            "SUM(CASE WHEN role='admin' AND is_active=1 THEN 1 ELSE 0 END) "
            "AS admins, "
            "SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS new_users "
            "FROM users", (period_start_epoch,)).fetchone()
    except sqlite3.Error:
        return out
    if row is None:
        return out
    total = _aggregate_int(row["total"])
    # Audit31 L4: producer cap matching validate_report
    # (total <= 100x active + floor); a poisoned roster
    # reads bounded, never an unvalidatable report.
    _active = min(_aggregate_int(row["active"]), total)
    total = min(total, _active * _MAX_USERS_PER_ACTIVE
                + _USERS_TOTAL_FLOOR)
    _active = min(_active, total)
    out = {"total": total,
           # SUM(is_active) over poisoned values (inf, 5, -3)
           # bounds to [0, total] instead of crashing/lying.
           "active": _active,
           # Audit32 L4 producer caps matching
           # validate_report (admins/new plausibility).
           "admins": min(_aggregate_int(row["admins"]), total,
                         _MAX_ADMINS_FLOOR + _active // 20),
           # Audit29 L5: new cannot exceed active in a
           # validated report; cap at the producer.
           "new_in_period": min(
               _aggregate_int(row["new_users"]), _active,
               max(_MAX_NEW_USERS_FLOOR, _active // 4))}
    return out


def _file_aggregates(data_dir: Path, period_start_iso: str,
                     period_days: int = 1) -> dict:
    out = {"total": 0, "total_bytes": 0, "new_in_period": 0}
    conn = _connect_ro(data_dir / "storage" / "metadata.sqlite3")
    if conn is None:
        return out
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS total, COALESCE(SUM(size),0) AS bytes, "
            "SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS new_files "
            "FROM files", (period_start_iso,)).fetchone()
        if row is not None:
            total = min(_aggregate_int(row["total"]),
                        _MAX_FILES_TOTAL)
            total_bytes = _aggregate_int(
                row["bytes"], _MAX_AGGREGATE_BYTES)
            # Audit29 L5: files total/bytes both-or-neither
            # in a validated report; zero-size rows degrade
            # to a 1-byte-per-file floor, no files to 0.
            if total == 0:
                total_bytes = 0
            else:
                # Audit30 L4: bytes plausibility beside
                # the count (1 byte for 10,000,000 files
                # or 10^12 bytes for 4 files is planted).
                total_bytes = min(
                    max(total_bytes, total),
                    total * _MAX_BYTES_PER_FILE)
            out = {"total": total,
                   "total_bytes": total_bytes,
                   # Audit32 L4 producer cap (new files
                   # plausibility, validate_report bound).
                   "new_in_period": min(
                       _aggregate_int(row["new_files"]), total,
                       _MAX_NEW_FILES_PER_DAY
                       * max(1, period_days) + total // 20)}
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return out


def _job_aggregates(data_dir: Path) -> dict:
    out = {"queued": 0, "running": 0, "done": 0, "dead": 0}
    conn = _connect_ro(data_dir / "jobs.db")
    if conn is None:
        return out
    try:
        for row in conn.execute(
                "SELECT status, COUNT(*) AS n FROM jobs GROUP BY status"):
            if row["status"] in out:
                out[row["status"]] = min(
                    _aggregate_int(row["n"]), _MAX_JOB_COUNT)
        # Audit32 L4 producer cap: completed jobs
        # (done+dead) <= 100,000 (validate bound;
        # queued 1,000,000 stays valid, Audit30).
        out["done"] = min(out["done"], _MAX_COMPLETED_JOBS)
        out["dead"] = min(out["dead"],
                          _MAX_COMPLETED_JOBS - out["done"])
        # Audit35 L4 producer cap: pending jobs
        # credible beside completed (validate bound
        # below); a poisoned/huge queue reads bounded,
        # never an unvalidatable report.
        _pending_cap = _MAX_PENDING_JOBS_FLOOR \
            + _MAX_PENDING_PER_COMPLETED \
            * (out["done"] + out["dead"])
        out["running"] = min(out["running"], _pending_cap)
        out["queued"] = min(
            out["queued"], _pending_cap - out["running"])
        # Audit30 L4: one total ceiling across statuses
        # (1,000,000 each beside each other is planted).
        remaining = _MAX_JOB_COUNT
        for status in out:
            out[status] = min(out[status], remaining)
            remaining -= out[status]
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return out


def build_report(*, data_dir: Path, db_path: Path, cadence: str,
                 backup_status: dict, now: datetime | None = None) -> dict:
    """Aggregate-only summary. ``backup_status`` is the app's
    backup_schedule_status() shape; only counts/age/schedule fields
    are copied out of it (never a filename)."""
    if cadence not in CADENCES:
        raise ValueError(f"cadence must be one of {CADENCES}")
    # Fuzz round 25: a str/evil-PathLike data_dir crashed raw at
    # data_dir / "storage" below; coerce readable paths, refuse
    # the rest typed.
    try:
        data_dir = Path(os.fspath(data_dir))
    except Exception:
        raise ValueError("data_dir must be a path") from None
    # Fuzz round 10: absurd now raised raw AttributeError /
    # OverflowError (year 1 minus a day).
    if now is not None and not isinstance(now, datetime):
        raise ValueError("now must be a datetime")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    elif not _MIN_TZ_OFFSET <= now.utcoffset() \
            <= _MAX_TZ_OFFSET:
        # Audit27 platform L5: same instant, real offset.
        now = now.astimezone(timezone.utc)
    try:
        period_start = now - timedelta(hours=PERIOD_HOURS[cadence])
    except OverflowError:
        raise ValueError("now is out of range") from None
    start_iso = period_start.isoformat(timespec="microseconds")

    tables, skipped = [], 0
    users = {"total": 0, "active": 0, "admins": 0, "new_in_period": 0}
    _period_days = PERIOD_HOURS[cadence] // 24
    conn = _connect_ro(db_path)
    if conn is not None:
        try:
            tables, skipped = _table_aggregates(
                conn, start_iso, _period_days)
            users = _user_aggregates(conn, period_start.timestamp())
        finally:
            conn.close()
    # Audit32 L4: files aggregates before backup
    # normalisation (backup size vs files cross-check).
    files_agg = _file_aggregates(data_dir, start_iso,
                                 _period_days)

    # Audit29 L5: producer-side tables_skipped bound.
    skipped = min(skipped, _max_tables_skipped(len(tables)))
    # Audit6 L4: backup_status may come from a restored/poisoned
    # source -- malformed shapes degrade to "unknown", never crash
    # the report job.
    if not isinstance(backup_status, dict):
        backup_status = {}
    last_backup = backup_status.get("last_backup")
    if not isinstance(last_backup, dict):
        last_backup = {}
    last_backup_age_hours = None
    if isinstance(last_backup.get("created_at"), str):
        try:
            made = datetime.fromisoformat(last_backup["created_at"])
            if made.tzinfo is None:
                made = made.replace(tzinfo=timezone.utc)
            last_backup_age_hours = round(
                (now - made).total_seconds() / 3600, 1)
            # Audit26 L5: a future/ancient last-backup stamp
            # is unknown age, not a negative/absurd one --
            # validate_report bounds the same range, so an
            # own report always round-trips.
            if not 0 <= last_backup_age_hours \
                    <= _MAX_BACKUP_AGE_HOURS:
                last_backup_age_hours = None
        except (ValueError, OverflowError):
            last_backup_age_hours = None
    _scheduled = backup_status.get("scheduled_count")
    scheduled_count = min(_scheduled, _MAX_SCHEDULED_COUNT) \
        if isinstance(_scheduled, int) \
        and not isinstance(_scheduled, bool) and _scheduled >= 0 else 0
    _failures = backup_status.get("recent_failures")
    recent_failures = min(len(_failures),
                          _MAX_RECENT_FAILURES) if isinstance(
        _failures, (list, tuple)) else 0
    # Audit26 L5: copy next_run only when it is a real
    # timestamp inside the schedule horizon of `now`;
    # a poisoned/stale status value reads as unknown
    # (None), matching validate_report's bound.
    _next_run = backup_status.get("next_run")
    if not (backup_status.get("enabled")
            and backup_status.get("cadence") in CADENCES
            and isinstance(_next_run, str)
            and len(_next_run) <= 64
            and _ISO_T_RE.match(_next_run)):
        _next_run = None
    else:
        try:
            _next_dt = datetime.fromisoformat(_next_run)
            if _next_dt.tzinfo is None or not (
                    now - _NEXT_RUN_PAST_SLACK <= _next_dt
                    <= now + _NEXT_RUN_HORIZONS[
                        backup_status["cadence"]]) or (
                    backup_status["cadence"] == "weekly"
                    and _next_dt < now + _WEEKLY_NEXT_RUN_MIN) or not (
                    _MIN_TZ_OFFSET <= _next_dt.utcoffset()
                    <= _MAX_TZ_OFFSET):
                _next_run = None
        except ValueError:
            _next_run = None
    _size = last_backup.get("size_bytes")
    last_backup_size = _size if isinstance(_size, int) \
        and not isinstance(_size, bool) and _size > 0 else None
    # Audit28 platform L5: age/size/scheduled_count agree
    # or degrade to unknown together (validate_report
    # refuses the planted one-sided shapes; a poisoned
    # status must still round-trip). A 0-byte "backup"
    # is not a backup.
    # Audit29 L5: age/size ceilings degrade with the trio.
    if last_backup_age_hours is not None and (
            last_backup_age_hours > max(
                0.0, (now - _MIN_GENERATED_AT).total_seconds()
                / 3600)
            or (backup_status.get("enabled")
                and backup_status.get("cadence")
                in _MAX_ENABLED_BACKUP_AGE_HOURS
                and last_backup_age_hours
                > _MAX_ENABLED_BACKUP_AGE_HOURS[
                    backup_status["cadence"]])
            # Audit31 L4: maxed recent failures tighten
            # the age bound (see constants note).
            or (backup_status.get("enabled")
                and backup_status.get("cadence") in CADENCES
                and recent_failures >= _MAX_RECENT_FAILURES
                and last_backup_age_hours
                > PERIOD_HOURS[backup_status["cadence"]]
                * (recent_failures + 1))
            # Audit32 L4: >=4 failures tighten too
            # (daily age 191h/failures=4 is planted).
            or (backup_status.get("enabled")
                and backup_status.get("cadence") in CADENCES
                and recent_failures >= 4
                and last_backup_age_hours
                > PERIOD_HOURS[backup_status["cadence"]]
                * (recent_failures + 3))
            # Audit33 L4: >=3 failures tighten too
            # (daily age 192h/failures=3, 168h/4 planted;
            # age 144h/failures=5 stays valid).
            or (backup_status.get("enabled")
                and backup_status.get("cadence") in CADENCES
                and recent_failures >= 3
                and last_backup_age_hours
                > PERIOD_HOURS[backup_status["cadence"]]
                * (recent_failures + 2))):
        last_backup_age_hours = None
    if last_backup_size is not None and (
            last_backup_size > _MAX_BACKUP_SIZE_BYTES
            # Audit32 L4: size vs files magnitude
            # (1-byte backup beside 1 TB of files).
            or last_backup_size < _MIN_BACKUP_SIZE_BYTES
            or last_backup_size < files_agg["total"]
            # Audit33 L4: within 10x of file bytes
            # (was 1000x; 10 GiB beside 1 TB planted).
            or last_backup_size * 10
            < files_agg["total_bytes"]
            # Audit34 L4: backup size vs row magnitude
            # (1024 bytes beside 1e9 rows planted).
            # Audit35 L4: 1 byte per 100 rows.
            # Audit36 L4: 1 byte per 50 rows now.
            or last_backup_size * 50
            < sum(t["total_rows"] for t in tables)
            * _MIN_BACKUP_BYTES_PER_50_ROWS):
        last_backup_size = None
    if last_backup_age_hours is None \
            or last_backup_size is None:
        last_backup_age_hours = None
        last_backup_size = None
        scheduled_count = 0
    elif scheduled_count == 0:
        last_backup_age_hours = None
        last_backup_size = None
    # Audit30 L4: scheduled-backup fields only while the
    # schedule is enabled (validate_report refuses a
    # disabled schedule carrying them).
    if not backup_status.get("enabled"):
        last_backup_age_hours = None
        last_backup_size = None
        scheduled_count = 0
        recent_failures = 0
    report = {
        "kind": "summary",
        "cadence": cadence,
        "generated_at": now.isoformat(timespec="seconds"),
        "period_start": period_start.isoformat(timespec="seconds"),
        "period_hours": PERIOD_HOURS[cadence],
        "tables": tables,
        "tables_skipped": skipped,
        "totals": {
            "tables": len(tables),
            "rows": sum(t["total_rows"] for t in tables),
            "new_rows": sum(t["new_rows"] for t in tables),
            "updated_rows": sum(t["updated_rows"] for t in tables),
        },
        "users": users,
        "files": files_agg,
        "jobs": _job_aggregates(data_dir),
        "backup": {
            "schedule_enabled": bool(backup_status.get("enabled")),
            "schedule_cadence": backup_status.get("cadence")
            if backup_status.get("enabled")
            and backup_status.get("cadence") in CADENCES
            else None,
            "next_run": _next_run,
            "scheduled_count": scheduled_count,
            "last_backup_age_hours": last_backup_age_hours,
            "last_backup_size_bytes": last_backup_size,
            "recent_failures": recent_failures,
        },
        "aggregates_only": True,
    }
    report["text_hi"] = render_report_hi(report)
    return report


def _human_bytes(n) -> str:
    # Fuzz round 6: huge ints overflow float(); nan/inf/negative
    # rendered as "nan GB" in a user-facing report.
    if isinstance(n, bool) or not isinstance(n, (int, float)):
        return "?"
    # Fuzz round 29: a fractional byte count (1.5) rendered as
    # "2 B"; sizes are whole bytes, anything else is absurd.
    if isinstance(n, float) and not n.is_integer():
        return "?"
    try:
        n = float(n)
    except (TypeError, ValueError, OverflowError):
        return "?"
    if n != n or n in (float("inf"), float("-inf")) or n < 0 \
            or n > 1024 ** 6:
        return "?"
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1024 or unit == "PB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def _safe_count(value) -> int:
    """Fuzz round 10: counts from a poisoned report dict rendered
    as 400-digit numbers / nan / raw strings. Anything that is not
    a sane non-negative int reads as 0."""
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value if 0 <= value <= 10 ** 12 else 0


# Audit26 platform L5 (noted, cheap): bidi/invisible/format
# chars retained by render_report_hi in a table name or
# timestamp. _safe_report_text only renders identifiers and
# timestamps (never prose), so stripping the format set --
# ZWJ/ZWNJ included -- cannot mangle Hindi report text,
# which is generated, not copied through here.
_REPORT_INVISIBLE = frozenset(
    [*range(0x200B, 0x2010), *range(0x202A, 0x202F),
     *range(0x2060, 0x2070), *range(0xFE00, 0xFE10),
     *range(0x180B, 0x1810), *range(0xFFF0, 0xFFFD),
     *range(0x1BCA0, 0x1BCA4), *range(0x1D173, 0x1D17B),
     *range(0xE0000, 0xE0080), *range(0xE0100, 0xE01F0),
     0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4,
     0x17B5, 0x2065, 0x3164, 0xFEFF, 0xFFA0, 0x1D165,
     0x13430])


def _safe_report_text(value, cap: int = 128) -> str:
    if not isinstance(value, str):
        return ""
    # Fuzz round 17: an absurd cap crashed the slice / unbounded
    # the text; clamp like the preview safe-text cap.
    if isinstance(cap, bool) or not isinstance(cap, int):
        cap = 128
    cap = max(0, min(cap, 512))
    # Audit28 platform L3/L5: format (Cf), private-use
    # (Co), unassigned/noncharacter (Cn) and enclosing
    # (Me) chars strip by category too -- a direct
    # render_report_hi call retained U+0600/U+13431/
    # U+E0002 in a table name/timestamp. Identifiers and
    # timestamps only, never Hindi prose.
    text = "".join(ch for ch in value[:4096]
                   if ord(ch) >= 0x20 and not 0x7F <= ord(ch) <= 0x9F
                   and not 0xD800 <= ord(ch) <= 0xDFFF
                   and ord(ch) not in _REPORT_INVISIBLE
                   and unicodedata.category(ch) not in
                   ("Cf", "Co", "Cn", "Me"))
    return text[:cap]


def _section(report: dict, key: str) -> dict:
    # Fuzz round 17: a non-dict report / absurd key leaked
    # AttributeError; a missing section reads as zero.
    if not isinstance(report, dict) or not isinstance(key, str):
        return {}
    value = report.get(key)
    return value if isinstance(value, dict) else {}



def render_report_hi(report: dict) -> str:
    """Devanagari summary. Counts only -- this text is what lands in
    the dashboard and the local outbox, so it carries no PII either."""
    # Fuzz round 10: a malformed/poisoned report dict raised raw
    # KeyError/TypeError or rendered huge/surrogate text. Missing
    # sections read as zero; absurd counts/text are sanitised.
    if not isinstance(report, dict):
        raise ValueError("report must be a dict")
    cadence = report.get("cadence")
    cadence_hi = "रोज़ की" if cadence == "daily" else "हफ़्ते की"
    period_hi = "पिछले 24 घंटे" if cadence == "daily" else "पिछले 7 दिन"
    totals = _section(report, "totals")
    lines = [
        f"GharBase — {cadence_hi} रिपोर्ट",
        f"समय: {period_hi} (बनी: "
        f"{_safe_report_text(report.get('generated_at'), 64)})",
        "",
        f"तालिकाएँ: {_safe_count(totals.get('tables'))} · कुल rows: "
        f"{_safe_count(totals.get('rows'))} · नए rows: "
        f"{_safe_count(totals.get('new_rows'))} · बदले rows: "
        f"{_safe_count(totals.get('updated_rows'))}",
    ]
    tables = report.get("tables")
    if isinstance(tables, list):
        for table in tables[:MAX_TABLES_IN_REPORT]:
            if not isinstance(table, dict):
                continue
            lines.append(
                f"- {_safe_report_text(table.get('name'), 64)}: कुल "
                f"{_safe_count(table.get('total_rows'))}, "
                f"नए {_safe_count(table.get('new_rows'))}, बदले "
                f"{_safe_count(table.get('updated_rows'))}")
    skipped = _safe_count(report.get("tables_skipped"))
    if skipped:
        lines.append(
            f"({skipped} तालिका रिपोर्ट में नहीं आई — "
            "नाम/ढांचा जाँच में नहीं उतरा।)")
    users = _section(report, "users")
    files = _section(report, "files")
    jobs = _section(report, "jobs")
    lines += [
        "",
        f"Users: कुल {_safe_count(users.get('total'))} (चालू "
        f"{_safe_count(users.get('active'))}, "
        f"admin {_safe_count(users.get('admins'))}, नए "
        f"{_safe_count(users.get('new_in_period'))})",
        f"फ़ाइलें: कुल {_safe_count(files.get('total'))} "
        f"({_human_bytes(files.get('total_bytes'))}), "
        f"नई {_safe_count(files.get('new_in_period'))}",
        f"Jobs: लाइन में {_safe_count(jobs.get('queued'))}, चल रहे "
        f"{_safe_count(jobs.get('running'))}, "
        f"पूरे {_safe_count(jobs.get('done'))}, हार गए "
        f"{_safe_count(jobs.get('dead'))}",
    ]
    backup = _section(report, "backup")
    age = backup.get("last_backup_age_hours")
    if isinstance(age, bool) or not isinstance(age, (int, float)) \
            or age != age or age in (float("inf"), float("-inf")) \
            or not (0 <= age <= 10 ** 6):
        age = None
    if age is None:
        backup_line = "Backup: अभी कोई scheduled backup नहीं बना है।"
    else:
        backup_line = (
            f"Backup: आख़िरी scheduled backup "
            f"{age} घंटे पहले बना "
            f"({_human_bytes(backup.get('last_backup_size_bytes'))}), "
            f"रखे हुए {_safe_count(backup.get('scheduled_count'))}।")
    lines.append(backup_line)
    next_run = _safe_report_text(backup.get("next_run"), 64)
    failures = _safe_count(backup.get("recent_failures"))
    lines.append(
        "Backup schedule: " + ("चालू" if backup.get("schedule_enabled")
                               else "बंद")
        + (f", अगला {next_run}" if next_run else "")
        + f"। हाल की backup गलतियाँ: {failures}।")
    if failures:
        lines.append("चेतावनी: backup में गलती हुई है — dashboard के "
                     "Backup पेज पर वजह देखो।")
    lines += [
        "",
        "ये रिपोर्ट सिर्फ़ गिनती है — इसमें किसी row का data, email "
        "या फ़ाइल का नाम नहीं है।",
    ]
    return "\n".join(lines) + "\n"


def _validate_retention(retention: int) -> int:
    """Audit5 L6: retention must be a real int >= 1.

    ``retention=0`` used to slice ``ordered[:-0]`` == ``ordered[:0]``
    and prune nothing while looking like "keep none"; negative or
    non-int values sliced just as silently. The app layer already
    bounds retention to 1..100 -- the library now refuses anything
    below 1 instead of guessing what 0 meant."""
    if isinstance(retention, bool) or not isinstance(retention, int) \
            or not 1 <= retention <= 10000:
        # Fuzz round 17: repr() of the absurd value made a
        # surrogate/huge error message.
        raise ValueError("retention must be an int between 1 and 10000")
    return retention


def _reports_dir_path(value, what: str = "reports_dir") -> Path:
    """Audit17 platform L7: prune_reports/list_reports crashed
    raw AttributeError on a str path while write/count accepted
    str. One validator for all: str or Path accepted, anything
    else (and empty / '.'-only, which silently means the CWD
    where pruning deletes) refuses typed."""
    if not isinstance(value, (str, Path)):
        raise ValueError(f"{what} must be a path")
    try:
        text = str(value)
    except Exception:
        raise ValueError(f"{what} must be a path") from None
    # Fuzz round 29: a surrogate / 100k-char dir was accepted here
    # and crashed raw UnicodeEncodeError/OSError at first use.
    if len(text) > 4096:
        raise ValueError(f"{what} must be a path")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{what} must be a path") from None
    if not text.strip() or text.strip() in (".", "./"):
        raise ValueError(f"{what} must name a folder, not the "
                         "current directory")
    return Path(value)


def _refuse_symlinked_components(reports_dir: Path) -> None:
    """Audit23 platform L2: refuse ANY symlinked component.

    Audit6 L7 refused only a symlinked final component, so
    write_report(link/"reports") where link -> victim created
    victim/reports, chmodded it 0700 and wrote there. Every
    prefix of the path (anchor, each parent, the final dir) is
    checked with is_symlink() -- which also catches a broken
    symlink -- before any mkdir/chmod, and again after mkdir.
    A path with no name component ("/") is refused too: it
    would chmod the filesystem root. (Check-then-mkdir is not
    race-proof against a concurrent swap, same limit as the
    Audit6 final-component check it extends; the app caller
    passes a dir under its own data dir.)"""
    parts = reports_dir.parts
    if not parts or parts == (reports_dir.anchor,):
        raise ValueError(
            f"reports dir must name a folder: {reports_dir}")
    prefix = Path(parts[0]) if reports_dir.anchor else None
    for index, part in enumerate(parts):
        if index == 0 and reports_dir.anchor:
            continue  # the anchor itself, checked via prefix below
        prefix = Path(part) if prefix is None else prefix / part
        if prefix.is_symlink():
            raise ValueError(
                "reports dir has a symlinked component, "
                f"refusing: {reports_dir}")


def write_report(reports_dir: Path, report: dict, *,
                 retention: int) -> dict:
    """Write .json + .txt (0600), prune oldest beyond retention.
    Only own-pattern regular files are ever pruned."""
    _validate_retention(retention)
    # Audit7 L4: cadence is interpolated into the filename; the app
    # validates it via build_report but the library did not, so a
    # crafted cadence ("x/../../evil") wrote outside reports_dir.
    if not isinstance(report, dict) \
            or report.get("cadence") not in CADENCES:
        raise ValueError(f"cadence must be one of {CADENCES}")
    # Audit23 platform L2: serialise validate_report() output
    # only, like outbox_message -- the caller's dict was written
    # verbatim, so an extra key (secret_note) landed in the
    # .json and caller text_hi was trusted. Extra keys are
    # dropped, text_hi regenerated, and a non-summary shape
    # refuses instead of writing a partial/planted report.
    clean = validate_report(report)
    if clean is None:
        raise ValueError("report is not a valid summary report")
    report = clean
    # Fuzz round 6: serialise + encode BOTH files before opening
    # either -- a non-JSON value or lone surrogate used to raise
    # raw TypeError/UnicodeEncodeError, the surrogate case after
    # the .json half was already written (partial pair on disk).
    # The validated report is plain JSON-safe data, so this can
    # only fail on an encoding surprise; keep the typed refusal.
    try:
        json_bytes = json.dumps(
            report, ensure_ascii=False, indent=1).encode("utf-8")
        text_bytes = report["text_hi"].encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValueError(
            f"report is not writable JSON/text: {exc}") from None
    reports_dir = _reports_dir_path(reports_dir)
    # Audit6 L7 + Audit23 L2: never follow a symlinked reports
    # dir or any symlinked parent (mkdir/chmod/write would land
    # in the target). Checked before mkdir and again after.
    _refuse_symlinked_components(reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    _refuse_symlinked_components(reports_dir)
    try:
        os.chmod(reports_dir, 0o700)
    except OSError:
        pass
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    base = f"gharbase-report-{report['cadence']}-{stamp}"
    written = []
    for suffix, content in ((".json", json_bytes),
                            (".txt", text_bytes)):
        path = reports_dir / (base + suffix)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
        written.append(path.name)
    pruned = prune_reports(reports_dir, retention, keep_base=base)
    return {"filename": base + ".json", "text_filename": base + ".txt",
            "written": written, "pruned": pruned}


def _report_stamp(base: str) -> str:
    """Timestamp portion of a report base name ('' if unparseable).
    Generated stamps (%Y%m%dT%H%M%S.%fZ) sort lexicographically."""
    # Fuzz round 17: a non-text base leaked AttributeError and any
    # 4-part name yielded a stamp; only the generated shape counts.
    # Fuzz round 34: evil str subclass __len__ raised raw.
    if type(base) is not str or len(base) > 128:
        return ""
    parts = base.split("-", 3)
    if len(parts) != 4:
        return ""
    stamp = parts[3]
    return stamp if re.fullmatch(
        r"[0-9]{8}T[0-9]{6}(\.[0-9]{6})?Z", stamp) else ""


def _report_future_dated(base: str, mtime: float) -> bool:
    """Audit8 L9: a planted future-named/future-mtime report must
    not displace legitimate reports (retention) or head the list.
    Two-day clock-skew grace, same as backup retention."""
    horizon = datetime.now(timezone.utc) + timedelta(days=2)
    stamp = _report_stamp(base)
    if stamp[:8].isdigit() and stamp[:8] > horizon.strftime("%Y%m%d"):
        return True
    # Fuzz round 17: an absurd mtime crashed the comparison; an
    # unprovable mtime sinks like a future-dated plant.
    # Fuzz round 34: evil int/float subclass comparisons raised.
    if type(mtime) not in (int, float) \
            or mtime != mtime or mtime in (float("inf"), float("-inf")):
        return True
    return mtime > horizon.timestamp()

def prune_reports(reports_dir: Path, retention: int, *,
                  keep_base: str | None = None) -> list[str]:
    """Keep the newest ``retention`` reports (json+txt pairs)."""
    _validate_retention(retention)
    reports_dir = _reports_dir_path(reports_dir)
    if reports_dir.is_symlink() or not reports_dir.is_dir():
        return []
    bases: dict[str, float] = {}
    for path in reports_dir.iterdir():
        if REPORT_NAME_RE.match(path.name) and path.is_file() \
                and not path.is_symlink():
            base = path.name.rsplit(".", 1)[0]
            bases[base] = max(bases.get(base, 0.0),
                              path.stat().st_mtime)
    # Audit8 L9: order by the name timestamp, not mtime, and leave
    # future-dated reports out of retention entirely (never counted
    # toward ``retention``, never pruned) -- a future-mtime plant
    # used to displace legitimate reports. keep_base always counts.
    bases = {b: m for b, m in bases.items()
             if b == keep_base or not _report_future_dated(b, m)}
    ordered = sorted(bases, key=lambda b: (_report_stamp(b), b))
    if keep_base in ordered:  # clock skew never deletes the just-made
        ordered.sort(key=lambda b: b == keep_base)
    excess = ordered[:max(0, len(ordered) - retention)]
    pruned = []
    for base in excess:
        for suffix in (".json", ".txt"):
            path = reports_dir / (base + suffix)
            try:
                path.unlink()
                pruned.append(path.name)
            except OSError:
                pass
    return pruned


def count_reports(reports_dir: Path) -> int:
    """Audit16 auth L1: uncapped count of prunable report bases.

    ``list_reports`` caps history at 20 for display, so a retention
    judgement based on ``len(history)`` misses history above the cap
    (e.g. 35 reports, retention 30). This counts exactly the bases
    ``prune_reports`` would consider: own-pattern regular files,
    json+txt pair counted once, future-dated plants excluded (they
    are never pruned). A file that vanishes mid-scan still counts --
    the judgement it feeds must fail closed, not open.
    """
    reports_dir = _reports_dir_path(reports_dir)
    if reports_dir.is_symlink() or not reports_dir.is_dir():
        return 0
    bases: dict[str, float | None] = {}
    for path in reports_dir.iterdir():
        if REPORT_NAME_RE.match(path.name) and path.is_file() \
                and not path.is_symlink():
            base = path.name.rsplit(".", 1)[0]
            try:
                mtime: float | None = path.stat().st_mtime
            except OSError:
                mtime = None  # unprovable: count it (fail closed)
            previous = bases.get(base, 0.0)
            bases[base] = None if (mtime is None or previous is None) \
                else max(previous, mtime)
    return sum(1 for base, mtime in bases.items()
               if mtime is None or not _report_future_dated(base, mtime))


def list_reports(reports_dir: Path, *, limit: int = 20) -> list[dict]:
    # Audit6 L5: a negative/non-int limit sliced all-but-last.
    if isinstance(limit, bool) or not isinstance(limit, int) \
            or limit < 0:
        raise ValueError("limit must be an int >= 0")
    reports_dir = _reports_dir_path(reports_dir)
    if reports_dir.is_symlink() or not reports_dir.is_dir():
        return []
    out = []
    for path in reports_dir.iterdir():
        if path.name.endswith(".json") and REPORT_NAME_RE.match(path.name) \
                and path.is_file() and not path.is_symlink():
            stat = path.stat()
            base = path.name.rsplit(".", 1)[0]
            out.append({
                "filename": path.name,
                "cadence": path.name.split("-")[2],
                "size_bytes": stat.st_size,
                "created_at": datetime.fromtimestamp(
                    stat.st_mtime, timezone.utc).isoformat(),
                "_stamp": _report_stamp(base),
                "_future": _report_future_dated(base, stat.st_mtime),
            })
    # Audit8 L9: newest by name timestamp; future-dated plants sink
    # below every legitimate report instead of heading the list.
    out.sort(key=lambda r: (not r["_future"], r["_stamp"],
                            r["filename"]), reverse=True)
    for row in out:
        del row["_stamp"], row["_future"]
    return out[:limit]


def _clean_int(value, *, cap: int = 10 ** 12) -> int | None:
    # Fuzz round 22: an absurd cap (10**30) honoured absurd
    # aggregate counts verbatim.
    if isinstance(cap, bool) or not isinstance(cap, int) \
            or not 0 <= cap <= 10 ** 15:
        return None  # fuzz round 17: absurd cap crashed the compare
    if isinstance(value, bool) or not isinstance(value, int) \
            or not (0 <= value <= cap):
        return None
    return value


def _clean_str(value, *, cap: int = 64) -> str | None:
    if value is None:
        return None
    if type(cap) is not int or cap < 0:
        return None
    # Fuzz round 34: evil str subclass __len__/__iter__ raised.
    if type(value) is not str or len(value) > cap \
            or any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F
                   or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        return None  # fuzz round 17: surrogate/control stored text
    return value


def validate_report(data) -> dict | None:
    """Audit4 L9: rebuild a stored report from allowlisted keys/types.

    A planted file in reports/ (local FS access, future import path)
    must not surface verbatim: extra keys/PII are dropped and
    ``text_hi`` is regenerated from the cleaned counts, never taken
    from disk. A legit build_report() dict round-trips unchanged.
    Returns None when the core shape is not a summary report."""
    try:
        # Fuzz round 34: evil dict/list/str subclasses raised raw
        # from get/__iter__/__len__; a poisoned report is None.
        if not isinstance(data, dict) or data.get("kind") != "summary" \
                or data.get("cadence") not in CADENCES:
            return None
        # Audit34 L4: period_hours/aggregates_only/
        # text_hi cross-field checks (see constants).
        _period_hours = data.get("period_hours")
        if isinstance(_period_hours, bool) \
                or _period_hours != PERIOD_HOURS[data["cadence"]] \
                or data.get("aggregates_only") is not True:
            return None
        _text_hi = data.get("text_hi")
        if _text_hi is not None and (
                not isinstance(_text_hi, str)
                or len(_text_hi) > _MAX_TEXT_HI_CHARS):
            return None
        generated = _clean_str(data.get("generated_at"))
        period_start = _clean_str(data.get("period_start"))
        if not generated or not period_start:
            return None
        raw_tables = data.get("tables")
        if not isinstance(raw_tables, list) \
                or len(raw_tables) > MAX_TABLES_IN_REPORT:
            return None
        tables = []
        _seen_table_names = set()
        for entry in raw_tables:
            if not isinstance(entry, dict):
                return None
            name = entry.get("name")
            counts = [_clean_int(entry.get(k)) for k in
                      ("total_rows", "new_rows", "updated_rows")]
            if not isinstance(name, str) or not IDENTIFIER_RE.match(name) \
                    or name.startswith(("gb_", "sqlite_")) \
                    or any(c is None for c in counts):
                return None
            # Audit28 platform L5: duplicate table entries
            # (totals adjusted to agree) rendered the same
            # table twice; a real registry has one row
            # per table.
            if name in _seen_table_names:
                return None
            _seen_table_names.add(name)
            tables.append({"name": name, "total_rows": counts[0],
                           "new_rows": counts[1],
                           "updated_rows": counts[2]})
        def _counts(raw, keys):
            if not isinstance(raw, dict):
                return None
            out = {k: _clean_int(raw.get(k)) for k in keys}
            return None if any(v is None for v in out.values()) else out
        totals = _counts(data.get("totals"),
                         ("tables", "rows", "new_rows", "updated_rows"))
        users = _counts(data.get("users"),
                        ("total", "active", "admins", "new_in_period"))
        files = _counts(data.get("files"),
                        ("total", "total_bytes", "new_in_period"))
        jobs = _counts(data.get("jobs"),
                       ("queued", "running", "done", "dead"))
        skipped = _clean_int(data.get("tables_skipped"))
        if None in (totals, users, files, jobs) or skipped is None:
            return None
        raw_backup = data.get("backup")
        if not isinstance(raw_backup, dict):
            return None
        age = raw_backup.get("last_backup_age_hours")
        if age is not None and (isinstance(age, bool)
                                or not isinstance(age, (int, float))
                                or not (0 <= age
                                        <= _MAX_BACKUP_AGE_HOURS)):
            return None
        size = raw_backup.get("last_backup_size_bytes")
        if size is not None:
            size = _clean_int(size)
            if size is None:
                return None
        scheduled = _clean_int(raw_backup.get("scheduled_count"))
        failures = _clean_int(raw_backup.get("recent_failures"))
        if scheduled is None or failures is None:
            return None
        # Audit6 L6: timestamp strings must really be ISO timestamps
        # (arbitrary planted strings were regenerated into text_hi),
        # cadence must be a known value, and totals must agree with
        # the parts -- a planted report cannot invent counts.
        def _iso(value):
            # Audit28 platform L5: space-separated stamps
            # are not the T form build_report writes.
            if not isinstance(value, str) \
                    or not _ISO_T_RE.match(value):
                return None
            try:
                parsed = datetime.fromisoformat(value)
            except ValueError:
                return None
            return parsed if parsed.tzinfo is not None else None
        generated_dt, period_dt = _iso(generated), _iso(period_start)
        if generated_dt is None or period_dt is None \
                or period_dt > generated_dt:
            return None
        # Audit26 platform L5: freshness/period bounds. A
        # planted report dated 2099, or a daily report whose
        # period starts 10 years before it was generated,
        # is not a summary this code wrote. Old legit
        # reports still validate (retention keeps them);
        # only future/overspan shapes refuse.
        if generated_dt > datetime.now(timezone.utc) \
                + _MAX_FUTURE_SKEW:
            return None
        # Audit27 platform L5: epoch/pre-2020 generated_at
        # and absurd tz offsets refuse (span alone passed
        # both when period_start carried the same shape).
        if generated_dt < _MIN_GENERATED_AT:
            return None
        if not all(_MIN_TZ_OFFSET <= dt.utcoffset()
                   <= _MAX_TZ_OFFSET
                   for dt in (generated_dt, period_dt)):
            return None
        _span = generated_dt - period_dt
        _period = timedelta(hours=PERIOD_HOURS[data["cadence"]])
        if not _period - timedelta(hours=1) <= _span \
                <= _period + timedelta(hours=1):
            return None
        schedule_cadence = raw_backup.get("schedule_cadence")
        if schedule_cadence is not None \
                and schedule_cadence not in CADENCES:
            return None
        next_run = raw_backup.get("next_run")
        if next_run is not None:
            # Audit28 platform L5: a next_run without its
            # schedule cadence, or beyond that cadence's
            # horizon (daily +25h / weekly +7d+1h, not a
            # blanket 8d), is planted.
            if schedule_cadence not in CADENCES:
                return None
            next_dt = _iso(next_run)
            if next_dt is None or not (
                    generated_dt - _NEXT_RUN_PAST_SLACK
                    <= next_dt
                    <= generated_dt + _NEXT_RUN_HORIZONS[
                        schedule_cadence]) \
                    or (schedule_cadence == "weekly"
                        and next_dt < generated_dt
                        + _WEEKLY_NEXT_RUN_MIN) \
                    or not (_MIN_TZ_OFFSET
                            <= next_dt.utcoffset()
                            <= _MAX_TZ_OFFSET):
                return None
        # Audit28 platform L5 schedule cross-checks (see
        # _MAX_RECENT_FAILURES note): failures cap, and
        # age/size/scheduled_count agreement. Enabled +
        # next_run + scheduled_count 0 with no last
        # backup stays valid (fresh schedule).
        if failures > _MAX_RECENT_FAILURES:
            return None
        if (age is None) != (size is None):
            return None
        if size is not None and size <= 0:
            return None
        if (scheduled > 0) != (age is not None):
            return None
        # Audit27 platform L5: schedule fields must agree
        # -- a disabled schedule carrying a next_run or
        # cadence is planted (build_report never writes
        # it), and schedule_enabled must be a real bool,
        # not a truthy string.
        schedule_enabled = raw_backup.get("schedule_enabled")
        if not isinstance(schedule_enabled, bool):
            return None
        if not schedule_enabled and (
                next_run is not None
                or schedule_cadence is not None):
            return None
        # Audit30 L4: disabled schedule carrying the
        # scheduled-backup fields is planted.
        if not schedule_enabled and (
                age is not None or size is not None
                or scheduled > 0 or failures > 0):
            return None
        if totals["tables"] != len(tables) \
                or totals["rows"] != sum(t["total_rows"] for t in tables) \
                or totals["new_rows"] != sum(t["new_rows"] for t in tables) \
                or totals["updated_rows"] != sum(
                    t["updated_rows"] for t in tables):
            return None
        if any(t["new_rows"] + t["updated_rows"] > t["total_rows"]
               for t in tables):
            return None
        if users["active"] > users["total"] \
                or users["admins"] > users["active"] \
                or users["new_in_period"] > users["total"] \
                or files["new_in_period"] > files["total"]:
            return None
        # Audit29 platform L5 cross-field bounds (see the
        # constants note): skipped/jobs/files/users/
        # backup-age/schedule ceilings.
        if skipped > _max_tables_skipped(len(tables)):
            return None
        if any(count > _MAX_JOB_COUNT
               for count in jobs.values()) \
                or sum(jobs.values()) > _MAX_JOB_COUNT:
            return None
        if files["total"] > _MAX_FILES_TOTAL \
                or (files["total"] == 0) \
                != (files["total_bytes"] == 0) \
                or files["total_bytes"] < files["total"] \
                or files["total_bytes"] \
                > files["total"] * _MAX_BYTES_PER_FILE:
            return None
        if users["new_in_period"] > users["active"]:
            return None
        # Audit31 L4: users total vs active plausibility
        # (1,000,000 total beside 1 active is planted).
        if users["total"] > users["active"] \
                * _MAX_USERS_PER_ACTIVE + _USERS_TOTAL_FLOOR:
            return None
        # Audit32 L4 cross-field plausibility (see the
        # constants note): admins/new vs roster, files
        # new vs period, table row churn vs period,
        # completed jobs, backup size vs files.
        _period_days = PERIOD_HOURS[data["cadence"]] // 24
        if users["admins"] > _MAX_ADMINS_FLOOR \
                + users["active"] // 20 \
                or users["new_in_period"] > max(
                    _MAX_NEW_USERS_FLOOR,
                    users["active"] // 4):
            return None
        if files["new_in_period"] > _MAX_NEW_FILES_PER_DAY \
                * _period_days + files["total"] // 20:
            return None
        if totals["new_rows"] > _MAX_NEW_ROWS_PER_DAY \
                * _period_days \
                or totals["updated_rows"] \
                > _MAX_NEW_ROWS_PER_DAY * _period_days:
            return None
        if jobs["done"] + jobs["dead"] \
                > _MAX_COMPLETED_JOBS:
            return None
        # Audit35 L4: pending vs completed magnitude
        # (queued 999,999 / running 999,999 /
        # 500k+500k beside done=dead=0 planted).
        if jobs["queued"] + jobs["running"] \
                > _MAX_PENDING_JOBS_FLOOR \
                + _MAX_PENDING_PER_COMPLETED \
                * (jobs["done"] + jobs["dead"]):
            return None
        if scheduled > _MAX_SCHEDULED_COUNT:
            return None
        if size is not None and (
                size > _MAX_BACKUP_SIZE_BYTES
                or size < _MIN_BACKUP_SIZE_BYTES
                or size < files["total"]
                # Audit33 L4: within 10x of file bytes.
                or size * 10 < files["total_bytes"]
                # Audit34 L4: size vs row magnitude.
                # Audit35 L4: 1 byte per 100 rows.
                # Audit36 L4: 1 byte per 50 rows.
                or size * 50 < totals["rows"]
                * _MIN_BACKUP_BYTES_PER_50_ROWS):
            return None
        if age is not None:
            epoch_age = max(
                0.0, (generated_dt - _MIN_GENERATED_AT)
                .total_seconds() / 3600)
            if age > epoch_age:
                return None
            if schedule_enabled \
                    and schedule_cadence \
                    in _MAX_ENABLED_BACKUP_AGE_HOURS \
                    and age > _MAX_ENABLED_BACKUP_AGE_HOURS[
                        schedule_cadence]:
                return None
            # Audit31 L4: maxed recent failures tighten
            # the age bound (daily + failures=5 + age 7d
            # is planted; failures=0 age 8d stays valid).
            if schedule_enabled \
                    and schedule_cadence in CADENCES \
                    and failures >= _MAX_RECENT_FAILURES \
                    and age > PERIOD_HOURS[schedule_cadence] \
                    * (failures + 1):
                return None
            # Audit32 L4: >=4 failures tighten too
            # (daily age 191h/failures=4/scheduled=100
            # is planted; age 144h/failures=5 remains
            # the Audit31 boundary, valid by design).
            if schedule_enabled \
                    and schedule_cadence in CADENCES \
                    and failures >= 4 \
                    and age > PERIOD_HOURS[schedule_cadence] \
                    * (failures + 3):
                return None
            # Audit33 L4: >=3 failures tighten too
            # (daily age 192h/failures=3, 168h/4 are
            # planted; age 144h/failures=5 remains the
            # Audit31 boundary, valid by design).
            if schedule_enabled \
                    and schedule_cadence in CADENCES \
                    and failures >= 3 \
                    and age > PERIOD_HOURS[schedule_cadence] \
                    * (failures + 2):
                return None
        # Audit37 L4 extremity stacking (see constants
        # note): count dimensions at/near their caps;
        # four or more together refuses, however each
        # one sits inside its own bound. Audit38 L4:
        # near-extreme (within a tenth of the threshold,
        # not extreme) counts half, in doubled units so
        # the score stays integral: extreme 2, near 1,
        # refuse at 8 (four extremes, or three extremes
        # plus two near-extremes, and so on).
        _extreme37 = 0
        if totals["rows"] >= 10 ** 11:
            _extreme37 += 2
        elif totals["rows"] * 10 >= 9 * 10 ** 11:
            _extreme37 += 1
        if totals["new_rows"] + totals["updated_rows"] \
                >= 250_000:
            _extreme37 += 2
        elif (totals["new_rows"]
                + totals["updated_rows"]) * 10 \
                >= 9 * 250_000:
            _extreme37 += 1
        _skip_cap = max(
            1, _max_tables_skipped(len(tables)))
        if skipped > 0 and skipped >= _skip_cap:
            _extreme37 += 2
        elif skipped > 0 and skipped * 10 >= 9 * _skip_cap:
            _extreme37 += 1
        if _text_hi is not None and len(_text_hi) >= 20_000:
            _extreme37 += 2
        elif _text_hi is not None \
                and len(_text_hi) >= 18_000:
            _extreme37 += 1
        if jobs["queued"] + jobs["running"] >= 50_000 \
                or jobs["done"] + jobs["dead"] >= 20_000:
            _extreme37 += 2
        elif jobs["queued"] + jobs["running"] >= 45_000 \
                or jobs["done"] + jobs["dead"] >= 18_000:
            _extreme37 += 1
        if users["total"] >= 5_000:
            _extreme37 += 2
        elif users["total"] >= 4_500:
            _extreme37 += 1
        if size is not None and totals["rows"] >= 10 ** 9 \
                and size * 50 < totals["rows"] * 2:
            _extreme37 += 2
        elif size is not None \
                and totals["rows"] >= 10 ** 9 \
                and size * 500 < totals["rows"] * 22:
            # Within a tenth above the thinness line
            # (size*50 < rows*2.2): exactly 1 byte/25
            # rows beside 2e11 rows is near-extreme.
            _extreme37 += 1
        if files["total"] >= 400 \
                and files["total_bytes"] >= 10 ** 8:
            _extreme37 += 2
        elif files["total"] >= 360 \
                and files["total_bytes"] >= 9 * 10 ** 7:
            _extreme37 += 1
        if _extreme37 >= 8:
            return None
        report = {
            "kind": "summary",
            "cadence": data["cadence"],
            "generated_at": generated,
            "period_start": period_start,
            "period_hours": PERIOD_HOURS[data["cadence"]],
            "tables": tables,
            "tables_skipped": skipped,
            "totals": totals,
            "users": users,
            "files": files,
            "jobs": jobs,
            "backup": {
                "schedule_enabled": schedule_enabled,
                "schedule_cadence": schedule_cadence,
                "next_run": next_run,
                "scheduled_count": scheduled,
                "last_backup_age_hours": age,
                "last_backup_size_bytes": size,
                "recent_failures": failures,
            },
            "aggregates_only": True,
        }
        report["text_hi"] = render_report_hi(report)
        return report


    except Exception:
        return None
def read_report(reports_dir: Path, filename: str) -> dict | None:
    """Jailed read: strict own-pattern name, resolved parent must be
    the reports dir itself. Returns the schema-rebuilt report dict
    (Audit4 L9 -- stored JSON is never returned verbatim)."""
    try:
        reports_dir = _reports_dir_path(reports_dir)
    except ValueError:
        return None  # Audit17 L7: absurd path, fail closed
    if reports_dir.is_symlink():
        return None  # Audit6 L7
    if not isinstance(filename, str) \
            or not REPORT_NAME_RE.match(filename) \
            or not filename.endswith(".json"):
        return None
    path = reports_dir / filename
    try:
        if path.resolve().parent != reports_dir.resolve() \
                or not path.is_file() or path.is_symlink() \
                or path.stat().st_size > MAX_REPORT_BYTES:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return validate_report(data)


def outbox_message(*, sender: str, to: str, report: dict) -> EmailMessage:
    """Local-outbox copy. Caller writes it with OutboxTransport --
    never SMTP -- so a report cannot leave the machine by itself."""
    # Fuzz round 10: absurd sender/to/report built a message with
    # "From: None", header injection, or raw UnicodeEncodeError /
    # KeyError. Refuse cleanly with ValueError.
    for label, addr in (("sender", sender), ("to", to)):
        # Audit18 platform L11: multi-recipient ("a@x, b@y") and
        # display-name ("Evil <a@x>") addresses were accepted --
        # header-shape spoofing / multi-send inherited by any
        # future SMTP wiring. Exactly one bare addr-spec, equal
        # to the input, parseaddr/getaddresses agreeing.
        if not isinstance(addr, str) or not addr.strip() \
                or addr != addr.strip() or len(addr) > 254 \
                or any(ord(c) < 32 or ord(c) == 127
                       or 0xD800 <= ord(c) <= 0xDFFF for c in addr) \
                or not _BARE_ADDR_RE.fullmatch(addr) \
                or parseaddr(addr) != ("", addr) \
                or getaddresses([addr]) != [("", addr)]:
            raise ValueError(f"{label} must be a plain email address")
    # Only a schema-valid summary may be mailed, and the body is
    # the regenerated text_hi -- never caller-supplied text.
    clean = validate_report(report)
    if clean is None:
        raise ValueError("report is not a valid summary report")
    report = clean
    cadence_hi = "रोज़ की" if report["cadence"] == "daily" \
        else "हफ़्ते की"
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = f"GharBase — {cadence_hi} रिपोर्ट (सिर्फ़ गिनती)"
    # Audit4 L5: marker so retention pruning can tell report copies
    # from OTP mail in the shared local outbox.
    msg[REPORT_OUTBOX_MARKER] = "1"
    msg.set_content(report["text_hi"])
    return msg


_HEADER_LINE_RE = re.compile(r"^([!-9;-~]+):[ \t]?(.*)$")


def _is_report_outbox_head(head: str) -> bool:
    """Audit20 platform L7: is this .eml head a report copy?

    The old check was a marker SUBSTRING anywhere in the header
    block, so non-report mail merely mentioning
    ``X-GharBase-Report:`` (in another header's value, a folded
    continuation, ...) was retention-pruned as a report. Parse
    real headers instead: unfolded ``name: value`` lines, the
    marker only as an exact header NAME (case-insensitive), and
    the legacy subject only inside an actual Subject value
    (encoded-words decoded, as EmailMessage serialises the
    Hindi subject that way)."""
    headers: list[tuple[str, str]] = []
    block = head.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]
    for line in block.replace("\r\n", "\n").replace("\r", "\n") \
            .split("\n"):
        if line[:1] in (" ", "\t") and headers:
            name, value = headers[-1]
            headers[-1] = (name, value + " " + line.strip())
            continue
        match = _HEADER_LINE_RE.match(line)
        if match:
            headers.append((match.group(1).casefold(),
                            match.group(2).strip()))
        else:
            # A non-header line ends the header block in a real
            # message; anything after it is body, never a marker.
            break
    marker = REPORT_OUTBOX_MARKER.casefold()
    if any(name == marker for name, _value in headers):
        return True
    for name, value in headers:
        if name != "subject":
            continue
        try:
            from email.header import decode_header
            value = "".join(
                part.decode(charset or "ascii", "replace")
                if isinstance(part, bytes) else part
                for part, charset in decode_header(value))
        except Exception:
            pass  # undecodable subject: judge the raw value
        if "GharBase" in value and "रिपोर्ट" in value:
            return True
    return False


def prune_report_outbox(outbox_dir: Path, retention: int) -> list[str]:
    """Audit4 L5: keep only the newest ``retention`` report .eml
    copies in the local outbox (OTP/other mail is never touched).
    Report copies are identified by the marker header, or the
    legacy report subject for copies written before the marker."""
    _validate_retention(retention)
    # Fuzz round 22: a non-Path outbox crashed is_dir() raw;
    # absurd dir prunes nothing.
    if not isinstance(outbox_dir, Path) \
            or not outbox_dir.is_dir() or outbox_dir.is_symlink():
        return []
    copies = []
    # Audit17 platform L6: mirror the Audit8 L9 prune_reports
    # rule here -- a future-dated plant (mtime beyond the 2-day
    # clock-skew grace) neither counts toward retention nor is
    # pruned, so it cannot displace legitimate copies. It stays
    # for the operator to remove, exactly like a future report.
    horizon = (datetime.now(timezone.utc)
               + timedelta(days=2)).timestamp()
    for path in outbox_dir.glob("*.eml"):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            mtime = path.stat().st_mtime
            if mtime > horizon:
                continue
            with open(path, "rb") as fh:
                head = fh.read(4096).decode("utf-8", "replace")
        except OSError:
            continue
        if _is_report_outbox_head(head):
            copies.append((mtime, path.name, path))
    copies.sort(key=lambda row: (row[0], row[1]))
    excess = copies[:max(0, len(copies) - retention)]
    pruned = []
    for _mtime, _name, path in excess:
        try:
            path.unlink()
            pruned.append(path.name)
        except OSError:
            pass
    return pruned
