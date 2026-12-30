"""GharBase cron-style scheduler: interval + daily-at-time, persisted.

Wave 4 Task 29. Adapted from Wave 2 Task 14 ``scheduler.py``; schedules
now live in the same SQLite database as the job queue (``schedules``
table in jobs.py), so a restart loses nothing:

- add_interval()/add_daily() commit the schedule row immediately.
- tick() fires a due schedule by inserting the job row AND advancing
  next_run/last_fired in ONE transaction: a crash cannot produce a
  fired-but-not-advanced schedule (double fire) or an
  advanced-but-not-fired one (lost run).
- Missed-run policy (unchanged, honest): if the laptop was off, a due
  schedule fires ONCE on the next tick, then its next run is computed
  from now — never a catch-up burst of every missed interval, however
  long the machine was off.
- If firing is impossible right now (job name not re-registered after
  restart, or queue full), the schedule stays due and unfired; the
  next tick retries. The run is delayed, never silently dropped.
- ensure_interval()/ensure_daily() are the startup path: declare the
  schedule on every boot; if it already exists with the same
  definition, its persisted next_run/last_fired are kept
  untouched (no reset, no duplicate) and a disabled row is
  re-enabled (Audit18 platform L7: ensure_* declares a system
  schedule that must run; a restored/poisoned jobs.db with it
  disabled silently stopped cleanup/prune/drain forever). A
  different definition under
  the same name raises instead of silently changing behaviour;
  use remove_schedule() + add_* to change a schedule deliberately.

The scheduler only ever enqueues admin-registered job names into a
PersistentJobQueue — it holds no code and runs no shell. Schedules are
created by the admin/platform; this module validates shapes and caps.

Time handling: tick() takes a datetime from the caller (fake clock in
tests, datetime.now() in production). Daily-at times are in that
datetime's own timezone (the operator's local time in practice).
next_run/last_fired are stored as ISO strings preserving tzinfo; if a
later tick passes the other kind (naive vs aware), the stored wall
time is reinterpreted in the tick's frame rather than crashing.
"""

from __future__ import annotations

import json
import logging
import math
import re
import threading
from datetime import datetime, time as dtime, timedelta
from typing import Optional

log = logging.getLogger("gharbase.scheduler")

try:  # package import (integration app) or bare import (task dir)
    from .jobs import JobError, PersistentJobQueue
except ImportError:
    from jobs import JobError, PersistentJobQueue

_NAME_RE = re.compile(r"^[a-z][a-z0-9_.\-]{0,127}\Z")
_DAILY_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)\Z")

MIN_INTERVAL_SECONDS = 10          # no sub-10s cron hammering an old laptop
MAX_INTERVAL_SECONDS = 366 * 24 * 3600
DEFAULT_MAX_SCHEDULES = 200

# Audit20 platform L3: the app's system interval schedules, one
# definition shared by every ensure_* call site (app startup +
# post-restore re-arm) and by backup restore validation, which
# resets a restored jobs.db row that claims one of these names
# with a different definition (a crafted archive otherwise
# breaks ensure_interval at startup). (name, job_name, seconds);
# payload is always {} for system schedules.
SYSTEM_INTERVAL_SCHEDULES = (
    ("sessions-cleanup-hourly", "sessions.cleanup", 3600),
    ("rate-limit-prune-daily", "rate_limit.prune", 86400),
    ("email-otp-prune-daily", "email_otp.prune", 86400),
    ("webhooks-deliver", "webhooks.deliver", 30),
    ("webhooks-prune-daily", "webhooks.prune", 86400),
)


class SchedulerError(ValueError):
    pass


def _short_name(value) -> str:
    """Bounded encodable repr for error messages (fuzz round 20:
    a 100k-char or surrogate name made the refusal itself huge /
    unencodable)."""
    try:
        text = repr(value)
    except Exception:
        text = "<unprintable>"
    return text.encode("utf-8", "replace").decode("utf-8")[:80]


def _parse_stored(value: Optional[str], frame: datetime) -> Optional[datetime]:
    """Parse a stored ISO datetime, aligning naive/aware with the
    tick's frame by wall time (never raises on a tz-kind mismatch)."""
    # Fuzz round 10: a poisoned stored value (non-str, bad ISO,
    # absurd offset) raised raw TypeError/ValueError out of tick
    # helpers; unparseable stored times read as "not armed".
    # Fuzz round 34: an evil str/datetime subclass raised raw
    # RuntimeError from __len__/tzinfo; poisoned stored times
    # still read as "not armed".
    try:
        if type(value) is not str or len(value) > 64 \
                or not isinstance(frame, datetime):
            return None
        parsed = datetime.fromisoformat(value)
        frame_tz = frame.tzinfo
    except Exception:
        return None
    # Fuzz round 20: a poisoned year-9999 (or pre-1970) next_run
    # armed a schedule that effectively never fires and poisoned
    # tick arithmetic; stored times outside 1970..2100 read as
    # "not armed" like other unparseable values.
    if not (1970 <= parsed.year <= 2100):
        return None
    if (parsed.tzinfo is None) != (frame_tz is None):
        parsed = parsed.replace(tzinfo=frame_tz)
    return parsed


class PersistentScheduler:
    """Cron scheduler persisted in the queue's SQLite database."""

    def __init__(self, queue: PersistentJobQueue, *,
                 max_schedules: int = DEFAULT_MAX_SCHEDULES) -> None:
        if isinstance(max_schedules, bool) \
                or not isinstance(max_schedules, int) \
                or max_schedules < 1:
            raise SchedulerError("max_schedules must be an int >= 1")
        self._queue = queue
        self._max = max_schedules
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        # Audit17 platform L4: per-generation stop event plus a
        # pending-restart slot, guarded by this lock. stop() used
        # to drop the thread reference even when its join timed
        # out, and start() cleared the shared event, reviving the
        # old loop alongside the new one (two cron loops).
        self._state_lock = threading.Lock()
        self._pending_tick_seconds: Optional[float] = None

    # -- creation (admin/platform only) -----------------------------------
    def _check_common(self, name: str, job_name: str) -> None:
        # Audit8 L8: non-str name hit the regex as a raw TypeError.
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise SchedulerError(
                f"invalid schedule name {_short_name(name)}")
        if job_name not in self._queue.registered_names():
            raise SchedulerError(
                f"job {_short_name(job_name)} is not "
                "admin-registered; refusing to schedule"
            )

    def _validate_payload(self, payload: Optional[dict]) -> str:
        try:
            return self._queue._validate_payload(payload)
        except JobError as exc:
            raise SchedulerError(str(exc)) from exc

    def _schedule_columns(self, *, for_list: bool = False) -> str:
        """Audit10 platform L4: explicit columns + a SQL length
        guard, so a poisoned payload_json (e.g. 8 MiB in a restored
        jobs.db) is never materialised just to be redacted or
        rejected. Oversized/non-text payloads arrive as NULL, which
        _stored_error/list_schedules already treat as invalid
        (payload_json is NOT NULL in the schema, so NULL here can
        only mean the guard fired).

        Audit13 L6: the LIST view additionally substr-truncates
        every text column in SQL (name/job_name to the 128-char
        registration cap, daily_at to 16, next_run/last_fired to
        64 -- a valid ISO timestamp is far shorter) and reports
        oversized flags so a truncated-but-plausible name still
        lists as invalid. Tick/_add keep full columns: they must
        address the real row to disable/fire it."""
        cap = int(self._queue._max_payload_bytes)
        payload = (
            "CASE WHEN typeof(payload_json) = 'text' "
            f"AND length(payload_json) <= {cap} "
            "THEN payload_json END AS payload_json, ")
        if not for_list:
            return (
                "name, job_name, " + payload +
                "interval_seconds, daily_at, enabled, "
                "next_run, last_fired")
        return (
            "substr(name, 1, 128) AS name, "
            "substr(job_name, 1, 128) AS job_name, " + payload +
            # Poisoned non-numeric interval/enabled text must not
            # materialise either; NULL reads as invalid below.
            "CASE WHEN typeof(interval_seconds) "
            "IN ('integer', 'real') THEN interval_seconds "
            "END AS interval_seconds, "
            "substr(daily_at, 1, 16) AS daily_at, "
            "CASE WHEN typeof(enabled) = 'integer' THEN enabled "
            "END AS enabled, substr(next_run, 1, 64) AS next_run, "
            "substr(last_fired, 1, 64) AS last_fired, "
            "(COALESCE(length(name) > 128, 0) "
            "OR COALESCE(length(job_name) > 128, 0) "
            "OR COALESCE(length(daily_at) > 16, 0) "
            "OR COALESCE(length(next_run) > 64, 0) "
            "OR COALESCE(length(last_fired) > 64, 0) "
            "OR typeof(interval_seconds) "
            "NOT IN ('integer', 'real', 'null') "
            "OR typeof(enabled) != 'integer') "
            "AS text_oversized")

    def _add(self, name, job_name, payload, *, interval_seconds=None,
             daily_at=None, start_at=None, ensure=False) -> bool:
        """Insert a schedule row. Returns True if created. With
        ensure=True an identical existing schedule is kept as-is
        (returns False); a conflicting one raises."""
        self._check_common(name, job_name)
        payload_json = self._validate_payload(payload)
        # Audit16 platform L4: the interval path did
        # start_at + timedelta with no type check, so
        # start_at="tomorrow" raised a raw TypeError (the daily
        # path already refused typed via _next_daily). Validate
        # once here so add/ensure, interval and daily all refuse
        # the same typed way; the year bound mirrors
        # _parse_stored (a stored next_run outside 1970..2100
        # reads as "not armed", so arming one is a silent trap).
        if start_at is not None and (
                not isinstance(start_at, datetime)
                or not (1970 <= start_at.year <= 2100)):
            raise SchedulerError(
                "start_at must be a datetime in 1970..2100")
        next_run = None
        if interval_seconds is not None and start_at is not None:
            try:
                next_run = (start_at + timedelta(
                    seconds=interval_seconds)).isoformat()
            except OverflowError:
                raise SchedulerError(
                    "start_at + interval is out of range") from None
        elif daily_at is not None and start_at is not None:
            # Task 87: arm a daily schedule at creation so status can
            # show a real next_run before the first tick.
            m = _DAILY_RE.match(daily_at)
            next_run = self._next_daily(
                start_at, dtime(int(m.group(1)), int(m.group(2)))
            ).isoformat()
        queue = self._queue
        with queue._lock:
            queue._ensure_open()
            existing = queue._conn.execute(
                f"SELECT {self._schedule_columns()} FROM schedules "
                "WHERE name=?", (name,)).fetchone()
            if existing is not None:
                if not ensure:
                    raise SchedulerError(f"schedule {name!r} already exists")
                same = (
                    existing["job_name"] == job_name
                    and existing["payload_json"] == payload_json
                    and existing["interval_seconds"] == interval_seconds
                    and existing["daily_at"] == daily_at
                )
                if not same:
                    raise SchedulerError(
                        f"schedule {name!r} already exists with a "
                        "different definition; remove_schedule() it "
                        "first to change it deliberately"
                    )
                # Audit18 platform L7: re-enable a disabled (or
                # poisoned non-1 enabled) system schedule; the
                # persisted next_run/last_fired stay untouched.
                if existing["enabled"] != 1:
                    queue._conn.execute(
                        "UPDATE schedules SET enabled=1 WHERE name=?",
                        (name,))
                return False  # existed already (state repaired)
            count = queue._conn.execute(
                "SELECT COUNT(*) FROM schedules").fetchone()[0]
            if count >= self._max:
                raise SchedulerError("schedule cap reached")
            queue._conn.execute(
                "INSERT INTO schedules (name, job_name, payload_json, "
                "interval_seconds, daily_at, enabled, next_run, "
                "last_fired, created_at) VALUES (?, ?, ?, ?, ?, 1, ?, "
                "NULL, ?)",
                (name, job_name, payload_json, interval_seconds,
                 daily_at, next_run, queue._clock()),
            )
            return True

    def add_interval(
        self, name: str, job_name: str, interval_seconds: float,
        payload: Optional[dict] = None, *, start_at: Optional[datetime] = None,
    ) -> None:
        """Fire every interval_seconds. First run is one interval after
        start_at (or after the first tick if start_at is None)."""
        # Audit6 L13: type-check before comparing -- "60" raised a
        # raw TypeError instead of SchedulerError. Bool refused too.
        if isinstance(interval_seconds, bool) or not isinstance(
                interval_seconds, (int, float)) or not (
                MIN_INTERVAL_SECONDS <= interval_seconds
                <= MAX_INTERVAL_SECONDS):
            raise SchedulerError(
                f"interval_seconds must be in [{MIN_INTERVAL_SECONDS}, {MAX_INTERVAL_SECONDS}]"
            )
        self._add(name, job_name, payload,
                  interval_seconds=float(interval_seconds), start_at=start_at)

    def ensure_interval(
        self, name: str, job_name: str, interval_seconds: float,
        payload: Optional[dict] = None, *, start_at: Optional[datetime] = None,
    ) -> bool:
        """Startup-safe add_interval: True if created, False if an
        identical schedule already existed (next_run preserved;
        a disabled row is re-enabled, Audit18 L7)."""
        # Audit6 L13: type-check before comparing -- "60" raised a
        # raw TypeError instead of SchedulerError. Bool refused too.
        if isinstance(interval_seconds, bool) or not isinstance(
                interval_seconds, (int, float)) or not (
                MIN_INTERVAL_SECONDS <= interval_seconds
                <= MAX_INTERVAL_SECONDS):
            raise SchedulerError(
                f"interval_seconds must be in [{MIN_INTERVAL_SECONDS}, {MAX_INTERVAL_SECONDS}]"
            )
        return self._add(name, job_name, payload,
                         interval_seconds=float(interval_seconds),
                         start_at=start_at, ensure=True)

    def add_daily(
        self, name: str, job_name: str, daily_at: str,
        payload: Optional[dict] = None, *,
        start_at: Optional[datetime] = None,
    ) -> None:
        """Fire once a day at local 'HH:MM' (24h), e.g. '02:30' nightly backup.

        With start_at, next_run is armed immediately (next occurrence
        after start_at); without it, the first tick arms it."""
        # Audit8 L8: non-str daily_at was a raw TypeError.
        if not isinstance(daily_at, str) or not _DAILY_RE.match(daily_at):
            # Fuzz round 10: repr of a huge/surrogate value made
            # the error itself unbounded/unencodable.
            raise SchedulerError("daily_at must be 'HH:MM' 24h")
        self._add(name, job_name, payload, daily_at=daily_at,
                  start_at=start_at)

    def ensure_daily(
        self, name: str, job_name: str, daily_at: str,
        payload: Optional[dict] = None,
    ) -> bool:
        """Startup-safe add_daily: True if created, False if an
        identical schedule already existed (next_run preserved;
        a disabled row is re-enabled, Audit18 L7)."""
        # Audit8 L8: non-str daily_at was a raw TypeError.
        if not isinstance(daily_at, str) or not _DAILY_RE.match(daily_at):
            raise SchedulerError("daily_at must be 'HH:MM' 24h")
        return self._add(name, job_name, payload, daily_at=daily_at,
                         ensure=True)

    def set_enabled(self, name: str, enabled: bool) -> None:
        # Audit8 L8: a truthy string silently enabled the schedule.
        if not isinstance(enabled, bool):
            raise SchedulerError("enabled must be a bool")
        # Fuzz round 20: a list/dict name hit sqlite binding raw
        # (ProgrammingError); names are bounded text or refused.
        if not isinstance(name, str) or len(name) > 128 \
                or any(0xD800 <= ord(c) <= 0xDFFF for c in name):
            raise SchedulerError(
                f"unknown schedule {_short_name(name)}")
        queue = self._queue
        with queue._lock:
            queue._ensure_open()
            cur = queue._conn.execute(
                "UPDATE schedules SET enabled=? WHERE name=?",
                (1 if enabled else 0, name))
            if cur.rowcount == 0:
                raise SchedulerError(
                    f"unknown schedule {_short_name(name)}")

    def remove_schedule(self, name: str) -> None:
        if not isinstance(name, str) or len(name) > 128 \
                or any(0xD800 <= ord(c) <= 0xDFFF for c in name):
            raise SchedulerError(
                f"unknown schedule {_short_name(name)}")
        queue = self._queue
        with queue._lock:
            queue._ensure_open()
            cur = queue._conn.execute(
                "DELETE FROM schedules WHERE name=?", (name,))
            if cur.rowcount == 0:
                raise SchedulerError(
                    f"unknown schedule {_short_name(name)}")

    def list_schedules(self, *, include_payload: bool = False) -> list[dict]:
        """Audit2 Low 8: payloads redacted by default, like jobs
        get()/dead_letter(); pass include_payload=True explicitly.
        Audit13 L6: text columns substr-truncated in SQL so a
        poisoned jobs.db cannot materialise megabyte
        next_run/last_fired/name values into the admin list."""
        queue = self._queue
        with queue._lock:
            rows = queue._conn.execute(
                f"SELECT {self._schedule_columns(for_list=True)} "
                "FROM schedules ORDER BY name").fetchall()
            out = []
            for r in rows:
                # Audit2 M7: a poisoned payload must not crash the
                # listing (dashboard); surface it as invalid instead.
                try:
                    raw = r["payload_json"]
                    if not isinstance(raw, str) or len(raw) > \
                            self._queue._max_payload_bytes:
                        raise ValueError("stored payload oversized")
                    payload = json.loads(raw)
                    invalid = self._stored_error(r) is not None \
                        or bool(r["text_oversized"])
                except (ValueError, TypeError, RecursionError):
                    # Audit8 L2: 60,000-deep stored JSON raised raw
                    # RecursionError out of the listing.
                    payload, invalid = None, True
                out.append({
                    "name": r["name"], "job_name": r["job_name"],
                    "payload": payload if include_payload else None,
                    # Audit24 platform L2: enabled=2 listed
                    # enabled/valid yet tick() (WHERE
                    # enabled=1) never fired it. Render
                    # exactly what tick honours.
                    "enabled": r["enabled"] == 1,
                    "interval_seconds": r["interval_seconds"],
                    "daily_at": r["daily_at"],
                    "next_run": r["next_run"],
                    "last_fired": r["last_fired"],
                    "invalid": invalid,
                })
            return out

    def _stored_error(self, row) -> Optional[str]:
        """Revalidate a persisted schedule row (Audit2 M7).

        jobs.db can arrive via a restored backup, so stored rows are
        untrusted input: a poisoned row (daily_at='99:99',
        interval_seconds=0, bad payload, unparseable next_run) must
        never crash tick() or fire every tick. Returns a reason
        string, or None if the row is well-formed. An unregistered
        job_name is NOT an error here: that schedule stays due until
        the admin re-registers it (existing policy).
        """
        # Audit24 platform L2: enabled domain is exactly
        # {0, 1} (int); 2/-1/text/NULL poisoned rows list
        # invalid instead of enabled-and-valid-but-dead.
        enabled = row["enabled"]
        if isinstance(enabled, bool) \
                or not isinstance(enabled, int) \
                or enabled not in (0, 1):
            return "enabled is not 0 or 1"
        if not isinstance(row["name"], str) or not _NAME_RE.match(row["name"]):
            return "invalid schedule name"
        if not isinstance(row["job_name"], str) or not row["job_name"]:
            return "invalid job name"
        interval, daily = row["interval_seconds"], row["daily_at"]
        if (interval is None) == (daily is None):
            return "exactly one of interval_seconds/daily_at must be set"
        if interval is not None:
            if (isinstance(interval, bool)
                    or not isinstance(interval, (int, float))
                    or not math.isfinite(interval)
                    or not (MIN_INTERVAL_SECONDS <= interval
                            <= MAX_INTERVAL_SECONDS)):
                return (f"interval_seconds {interval!r} outside "
                        f"[{MIN_INTERVAL_SECONDS}, {MAX_INTERVAL_SECONDS}]")
        elif not isinstance(daily, str) or not _DAILY_RE.match(daily):
            return f"daily_at {daily!r} is not 'HH:MM' 24h"
        raw = row["payload_json"]
        # Audit8 L2: cap before parsing -- a deep/oversized stored
        # payload is poisoned; returning a reason here makes tick()
        # disable the row once instead of re-crashing every 5 s.
        if not isinstance(raw, str) or len(raw) > \
                self._queue._max_payload_bytes:
            return "payload_json exceeds the payload size cap"
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            return "payload_json is not valid JSON"
        try:
            self._queue._validate_payload(payload)
        except JobError as exc:
            return f"invalid payload: {exc}"
        if row["next_run"] is not None:
            try:
                datetime.fromisoformat(row["next_run"])
            except (ValueError, TypeError):
                return "next_run is not a valid ISO datetime"
        return None

    def _disable_poisoned(self, name: str, reason: str) -> None:
        """Disable (never delete, never fire) a poisoned schedule row
        and log loudly. Caller holds queue._lock."""
        log.error("disabling invalid schedule %r: %s", name, reason)
        self._queue._conn.execute(
            "UPDATE schedules SET enabled=0 WHERE name=?", (name,))

    # -- firing -------------------------------------------------------------
    @staticmethod
    def _next_daily(after: datetime, at: dtime) -> datetime:
        # Fuzz round 10: absurd after/at raised raw AttributeError,
        # and 9999-12-31 + 1 day OverflowErrored.
        if not isinstance(after, datetime) or not isinstance(at, dtime):
            raise SchedulerError("next_daily needs datetime + time")
        candidate = after.replace(hour=at.hour, minute=at.minute,
                                  second=0, microsecond=0)
        if candidate <= after:
            try:
                candidate += timedelta(days=1)
            except OverflowError:
                raise SchedulerError(
                    "next daily run is out of range") from None
        return candidate

    def _tick_one(self, name: str, now: datetime):
        """Advance/fire one schedule; returns job id or None."""
        queue = self._queue
        with queue._lock:
            queue._ensure_open()
            # Re-read under lock: state may have changed since listing.
            row = queue._conn.execute(
                f"SELECT {self._schedule_columns()} FROM schedules "
                "WHERE name=?", (name,)).fetchone()
            if row is None or not row["enabled"]:
                return None
            error = self._stored_error(row)
            if error is not None:
                # Audit2 M7: poisoned persisted row (e.g. from a
                # restored backup): disable + log, never fire,
                # never block later schedules.
                self._disable_poisoned(row["name"], error)
                return None
            next_run = _parse_stored(row["next_run"], now)
            if next_run is None:
                # First sight: arm the schedule, do not fire
                # immediately. Arming is persisted, so a restart
                # before the first due time does not re-arm and
                # push the run out.
                if row["interval_seconds"] is not None:
                    armed = now + timedelta(
                        seconds=row["interval_seconds"])
                else:
                    m = _DAILY_RE.match(row["daily_at"])
                    armed = self._next_daily(
                        now - timedelta(seconds=1),
                        dtime(int(m.group(1)), int(m.group(2))))
                queue._conn.execute(
                    "UPDATE schedules SET next_run=? WHERE name=?",
                    (armed.isoformat(), row["name"]))
                return None
            if now < next_run:
                return None
            # Due. Missed-run policy: fire ONCE, next run computed
            # from now (no catch-up burst).
            if row["interval_seconds"] is not None:
                new_next = now + timedelta(
                    seconds=row["interval_seconds"])
            else:
                m = _DAILY_RE.match(row["daily_at"])
                new_next = self._next_daily(
                    now, dtime(int(m.group(1)), int(m.group(2))))
            reg = queue._registry.get(row["job_name"])
            if reg is None:
                # Not re-registered after restart: stay due, retry
                # next tick. Never dropped, never burst.
                return None
            queue_now = queue._clock()
            queue._conn.execute("BEGIN IMMEDIATE")
            try:
                job_id = queue._insert_job_locked(
                    row["job_name"], row["payload_json"],
                    reg.max_retries, reg.timeout_seconds,
                    queue_now, queue_now)
                queue._conn.execute(
                    "UPDATE schedules SET next_run=?, last_fired=? "
                    "WHERE name=?",
                    (new_next.isoformat(), now.isoformat(), row["name"]))
                queue._conn.execute("COMMIT")
            except JobError:
                # Queue full: roll back, schedule stays due.
                try:
                    queue._conn.execute("ROLLBACK")
                except Exception:
                    pass  # Task 56: never mask original
                return None
            except BaseException:
                try:
                    queue._conn.execute("ROLLBACK")
                except Exception:
                    pass  # never mask the original error (Task 56)
                raise
            return job_id

    def tick(self, now: datetime) -> list[int]:
        """Enqueue every schedule due at `now`; returns enqueued job
        ids. Deterministic: tests drive this with a fake clock.

        Each firing is one SQLite transaction (job insert + schedule
        advance). A schedule that cannot fire (unregistered job, full
        queue) stays due for the next tick instead of being dropped."""
        if not isinstance(now, datetime):
            raise SchedulerError("tick(now) needs a datetime")
        queue = self._queue
        fired: list[int] = []
        with queue._lock:
            queue._ensure_open()
            # Audit10 platform L4: tick only needs names here;
            # _tick_one re-reads the one row it may fire.
            rows = queue._conn.execute(
                "SELECT name FROM schedules WHERE enabled=1 "
                "ORDER BY name"
            ).fetchall()
        for row in rows:
            # Audit2 M7: one poisoned/failing schedule must never
            # block the rest of cron.
            try:
                job_id = self._tick_one(row["name"], now)
            except JobError:
                raise  # queue closed under us: stop the whole tick
            except Exception:
                log.exception("schedule %r failed in tick; isolated",
                              row["name"])
                continue
            if job_id is not None:
                fired.append(job_id)
        if fired:
            queue._wake.set()
        return fired

    # -- background loop (real clock) ---------------------------------------
    def _spawn_locked(self, tick_seconds: float) -> None:
        """Start one loop generation. Caller holds _state_lock and
        has checked no live generation exists. The loop captures
        ITS OWN stop event (Audit17 L4), so a later start/stop can
        never revive it."""
        stop_event = threading.Event()
        self._stop = stop_event

        def loop() -> None:
            try:
                while not stop_event.is_set():
                    try:
                        self.tick(datetime.now().astimezone())
                    except JobError:
                        return  # queue closed under us
                    except Exception:
                        # Task 56: same rule as the job worker -- a
                        # full disk must not silently stop cron.
                        log.exception(
                            "scheduler tick error; retrying")
                    stop_event.wait(tick_seconds)
            finally:
                # Audit17 L4: a start() that arrived while this
                # generation was still stopping is honoured HERE,
                # by the exiting loop, so exactly one cron loop
                # ever runs and the restart is never lost.
                with self._state_lock:
                    if self._thread is threading.current_thread():
                        self._thread = None
                        pending = self._pending_tick_seconds
                        self._pending_tick_seconds = None
                        if pending is not None:
                            self._spawn_locked(pending)

        self._thread = threading.Thread(
            target=loop, daemon=True, name="gharbase-cron")
        self._thread.start()

    def start(self, tick_seconds: float = 5.0) -> None:
        # Audit13 L7: tick_seconds=NaN/0 busy-looped tick() in a
        # tight thread. Refuse typed; tiny positives clamp to a
        # 10ms floor, huge values to an hour (stop() wakes it).
        # Range-check before isfinite: a huge int overflowed it.
        if isinstance(tick_seconds, bool) \
                or not isinstance(tick_seconds, (int, float)) \
                or tick_seconds <= 0 \
                or (isinstance(tick_seconds, float)
                    and not math.isfinite(tick_seconds)):
            raise SchedulerError(
                "tick_seconds must be a finite number > 0")
        tick_seconds = 3600.0 if tick_seconds > 3600 \
            else max(0.01, float(tick_seconds))
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                if not self._stop.is_set():
                    return  # already running
                # Audit17 L4: previous generation is stopping but
                # its tick is still in flight. Do not revive it
                # and do not spawn a second loop; the exiting
                # loop starts this generation (see _spawn_locked).
                self._pending_tick_seconds = tick_seconds
                return
            self._pending_tick_seconds = None
            self._spawn_locked(tick_seconds)

    def stop(self, timeout: float = 5.0) -> None:
        # Audit13 L7: timeout=NaN raised raw ValueError from join.
        # Validate first (thread untouched on refusal); None
        # keeps join-forever semantics.
        if timeout is not None:
            if isinstance(timeout, bool) \
                    or not isinstance(timeout, (int, float)) \
                    or timeout < 0 \
                    or (isinstance(timeout, float)
                        and not math.isfinite(timeout)):
                raise SchedulerError(
                    "timeout must be a finite number >= 0 or None")
            timeout = 86400.0 if timeout > 86400 else float(timeout)
        with self._state_lock:
            # A stop after a pending restart cancels the restart.
            self._pending_tick_seconds = None
            self._stop.set()
            thread = self._thread
        if thread is not None \
                and thread is not threading.current_thread():
            thread.join(timeout)
            with self._state_lock:
                # Audit17 L4: keep the reference until the thread
                # actually dies; dropping it on a join timeout is
                # what let start() spawn a second loop.
                if not thread.is_alive() and self._thread is thread:
                    self._thread = None


# Drop-in alias for Task 14 integration code.
Scheduler = PersistentScheduler
