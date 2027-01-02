#!/usr/bin/env python3
"""Pilot success tracker — sirf ginati/haan-na, koi personal data nahi.

    python3 pilot/tracker.py init --file ./pilot-tracker.json --pilot-code PILOT-1
    python3 pilot/tracker.py day --file ./pilot-tracker.json --used yes \
        --parallel-register yes --help-needed no
    python3 pilot/tracker.py event --file ./pilot-tracker.json \
        --kind restore-demo --ok yes
    python3 pilot/tracker.py status --file ./pilot-tracker.json

Safalta ke mapdand pehle se tay hain (checklist): 14-30 din, niyamit
khud istemal, zero unrecovered data loss, restore+export karke dikhaya,
basic kaam bina madad, feedback mila, zero privacy ghatna, parallel
register chalta raha. Beech ka natija beech ka hi likha jayega —
safalta ka jhootha daava kabhi nahi. Naam/phone/udhaar is file me
kabhi mat likho; pilot-code sirf ek code hai.
"""
from __future__ import annotations

import argparse
import json
import re
from datetime import date, timedelta
from pathlib import Path

_CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,31}$")
_EVENTS = ("restore-demo", "export-demo", "feedback",
           "data-loss-unrecovered", "privacy-incident")
MIN_DAYS, MAX_DAYS = 14, 30


class TrackerError(Exception):
    pass


_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_MAX_TRACKER_BYTES = 1_000_000


def _check_date(value, what: str) -> str:
    if not isinstance(value, str) or not _DATE_RE.match(value):
        raise TrackerError(f"{what} YYYY-MM-DD me hona chahiye.")
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        raise TrackerError(f"{what} asal tareekh nahi hai.") from None
    if parsed.isoformat() != value:
        raise TrackerError(f"{what} YYYY-MM-DD me hona chahiye.")
    return value


def _validate(data) -> dict:
    """Audit24 platform L3: schema-validate the whole file.

    Duplicate days and ok:"false" (string) once produced a
    safal verdict, and poisoned shapes (days:"x", event
    without ok) crashed raw AttributeError/KeyError. Every
    malformed shape now refuses typed TrackerError: exact
    keys, unique ISO dates, strict bool fields, known
    event kinds. No personal-data field can ride along."""
    if not isinstance(data, dict) \
            or data.get("kind") != "gharbase-pilot-tracker":
        raise TrackerError("Ye GharBase pilot tracker file nahi hai.")
    if set(data) != {"kind", "pilot_code", "started_on",
                     "days", "events"}:
        raise TrackerError("Tracker file ke field sahi nahi hain.")
    if not isinstance(data["pilot_code"], str) \
            or not _CODE_RE.match(data["pilot_code"]):
        raise TrackerError("Pilot-code sahi nahi hai.")
    _check_date(data["started_on"], "started_on")
    days, events = data["days"], data["events"]
    if not isinstance(days, list) or not isinstance(events, list) \
            or len(days) > 10_000 or len(events) > 10_000:
        raise TrackerError("Tracker days/events list hone chahiye.")
    seen_dates = set()
    for day in days:
        if not isinstance(day, dict) or set(day) != {
                "date", "used", "parallel_register",
                "help_needed"}:
            raise TrackerError("Tracker din ke field sahi nahi hain.")
        _check_date(day["date"], "Din")
        if day["date"] in seen_dates:
            raise TrackerError(
                f"{day['date']} dohra likha hai — ginati nahi hogi.")
        seen_dates.add(day["date"])
        for field in ("used", "parallel_register", "help_needed"):
            if not isinstance(day[field], bool):
                raise TrackerError(
                    f"Din ka {field} haan/na (bool) hona chahiye.")
    for event in events:
        if not isinstance(event, dict) or set(event) != {
                "date", "kind", "ok"}:
            raise TrackerError("Tracker event ke field sahi nahi hain.")
        _check_date(event["date"], "Event din")
        if event["kind"] not in _EVENTS:
            raise TrackerError("Tracker event ki kism sahi nahi hai.")
        if not isinstance(event["ok"], bool):
            raise TrackerError("Event ka ok haan/na (bool) hona chahiye.")
    return data


def _load(path: Path) -> dict:
    try:
        if path.stat().st_size > _MAX_TRACKER_BYTES:
            raise TrackerError("Tracker file bahut badi hai.")
        data = json.loads(path.read_text("utf-8"))
    except TrackerError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise TrackerError(f"Tracker file nahi padh paya: {path}") from exc
    return _validate(data)


def _save(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                    "utf-8")


def init_tracker(path, pilot_code: str) -> dict:
    path = Path(path)
    if not isinstance(pilot_code, str) \
            or not _CODE_RE.match(pilot_code):
        raise TrackerError("Pilot-code sirf akshar/ank/'-' ho, naam nahi.")
    if path.exists():
        raise TrackerError("Tracker file pehle se hai — overwrite nahi hoga.")
    data = {"kind": "gharbase-pilot-tracker", "pilot_code": pilot_code,
            "started_on": date.today().isoformat(), "days": [],
            "events": []}
    _save(path, data)
    return data


def add_day(path, used: bool, parallel_register: bool,
            help_needed: bool, on: str | None = None) -> dict:
    path = Path(path)
    # Audit24 L3: strict bool -- bool("false") is True.
    for field, value in (("used", used),
                         ("parallel_register", parallel_register),
                         ("help_needed", help_needed)):
        if not isinstance(value, bool):
            raise TrackerError(f"{field} haan/na (bool) do.")
    data = _load(path)
    day = _check_date(on or date.today().isoformat(), "Din")
    # Audit25 platform L5: a future day cannot be logged --
    # it has not happened yet.
    if date.fromisoformat(day) > date.today():
        raise TrackerError(
            f"{day} aane wala din hai — pehle din aane do.")
    # Audit26 platform L4: started_on se pehle ka din nahi.
    if day < data["started_on"]:
        raise TrackerError(
            f"{day} pilot shuru hone se pehle ka din hai.")
    if any(d["date"] == day for d in data["days"]):
        raise TrackerError(f"{day} pehle se likha hai — dohra nahi hoga.")
    data["days"].append({"date": day, "used": used,
                         "parallel_register": parallel_register,
                         "help_needed": help_needed})
    data["days"].sort(key=lambda d: d["date"])
    _save(path, data)
    return data


def add_event(path, kind: str, ok: bool) -> dict:
    if kind not in _EVENTS:
        raise TrackerError(f"Event inme se ho: {', '.join(_EVENTS)}")
    if not isinstance(ok, bool):
        raise TrackerError("ok haan/na (bool) do.")
    path = Path(path)
    data = _load(path)
    # Audit26 platform L4: event aaj ka hai, aur started_on
    # aaj se aage hai to event usse pehle padega -- refuse.
    if date.today().isoformat() < data["started_on"]:
        raise TrackerError(
            "Pilot abhi shuru nahi hua — event nahi likhega.")
    # Audit27 platform L4: a positive demo/feedback event
    # long after the pilot window (30 din + 7 din grace)
    # cannot assemble safal later -- refuse at write time
    # too. Hard-fail events always record, whenever dated.
    # Audit33 platform L3: a FAILED demo/feedback always
    # records too -- it is the latest word on that kind
    # however late it lands (started+38 was ignored).
    if kind in ("restore-demo", "export-demo", "feedback") \
            and ok is True \
            and date.today() > date.fromisoformat(
                data["started_on"]) + timedelta(
                    days=MAX_DAYS + 7):
        raise TrackerError(
            "Pilot window khatm ho chuka hai — ye event "
            "ab safalta me nahi gina jayega.")
    data["events"].append({"date": date.today().isoformat(),
                           "kind": kind, "ok": ok})
    _save(path, data)
    return data


def verdict(data: dict, today: date | None = None) -> dict:
    # Audit24 L3: validate first (duplicates/string-bool
    # refuse typed), count DISTINCT dates, strict-bool
    # checks, latest day by date -- not list order.
    # Audit25 platform L5: the 14-30-day window is a SPAN,
    # not just a count -- 14 days spread one per year, or
    # 14 future-dated days, once read "safal". Days/events
    # after today do not count toward success, and the
    # first-to-last day span must fit 30 calendar days.
    _validate(data)
    if today is None:
        today = date.today()
    elif isinstance(today, str):
        today = date.fromisoformat(_check_date(today, "today"))
    days = sorted(data["days"], key=lambda d: d["date"])
    events = data["events"]
    distinct_days = len({d["date"] for d in days})
    used_days = sum(1 for d in days if d["used"] is True)
    day_dates = [date.fromisoformat(d["date"]) for d in days]
    span_ok = bool(day_dates) and \
        (day_dates[-1] - day_dates[0]).days < MAX_DAYS
    no_future = date.fromisoformat(data["started_on"]) <= today \
        and all(d <= today for d in day_dates) \
        and all(date.fromisoformat(e["date"]) <= today
                for e in events)
    # Audit26 platform L4: days/events before started_on
    # are pre-pilot records -- they cannot assemble a
    # safal verdict (14 used days in 2020 for a 2026 pilot
    # read safal). Same verdict-level handling as the
    # span/future checks above; add_day/add_event refuse
    # such dates at write time.
    started = date.fromisoformat(data["started_on"])
    # Audit28 platform L4: the window is anchored to
    # started_on, not only to the first recorded day --
    # 14 used days months/years after the recorded start
    # (started Jan, days Jun; started 2020, days 2026)
    # read "safal". Every pilot day must fall within
    # started_on .. started_on+30d (init day plus the
    # 30-day pilot), however tight the first-to-last
    # span is. Positive events keep the Audit27 grace:
    # within 7 din after the last day and never past
    # started_on+37d (see event_deadline below).
    window_end = started + timedelta(days=MAX_DAYS)
    in_window = all(started <= d <= window_end
                    for d in day_dates) \
        and all(date.fromisoformat(e["date"]) >= started
                for e in events)
    # Future/pre-start positive events do not count as
    # shown/done; hard-fail events still fail whenever
    # dated (conservative, as with future ones).
    # Audit27 platform L4: late positive events do not
    # count either -- restore/export/feedback dated
    # weeks after the last pilot day read "safal". The
    # window closes 7 din (grace) after the last recorded
    # day; feedback within that week still counts.
    event_deadline = min(
        today, started + timedelta(days=MAX_DAYS + 7))
    if day_dates:
        event_deadline = min(
            event_deadline,
            day_dates[-1] + timedelta(days=7))
    # Audit29 platform L4: the combined assembly -- events
    # dated before any actual use, an ok demo followed by
    # a failed one, and help on every used day except the
    # last recorded (unused) day -- read "safal". Positive
    # events count only on/after the first used day, the
    # LATEST event of each kind decides (ok-then-fail
    # fails; a same-day fail beside an ok also fails),
    # and the help check runs over USED days: the last
    # used day unaided and a majority of used days
    # unaided.
    used_dates = [date.fromisoformat(d["date"])
                  for d in days if d["used"] is True]
    first_used = min(used_dates) if used_dates else None
    # Audit32 platform L3: a FAILED demo/feedback dated
    # just past the grace deadline (ok feedback inside
    # grace, failed feedback the day after) was ignored
    # whole, so the assembly still read safal. Failed
    # positive-kind events count as the latest word up
    # to the outer window bound (started_on+37d); an ok
    # event past its deadline still never counts (see
    # _latest_ok below).
    # Audit33 platform L3: started+38 failed demo/
    # feedback was still ignored beside ok events inside
    # the window. A failed positive-kind event is the
    # latest word whenever it is dated (up to today);
    # there is no outer bound past which a failure stops
    # counting. An ok event past its deadline still
    # never counts.
    fail_deadline = today
    done_events = [e for e in events
                   if first_used is not None
                   and first_used
                   <= date.fromisoformat(e["date"])
                   <= (event_deadline if e["ok"] is True
                       else fail_deadline)]

    # Audit30 platform L3: the combined assembly (10/14
    # used, help on 4/10 used days, restore/export/
    # feedback all in the grace week after the last
    # recorded day) read "safal". Positive restore/
    # export demos count only on/before the last
    # recorded day -- the 7-day grace is for feedback
    # only. A later failed demo inside the grace still
    # decides (ok-then-fail stays beech-ka): the latest
    # event of the kind must be ok AND inside its own
    # deadline.
    last_day = day_dates[-1] if day_dates else None
    # Audit31 platform L3: the combined assembly (10/14
    # used, help on 3/10 used days, restore/export/
    # feedback all dated day 1) read "safal" -- demos and
    # feedback predating the unaided-use period they are
    # meant to demonstrate. A positive event counts only
    # once at least 7 used days have accumulated (dated
    # on/after the 7th used day); the 627 help-majority
    # and grace rules above are unchanged, and a genuine
    # late demo/feedback still reads safal.
    used_dates_sorted = sorted(used_dates)
    event_floor = used_dates_sorted[6] \
        if len(used_dates_sorted) >= 7 else None
    # Audit32 platform L3: the combined assembly (30
    # recorded days, 20 used, help on 6/20, restore/
    # export/feedback all on day 7 -- the Audit31 floor
    # -- verdict read a year later) read safal, as did
    # day-7 events beside help on/around day 7 and
    # use clustered in the first 10 of 14 days. A
    # positive event now counts only in the final
    # portion of the window (final week of recorded
    # days; feedback grace is past that, so it counts)
    # or sandwiched by sustained unaided use (>=7
    # unaided used days on/before it and >=4 unaided
    # used days after it -- the Audit31 genuine
    # mid-pilot demo followed by continued unaided
    # use). Day-7 events beside early help, clustered
    # use, or a long unused tail satisfy neither.
    unaided_dates = sorted(
        date.fromisoformat(d["date"]) for d in days
        if d["used"] is True
        and d["help_needed"] is False)

    def _position_ok(latest_date):
        if last_day is not None and latest_date >= \
                last_day - timedelta(days=6):
            return True
        # Demo at/near the end of actual use counts
        # even when unused days were recorded after it.
        if used_dates_sorted and latest_date >= \
                used_dates_sorted[-1] - timedelta(days=2):
            return True
        before = sum(1 for d in unaided_dates
                     if d <= latest_date)
        after = sum(1 for d in unaided_dates
                    if d > latest_date)
        return before >= 7 and after >= 4

    # Audit33 platform L3: the combined next assembly --
    # demos dated in the final week but 4 din after use
    # ended (30 recorded/20 used, events day 24; 14/10,
    # events day 14), help clustered on used days AFTER
    # the demos (events day 8, help days 9-12, final-week
    # position satisfied), feedback in the grace week
    # after a long unused tail -- read safal. A positive
    # demo counts only on/near a used day (within 2 din
    # of one, not merely final-week/sandwich position);
    # feedback counts on/near a used day or in the grace
    # week only while use ran into the final recorded
    # week; and help on used days after the event must
    # not outnumber unaided used days after it (the demo
    # is not "bina madad" if madad followed it).
    # Audit34 platform L3: the Audit33 near-use bound
    # (within 2 din) let demos/feedback dated 2 din
    # after use ended read safal (14d/10used events
    # day 12, 30d/20used day 22, 21d/15used day 17).
    # A positive demo counts only on a used day or
    # the din beside one (within 1 din); feedback
    # keeps its grace-week arm below. Demo/feedback
    # +1 din beside use stays safal by design.
    # Audit35 platform L3: the +1 din remainder was
    # the combined assembly (used days 3-16 of 18,
    # demos+feedback day 17 on an unused day). A
    # demo demonstrates unaided use only on a day
    # the dukaan actually used it: on a used day,
    # not beside one. Feedback inside the recorded
    # window likewise counts only on a used day;
    # its grace arm below is only for feedback
    # after the recorded window closes.
    def _near_used(latest_date):
        return latest_date in used_dates_sorted

    def _latest_ok(kind):
        same = [e for e in done_events if e["kind"] == kind]
        if not same:
            return False
        latest = max(e["date"] for e in same)
        latest_date = date.fromisoformat(latest)
        if event_floor is None \
                or latest_date < event_floor:
            return False
        if not _position_ok(latest_date):
            return False
        if kind == "feedback":
            grace_ok = last_day is not None \
                and used_dates_sorted \
                and used_dates_sorted[-1] >= \
                    last_day - timedelta(days=6) \
                and last_day < latest_date \
                and latest_date <= \
                    last_day + timedelta(days=7)
            if not _near_used(latest_date) and not grace_ok:
                return False
        elif not _near_used(latest_date):
            return False
        # Audit34 platform L3: help recorded on an
        # unused day after the event is still madad
        # after the demo; count it like used-day help.
        help_after = sum(
            1 for d in days
            if d["help_needed"] is True
            and date.fromisoformat(d["date"]) > latest_date)
        unaided_after = sum(
            1 for d in unaided_dates if d > latest_date)
        if help_after > unaided_after:
            return False
        # Audit32 L3: an ok event past the grace
        # deadline never counts, even though a failed
        # one there now decides (see done_events).
        if latest_date > event_deadline:
            return False
        if kind != "feedback" and (
                last_day is None
                or latest_date > last_day):
            return False
        return all(e["ok"] is True for e in same
                   if e["date"] == latest)

    # Audit34 platform L3: a failed demo/feedback
    # counts even when a later ok of the same kind
    # exists (failed restore day 13, ok day 14 read
    # safal). Decision: any failed positive-kind
    # event on/after first use makes that kind not
    # shown -- a retry after failure reads beech-ka,
    # never safal, however clean the later ok is.
    # Feedback must also be dated on/after both
    # demos (feedback day 21 before demos day 22,
    # and day 11 before day 12, read safal): feedback
    # about a demo cannot predate the demo.
    def _kind_ok(kind):
        if any(e["kind"] == kind and e["ok"] is False
               for e in done_events):
            return False
        # Audit35 platform L3: a failed demo/feedback
        # dated before the first used day was ignored
        # whole (failed restore day 1 / failed
        # feedback day 2, use from day 3, ok events
        # later read safal). A failure is the record
        # whenever it lands inside the pilot, before
        # first use included -- same decision as
        # Audit34 for fail-then-ok after first use.
        # (Pre-started_on / future events already
        # fail in_window / no_future above.)
        if any(e["kind"] == kind and e["ok"] is False
               and date.fromisoformat(e["date"]) <= today
               for e in events):
            return False
        return _latest_ok(kind)

    def _latest_event_date(kind):
        same = [e["date"] for e in done_events
                if e["kind"] == kind]
        return max(same) if same else None

    _demo_dates = [_latest_event_date("restore-demo"),
                   _latest_event_date("export-demo")]
    _feedback_date = _latest_event_date("feedback")
    _feedback_after_demos = (
        _feedback_date is not None
        and all(d is not None for d in _demo_dates)
        and _feedback_date >= max(_demo_dates))

    used_day_rows = [d for d in days if d["used"] is True]
    # Audit34 platform L3: help on unused days counts
    # toward the help ratio (14d/10used with help
    # only on the 4 unused days read safal). Madad
    # is madad whether or not the dukaan opened.
    help_total = sum(1 for d in days
                     if d["help_needed"] is True)
    # Audit32 platform L3: verdict freshness -- a safal
    # claim read 1/5 years after the pilot is stale
    # assembly, not a pilot result. The verdict must
    # be read within 180 din of the last recorded day
    # (window + grace + reporting lag fit easily).
    # Audit33 platform L3: +180 din exactly still read
    # safal in the combined assembly. 90 din (a quarter:
    # window + grace + reporting lag fit easily) is the
    # freshness bound now.
    # Audit35 platform L3: +60/+89/+90 din still read
    # safal. A pilot result is read when the pilot
    # ends: within one maximum pilot window (30 din,
    # which already covers the 7-din feedback grace
    # plus reporting lag) after the last recorded
    # day. Older than that is a stale assembly, not
    # a pilot result.
    fresh = last_day is not None and \
        today <= last_day + timedelta(days=MAX_DAYS)
    # Audit36 platform L3: the combined assembly --
    # sparse odd-day recording (14 recorded over a
    # 27-din span), a started_on gap before the
    # first recorded din, 10 used / help 2, demos
    # on the last used din, feedback at grace +7,
    # verdict at freshness +30 -- read safal. The
    # recorded count alone hid the unrecorded
    # calendar: a pilot din that was never recorded
    # is not evidence of use. Recording must cover
    # at least two-thirds of the calendar from
    # started_on to the last recorded din (a
    # weekday-only pilot, 20 recorded over 28
    # calendar din, still passes; alternate-day
    # recording and a long started gap do not),
    # and regular use below is likewise judged
    # against that calendar, not only against the
    # recorded subset.
    calendar_days = (last_day - started).days + 1 \
        if last_day is not None and last_day >= started \
        else 0
    # Audit37 platform L3: the next combined assembly
    # sat exactly on the Audit36 two-thirds density
    # floor (20 recorded / 30 calendar, 16/24, 14/21,
    # a 7-din started gap then dense recording, help
    # exactly a quarter, feedback at grace +7, verdict
    # at freshness +30) and read safal. Recording must
    # cover at least 7/10 of the calendar (a genuine
    # weekday-only pilot, 20 recorded over 28 calendar
    # din, still passes; every-third-din recording and
    # the started-gap assembly do not). Weak evidence
    # also cannot stack: density under 4/5, a started
    # gap over 2 din, help over a fifth of used din,
    # feedback only in the grace week, and a verdict
    # read over 14 din after the last recorded din are
    # each tolerated alone (dense genuine pilots sit on
    # up to three), but four together is an assembly,
    # not a pilot result -- beech-ka.
    # Audit38 platform L3: the next assembly sat inside
    # that bound with exactly three weaknesses at once
    # (21 recorded / 30 calendar, exactly the 7/10
    # density floor; help on a quarter of used din,
    # over a fifth; feedback only at grace +7, verdict
    # at +14; the 14/20 twin likewise) and read safal.
    # Three stacked weaknesses is already an assembly:
    # a genuine dense pilot sits on at most two (the
    # weekday-only pilot, 20 recorded / 28 calendar
    # with help on 2 din and feedback inside the
    # window, sits on one -- density alone).
    recording_dense = calendar_days > 0 \
        and distinct_days * 10 >= calendar_days * 7
    _weak37 = 0
    if calendar_days > 0 \
            and distinct_days * 5 < calendar_days * 4:
        _weak37 += 1
    if day_dates and (day_dates[0] - started).days > 2:
        _weak37 += 1
    if used_days and help_total * 5 > used_days:
        _weak37 += 1
    if _feedback_date is not None and last_day is not None \
            and date.fromisoformat(_feedback_date) > last_day:
        _weak37 += 1
    if last_day is not None \
            and (today - last_day).days > 14:
        _weak37 += 1
    evidence_strong = _weak37 < 3
    checks = {
        "din_14_se_30": MIN_DAYS <= distinct_days <= MAX_DAYS
        and span_ok and no_future and in_window and fresh
        and recording_dense and evidence_strong,
        # Audit34 platform L3: used-early clustering
        # (10 used of 14, demos on the last used day,
        # final din unused; 20 of 30 likewise) read
        # safal. Regular use must run to near the
        # end of the recorded window: the last used
        # day is within 2 din of the last recorded
        # day. A longer unused tail is beech-ka.
        # Audit36 L3: denominator is the calendar
        # above (unrecorded din count as unused);
        # it subsumes the recorded-days ratio
        # whenever recording starts on/after
        # started_on, and the 10-of-14 / 20-of-30
        # genuine boundaries still pass exactly.
        "niyammit_istemal": bool(days)
            and calendar_days > 0
            and used_days >= (calendar_days * 2 + 2) // 3
            and used_days >= (distinct_days * 2 + 2) // 3
            and bool(used_dates_sorted)
            and last_day is not None
            and used_dates_sorted[-1]
                >= last_day - timedelta(days=2),
        "parallel_register": bool(days) and all(
            d["parallel_register"] is True for d in days),
        # Audit30 platform L3: help on more than a third
        # of used days is not "basic kaam bina madad"
        # (4/10 used days with help read safal beside
        # the grace-week events above).
        # Audit35 platform L3: the third boundary itself
        # was the assembly (14 used/4 help, 20 used/6
        # help read safal). Basic kaam bina madad means
        # help on at most a quarter of used days --
        # early learning help, then unaided.
        "bina_madad_basic_kaam": bool(used_day_rows)
            and used_day_rows[-1]["help_needed"] is False
            and help_total * 4 <= len(used_day_rows),
        "restore_dikhaya": _kind_ok("restore-demo"),
        "export_dikhaya": _kind_ok("export-demo"),
        "feedback_mila": _kind_ok("feedback")
            and _feedback_after_demos,
        "zero_unrecovered_loss": not any(
            e["kind"] == "data-loss-unrecovered" for e in events),
        "zero_privacy_ghatna": not any(
            e["kind"] == "privacy-incident" for e in events),
    }
    hard_fail = not checks["zero_unrecovered_loss"] or \
        not checks["zero_privacy_ghatna"]
    if distinct_days < MIN_DAYS:
        result = "adhura"  # incomplete — safalta ka daava nahi
    elif hard_fail:
        result = "asafal"
    elif all(checks.values()):
        result = "safal"
    else:
        result = "beech-ka"
    return {"pilot_code": data["pilot_code"], "days": distinct_days,
            "used_days": used_days, "checks": checks, "verdict": result}


def _yes_no(value: str) -> bool:
    if value == "yes":
        return True
    if value == "no":
        return False
    raise argparse.ArgumentTypeError("yes ya no do")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GharBase pilot tracker")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "day", "event", "status"):
        p = sub.add_parser(name)
        p.add_argument("--file", default="./pilot-tracker.json")
        if name == "init":
            p.add_argument("--pilot-code", required=True)
        elif name == "day":
            p.add_argument("--used", type=_yes_no, required=True)
            p.add_argument("--parallel-register", type=_yes_no, required=True)
            p.add_argument("--help-needed", type=_yes_no, required=True)
            p.add_argument("--date", default=None)
        elif name == "event":
            p.add_argument("--kind", choices=_EVENTS, required=True)
            p.add_argument("--ok", type=_yes_no, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            init_tracker(args.file, args.pilot_code)
            print(f"Tracker shuru: {args.file} (code {args.pilot_code})")
        elif args.command == "day":
            add_day(args.file, args.used, args.parallel_register,
                    args.help_needed, args.date)
            print("Din likh gaya.")
        elif args.command == "event":
            add_event(args.file, args.kind, args.ok)
            print("Event likh gaya.")
        else:
            v = verdict(_load(Path(args.file)))
            print(f"Pilot {v['pilot_code']}: {v['days']} din, "
                  f"{v['used_days']} din istemal")
            for key, ok in v["checks"].items():
                print(f"  {'✓' if ok else '✗'} {key}")
            print(f"Natija: {v['verdict']}")
    except TrackerError as exc:
        print(f"Ruka / refused: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
