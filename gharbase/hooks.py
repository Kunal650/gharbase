"""GharBase hooks: admin-registered row-event functions (Task 109).

A hook is a Python function the *operator* registers in code, in the
same trust class as a registered job (jobs.py). When a row is created,
updated or deleted through the app, matching hooks are called with a
copy of the event AFTER the write has committed and after realtime
subscribers were notified.

Security rules (the whole point of this module):
- Registration is code-only. There is no HTTP route, no dashboard
  field, no database row and no config value that can name or supply
  hook code. No eval/exec, no shell, no user code upload, no import
  by string name. If it is not a callable handed in by the operator's
  own Python process, it does not run.
- Hooks run after-commit and cannot veto, roll back or mutate the
  write. The return value is ignored. A hook that needs to change
  data must do it through the normal TableAPI with its own actor, so
  permissions, owner rules and audit still apply.
- Each hook gets its own deep copy of the event; mutating it affects
  nobody. Oversized rows are replaced by a minimal ``{"id": ...}``
  receipt with ``row_truncated`` set, never copied unbounded.
- Failure isolation: an exception, a timeout or a busy pool in one
  hook never fails the request, never blocks the other hooks, and
  never undoes the row write. dispatch() itself never raises.
- Per-hook order: events for one hook run serially in dispatch
  order (one FIFO worker per hook; different hooks run in
  parallel up to ``max_concurrent``). Audit15 platform L4: a
  timed-out hook's zombie thread cannot be killed, so -- like
  jobs' retry-while-zombie exclusion -- the next event for the
  SAME hook is recorded ``skipped_busy`` while that zombie is
  alive instead of running concurrently with itself (completion
  order could invert). Events are best-effort: skipped, not
  queued behind a possibly-forever zombie; once the zombie
  returns, later events run normally, still in dispatch order.
- Timeout is a wall-time cap enforced by joining a daemon thread.
  A Python thread cannot be forcibly killed (same honest limit as
  jobs): a timed-out hook may keep running and may still produce
  side effects. Timed-out threads are tracked as zombies and counted
  in stats(); at most ``max_concurrent`` hooks run at once and extra
  dispatches are recorded as ``skipped_busy`` instead of queueing
  unbounded work behind a stuck hook.
- Recursion guard (Audit3 H-2): dispatch carries a depth token --
  in the event payload (``depth``), in a contextvar the hook thread
  runs under, and as an explicit ``dispatch(..., depth=...)``
  argument. A dispatch at depth >= 1 (a hook writing a row, which
  would dispatch again) is recorded ``skipped_recursion`` and no
  hook runs. A hook that spawns its own thread must carry the token
  across (``contextvars.copy_context().run(...)`` or pass
  ``depth=event["depth"] + 1``); a plain new thread, another process,
  or a loop back through HTTP/TableAPI from outside the hook's
  context is NOT stopped by construction -- operator code is trusted
  and can always write rows. What bounds those paths is the global
  in-flight budget: at most ``max_concurrent`` dispatches may be in
  flight at once registry-wide, extras are ``skipped_busy`` instead
  of queueing, so simultaneous nesting cannot grow without bound.
- Actor + writer-view payload (Audit3 H-3): ``dispatch(...,
  actor=...)`` puts the triggering actor id in the event, the result
  and the audit record. The row is the *writer's* view: a member
  write carries no hidden columns, but an ADMIN write includes
  hidden columns and ``owner_id``, and every subscribed hook sees
  them. Hooks are operator-trusted, so this is not escalation, but
  never forward event rows to members/public tables. A drop-box
  (write-without-read) insert returns only a minimal
  ``{id, owner_id}`` receipt, so hooks on such tables get no row
  data beyond that receipt.
- Not persisted (Audit3 H-4): registration is code-only and the
  registry is in-memory, empty by default. Backups contain no hook
  definitions, so a restore cannot resurrect a poisoned hook -- and
  hooks silently vanish on restart/restore unless the embedding
  process re-registers them. After a restart or restore, check
  ``hooks_registered`` in the admin health answer; 0 means none are
  running, whatever ran before.
- Unregister cancels queued work (Audit5 L4): the worker re-checks
  that the exact registration is still live before running a queued
  event; a hook unregistered (or replaced) after dispatch is recorded
  ``skipped_unregistered`` and never runs. A hook already running
  cannot be cancelled (threads cannot be killed), but Audit20
  platform L5: a same-name re-registration's events wait for that
  running predecessor to finish instead of executing beside it --
  per-hook-name FIFO holds across generations, not only within
  one registration. ``events``/``tables``
  may be any iterable (generators are materialised once, bounded);
  the row is deep-copied at dispatch, so later caller mutation cannot
  change a queued event.
- Audit: every dispatch result is handed to ``audit_fn`` as
  name/event/table/row_id/actor/depth/status/duration/error-type
  only. Row contents are never audited, logged or kept in recent
  results.

What a hook must NEVER do (operator contract, also in the Hindi
guide docs/hi/21-hooks.md):
- Never treat event row values as code, SQL, shell commands, file
  paths or URLs to fetch without validation: row data is untrusted
  member input even though the hook itself is trusted code.
- Never log, email or publish secrets/PII from rows; never widen
  access (e.g. copying a hidden column into a public table).
- Never block forever, spawn unbounded threads/processes, or assume
  exactly-once delivery: hooks are best-effort after-commit
  notifications, not transactions. Make side effects idempotent.
- Never register a hook you did not write and review: it runs with
  the full privileges of the GharBase process.
"""

from __future__ import annotations

import contextvars
import copy
import itertools
import json
import logging
import math
import queue
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Optional, Sequence

log = logging.getLogger("gharbase.hooks")

EVENTS = ("row.created", "row.updated", "row.deleted")
_NAME_RE = re.compile(r"^[a-z][a-z0-9_.\-]{0,127}\Z")
_TABLE_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}\Z")

MAX_HOOKS = 64
DEFAULT_TIMEOUT_SECONDS = 5.0
MIN_TIMEOUT_SECONDS = 0.1
MAX_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_CONCURRENT = 4
MAX_EVENT_BYTES = 64 * 1024
RECENT_RESULTS_CAP = 100
QUEUE_CAP = 256  # Audit3 H-1: bounded; full queue drops with audit
MAX_TABLES_PER_HOOK = 4096  # Audit5 L4: bound generator materialisation

HookFunc = Callable[[dict], Any]


class HookError(ValueError):
    """Bad hook registration (operator programming error, loud)."""


def _bounded_repr(value) -> str:
    """Fuzz round 33: repr() of a hostile name/event raised raw
    inside the refusal itself; bounded encodable type-safe text."""
    try:
        text = repr(value)
    except Exception:
        text = f"<{type(value).__name__}>"
    return text.encode("utf-8", "replace").decode("utf-8")[:80]


@dataclass(frozen=True)
class _Hook:
    name: str
    fn: HookFunc
    events: frozenset
    tables: Optional[frozenset]  # None = all tables
    timeout: float


class HookRegistry:
    """Registry + dispatcher. One per app; register in code only."""

    def __init__(self, audit_fn: Optional[Callable[[dict], None]] = None,
                 max_concurrent: int = DEFAULT_MAX_CONCURRENT):
        if not isinstance(max_concurrent, int) or isinstance(
                max_concurrent, bool) or not 1 <= max_concurrent <= 32:
            raise HookError("max_concurrent must be an int in 1..32")
        # Fuzz round 21 (Task 444): a non-callable audit_fn was
        # accepted at construction and only failed at dispatch.
        if audit_fn is not None and not callable(audit_fn):
            raise HookError("audit_fn must be callable or None")
        self._audit_fn = audit_fn
        self._hooks: dict[str, _Hook] = {}
        self._lock = threading.Lock()
        self._max_concurrent = max_concurrent
        self._slots = threading.BoundedSemaphore(max_concurrent)
        self._local = threading.local()
        # Audit3 H-2: depth token (contextvar, so copy_context()
        # carries it into operator-spawned threads) + global
        # in-flight dispatch budget.
        self._depth_var: contextvars.ContextVar = contextvars.ContextVar(
            f"gharbase_hook_depth_{id(self)}", default=0)
        self._inflight_dispatches = 0
        self._recent: deque = deque(maxlen=RECENT_RESULTS_CAP)
        self._counts = {"ok": 0, "error": 0, "timeout": 0,
                        "skipped_busy": 0, "skipped_recursion": 0,
                        "skipped_unregistered": 0, "queued": 0}
        self._zombies: set[threading.Thread] = set()
        # Audit15 L4: per-hook zombie threads (by name, so a
        # re-registered hook cannot run beside its predecessor's
        # zombie either).
        self._hook_zombies: dict[str, set[threading.Thread]] = {}
        self._max_concurrent = max_concurrent
        # Merge v15: one FIFO queue + worker per hook, so a hook
        # sees its events in dispatch order (created before
        # updated) while different hooks still run in parallel.
        # QUEUE_CAP bounds queued events registry-wide.
        self._hook_queues: dict[str, queue.Queue] = {}
        # Audit20 platform L5: names with an execution in flight,
        # across registrations. A re-registered same-name hook's
        # worker waits on this condition in _run_one, so the new
        # generation never runs beside a still-running old one.
        self._running_names: set[str] = set()
        self._running_cond = threading.Condition()
        self._queued_total = 0
        self._unfinished = 0
        self._flush_cond = threading.Condition()

    # -- registration (operator code only) ------------------------------
    @staticmethod
    def _materialise(value, cap: int, what: str) -> list:
        # Fuzz round 20: an absurd cap (10**30) crashed islice raw;
        # caps are small registration bounds, anything else refuses.
        if isinstance(cap, bool) or not isinstance(cap, int) \
                or not (0 <= cap <= 100000):
            raise HookError(f"{what} cap sahi nahi hai")
        if isinstance(value, (str, bytes)):
            raise HookError(f"{what} must be a non-empty sequence")
        try:
            items = list(itertools.islice(iter(value), cap + 1))
        except Exception:
            # Fuzz round 33: a hostile iterable/generator raised
            # raw mid-materialisation, not just TypeError at iter().
            raise HookError(
                f"{what} must be a non-empty sequence") from None
        if len(items) > cap:
            raise HookError(f"{what} has more than {cap} entries")
        return items

    def register(self, name: str, fn: HookFunc, *,
                 events: Sequence[str] = EVENTS,
                 tables: Optional[Sequence[str]] = None,
                 timeout: float = DEFAULT_TIMEOUT_SECONDS) -> None:
        if type(name) is not str or not _NAME_RE.match(name):
            raise HookError(
                f"bad hook name: {_bounded_repr(name)}")
        if not callable(fn):
            raise HookError(
                "hook must be a callable registered in code; "
                "code strings/paths are never accepted")
        # Audit5 L4: materialise once, bounded. A generator used to
        # be consumed by the validation loop, leaving tables empty
        # (hook silently matched nothing); an infinite iterable
        # must not hang registration either.
        events_list = self._materialise(events, 64, "events")
        if not events_list:
            raise HookError("events must be a non-empty sequence")
        if any(type(e) is not str or e not in EVENTS
               for e in events_list):
            raise HookError(
                "unknown events: "
                f"{_bounded_repr([e for e in events_list if type(e) is not str or e not in EVENTS])}")
        ev = frozenset(events_list)
        tbl = None
        if tables is not None:
            tables_list = self._materialise(
                tables, MAX_TABLES_PER_HOOK, "tables")
            if not tables_list:
                raise HookError("tables must be None or non-empty sequence")
            for t in tables_list:
                if type(t) is not str or not _TABLE_RE.match(t):
                    raise HookError(
                        f"bad table name: {_bounded_repr(t)}")
            tbl = frozenset(tables_list)
        # Fuzz round 5 (Task 317): float(10**400) raised raw
        # OverflowError; range-check without converting first
        # (NaN fails every comparison, inf fails the ceiling).
        if (isinstance(timeout, bool)
                or not isinstance(timeout, (int, float))
                or not MIN_TIMEOUT_SECONDS <= timeout
                <= MAX_TIMEOUT_SECONDS):
            raise HookError(
                f"timeout must be {MIN_TIMEOUT_SECONDS}.."
                f"{MAX_TIMEOUT_SECONDS} seconds")
        with self._lock:
            if name in self._hooks:
                raise HookError(f"hook already registered: {name}")
            if len(self._hooks) >= MAX_HOOKS:
                raise HookError(f"at most {MAX_HOOKS} hooks")
            self._hooks[name] = _Hook(name, fn, ev, tbl, float(timeout))

    def unregister(self, name: str) -> bool:
        """Remove a hook; its queued (not yet running) events are
        cancelled at the worker's runtime re-check (Audit5 L4).
        Audit6 L1: the per-hook queue/worker is retired too -- a
        sentinel queued behind any pending events makes the worker
        exit after recording them skipped_unregistered, so
        register/unregister cycles cannot leak threads/queues."""
        # Audit8 L4: unhashable name was a raw TypeError.
        # Fuzz round 33: exact str only -- a hostile subclass
        # __hash__/__eq__ must not raise out of unregister.
        if type(name) is not str:
            return False
        with self._lock:
            removed = self._hooks.pop(name, None) is not None
            if removed:
                hook_queue = self._hook_queues.pop(name, None)
                if hook_queue is not None:
                    hook_queue.put_nowait((None, None))  # retire worker
            return removed

    def registered_names(self) -> list[str]:
        with self._lock:
            return sorted(self._hooks)

    def describe(self) -> list[dict]:
        """Names/events/tables/timeout only — never code or row data."""
        with self._lock:
            return [{"name": h.name, "events": sorted(h.events),
                     "tables": (sorted(h.tables)
                                if h.tables is not None else None),
                     "timeout_seconds": h.timeout}
                    for h in sorted(self._hooks.values(),
                                    key=lambda h: h.name)]

    # -- dispatch ---------------------------------------------------------
    def dispatch(self, table: str, event: str, row: dict,
                 actor: str = "", depth: Optional[int] = None
                 ) -> list[dict]:
        """Call matching hooks; never raises, never blocks the write.

        ``actor`` is the triggering actor id (Audit3 H-3); callers
        that know it must pass it, else the audit record cannot say
        who triggered the hook. ``depth`` is the recursion token
        (Audit3 H-2): pass ``event["depth"] + 1`` when re-dispatching
        from operator-spawned threads/processes; the contextvar depth
        is honoured too, whichever is larger. Depth >= 1 never runs
        hooks (``skipped_recursion``).

        Returns one result dict per matching hook (status/duration/
        error type/actor/depth; no row contents)."""
        # Audit6 L3: dispatch must never raise on the write path --
        # an unhashable/non-str table used to TypeError against a
        # tables-filtered hook's frozenset.
        # Audit13 L5: exact-str checks FIRST -- `event not in
        # EVENTS` invoked a hostile object's __eq__, and a str
        # subclass can override __eq__/__hash__ likewise.
        if type(event) is not str or event not in EVENTS \
                or not isinstance(row, dict) \
                or type(table) is not str:
            return []
        # Audit8 L4: only a real int >= 0 is a depth token.
        # Fractional (0.9 truncated to 0 and RAN), negative, bool and
        # unparseable tokens all fail closed like bad tokens already
        # did -- dispatch itself still never raises.
        if depth is None:
            explicit = 0
        elif isinstance(depth, bool) or not isinstance(depth, int) \
                or depth < 0:
            explicit = 1
        else:
            explicit = depth
        effective_depth = max(self._depth_var.get(), explicit, 0)
        with self._lock:
            matching = [h for h in self._hooks.values()
                        if event in h.events
                        and (h.tables is None or table in h.tables)]
        if not matching:
            return []
        try:
            base = self._event_payload(table, event, row, actor,
                                       effective_depth)
        except Exception:
            # Audit13 L5: never-raises contract -- a hostile row
            # (dict subclass whose items()/get() raises, hostile
            # __deepcopy__) drops the dispatch, never the write.
            log.exception("hook dispatch payload failed table=%s",
                          table)
            return []
        if effective_depth >= 1:
            return [self._finish(
                self._result(hook, base, "skipped_recursion"),
                time.monotonic()) for hook in matching]
        # Audit3 H-1: never join hooks in the caller (request) thread.
        # Bounded queue + worker pool; full queue drops audited.
        # Global in-flight budget (H-2) bounds dispatch storms.
        # Merge v13 union: Audit3 H-1 async queue is the bound
        # (QUEUE_CAP, audited skipped_busy on overflow); the H-2
        # in-flight counter tracks queued+running hooks for stats.
        # Depth token above is what stops nesting.
        results = []
        for hook in matching:
            with self._lock:
                if self._queued_total >= QUEUE_CAP:
                    accepted = False
                else:
                    accepted = True
                    self._queued_total += 1
                    self._unfinished += 1
                    self._counts["queued"] += 1
                    self._inflight_dispatches += 1
                    hook_queue = self._hook_queues.get(hook.name)
                    if hook_queue is None:
                        hook_queue = queue.Queue()
                        self._hook_queues[hook.name] = hook_queue
                        threading.Thread(
                            target=self._worker, args=(hook_queue,),
                            daemon=True,
                            name=f"gharbase-hook-worker-{hook.name}"
                        ).start()
                    hook_queue.put_nowait((hook, base))
            if not accepted:
                results.append(self._finish(
                    self._result(hook, base, "skipped_busy"),
                    time.monotonic()))
            else:
                queued = self._result(hook, base, "queued")
                queued["duration_ms"] = 0
                results.append(queued)
        return results

    @staticmethod
    def _result(hook: _Hook, base: dict, status: str) -> dict:
        return {"hook": hook.name, "event": base["event"],
                "table": base["table"],
                # Audit13 L5: copy, so mutating a returned result
                # cannot rewrite the queued event/recent record.
                "row_id": HookRegistry._copy_row_id(base["row"]),
                "actor": base["actor"], "depth": base["depth"],
                "status": status, "error_type": None}

    def _worker(self, hook_queue: queue.Queue) -> None:
        while True:
            hook, base = hook_queue.get()
            if hook is None:  # Audit6 L1: unregister retired this worker
                hook_queue.task_done()
                return
            with self._lock:
                self._queued_total -= 1
                # Audit5 L4: unregister (or replace) after dispatch
                # cancels queued events -- only the exact live
                # registration may run.
                still_registered = self._hooks.get(hook.name) is hook
            try:
                if still_registered:
                    self._run_one(hook, base)
                else:
                    self._finish(
                        self._result(hook, base,
                                     "skipped_unregistered"),
                        time.monotonic())
            finally:
                with self._lock:
                    self._inflight_dispatches -= 1
                with self._flush_cond:
                    self._unfinished -= 1
                    self._flush_cond.notify_all()
                hook_queue.task_done()

    def flush(self, timeout: float = 10.0) -> bool:
        """Wait until queued hooks finish (tests/shutdown). True if
        drained within timeout. Never called on the request path.

        Audit18 platform L8: timed-out zombie threads are waited
        for too -- flush() used to return True while a zombie
        hook was still running, so shutdown/test code trusting
        it lost the side effect silently. False while any zombie
        is alive at the deadline."""
        # Audit8 L4: flush(NaN) never returned (deadline arithmetic
        # with NaN); inf/negative/non-number likewise refuse cleanly.
        if isinstance(timeout, bool) \
                or not isinstance(timeout, (int, float)) \
                or not 0 <= timeout <= 3600:
            raise HookError("flush timeout must be a finite number >= 0")
        deadline = time.monotonic() + timeout
        with self._flush_cond:
            while self._unfinished > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._flush_cond.wait(remaining)
        # L8: join zombies within the same deadline.
        while True:
            with self._lock:
                self._zombies = {t for t in self._zombies
                                 if t.is_alive()}
                zombies = list(self._zombies)
            if not zombies:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            for thread in zombies:
                if thread is threading.current_thread():
                    return False  # cannot join ourselves
                thread.join(min(remaining, 0.05))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break

    @staticmethod
    def _bounded_row_estimate(row: dict) -> bool:
        """Audit10 platform L2: bounded DAG walk before json.dumps
        (mirror of jobs._bounded_json_estimate). A shared-reference
        row expands exponentially in dumps; the MAX_EVENT_BYTES cap
        must fire during the walk. Lower-bound estimate, exact
        check after dumps still decides; depth >100 truncates."""
        stack = [(row, 0)]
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
            if estimated > MAX_EVENT_BYTES:
                return False
            if isinstance(item, dict):
                for key, sub in item.items():
                    # Audit13 L5: never str() a hostile key (its
                    # __str__ may raise out of dispatch). Plain
                    # string keys measure exactly; anything else
                    # gets a bounded allowance and the exact dumps
                    # check afterwards still decides.
                    estimated += (len(key) if type(key) is str
                                  else 32) + 2
                    stack.append((sub, depth + 1))
            elif isinstance(item, (list, tuple)):
                stack.extend((v, depth + 1) for v in item)
        return True

    @staticmethod
    def _copy_row_id(row: dict):
        """Audit13 L5: the truncated receipt's id, deep-copied.

        ``{"id": row["id"]}`` aliased the caller's list/dict id,
        so mutating it after dispatch rewrote the queued hook's
        row id. Only a bounded, JSON-shaped copy is kept; a
        hostile/unbounded id reads as None."""
        try:
            raw = row.get("id")
        except Exception:
            return None
        if raw is None or type(raw) is bool:
            return raw
        if type(raw) is int:
            # Fuzz round 20: a >4300-digit id crashed str() in the
            # receipt/audit path; row ids are SQLite ints.
            return raw if -(2 ** 63) <= raw <= 2 ** 63 - 1 else None
        if type(raw) is float:
            return raw if math.isfinite(raw) else None
        if type(raw) is str:
            if len(raw) > 512:
                return None
            try:
                raw.encode("utf-8")
            except UnicodeEncodeError:
                return None
            return raw
        try:
            copied = copy.deepcopy(raw)
            if not HookRegistry._bounded_row_estimate(
                    {"id": copied}):
                return None
            json.dumps(copied, ensure_ascii=False)
            return copied
        except Exception:
            return None

    @staticmethod
    def _event_payload(table: str, event: str, row: dict,
                       actor: str, depth: int = 0) -> dict:
        payload_row, truncated = row, False
        try:
            if not HookRegistry._bounded_row_estimate(row):
                size = MAX_EVENT_BYTES + 1
            else:
                size = len(json.dumps(row, ensure_ascii=False,
                                      default=str).encode("utf-8"))
        except Exception:
            # Audit8 L2: a 60,000-deep row dict broke dispatch's
            # never-raises contract; it truncates like oversized.
            # Audit13 L5: hostile keys/values raise arbitrary
            # exception types from the estimate/dumps walk.
            size = MAX_EVENT_BYTES + 1
        if size > MAX_EVENT_BYTES:
            payload_row = {"id": HookRegistry._copy_row_id(row)}
            truncated = True
        else:
            # Audit5 L4: snapshot now. Queued events must not alias
            # the caller's dict (later mutation would rewrite a
            # queued event, and hooks share the queued base).
            try:
                payload_row = copy.deepcopy(row)
            except Exception:
                payload_row = {"id": HookRegistry._copy_row_id(row)}
                truncated = True
        try:
            actor_text = str(actor or "")[:128]
        except Exception:  # Audit6 L3: hostile __str__ must not raise
            actor_text = ""
        # Fuzz round 20: surrogate actor text flowed unencodable
        # into audit/JSON, and absurd table/event/depth labels were
        # kept verbatim. Payload labels are bounded encodable text;
        # a bad depth token fails closed at 1 (skipped_recursion).
        actor_text = actor_text.encode(
            "utf-8", "replace").decode("utf-8")
        table_text = table if type(table) is str \
            and len(table) <= 128 else ""
        event_text = event if type(event) is str \
            and len(event) <= 64 else ""
        depth_value = depth if isinstance(depth, int) \
            and not isinstance(depth, bool) \
            and 0 <= depth <= 1000 else 1
        return {"event": event_text, "table": table_text,
                "row": payload_row,
                "row_truncated": truncated,
                "actor": actor_text,
                "depth": depth_value,
                "ts": time.time()}

    def _run_one(self, hook: _Hook, base: dict) -> dict:
        # Audit20 platform L5: claim the hook NAME before running.
        # Unregister retires the old queue/worker, so without this
        # a same-name re-registration got a fresh worker and ran
        # beside the still-running old hook (old-start, new-run,
        # old-end). Waiting here -- in the new worker, holding no
        # registry lock and no concurrency slot -- preserves
        # per-name FIFO across generations. A predecessor that
        # TIMED OUT has already released the name; its zombie is
        # then handled by the skipped_busy check in the inner run.
        with self._running_cond:
            while hook.name in self._running_names:
                self._running_cond.wait()
            self._running_names.add(hook.name)
        try:
            # Unregistered while waiting for the predecessor:
            # queued-work cancellation still applies.
            with self._lock:
                still_registered = self._hooks.get(hook.name) is hook
            if not still_registered:
                return self._finish(
                    self._result(hook, base, "skipped_unregistered"),
                    time.monotonic())
            return self._run_one_inner(hook, base)
        finally:
            with self._running_cond:
                self._running_names.discard(hook.name)
                self._running_cond.notify_all()

    def _run_one_inner(self, hook: _Hook, base: dict) -> dict:
        started = time.monotonic()
        result = self._result(hook, base, "ok")
        if getattr(self._local, "depth", 0) >= 1:
            result["status"] = "skipped_recursion"
            return self._finish(result, started)
        # Audit15 L4: never run a hook concurrently with its own
        # timed-out zombie (jobs' zombie-retry exclusion, hooks
        # edition). Skip-record; FIFO order is preserved because
        # this worker is the hook's only dispatcher.
        with self._lock:
            alive = {t for t in self._hook_zombies.get(hook.name, ())
                     if t.is_alive()}
            if alive:
                self._hook_zombies[hook.name] = alive
            else:
                self._hook_zombies.pop(hook.name, None)
        if alive:
            result["status"] = "skipped_busy"
            return self._finish(result, started)
        if not self._slots.acquire(blocking=False):
            result["status"] = "skipped_busy"
            return self._finish(result, started)
        outcome: dict = {}

        def _target():
            self._local.depth = 1
            # Depth token for anything this hook calls (H-2): a
            # nested dispatch in this thread, or in a thread the
            # hook spawns via copy_context().run, sees depth >= 1.
            token = self._depth_var.set(base["depth"] + 1)
            try:
                hook.fn(copy.deepcopy(base))
            except BaseException as exc:  # isolation: hook bug != app bug
                outcome["error_type"] = type(exc).__name__
            finally:
                self._depth_var.reset(token)
                self._local.depth = 0
                self._slots.release()

        # Run under a copy of the caller's context so contextvars
        # the operator set (incl. an explicit depth) reach the hook.
        ctx = contextvars.copy_context()
        thread = threading.Thread(target=ctx.run, args=(_target,),
                                  daemon=True,
                                  name=f"gharbase-hook-{hook.name}")
        thread.start()
        thread.join(hook.timeout)
        if thread.is_alive():
            result["status"] = "timeout"
            with self._lock:
                self._zombies.add(thread)
                self._hook_zombies.setdefault(
                    hook.name, set()).add(thread)
        elif "error_type" in outcome:
            result["status"] = "error"
            result["error_type"] = outcome["error_type"]
        return self._finish(result, started)

    def _finish(self, result: dict, started: float) -> dict:
        result["duration_ms"] = round(
            (time.monotonic() - started) * 1000, 3)
        with self._lock:
            self._counts[result["status"]] += 1
            self._recent.append(dict(result))
            self._zombies = {t for t in self._zombies if t.is_alive()}
        if result["status"] not in ("ok",):
            log.warning("hook %s %s table=%s status=%s error=%s",
                        result["hook"], result["event"], result["table"],
                        result["status"], result["error_type"])
        if self._audit_fn is not None:
            try:
                self._audit_fn(dict(result))
            except Exception:
                log.exception("hook audit failed hook=%s", result["hook"])
        return result

    # -- visibility -------------------------------------------------------
    def stats(self) -> dict:
        with self._lock:
            self._zombies = {t for t in self._zombies if t.is_alive()}
            return {"registered": len(self._hooks),
                    "counts": dict(self._counts),
                    "zombie_threads": len(self._zombies),
                    "queue_depth": self._queued_total,
                    "inflight_dispatches": self._inflight_dispatches,
                    "max_inflight_dispatches": self._max_concurrent}

    def recent_results(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._recent]
