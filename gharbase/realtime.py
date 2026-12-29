"""GharBase realtime: in-memory SSE event bus (Python stdlib only).

Single-instance by design (Wave 1 architecture): subscribers live in this
process. A second instance on the same data dir must refuse to start
elsewhere in the platform; this module makes no clustering claim.

Security notes (Wave 1 Task 5):
- Topic names are allowlist-validated; payloads must be JSON-serializable
  and size-capped, so a publisher cannot flood memory via huge events.
- Subscriber and topic counts are capped (abuse / slow-loris guard).
- A slow consumer whose bounded queue fills is dropped (disconnected),
  never allowed to block publishers or grow memory without bound.
- Closing a subscription discards its queued events (Audit5 L5):
  ``get()`` on a closed subscription raises immediately, so events
  queued before a permission change / revocation / slow-consumer
  drop are never drained afterwards.
- This module does no auth: the HTTP layer must check table permissions
  before subscribing a client to a topic (deny-by-default). It does
  support the HTTP layer's per-subscriber duties (Task 74, audit H2/M16):
  a ``transform`` callable filters/redacts each event for that one
  subscriber at publish time (return None = do not deliver), an
  ``owner_key`` caps subscriptions per user, and ``stream`` can
  periodically reauthorize and close the stream when it fails.
- Audit18 auth L3: eviction closes streams NOW, not at the next
  periodic reauthorization. ``close_owner`` / ``close_session_key``
  / ``close_all`` end every matching subscription (queued events
  discarded, Audit5 L5); the HTTP layer calls them inside the same
  write lock that revokes the sessions, and subscribes inside that
  lock after revalidating, so no stream can slip in after the close
  on a dead session. ``session_key`` is an opaque hash of the
  session token, never the token itself.
- Audit10 data-L3: one publish snapshots the payload once and
  shares that single immutable (deep-frozen) payload with every
  subscriber -- no per-subscriber deepcopy in the writer thread
  (500 subscribers x a 60 KiB payload cost ~57 ms per event).
  ``Event.data`` from publish() is read-only: dicts/lists in it
  raise TypeError on mutation. A transform that redacts must
  return a new Event (the app filter already does); a transform
  that tries to mutate the shared payload fails closed like any
  other transform error.
"""

from __future__ import annotations

import json
import math
import queue
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Optional

# Audit19 data-L7: \Z, not $ -- Python $ also matches before a
# final newline, so topic "abc\n" validated as a distinct topic
# publish("abc") never reaches and event_type "msg\n" split
# the SSE frame before its data: line.
_TOPIC_RE = re.compile(r"^[a-z][a-z0-9_.\-]{0,127}\Z")
_EVENT_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.\-]{0,63}\Z")

DEFAULT_MAX_QUEUE = 100          # events buffered per subscriber
DEFAULT_MAX_SUBSCRIBERS = 500    # total across all topics
DEFAULT_MAX_SUBSCRIBERS_PER_USER = 20  # one user cannot exhaust the bus
DEFAULT_MAX_TOPICS = 200
DEFAULT_MAX_PAYLOAD_BYTES = 64 * 1024
DEFAULT_HEARTBEAT_SECONDS = 15.0


class RealtimeError(ValueError):
    """Raised for invalid topics/payloads or exceeded caps."""


def _validate_cap(name: str, value: int) -> int:
    """Audit14 L1: caps are ints >= 1, nothing else. NaN passed the
    old ``< 1`` check (every NaN comparison is False) and silently
    unbounded the queue/payload cap; float caps (2.5 subscribers)
    and bool/str shapes likewise refuse typed instead of
    half-working or crashing raw."""
    # Fuzz round 19: absurd caps (10**30) silently unbounded the
    # bus, and an absurd name made the refusal itself unencodable
    # or unbounded. Name is sanitised for the message only.
    if isinstance(value, bool) or not isinstance(value, int) \
            or not (1 <= value <= 10_000_000):
        safe = name if isinstance(name, str) and len(name) <= 64 \
            and all(32 <= ord(c) < 127 for c in name) else "cap"
        raise RealtimeError(f"{safe} must be an int in 1..10000000")
    return value


def _short_repr(value) -> str:
    """Bounded, encodable repr for refusal messages (fuzz round 21:
    a 10,000-char topic/event_type echoed whole into the error)."""
    try:
        text = repr(value)
    except Exception:
        text = f"<{type(value).__name__}>"
    return text.encode("utf-8", "backslashreplace").decode(
        "utf-8")[:80]


@dataclass(frozen=True)
class Event:
    id: int
    topic: str
    type: str
    data: Any
    published_at: float  # epoch seconds from the bus clock


class _FrozenDict(dict):
    """dict that refuses mutation (Audit10 data-L3).

    A dict subclass, not MappingProxyType, so isinstance checks,
    equality with plain dicts and json.dumps keep working for
    every existing consumer (the app SSE filter, format_sse)."""

    def _immutable(self, *args: Any, **kwargs: Any) -> Any:
        raise TypeError("event payload is immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    __ior__ = _immutable
    clear = _immutable
    pop = _immutable
    popitem = _immutable
    setdefault = _immutable
    update = _immutable


class _FrozenList(list):
    """list that refuses mutation; see _FrozenDict."""

    def _immutable(self, *args: Any, **kwargs: Any) -> Any:
        raise TypeError("event payload is immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    __iadd__ = _immutable
    __imul__ = _immutable
    append = _immutable
    clear = _immutable
    extend = _immutable
    insert = _immutable
    pop = _immutable
    remove = _immutable
    reverse = _immutable
    sort = _immutable


_MAX_FREEZE_DEPTH = 200


def _freeze_payload(value: Any, _depth: int = 0) -> Any:
    """Deep-freeze a JSON-decoded payload in place-shaped copies:
    containers become _FrozenDict/_FrozenList, scalars (incl.
    the wide strings that dominate payload size) are shared.

    Fuzz round 16 (Task 424): absurdly deep/cyclic payloads
    refuse typed (RealtimeError) at a depth cap instead of raw
    RecursionError; publish() already turns that into its stub
    fallback."""
    if _depth > _MAX_FREEZE_DEPTH:
        raise RealtimeError("payload nested too deep")
    if isinstance(value, dict):
        return _FrozenDict(
            (key, _freeze_payload(item, _depth + 1))
            for key, item in value.items())
    if isinstance(value, list):
        return _FrozenList(
            _freeze_payload(item, _depth + 1) for item in value)
    return value


def _payload_expansion_exceeds(value: Any, cap: int) -> bool:
    """True when a payload's expanded size provably exceeds
    ``cap`` bytes (Audit18 data-L4).

    publish()/format_sse() used to json.dumps first and compare
    length after, so a library caller handing a shared-reference
    DAG ([big_string] * 6000, ~60 MB expanded) burned seconds
    and hundreds of MB transiently for a payload refused anyway
    (wire JSON cannot share references; this is the library
    shape). Iterative walk charging 1 per node plus string/key
    lengths and integer digit counts: the charge never exceeds
    the encoded byte length, so no within-cap payload is newly
    refused, and an over-cap expansion refuses before dumps.
    Cycles charge a node per lap and trip the cap."""
    # Fuzz round 31 (Task 484): an absurd cap (None/str/list/
    # NaN/bool/negative) crashed raw in the charge comparison;
    # it fails closed -- the payload is judged over-cap.
    if isinstance(cap, bool) or not isinstance(cap, int) \
            or cap < 0:
        return True
    stack = [value]
    charge = 0
    while stack:
        item = stack.pop()
        charge += 1
        if isinstance(item, str):
            charge += len(item)
        elif isinstance(item, int) \
                and not isinstance(item, bool):
            charge += item.bit_length() * 30103 // 100000
        if charge > cap:
            return True
        if isinstance(item, dict):
            if charge + 2 * len(item) > cap:
                return True
            for key in item:
                if isinstance(key, str):
                    charge += len(key)
                elif isinstance(key, int) \
                        and not isinstance(key, bool):
                    charge += key.bit_length() * 30103 // 100000
                if charge > cap:
                    return True
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            if charge + len(item) > cap:
                return True
            stack.extend(item)
    return False


def format_sse(event: Event) -> str:
    """Render one event as an SSE frame. Data is single-line JSON, so a
    payload can never inject extra SSE fields via embedded newlines.

    Fuzz round 4: the type/id are validated here too, not only in
    publish() -- a directly-built Event with a newline in its type
    injected extra SSE fields into the frame."""
    if not isinstance(event, Event):
        raise RealtimeError("format_sse needs an Event")
    if not isinstance(event.type, str) \
            or not _EVENT_TYPE_RE.match(event.type):
        raise RealtimeError(f"invalid event_type ({type(event.type).__name__})")
    if isinstance(event.id, bool) or not isinstance(event.id, int) \
            or not 0 <= event.id <= 2 ** 63 - 1:
        raise RealtimeError(f"invalid event id ({type(event.id).__name__})")
    # Fuzz round 7: strict JSON only -- NaN/Infinity, lone
    # surrogates, >4300-digit ints and deep nesting refuse typed
    # instead of emitting a frame clients cannot parse/encode.
    if _payload_expansion_exceeds(
            event.data, DEFAULT_MAX_PAYLOAD_BYTES):
        raise RealtimeError("event data exceeds size cap")
    try:
        payload = json.dumps(event.data, ensure_ascii=False,
                             separators=(",", ":"), allow_nan=False)
        payload_bytes = payload.encode("utf-8")
    except (ValueError, TypeError, RecursionError,
            UnicodeEncodeError) as exc:
        raise RealtimeError(f"event data is not strict JSON: {exc}") from None
    # Fuzz round 27 (Task 468): publish() caps payloads at
    # DEFAULT_MAX_PAYLOAD_BYTES, but a directly-built Event
    # rendered an unbounded frame here.
    if len(payload_bytes) > DEFAULT_MAX_PAYLOAD_BYTES:
        raise RealtimeError("event data exceeds size cap")
    return f"id: {event.id}\nevent: {event.type}\ndata: {payload}\n\n"


def format_heartbeat() -> str:
    """SSE comment frame: keeps proxies/browsers from timing the stream
    out, ignored by EventSource clients."""
    return ": heartbeat\n\n"


class Subscription:
    """One subscriber's bounded queue for one topic."""

    def __init__(self, bus: "EventBus", topic: str, max_queue: int,
                 owner_key: Optional[str] = None,
                 transform: Optional[Callable[[Event], Optional[Event]]] = None,
                 session_key: Optional[str] = None
                 ) -> None:
        self._bus = bus
        self.topic = topic
        self.owner_key = owner_key
        # Audit18 auth L3: opaque session identity (a hash, never the
        # raw token) so a single-session logout closes exactly that
        # session's streams, not the owner's other live sessions.
        self.session_key = session_key
        # Audit17 data-L11: a non-callable transform was accepted
        # here and only failed at first publish, silently
        # dropping the event and closing as filter-error. A
        # wiring typo refuses typed at subscribe time.
        if transform is not None and not callable(transform):
            raise RealtimeError("transform must be callable or None")
        # Per-subscriber filter/redaction, applied at publish time in
        # the publisher's thread. Must be fast and never block.
        self.transform = transform
        self._queue: "queue.Queue[Event]" = queue.Queue(
            maxsize=_validate_cap("max_queue", max_queue))
        self._closed = threading.Event()
        self.dropped_reason: Optional[str] = None

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    def get(self, timeout: Optional[float] = None) -> Event:
        """Next event; raises queue.Empty on timeout, RealtimeError
        if closed. Audit5 L5: queued events are NOT drainable after
        close -- close discards them and get() raises at once, even
        if a racing publish queued one after the discard.
        Audit13 L7: timeout=NaN hung forever (every comparison
        False, the deadline never arrived); non-finite/negative/
        non-numeric timeouts refuse typed instead."""
        if timeout is not None:
            if isinstance(timeout, bool) \
                    or not isinstance(timeout, (int, float)) \
                    or not math.isfinite(timeout) or timeout < 0:
                raise RealtimeError(
                    "timeout must be a finite number >= 0 or None")
            timeout = float(timeout)
        while True:
            if self._closed.is_set():
                raise RealtimeError(
                    f"subscription closed ({self.dropped_reason or 'unsubscribed'})"
                )
            try:
                event = self._queue.get(
                    timeout=0.05 if timeout is None
                    else min(timeout, 0.05))
            except queue.Empty:
                if timeout is not None:
                    timeout -= 0.05
                    if timeout <= 0:
                        raise
                continue
            if self._closed.is_set():
                raise RealtimeError(
                    f"subscription closed ({self.dropped_reason or 'unsubscribed'})"
                )
            return event

    def stream(self, heartbeat_seconds: float = DEFAULT_HEARTBEAT_SECONDS,
               reauthorize: Optional[Callable[[], bool]] = None,
               reauthorize_seconds: float = 30.0) -> Iterator[str]:
        """Yield SSE frames forever (until closed), emitting a heartbeat
        comment whenever no event arrives within heartbeat_seconds.
        The HTTP handler writes each yielded string and flushes.

        ``reauthorize`` (Task 74, audit M16) is re-checked every
        ``reauthorize_seconds`` -- on idle wakes and before delivering
        an event once due -- and the stream closes when it returns
        False or raises, so permission tightening, session revocation
        or deactivation stops an established stream instead of only
        being checked at subscribe time.

        Audit13 L7: heartbeat_seconds=NaN/inf hung the stream
        forever (no heartbeat, no timeout). Timing values refuse
        typed, eagerly at call time -- not on first next() -- and
        clamp to a day so deadline arithmetic cannot overflow."""
        for _name, _value in (
                ("heartbeat_seconds", heartbeat_seconds),
                ("reauthorize_seconds", reauthorize_seconds)):
            if _name == "reauthorize_seconds" and reauthorize is None:
                continue
            if isinstance(_value, bool) \
                    or not isinstance(_value, (int, float)) \
                    or not math.isfinite(_value) or _value <= 0:
                raise RealtimeError(
                    f"{_name} must be a finite number > 0")
        heartbeat_seconds = min(86400.0, float(heartbeat_seconds))
        reauthorize_seconds = min(86400.0, float(reauthorize_seconds)) \
            if reauthorize is not None else reauthorize_seconds
        return self._stream_frames(
            heartbeat_seconds, reauthorize, reauthorize_seconds)

    def _stream_frames(self, heartbeat_seconds, reauthorize,
                       reauthorize_seconds) -> Iterator[str]:
        next_check = (time.monotonic() + reauthorize_seconds
                      if reauthorize is not None else None)
        last_frame = time.monotonic()
        while not self.closed:
            wait = heartbeat_seconds - (time.monotonic() - last_frame)
            if next_check is not None:
                wait = min(wait, next_check - time.monotonic())
            try:
                event = self.get(timeout=max(wait, 0.01))
            except queue.Empty:
                event = None
            except RealtimeError:
                return
            if next_check is not None and time.monotonic() >= next_check:
                try:
                    allowed = bool(reauthorize())
                except Exception:
                    allowed = False
                if not allowed:
                    self.close(reason="reauthorization-failed")
                    return
                next_check = time.monotonic() + reauthorize_seconds
            if event is None:
                if time.monotonic() - last_frame >= heartbeat_seconds:
                    last_frame = time.monotonic()
                    yield format_heartbeat()
                continue
            if self.closed:  # Audit5 L5: closed while fetching
                return
            last_frame = time.monotonic()
            yield format_sse(event)

    def close(self, reason: str = "unsubscribed") -> None:
        if not self._closed.is_set():
            self.dropped_reason = reason
            self._closed.set()
            # Audit5 L5: discard queued events so they can neither
            # be drained nor hold memory after close.
            while True:
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    break
            self._bus._remove(self)

    def __enter__(self) -> "Subscription":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # internal: called by bus.publish; False means "queue full, drop me"
    def _offer(self, event: Event) -> bool:
        if self._closed.is_set():
            return False
        # Audit10 data-L3: subscribers share the one immutable
        # payload snapshot from publish() -- no per-subscriber
        # deepcopy in the writer thread.
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            return False
        # Audit17 data-L11: close() racing the put drained the
        # queue before this event landed, so publish counted a
        # delivery into a revoked subscription and the payload
        # stayed queued (undrainable, but retained). Recheck
        # after the put: losing the race drains whatever is
        # queued -- close discards queued events by design --
        # and reports not-delivered.
        if self._closed.is_set():
            while True:
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    break
            return False
        return True


@dataclass
class PublishResult:
    delivered: int = 0
    dropped_slow_consumers: int = 0


class EventBus:
    def __init__(
        self,
        *,
        max_queue: int = DEFAULT_MAX_QUEUE,
        max_subscribers: int = DEFAULT_MAX_SUBSCRIBERS,
        max_subscribers_per_user: int = DEFAULT_MAX_SUBSCRIBERS_PER_USER,
        max_topics: int = DEFAULT_MAX_TOPICS,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
        clock=time.time,
    ) -> None:
        # Audit14 L1: every cap (max_payload_bytes included -- it
        # was not checked at all) is a finite int >= 1; NaN/inf/
        # float/bool/str refuse typed. See _validate_cap.
        self._max_queue = _validate_cap("max_queue", max_queue)
        self._max_subscribers = _validate_cap(
            "max_subscribers", max_subscribers)
        self._max_subscribers_per_user = _validate_cap(
            "max_subscribers_per_user", max_subscribers_per_user)
        self._max_topics = _validate_cap("max_topics", max_topics)
        self._max_payload_bytes = _validate_cap(
            "max_payload_bytes", max_payload_bytes)
        # Audit17 data-L11 (adjacent): a non-callable clock only
        # crashed at first publish; refuse typed at construction.
        if not callable(clock):
            raise RealtimeError("clock must be callable")
        self._clock = clock
        self._lock = threading.Lock()
        self._topics: dict[str, set[Subscription]] = {}
        # Audit2 Low 9: per-topic sequence, so ID gaps cannot leak
        # other topics' activity volume to a subscriber.
        # Audit8 data-L3: bounded (see _prune_topic_ids); an
        # OrderedDict so the oldest idle topics evict first.
        from collections import OrderedDict
        self._topic_ids: OrderedDict[str, int] = OrderedDict()
        self._subscriber_count = 0
        self._owner_counts: dict[str, int] = {}

    # -- validation -----------------------------------------------------
    @staticmethod
    def validate_topic(topic: str) -> str:
        if not isinstance(topic, str) or not _TOPIC_RE.match(topic):
            raise RealtimeError(
                "topic must match ^[a-z][a-z0-9_.-]{0,127}\\Z "
                f"(got {_short_repr(topic)})"
            )
        return topic

    # -- subscribe / unsubscribe ---------------------------------------
    def subscribe(self, topic: str, owner_key: Optional[str] = None,
                  transform: Optional[Callable[[Event], Optional[Event]]] = None,
                  session_key: Optional[str] = None
                  ) -> Subscription:
        self.validate_topic(topic)
        # Fuzz round 21: owner_key was str()-ed blindly -- a list
        # became its repr as a cap bucket, a surrogate/huge key
        # polluted counts. Owner keys are short text ids.
        # Audit18 auth L3: session_key gets the same shape rule.
        for _name, _key in (("owner_key", owner_key),
                            ("session_key", session_key)):
            if _key is not None and (
                    not isinstance(_key, str)
                    or not _key or len(_key) > 256):
                raise RealtimeError(f"{_name} must be short text")
            if _key is not None:
                try:
                    _key.encode("utf-8")
                except UnicodeEncodeError:
                    raise RealtimeError(
                        f"{_name} must be short text") from None
        owner = owner_key
        with self._lock:
            if self._subscriber_count >= self._max_subscribers:
                raise RealtimeError("subscriber cap reached")
            if (owner is not None and self._owner_counts.get(owner, 0)
                    >= self._max_subscribers_per_user):
                raise RealtimeError("per-user subscriber cap reached")
            if topic not in self._topics and len(self._topics) >= self._max_topics:
                raise RealtimeError("topic cap reached")
            sub = Subscription(self, topic, self._max_queue,
                               owner_key=owner, transform=transform,
                               session_key=session_key)
            self._topics.setdefault(topic, set()).add(sub)
            self._subscriber_count += 1
            if owner is not None:
                self._owner_counts[owner] = \
                    self._owner_counts.get(owner, 0) + 1
            return sub

    def close_topic_prefix(self, prefix: str,
                           reason: str = "permissions-changed") -> int:
        """Close every subscription on topics starting with ``prefix``.

        Used when a table's permissions change (Task 74): established
        streams end and clients reconnect through the subscribe-time
        permission check under the new rules, instead of streaming on
        under the old ones."""
        # Fuzz round 21: non-text prefix crashed prefix + "." raw
        # once any topic existed; absurd prefixes close nothing.
        if not isinstance(prefix, str) or not prefix \
                or len(prefix) > 128:
            return 0
        try:
            prefix.encode("utf-8")
        except UnicodeEncodeError:
            return 0
        with self._lock:
            targets = [sub for topic, subs in self._topics.items()
                       if topic == prefix or topic.startswith(prefix + ".")
                       for sub in subs]
        for sub in targets:
            sub.close(reason=reason)
        return len(targets)

    def _close_matching(self, predicate, reason: str) -> int:
        with self._lock:
            targets = [sub for subs in self._topics.values()
                       for sub in subs if predicate(sub)]
        for sub in targets:
            sub.close(reason=reason)
        return len(targets)

    def close_owner(self, owner_key: str,
                    reason: str = "session-evicted") -> int:
        """Audit18 auth L3: close every subscription of one owner.

        Called by the HTTP layer when that user's sessions are
        evicted wholesale (logout-all, password change, MFA
        confirm/disable/regenerate, admin MFA reset, deactivation),
        inside the same write lock as the revocation + subscribe
        revalidation, so an evicted stream receives no post-eviction
        row instead of streaming until the periodic reauthorization.
        An ill-typed key closes nothing (never every stream)."""
        if not isinstance(owner_key, str) or not owner_key:
            return 0
        return self._close_matching(
            lambda sub: sub.owner_key == owner_key, reason)

    def close_session_key(self, session_key: str,
                          reason: str = "session-evicted") -> int:
        """Audit18 auth L3: close one session's subscriptions (single
        logout); the owner's other live sessions keep streaming."""
        if not isinstance(session_key, str) or not session_key:
            return 0
        return self._close_matching(
            lambda sub: sub.session_key == session_key, reason)

    def close_all(self, reason: str = "session-evicted") -> int:
        """Audit18 auth L3: close every subscription (restore-upload
        revokes every restored session)."""
        return self._close_matching(lambda sub: True, reason)

    def _remove(self, sub: Subscription) -> None:
        with self._lock:
            subs = self._topics.get(sub.topic)
            if subs and sub in subs:
                subs.discard(sub)
                self._subscriber_count -= 1
                if sub.owner_key is not None:
                    left = self._owner_counts.get(sub.owner_key, 1) - 1
                    if left > 0:
                        self._owner_counts[sub.owner_key] = left
                    else:
                        self._owner_counts.pop(sub.owner_key, None)
                if not subs:
                    del self._topics[sub.topic]

    def subscriber_count(self, topic: Optional[str] = None,
                         owner_key: Optional[str] = None) -> int:
        # Fuzz round 21: unhashable topic crashed dict lookup raw.
        if owner_key is not None and not isinstance(owner_key, str):
            return 0
        if topic is not None and not isinstance(topic, str):
            return 0
        with self._lock:
            if owner_key is not None:
                return self._owner_counts.get(owner_key, 0)
            if topic is None:
                return self._subscriber_count
            return len(self._topics.get(topic, ()))

    def _prune_topic_ids(self) -> None:
        """Audit8 data-L3: keep at most max_topics sequence
        entries; evict oldest topics with no subscribers first.
        Caller holds the lock. An evicted topic's sequence
        restarts if it is subscribed again -- bounded memory
        wins over a monotonic id for a long-idle topic."""
        while len(self._topic_ids) > self._max_topics:
            for idle in list(self._topic_ids):
                if idle not in self._topics:
                    del self._topic_ids[idle]
                    break
            else:
                break

    # -- publish ---------------------------------------------------------
    def publish(self, topic: str, data: Any, event_type: str = "message") -> PublishResult:
        """Deliver to every subscriber of `topic` only. Never blocks:
        a subscriber with a full queue is dropped and counted."""
        self.validate_topic(topic)
        if not isinstance(event_type, str) \
                or not _EVENT_TYPE_RE.match(event_type):
            raise RealtimeError(
                f"invalid event_type {_short_repr(event_type)}")
        if _payload_expansion_exceeds(
                data, self._max_payload_bytes):
            raise RealtimeError("payload exceeds size cap")
        try:
            encoded = json.dumps(data, ensure_ascii=False,
                                 allow_nan=False)
            # Audit11 L1: a lone-surrogate row value dumps fine
            # with ensure_ascii=False but cannot encode as UTF-8;
            # the encode used to sit outside this try (after the
            # snapshot) and escape raw, so publish_row_event's
            # `except RealtimeError` stub fallback never ran and
            # hooks/webhooks after it were skipped.
            # Audit11 data-M4: deeply-nested payloads likewise
            # raised raw RecursionError. Both are typed refusals
            # here, so the stub fallback runs instead.
            encoded_bytes = encoded.encode("utf-8")
        except (TypeError, ValueError, RecursionError,
                UnicodeEncodeError) as exc:
            raise RealtimeError(f"payload is not JSON-serializable: {exc}") from exc
        if len(encoded_bytes) > self._max_payload_bytes:
            raise RealtimeError("payload exceeds size cap")
        # Audit2 Low 6: snapshot the payload; later mutation of the
        # publisher's object must not change queued events.
        # Audit10 data-L3: subscribers share this one snapshot,
        # deep-frozen so no subscriber/transform can mutate it
        # for the others -- instead of a deepcopy per subscriber.
        try:
            data = _freeze_payload(json.loads(encoded))
        except RecursionError as exc:
            raise RealtimeError(
                f"payload nested too deep: {exc}") from exc

        with self._lock:
            targets = list(self._topics.get(topic, ()))
            if targets or topic in self._topic_ids:
                # Audit8 data-L3: publishing to a topic nobody
                # subscribes to must not create a permanent entry
                # (one per owner topic ever published, unbounded).
                self._topic_ids[topic] = \
                    self._topic_ids.get(topic, 0) + 1
                self._topic_ids.move_to_end(topic)
                event_id = self._topic_ids[topic]
                self._prune_topic_ids()
            else:
                event_id = 1
            event = Event(
                id=event_id,
                topic=topic,
                type=event_type,
                data=data,
                published_at=self._clock(),
            )

        result = PublishResult()
        for sub in targets:
            # Per-subscriber filter/redaction (Task 74): the same event
            # may be delivered whole to an admin, redacted to a member,
            # or not at all. A transform that raises fails closed --
            # the event is withheld and the subscription dropped.
            delivered_event = event
            if sub.transform is not None:
                try:
                    delivered_event = sub.transform(event)
                except Exception:
                    sub.close(reason="filter-error")
                    continue
                if delivered_event is None:
                    continue
            if sub._offer(delivered_event):
                result.delivered += 1
            elif not sub.closed:
                # Slow consumer: drop the subscription, keep everyone else.
                sub.close(reason="slow-consumer")
                result.dropped_slow_consumers += 1
        return result
