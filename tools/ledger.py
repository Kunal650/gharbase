"""Append-only transparency ledger for "10,000 Agents, Ek Cloud" (GharBase).

Source of truth: ledger.jsonl — one JSON object per line, one entry per
EVENT (not per task). A task's current state is derived by folding its
entries in order; nothing is ever edited or deleted. Mistakes are fixed by
a CORRECTION entry that references the entry it corrects, and a correction
can move the passed count DOWN in public (that is a feature).

Tamper evidence: every entry carries `prev_hash` (SHA-256 of the previous
entry's canonical form) and `hash` (SHA-256 of its own canonical form,
including prev_hash). Editing, deleting, or reordering any line breaks the
chain and `verify_chain` fails. This proves internal consistency, not that
the boss's judgement was correct — verdict reasons and artifacts stay
public so readers can re-run and disagree.

Stdlib only. Design: wave1/task04-transparency.md §2, §7.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

import chain
import scanner

TOTAL_TASKS = 10_000
GENESIS_HASH = "0" * 64

EVENTS = {"ASSIGNED", "DELIVERED", "PASS", "REWORK", "REJECT", "BLOCKED",
          "CORRECTION"}
VERDICTS = {"PASS", "REWORK", "REJECT"}          # boss judgements
REVISED_VERDICTS = VERDICTS | {"BLOCKED"}        # what a correction may set
REASON_REQUIRED = {"REWORK", "REJECT", "BLOCKED", "CORRECTION"}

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

_ENTRY_ID_RE = re.compile(r"^L-(\d{6})$")
# Field allowlist (audit2 M11): unknown fields are refused, so a new
# field cannot leak until the schema is reviewed.
ALLOWED_FIELDS = {
    "task_id", "event", "date_ist", "wave", "attempt", "boss",
    "role", "brief", "category", "artifact", "artifact_sha256",
    "source_check", "tests", "reason", "corrects", "revised_verdict",
}
RESERVED_FIELDS = {"seq", "entry_id", "prev_hash", "hash"}
# Migration (audit2 M11): Tasks 1-40 were seeded at Task 48 as PASS-only
# entries (seq 1-40, each source_check says so; no ASSIGNED history was
# invented then and none is invented now). Those 40 legacy entries are
# grandfathered; every entry after seq 40 must follow the state machine
# (ASSIGNED before DELIVERED/verdict/BLOCKED). The shipped ledger still
# verifies unchanged; new PASS-without-assignment appends are refused.
LEGACY_SEED_MAX_SEQ = 40
LEGACY_SEED_MARKER = "Seeded retroactively at Task 48"
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_HASH_FIELDS = {"hash", "prev_hash", "artifact_sha256"}


class LedgerError(Exception):
    """Validation, chain, or append failure. Message says exactly what broke."""


class SecretBlocked(LedgerError):
    """Entry text matched the secret/PII scanner; append refused."""


# --------------------------------------------------------------------------
# Canonical form + hashing
# --------------------------------------------------------------------------

def canonical(entry: dict) -> str:
    """Deterministic JSON: sorted keys, no spaces, UTF-8 text kept as-is.

    Fuzz round 13 (Task 412): a non-dict, non-string keys, NaN or a
    lone surrogate crashed with Type/Value/UnicodeEncodeError or
    produced unencodable text; all refuse as LedgerError."""
    # _field_texts also canonicalises numeric scalars for scanning;
    # anything else top-level (None/list/str) is not an entry.
    if isinstance(entry, bool) or not isinstance(entry, (dict, int, float)):
        raise LedgerError("canonical entry must be a dict")
    if isinstance(entry, dict) and not all(
            isinstance(k, str) for k in entry):
        raise LedgerError("canonical entry keys must be text")
    try:
        text = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
        text.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise LedgerError(f"entry is not strict JSON: {exc}") from exc
    return text


def entry_hash(entry: dict) -> str:
    """SHA-256 of the entry's canonical form, excluding its own `hash`."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def entry_id_for(seq: int) -> str:
    # Fuzz round 13: absurd seq crashed format or minted nonsense
    # ids (L--00001, L-000000, 30-digit); refuse typed.
    if isinstance(seq, bool) or not isinstance(seq, int) \
            or not 1 <= seq <= 999_999_999:
        raise LedgerError(f"entry seq out of range: {seq!r:.60}")
    return f"L-{seq:06d}"


# --------------------------------------------------------------------------
# Reading + chain verification
# --------------------------------------------------------------------------


def strict_loads(line: str):
    """Audit2 Low 10: duplicate keys and non-standard numbers
    (NaN/Infinity) are corrupt, never last-wins/accepted."""
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate key {key!r}")
            obj[key] = value
        return obj
    def no_constant(name):
        raise ValueError(f"non-standard JSON number {name}")
    try:
        return json.loads(line, object_pairs_hook=no_dupes,
                          parse_constant=no_constant)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None

def read_entries(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    entries = []
    with open(path, encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                raise LedgerError(f"{path}:{line_no}: blank line in ledger")
            try:
                entries.append(strict_loads(line))
            except ValueError as exc:
                raise LedgerError(f"{path}:{line_no}: invalid JSON: {exc}") from exc
    return entries


def verify_chain(entries: list[dict]) -> None:
    """Raise LedgerError if any entry was edited, deleted, or reordered."""
    if not isinstance(entries, list):
        raise LedgerError("entries must be a list")
    prev_hash = GENESIS_HASH
    for i, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise LedgerError(f"entry {i}: not an object")
        where = f"entry {i} ({entry.get('entry_id', '?')})"
        if type(entry.get("seq")) is not int or entry.get("seq") != i:
            raise LedgerError(f"{where}: seq is {entry.get('seq')!r}, expected {i} "
                              "(line deleted, inserted, or reordered?)")
        if entry.get("entry_id") != entry_id_for(i):
            raise LedgerError(f"{where}: entry_id does not match seq {i}")
        if entry.get("prev_hash") != prev_hash:
            raise LedgerError(f"{where}: prev_hash mismatch — an earlier entry "
                              "was edited or removed")
        if entry.get("hash") != entry_hash(entry):
            raise LedgerError(f"{where}: hash mismatch — this entry was edited "
                              "after it was appended")
        prev_hash = entry["hash"]


# --------------------------------------------------------------------------
# Field + semantic validation
# --------------------------------------------------------------------------

def _validate_fields(entry: dict) -> None:
    # Fuzz11: fold() on un-chained entries used to KeyError on
    # entry_id; every folded entry must carry a well-formed id.
    if not isinstance(entry, dict):
        raise LedgerError("ledger entry must be an object")
    if not isinstance(entry.get("entry_id"), str) \
            or not _ENTRY_ID_RE.match(entry["entry_id"]):
        raise LedgerError("entry_id must be a well-formed ledger id")
    unknown = set(entry) - ALLOWED_FIELDS - RESERVED_FIELDS
    if unknown:
        raise LedgerError(
            f"unknown field(s) {sorted(unknown)} — allowlist only "
            f"{sorted(ALLOWED_FIELDS)}; a new field needs a reviewed "
            "schema change so nothing can leak by accident")
    for opt in ("role", "brief", "artifact", "source_check", "tests",
                "reason"):
        if entry.get(opt) is not None and not isinstance(entry[opt], str):
            raise LedgerError(f"{opt} must be text or null")
    # Audit24 platform L4: a brief carrying ANSI escapes,
    # C0/C1 controls, tag characters, Arabic letter mark,
    # soft hyphen or Hangul filler was appended verbatim
    # into the chain that generates public Markdown. Refuse
    # at append; the escapers (chain/board) strip/escape
    # the rest ($ math, variation selectors, zero-width).
    for opt in ("role", "brief", "artifact", "source_check", "tests",
                "reason"):
        value = entry.get(opt)
        if isinstance(value, str) and any(
                (ord(c) < 0x20 and c not in "\t\n\r")
                or 0x7F <= ord(c) < 0xA0
                or ord(c) in (0x00AD, 0x034F, 0x061C, 0x3164,
                              0xE0001)
                or 0xE0020 <= ord(c) < 0xE0080
                for c in value):
            raise LedgerError(
                f"{opt} must not carry control/ANSI/tag/"
                "invisible-spoof characters")
    sha = entry.get("artifact_sha256")
    if sha is not None and not (isinstance(sha, str)
                                and re.fullmatch(r"[0-9a-f]{64}", sha)):
        raise LedgerError("artifact_sha256 must be 64 lowercase hex or null")
    task_id = entry.get("task_id")
    if not isinstance(task_id, int) or isinstance(task_id, bool) \
            or not 1 <= task_id <= TOTAL_TASKS:
        raise LedgerError(f"task_id must be an int in 1..{TOTAL_TASKS}, "
                          f"got {task_id!r}")
    event = entry.get("event")
    if event not in EVENTS:
        raise LedgerError(f"event must be one of {sorted(EVENTS)}, got {event!r}")
    date_ist = entry.get("date_ist")
    if not isinstance(date_ist, str) or not _DATE_RE.match(date_ist):
        raise LedgerError(f"date_ist must be YYYY-MM-DD, got {date_ist!r}")
    try:
        parsed_date = date.fromisoformat(date_ist)
    except ValueError:
        raise LedgerError(f"date_ist is not a real date: {date_ist!r}") from None
    # Audit8 M3: mirror the runtime board's caps exactly -- an
    # append the board fold rejects bricks the public board
    # forever (append-only chain, no repair entry exists).
    if parsed_date > datetime.now(timezone.utc).date() \
            + timedelta(days=31):
        raise LedgerError(
            "date_ist is more than 31 days in the future — the "
            "board refuses future-dated entries, so append does too")
    wave = entry.get("wave")
    if not isinstance(wave, int) or isinstance(wave, bool) \
            or not 1 <= wave <= 10_000:
        raise LedgerError(f"wave must be an int 1..10000, got {wave!r}")
    attempt = entry.get("attempt")
    if not isinstance(attempt, int) or isinstance(attempt, bool) \
            or not 1 <= attempt <= 1_000:
        raise LedgerError(
            f"attempt must be an int 1..1000, got {attempt!r}")
    for opt, cap in (("role", 64), ("artifact", 512),
                     ("source_check", 1024), ("tests", 512),
                     ("reason", 1024)):
        if entry.get(opt) is not None and len(entry[opt]) > cap:
            raise LedgerError(f"{opt} must be <= {cap} chars "
                              "(board field cap, Audit8 M3)")
    if entry.get("boss") != "Muse":
        raise LedgerError('boss must be "Muse" — accountability is named, '
                          "workers never pass themselves")
    if event in REASON_REQUIRED and not str(entry.get("reason") or "").strip():
        raise LedgerError(f"{event} requires a specific, falsifiable `reason`")
    if event == "ASSIGNED":
        for req in ("role", "brief", "category"):
            if not str(entry.get(req) or "").strip():
                raise LedgerError(f"ASSIGNED requires `{req}` (checkable brief, "
                                  "no brief = no work)")
    if entry.get("category") is not None \
            and entry["category"] not in CATEGORY_BUDGETS:
        raise LedgerError(f"category {entry['category']!r} is not in the locked "
                          f"decomposition {sorted(CATEGORY_BUDGETS)}")
    brief = entry.get("brief")
    if brief is not None and len(str(brief)) > 280:
        raise LedgerError("brief must be <= 280 chars (one checkable line)")
    if event in ("DELIVERED", "PASS") and not entry.get("artifact"):
        raise LedgerError(f"{event} requires `artifact` (repo-relative path of "
                          "what was delivered/judged)")
    if event == "CORRECTION":
        corrects = entry.get("corrects")
        if not isinstance(corrects, str) or not _ENTRY_ID_RE.match(corrects):
            raise LedgerError("CORRECTION requires `corrects` = entry_id it fixes")
        revised = entry.get("revised_verdict")
        if revised is not None and revised not in REVISED_VERDICTS:
            raise LedgerError(f"revised_verdict must be one of "
                              f"{sorted(REVISED_VERDICTS)} or null, got {revised!r}")
        if revised == "PASS":
            # Audit2 M11: a correction can move the count DOWN or sideways,
            # never create a PASS. Re-passing is a new PASS event after
            # the correction, judged and recorded as itself.
            raise LedgerError(
                "CORRECTION cannot set revised_verdict=PASS — corrections "
                "never create a pass; append a new PASS event instead")


def _field_texts(field_path: str, value, _budget=None,
                 _depth: int = 0) -> list[tuple[str, str]]:
    """(field_path, text) for every scannable string in a field value,
    recursing into nested dicts/lists. Non-string scalars are scanned in
    canonical form so a numeric secret shape cannot slip through typed.

    Fuzz round 32: the walk had no visit budget -- a shared-reference
    DAG expanded exponentially (depth 24 OOM-killed the process) and
    a cycle recursed forever. Over-budget / over-deep / absurd-key
    shapes refuse typed; a partial walk is never scanned as clean."""
    if _budget is None:
        _budget = [10000]
    _budget[0] -= 1
    if _budget[0] < 0 or _depth > 64 \
            or not isinstance(field_path, str) \
            or len(field_path) > 8192:
        raise LedgerError("ledger field shape absurd hai / "
                          "ledger field shape is absurd")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            raise LedgerError(
                "ledger field text encodable nahi hai / "
                "ledger field text is not encodable") from None
        return [(field_path, value)]
    if isinstance(value, dict):
        out = []
        for k, v in value.items():
            if not isinstance(k, str) or len(k) > 8192:
                raise LedgerError("ledger field key absurd hai / "
                                  "ledger field key is absurd")
            try:
                k.encode("utf-8")
            except UnicodeEncodeError:
                raise LedgerError("ledger field key absurd hai / "
                                  "ledger field key is absurd")
            out.append((field_path, k))
            out.extend(_field_texts(f"{field_path}.{k}", v,
                                    _budget, _depth + 1))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for i, v in enumerate(value):
            out.extend(_field_texts(f"{field_path}[{i}]", v,
                                    _budget, _depth + 1))
        return out
    if value is None or isinstance(value, bool):
        return []
    return [(field_path, canonical(value))]


def _scan_entry(entry: dict) -> None:
    """Refuse entries whose text looks like a secret or personal data.

    Audit H3 fix: scan PER FIELD with exemptions DISABLED. Entry text is
    untrusted input to this gate, so a `scan-allow:` marker inside a brief
    or reason exempts nothing — not the whole entry (the old bug: the
    entry was scanned as one canonical JSON line, so one marker skipped
    it all), not its own field, not any other field. A credential in any
    field blocks, wherever the marker sits. Pattern-shape examples belong
    in docs/test files, never in ledger entries; describe, don't paste.
    Hash fields stay excluded (pure-hex, already scanner-exempt)."""
    findings = []
    for key, value in entry.items():
        if key in _HASH_FIELDS:
            continue
        for field_path, text in [(key, key)] + _field_texts(key, value):
            findings.extend(scanner.scan_text(
                text, source=f"ledger-entry:{field_path}",
                allow_exemptions=False))
    # Audit8 M7: a secret split across two fields (brief ends
    # sk-AAAA, reason starts BBBB) evades per-field scanning.
    # Scan the concatenated field texts too, in both key orders.
    texts = []
    for key in sorted(entry):
        if key in _HASH_FIELDS:
            continue
        texts.extend(t for _p, t in _field_texts(key, entry[key]))
    for joined in ("".join(texts),):
        findings.extend(
            f for f in scanner.scan_text(
                joined, source="ledger-entry:joined-fields",
                allow_exemptions=False)
            if f.pattern in scanner.KEY_SHAPE_PATTERN_NAMES
            or f.pattern.startswith(
                ("base64-", "base32-", "hex-")))
    if findings:
        raise SecretBlocked(
            "entry blocked by secret/PII scanner: "
            + "; ".join(str(f) for f in findings)
            + " — remove the value; transparency never publishes secrets")


# --------------------------------------------------------------------------
# Folding: derive task states + counts (never stored, always computed)
# --------------------------------------------------------------------------

@dataclass
class TaskState:
    task_id: int
    state: str = "RUNNING"   # RUNNING|PASS|REWORK|REJECT|BLOCKED
    assigned: bool = False   # an ASSIGNED entry has been seen (M11)
    role: str | None = None
    brief: str | None = None
    category: str | None = None
    artifact: str | None = None
    attempt: int = 1
    last_date: str | None = None
    history: list[str] = field(default_factory=list)      # entry_ids, in order
    corrected_by: list[str] = field(default_factory=list)  # correction entry_ids
    first_verdict: str | None = None
    first_verdict_attempt: int | None = None
    # Audit9 M2: entry_id of the verdict that currently sets `state`
    # (mirrors gharbase/board.py state_source). A CORRECTION of a
    # superseded verdict must not flip the standing state.
    state_source: str | None = None


def fold(entries: list[dict]) -> dict[int, TaskState]:
    """Fold entries into per-task standing state, enforcing ledger semantics.

    Raises LedgerError on: double standing PASS, correction pointing at a
    missing/other-task entry, or any invalid field.
    """
    if not isinstance(entries, list):
        raise LedgerError("entries must be a list")
    tasks: dict[int, TaskState] = {}
    by_id: dict[str, dict] = {}
    category_passed = {c: 0 for c in CATEGORY_BUDGETS}
    prev_date: str | None = None
    prev_wave: int | None = None
    for entry in entries:
        _validate_fields(entry)
        # Audit14 L3: date_ist never goes backwards (same rule as
        # tools/decisions.py) and attempt never regresses per
        # task. ASSIGNED attempt=5 followed by PASS attempt=1
        # dated 2020 folded clean and inflated the first-attempt
        # pass rate to 1.0; both shapes now refuse. The shipped
        # 652-entry ledger is monotonic in both (verified).
        if prev_date is not None and entry["date_ist"] < prev_date:
            raise LedgerError(
                f"{entry['entry_id']}: date_ist "
                f"{entry['date_ist']} goes backwards "
                f"(previous entry {prev_date}) — ledger dates "
                "never regress (Audit14 L3)")
        prev_date = entry["date_ist"]
        # Audit15 platform L3: wave never goes backwards either
        # (ASSIGNED wave=57 then PASS wave=1 backdated wave
        # attribution in weekly/board reporting). The shipped
        # 668-entry ledger is non-decreasing in wave (verified).
        if prev_wave is not None and entry["wave"] < prev_wave:
            raise LedgerError(
                f"{entry['entry_id']}: wave {entry['wave']} goes "
                f"backwards (previous entry wave {prev_wave}) — "
                "ledger waves never regress (Audit15 L3)")
        prev_wave = entry["wave"]
        task = tasks.setdefault(entry["task_id"], TaskState(entry["task_id"]))
        event = entry["event"]
        if task.history and entry["attempt"] < task.attempt:
            raise LedgerError(
                f"task {task.task_id}: attempt "
                f"{entry['attempt']} goes backwards (already at "
                f"attempt {task.attempt}) — attempt regression "
                "would inflate the first-attempt pass rate "
                "(Audit14 L3)")
        task.history.append(entry["entry_id"])
        task.attempt = max(task.attempt, entry["attempt"])
        task.last_date = entry["date_ist"]
        for attr in ("role", "brief", "category"):
            if entry.get(attr) and getattr(task, attr) is None:
                setattr(task, attr, entry[attr])
        if entry.get("category") and task.category \
                and entry["category"] != task.category:
            raise LedgerError(
                f"task {task.task_id}: category changed "
                f"{task.category!r} -> {entry['category']!r} — a task "
                "keeps its assigned category (budget integrity, M11)")
        legacy_seed = (
            event == "PASS" and entry.get("seq", 10**9) <= LEGACY_SEED_MAX_SEQ
            and entry["task_id"] <= LEGACY_SEED_MAX_SEQ
            and LEGACY_SEED_MARKER in str(entry.get("source_check") or ""))
        if event in ("DELIVERED", "BLOCKED") or event in VERDICTS:
            if not task.assigned and not legacy_seed:
                raise LedgerError(
                    f"task {task.task_id}: {event} without a prior "
                    "ASSIGNED entry — no brief, no verdict (audit2 M11; "
                    "only the Task 48 legacy seed, seq<=40, is exempt)")
            if task.state == "PASS" and event != "PASS":
                raise LedgerError(
                    f"task {task.task_id}: {event} after PASS — a passed "
                    "task changes only via CORRECTION")
        if entry.get("artifact"):
            task.artifact = entry["artifact"]

        if event == "ASSIGNED":
            if task.state == "PASS":
                raise LedgerError(f"task {task.task_id}: ASSIGNED after PASS — "
                                  "a passed task is closed; use a new task_id")
            task.assigned = True
            task.state = "RUNNING"
            task.state_source = None  # fresh attempt supersedes verdict
        elif event == "DELIVERED":
            if task.state == "PASS":
                raise LedgerError(f"task {task.task_id}: DELIVERED after PASS")
            task.state = "RUNNING"
            task.state_source = None
        elif event in VERDICTS or event == "BLOCKED":
            if event == "PASS" and task.state == "PASS":
                raise LedgerError(
                    f"task {task.task_id}: second PASS while already PASS — a "
                    "task counts exactly once; correct the first PASS down "
                    "before re-passing")
            if event in VERDICTS and task.first_verdict is None:
                task.first_verdict = event
                task.first_verdict_attempt = entry["attempt"]
            if event == "PASS":
                if task.category is None:
                    raise LedgerError(
                        f"task {task.task_id}: PASS without a category — "
                        "every counted task belongs to the locked "
                        "decomposition (audit2 M11)")
                if category_passed[task.category] >= \
                        CATEGORY_BUDGETS[task.category]:
                    raise LedgerError(
                        f"category {task.category!r} budget "
                        f"{CATEGORY_BUDGETS[task.category]} exhausted — "
                        "PASS refused (budgets are enforced, audit2 M11; "
                        "overflow needs a boss decomposition decision)")
                category_passed[task.category] += 1
            task.state = event
            task.state_source = entry["entry_id"]
        elif event == "CORRECTION":
            target = by_id.get(entry["corrects"])
            if target is None:
                raise LedgerError(f"{entry['entry_id']}: corrects "
                                  f"{entry['corrects']} which does not exist "
                                  "(or does not come before this entry)")
            if target["task_id"] != entry["task_id"]:
                raise LedgerError(f"{entry['entry_id']}: correction task_id "
                                  f"{entry['task_id']} != corrected entry's "
                                  f"task_id {target['task_id']}")
            if entry.get("revised_verdict") is not None and \
                    target["event"] not in VERDICTS | {"BLOCKED"}:
                raise LedgerError(
                    f"{entry['entry_id']}: revised_verdict on a "
                    f"{target['event']} entry — only a verdict/BLOCKED "
                    "entry can be revised")
            task.corrected_by.append(entry["entry_id"])
            revised = entry.get("revised_verdict")
            if revised is not None:
                # The count can move down here. That is the point.
                # (revised == PASS is refused in _validate_fields.)
                # Audit9 M2: only the verdict that currently sets the
                # state may be revised into a new state (runtime
                # board.py semantics). Correcting a superseded
                # verdict records the correction but leaves the
                # standing state — and the category count — alone.
                if task.state_source == entry["corrects"]:
                    if task.state == "PASS" \
                            and task.category in category_passed:
                        category_passed[task.category] -= 1
                    task.state = revised
                    # state_source stays the original verdict entry
                    # (runtime board.py): a further CORRECTION of
                    # that same verdict may revise it again.
        by_id[entry["entry_id"]] = entry
    return tasks


def counts(tasks: dict[int, TaskState]) -> dict:
    """Board numbers, computed from folded state. No typed numbers anywhere."""
    # Fuzz round 28 (Task 472): mirror task_ledger.counts -- absurd
    # shapes leaked AttributeError/KeyError instead of LedgerError.
    if not isinstance(tasks, dict) or any(
            not isinstance(t, TaskState)
            or t.state not in ("PASS", "RUNNING", "REWORK", "REJECT",
                               "BLOCKED")
            or (t.category is not None
                and not isinstance(t.category, str))
            or (t.first_verdict is not None
                and t.first_verdict not in ("PASS", "REWORK",
                                            "REJECT", "BLOCKED"))
            or (t.first_verdict_attempt is not None
                and (isinstance(t.first_verdict_attempt, bool)
                     or not isinstance(t.first_verdict_attempt, int)
                     or not (1 <= t.first_verdict_attempt <= 100000)))
            for t in tasks.values()):
        raise LedgerError("tasks must be folded TaskState values")
    by_state = {"PASS": 0, "RUNNING": 0, "REWORK": 0, "REJECT": 0, "BLOCKED": 0}
    category_passed = {c: 0 for c in CATEGORY_BUDGETS}
    uncategorised_passed = 0
    first_verdicts = first_attempt_passes = 0
    for task in tasks.values():
        by_state[task.state] += 1
        if task.state == "PASS" and task.category in category_passed:
            category_passed[task.category] += 1
        elif task.state == "PASS":
            # e.g. Wave 1 seed entries recorded before categories were
            # assigned. Shown openly on the board, never silently allocated.
            uncategorised_passed += 1
        if task.first_verdict is not None:
            first_verdicts += 1
            if task.first_verdict == "PASS" and task.first_verdict_attempt == 1:
                first_attempt_passes += 1
    return {
        "passed": by_state["PASS"],
        "total": TOTAL_TASKS,
        "running": by_state["RUNNING"],
        "rework": by_state["REWORK"],
        "rejected": by_state["REJECT"],
        "blocked": by_state["BLOCKED"],
        "tasks_seen": len(tasks),
        "first_attempt_pass_rate": (
            first_attempt_passes / first_verdicts if first_verdicts else None),
        "category_passed": category_passed,
        "uncategorised_passed": uncategorised_passed,
    }


def validate_ledger(entries: list[dict]) -> dict[int, TaskState]:
    """Full check used before generating anything public."""
    verify_chain(entries)
    for entry in entries:
        _scan_entry(entry)
    return fold(entries)


# --------------------------------------------------------------------------
# Append (the only write path)
# --------------------------------------------------------------------------

def append_entry(path: str, fields: dict) -> dict:
    """Validate, hash-chain, and append one entry. Returns the stored entry.

    Refuses to append onto a tampered ledger, an invalid entry, a second
    standing PASS, or text that trips the secret/PII scanner.
    Caller supplies: task_id, event, date_ist, wave, attempt, boss, plus
    event-specific fields. seq/entry_id/prev_hash/hash are assigned here —
    callers cannot forge them.
    """
    reserved = {"seq", "entry_id", "prev_hash", "hash"} & set(fields)
    if reserved:
        raise LedgerError(f"caller may not set reserved fields {sorted(reserved)}")
    # Audit M10: read-verify-append under an exclusive file lock, so
    # concurrent writers cannot fork the chain or duplicate seq.
    with chain.file_lock(path):
        return _append_entry_locked(path, fields)


def _board_fold_check(entries: list[dict]) -> None:
    """Audit8 M3: run the runtime board fold over the would-be
    chain before writing. Any divergence between append tooling
    and gharbase/board.py then refuses the append instead of
    bricking the public board permanently."""
    import os as _os
    import sys as _sys
    root = _os.path.dirname(_os.path.dirname(
        _os.path.abspath(__file__)))
    if root not in _sys.path:
        _sys.path.insert(0, root)
    try:
        from gharbase import board as _runtime_board
    except Exception as exc:  # fail closed: no board, no append
        raise LedgerError(
            f"cannot import runtime board for append check: {exc}"
        ) from exc
    try:
        _runtime_board._fold_ledger(entries)
    except _runtime_board.BoardSourceError as exc:
        raise LedgerError(
            "append refused: the runtime board would reject this "
            f"entry ({exc.detail}) — appending it would brick "
            "the public board") from exc


def _append_entry_locked(path: str, fields: dict) -> dict:
    entries = read_entries(path)
    verify_chain(entries)  # never extend a broken chain
    fold(entries)          # existing history must be semantically valid

    seq = len(entries) + 1
    entry = dict(fields)
    entry["seq"] = seq
    entry["entry_id"] = entry_id_for(seq)
    entry["prev_hash"] = entries[-1]["hash"] if entries else GENESIS_HASH
    _validate_fields(entry)
    _scan_entry(entry)
    fold(entries + [entry])  # new entry must keep semantics valid (no double PASS…)
    entry["hash"] = entry_hash(entry)
    _board_fold_check(entries + [entry])  # Audit8 M3

    # Audit9 M3: single append path (chain.append_line) so the
    # missing-trailing-newline guard cannot be bypassed here.
    chain.append_line(path, entry)
    return entry
