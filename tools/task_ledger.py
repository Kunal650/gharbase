"""Read/fold the Task 9 task ledger (``ledger.jsonl``) for reporting.

Mirrors Wave 2 Task 9 semantics (``wave2/task09-ledger-tooling/ledger.py``)
so the weekly report and honest board derive the same standing counts:
one entry per EVENT, task state folded in order, CORRECTION entries may
revise a verdict (the passed count can move down in public), a task
counts PASS exactly once. The hash chain is verified before any number
is derived — a tampered ledger generates nothing.

This module only reads. Appending task entries stays Task 9 tooling's
job. Stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import chain
import ledger as _strict_ledger
import open_books

PREFIX = "L"
TOTAL_TASKS = 10_000
EVENTS = {"ASSIGNED", "DELIVERED", "PASS", "REWORK", "REJECT", "BLOCKED",
          "CORRECTION"}
VERDICTS = {"PASS", "REWORK", "REJECT"}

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


class TaskLedgerError(chain.ChainError):
    """Task-ledger validation failure."""


@dataclass
class TaskState:
    task_id: int
    state: str = "RUNNING"  # RUNNING|PASS|REWORK|REJECT|BLOCKED
    role: str | None = None
    brief: str | None = None
    category: str | None = None
    artifact: str | None = None
    wave: int | None = None
    attempt: int = 1
    last_date: str | None = None
    history: list[str] = field(default_factory=list)
    corrected_by: list[str] = field(default_factory=list)
    first_verdict: str | None = None
    first_verdict_attempt: int | None = None
    # Audit9 M2: entry_id of the verdict that currently sets `state`
    # (mirrors gharbase/board.py state_source).
    state_source: str | None = None


def _entry_date(entry: dict) -> str:
    return str(entry.get("date_ist") or entry.get("date") or "")


def _scan_entry(entry: dict) -> None:
    visible = {k: v for k, v in entry.items()
               if k not in ("hash", "prev_hash", "artifact_sha256")}
    findings = open_books.scan_text(chain.canonical(visible))
    # Task-ledger briefs legitimately contain words the money scanner's
    # generic UPI shape would flag only if an '@' is present; any finding
    # here still blocks generation — privacy wins over publishing.
    if findings:
        raise TaskLedgerError(
            "ledger entry blocked by secret/PII scanner: "
            + "; ".join(findings))


def fold(entries: list[dict]) -> dict[int, TaskState]:
    """Fold entries into per-task standing state (Task 9 semantics).

    Audit10 platform M2: this fold used to re-implement the rules
    loosely -- it accepted PASS without a prior ASSIGNED, category
    counts over budget (801/800 proven), unknown fields, absurd
    wave/attempt/date and boss != "Muse", so the standalone
    board/weekly CLIs rendered inflated counts from a ledger the
    runtime board and strict tooling refuse. There is now ONE
    fold: delegate to tools/ledger.py (field allowlist + caps,
    boss, date/wave/attempt sanity, ASSIGNED-before-verdict with
    the seq<=40 legacy-seed exemption, category budgets,
    correction rules) and copy the result into this module's
    TaskState (which additionally carries ``wave`` for the weekly
    report's max_wave). Divergence between folds is then
    impossible by construction, not by keeping two rule sets in
    sync by hand.
    """
    # Fuzz11: absurd containers refuse typed, not TypeError.
    # Fuzz round 33: exact list/dict only -- hostile subclasses
    # raised raw from iteration/get() inside the strict fold.
    if type(entries) is not list or any(
            type(e) is not dict for e in entries):
        raise TaskLedgerError("entries must be a list of objects")
    try:
        strict = _strict_ledger.fold(entries)
    except _strict_ledger.LedgerError as exc:
        raise TaskLedgerError(str(exc)) from exc
    waves: dict[int, int] = {}
    for entry in entries:
        if isinstance(entry.get("wave"), int):
            waves[entry["task_id"]] = entry["wave"]
    tasks: dict[int, TaskState] = {}
    for task_id, st in strict.items():
        task = TaskState(task_id)
        task.state = st.state
        task.role = st.role
        task.brief = st.brief
        task.category = st.category
        task.artifact = st.artifact
        task.wave = waves.get(task_id)
        task.attempt = st.attempt
        task.last_date = st.last_date
        task.history = list(st.history)
        task.corrected_by = list(st.corrected_by)
        task.first_verdict = st.first_verdict
        task.first_verdict_attempt = st.first_verdict_attempt
        task.state_source = st.state_source
        tasks[task_id] = task
    return tasks


def counts(tasks: dict[int, TaskState]) -> dict:
    """Standing board counts, computed from folded state only."""
    if type(tasks) is not dict or any(
            not isinstance(t, TaskState)
            or t.state not in ("PASS", "RUNNING", "REWORK", "REJECT",
                               "BLOCKED")
            or (t.wave is not None and (isinstance(t.wave, bool)
                                        or not isinstance(t.wave, int)
                                        or not (0 <= t.wave <= 100000)))
            or (t.category is not None
                and not isinstance(t.category, str))
            for t in tasks.values()):
        raise TaskLedgerError("tasks must be folded TaskState values")
    by_state = {"PASS": 0, "RUNNING": 0, "REWORK": 0, "REJECT": 0,
                "BLOCKED": 0}
    category_passed = {c: 0 for c in CATEGORY_BUDGETS}
    uncategorised_passed = 0
    first_verdicts = first_attempt_passes = 0
    for task in tasks.values():
        by_state[task.state] += 1
        if task.state == "PASS" and task.category in category_passed:
            category_passed[task.category] += 1
        elif task.state == "PASS":
            uncategorised_passed += 1
        if task.first_verdict is not None:
            first_verdicts += 1
            if task.first_verdict == "PASS" \
                    and task.first_verdict_attempt == 1:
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
        "max_wave": max((t.wave or 0 for t in tasks.values()), default=0),
    }


def validate_task_ledger(entries: list[dict]) -> dict[int, TaskState]:
    """Chain + scanner + fold. Empty ledger is valid (zero state)."""
    if type(entries) is not list or any(
            type(e) is not dict for e in entries):
        raise TaskLedgerError("entries must be a list of objects")
    chain.verify_chain(entries, PREFIX)
    for entry in entries:
        _scan_entry(entry)
    return fold(entries)


def read_and_validate(path: str) -> tuple[list[dict], dict[int, TaskState]]:
    # Fuzz round 33: an absurd path (None/int/surrogate/100k)
    # leaked raw TypeError or a bare ChainError, and a missing
    # 100k path read as an empty ledger. One typed refusal.
    if type(path) is not str or not path or len(path) > 4096:
        raise TaskLedgerError("ledger path sahi nahi hai")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        raise TaskLedgerError(
            "ledger path is not encodable") from None
    try:
        entries = chain.read_entries(path)
    except chain.ChainError as exc:
        raise TaskLedgerError(str(exc)) from exc
    return entries, validate_task_ledger(entries)
