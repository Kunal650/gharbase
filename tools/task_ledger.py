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
    """Fold entries into per-task standing state (Task 9 semantics)."""
    tasks: dict[int, TaskState] = {}
    by_id: dict[str, dict] = {}
    for entry in entries:
        task_id = entry.get("task_id")
        if not isinstance(task_id, int) or isinstance(task_id, bool) \
                or not 1 <= task_id <= TOTAL_TASKS:
            raise TaskLedgerError(f"task_id must be int 1..{TOTAL_TASKS}, "
                                  f"got {task_id!r}")
        event = entry.get("event")
        if event not in EVENTS:
            raise TaskLedgerError(f"event must be one of {sorted(EVENTS)}, "
                                  f"got {event!r}")
        task = tasks.setdefault(task_id, TaskState(task_id))
        task.history.append(entry["entry_id"])
        attempt = entry.get("attempt")
        if isinstance(attempt, int) and not isinstance(attempt, bool):
            task.attempt = max(task.attempt, attempt)
        task.last_date = _entry_date(entry) or task.last_date
        if isinstance(entry.get("wave"), int):
            task.wave = entry["wave"]
        for attr in ("role", "brief", "category"):
            if entry.get(attr) and getattr(task, attr) is None:
                setattr(task, attr, entry[attr])
        if entry.get("artifact"):
            task.artifact = entry["artifact"]
        if event in ("ASSIGNED", "DELIVERED"):
            if task.state == "PASS":
                raise TaskLedgerError(
                    f"task {task_id}: {event} after PASS — a passed task "
                    "is closed; use a new task_id")
            task.state = "RUNNING"
            task.state_source = None  # fresh attempt supersedes verdict
        elif event in VERDICTS or event == "BLOCKED":
            if event == "PASS" and task.state == "PASS":
                raise TaskLedgerError(
                    f"task {task_id}: second PASS while already PASS — a "
                    "task counts exactly once")
            if event in VERDICTS and task.first_verdict is None:
                task.first_verdict = event
                task.first_verdict_attempt = attempt
            task.state = event
            task.state_source = entry["entry_id"]
        elif event == "CORRECTION":
            target = by_id.get(str(entry.get("corrects")))
            if target is None:
                raise TaskLedgerError(
                    f"{entry['entry_id']}: corrects "
                    f"{entry.get('corrects')} which does not exist "
                    "(or does not come before this entry)")
            if target.get("task_id") != task_id:
                raise TaskLedgerError(
                    f"{entry['entry_id']}: correction task_id mismatch")
            task.corrected_by.append(entry["entry_id"])
            revised = entry.get("revised_verdict")
            if revised is not None:
                # Audit9 M2: a CORRECTION cannot create a PASS, and
                # revised_verdict only applies to a verdict/BLOCKED
                # entry — same refusals as runtime board.py and
                # tools/ledger.py. This path previously accepted
                # correction-created PASS.
                if revised == "PASS":
                    raise TaskLedgerError(
                        "CORRECTION cannot create a PASS (audit2 M11)")
                if revised not in VERDICTS | {"BLOCKED"}:
                    raise TaskLedgerError(
                        f"revised_verdict invalid: {revised!r}")
                if target.get("event") not in VERDICTS | {"BLOCKED"}:
                    raise TaskLedgerError(
                        f"revised_verdict on a {target.get('event')} "
                        "entry — only a verdict/BLOCKED entry can be "
                        "revised")
                # Audit9 M2: only the verdict that currently sets
                # the state may be revised into a new state. A
                # correction of a superseded verdict leaves the
                # standing state alone (count can still move down
                # when the standing verdict itself is corrected).
                if task.state_source == entry.get("corrects"):
                    task.state = revised
                    # state_source stays the original verdict entry
                    # (runtime board.py): a further CORRECTION of
                    # that same verdict may revise it again.
        by_id[entry["entry_id"]] = entry
    return tasks


def counts(tasks: dict[int, TaskState]) -> dict:
    """Standing board counts, computed from folded state only."""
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
    chain.verify_chain(entries, PREFIX)
    for entry in entries:
        _scan_entry(entry)
    return fold(entries)


def read_and_validate(path: str) -> tuple[list[dict], dict[int, TaskState]]:
    entries = chain.read_entries(path)
    return entries, validate_task_ledger(entries)
