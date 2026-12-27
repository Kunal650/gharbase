# Merge v15 notes — Task 145 (Wave 19, 2026-12-27, UNCOUNTED)

Canonical v15 built from canonical v14
(`wave18/task137-merge-v14/repo`, board 127/10,000, Blocked: 1),
merging Wave 18 branches 139 fd-leak pool, 140 indexed
`search_hi`, 141 Nagle fix, 142 webhook retry audit, 144 pilot
demo refresh (all based on v13; 3-way merge vs that base).
Routine merge, **uncounted** under the Task 120 padding-audit
rule. Nothing published, pushed, or spent; no GitHub repo
exists. Users 0, revenue ₹0, cost ₹0. v2–v14 notes kept
alongside.

## Board (generated, not typed)

**133 / 10,000 tasks passed (1.33%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1** — ledger 243 entries, head
`6d9a878a054f`. Wave 18 Tasks 138–142, 144 appended as
ASSIGNED+PASS via `ledger.append_entry` from the boss verdicts
in `WAVE18-REPORT.md`. Tasks 137 (merge v14) and 143
(clean-clone v13) are uncounted and have no PASS entries; this
merge (Task 145) likewise. Board counts PASS only; Task 100
stays BLOCKED. BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly #1/
HEAD-ANCHORS regenerated.

## Merge decisions

- fd leak (139) + `search_hi` index (140): both touched
  `gharbase/table_api.py`; 3-way merge clean (reader pool +
  folded shadow/FTS union). Hindi guide 08 and README search
  limits taken from 140.
- Nagle (141) + webhook audit (142): both touched
  `gharbase/app.py`; 3-way clean. CHANGELOG conflict (both
  branches added a Wave 18 section against v13, v14 already had
  Wave 17 on top) resolved as one unified Wave 18 section above
  Wave 17, keeping both branch entries verbatim in substance.
- Pilot demo (144): taken, then synced to v15 truth — its
  "templates v2 not merged / Audit3 re-audit owed" lines were
  true on its v13 base and false here (templates v2 merged in
  v14, re-audit Task 138 done); demo script, checklists and
  pilot READMEs now say so, and that the v15 clean-clone is
  still owed. Guide 06 recovery-code correction kept.
- README/LAUNCH-GATE/VERSIONING/release draft/FAQ synced to
  v15/133; Audit3 closure (Task 138) recorded, launch still
  gated on the owner sitting and remaining gate items.

## Merge-found fixes

Full app suite first run: 700 tests, 3 failures, all fixed
without weakening a check:

1. Hooks event order: with the Task 126 worker pool, one hook
   could see `row.updated` before `row.created` under load
   (reproduced in the suite). Hooks now run one FIFO worker per
   hook — per-hook dispatch order, different hooks in parallel
   up to `max_concurrent`, registry-wide queue cap unchanged;
   a timed-out zombie remains the documented exception.
   Regression test added (50-event burst order).
2. Guide 06 doc test still asserted the pre-Task-123 claim
   that a used recovery code works again after restore; Task
   144 had corrected the guide. Test now asserts the true
   semantics (enrolment rolls back, all recovery codes revoked)
   and that the old claim is absent.
3. README Hindi-docs list edit broke an exact-phrase doc test;
   wording restored to keep the phrase, guides 22–24 added.

## Suites

Full README verify block re-run on this tree plus pilot demo
and rehearsal; exact counts in the Task 145 handoff to the
boss. No check weakened.

## Remaining blockers

Launch gate NOT PASSED: Kunal650 identity, repo/author/
copyright, IP India check, contact activation, boss
clean-clone of v15 (Task 146), first Actions run, git-history
scan, launch decision. Task 100 BLOCKED 10/24; phone/
screen-reader owed. Audit3 partials: restrict cross-owner
oracle (Task 148); `search_hi` perf fixed in this tree.
