# Merge v91 notes — Task 581 (Wave 95, 2026-12-30, UNCOUNTED)

Canonical v91 built from canonical v90
(`wave94/task577-merge-v90/repo`, board 388/10,000, Blocked: 1,
Rejected: 24), merging Wave 94 counted branches Task 579
(Audit26 Lows fix) and Task 580 (fuzzing round 41). Both
branches were based on canonical v89, so they were merged
3-way against that base. Tasks 577 (merge v90) and 578
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v90 notes alongside.
Artefacts cleaned (pilot demo-data, browser-QA
data/results/chrome profiles, `__pycache__`, ledger lock
removed).

## Board (generated, not typed)

**390 / 10,000 tasks passed (3.90%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 816 entries,
head `dca79b37882c`. Tasks 579 and 580 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE94-REPORT.md` boss verdicts (388 + 2 = 390).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit26 Lows 13/13 fixed (579): identity-rotating and
  non-secret stale completions epoch-guarded, per-user clear
  inventory widened, open askSecret dialogs cancelled on
  logout, export audit rows survive restore, admin-act id
  aliases refused; txt/md first-cell formula shapes refused;
  backup secret-file excludes, markdown invisibles, webhook
  + six-SDK alternative-root/hex-TLD refusal, pilot tracker
  pre-start guard, stored-report bounds, scanner/jobs CPU
  prefilters. **Audit26 is now fully fixed canonical.**
- Fuzzing round 41 (580): reachable-surface only, registry
  248 targets; unknown JSON keys / query parameters refused
  typed 400 on schedule-run, auth-action, user-admin,
  row-delete, audit/list query routes.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 388→390 (Audit26 fully
  fixed, fuzz41 in tree); `qa_browser6.py` board expectation
  synced 388→390. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering (580, then 579, above Wave 93).
  Dashboard `app.js` comment union (Audit26 auth M1 + L1/L2
  epoch-guard notes). `tools/scanner.py`: Task 575 extras
  kept, Task 579 `_bigrams` prefilter unioned in.
  `gharbase/jobs.py` fold conflict: Task 579 ASCII/decode
  fast paths kept with the v90 confusable fold order.
- Jobs trigger table realigned: Task 575 appended 15
  patterns to `_RESULT_STRING_PATTERNS` (30→45) after Task
  579's positional `_RESULT_PATTERN_TRIGGERS` was written
  for the v89 30 (the merge warning in Task 579's report).
  Cheap necessary-condition triggers added where the shape
  is obvious, always-run where a trigger could miss a
  disguised/unicode-only separator. Differential scrub
  v90 vs v91 over 670 name/separator shapes: 0 diffs.
  Task 579's scanner corpus expectations updated to v90
  behaviour (otp code double-flags, `--password <value>`
  flags bearer-token, Cookie header also flags
  cookie-header). Pinned by
  `tests/test_merge_v91_regressions_task581.py`.
- Fuzz seed 581 found a real v90 bug: `audit_redact` was
  not idempotent — a `[PHONE]` placeholder before a
  separator read as a bracket-param name on the second
  pass. `_redact_string` now re-scrubs (bounded) only when
  that placeholder-separator shape is present; detection
  only widens. Pinned in the merge regression test.
- First full app run **3365 tests, 12 failures + 1 error**:
  stale test helpers sending `admin_password` on login
  (fuzz41 now refuses unknown login keys — QA harness and
  five suites fixed), a11y stub missing the new
  `openAskSecrets` declaration, huge-id suite supplying
  both step-up fields (route-correct field now) and
  expecting zero-padded ids to act (Audit26 auth L6 now
  refuses aliases typed 404; pin updated). No bound raised,
  no check weakened. Re-run green.
- Recorded honestly: first full-tree scanner run flagged
  the merge regression test's literal otp shape (split-
  concatenated) and pilot demo-data artefacts (removed);
  re-scan clean both modes.

## Suites on final tree

App **3365/3365 OK** · dashboard static ALL PASSED ·
live QA **239/239** · tools **134/134** · pilot **19/19**
+ demo/rehearsal/restore-proof PASS · Python SDK **52/52**
· JS SDK **78 pass** · conformance rc=0 (python_rc=0
js_rc=0, JS 82/82) · Dart/Go/PHP/Ruby trees changed by
Task 579 parity (no local toolchains, CI runs them,
compile-proven since v48) · browser **35/35+44/44+34/34**
(board 390) · templates **78 ALL VALID** · claims
**0/404 docs** · generate/build verify+check OK ·
decisions 10 OK · open-books ₹0/₹0/0 · scanner clean incl.
`--no-exemptions` full tree · `node --check` OK ·
fuzz seed 581 ×200 all targets **49,600 runs,
0 crashes** · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct
emails, phone/screen-reader, boss clean-clone of final
tree, launch decision, no tag); Task 100 BLOCKED;
Audit26 fully fixed canonical; pilot startable, not
started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed — boss syncs/pushes v91.**
