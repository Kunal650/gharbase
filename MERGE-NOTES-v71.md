# Merge v71 notes — Task 501 (Wave 75, 2026-12-29, UNCOUNTED)

Canonical v71 built from canonical v70
(`wave74/task497-merge-v70/repo`, board 351/10,000, Blocked: 1,
Rejected: 22), merging Wave 74 counted Tasks 499 (Audit20 Lows
fix) and 500 (Padding Audit 5). Task 499 branch was based on
canonical v69; 3-way merged against that base. Task 500 is
report-only (`docs/audits/PADDING-AUDIT-5-task500.md`). Tasks
497 (merge v70) and 498 (clean-clone) uncounted, no PASS
entries. Routine merge, **uncounted**. Nothing pushed by this
task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v70 notes alongside. 942 files, artefacts cleaned.

## Board (generated, not typed)

**351 / 10,000 tasks passed (3.51%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 738 entries,
head `98a5dea915ea`. Tasks 499, 500 appended ASSIGNED+PASS and
CORRECTION de-counts for Tasks 404 and 408 appended via
`ledger.append_entry` from `WAVE74-REPORT.md` boss verdicts
(351 + 2 PASS − 2 de-counts = 351; Rejected 22 → 24).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit20 Lows fix (499): plain reads revalidate after
  cross-instance eviction; backup-create prune/audit deferred
  inside the actor guard; duplicate X-Forwarded-For/-Proto
  refused (400 + library distrust); locked revoke family rolls
  back; slash handler/ping refused; HYPERLINK `javascript:`
  via CHAR/UNICHAR/CONCAT/TEXTJOIN statically evaluated;
  OOXML vocab next shapes; zip inner extensions next set; CSV
  header width cap during scan; scanner/board next secret
  shapes; backup nested secret trees + TLS keys excluded
  any-depth; crafted `jobs.db` restore neutralised; webhook
  caps atomic cross-instance; hook re-register waits for
  predecessor; poisoned `enabled` never sends; report-outbox
  marker header-parsed; `canonical_ip` folds IPv4 embeddings.
  **Audit20 is fully fixed canonical** (High+Mediums v70
  Task 495, Lows here).
- Padding Audit 5 (500): Tasks 395–499, 50 counted + 52
  uncounted; audit+fuzz was 94% of counted progress while the
  gate stayed 17/24 and users 0. Boss accepted 2 de-counts:
  Task 404 (Audit13 Mediums split into two counted tasks,
  unlike every later audit; Task 405 keeps the count) and
  Task 408 (one-field Ruby gemspec fix). New caps adopted:
  fuzz counted at most 1 per 2 waves and only on a
  reachable-surface bug; no new audit until the previous is
  fully canonical plus a non-audit milestone; audit cycle at
  most 3 counted, Mediums never split; at least 1 of every 4
  counted non-audit/non-fuzz; small config fixes uncounted by
  default; next padding audit Task 600 (550 if gate still
  17/24).
- CHANGELOG Wave 74 sections 500, then 499, above Wave 73.
  README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced (board stays 351, Rejected
  24, Audit20 fully fixed, Padding Audit 5 stated).
  `qa_browser6.py` board expectation stays 351. No check
  weakened.

## Conflicts

- `CHANGELOG.md`: Wave 74 sections (500, then 499) above
  Wave 73; branch wording synced to canonical.
- `gharbase/app.py`: union — Task 495 chunked-send
  `chunk_revalidate` kept and Task 499 plain-read
  revalidation (`_revalidate_read_identity` in `_ok`) kept.
- `gharbase/auth.py`: union — Task 495 `revalidate_actor`
  and Task 499 `recheck_actor_read` both kept; revoke paths
  keep Task 495 `_begin_immediate` retry + rollback (superset
  of Task 499 `_write_or_rollback` for those two calls).
- All other branch files 3-way clean against v69.
- Artefacts cleaned (browser data-qa/chrome-profile,
  demo-data, pilot demo-data, `__pycache__`).

## Merge fixes (found by full run, recorded not hidden)

First full app run: 2750 tests, 3 failures; scanner also
blocked. No check weakened.

1. `test_shipped_board_ever_counts` pin synced 22 → 24
   (the two de-counts).
2. Task 499 locked-revoke test expected raw
   `OperationalError` from revoke_all/revoke_session; Task 495
   retry semantics mean eviction waits out the guard and
   lands. Test now asserts cleanup/prune still raise locked
   with no leaked transaction, then the revokes complete with
   no leaked transaction.
3. Fuzz harness `proxy_port_forwarded` legit pin used
   duplicate header instances, which Task 499 now distrusts
   whole; pin changed to one comma-joined header plus an
   explicit duplicate-distrust pin.
4. Scanner (Task 499 `webhook_url` credential core) flagged
   dashboard i18n label keys; keys renamed
   `webhook_url*` → `webhook_address*` in dashboard + static
   tests (input field name unchanged). Scanner rule not
   weakened.

## Suites — all run locally on the final tree

- App **2750/2750 OK** (re-run after merge fixes; first run
  2750 with the 3 failures above; an earlier verify attempt
  was interrupted by a runtime restart, recorded not hidden)
  · dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **124/124** (conformance harnesses; compile not
  proven locally, no toolchains — green CI still owed after
  the boss push)
- Browser click-through re-run on v71: **35/35 + 44/44 +
  34/34** (board 351)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  375 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree, after
  artefact cleanup) · `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz all targets seed 499×20: **4,120 runs, 0 crashes**;
  new suites 499: **37/37 OK**

## Remaining blockers

Launch gate not fully passed (17/24, Task 100 BLOCKED):
IP India check, dedicated contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag. Audit20 fully fixed canonical; no new
audit until a non-audit milestone lands (Padding Audit 5
cap). Ruby compile proof awaits green CI after boss push.
