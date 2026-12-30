# Merge v80 notes — Task 537 (Wave 84, 2026-12-30, UNCOUNTED)

Canonical v80 built from canonical v79
(`wave83/task533-merge-v79/repo`, board 366/10,000, Blocked: 1,
Rejected: 24), merging Wave 83 counted branches Task 535
(Security Audit23) and Task 536 (search-everywhere milestone).
Both branches were based on canonical v78, so they were merged
3-way against that base. CHANGELOG Wave 83 sections (536, then
535) inserted above Wave 82. Tasks 533 (merge v79) and 534
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2–v79 notes alongside. Artefacts
cleaned.

## Board (generated, not typed)

**368 / 10,000 tasks passed (3.68%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 772 entries,
head `776431ad7786`. Tasks 535 and 536 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE83-REPORT.md` boss verdicts
(366 + 2 = 368). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Security Audit23 (535): report-only, branch diff-identical
  to v78; `docs/audits/AUDIT23.md` recorded — 0 Critical /
  0 High / 9 Medium / 10 Low, findings **open** here (Mediums
  fix Wave 84 Task 539); Audit22 is fully fixed canonical.
- Search-everywhere milestone (536): Hindi "सब खोजो"
  (`#/search`) over the tables the signed-in user can see,
  Hindi-aware `search_hi`, grouped cards, honest caps
  (20 tables / 4 text columns / 5 rows), hidden columns never
  searched or shown; dashboard-only, zero backend changes.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 366→368 (Audit23 recorded open, Audit22
  fully fixed — a stale "Lows remain open" README line
  corrected; audit count Twenty-two→Twenty-three);
  `qa_browser6.py` board expectation synced 366→368. No check
  weakened.

## Conflicts

Dashboard `app.js` i18n lines conflicted (Task 531
starter-pack warning strings vs Task 536 search strings in
the same single-line hi/hinglish/en dictionaries): unioned —
13 search keys per language appended, 531 strings kept, and
the non-i18n search hunks applied clean. `app.css`,
`index.html`, new search test, CHANGELOG ordering only.
Artefacts cleaned (browser chrome-profile/data/screenshots,
pilot demo-data at repo root, `__pycache__`, ledger lock).

## Merge fixes (real — clean-clone v78 regressions)

Task 534 clean-clone found 3 deterministic failures on v78
that the v78/v79 merge full runs had reported green; all
three reproduced isolated on this tree before fixing, and
the v79 "2936/2936 OK" claim does not reproduce as-is.
No bound raised, no check weakened:

1. Stale MFA pin: `test_in_session_password_change_clears_lock`
   (Task 515) pinned behaviour Audit22 Auth M1 (Task 527)
   intentionally removed. Test updated/renamed to pin the
   stronger behaviour: in-session password change does NOT
   clear the MFA attempt lock; TOTP still refused while
   locked; recovery during lockout still works and clears.
2. Stale zip fixture: `test_scanned_cap_charges_pdf_and_text_
   before_scan` expected inner images to charge only a
   512-byte magic head; Audit22 Data M1 (Task 527) made them
   charge full size. Fixture updated: 4 big PNGs fit the
   scanned cap, 5 refused — same shape as PDF/text.
3. Real bug: `audit_log.redact` was not idempotent. (a) An
   already-redacted nested value's `[REDACTED]` marker split
   by the outer assignment value terminator `]` was
   re-completed by the inner scrub, appending one `]` per
   pass. (b) Scrubbing a dict key could create a sensitive
   name (card/UPI shape → `[CARD]`/`[UPI]`), so the value
   was kept on pass one and whole-redacted on pass two
   (fuzz seed 537, 4 cases). Both fixed in
   `gharbase/audit_log.py`; pinned by
   `tests/test_merge_v80_regressions_task537.py`.

## Suites — everything run on the final tree

- App **2945/2945 OK** · dashboard static ALL PASSED · live
  QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** rc=0
- Dart **129** · Go **130** · PHP **132** · Ruby **125**
  (conformance harnesses; compile not proven locally, no
  toolchains — CI runs them; SDK trees unchanged from v79)
- Browser click-through **35/35 + 44/44 + 34/34** (board 368)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  390 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK
- Fuzz seed 537 ×200 all targets: **44,800 runs, 0 crashes**
  (first run found the 4 redact-idempotence cases above;
  re-run after fix clean; audit_redact seed 537/42 ×1000
  also 0)
- CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India check, contact/conduct
emails, real phone/screen-reader test, boss clean-clone of
final tree, launch decision, no tag); Task 100 BLOCKED;
Audit23 findings open (Mediums fix Wave 84 Task 539);
pilot startable, not started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed by this task.**
