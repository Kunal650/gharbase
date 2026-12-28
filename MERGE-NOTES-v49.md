# Merge v49 notes — Task 413 (Wave 53, 2026-12-28, UNCOUNTED)

Canonical v49 built from canonical v48
(`wave52/task409-merge-v48/repo`, board 307/10,000, Blocked: 1,
Rejected: 22), merging Wave 52 counted Tasks 411 (Audit13
Lows 27/27) and 412 (fuzzing round 13). Branches were based on
canonical v47. Tasks 409 (merge v48) and 410 (clean-clone)
uncounted, no PASS entries. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v48 notes alongside.

## Board (generated, not typed)

**309 / 10,000 tasks passed (3.09%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 648 entries,
head `a245ba9c6b32`. Wave 52 Tasks 411, 412 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE52-REPORT.md` boss verdicts (307 + 2 = 309).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit13 Lows (411): 27/27 fixed (auth 4, data 13, platform
  10) — charge-after-proof incident acts, nested
  admin_password refusal, rated/audited cross-origin refusals,
  API-key name controls; PDF OpenAction indirect/nested,
  text/md entity+handler scan, inner-zip extensions, NUL
  refusal, JSON sort_keys, NFC text, insert_many
  self-reference, export recount, formula-scan linearity,
  scan-budget early stop, CSV sample truncation, image
  dimension caps, picker limit; scanner/board
  base32/octal/quoted-printable/PGP/age shapes, backup
  odd-filename skip+record, webhook deadline/jitter, job
  surrogate error, hooks never-raises, list truncation, NaN
  timing refusal, SDK header validation, md_escape www.,
  patterned encrypted-backup password refusal. **Audit13 now
  fully fixed canonical (Mediums since v48, Lows here).**
- Fuzzing round 13 (412): 6 new targets (password_policy,
  cookie_build, backup_relpath, ledger_entry_id,
  csv_header_helpers, report_helpers); absurd shapes refuse
  typed/fail closed; harness registry unioned with round 12.
- CHANGELOG Wave 52 sections 411-412 unified (411's
  "Mediums are branch work" wording synced: Mediums canonical
  since v48, Lows canonical here);
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/tag-checklist/
  FAQ synced 307 to 309, Audit13 fully fixed stated. No check
  weakened.

## Conflicts

- `gharbase/board.py`: docstring conflict only — Audit13
  platform M3 (v48) and Audit13 L1 (411) both rewrote the
  `_board_normalize` docstring; combined, body already merged
  clean (entity/percent loop + octal/quoted-printable).
- `tools/fuzz_harness.py`: round 12 (v48) and round 13 (412)
  targets/seeds/registry unioned, both kept.
- **Merge fix (real bug):** first full app run: 1796 tests,
  1 failure + 2 errors. Fuzz13 made negative cookie `max_age`
  refuse, but the shipped login caller computes a remaining
  ttl that can go negative against a moved clock (fuzz round 8
  pin: clamp to Max-Age=0) — logins turned into 500s. Restored
  the clamp (cookie expires immediately; no security loss),
  kept fuzz13 secure-bool/absurd-type refusals, updated the
  round-13 test pin, recorded in CHANGELOG. Failing modules
  re-run 39/39. Second full run: 1796 tests, 1 failure — the
  round-13 fuzz harness invariant still flagged the clamped
  -1 age; invariant updated to require Max-Age=0 for that
  shape (44/44 on the affected modules). Third full run below.
- All other branch files 3-way clean against the v47 base
  (`app.py`/`backup.py`/`csv_import.py`/`tools/ledger.py`
  touched by both branches, merged clean). Artefacts cleaned
  (browser screenshots/chrome profile/data, pilot demo-data,
  `__pycache__`, ledger lock).

## Suites — all run locally on the final tree

- App **1796/1796 OK** (third run; first two runs recorded above) · dashboard static ALL PASSED · live QA
  **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal
  all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v49: **35/35 + 44/44 +
  34/34** (qa_browser/2/3)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  345 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI YAML jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Ruby compile proof awaits a green CI run after the boss push
(Dart/Go/PHP already green in CI per Task 406; Ruby gemspec
authors fix is in tree since v48). Pilot ready, not started;
users 0.
