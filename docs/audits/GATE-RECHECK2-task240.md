# Task 240 — Gate Re-check 2 (GharBase)

Date: 2026-12-28 · Gate worker: Task 240 (does not PASS itself) ·
Boss: Muse · Budget spent: ₹0 · Nothing pushed or published.

Basis: newest canonical tree `wave29/task225-merge-v25/repo/`
(board **188/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 ·
Rejected 9**, ledger 365 entries), public repo
https://github.com/Kunal650/gharbase, Task 100 criteria C1–C24
(Task 200 re-check: 16 PASS / 8 OPEN on v20). Wave 29 fix branches
(227–232, boss PASS in manual ledger, manual count 194) and Wave 30
work still RUNNING are not in canonical v25 and are not counted as
gate evidence. The canonical generated board is the number trusted.

## Verdict

**Still BLOCKED — no fake pass. Task 100 criteria now
15 PASS · 9 OPEN** (was 16/8 at Task 200). One criterion closed
(C15, SECURITY audit count), two regressed on stale/red evidence
(C1 current HEAD CI is red; C4 history scan covers only 9 of the
now 15 commits). Launch has not happened and must not be claimed:
no tag, no launch decision, no contact/CoC email, IP India check,
phone/screen-reader test, and boss clean-clone of the final tree
are still owed. Audit6 Mediums are fixed in Wave 29 branches only,
not in canonical v25; Audit6 Lows are Wave 30 work.

## Evidence checked in this gate (2026-12-28)

- Canonical v25 `public/BOARD.md`: 188/10,000 (1.88%), 0 users,
  Revenue ₹0, Cost ₹0, Blocked 1, Rejected 9, generated, zeros shown.
  README honest-board block matches (188, 2026-12-28, Task 100
  BLOCKED visible, seeding caveat disclosed).
- `SECURITY.md` now states **six** internal audits with Audit4/5/6
  counts and merge state stated honestly (Audit6 fixes "not yet
  merged"); PVR route live and named; no dedicated email invented.
  This closes the Task 200 C15 stale-line finding.
- `CODE_OF_CONDUCT.md`: interim reporting route stated honestly;
  dedicated private conduct email still undesignated (C18/C23 open).
- `public/DECISIONS.md` stops at D-0010 (assembly decision,
  explicitly "not a launch decision") — C19 open.
- `LICENSE`: `Copyright (c) 2026 Kunal650` — owner confirmation of
  the copyright line still owed.
- Merge v25 notes (worker-run on final tree): app 985 tests exit 0,
  live QA 239/239, browser 35/35 + 44/44 + 34/34, templates 26
  valid, claims 0 forbidden in 158 docs, scanner clean incl.
  `--no-exemptions`, generate/build verify+check OK. This gate
  worker did not re-run repo code/tests locally; the GitHub CI
  result below is the independent check on the pushed tree.
- GitHub (API, 2026-12-28): repo PUBLIC, default branch `main`,
  `Kunal650/gharbase`, secret scanning + push protection enabled,
  **0 tags**. 15 commits total; **all 15 authors** are
  Kunal Kumar Roshan with the Kunal650 noreply address, GitHub
  login Kunal650 — no namesake, no other identity. Owner
  confirmation of approved public identity still owed.
- **CI on current HEAD is RED.** Run `52158258579`
  ("Canonical v25: board 188/10000…", head `a023ef4`) completed
  **failure**: app suite 985 tests, `FAILED (failures=1, errors=1,
  skipped=1)` —
  1. ERROR `test_regeneration_matches_real_generator_on_synthetic`
     (the synthetic-ledger attempt-2 fixture; the boss fixture fix
     pushed as `ec1b4a5`, CI success, was overwritten by the v25
     rsync because canonical v25 predates that fix), and
  2. FAIL `test_shipped_board_ever_counts` (`AssertionError: 9 != 5`
     — ever-rejected is now 9 after the 4 padding-audit-2
     de-counts; the shipped-board test still expects 5).
  Prior runs: fixture-fix run `52157780079` success; v24 run
  `52156833292` failure (same fixture); v23/v22/v21/v20 success.
  Both v25 failures are test/fixture staleness, not product-code
  failures, but HEAD is red until a fix push lands and CI is green
  again — the gate counts evidence, not intentions.
- Git-history secret scan: Task 200 scanned 9/9 commits clean.
  History is now 15 commits; the 6 newer commits (`0b72d89`…
  `a023ef4`) have not had the `--no-exemptions` archive scan.
  GitHub secret scanning is enabled, but that is not the recorded
  project scan. C4 is therefore stale-evidence OPEN until the
  full 15-commit scan is re-run and recorded.

## Task 100 criteria C1–C24

| # | Criterion | Verdict | Evidence / remaining step |
|---|---|---|---|
| C1 | Public repo; demo from public artifact | OPEN | Repo public, but HEAD CI red (run 52158258579, 1 fail + 1 error, both test staleness). Fix push + green CI closes this. |
| C2 | Identity Kunal650 | PASS | Repo owner + all 15 commit authors verified via API. |
| C3 | Secret/PII scan clean | PASS | Merge v25 scanner clean incl. `--no-exemptions` (worker-run); not re-run by this worker. |
| C4 | Git-history secret scan | OPEN | 9/15 commits scanned clean at Task 200; 6 newer commits unscanned by project scanner. Re-scan full history + record. |
| C5 | One command, offline | PASS | Unchanged; merge suites green locally. |
| C6 | Boss clean-clone final tree recorded | OPEN | Rehearsals through v24 (Task 226, found fixture fail); v25 boss clean-clone + recording owed. |
| C7 | First-admin setup + login | PASS | Suites green in merge notes. |
| C8 | Table CRUD, owner permissions | PASS | Suites green in merge notes. |
| C9 | Jailed file upload | PASS | Suites green in merge notes. |
| C10 | Realtime permission-filtered | PASS | Leak tests merged; suites green. |
| C11 | Backup and restore | PASS | Suites green; plain backup labelled not encrypted. |
| C12 | Hindi-first dashboard | PASS | Hindi/Hinglish/English, browser QA green in merge notes. |
| C13 | Full Hindi walkthrough, no dead end | OPEN | Browser 35+44+34 green; real phone + screen-reader still owed. |
| C14 | Honest board, zeros | PASS | Generated 188, zeros, Blocked 1 / Rejected 9 visible. |
| C15 | README/SECURITY claims verified | PASS | README board 188 matches BOARD.md; SECURITY now correctly says six audits. Closed since Task 200. |
| C16 | 100-task ledger public incl. failures | PASS | Public ledger 188 PASS, Rejected 9, Blocked 1, seeding caveat disclosed. |
| C17 | Tagged MVP release candidate | OPEN | 0 tags (API-verified); gate says do not tag yet. |
| C18 | Community prep, real contact links | OPEN | Issue config + PVR real; CoC private route undesignated. |
| C19 | Launch decision logged | OPEN | Decisions stop at D-0010 (assembly only). |
| C20 | Kunal approval for public push | PASS | Owner instructed "everything push in github" 2026-12-27; push done. Launch approval is separate (C19). |
| C21 | Scripted demo, fake data labelled | PASS | Pilot/demo fake-labelled, rehearsals green. |
| C22 | Name availability | OPEN | GitHub name live under Kunal650; official IP India Class 9/42 search + domain check owed, nothing registered. |
| C23 | Contact routes live (PVR + email) | OPEN | PVR live; dedicated email not designated — owner step, never invent. |
| C24 | First Actions run green | PASS | Historical: multiple green runs (latest green: fixture-fix `52157780079`). Current HEAD red is counted under C1, not hidden. |

**Count: 15 PASS · 9 OPEN (C1, C4, C6, C13, C17, C18, C19, C22, C23).**
Delta vs Task 200 (16/8): C15 closed (+1); C1 and C4 regressed on
red/stale evidence (−2). Net −1. A repeated BLOCKED is acceptable;
a faked PASS never is.

## Launch-gate file state

`LAUNCH-GATE.md` in v25: **24 boxes ticked · 10 open** (counted
from the file). Open ten: commit-author identity confirmation
(evidence now exists — 15/15 authors via API — boss tick owed),
copyright-line confirm, IP India name check, CoC route,
git-history scan (stale, see C4), D-0010 assembly box (stale —
D-0010 exists in `public/DECISIONS.md`), boss clean-clone
recording, owner identity step, launch decision, decision on the
gate file itself. Gate header correctly says NOT PASSED and
"public repo is an early build in the open, not a launch" — keep
that wording. Note the gate file's board line still says
"synced at Task 217" while showing 188 — refresh at next merge.

## Exact remaining path

1. Boss (immediate): fix the two red CI tests in the push tree
   (re-apply synthetic attempt-2 fixture fix; ever-counts
   expectation 5 → 9 or derive from ledger), push, verify CI
   green on HEAD (closes C1). Carry both fixes into canonical
   v26 so the next rsync does not regress them again.
2. Boss: re-run git-history `--no-exemptions` scan over all
   15+ commits and record it (closes C4); tick/refresh stale
   gate boxes (author evidence, D-0010, board sync line).
3. Boss: clean-clone final merged tree (v26+) and record (C6).
4. Kunal (one sitting, unavoidable steps only): IP India search
   (C22), designate contact/CoC email (C18/C23), confirm
   copyright line, phone/screen-reader check (C13).
5. Boss: log launch decision (C19), tag only after gate passes
   (C17), re-run this gate.

Until then: repo public as early build, HEAD CI red until step 1,
no tag/release/pilot/production claim, ₹0 spent, 0 users,
₹0 revenue.
