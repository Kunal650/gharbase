# Task 65 — Canonical repo v5 merge notes

Wave 9, "10,000 Agents, Ek Cloud" (GharBase). Boss: Muse.
Date: 2026-12-27. Nothing published, pushed, or spent. No GitHub repo.
Users 0 · Revenue ₹0 · Cost ₹0. Board: **64/10,000 (0.64%)**, generated.
Previous merges: `MERGE-NOTES-v4.md` (Task 57), `MERGE-NOTES-v3.md`
(Task 49), `MERGE-NOTES-v2.md` (Task 41).

Base tree: `wave8/task57-merge-v4/repo` (canonical v4, 140 files).
Wave 8 branches had diverged from different bases — Task 59 from
`wave7/task50-login-stall/repo`, Task 60 from
`wave7/task52-indexes/repo`, Tasks 58/61/62 from canonical v3
(`wave7/task49-merge-v3/repo`) — each served as the merge base for
three-way merges (`git merge-file`, sequential in task order).
This tree: 161 files.

## What was merged

| Source | Into | Notes |
|---|---|---|
| Task 58 clean-clone rehearsal | `LAUNCH-GATE.md` evidence note | README tense fix rejected as stale (see decisions); gate box stays open |
| Task 59 scrypt semaphore | `gharbase/auth.py`, `gharbase/app.py`, test | max 2 concurrent password ops, ~64 MiB ceiling, honest Hindi 503, busy never counts toward lockout |
| Task 60 FTS search | `gharbase/table_api.py`, both SDKs, `README.md`, test | FTS5 trigram, nukta preserved, owner isolation, selectivity guard |
| Task 61 encrypted backup | `gharbase/encrypted_backup.py`, test, Hindi doc | libsodium AEAD opt-in, scrypt KDF, fail-closed, never silent plaintext; not yet dashboard/CLI-wired (Task 66) |
| Task 62 dashboard keys/jobs UI | `app.py`, dashboard `app.js`/`app.css`/`index.html`, `gharbase/jobs.py` (`list_jobs`), QA + static tests | raw key shown once, member isolation, zombie jobs visible |
| Task 63 Hindi docs | `docs/hi/` complete Devanagari set (13 docs) | commands live-verified in branch; stale sections updated at merge (below) |
| Task 64 pilot pack | `docs/pilot/` (7 files) | demo script, consent, feedback, success criteria; preparation only, no outreach |

Ledger: Wave 8 Tasks 57–64 appended as ASSIGNED+PASS via
`tools/ledger.py append_entry` from boss verdicts in
`WAVE8-REPORT.md` (each PASS notes the assignment predates the
entry). BOARD/LEDGER/OPEN-BOOKS/Weekly Report #1 regenerated with
`tools/generate_public.py`; board reads **64/10,000 · 0 users ·
₹0/₹0**, ledger 88 entries.

## Conflict / integration decisions

1. **Jobs zombie overlap (Task 54 vs Task 62).** Both branches added
   zombie tracking: Task 54's audit-M4 version (dict keyed by job id,
   no retry while zombie lives, `max_zombie_threads` cap,
   `zombie_running` per job) is the fuller one and wins. Task 62's
   list-based `_zombies` init and duplicate `zombie_count()` were
   dropped; its `list_jobs()` and the admin `GET /api/v1/jobs`
   endpoint were kept, reading the Task 54 tracking. One
   `zombie_count()`, one tracking structure.
2. **`table_api.py` (Task 60 on top of Tasks 51+52+54).** `__init__`
   keeps Task 51 reader setup, Task 54 private-DB prep/chmod, and
   Task 60 FTS probe + `_migrate_search()`; `describe_table` reports
   both `indexed` and `searchable` and keeps the audit-L1 unique
   warnings. **Bug found by merged suite:** Task 60 called
   `_load_table(name)` in three places, but Task 51 made `conn` a
   required argument — fresh DBs hid it, migrated/restored DBs
   crashed (same class as the Task 57 merge bug). Fixed to pass the
   writer connection; FTS + indexes suites and the restore tests
   then passed.
3. **`auth.py` (Task 59 on top of Tasks 50+54).** Union: Task 54
   `prepare_private_sqlite` before connect *and* Task 59 semaphore
   setup; every scrypt op (login, dummy verify, hash upgrade,
   change-password, create-user/first-admin) goes through a slot.
4. **Task 58 README tense fix rejected.** It correctly said Wave 7
   fixes were "not in this tree yet" for the v3 tree it rehearsed;
   in v5 they are merged, so the v4/v5 wording stands. Its
   LAUNCH-GATE rehearsal evidence was unioned into the clean-clone
   box, which stays open until the boss re-runs on the final tree.
5. **Hindi docs numbering.** Task 63's complete set becomes the
   canonical numbering (01–12). Boss-passed docs it did not cover
   were kept, renumbered, not silently dropped: encrypted backup
   (Task 61) as `13-encrypted-backup.md` (its branch number 08
   clashed with khoj), upgrade guide as `14-upgrade.md`, FAQ as
   `15-faq.md`, suraksha page as `16-suraksha-page.md` (+
   `suraksha-page.html`). Internal links and README/PRIVACY
   references updated (`05-https-guide.md` → `07-https-suraksha.md`).
   Task 63 sections that predated Wave 8 were brought to truth:
   khoj guide now documents FTS/`search`/cursor (from Task 60),
   backup guide states the opt-in encrypted module and its
   not-yet-wired limit, API-keys/jobs guides mention the dashboard
   screens, auth guide documents the busy `503`.
6. **Test expectations synced, no check weakened.** Board tests
   (Task 43), dashboard QA board check, and tools shipped-board test
   now expect 64/10,000 (through Wave 8). Task 62's jobs-list test
   now asserts Task 54's payload-redaction default (`get()` payload
   is `None`; `include_payload=True` returns it) instead of the
   pre-54 behaviour.
7. **Pilot pack claim-checker row** now points at the repo checker
   (`docs/hi/check_claims.py`); the pack's own copy was not shipped.

## Suites run on this tree (all locally, no red suite)

- App + module tests **336/336 OK** (299 v4 + 8 semaphore + 19 FTS
  + 7 encrypted backup + 3 jobs list)
- Dashboard static checks **ALL PASSED** · dashboard live QA
  **101/101**
- Tools tests **120/120**
- Python SDK **19/19** · JS SDK **32/32** · live conformance
  **Python 56/56, JS 55/55**, keep-alive GAP FIXED, `message_hi`
  present
- Templates **ALL VALID (3, 0 errors)**
- Forbidden-claims check **0 phrases in 63 docs** (65 patterns)
- `generate_public --verify/--check` OK (88 ledger entries) ·
  `build_public --verify/--check` OK · decisions verify/check OK
  (9) · open-books verify OK (₹0/₹0/0 users)
- Pilot tests **11/11** + `pilot/demo.py` PASS (demo-data removed
  after; scanner correctly flags its real secret while present)
- Scanner clean, including `--no-exemptions`

## Remaining launch blockers

LAUNCH-GATE.md: **NOT PASSED**, 20 ticked / 14 open. Open:
Kunal650 identity live verify (owner's one login step), repo name
+ issue-template config URL, commit author, LICENSE copyright
holder, official IP India GharBase trademark check, private
security reporting + CoC route activation (owner email decision),
git-history scan once a repo exists, D-0010 assembly entry, first
weekly report published with the repo, boss clean-clone re-run of
this merged tree + recording, owner's-only-step confirmation,
launch decision entry, publish-or-keep-local decision on
LAUNCH-GATE.md itself, first GitHub Actions run. Also carried:
rehearsal findings G3 (backup includes `rate.db`) / G4 (backup
module version label) — Wave 9 Task 68.
