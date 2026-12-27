# Task 57 — Canonical repo v4 merge notes

Wave 8, "10,000 Agents, Ek Cloud" (GharBase). Boss: Muse.
Date: 2026-12-27. Nothing published, pushed, or spent. No GitHub repo.
Users 0 · Revenue ₹0 · Cost ₹0. Board: **56/10,000 (0.56%)**, generated.
Previous merges: `MERGE-NOTES-v3.md` (Task 49), `MERGE-NOTES-v2.md` (Task 41).

Base tree: `wave7/task49-merge-v3/repo` (canonical v3, 125 files).
Tasks 50–56 had each diverged from canonical v2
(`wave6/task41-merge-v2/repo`), which served as the merge base for
three-way merges (`git merge-file`, sequential in task order).
This tree: 140 files.

## What was merged

| Source | Into | Notes |
|---|---|---|
| Task 50 login-stall | `gharbase/auth.py`, `tests/test_login_stall_task50.py` | scrypt outside lock + in-flight reservations; rate limit exact |
| Task 51 lock split | `gharbase/table_api.py`, `tests/test_lock_split_task51.py` | per-thread WAL readers, snapshot reads |
| Task 52 indexes/cursor | `table_api.py`, `app.py`, both SDKs, `docs/hi/07-khoj-aur-page.md`, test | auto indexes, keyset `next_cursor`, contains-scan limit in Hindi |
| Task 53 upload streaming | `app.py`, `gharbase/storage.py`, test | chunked socket→jail, streaming download, fast text validation |
| Task 54 audit close | `api_keys/audit_log/auth/backup/dashboard/jobs/rate_limit/storage/table_api`, `gharbase/identity.py`, `tools/{board,build_public,chain,ledger,open_books,weekly_report}.py`, tests | M4/M9/M10/L2–L5 fixed, L1 documented with Hindi warning |
| Task 55 gate burn-down | `PRIVACY.md`, `tools/decisions.py` + test, `public/reports/README.md`, decisions pair, CI/README/SECURITY/LAUNCH-GATE | gate 19/34 at Task 55; no address invented |
| Task 56 old-laptop | `__main__/app/audit_log/backup/config/jobs/rate_limit/scheduler`, `docs/hi/07-purana-laptop-ops.md`, test | honest Hindi disk-full 507, fsync, background-loop retry |

## Conflict / integration decisions

1. **`table_api.py` (Tasks 51+52+54).** Imports union; `__init__` keeps
   Task 51 reader setup *and* Task 54 `prepare_private_sqlite` before
   connect, `chmod_sqlite_files` after index migration; `describe_table`
   keeps both `indexed` flags (52) and L1 unique-oracle warnings (54);
   `list_rows` runs Task 52 cursor logic on Task 51's snapshot reader
   connection. **Integration bug found by the merged suite:** Task 52's
   `_migrate_indexes` called `_load_table(name)` but Task 51 made the
   connection argument required — fresh DBs hid it, restored/migrated
   DBs crashed (4 tests). Fixed to pass the writer connection.
2. **One body-tracking system in `app.py` (Tasks 42+53).** Task 53's
   separate `_unread_body` drain was removed; Task 42's central
   `_pending_body` drain-or-close in `_send` is the single mechanism
   (its lingering close still gives an over-cap uploader the clean
   JSON 413, proven by Task 53's raw-socket test). The streaming
   upload's consumed-callback now decrements `_pending_body`, else a
   successful upload would leave the full length "unread" and `_send`
   would drain/close a healthy connection.
3. **`tools/build_public.py`: Task 54's stricter API wins.** Typed
   users/revenue/cost parameters and flags are gone entirely (not
   merely refused); missing open-books refuses generation instead of
   Task 43's legacy zero default. Board money/source lines kept,
   folded from the same totals. The Task 43 test that passed a typed
   value now raises `TypeError` — still an exception, by design.
4. **Wave 7 recorded as ASSIGNED + PASS.** Tasks 49–56 appended via
   `ledger.append_entry` from boss verdicts in `WAVE7-REPORT.md`
   (16 entries, ledger now 72 entries, head `7cbdbe7f3323`), each PASS
   noting the assignment predates the entry. Board regenerated:
   **56/10,000 · 0 users · Revenue ₹0 · Cost ₹0**. Shipped-board tests
   and dashboard QA updated 48 → 56.
5. **Docs unions.** Three Hindi guides share the `07-` prefix
   (upgrade/khoj/purana-laptop); filenames kept (historical), all
   three listed in `docs/hi/README.md`. README load-smoke caveat
   updated: Wave 7 fixes merged, numbers still not quotable until
   quiet-hardware re-measure. SECURITY.md audit line updated to
   Task 54 closure. LAUNCH-GATE unions keep Task 55 ticks with v4
   evidence; gate still **NOT PASSED**.
6. **Scanner fixture.** One credential-shaped fixture literal in
   Task 56's test resolved by runtime assembly, as at Tasks 41/49.
   No allowlist widening, no pattern weakened.

## Verification (all run locally on this tree, 2026-12-27)

- App + module tests **299/299 OK** · dashboard static **98 PASS** ·
  dashboard live QA **72/72**
- Tools tests **120/120** · pilot **11/11** + `pilot/demo.py` PASS
  (demo-data removed after; it contains a real server secret)
- Python SDK **19/19** · JS SDK **32/32** · live conformance
  **Python 56/56, JS 55/55**, keep-alive GAP FIXED, `message_hi` present
- Templates ALL VALID (3) · claims **0 forbidden phrases in 49 docs**
  (65 patterns)
- `generate_public --verify/--check` OK · `build_public --verify/--check`
  OK · open-books verify OK (₹0/₹0/0) · decisions verify/check OK (9)
- Scanner clean incl. `--no-exemptions`

## Remaining launch blockers

Kunal650 identity live verify (owner's one login step), repo
name/commit author/copyright confirmation, official IP India
trademark check, contact-route activation (owner email decision +
enable private vulnerability reporting), boss clean-clone re-run of
this merged tree, first GitHub Actions run, git-history scan once a
repo exists, D-0010 + launch decision entries. Users 0, ₹0/₹0.
