# Task 79 — Canonical repo v6 merge notes

Wave 10, "10,000 Agents, Ek Cloud" (GharBase). Boss: Muse.
Date: 2026-12-27. Nothing published, pushed, or spent. No GitHub repo.
Users 0 · Revenue ₹0 · Cost ₹0. Board: **72/10,000 (0.72%)**, generated.
(v2–v5 notes kept alongside as MERGE-NOTES-v2.md … -v5.md.)

Base: Task 65 canonical v5 (161 files). Merged Wave 9, each branch
3-way against its true base (canonical v4, Task 57):

- **Task 66 encrypted-backup UI/CLI** — dashboard card, API routes,
  CLI `backup --encrypted` / restore auto-detect, doctor line.
  Its `docs/hi/02-backup.md` + `08-encrypted-backup.md` were NOT taken:
  v5 renumbered Hindi docs (06-backup-restore, 13-encrypted-backup)
  and already states the same truth.
- **Task 67 search UI** — dashboard mode select (सभी शब्द मिलें /
  पूरा वाक्यांश मिले), Hindi hint, placeholder. Its `table_api.py`
  was NOT taken: v5 already carries Task 60's FTS `search` operator
  with identical semantics (per instruction, FTS version preferred).
  SDK operator lists merged (already `search`-aware from Task 60).
- **Task 68 backup fixes** — rate.db/lock exclusion, old-archive
  restore-ignore, single version source. `app.py` import union with
  Task 66's encrypted-backup imports.
- **Task 70 accessibility** — focus management, Hindi ARIA labels,
  contrast borders, forced-colors. `VIEW_HEADINGS` extended with
  keys/jobs views; keys/jobs headings given `tabindex="-1"` so route
  focus works there too. Dashboard string blocks unioned (keys/jobs
  strings from Task 62 + a11y strings, all 3 languages).
- **Task 71 templates** — school-attendance, ngo-donor-register,
  clinic-appointment copied into `templates/` (six total);
  `templates/README.md` updated; demo-load test adapted to repo
  layout as `tests/test_templates_demo_load_task71.py`.
- **Task 72 contributor pack** — `docs/contributing/` (dev setup
  Hindi+English, architecture map, good-first-issues, PR checklist,
  boss review guide). Status line synced to 72/10,000.
- **Task 69 second security audit** — report shipped as
  `docs/audits/AUDIT2.md` (0 Critical / 2 High / 17 Medium / 19 Low).
  Findings are NOT fixed in this tree; Wave 10 Tasks 73–78/80 own
  them, before launch. H1: revoked API key revivable via rotate.
  H2: hidden columns leak to members via SSE.

Ledger: Wave 9 Tasks 65–72 appended as ASSIGNED+PASS via
`tools/ledger.py append_entry` from boss verdicts in
WAVE9-REPORT.md (each PASS notes the assignment predates the entry);
BOARD/LEDGER/OPEN-BOOKS/Weekly Report #1 regenerated with
`tools/generate_public.py`. Board/test expectations synced 64 → 72
(board test, dashboard QA, generate-public test) — no check weakened.

## Suites run on this tree (all local, no red suite)

- App + module tests **354/354 OK**
- Dashboard static **232 PASS** · dashboard live QA **122/122**
- Tools tests **120/120** · pilot **11/11** + `pilot/demo.py` PASS
  (demo-data removed after; it contains a real demo secret)
- Python SDK **19/19** · JS SDK **32/32** · live conformance
  **Python 56/56, JS 55/55** (keep-alive GAP fixed, message_hi present)
- Templates **ALL VALID (6)** · claims **0 forbidden phrases in
  76 docs** (65 patterns)
- `generate_public --verify/--check` OK (104 ledger entries) ·
  `build_public --verify/--check` OK · open-books verify OK
  (₹0/₹0/0 users) · decisions verify/check OK (9)
- Scanner clean incl. `--no-exemptions`

## Remaining launch blockers (LAUNCH-GATE.md: NOT PASSED, 20/34)

Kunal650 identity live verify (owner's one login step), repo name +
issue-template config URL, commit author, LICENSE copyright holder,
official IP India trademark check, contact activation (owner email +
enable private vulnerability reporting), Audit2 High fixes (Wave 10),
boss clean-clone re-run of this tree, first GitHub Actions run,
git-history scan once a repo exists, decision entries D-0010 +
launch, LAUNCH-GATE publish decision.
