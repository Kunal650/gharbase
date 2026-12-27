# Task 89 — Canonical repo v8 merge notes

Wave 12, "10,000 Agents, Ek Cloud" (GharBase). Boss: Muse.
Date: 2026-12-27. Nothing published, pushed, or spent. No GitHub repo.
Users 0 · Revenue ₹0 · Cost ₹0. Board: **88/10,000 (0.88%)**, generated.

Base: Task 81 canonical v7 (191 files, board 80/10,000). Merged the
Wave 11 branches — Tasks 83, 86, 87, each based on canonical v6 —
by 3-way merge (`git merge-file`, base = v6) sequentially in task
order, plus the Task 85 browser-test fixes F1/F2 applied directly.
Result: 195 files (v7 + version test + backup-schedule test + LAN
guide + these notes; v7 notes kept as `MERGE-NOTES-v7.md`).

## What merged

- **Task 83 (version 0.3.0):** app label `0.3.0` single-source in
  `gharbase/__init__.py`, SDKs `0.2.0` (JS package.json, Python
  client with pyproject reading it dynamically), versioning policy
  and release-notes draft. Stale branch wording ("canonical v6",
  "fixes not in this tree", board 72) was updated to v8 truth in
  `VERSIONING.md`, `docs/RELEASE-NOTES-v0.3.0-DRAFT.md`,
  `docs/RELEASE-PACK-README.md`, and the do-not-publish checklist's
  first box is now honestly ticked (fixes merged in v7, carried
  into v8, suites re-run here); every other box stays open.
- **Task 86 (LAN guide):** `docs/hi/17-lan-phone.md` added and
  indexed in `docs/hi/README.md`. Same-Wi-Fi phone access,
  specific-IP bind recommended, plain-HTTP port-forwarding
  forbidden. Simulation was boss-verified in the branch (10/10);
  a real phone/router test is still owed.
- **Task 87 (backup schedule UI):** daily/weekly scheduled plain
  backups, retention newest N scheduled files, Hindi-first
  dashboard card with last/next/failure status. Scheduled backups
  are deliberately not password-encrypted (a stored password would
  defeat the encryption).
- **Task 85 F1/F2:** `.btn[hidden] { display:none; }` in
  `app.css` (logout/cancel buttons were visible while hidden);
  `applyLang` now sets `document.title` after rewriting the i18n
  nodes, so the tab title follows the chosen language.

## Conflicts and integration decisions

Three files conflicted; resolutions keep both sides' intent:

- **`gharbase/app.py` (backup retention):** Task 80 Low 19 capped
  all server-made backups at the newest 20; Task 87 retention
  (1–100) governs scheduled files and promised manual backups are
  never pruned by the schedule. Scoped apart: scheduled files
  follow only the admin-chosen schedule retention; other
  server-made (manual) backups keep the newest-20 cap;
  encrypted/safety/pre-restore files are never touched by either.
  Audit details carry both counts. The dashboard retention note
  (hi/hinglish/en) and its static check were updated to state this
  scoped truth instead of "manual never deleted".
- **`CHANGELOG.md`:** Task 83's richer Wave 6–10 sections kept;
  top rebuilt for v8 (0.3.0 label, Wave 11 section including
  Task 87's note, Wave 10 marked merged in v7). No branch claim
  that fixes are absent from this tree survives.
- **Schedule payload redaction (merge-found, no textual
  conflict):** Audit2 Low 8 made `list_schedules()` redact
  payloads by default, so Task 87's status read defaults
  (retention 7, weekday 0) instead of the saved settings — 4
  schedule tests failed in the merged tree. `_backup_schedule_row`
  now opts in explicitly (`include_payload=True`); it is an
  internal read for the admin-only status and the payload is the
  schedule settings. The Task 87 test's own `list_schedules()`
  calls were updated to the explicit opt-in. No check weakened.

Board-count expectations synced 80 → 88 (board test, QA,
generate-public test) — the first full run caught exactly those
plus the schedule failures above; nothing else was adjusted to
make a suite pass. Generated public files were regenerated, not
branch-merged: ledger PASS entries for Tasks 81–88 appended as
ASSIGNED+PASS via `ledger.append_entry` from boss verdicts in
`WAVE11-REPORT.md` (each PASS notes the assignment predates the
entry), then `generate_public.py` regenerated BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly Report #1/HEAD-ANCHORS.

## Suites — all run locally on the final tree, no red suite

- App + module tests **445/445 OK** (432 v7 + 4 version + 9 schedule)
- Dashboard static **261 PASS** · dashboard live QA **130/130**
- Tools tests **134/134** · pilot **11/11** + `pilot/demo.py` PASS
  (demo-data removed after; scanner flagged its fake setup token
  until removal, which is the scanner working as intended)
- Python SDK **19/19** · JS SDK **32/32** · live conformance
  **Python 56/56, JS 55/55**, keep-alive gap FIXED, `message_hi`
  present
- Templates **ALL VALID (6)** · claims **0 forbidden phrases in
  79 docs** (65 patterns)
- `generate_public --verify/--check` OK (ledger 136 entries, head
  `3228d1ea03c8`, head anchors match) · `build_public
  --verify/--check` OK · decisions verify/check OK (9 entries) ·
  open-books verify OK (₹0/₹0/0)
- Scanner clean incl. `--no-exemptions`

## Remaining launch blockers

`LAUNCH-GATE.md`: **NOT PASSED** (20 ticked / 14 open at v7; ticks
unchanged by this merge except board numbers). Remaining:
Kunal650 identity live verify (owner's one login step), repo name
+ issue-template config URL, commit author, LICENSE copyright
holder, official IP India trademark check, contact activation
(owner email + enable private vulnerability reporting), boss
clean-clone re-run of this tree, first GitHub Actions run,
git-history scan once a repo exists, decision entries D-0010 +
launch, LAUNCH-GATE publish decision. Real phone/screen-reader
tests also still owed. Nothing here was published or pushed.
