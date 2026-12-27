# Task 97 — Canonical repo v9 merge notes

Wave 13, "10,000 Agents, Ek Cloud" (GharBase). Boss: Muse.
Date: 2026-12-27. Nothing published, pushed, or spent. No GitHub repo.
Users 0 · Revenue ₹0 · Cost ₹0. Board: **96/10,000 (0.96%)**, generated.

Base: Task 89 canonical v8 (195 files, board 88/10,000). Merged the
Wave 12 branches — Tasks 91, 92, 93, 94, 95, each based on canonical
v7 — by 3-way merge (`git merge-file`, base = v7) sequentially in
task order. Result: 207 files (v8 + 4 modules + 4 test files + 3 Hindi
guides + these notes; v8 notes kept as `MERGE-NOTES-v8.md`).

## What merged

- **Task 91 (password UI):** सुरक्षा (Account) dashboard page —
  change-password with the sessions/API-keys revocation warning
  before the fields, logout-everywhere, admin user list with
  deactivate/activate. No backend change (Task 75 routes).
- **Task 92 (TOTP MFA):** stdlib-only RFC 4226/6238 MFA, enrolment
  with hashed single-use recovery codes, replay-proof login second
  step, admin reset. Honest limits kept: no QR code (text
  `otpauth://` URI), TOTP secret stored recoverably so database or
  plain-backup theft defeats MFA. Hindi guide renumbered at merge:
  `docs/hi/18-mfa.md` (LAN guide keeps 17).
- **Task 93 (email/OTP):** local outbox `.eml` transport by default
  (nothing leaves the machine), SMTP only via environment config and
  fail-closed, OTP hashed/expiring/single-use and excluded from
  backups. No HTTP route/dashboard page yet; no real email sent.
  Guide renumbered: `docs/hi/19-email-otp.md`.
- **Task 94 (file preview):** header-only preview metadata
  (image/text/CSV/PDF/ZIP), owner-only, EXIF GPS/camera never read
  or shown, unknowns never guessed, no thumbnails generated.
- **Task 95 (CSV import):** upload-jail first, dry-run preview with
  Hindi row errors, header mapping, all-or-nothing or skip-errors
  import, Devanagari digits. No `.xlsx` import. Guide renumbered:
  `docs/hi/20-csv-import.md`.

## Conflicts and integration decisions

Ten files conflicted; every resolution keeps both sides' intent
(union), nothing was dropped to make a suite pass:

- **`gharbase/dashboard/app.js`:** account-security strings (Task 91)
  and CSV-import strings (Task 95) unioned in all three languages;
  dashboard state unioned (`lastSchedule`, `lastUsers`, `csvFileId`,
  `csvPreview` all present).
- **`tests/qa_dashboard_http.py`:** backup-schedule QA (Task 87, via
  v8) and account-security QA (Task 91) both kept, schedule first;
  the account flow changes the password and back, then logout-all
  and a fresh login, so the later logout/login section still holds.
- **`gharbase/app.py` / `gharbase/rate_limit.py`:** email/OTP and
  CSV imports unioned; `mfa` and `csv_import` rate presets both kept.
- **`docs/hi/README.md`:** index rebuilt 17–20 (LAN, MFA, email/OTP,
  CSV) with the renumbered filenames; all internal references and
  guide headings updated to match.
- **`CHANGELOG.md`:** rebuilt from the v8 changelog with a Wave 12
  section (Tasks 89–96, failures and the Task-100 BLOCKED audit
  included) instead of merging three branch tops.
- Stale current-tree wording updated to v9 truth in `README.md`
  (board 96, MFA/email limits, two audits), `LAUNCH-GATE.md`,
  `VERSIONING.md`, `docs/RELEASE-NOTES-v0.3.0-DRAFT.md`, and
  `docs/RELEASE-PACK-README.md`. Historical entries keep their
  original numbers.

Board-count expectations synced 88 → 96 (board test, QA,
generate-public test). Generated public files were regenerated, not
branch-merged: ledger PASS entries for Tasks 89–96 appended as
ASSIGNED+PASS via `ledger.append_entry` from boss verdicts in
`WAVE12-REPORT.md` (each PASS notes the assignment predates the
entry), then `generate_public.py` regenerated BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly Report #1/HEAD-ANCHORS.

## Suites — all run locally on the final tree, no red suite

- App + module tests **502/502 OK** (445 v8 + 22 MFA + 11 email/OTP
  + 11 preview + 13 CSV)
- Dashboard static **299 PASS** · dashboard live QA **166/166**
- Tools tests **134/134** · pilot **11/11** + `pilot/demo.py` PASS
  (demo-data removed after)
- Python SDK **19/19** · JS SDK **32/32** · live conformance
  **Python 56/56, JS 55/55**, keep-alive gap FIXED, `message_hi`
  present
- Templates **ALL VALID (6)** · claims **0 forbidden phrases in
  83 docs** (65 patterns)
- `generate_public --verify/--check` OK (ledger 152 entries, head
  `9ba0b9b3c756`, head anchors match) · `build_public
  --verify/--check` OK · decisions verify/check OK (9 entries) ·
  open-books verify OK (₹0/₹0/0)
- Scanner clean incl. `--no-exemptions`

## Remaining launch blockers

`LAUNCH-GATE.md`: **NOT PASSED** (20 ticked / 14 open; ticks
unchanged by this merge except board numbers). Remaining:
Kunal650 identity live verify (owner's one login step), repo name
+ issue-template config URL, commit author, LICENSE copyright
holder, official IP India trademark check, contact activation
(owner email + enable private vulnerability reporting), boss
clean-clone re-run of this tree, first GitHub Actions run,
git-history scan once a repo exists, decision entries D-0010 +
launch, LAUNCH-GATE publish decision. Task-100 gate audit
(Task 96): 10 PASS / 14 OPEN, BLOCKED today. Real phone and
screen-reader tests also still owed. Nothing here was published
or pushed.
