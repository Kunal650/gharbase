# Task 256 — Browser QA5 (quota UI / board)

Date: 2026-12-28 · Worker report — boss verification owed, worker does not PASS itself.
Nothing pushed/spent. Localhost only, fake data only.

## Honest scope note (important)

Canonical **v27** (board 200/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 9)
does **not** contain the quota UI — that is Task 248, based on v26, not yet
merged. So QA ran in two phases against `./repo` (v27 copy):

- **Phase A — pristine v27: 21/21 checks passed.**
- **Phase B — merge preview: 35/35 checks passed.** Task 248's 7 files
  3-way merged into the v27 copy (base v26): `gharbase/table_api.py`,
  `gharbase/app.py`, dashboard `index.html`/`app.js`/`app.css` all merged
  **clean, 0 conflicts** (dashboard files untouched v26→v27); only
  `CHANGELOG.md` conflicted (Wave 31 quota section vs Wave 30 sections) —
  resolved as union, Wave 31 first. This is the exact merge v28 must do;
  it is clean apart from that CHANGELOG union.

## Method

Headless Chromium (`chrome-headless-shell`, Playwright cache) via CDP,
stdlib-only harness `qa_browser5.py` (adapted from Task 239 QA4 + Task 168
setup flow): real mouse clicks + real typing (`Input.insertText`),
screenshots in `screenshots/` (7 shots, quota card + mobile visually
verified), console/exception capture, dialog auto-accept (recorded),
mobile 390px emulation. Machine-readable: `results-a.json`, `results-b.json`.

## Phase A findings (pristine v27)

- Board logged out: passed **200**, zeros visible, ever/current
  rejected-blocked **9|1|9|1**.
- Quota card **absent** in v27 — before and after login (recorded as
  checks, not hidden).
- Ledger search present (Task 232 merged), pager **page 1 / 15**,
  search `BLOCKED` filters, clear restores page 1.
- Setup admin through UI, create `grahak` table, add 2 Hindi rows — all
  through real UI clicks/typing.
- Mobile 390px: board + tables no horizontal overflow.
- No console errors/exceptions.

## Phase B findings (v27 + Task 248 quota UI merged)

- All Phase A board/ledger/setup checks still pass (regression).
- Quota card on Tables view: Hindi title "जगह की सीमा (Quota)" + honest
  note (searchable text ×4, 128 bytes/row, "मिटाना हमेशा चलेगा").
- Starts **तुम्हारे rows: 0 में से 2,00,000 (0%)**, bytes 0 B of 256.0 MB;
  2 progressbars with `aria-valuemax` 200000 / 268435456, `aria-valuenow` 0;
  body `aria-live="polite"`, refresh button "फिर गिनो".
- After adding 2 rows via UI: **rows: 2**, 456 B accounted, per-table list
  "grahak — 2 rows · 456 B", admin totals + "सब कुल: 2 rows · 456 B",
  progressbar `aria-valuenow=2`.
- Refresh (फिर गिनो) recounts, same honest number.
- Language switch re-renders card: English "Space limit (Quota) / Your
  rows: 2", Hinglish "Jagah ki seema (Quota) / Tumhare rows: 2", back to
  Hindi.
- Delete one row via UI (मिटाओ, dialog auto-accepted): quota falls to
  **rows: 1**, 228 B, "grahak — 1 rows" — deleting always works, as the
  card promises.
- Mobile 390px: board + tables/quota no horizontal overflow; quota card
  readable (screenshot `b5-mobile.png`).
- No console errors/exceptions. No product bug found.
- Cosmetic only: "1 rows" (no singular form) and 0% at tiny usage
  (honest rounding, counts themselves exact).

## Supporting checks (merge-preview tree)

- Quota + Audit6-data unit suites: **20/20 OK**
  (`test_quota_ui_task248` + `test_audit6_data_task228`).
- Dashboard static **ALL PASSED** · `node --check app.js` OK.
- Scanner `--no-exemptions` clean · claims **0 forbidden / 168 docs**.

## Limits

- Real phone and screen-reader tests still owed (390px emulation only;
  aria attributes checked in DOM, not with a screen reader).
- Member (non-admin) quota view not browser-tested here — unit tests
  cover member privacy; this run was admin only.
- Phase B tree is a QA merge preview in this task folder, **not**
  canonical; merge v28 must redo/verify the union in the canonical tree.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave32/task256-browser5
python3 qa_browser5.py b        # 35/35 on the merge-preview tree as left
# Phase A needs a pristine v27 copy (quota-absent checks):
# rsync wave31/task241-merge-v27/repo/ over repo/, then: python3 qa_browser5.py a
```
