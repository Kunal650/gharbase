# Task 239 — Browser QA4 (board search / ever-counts / pagination)

Date: 2026-12-28 · Worker report — boss verification owed, worker does not PASS itself.
Nothing pushed/spent. Localhost only, no user data.

## Honest scope note (important)

Canonical **v25** (board 188/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 9)
contains ever-counts (Task 221) and pagination (Task 196), but **not** board
search — search is Task 232, based on v24, not yet merged. So QA ran in two
phases against `./repo` (v25 copy):

- **Phase A — pristine v25: 23/23 checks passed.**
- **Phase B — merge preview: 36/36 checks passed.** Task 232 dashboard files
  3-way merged into the v25 copy (base v24). `index.html`/`app.css` merged
  clean; `app.js` had exactly **3 conflicts**, all single-line i18n dicts
  (ever keys vs search keys) — resolved as union, so ever-counts, search,
  and the Task 223 fuzz markdown fix (`linkAhead`) all survive. This is the
  exact union merge v26 must do; naive file overlay would have lost
  ever-counts + fuzz fix.

## Method

Headless Chromium (`chrome-headless-shell`, Playwright cache) via CDP,
stdlib-only harness `qa_browser4.py` (adapted from Task 199 QA3): real mouse
clicks + real typing (`Input.insertText`), screenshots in `screenshots/`,
console/exception capture, mobile 390px emulation. Machine-readable results:
`results-a.json`, `results-b.json`.

## Phase A findings (pristine v25)

- Board logged out: passed **188**, zeros visible.
- Ever-counts cards: **ever-rejected 9** (5 + 4 de-counts), **ever-blocked 1**
  (Task 100), beside current rejected/blocked 9/1, Hindi labels + honest
  history note visible. Note: ever == current today because de-counted tasks
  stay rejected — the distinction only shows after a later correction.
- Search input **absent** in v25 (recorded as a check, not hidden).
- Pagination: pager top+bottom, **page 1 / 14**, 47 rows on page 1 (50-unit
  cap), first/prev disabled; next click → page 2 + hash `#/ledger/ledger/2`,
  content differs, header repeated; last click → 14/14, next disabled;
  `#/ledger/ledger/999` clamps to 14; first click → page 1.
- Mobile 390px: board + ledger no horizontal overflow.
- No console errors/exceptions.

## Phase B findings (v25 + Task 232 search merged)

- All Phase A board/ever/pagination checks still pass (regression).
- Search box with Hindi label "इस काग़ज़ में खोजो", aria-live results region.
- Typing `BLOCKED`: "7 मिले" announced, 4 table rows visible (other matches
  are paragraphs), every visible row mentions BLOCKED, clear button appears.
  Substring semantics: briefs containing "blocked" also match — by design.
- AND search `100 blocked` → 1 row. Devanagari digits `१८८` → 4 matches
  (digit folding works in real browser).
- No-match query → honest "कुछ नहीं मिला" message, 0 rows.
- XSS query `<script>…` inert: nothing executed, no script node.
- Search `audit` finds rows (49 on filtered page 1 — pagination applies to
  matches); query survives doc switch to board doc; clear button restores
  full pagination page 1 with original 47 rows.
- Mobile 390px with search box: no horizontal overflow.
- No console errors/exceptions.

## Supporting checks (merge-preview tree)

- Board unit suites: **25/25 OK** (search 232 + pagination 196 + render 192 +
  board UI 167).
- `node --check app.js` OK. Scanner `--no-exemptions` clean.
  Claims **0 forbidden / 158 docs**.

## Limits

- Real phone and screen-reader tests still owed (emulation only).
- Search is substring AND only — no fuzzy/synonym (Task 232 stated limit).
- Phase B tree is a QA merge preview in this task folder, **not** canonical;
  merge v26 must redo/verify the union in the canonical tree.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave30/task239-browser4
python3 qa_browser4.py b        # 36/36 on the merge-preview tree as left
# Phase A needs a pristine v25 copy (search absent check):
# rsync wave29/task225-merge-v25/repo/ over repo/, then: python3 qa_browser4.py a
```
