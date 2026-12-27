# Task 199 — Browser QA3 (board render / ledger view)

Nothing pushed, nothing spent. Worker does not PASS itself;
boss verification owed.

## Tree

Newest canonical is v20 (`wave24/task185-merge-v20/repo`, board
162/10,000 · 0 users · ₹0/₹0 · Blocked 1), but the rendered
ledger view (Task 192) is not merged into v20 yet — it sits on a
v19 branch. Dashboard files are byte-identical between v19 and
v20, so `repo/` here = v20 copy + Task 192's three dashboard
files (`app.js`, `app.css`, `index.html`) + its test file, exactly
what the v21 merge should produce for this surface. Diff vs v20
is only those 4 files. No product bug was found, so no fix was
needed or made.

## Method

Stdlib-only CDP driver (Task 168/174 lineage), headless Chromium
(Chrome for Testing, locally cached), real mouse clicks + typing,
console/exception capture, fake data, localhost only. QA
data/profile deleted after the run; no secret appears in any
screenshot (setup happened after the board/ledger shots, and the
logged-in shot shows only the ledger).

## Covered — 33/33 PASS, exit 0

- Board logged out: 162, users/revenue/cost zeros, rendered-view
  links (`#/ledger`, `#/ledger/board`, `#/ledger/books`) and raw
  markdown links both present.
- Real click into `#/ledger`: table renders **168 rows × 6 cols**,
  `th scope="col"`, switcher `aria-pressed`, raw link =
  `/public/LEDGER.md`, no `script`/`img`/`iframe`/`object`
  element in the rendered doc, no `javascript:`/`data:` href.
- Switcher clicks: Board doc (162, raw link updates), Open Books
  (₹0 zeros visible), back to ledger table.
- Direct `#/ledger/board` route; unknown segment
  (`#/ledger/evil..%2f..`) falls back to the ledger doc, never
  becomes a URL.
- Back-to-board link; raw `LEDGER.md` link opens markdown text;
  return to rendered view works.
- Tampered doc probe: appended `<script>` to the generated
  `LEDGER.md` in the QA tree — the page rendered it as inert
  text, `window.__qa3_xss` stayed 0 (marker-based doc
  verification serving changed body text is the already-known
  Task 180 limit; the renderer is what held here). File restored
  byte-identical, ledger renders again. Two expected
  HTTP-refusal console lines (503 path), zero real console
  errors/exceptions.
- Mobile 390px: board and ledger zero horizontal overflow
  (table scroll-wrap holds).
- Setup admin via UI, ledger renders logged in.

Screenshots: `screenshots/` (7 PNG). Results: `results.json`.

## Suites on the QA tree

- Board suites **29/29** (192 + 167 + 43) · dashboard static
  ALL PASSED · scanner `--no-exemptions` clean · claims
  **0/126 docs**.

## Honest limits

- Headless Chromium only — real phone / screen-reader test
  still owed; no accessibility claim beyond the aria attributes
  checked.
- This tree is v20 + Task 192 overlay, not the merged v21;
  after the v21 merge the same script should be re-run on the
  canonical tree.
- Pagination at 10,000 tasks remains future work (Task 196);
  whole-doc render + cap + truncation note is the current path.

Boss re-run:

```bash
cd ~/workspace/10000-agents-ek-cloud/wave25/task199-browser3
python3 qa_browser3.py
```
