# Task 366 — Browser QA12: board single-flight + ledger docs on canonical v41 (Wave 46)

Nothing pushed/published/spent. Not self-PASSed; boss verification
owed. Headless Chromium via CDP, stdlib only, real UI
clicks/typing, fake data, localhost only.

## Scope

Canonical v41 copy (`repo/`, diff-verified identical to
`wave45/task354-merge-v41/repo`, board **275/10,000 · 0 users ·
₹0/₹0 · Blocked 1 · Rejected 17**). New surface since QA11:
board cold-cache single-flight (Task 350, canonical v41) and the
rendered ledger/board/books documents with search + pager,
exercised from the real dashboard UI.

**Result: 22/22 checks passed, exit 0, no product bug found.**
Harness `qa_browser12.py`, `results.json`, screenshots
`screenshots/` (4; ledger screenshot visually verified).

## Verified in real Chromium

- **Board canonical**: logged-out passed=275, progressbar
  `aria-valuetext` exactly "2.75% (275 / 10000)"; zeros/failures
  visible (0 users, rejected 17, blocked 1, ever 17/1).
- **Concurrent burst from page context**: 25× `GET /public/BOARD.md`
  all 200, byte-identical, contains "275 / 10,000"; 25× board API
  all 200, `tasks_passed` 275. Burst wall ~5.0s on shared VM
  (absolute not quotable; cache may already be warm from the
  initial board load — cold stampede itself is covered by
  Task 350 unit tests, not re-proven cold here).
- **Ledger view**: UI link click loads rendered doc, ledger button
  `aria-pressed=true`, pager visible "पेज 1 / 22", next page
  changes content, first page restores it.
- **Ledger search**: typing "Audit11" shows "1 मिले" result status
  and matching doc content; clear restores.
- **Doc switch**: Board doc renders 275 with raw link
  `/public/BOARD.md`; Books doc renders with raw link
  `/public/OPEN-BOOKS.md`; `aria-pressed` follows.
- **Setup**: admin created via UI, password+token cleared,
  board still 275 logged in.
- **Mobile 390px**: ledger view no h-overflow.
- Zero `window.prompt`; console errors zero.

## Supporting (worker-run)

- Dashboard static: **ALL STATIC CHECKS PASSED**
- `node --check` app.js OK
- Scanner `--no-exemptions` clean
- Claims **0 forbidden / 284 docs**
- Repo copy diff-identical to canonical v41 (product code
  untouched; `__pycache__` from test runs removed)

## Honest limits

- Burst ran after initial board load, so single-flight cold path
  was not isolated in browser; identical-bytes/zero-error shape
  only. Cold proof remains Task 350 tests + load tasks.
- One admin; real phone/screen-reader still owed, gate C13 open,
  no WCAG claim.
- Audit11 Mediums/Lows open in v41; not this QA's surface.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave46/task366-browser12
python3 qa_browser12.py   # 22/22, exit 0
```
