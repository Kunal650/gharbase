# Task 316 — Browser QA8: step-up lockout + login-bounce (canonical v35)

Date: 2026-12-28 · Worker report; boss verification owed. Nothing
pushed/published/spent. No product code changed — `repo/` is a pristine
copy of canonical v35 (`wave39/task305-merge-v35/repo`, board
**239/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 17**,
diff-verified identical apart from `__pycache__`).

Harness: `qa_browser8.py` (headless Chromium via CDP, stdlib only,
real UI clicks/typing, fake data, localhost) · `results.json` ·
`screenshots/` (4, mobile + lockout dialogs visually verified).

## Result: 30/30 checks passed, no product bug found

**Login-bounce fix (Task 293) — both halves:**
- Wrong step-up password on webhook create: Hindi error in place
  ("पुष्टि वाला password ग़लत है। तुम login हो…"), hash stays
  `#/webhooks`, no `#/login` bounce, no webhook created, session alive.
  Correct password immediately after succeeds (1 failure does not lock).
- Dead session (cookies cleared): protected view still bounces to
  `#/login`. Wrong login password: Hindi error in place on login view.
  Correct login works even while step-up is locked out.

**Backup-schedule disable step-up (Audit9 M3, Task 299):**
- Enable saved session-only; disable opens the masked dialog
  (`type=password`, `autocomplete=current-password`, Hindi label,
  aria-label = label, focused, OK + "बदलाव रद्द करो"), including at
  mobile 390px with no horizontal overflow. Cancel keeps it enabled;
  wrong password errors in place with no bounce; correct disables
  (status "बंद है").

**Step-up lockout (Audit9 M2, Task 299):**
- 10 wrong step-up attempts via the real dialog: all refused in place,
  no bounce, no webhook created.
- 11th attempt with the **correct** password: refused, Hindi
  rate-limit error in place ("बहुत ज़्यादा कोशिशें हुईं…"), no webhook,
  session alive (`/auth/me` 200).
- API probe from the page confirms the wire shape: **429
  `rate_limited` + `Retry-After: 59`**.

Also: board 239 logged out, setup fields cleared after submit, typed
wrong password absent from DOM text, no native `window.prompt`
anywhere, zero console errors/exceptions.

## Supporting checks (worker-run)

- Dashboard static: ALL STATIC CHECKS PASSED
- `node --check gharbase/dashboard/app.js`: OK
- Scanner `--no-exemptions` on the tree: clean
- Claim check: 0 forbidden phrases in 234 docs

## Honest limits

- Lockout expiry/backoff doubling not waited out in browser (60s+);
  server-side tests cover it (Task 299). Only the first lock window
  and Retry-After presence were browser-verified.
- One admin account; per-account isolation across admins not
  browser-tested here.
- Real phone / screen-reader still owed (gate C13). Dialog button
  overlap cosmetic issue from earlier QA still present.
- Audit9 Lows (Tasks 307/308) are not in v35; their dashboard
  surfaces (webhook delete/rotate/test, audit export step-up) were
  not in scope here — re-check after merge v36.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave40/task316-browser8
python3 qa_browser8.py   # expect QA8 v35: 30/30, exit 0
```
