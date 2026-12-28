# Task 342 — Browser QA10: extended step-up UI sites on canonical v38 (Wave 43)

Nothing pushed/published/spent. Not self-PASSed; boss verification
owed. Headless Chromium via CDP, stdlib only, real UI
clicks/typing/keys, fake data, localhost only.

## Scope

Canonical v38 copy (`repo/`, diff-verified identical to
`wave42/task329-merge-v38/repo`, board **257/10,000 · 0 users ·
₹0/₹0 · Blocked 1 · Rejected 17**). New surface since QA9:
the Audit9 L6 extended step-up sites (canonical since v36,
never browser-tested) and the Task 319 a11y dialog now
canonical (QA9 saw it only as a merge preview).

**Result: 42/42 checks passed, exit 0, no product bug found.**
Harness `qa_browser10.py`, `results.json`, screenshots
`screenshots/` (3; dialog + mobile visually verified).

## Verified in real Chromium

- **Board canonical**: logged-out board passed=257,
  progressbar `aria-valuetext` exactly "2.57% (257 / 10000)".
- **Any-user deactivate (member target)**: named button
  ("बंद करो: <email>") → native confirm → masked step-up
  dialog with canonical a11y (`aria-labelledby` → real
  `<label for>`, Hindi label, localised OK "ठीक है, आगे बढ़ो",
  `secret-dialog` class, input focused). Cancel → member
  still active, focus back on the deactivate button. Wrong
  password → Hindi error in place ("तुम login हो"), no
  `#/login` bounce, member still active. Correct → badge
  "बंद है", activate button appears.
- **Any-user activate**: same dialog; wrong password →
  error in place, still inactive; correct → active again.
  (Member seeded via API only — no create-user UI exists;
  deactivate/activate claim is UI.)
- **Webhook create** step-up → created, secret reveal shown
  once, hide works.
- **Webhook test ping**: click opens step-up dialog; cancel
  only — **no external call made**, hook remains.
- **Webhook rotate-secret**: confirm → dialog; wrong
  password → error in place, no secret reveal; correct →
  new secret revealed once, hide works.
- **Webhook delete**: confirm → dialog; cancel → hook
  remains; wrong password → error in place, hook remains;
  correct → webhook deleted.
- **Mobile 390px**: dialog within viewport, no h-overflow
  (screenshot-verified).
- Setup fields cleared; typed wrong password not in DOM
  text; native dialogs were 10× confirm, zero
  `window.prompt`; console errors zero.

## Supporting (worker-run)

- Dashboard static: **ALL STATIC CHECKS PASSED**
- `node --check` app.js OK
- Scanner `--no-exemptions` clean
- Claims **0 forbidden / 256 docs**
- Repo copy diff-identical to canonical v38 (product code
  untouched)

## Honest limits

- Webhook test ping correct-password path not run (would
  call an external URL); cancel path only. Server-side test
  act is covered by existing suites/load, not this QA.
- Audit export step-up has no dashboard UI (API-only), so
  not browser-testable here.
- One admin + one member; step-up lockout not re-run
  (QA8/load covered it); real phone/screen-reader still
  owed, gate C13 open, no WCAG claim.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave43/task342-browser10
python3 qa_browser10.py   # 42/42, exit 0
```
