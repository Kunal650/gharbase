# Task 360 — Browser QA11: report-schedule step-up UI on canonical v40 (Wave 45)

Nothing pushed/published/spent. Not self-PASSed; boss verification
owed. Headless Chromium via CDP, stdlib only, real UI
clicks/typing/keys, fake data, localhost only.

## Scope

Canonical v40 copy (`repo/`, diff-verified identical to
`wave44/task346-merge-v40/repo`, board **269/10,000 · 0 users ·
₹0/₹0 · Blocked 1 · Rejected 17**). New surface since QA10:
the Audit10 auth L1 report-schedule step-up (canonical v40,
never browser-tested) — disabling the report schedule or
lowering retention needs the admin password again, while
enabling / raising retention stays session-only.

**Result: 32/32 checks passed, exit 0, no product bug found.**
Harness `qa_browser11.py`, `results.json`, screenshots
`screenshots/` (4; retention dialog + mobile visually verified).

## Verified in real Chromium

- **Board canonical**: logged-out board passed=269,
  progressbar `aria-valuetext` exactly "2.69% (269 / 10000)".
- **Reports view**: schedule off by default ("बंद है"),
  API confirms disabled + retention 30.
- **Enable session-only**: checkbox + save, **no dialog**,
  status "चालू है", API enabled.
- **Retention raise 30→40 session-only**: no dialog, API 40.
- **Retention lowering 40→35**: masked step-up dialog with
  a11y (`aria-labelledby` → real `<label for>`, Hindi prompt
  "पुष्टि के लिए अपना admin password लिखो:", focused,
  `secret-dialog` class). Cancel → retention still 40, focus
  back on save button. Wrong password → Hindi error in place
  ("तुम login हो"), no `#/login` bounce, retention still 40.
  Correct → retention 35 (API-verified).
- **Disable**: dialog opens; cancel → still enabled; wrong →
  error in place, still enabled; correct → disabled,
  status "बंद है".
- **Run-now report**: history entry appears, view button has
  named aria-label ("देखो: रोज़ · …"), viewer opens with
  aggregate counts only.
- **Mobile 390px**: disable dialog within viewport, no
  h-overflow (screenshot-verified).
- Setup fields cleared; typed wrong password not in DOM
  text; zero `window.prompt`; console errors zero.

Harness note: first run had a harness timing race (checked API
immediately on dialog close, before POST landed) — fixed with
polling `wait_api`; product behaviour was correct. Not a
product bug.

## Supporting (worker-run)

- Dashboard static: **ALL STATIC CHECKS PASSED**
- `node --check` app.js OK
- Scanner `--no-exemptions` clean
- Claims **0 forbidden / 273 docs**
- Repo copy diff-identical to canonical v40 (product code
  untouched)

## Honest limits

- One admin; step-up lockout not re-run (QA8/load covered
  it); real phone/screen-reader still owed, gate C13 open,
  no WCAG claim.
- Retention-lowering prune of actual history files not
  exercised (history was empty at lowering time); server
  prune covered by existing suites.
- Audit11 findings (Wave 44) open in v40; not this QA's
  surface.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave45/task360-browser11
python3 qa_browser11.py   # 32/32, exit 0
```
