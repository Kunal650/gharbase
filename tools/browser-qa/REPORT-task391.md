# Task 391 — Browser QA15: v44 new surface (Wave 49)

Nothing pushed/published/spent. Not self-PASSed; boss verification
owed. Headless Chromium via CDP, stdlib only, real UI
clicks/typing, fake data, localhost only.

## Scope

Canonical v44 copy (`repo/`, diff-identical to
`wave48/task379-merge-v44/repo` except `__pycache__` artefact in
source; board **294/10,000 · 0 users · ₹0/₹0 · Blocked 1 ·
Rejected 17**). New surface since QA14 (v43): Audit12 recorded
canonical, fuzz10 preview_meta + table_coerce fixes canonical,
templates 74 / guides 80 (no dashboard surface).

**Result: 24/24 checks passed, exit 0, no product bug found.**
Harness `qa_browser15.py`, `results.json`, screenshots
`screenshots/` (5; preview screenshot visually verified).

Harness iterations (recorded, not hidden): first runs failed on
weak test password (policy correctly refused) and ledger-search
wait too short; absurd-qty UI attempt showed the browser number
input itself blocks text (qty landed empty), so coerce refusal
was exercised via page-context fetch with real session+CSRF —
the same API the UI calls. No check weakened.

## Verified in real Chromium

- **Board canonical**: logged-out passed=294, progressbar
  `aria-valuetext` exactly "2.94% (294 / 10000)"; zeros/failures
  visible (0 users, rejected 17, blocked 1).
- **Ledger Audit12**: ledger view search "Audit12" finds the
  recorded Task 373 entry canonical in v44.
- **Setup**: admin created via UI; password+token cleared.
- **File preview (fuzz10 preview_meta)**: text file uploaded via
  UI, "झलक देखो" preview panel shows type/size + content
  (Hindi line intact), close works.
- **Typed table (fuzz10 table_coerce)**: `qa391_items`
  (title text + qty int) created via UI; valid Hindi row
  (qty 7) lands and lists; absurd values via API fetch —
  string qty, bool qty, 1e30 qty — all refused 400, rows not
  landed.
- **Jobs view** loads (fuzz10 jobs_enqueue surface, load only).
- **Mobile 390px**: files view no h-overflow.
- Zero `window.prompt`; console errors zero.

## Supporting (worker-run)

- Dashboard static: **ALL STATIC CHECKS PASSED**
- `node --check` app.js OK
- Scanner `--no-exemptions` clean
- Claims **0 forbidden / 315 docs**
- Repo copy diff-identical to canonical v44 (untouched)

## Honest limits

- Absurd-qty refusal exercised at API layer, not pure UI
  (browser number input blocks text before submit; empty qty
  lands as null — observed, not counted as refusal).
- Other fuzz10 surfaces (scheduler_daily, identity_ip,
  report_outbox) have no browser surface; covered by Task 377
  tests. Templates 74/guides 80 have no dashboard surface.
- One admin; real phone/screen-reader still owed, gate C13
  open, no WCAG claim.
- Audit12 findings (6M/18L) open in v44; fixes are Wave 48
  branch work, not this QA's surface.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave49/task391-browser15
python3 qa_browser15.py   # 24/24, exit 0
```
