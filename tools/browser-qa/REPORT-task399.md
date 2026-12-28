# Task 399 — Browser QA16: v45 new surface (Wave 50)

Nothing pushed/published/spent. Not self-PASSed; boss verification
owed. Headless Chromium via CDP, stdlib only, real UI
clicks/typing, fake data, localhost only.

## Scope

Canonical v45 pristine copy (`repo/`, diff-identical to
`wave49/task387-merge-v45/repo`; board **300/10,000 · 0 users ·
₹0/₹0 · Blocked 1 · Rejected 17**). New surface since QA15 (v44):
Audit12 Mediums canonical — auth M1 high-rate API-key step-up in
dashboard, data M1 OOXML rels-spelling refusal; guides 84 /
templates 74 (no dashboard surface).

**Result: 31/31 checks passed, exit 0, no product bug found.**
Harness `qa_browser16.py`, `results.json`, screenshots
`screenshots/` (7; high-rate dialog screenshot visually verified —
masked Hindi step-up dialog over rate=5000 form, normal key listed).

Harness iteration (recorded, not hidden): first run 30/31 — my
aria-valuetext expectation was "3%" but the product renders
"3.00% (300 / 10000)"; expectation corrected to the exact product
string, re-run 31/31. No check weakened.

## Verified in real Chromium

- **Board canonical**: logged-out passed=300, progressbar
  `aria-valuetext` exactly "3.00% (300 / 10000)"; zeros/failures
  visible (0 users, rejected 17, blocked 1).
- **Ledger Audit12**: ledger view search "Audit12" finds the
  canonical entries in v45.
- **Setup**: admin created via UI; password+token cleared.
- **Normal-rate key (600/min)**: created via UI with no step-up
  dialog; raw key revealed once; hide clears it.
- **High-rate mint (5000/min, Audit12 auth M1)**: masked password
  step-up dialog opens; cancel creates no key; wrong password
  refused in place (Hindi error, no login bounce, no key);
  correct password creates the key, listed at 5000/min.
- **High-rate rotate**: native confirm + step-up dialog; correct
  password rotates and reveals a fresh key.
- **OOXML rels spelling (Audit12 data M1)**: prolog-less UTF-16
  `.rels` external attachedTemplate DOCX refused via upload UI
  (error in place, not listed); UTF-16 hyperlink DOCX uploaded
  and listed.
- **Mobile 390px**: keys view no h-overflow.
- Zero `window.prompt` (one native confirm for rotate, expected);
  console errors zero.

## Supporting (worker-run)

- Dashboard static: **ALL STATIC CHECKS PASSED**
- `node --check` app.js OK
- Scanner `--no-exemptions` clean
- Claims **0 forbidden / 323 docs**
- Repo copy diff-identical to canonical v45 (untouched)

## Honest limits

- Audit12 auth M2 (MFA junk bucket), M3 (403/CSRF rating/audit),
  data M2 (per-row scan charge) and M3 (inner-zip) have no
  dashboard surface; covered by Task 381/382 tests, not re-proved
  here. Aggregate per-owner rate ceiling not browser-exercised.
- One admin; member high-rate clamp not exercised in UI.
- Real phone/screen-reader still owed, gate C13 open, no WCAG
  claim. Audit12 Lows (18) open in v45.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave50/task399-browser16
python3 qa_browser16.py   # 31/31, exit 0
```
